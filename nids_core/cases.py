"""Case management (v3.1): incidents become cases that analysts own, discuss and close within an SLA.

A case groups one or more incidents (an incident is in at most one case). The correlator opens a case on its own
for every incident whose risk reaches `NIDS_CASE_AUTO_RISK` (default 70), in the same PostgreSQL transaction as
the incident update, so a high-risk incident never goes without a case and never gets two. Analysts open cases
by hand for anything else.

Workflow:
    new -> in_progress | on_hold | resolved
    in_progress -> on_hold | resolved
    on_hold -> in_progress | resolved
    resolved -> closed | in_progress (reopen)
    closed -> in_progress (reopen)
Resolving needs a resolution (true / false positive, benign, duplicate). Leaving `new` acknowledges the case.

SLA by priority (P1 risk >= 85, P2 >= 70, P3 >= 40, P4 otherwise): time to acknowledge and time to resolve, from
the case's creation. Time on hold does not count towards resolution. A sweeper (in the correlator) records each
breach once on the case timeline; the counts feed Prometheus. Every change is a case event: the timeline is the
case's own events merged with the findings of its incidents.
"""
from __future__ import annotations

from datetime import datetime, timezone

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

STATUSES = ("new", "in_progress", "on_hold", "resolved", "closed")
OPEN_STATUSES = ("new", "in_progress", "on_hold")
TRANSITIONS = {"new": {"in_progress", "on_hold", "resolved"}, "in_progress": {"on_hold", "resolved"},
               "on_hold": {"in_progress", "resolved"}, "resolved": {"closed", "in_progress"},
               "closed": {"in_progress"}}
RESOLUTIONS = ("true_positive", "false_positive", "benign", "duplicate")
PRIORITIES = ("P1", "P2", "P3", "P4")
DEFAULT_SLA = {"P1": (15 * 60, 4 * 3600), "P2": (3600, 24 * 3600), "P3": (4 * 3600, 72 * 3600),
               "P4": (24 * 3600, 7 * 86400)}            # seconds to acknowledge, seconds to resolve


class CaseError(ValueError):
    status = 422


class NotFound(CaseError):
    status = 404


class Conflict(CaseError):
    status = 409


# ------------------------------------------------------------------ pure helpers (unit-tested)
def priority_for(risk: int) -> str:
    return "P1" if risk >= 85 else "P2" if risk >= 70 else "P3" if risk >= 40 else "P4"


def parse_sla(text: str | None) -> dict:
    """'P1=900/14400,P2=3600/86400' (seconds to acknowledge / to resolve) over the defaults."""
    sla = dict(DEFAULT_SLA)
    for part in (text or "").split(","):
        if not part.strip():
            continue
        try:
            p, v = part.split("=")
            ack, res = (int(x) for x in v.split("/"))
        except ValueError:
            raise ValueError(f"bad SLA entry {part!r}: want P<n>=<ack seconds>/<resolve seconds>") from None
        p = p.strip().upper()
        if p not in PRIORITIES or ack <= 0 or res < ack:
            raise ValueError(f"bad SLA entry {part!r}")
        sla[p] = (ack, res)
    return sla


def check_transition(current: str, new: str, resolution: str | None) -> None:
    if new not in STATUSES:
        raise CaseError(f"unknown status {new!r}")
    if new == current:
        raise Conflict(f"case is already {current}")
    if new not in TRANSITIONS[current]:
        raise Conflict(f"cannot go from {current} to {new}")
    if new == "resolved" and resolution not in RESOLUTIONS:
        raise CaseError(f"resolving needs a resolution: one of {', '.join(RESOLUTIONS)}")


def sla_state(case: dict, now: datetime) -> dict:
    """Per clock ('ack', 'resolve'): met / breached / pending, and seconds left (negative = overdue)."""
    def clock(done, due, paused_since=None):
        if due is None:
            return {"state": "none", "due": None, "remaining": None}
        if done is not None:
            return {"state": "met" if done <= due else "breached", "due": due, "remaining": None}
        eff = due + (now - paused_since) if paused_since else due
        left = (eff - now).total_seconds()
        return {"state": "pending" if left >= 0 else "breached", "due": eff, "remaining": int(left),
                "paused": bool(paused_since)}
    return {"ack": clock(case.get("acknowledged_at"), case.get("ack_due")),
            "resolve": clock(case.get("resolved_at"), case.get("resolve_due"), case.get("hold_since"))}


# ------------------------------------------------------------------ store
SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id              BIGSERIAL PRIMARY KEY,
    title           TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'in_progress', 'on_hold', 'resolved', 'closed')),
    priority        TEXT NOT NULL CHECK (priority IN ('P1', 'P2', 'P3', 'P4')),
    resolution      TEXT CHECK (resolution IN ('true_positive', 'false_positive', 'benign', 'duplicate')),
    assignee        TEXT,
    created_by      TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    acknowledged_at TIMESTAMPTZ,
    resolved_at     TIMESTAMPTZ,
    closed_at       TIMESTAMPTZ,
    ack_due         TIMESTAMPTZ NOT NULL,
    resolve_due     TIMESTAMPTZ NOT NULL,
    hold_since      TIMESTAMPTZ,
    ack_breach_logged     BOOLEAN NOT NULL DEFAULT false,
    resolve_breach_logged BOOLEAN NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS cases_status_idx ON cases (status, priority, created_at DESC);
CREATE TABLE IF NOT EXISTS case_incidents (
    incident_id UUID PRIMARY KEY,
    case_id     BIGINT NOT NULL REFERENCES cases(id),
    linked_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    linked_by   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS case_incidents_case_idx ON case_incidents (case_id);
CREATE TABLE IF NOT EXISTS case_events (
    id      BIGSERIAL PRIMARY KEY,
    case_id BIGINT NOT NULL REFERENCES cases(id),
    ts      TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor   TEXT NOT NULL,
    kind    TEXT NOT NULL,
    detail  JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS case_events_case_idx ON case_events (case_id, id);
"""
COLS = ("id, title, description, status, priority, resolution, assignee, created_by, created_at, updated_at, "
        "acknowledged_at, resolved_at, closed_at, ack_due, resolve_due, hold_since")
BREACHED_SQL = ("((acknowledged_at IS NULL AND now() > ack_due) OR acknowledged_at > ack_due "
                "OR (resolved_at IS NULL AND hold_since IS NULL AND now() > resolve_due) OR resolved_at > resolve_due)")


class CaseStore:
    def __init__(self, dsn: str, sla: dict | None = None):
        self.dsn = dsn
        self.sla = sla or dict(DEFAULT_SLA)

    def conn(self):
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5)

    def init(self) -> None:
        with self.conn() as c:
            c.execute("SELECT pg_advisory_xact_lock(4242031)")
            c.execute(SCHEMA)

    # -------------------------------------------------- helpers on an open connection / transaction
    @staticmethod
    def _event(c, case_id: int, actor: str, kind: str, detail: dict | None = None) -> None:
        c.execute("INSERT INTO case_events (case_id, actor, kind, detail) VALUES (%s, %s, %s, %s)",
                  (case_id, actor, kind, Jsonb(detail or {})))

    def _create(self, c, title: str, priority: str, actor: str, description: str = "",
                incident_id: str | None = None) -> int:
        if priority not in PRIORITIES:
            raise CaseError(f"unknown priority {priority!r}")
        ack, res = self.sla[priority]
        row = c.execute("INSERT INTO cases (title, description, priority, created_by, ack_due, resolve_due) "
                        "VALUES (%s, %s, %s, %s, now() + make_interval(secs => %s), now() + make_interval(secs => %s)) "
                        "RETURNING id", (title[:250], description[:4000], priority, actor, ack, res)).fetchone()
        self._event(c, row["id"], actor, "created", {"priority": priority, "title": title[:250]})
        if incident_id:
            self._link(c, row["id"], incident_id, actor)
        return row["id"]

    def _link(self, c, case_id: int, incident_id: str, actor: str) -> None:
        inc = c.execute("SELECT id::text AS id, status, title, risk FROM incidents WHERE id = %s",
                        (incident_id,)).fetchone()
        if not inc:
            raise NotFound("incident not found")
        cur = c.execute("SELECT case_id FROM case_incidents WHERE incident_id = %s", (incident_id,)).fetchone()
        if cur:
            raise Conflict(f"incident is already in case {cur['case_id']}")
        c.execute("INSERT INTO case_incidents (incident_id, case_id, linked_by) VALUES (%s, %s, %s)",
                  (incident_id, case_id, actor))
        self._event(c, case_id, actor, "incident_linked", {"incident_id": inc["id"], "title": inc["title"],
                                                           "risk": inc["risk"]})

    def _locked(self, c, case_id: int) -> dict:
        row = c.execute(f"SELECT {COLS} FROM cases WHERE id = %s FOR UPDATE", (case_id,)).fetchone()
        if not row:
            raise NotFound("case not found")
        return row

    # -------------------------------------------------- correlator side (inside its transaction)
    def on_incidents(self, c, incident_ids, min_risk: int) -> int:
        """Open a case for each touched incident at or above min_risk that has none; raise the priority of a
        linked case when its incident's risk grew. Returns the number of cases opened."""
        opened = 0
        for iid in incident_ids:
            inc = c.execute("SELECT i.id::text AS id, i.title, i.risk, i.status, ci.case_id FROM incidents i "
                            "LEFT JOIN case_incidents ci ON ci.incident_id = i.id WHERE i.id = %s", (iid,)).fetchone()
            if not inc or inc["status"] != "open":
                continue
            want = priority_for(inc["risk"])
            if inc["case_id"] is None:
                if inc["risk"] >= min_risk:
                    self._create(c, inc["title"], want, "correlator",
                                 f"Opened automatically: incident risk {inc['risk']}.", inc["id"])
                    opened += 1
                continue
            case = c.execute("SELECT id, priority, status, created_at FROM cases WHERE id = %s FOR UPDATE",
                             (inc["case_id"],)).fetchone()
            if case["status"] in OPEN_STATUSES and want < case["priority"]:          # 'P1' < 'P2': more urgent
                ack, res = self.sla[want]
                c.execute("UPDATE cases SET priority = %s, ack_due = least(ack_due, created_at + make_interval(secs => %s)), "
                          "resolve_due = least(resolve_due, created_at + make_interval(secs => %s)), updated_at = now() "
                          "WHERE id = %s", (want, ack, res, case["id"]))
                self._event(c, case["id"], "correlator", "priority",
                            {"from": case["priority"], "to": want, "reason": f"incident risk {inc['risk']}"})
        return opened

    def on_merge(self, c, into, other) -> None:
        """The correlator merged incident `other` into `into`: the case follows the surviving incident."""
        moved = c.execute("SELECT case_id FROM case_incidents WHERE incident_id = %s", (other,)).fetchone()
        if not moved:
            return
        if c.execute("SELECT 1 FROM case_incidents WHERE incident_id = %s", (into,)).fetchone():
            self._event(c, moved["case_id"], "correlator", "incident_merged",
                        {"incident_id": str(other), "into": str(into)})
            return
        c.execute("UPDATE case_incidents SET incident_id = %s WHERE incident_id = %s", (into, other))
        self._event(c, moved["case_id"], "correlator", "incident_merged", {"incident_id": str(other), "into": str(into)})

    def sweep(self) -> int:
        """Record each SLA breach once on its case's timeline. Returns the number recorded."""
        n = 0
        with self.conn() as c, c.transaction():
            for r in c.execute("UPDATE cases SET ack_breach_logged = true WHERE NOT ack_breach_logged AND "
                               "((acknowledged_at IS NULL AND now() > ack_due) OR acknowledged_at > ack_due) "
                               "RETURNING id, ack_due").fetchall():
                self._event(c, r["id"], "sla", "sla_breach", {"clock": "ack", "due": r["ack_due"].isoformat()})
                n += 1
            for r in c.execute("UPDATE cases SET resolve_breach_logged = true WHERE NOT resolve_breach_logged AND "
                               "((resolved_at IS NULL AND hold_since IS NULL AND now() > resolve_due) "
                               "OR resolved_at > resolve_due) RETURNING id, resolve_due").fetchall():
                self._event(c, r["id"], "sla", "sla_breach", {"clock": "resolve", "due": r["resolve_due"].isoformat()})
                n += 1
        return n

    def counts(self) -> dict:
        with self.conn() as c:
            r = c.execute("SELECT count(*) FILTER (WHERE status IN ('new', 'in_progress', 'on_hold')) AS open, "
                          "count(*) FILTER (WHERE status IN ('new', 'in_progress', 'on_hold') AND assignee IS NULL) "
                          "AS unassigned, "
                          f"count(*) FILTER (WHERE status IN ('new', 'in_progress', 'on_hold') AND {BREACHED_SQL}) "
                          "AS breached FROM cases").fetchone()
        return {k: int(v) for k, v in r.items()}

    # -------------------------------------------------- API side
    def create(self, title: str, priority: str | None, actor: str, description: str = "",
               incident_id: str | None = None) -> dict:
        with self.conn() as c, c.transaction():
            if incident_id and not priority:
                inc = c.execute("SELECT risk FROM incidents WHERE id = %s", (incident_id,)).fetchone()
                if not inc:
                    raise NotFound("incident not found")
                priority = priority_for(inc["risk"])
            cid = self._create(c, title, priority or "P3", actor, description, incident_id)
        return self.get(cid)

    def assign(self, case_id: int, assignee: str | None, actor: str) -> dict:
        with self.conn() as c, c.transaction():
            case = self._locked(c, case_id)
            if case["assignee"] == assignee:
                raise Conflict("case already has this assignee")
            c.execute("UPDATE cases SET assignee = %s, updated_at = now() WHERE id = %s", (assignee, case_id))
            self._event(c, case_id, actor, "assigned", {"from": case["assignee"], "to": assignee})
        return self.get(case_id)

    def set_status(self, case_id: int, status: str, actor: str, resolution: str | None = None,
                   note: str | None = None) -> dict:
        with self.conn() as c, c.transaction():
            case = self._locked(c, case_id)
            check_transition(case["status"], status, resolution)
            sets = ["status = %s", "updated_at = now()"]
            params: list = [status]
            if case["status"] == "new":
                sets.append("acknowledged_at = coalesce(acknowledged_at, now())")
            if case["status"] == "on_hold" and case["hold_since"] is not None:
                sets += ["resolve_due = resolve_due + (now() - hold_since)", "hold_since = NULL"]
            if status == "on_hold":
                sets.append("hold_since = now()")
            if status == "resolved":
                sets += ["resolved_at = now()", "resolution = %s"]
                params.append(resolution)
            if status == "closed":
                sets.append("closed_at = now()")
            if status == "in_progress" and case["status"] in ("resolved", "closed"):       # reopen
                sets += ["resolved_at = NULL", "closed_at = NULL", "resolution = NULL", "resolve_breach_logged = false"]
            c.execute(f"UPDATE cases SET {', '.join(sets)} WHERE id = %s", (*params, case_id))
            detail = {"from": case["status"], "to": status}
            if resolution and status == "resolved":
                detail["resolution"] = resolution
            if note:
                detail["note"] = note[:2000]
            self._event(c, case_id, actor, "status", detail)
        return self.get(case_id)

    def comment(self, case_id: int, actor: str, body: str) -> dict:
        body = body.strip()
        if not body:
            raise CaseError("empty comment")
        with self.conn() as c, c.transaction():
            self._locked(c, case_id)
            c.execute("UPDATE cases SET updated_at = now() WHERE id = %s", (case_id,))
            self._event(c, case_id, actor, "comment", {"body": body[:4000]})
        return self.get(case_id)

    def link(self, case_id: int, incident_id: str, actor: str) -> dict:
        with self.conn() as c, c.transaction():
            self._locked(c, case_id)
            self._link(c, case_id, incident_id, actor)
            c.execute("UPDATE cases SET updated_at = now() WHERE id = %s", (case_id,))
        return self.get(case_id)

    def list(self, status: list[str], assignee: str | None, priority: str | None, breached: bool | None,
             q: str | None, limit: int, offset: int) -> dict:
        where, p = ["status = ANY(%s)"], [status]
        if assignee == "":
            where.append("assignee IS NULL")
        elif assignee:
            where.append("assignee = %s")
            p.append(assignee)
        if priority:
            where.append("priority = %s")
            p.append(priority)
        if breached is not None:
            where.append(BREACHED_SQL if breached else f"NOT {BREACHED_SQL}")
        if q:
            like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            where.append("(title ILIKE %s OR id::text = %s OR EXISTS (SELECT 1 FROM case_incidents ci "
                         "WHERE ci.case_id = cases.id AND ci.incident_id::text = %s))")
            p += [like, q, q]
        w = " AND ".join(where)
        now = datetime.now(timezone.utc)
        with self.conn() as c:
            total = c.execute(f"SELECT count(*) AS n FROM cases WHERE {w}", p).fetchone()["n"]
            items = c.execute(
                f"SELECT {COLS}, (SELECT array_agg(incident_id::text ORDER BY linked_at) FROM case_incidents ci "
                f"WHERE ci.case_id = cases.id) AS incidents FROM cases WHERE {w} "
                "ORDER BY (status IN ('resolved', 'closed')), priority, created_at DESC LIMIT %s OFFSET %s",
                [*p, limit, offset]).fetchall()
        for it in items:
            it["incidents"] = it["incidents"] or []
            it["sla"] = sla_state(it, now)
        return {"total": total, "items": items}

    def get(self, case_id: int) -> dict:
        now = datetime.now(timezone.utc)
        with self.conn() as c:
            case = c.execute(f"SELECT {COLS} FROM cases WHERE id = %s", (case_id,)).fetchone()
            if not case:
                raise NotFound("case not found")
            case["incidents"] = c.execute(
                "SELECT i.id::text AS id, i.title, i.status, i.risk, i.tactics, i.alert_count, i.first_seen, "
                "i.last_seen, i.primary_entity, ci.linked_at, ci.linked_by FROM case_incidents ci "
                "JOIN incidents i ON i.id = ci.incident_id WHERE ci.case_id = %s ORDER BY ci.linked_at",
                (case_id,)).fetchall()
            events = c.execute("SELECT id, ts, actor, kind, detail FROM case_events WHERE case_id = %s ORDER BY id",
                               (case_id,)).fetchall()
            findings = c.execute(
                "SELECT a.ts, a.title, a.severity_id, a.tactic, a.technique, a.src_ip, a.dst_ip, a.event_uid, "
                "a.incident_id::text AS incident_id FROM incident_alerts a JOIN case_incidents ci "
                "ON ci.incident_id = a.incident_id WHERE ci.case_id = %s ORDER BY a.ts DESC LIMIT 500",
                (case_id,)).fetchall()
        case["sla"] = sla_state(case, now)
        timeline = [{"ts": e["ts"], "type": "event", "actor": e["actor"], "kind": e["kind"], "detail": e["detail"]}
                    for e in events]
        timeline += [{"ts": f["ts"], "type": "finding", "actor": "", "kind": "finding", "detail": f} for f in findings]
        timeline.sort(key=lambda x: (x["ts"], x["type"] == "event"))
        case["timeline"] = timeline
        case["comments"] = [e for e in timeline if e["kind"] == "comment"]
        return case

    def case_of(self, incident_id: str) -> int | None:
        with self.conn() as c:
            r = c.execute("SELECT case_id FROM case_incidents WHERE incident_id = %s", (incident_id,)).fetchone()
        return r["case_id"] if r else None
