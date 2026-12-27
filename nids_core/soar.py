"""Response orchestration (v3.3): playbooks propose, a person approves, a responder applies.

A playbook reacts to an incident (risk, tactics) with steps. Steps that only record something (a comment on the
incident's case) run straight away. A `block_ip` step never blocks anything: it files a *proposal*. Nothing in
the platform can turn a proposal into a block except a person with `response:approve` who is not the requester.
Only then does a responder for that backend apply it (nftables on a host or gateway, an OPNsense alias, an AWS
network ACL entry). Blocks expire after their duration, and an analyst can revert one at any time.

The approval rule is enforced in three places: in the API (permission, four-eyes), in this store (state
machine), and by PostgreSQL itself (CHECK constraints). A row the responder may apply must carry a human
approver who differs from the requester. A bug or a hand-written UPDATE cannot skip the approval.

Action lifecycle:
    proposed -> approved -> applied -> reverting -> reverted
             -> rejected    -> failed
             -> expired     (approved, never applied) -> reverted
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .correlation import TACTICS

ACTIONS = ("block_ip",)
STATUSES = ("proposed", "approved", "rejected", "expired", "applied", "failed", "reverting", "reverted")
ACTIVE = ("proposed", "approved", "applied", "reverting")        # at most one per (target, backend)
MACHINE_ACTORS = ("correlator", "responder", "system")              # and every 'playbook:<name>'
MIN_DURATION, MAX_DURATION = 60, 30 * 86400
DEFAULT_PROTECT = "127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10,0.0.0.0/32"
SELECTORS = ("sources", "external_sources", "destinations", "external_destinations")
STEP_TYPES = ("block_ip", "case_comment")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")


class ResponseError(ValueError):
    status = 422


class NotFound(ResponseError):
    status = 404


class Conflict(ResponseError):
    status = 409


class Forbidden(ResponseError):
    status = 403


# ------------------------------------------------------------------ pure helpers (unit-tested)
def parse_protect(text: str | None) -> list:
    nets = []
    for part in (text if text is not None else DEFAULT_PROTECT).split(","):
        if part.strip():
            try:
                nets.append(ipaddress.ip_network(part.strip(), strict=False))
            except ValueError:
                raise ValueError(f"bad protected network {part.strip()!r}") from None
    return nets


def check_target(target: str, protect: list) -> str:
    """The canonical IP a block may name, or ResponseError. Never a network, never a protected address."""
    try:
        ip = ipaddress.ip_address(str(target).strip())
    except ValueError:
        raise ResponseError(f"not an IP address: {target!r}") from None
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_reserved:
        raise ResponseError(f"{ip} cannot be blocked (special-purpose address)")
    if isinstance(ip, ipaddress.IPv4Address) and ip == ipaddress.IPv4Address("255.255.255.255"):
        raise ResponseError(f"{ip} cannot be blocked (broadcast)")
    for net in protect:
        if ip.version == net.version and ip in net:
            raise ResponseError(f"{ip} is in the protected network {net}")
    return str(ip)


def check_duration(seconds) -> int:
    try:
        s = int(seconds)
    except (TypeError, ValueError):
        raise ResponseError("duration must be a number of seconds") from None
    if not MIN_DURATION <= s <= MAX_DURATION:
        raise ResponseError(f"duration must be between {MIN_DURATION} s and {MAX_DURATION // 86400} days")
    return s


def is_machine(actor: str) -> bool:
    return actor in MACHINE_ACTORS or actor.startswith("playbook:")


def check_decision(action: dict, actor: str, approve: bool) -> None:
    """May `actor` approve / reject this action? Raises the matching ResponseError."""
    if action["status"] != "proposed":
        raise Conflict(f"action is {action['status']}, only a proposed action can be decided")
    if is_machine(actor):
        raise Forbidden("only a person can decide a response action")
    if approve and actor == action["requested_by"]:
        raise Forbidden("four-eyes rule: you cannot approve your own request")


@dataclass
class Step:
    do: str
    targets: str = "external_sources"
    duration: int = 3600
    backend: str = ""
    text: str = ""


@dataclass
class Playbook:
    name: str
    description: str = ""
    enabled: bool = True
    min_risk: int = 80
    min_tactics: int = 1
    tactics_any: tuple = ()
    steps: list = field(default_factory=list)

    def matches(self, incident: dict) -> bool:
        tactics = set(incident.get("tactics") or ())
        return (self.enabled and incident.get("status", "open") == "open"
                and int(incident.get("risk", 0)) >= self.min_risk and len(tactics) >= self.min_tactics
                and (not self.tactics_any or bool(tactics & set(self.tactics_any))))


def parse_playbooks(doc: dict, backends: tuple | None = None) -> list[Playbook]:
    """Validate the playbook document ({"playbooks": [...]}) and return the playbooks. Raises ValueError."""
    if not isinstance(doc, dict) or not isinstance(doc.get("playbooks"), list):
        raise ValueError('playbooks: want {"playbooks": [...]}')
    out, seen = [], set()
    for i, p in enumerate(doc["playbooks"]):
        where = f"playbook #{i + 1}"
        if not isinstance(p, dict):
            raise ValueError(f"{where}: not an object")
        name = str(p.get("name", ""))
        if not NAME_RE.match(name):
            raise ValueError(f"{where}: name must match {NAME_RE.pattern}")
        if name in seen:
            raise ValueError(f"{where}: duplicate name {name!r}")
        seen.add(name)
        when = p.get("when") or {}
        unknown = set(when) - {"min_risk", "min_tactics", "tactics_any"}
        if unknown:
            raise ValueError(f"{name}: unknown condition(s) {sorted(unknown)}")
        bad = set(when.get("tactics_any") or ()) - set(TACTICS)
        if bad:
            raise ValueError(f"{name}: unknown ATT&CK tactic(s) {sorted(bad)}")
        min_risk = int(when.get("min_risk", 80))
        if not 0 <= min_risk <= 100:
            raise ValueError(f"{name}: min_risk must be 0..100")
        steps = []
        for j, s in enumerate(p.get("steps") or []):
            if not isinstance(s, dict) or s.get("do") not in STEP_TYPES:
                raise ValueError(f"{name} step {j + 1}: 'do' must be one of {STEP_TYPES}")
            if s["do"] == "block_ip":
                if s.get("targets", "external_sources") not in SELECTORS:
                    raise ValueError(f"{name} step {j + 1}: targets must be one of {SELECTORS}")
                try:
                    dur = check_duration(s.get("duration", 3600))
                except ResponseError as ex:
                    raise ValueError(f"{name} step {j + 1}: {ex}") from None
                backend = str(s.get("backend", ""))
                if backends is not None and backend and backend not in backends:
                    raise ValueError(f"{name} step {j + 1}: unknown backend {backend!r} (have {list(backends)})")
                steps.append(Step("block_ip", s.get("targets", "external_sources"), dur, backend))
            else:
                if not str(s.get("text", "")).strip():
                    raise ValueError(f"{name} step {j + 1}: case_comment needs text")
                steps.append(Step("case_comment", text=str(s["text"])[:2000]))
        if not steps:
            raise ValueError(f"{name}: no steps")
        out.append(Playbook(name, str(p.get("description", ""))[:500], bool(p.get("enabled", True)), min_risk,
                            int(when.get("min_tactics", 1)), tuple(when.get("tactics_any") or ()), steps))
    return out


def load_playbooks(path: str | None, backends: tuple | None = None) -> list[Playbook]:
    if not path:
        return []
    with open(path, encoding="utf-8") as f:
        return parse_playbooks(json.load(f), backends)


def select_targets(selector: str, alerts: list[dict], zones: dict, protect: list) -> list[str]:
    """IPs a block step would name. alerts: [{src_ip, dst_ip}], zones: {ip: zone}. Protected / special IPs drop out."""
    key = "src_ip" if selector.endswith("sources") else "dst_ip"
    external = selector.startswith("external_")
    out = []
    for a in alerts:
        ip = a.get(key) or ""
        if not ip or ip in out or (external and zones.get(ip, "unknown") == "internal"):
            continue
        try:
            out.append(check_target(ip, protect))
        except ResponseError:
            continue
    return sorted(set(out))


def render(text: str, **values) -> str:
    return re.sub(r"\{(\w+)\}", lambda m: str(values.get(m.group(1), m.group(0))), text)


# ------------------------------------------------------------------ store
SCHEMA = """
CREATE TABLE IF NOT EXISTS response_actions (
    id            BIGSERIAL PRIMARY KEY,
    action        TEXT NOT NULL CHECK (action IN ('block_ip')),
    target        INET NOT NULL CHECK (masklen(target) = CASE WHEN family(target) = 4 THEN 32 ELSE 128 END),
    backend       TEXT NOT NULL,
    duration_seconds INTEGER NOT NULL CHECK (duration_seconds BETWEEN 60 AND 2592000),
    reason        TEXT NOT NULL DEFAULT '',
    playbook      TEXT,
    incident_id   UUID,
    status        TEXT NOT NULL DEFAULT 'proposed'
                  CHECK (status IN ('proposed', 'approved', 'rejected', 'expired', 'applied', 'failed', 'reverting', 'reverted')),
    requested_by  TEXT NOT NULL,
    requested_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    decision      TEXT CHECK (decision IN ('approve', 'reject')),
    decided_by    TEXT,
    decided_at    TIMESTAMPTZ,
    decision_note TEXT NOT NULL DEFAULT '',
    applied_at    TIMESTAMPTZ,
    expires_at    TIMESTAMPTZ,
    reverted_at   TIMESTAMPTZ,
    reverted_by   TEXT,
    attempts      INTEGER NOT NULL DEFAULT 0,
    error         TEXT NOT NULL DEFAULT '',
    backend_ref   TEXT NOT NULL DEFAULT '',
    -- the approval rule, enforced by the database itself:
    CONSTRAINT approved_by_a_person CHECK (
        status IN ('proposed', 'expired', 'rejected')
        OR (decision = 'approve' AND decided_by IS NOT NULL AND decided_at IS NOT NULL
            AND decided_by NOT IN ('correlator', 'responder', 'system') AND decided_by NOT LIKE 'playbook:%')),
    CONSTRAINT rejected_by_a_person CHECK (status <> 'rejected' OR (decision = 'reject' AND decided_by IS NOT NULL)),
    CONSTRAINT four_eyes CHECK (decision IS DISTINCT FROM 'approve' OR decided_by <> requested_by),
    CONSTRAINT applied_after_approval CHECK (applied_at IS NULL OR (decided_at IS NOT NULL AND applied_at >= decided_at))
);
CREATE UNIQUE INDEX IF NOT EXISTS response_actions_active_idx ON response_actions (target, backend)
    WHERE status IN ('proposed', 'approved', 'applied', 'reverting');
CREATE INDEX IF NOT EXISTS response_actions_status_idx ON response_actions (status, id);
CREATE TABLE IF NOT EXISTS response_events (
    id        BIGSERIAL PRIMARY KEY,
    action_id BIGINT NOT NULL REFERENCES response_actions(id),
    ts        TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor     TEXT NOT NULL,
    kind      TEXT NOT NULL,
    detail    JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS response_events_action_idx ON response_events (action_id, id);
CREATE TABLE IF NOT EXISTS playbook_runs (
    playbook    TEXT NOT NULL,
    incident_id UUID NOT NULL,
    first_run   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_run    TIMESTAMPTZ NOT NULL DEFAULT now(),
    targets     TEXT[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (playbook, incident_id)
);
"""
COLS = ("id, action, host(target) AS target, backend, duration_seconds, reason, playbook, incident_id::text AS incident_id, "
        "status, requested_by, requested_at, decision, decided_by, decided_at, decision_note, applied_at, expires_at, "
        "reverted_at, reverted_by, attempts, error, backend_ref")


class ResponseStore:
    def __init__(self, dsn: str, backends: tuple = ("nft-lab-01",), default_backend: str | None = None,
                 protect: list | None = None, proposal_ttl: int = 86400, max_active: int = 500,
                 playbooks: list[Playbook] | None = None):
        self.dsn = dsn
        self.backends = tuple(backends)
        self.default_backend = default_backend or (self.backends[0] if self.backends else "")
        self.protect = parse_protect(None) if protect is None else protect
        self.proposal_ttl = proposal_ttl
        self.max_active = max_active
        self.playbooks = playbooks or []

    def conn(self):
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5)

    def init(self) -> None:
        with self.conn() as c:
            c.execute("SELECT pg_advisory_xact_lock(4242033)")
            c.execute(SCHEMA)

    @staticmethod
    def _event(c, action_id: int, actor: str, kind: str, detail: dict | None = None) -> None:
        c.execute("INSERT INTO response_events (action_id, actor, kind, detail) VALUES (%s, %s, %s, %s)",
                  (action_id, actor, kind, Jsonb(detail or {})))

    def _locked(self, c, action_id: int) -> dict:
        row = c.execute(f"SELECT {COLS} FROM response_actions WHERE id = %s FOR UPDATE", (action_id,)).fetchone()
        if not row:
            raise NotFound("response action not found")
        return row

    # -------------------------------------------------- proposals (API and playbooks)
    def _propose(self, c, target: str, backend: str, duration: int, reason: str, actor: str,
                 incident_id: str | None = None, playbook: str | None = None) -> dict:
        target = check_target(target, self.protect)
        duration = check_duration(duration)
        backend = backend or self.default_backend
        if backend not in self.backends:
            raise ResponseError(f"unknown backend {backend!r} (configured: {', '.join(self.backends) or 'none'})")
        dup = c.execute(f"SELECT {COLS} FROM response_actions WHERE target = %s::inet AND backend = %s "
                        "AND status IN ('proposed', 'approved', 'applied', 'reverting')", (target, backend)).fetchone()
        if dup:
            raise Conflict(f"{target} already has an active action on {backend} (#{dup['id']}, {dup['status']})")
        n = c.execute("SELECT count(*) AS n FROM response_actions WHERE status IN ('approved', 'applied')").fetchone()["n"]
        if n >= self.max_active:
            raise Conflict(f"too many active blocks ({n}); revert some first")
        row = c.execute(
            "INSERT INTO response_actions (action, target, backend, duration_seconds, reason, playbook, incident_id, requested_by) "
            f"VALUES ('block_ip', %s, %s, %s, %s, %s, %s, %s) RETURNING {COLS}",
            (target, backend, duration, reason[:1000], playbook, incident_id, actor)).fetchone()
        self._event(c, row["id"], actor, "proposed", {"target": target, "backend": backend, "duration": duration,
                                                      "playbook": playbook, "incident_id": incident_id})
        return row

    def propose(self, target: str, actor: str, duration: int = 3600, backend: str = "", reason: str = "",
                incident_id: str | None = None) -> dict:
        with self.conn() as c:
            if incident_id and not c.execute("SELECT 1 FROM incidents WHERE id = %s", (incident_id,)).fetchone():
                raise NotFound("incident not found")
            return self._propose(c, target, backend, duration, reason, actor, incident_id)

    def decide(self, action_id: int, actor: str, approve: bool, note: str = "") -> dict:
        with self.conn() as c:
            a = self._locked(c, action_id)
            if a["status"] == "proposed" and self.proposal_ttl and \
                    c.execute("SELECT now() - %s > make_interval(secs => %s) AS old",
                              (a["requested_at"], self.proposal_ttl)).fetchone()["old"]:
                c.execute("UPDATE response_actions SET status = 'expired' WHERE id = %s", (action_id,))
                self._event(c, action_id, "system", "expired", {"reason": "not decided in time"})
                c.commit()
                raise Conflict("the proposal expired before a decision")
            check_decision(a, actor, approve)
            c.execute("UPDATE response_actions SET status = %s, decision = %s, decided_by = %s, decided_at = now(), "
                      "decision_note = %s WHERE id = %s",
                      ("approved" if approve else "rejected", "approve" if approve else "reject", actor, note[:1000], action_id))
            self._event(c, action_id, actor, "approved" if approve else "rejected", {"note": note[:1000]})
            return self._locked(c, action_id)

    def revert(self, action_id: int, actor: str, note: str = "") -> dict:
        with self.conn() as c:
            a = self._locked(c, action_id)
            if a["status"] == "approved":            # never applied: nothing to undo on the backend
                c.execute("UPDATE response_actions SET status = 'reverted', reverted_at = now(), reverted_by = %s "
                          "WHERE id = %s", (actor, action_id))
            elif a["status"] == "applied":
                c.execute("UPDATE response_actions SET status = 'reverting', reverted_by = %s WHERE id = %s",
                          (actor, action_id))
            else:
                raise Conflict(f"action is {a['status']}: only an approved or applied block can be reverted")
            self._event(c, action_id, actor, "revert_requested", {"note": note[:1000]})
            return self._locked(c, action_id)

    # -------------------------------------------------- playbooks (inside the correlator's transaction)
    def on_incidents(self, c, incident_ids) -> int:
        """Run matching playbooks for touched incidents. Returns the number of block proposals filed."""
        if not self.playbooks:
            return 0
        proposed = 0
        for iid in incident_ids:
            inc = c.execute("SELECT id::text AS id, title, risk, status, tactics FROM incidents WHERE id = %s",
                            (iid,)).fetchone()
            if not inc:
                continue
            matching = [p for p in self.playbooks if p.matches(inc)]
            if not matching:
                continue
            alerts = c.execute("SELECT DISTINCT src_ip, dst_ip FROM incident_alerts WHERE incident_id = %s",
                               (iid,)).fetchall()
            zones = {r["entity"]: r["zone"] for r in c.execute(
                "SELECT entity, zone FROM incident_entities WHERE incident_id = %s", (iid,)).fetchall()}
            for pb in matching:
                proposed += self._run(c, pb, inc, alerts, zones)
        return proposed

    def _run(self, c, pb: Playbook, inc: dict, alerts: list, zones: dict) -> int:
        actor = f"playbook:{pb.name}"
        run = c.execute("SELECT targets FROM playbook_runs WHERE playbook = %s AND incident_id = %s FOR UPDATE",
                        (pb.name, inc["id"])).fetchone()
        done = set(run["targets"]) if run else set()
        first = run is None
        filed, notes = 0, []
        for step in pb.steps:
            if step.do != "block_ip":
                continue
            for ip in select_targets(step.targets, alerts, zones, self.protect):
                key = f"{step.backend or self.default_backend}/{ip}"
                if key in done:
                    continue
                done.add(key)
                try:
                    with c.transaction():                        # a savepoint: one refused target spoils nothing
                        a = self._propose(c, ip, step.backend, step.duration,
                                          f"{pb.name}: incident '{inc['title']}' (risk {inc['risk']})",
                                          actor, inc["id"], pb.name)
                    filed += 1
                    notes.append(f"#{a['id']} block {ip} on {a['backend']} for {step.duration} s")
                except ResponseError as ex:
                    notes.append(f"not proposed: {ex}")
        if first or notes:
            c.execute("INSERT INTO playbook_runs (playbook, incident_id, targets) VALUES (%s, %s, %s) "
                      "ON CONFLICT (playbook, incident_id) DO UPDATE SET last_run = now(), targets = EXCLUDED.targets",
                      (pb.name, inc["id"], sorted(done)))
            for step in pb.steps:
                if step.do == "case_comment":
                    self._case_comment(c, inc["id"], actor, render(step.text, playbook=pb.name, risk=inc["risk"],
                                                                   title=inc["title"], actions="; ".join(notes) or "none"))
        return filed

    @staticmethod
    def _case_comment(c, incident_id: str, actor: str, body: str) -> None:
        if not c.execute("SELECT to_regclass('case_incidents') IS NOT NULL AS ok").fetchone()["ok"]:
            return
        case = c.execute("SELECT case_id FROM case_incidents WHERE incident_id = %s", (incident_id,)).fetchone()
        if case:
            c.execute("INSERT INTO case_events (case_id, actor, kind, detail) VALUES (%s, %s, 'comment', %s)",
                      (case["case_id"], actor, Jsonb({"body": body[:4000]})))

    # -------------------------------------------------- responder side
    def expire_proposals(self) -> int:
        if not self.proposal_ttl:
            return 0
        with self.conn() as c:
            rows = c.execute("UPDATE response_actions SET status = 'expired' WHERE status = 'proposed' "
                             "AND requested_at < now() - make_interval(secs => %s) RETURNING id",
                             (self.proposal_ttl,)).fetchall()
            for r in rows:
                self._event(c, r["id"], "system", "expired", {"reason": "not decided in time"})
            return len(rows)

    def counts(self) -> dict:
        with self.conn() as c:
            row = c.execute(
                "SELECT count(*) FILTER (WHERE status = 'proposed') AS pending, "
                "count(*) FILTER (WHERE status IN ('approved', 'reverting')) AS queued, "
                "count(*) FILTER (WHERE status = 'applied') AS active, "
                "count(*) FILTER (WHERE status = 'failed') AS failed, "
                "coalesce(extract(epoch FROM now() - min(requested_at) FILTER (WHERE status = 'proposed')), 0)::int "
                "AS oldest_pending_seconds FROM response_actions").fetchone()
            return dict(row)

    # -------------------------------------------------- queries
    def list(self, status: list[str] | None = None, target: str | None = None, incident_id: str | None = None,
             limit: int = 100, offset: int = 0) -> dict:
        where, args = [], []
        if status:
            bad = set(status) - set(STATUSES)
            if bad:
                raise ResponseError(f"unknown status {sorted(bad)}")
            where.append("status = ANY(%s)")
            args.append(list(status))
        if target:
            where.append("host(target) = %s")
            args.append(target)
        if incident_id:
            where.append("incident_id = %s")
            args.append(incident_id)
        w = ("WHERE " + " AND ".join(where)) if where else ""
        with self.conn() as c:
            total = c.execute(f"SELECT count(*) AS n FROM response_actions {w}", args).fetchone()["n"]
            items = c.execute(f"SELECT {COLS} FROM response_actions {w} ORDER BY id DESC LIMIT %s OFFSET %s",
                              [*args, limit, offset]).fetchall()
        return {"total": total, "items": items}

    def get(self, action_id: int) -> dict:
        with self.conn() as c:
            row = c.execute(f"SELECT {COLS} FROM response_actions WHERE id = %s", (action_id,)).fetchone()
            if not row:
                raise NotFound("response action not found")
            row["events"] = c.execute("SELECT ts, actor, kind, detail FROM response_events WHERE action_id = %s "
                                      "ORDER BY id", (action_id,)).fetchall()
            return row
