"""Alert management: deduplication into alert groups, suppression rules, triage state (PostgreSQL).

Every Detection Finding (Suricata alert, Zeek notice, TI match) is folded into an *alert group* keyed by
(rule, source IP, destination IP). Consecutive findings with the same key whose event time is within the
dedup window of the group's last occurrence increment that group instead of creating a new alert, so an
alert storm becomes one alert with a count. A closed group is never reopened: the next occurrence starts
a new group (and notifies again).

Exactly-once: the alerter stores its Kafka offsets in the same PostgreSQL transaction as the group
updates, so a crash or replay never double-counts.
"""
from __future__ import annotations

import hashlib
import ipaddress
from datetime import datetime, timedelta, timezone

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

SCHEMA = """
CREATE TABLE IF NOT EXISTS suppressions (
    id          SERIAL PRIMARY KEY,
    rule_uid    TEXT,                         -- e.g. '1000003' or 'Scan::Port_Scan'; NULL = any rule
    src_cidr    CIDR,                         -- NULL = any source
    dst_cidr    CIDR,                         -- NULL = any destination
    reason      TEXT NOT NULL,
    created_by  TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    hits        BIGINT NOT NULL DEFAULT 0,
    CHECK (rule_uid IS NOT NULL OR src_cidr IS NOT NULL OR dst_cidr IS NOT NULL)
);
CREATE TABLE IF NOT EXISTS alert_groups (
    id             BIGSERIAL PRIMARY KEY,
    dedup_key      TEXT NOT NULL,
    rule_uid       TEXT NOT NULL,
    sid            BIGINT,
    engine         TEXT NOT NULL,
    signature      TEXT NOT NULL,
    category       TEXT NOT NULL DEFAULT '',
    severity       SMALLINT NOT NULL,         -- 1 high .. 4 info (Suricata scale, as nids.alerts)
    sensor_id      TEXT NOT NULL,
    src_ip         TEXT NOT NULL,
    dst_ip         TEXT NOT NULL,
    dst_port       INTEGER NOT NULL DEFAULT 0,
    first_seen     TIMESTAMPTZ NOT NULL,
    last_seen      TIMESTAMPTZ NOT NULL,
    count          BIGINT NOT NULL DEFAULT 1,
    status         TEXT NOT NULL DEFAULT 'open'
                   CHECK (status IN ('open', 'acknowledged', 'closed', 'suppressed')),
    suppression_id INTEGER REFERENCES suppressions(id) ON DELETE SET NULL,
    assignee       TEXT,
    note           TEXT NOT NULL DEFAULT '',
    updated_by     TEXT,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    sample         JSONB NOT NULL,
    last_event_uid TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS alert_groups_key_idx ON alert_groups (dedup_key, id DESC);
CREATE INDEX IF NOT EXISTS alert_groups_last_seen_idx ON alert_groups (last_seen DESC);
CREATE TABLE IF NOT EXISTS stream_offsets (
    consumer    TEXT NOT NULL,
    topic       TEXT NOT NULL,
    partition   INTEGER NOT NULL,
    next_offset BIGINT NOT NULL,
    PRIMARY KEY (consumer, topic, partition)
);
"""
OCSF_TO_SURICATA = {6: 1, 5: 1, 4: 1, 3: 2, 2: 3, 1: 4, 0: 4}
STATUSES = ("open", "acknowledged", "closed", "suppressed")
TRIAGE_STATUSES = ("open", "acknowledged", "closed")


def init_schema(conn) -> None:
    conn.execute("SELECT pg_advisory_xact_lock(4242003)")
    conn.execute(SCHEMA)


# ------------------------------------------------------------------ pure helpers (unit-tested)
def is_finding(ev: dict) -> bool:
    return isinstance(ev, dict) and ev.get("class_uid") == 2004 and isinstance(ev.get("finding_info"), dict)


def rule_uid(ev: dict) -> str:
    """Rule identity for dedup: the analytic (Suricata sid, Zeek notice), plus the indicator for TI so two
    different IOCs on one flow stay two alerts."""
    fi = ev["finding_info"]
    uid = str((fi.get("analytic") or {}).get("uid") or fi.get("uid") or "unknown")
    ti = ev.get("threat_intel")
    if ti:
        uid = f"{uid}|{ti['ioc']['type']}:{ti['ioc']['value']}"
    return uid


def dedup_key(ev: dict) -> str:
    raw = "\x1f".join((rule_uid(ev), ev["src_endpoint"].get("ip", ""), ev["dst_endpoint"].get("ip", "")))
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def event_time(ev: dict) -> datetime:
    return datetime.fromtimestamp(int(ev["time"]) / 1000, tz=timezone.utc)


def group_fields(ev: dict) -> dict:
    fi = ev["finding_info"]
    a_uid = str((fi.get("analytic") or {}).get("uid", ""))
    return {
        "dedup_key": dedup_key(ev), "rule_uid": rule_uid(ev),
        "sid": int(a_uid) if a_uid.isdigit() else None,
        "engine": ev["metadata"]["log_name"], "signature": fi.get("title", "")[:250],
        "category": (fi.get("types") or [""])[0][:120],
        "severity": OCSF_TO_SURICATA.get(int(ev["severity_id"]), 3),
        "sensor_id": ev["metadata"]["sensor_id"],
        "src_ip": ev["src_endpoint"].get("ip", ""), "dst_ip": ev["dst_endpoint"].get("ip", ""),
        "dst_port": int(ev["dst_endpoint"].get("port", 0)),
        "event_uid": ev["metadata"]["uid"], "ts": event_time(ev),
    }


def _in(ip: str, cidr) -> bool:
    if cidr is None:
        return True
    try:
        addr, net = ipaddress.ip_address(ip), ipaddress.ip_network(str(cidr), strict=False)
    except ValueError:
        return False
    return addr.version == net.version and addr in net


def matching_suppression(g: dict, suppressions: list[dict], now: datetime | None = None) -> dict | None:
    """First active suppression that covers this finding (rule AND source AND destination)."""
    now = now or datetime.now(timezone.utc)
    rule_base = g["rule_uid"].split("|", 1)[0]
    for s in suppressions:
        if s["expires_at"] <= now:
            continue
        if s.get("rule_uid") and s["rule_uid"] not in (g["rule_uid"], rule_base):
            continue
        if _in(g["src_ip"], s.get("src_cidr")) and _in(g["dst_ip"], s.get("dst_cidr")):
            return s
    return None


def validate_suppression(rule: str | None, src: str | None, dst: str | None) -> tuple:
    norm = []
    for name, v in (("src_cidr", src), ("dst_cidr", dst)):
        if v:
            try:
                norm.append(str(ipaddress.ip_network(v.strip(), strict=False)))
            except ValueError:
                raise ValueError(f"{name} must be an IP or CIDR") from None
        else:
            norm.append(None)
    rule = (rule or "").strip() or None
    if rule and (len(rule) > 300 or any(c in rule for c in "\n\r\t")):
        raise ValueError("rule_uid must be a single line of at most 300 characters")
    if not (rule or norm[0] or norm[1]):
        raise ValueError("a suppression needs at least one of rule_uid, src_cidr, dst_cidr")
    return rule, norm[0], norm[1]


# ------------------------------------------------------------------ store
class AlertStore:
    def __init__(self, dsn: str, window_seconds: int = 900):
        self.dsn = dsn
        self.window = timedelta(seconds=window_seconds)

    def conn(self):
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5)

    def init(self) -> None:
        with self.conn() as c:
            init_schema(c)

    # -------------------------------------------------- stream side (alerter)
    def stored_offsets(self, consumer: str) -> dict[tuple, int]:
        with self.conn() as c:
            return {(r["topic"], r["partition"]): r["next_offset"] for r in
                    c.execute("SELECT topic, partition, next_offset FROM stream_offsets WHERE consumer = %s",
                              (consumer,)).fetchall()}

    def active_suppressions(self, c) -> list[dict]:
        return c.execute("SELECT id, rule_uid, src_cidr::text AS src_cidr, dst_cidr::text AS dst_cidr, expires_at "
                         "FROM suppressions WHERE expires_at > now() ORDER BY id").fetchall()

    def apply_batch(self, consumer: str, findings: list[tuple[dict, dict]], offsets: dict[tuple, int]) -> dict:
        """findings: [(group_fields, event_doc)] in bus order. One transaction: groups + offsets."""
        out = {"new_groups": 0, "deduplicated": 0, "suppressed": 0}
        with self.conn() as c, c.transaction():
            sup = self.active_suppressions(c) if findings else []
            for g, doc in findings:
                s = matching_suppression(g, sup)
                want_status = "suppressed" if s else None
                cur = c.execute(
                    "SELECT id, last_seen, status FROM alert_groups WHERE dedup_key = %s "
                    "AND status <> 'closed' AND (status = 'suppressed') = %s ORDER BY id DESC LIMIT 1 FOR UPDATE",
                    (g["dedup_key"], bool(s))).fetchone()
                if cur and abs(g["ts"] - cur["last_seen"]) <= self.window:
                    c.execute("UPDATE alert_groups SET count = count + 1, last_seen = greatest(last_seen, %s), "
                              "first_seen = least(first_seen, %s), severity = least(severity, %s), "
                              "last_event_uid = %s WHERE id = %s",
                              (g["ts"], g["ts"], g["severity"], g["event_uid"], cur["id"]))
                    out["deduplicated"] += 1
                else:
                    c.execute(
                        "INSERT INTO alert_groups (dedup_key, rule_uid, sid, engine, signature, category, severity, "
                        "sensor_id, src_ip, dst_ip, dst_port, first_seen, last_seen, status, suppression_id, sample, "
                        "last_event_uid) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                        (g["dedup_key"], g["rule_uid"], g["sid"], g["engine"], g["signature"], g["category"],
                         g["severity"], g["sensor_id"], g["src_ip"], g["dst_ip"], g["dst_port"], g["ts"], g["ts"],
                         want_status or "open", s["id"] if s else None, Jsonb(doc), g["event_uid"]))
                    out["new_groups"] += 1
                if s:
                    c.execute("UPDATE suppressions SET hits = hits + 1 WHERE id = %s", (s["id"],))
                    out["suppressed"] += 1
            for (topic, part), nxt in offsets.items():
                c.execute("INSERT INTO stream_offsets (consumer, topic, partition, next_offset) VALUES (%s,%s,%s,%s) "
                          "ON CONFLICT (consumer, topic, partition) DO UPDATE SET next_offset = EXCLUDED.next_offset",
                          (consumer, topic, part, nxt))
        return out

    # -------------------------------------------------- API side
    GROUP_COLS = ("id, rule_uid, sid, engine, signature, category, severity, sensor_id, src_ip, dst_ip, dst_port, "
                  "first_seen, last_seen, count, status, suppression_id, assignee, note, updated_by, updated_at")

    def list_groups(self, status: list[str], severity: int | None, q: str | None, limit: int, offset: int) -> dict:
        where, p = ["status = ANY(%s)"], [status]
        if severity:
            where.append("severity <= %s")
            p.append(severity)
        if q:
            where.append("(signature ILIKE %s OR src_ip = %s OR dst_ip = %s OR rule_uid = %s)")
            like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            p += [like, q, q, q]
        w = " AND ".join(where)
        with self.conn() as c:
            total = c.execute(f"SELECT count(*) AS n, coalesce(sum(count), 0) AS events FROM alert_groups WHERE {w}",
                              p).fetchone()
            items = c.execute(f"SELECT {self.GROUP_COLS} FROM alert_groups WHERE {w} "
                              "ORDER BY last_seen DESC, id DESC LIMIT %s OFFSET %s", [*p, limit, offset]).fetchall()
        return {"total": total["n"], "events": int(total["events"]), "items": items}

    def get_group(self, gid: int) -> dict | None:
        with self.conn() as c:
            return c.execute(f"SELECT {self.GROUP_COLS}, sample FROM alert_groups WHERE id = %s", (gid,)).fetchone()

    def set_status(self, gid: int, status: str, user: str, note: str | None, assignee: str | None) -> dict | None:
        with self.conn() as c:
            return c.execute(
                "UPDATE alert_groups SET status = %s, note = coalesce(%s, note), "
                "assignee = coalesce(%s, assignee), updated_by = %s, updated_at = now() "
                f"WHERE id = %s AND status <> 'suppressed' RETURNING {self.GROUP_COLS}",
                (status, note, assignee, user, gid)).fetchone()

    def new_groups_since(self, after_id: int, max_severity: int, limit: int = 1000) -> list[dict]:
        with self.conn() as c:
            return c.execute(f"SELECT {self.GROUP_COLS} FROM alert_groups WHERE id > %s AND severity <= %s "
                             "AND status = 'open' ORDER BY id LIMIT %s", (after_id, max_severity, limit)).fetchall()

    def max_group_id(self) -> int:
        with self.conn() as c:
            return int(c.execute("SELECT coalesce(max(id), 0) AS m FROM alert_groups").fetchone()["m"])

    def suppressions(self) -> list[dict]:
        with self.conn() as c:
            return c.execute("SELECT id, rule_uid, src_cidr::text AS src_cidr, dst_cidr::text AS dst_cidr, reason, "
                             "created_by, created_at, expires_at, hits, expires_at > now() AS active "
                             "FROM suppressions ORDER BY id DESC").fetchall()

    def add_suppression(self, rule: str | None, src: str | None, dst: str | None, reason: str, user: str,
                        days: int) -> dict:
        rule, src, dst = validate_suppression(rule, src, dst)
        with self.conn() as c:
            return c.execute(
                "INSERT INTO suppressions (rule_uid, src_cidr, dst_cidr, reason, created_by, expires_at) "
                "VALUES (%s, %s, %s, %s, %s, now() + make_interval(days => %s)) RETURNING id, rule_uid, "
                "src_cidr::text AS src_cidr, dst_cidr::text AS dst_cidr, reason, created_by, created_at, "
                "expires_at, hits", (rule, src, dst, reason, user, days)).fetchone()

    def delete_suppression(self, sid: int) -> bool:
        with self.conn() as c:
            return c.execute("DELETE FROM suppressions WHERE id = %s", (sid,)).rowcount > 0
