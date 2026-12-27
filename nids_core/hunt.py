"""Threat hunting (v3.2): read-only SQL over the event store, saved hunts, and the entity graph.

Hunts run as the ClickHouse user `hunter` (storage/clickhouse-init/08_hunter.sql): SELECT on the `nids`
database only, readonly=1 (no settings, no writes), 20 s, at most 10 000 result rows. That is the real fence;
`validate()` is a second one that gives clear errors early: one SELECT / WITH statement, no FORMAT / SETTINGS /
INTO OUTFILE, no system tables, no table functions that reach outside the database.

The entity graph of a host: its peers in the event store within a time window (events, findings, ports,
bytes each way), as nodes and edges for the console.
"""
from __future__ import annotations

import ipaddress
import json
import re

from .clickhouse import ClickHouse, ClickHouseError

MAX_SQL = 8000
MAX_ROWS = 10000
_START = re.compile(r"^\s*(?:(?:--[^\n]*\n)|(?:/\*.*?\*/)|\s)*(select|with)\b", re.I | re.S)
_DENY = [
    (re.compile(r";\s*\S"), "one statement only"),
    (re.compile(r"\bformat\s+\w+", re.I), "FORMAT is chosen by the server"),
    (re.compile(r"\bsettings\b", re.I), "SETTINGS are fixed for hunts"),
    (re.compile(r"\binto\s+outfile\b", re.I), "INTO OUTFILE is not allowed"),
    (re.compile(r"\bsystem\s*\.", re.I), "system tables are not available to hunts"),
    (re.compile(r"\b(url|file|remote|remoteSecure|cluster|clusterAllReplicas|s3|s3Cluster|hdfs|mysql|postgresql|"
                r"jdbc|odbc|mongodb|redis|executable|input|azureBlobStorage|gcs|iceberg|deltaLake|hudi|"
                r"dictionary|merge|view|loop)\s*\(", re.I), "table functions are not available to hunts"),
]
WRITE_WORDS = re.compile(r"^\s*(insert|alter|drop|create|truncate|rename|optimize|attach|detach|grant|revoke|kill|"
                         r"set|use|exchange|undrop|delete|update)\b", re.I)


class HuntError(ValueError):
    pass


def validate(sql: str) -> str:
    """The statement to run (trailing ';' removed), or HuntError saying why not."""
    s = (sql or "").strip()
    if not s:
        raise HuntError("empty query")
    if len(s) > MAX_SQL:
        raise HuntError(f"query longer than {MAX_SQL} characters")
    s = s.rstrip().rstrip(";").rstrip()
    if WRITE_WORDS.match(s) or not _START.match(s):
        raise HuntError("a hunt is one SELECT (or WITH ... SELECT) statement")
    for rx, why in _DENY:
        if rx.search(s):
            raise HuntError(why)
    return s


def run(ch: ClickHouse, sql: str) -> dict:
    """Run a validated hunt as the hunter user: {columns, rows, row_count, truncated, elapsed_ms, rows_read}."""
    s = validate(sql)
    try:
        out = json.loads(ch._post(s + "\nFORMAT JSONCompact"))
    except ClickHouseError as e:
        msg = str(e)
        m = re.search(r"DB::Exception: (.*?)(?: \(version|$)", msg, re.S)
        raise HuntError((m.group(1) if m else msg)[:400].strip()) from None
    st = out.get("statistics", {})
    rows = out.get("data", [])
    truncated = len(rows) >= MAX_ROWS        # the server stops at a block boundary past its limit: cap exactly
    rows = rows[:MAX_ROWS]
    return {"columns": [{"name": c["name"], "type": c["type"]} for c in out.get("meta", [])], "rows": rows,
            "row_count": len(rows), "truncated": truncated,
            "elapsed_ms": round(float(st.get("elapsed", 0)) * 1000, 1), "rows_read": int(st.get("rows_read", 0))}


# ------------------------------------------------------------------ saved hunts (PostgreSQL)
SCHEMA = """
CREATE TABLE IF NOT EXISTS saved_hunts (
    id          SERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    sql         TEXT NOT NULL,
    created_by  TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
"""


class SavedHunts:
    def __init__(self, dsn: str):
        self.dsn = dsn

    def conn(self):
        import psycopg
        from psycopg.rows import dict_row
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5)

    def init(self) -> None:
        with self.conn() as c:
            c.execute("SELECT pg_advisory_xact_lock(4242032)")
            c.execute(SCHEMA)

    def list(self) -> list[dict]:
        with self.conn() as c:
            return c.execute("SELECT id, name, description, sql, created_by, created_at FROM saved_hunts "
                             "ORDER BY name").fetchall()

    def get(self, hid: int) -> dict | None:
        with self.conn() as c:
            return c.execute("SELECT id, name, description, sql, created_by, created_at FROM saved_hunts "
                             "WHERE id = %s", (hid,)).fetchone()

    def save(self, name: str, description: str, sql: str, user: str) -> dict | None:
        with self.conn() as c:
            return c.execute("INSERT INTO saved_hunts (name, description, sql, created_by) VALUES (%s, %s, %s, %s) "
                             "ON CONFLICT (name) DO NOTHING RETURNING id, name, description, sql, created_by, "
                             "created_at", (name, description, sql, user)).fetchone()

    def delete(self, hid: int) -> bool:
        with self.conn() as c:
            return c.execute("DELETE FROM saved_hunts WHERE id = %s", (hid,)).rowcount > 0


EXAMPLES = [
    ("Top talkers to external hosts (24 h)",
     "SELECT src_ip, dst_ip, dst_port, count() AS events\nFROM nids.events\n"
     "WHERE dst_zone = 'external' AND ts > now() - INTERVAL 24 HOUR\n"
     "GROUP BY src_ip, dst_ip, dst_port ORDER BY events DESC LIMIT 50"),
    ("Alerts by signature (24 h)",
     "SELECT signature, count() AS alerts, uniqExact(src_ip) AS sources\nFROM nids.alerts\n"
     "WHERE ts > now() - INTERVAL 24 HOUR GROUP BY signature ORDER BY alerts DESC LIMIT 50"),
    ("Rare destination ports from internal hosts (7 d)",
     "SELECT dst_port, uniqExact(src_ip) AS hosts, count() AS events\nFROM nids.events\n"
     "WHERE src_zone = 'internal' AND class_uid = 4001 AND ts > now() - INTERVAL 7 DAY\n"
     "GROUP BY dst_port HAVING hosts <= 2 ORDER BY events DESC LIMIT 50"),
    ("Long DNS query names (24 h)",
     "SELECT src_ip, JSONExtractString(doc, 'dns', 'query', 'hostname') AS q, length(q) AS len\nFROM nids.events\n"
     "WHERE app_proto = 'dns' AND ts > now() - INTERVAL 24 HOUR AND len > 50\nORDER BY len DESC LIMIT 50"),
]


# ------------------------------------------------------------------ entity graph
GRAPH_SQL = """
SELECT if(src_ip = {ip:String}, dst_ip, src_ip) AS peer,
       count() AS events,
       countIf(class_uid = 2004) AS findings,
       countIf(src_ip = {ip:String}) AS outbound,
       countIf(dst_ip = {ip:String}) AS inbound,
       sumIf(greatest(JSONExtractInt(doc, 'traffic', 'bytes_out'), 0), src_ip = {ip:String})
         + sumIf(greatest(JSONExtractInt(doc, 'traffic', 'bytes_in'), 0), dst_ip = {ip:String}) AS bytes_sent,
       sumIf(greatest(JSONExtractInt(doc, 'traffic', 'bytes_in'), 0), src_ip = {ip:String})
         + sumIf(greatest(JSONExtractInt(doc, 'traffic', 'bytes_out'), 0), dst_ip = {ip:String}) AS bytes_received,
       topK(8)(if(src_ip = {ip:String}, dst_port, src_port)) AS ports,          -- the most used, not the lowest numbered
       any(if(src_ip = {ip:String}, dst_zone, src_zone)) AS zone,
       any(if(src_ip = {ip:String}, dst_hostname, src_hostname)) AS hostname,
       any(if(src_ip = {ip:String}, dst_country, src_country)) AS country,
       toString(min(ts)) AS first_seen, toString(max(ts)) AS last_seen
FROM nids.events
WHERE (src_ip = {ip:String} OR dst_ip = {ip:String}) AND ts >= now64(3) - toIntervalHour({hours:UInt32})
  AND peer != '' AND peer != {ip:String}
GROUP BY peer
ORDER BY findings DESC, events DESC
LIMIT {limit:UInt32}
"""
NODE_SQL = """
SELECT if(src_ip = {ip:String}, src_zone, dst_zone) AS zone,
       if(src_ip = {ip:String}, src_hostname, dst_hostname) AS hostname,
       if(src_ip = {ip:String}, src_criticality, dst_criticality) AS criticality,
       if(src_ip = {ip:String}, src_country, dst_country) AS country,
       if(src_ip = {ip:String}, src_as_org, dst_as_org) AS as_org,
       count() OVER () AS events, toString(min(ts) OVER ()) AS first_seen, toString(max(ts) OVER ()) AS last_seen
FROM nids.events
WHERE (src_ip = {ip:String} OR dst_ip = {ip:String}) AND ts >= now64(3) - toIntervalHour({hours:UInt32})
ORDER BY ts DESC LIMIT 1
"""


def check_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        raise HuntError("not an IP address") from None


def graph(center: str, node: dict | None, peers: list[dict]) -> dict:
    """Nodes and edges for the console: the center, then its peers (findings first)."""
    nodes = [{"id": center, "center": True, "zone": (node or {}).get("zone", "unknown"),
              "hostname": (node or {}).get("hostname", ""), "criticality": (node or {}).get("criticality", ""),
              "country": (node or {}).get("country", ""), "events": int((node or {}).get("events", 0))}]
    edges = []
    for p in peers:
        nodes.append({"id": p["peer"], "center": False, "zone": p.get("zone") or "unknown",
                      "hostname": p.get("hostname", ""), "country": p.get("country", ""),
                      "events": int(p["events"]), "findings": int(p["findings"])})
        edges.append({"source": center, "target": p["peer"], "events": int(p["events"]),
                      "findings": int(p["findings"]), "outbound": int(p["outbound"]), "inbound": int(p["inbound"]),
                      "bytes_sent": int(p["bytes_sent"]), "bytes_received": int(p["bytes_received"]),
                      "ports": [int(x) for x in p.get("ports", [])], "first_seen": p["first_seen"],
                      "last_seen": p["last_seen"]})
    return {"center": center, "nodes": nodes, "edges": edges}
