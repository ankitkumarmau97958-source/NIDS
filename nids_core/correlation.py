"""Correlation (v3.0): Detection Findings -> incidents, mapped to MITRE ATT&CK, with a 0-100 risk score.

Linking. A finding's entities are its source and destination IPs (unspecified, multicast and broadcast addresses
excluded; drift findings have no entities). It joins every *open* incident that has one of its entities and was
active within the correlation window (default 2 h) of the finding's time. None: a new incident. More than one:
they merge into the oldest (the others are marked `merged`). So a scan, an exploit, the victim's beacons, its
lateral movement and its exfiltration, which all touch the victim, become one incident, while unrelated alerts
stay apart.

ATT&CK. Behaviour detectors carry their technique; Suricata findings map by classtype (category); TI matches are
C2 (or ingress tool transfer for file hashes). ML findings are unmapped: they raise severity, not tactics.

Risk (0-100, explained by `risk_detail`):
    base         highest finding severity: Low 15, Medium 30, High 50, Critical 60
    + stages     10 for each distinct ATT&CK tactic after the first (at most 30): a progressing kill chain
    + asset      highest criticality of an internal entity: medium 5, high 10, critical 15
    + intel      10 when a threat-intelligence indicator confirmed part of it
    + volume     5 for 10+ findings, 10 for 50+

Exactly-once: the correlator stores its Kafka offsets in the same PostgreSQL transaction (see alerting.py).
"""
from __future__ import annotations

import ipaddress
import uuid
from datetime import datetime, timedelta, timezone

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .alerting import is_finding, rule_uid

# ATT&CK enterprise tactics in kill-chain order
TACTICS = ("Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
           "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
           "Collection", "Command and Control", "Exfiltration", "Impact")
TACTIC_IDS = {"Reconnaissance": "TA0043", "Resource Development": "TA0042", "Initial Access": "TA0001",
              "Execution": "TA0002", "Persistence": "TA0003", "Privilege Escalation": "TA0004",
              "Defense Evasion": "TA0005", "Credential Access": "TA0006", "Discovery": "TA0007",
              "Lateral Movement": "TA0008", "Collection": "TA0009", "Command and Control": "TA0011",
              "Exfiltration": "TA0010", "Impact": "TA0040"}
TECHNIQUES = {   # id -> (name, tactic)
    "T1595": ("Active Scanning", "Reconnaissance"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1189": ("Drive-by Compromise", "Initial Access"),
    "T1203": ("Exploitation for Client Execution", "Execution"),
    "T1068": ("Exploitation for Privilege Escalation", "Privilege Escalation"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1071.004": ("Application Layer Protocol: DNS", "Command and Control"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1573": ("Encrypted Channel", "Command and Control"),
    "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltration"),
    "T1498": ("Network Denial of Service", "Impact"),
    "T1496": ("Resource Hijacking", "Impact"),
    "T1566": ("Phishing", "Initial Access"),
    "T1016": ("System Network Configuration Discovery", "Discovery"),
}
# Suricata classtype descriptions (finding_info.types[0], as classification.config names them) -> technique
SURICATA_CATEGORY = {
    "Attempted Information Leak": "T1595", "Information Leak": "T1595", "Large Scale Information Leak": "T1595",
    "Detection of a Network Scan": "T1046",
    "Web Application Attack": "T1190", "access to a potentially vulnerable web application": "T1190",
    "Exploit Kit Activity Detected": "T1189", "Executable code was detected": "T1203",
    "Attempted Administrator Privilege Gain": "T1068", "Successful Administrator Privilege Gain": "T1068",
    "Attempted User Privilege Gain": "T1068", "Successful User Privilege Gain": "T1068",
    "Unsuccessful User Privilege Gain": "T1068",
    "An attempted login using a suspicious username was detected": "T1110",
    "Attempt to login by a default username and password": "T1078", "Successful Credential Theft Detected": "T1110",
    "A Network Trojan was detected": "T1071", "Malware Command and Control Activity Detected": "T1071",
    "Domain Observed Used for C2 Detected": "T1071", "Potentially Bad Traffic": "T1071",
    "Attempted Denial of Service": "T1498", "Denial of Service": "T1498",
    "Detection of a Denial of Service Attack": "T1498",
    "Crypto Currency Mining Activity Detected": "T1496", "Possible Social Engineering Attempted": "T1566",
    "Device Retrieving External IP Address Detected": "T1016",
}
# local rules whose classtype says less than the rule does
SURICATA_SID = {1000002: "T1110"}       # "attempted-admin" on SSH: brute force, not privilege escalation

SEVERITY_BASE = {1: 5, 2: 15, 3: 30, 4: 50, 5: 60, 6: 60}
CRITICALITY_BONUS = {"medium": 5, "high": 10, "critical": 15}
UNLINKABLE = {"0.0.0.0", "::", "255.255.255.255"}


def attack_of(ev: dict) -> dict | None:
    """{technique, name, tactic, tactic_id} for a finding, or None when it maps to no technique."""
    fi = ev.get("finding_info") or {}
    tid = None
    beh = ev.get("behavior")
    if isinstance(beh, dict) and beh.get("attack_technique"):
        tid = beh["attack_technique"]
    elif ev.get("threat_intel"):
        tid = "T1105" if ev["threat_intel"]["ioc"]["type"] in ("sha256", "md5") else "T1071"
    elif ev.get("ml") or ev.get("anomaly") or ev.get("drift"):
        return None
    else:
        a_uid = str((fi.get("analytic") or {}).get("uid", ""))
        if a_uid.isdigit() and int(a_uid) in SURICATA_SID:
            tid = SURICATA_SID[int(a_uid)]
        else:
            tid = SURICATA_CATEGORY.get((fi.get("types") or [""])[0])
    if not tid or tid not in TECHNIQUES:
        return None
    name, tactic = TECHNIQUES[tid]
    if isinstance(beh, dict) and (fi.get("types") or [""])[0] in TACTIC_IDS:
        tactic = fi["types"][0]                    # the behaviour engine states the tactic it means
    return {"technique": tid, "name": name, "tactic": tactic, "tactic_id": TACTIC_IDS[tactic]}


def linkable(ip: str) -> bool:
    if not ip or ip in UNLINKABLE:
        return False
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_multicast or a.is_unspecified or a.is_loopback)


def entities(ev: dict) -> list[dict]:
    out = {}
    for role, key in (("source", "src_endpoint"), ("destination", "dst_endpoint")):
        ep = ev.get(key) or {}
        ip = ep.get("ip", "")
        if linkable(ip) and ip not in out:
            out[ip] = {"entity": ip, "role": role, "zone": ep.get("zone", "unknown"),
                       "criticality": ep.get("criticality", ""), "hostname": ep.get("hostname", "")}
    return list(out.values())


def finding_fields(ev: dict) -> dict:
    fi = ev["finding_info"]
    a_uid = str((fi.get("analytic") or {}).get("uid", ""))
    return {"event_uid": ev["metadata"]["uid"], "ts": datetime.fromtimestamp(int(ev["time"]) / 1000, tz=timezone.utc),
            "rule_uid": rule_uid(ev), "sid": int(a_uid) if a_uid.isdigit() else None,
            "title": fi.get("title", "")[:250], "engine": ev["metadata"].get("log_name", ""),
            "severity_id": int(ev.get("severity_id", 3)),
            "src_ip": (ev.get("src_endpoint") or {}).get("ip", ""), "dst_ip": (ev.get("dst_endpoint") or {}).get("ip", ""),
            "intel": bool(ev.get("threat_intel")), "attack": attack_of(ev), "entities": entities(ev)}


def correlatable(ev: dict) -> bool:
    return is_finding(ev) and bool(entities(ev))


def risk_score(max_severity: int, tactics: int, n_alerts: int, intel: bool, ents: list[dict]) -> dict:
    """Risk score with its parts, from an incident's aggregates. ents: [{zone, criticality}]."""
    base = SEVERITY_BASE.get(int(max_severity), 30) if n_alerts else 0
    stages = min(30, 10 * max(0, tactics - 1))
    crit = [CRITICALITY_BONUS.get(e.get("criticality") or "", 0) for e in ents if e.get("zone") == "internal"]
    asset = max(crit, default=0)
    intel_ = 10 if intel else 0
    volume = 10 if n_alerts >= 50 else 5 if n_alerts >= 10 else 0
    score = min(100, base + stages + asset + intel_ + volume)
    return {"score": score, "base": base, "stages": stages, "asset": asset, "intel": intel_, "volume": volume,
            "tactics": tactics, "alerts": n_alerts}


def risk(alerts: list[dict], ents: list[dict]) -> dict:
    """Risk of a list of findings. alerts: [{severity_id, tactic, intel}], ents: [{zone, criticality}]."""
    return risk_score(max((int(a["severity_id"]) for a in alerts), default=0),
                      len({a["tactic"] for a in alerts if a.get("tactic")}), len(alerts),
                      any(a.get("intel") for a in alerts), ents)


def ordered_tactics(tactics) -> list[str]:
    return sorted(set(tactics), key=lambda t: TACTICS.index(t) if t in TACTICS else len(TACTICS))


def title_for(tactics: list[str], primary: str) -> str:
    chain = " → ".join(tactics) if tactics else "unmapped activity"
    kind = "Multi-stage attack" if len(tactics) >= 2 else "Suspicious activity"
    return f"{kind} involving {primary} ({chain})"[:250]


# ------------------------------------------------------------------ store
SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id           UUID PRIMARY KEY,
    status       TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed', 'merged')),
    title        TEXT NOT NULL,
    risk         SMALLINT NOT NULL DEFAULT 0,
    risk_detail  JSONB NOT NULL DEFAULT '{}',
    severity_id  SMALLINT NOT NULL DEFAULT 0,
    tactics      TEXT[] NOT NULL DEFAULT '{}',
    techniques   TEXT[] NOT NULL DEFAULT '{}',
    primary_entity TEXT NOT NULL DEFAULT '',
    first_seen   TIMESTAMPTZ NOT NULL,
    last_seen    TIMESTAMPTZ NOT NULL,
    alert_count  INTEGER NOT NULL DEFAULT 0,
    entity_count INTEGER NOT NULL DEFAULT 0,
    merged_into  UUID REFERENCES incidents(id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS incidents_open_idx ON incidents (status, last_seen DESC);
CREATE INDEX IF NOT EXISTS incidents_risk_idx ON incidents (risk DESC, last_seen DESC);
CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id  UUID NOT NULL REFERENCES incidents(id),
    event_uid    TEXT NOT NULL,
    ts           TIMESTAMPTZ NOT NULL,
    rule_uid     TEXT NOT NULL,
    sid          BIGINT,
    title        TEXT NOT NULL,
    engine       TEXT NOT NULL,
    severity_id  SMALLINT NOT NULL,
    src_ip       TEXT NOT NULL,
    dst_ip       TEXT NOT NULL,
    technique    TEXT,
    technique_name TEXT,
    tactic       TEXT,
    intel        BOOLEAN NOT NULL DEFAULT false,
    PRIMARY KEY (event_uid)
);
CREATE INDEX IF NOT EXISTS incident_alerts_incident_idx ON incident_alerts (incident_id, ts);
CREATE TABLE IF NOT EXISTS incident_entities (
    incident_id  UUID NOT NULL REFERENCES incidents(id),
    entity       TEXT NOT NULL,
    zone         TEXT NOT NULL DEFAULT 'unknown',
    criticality  TEXT NOT NULL DEFAULT '',
    hostname     TEXT NOT NULL DEFAULT '',
    alerts       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (incident_id, entity)
);
CREATE INDEX IF NOT EXISTS incident_entities_entity_idx ON incident_entities (entity);
CREATE TABLE IF NOT EXISTS stream_offsets (
    consumer    TEXT NOT NULL,
    topic       TEXT NOT NULL,
    partition   INTEGER NOT NULL,
    next_offset BIGINT NOT NULL,
    PRIMARY KEY (consumer, topic, partition)
);
"""
INCIDENT_NS = uuid.UUID("6f1e0c2a-5b3d-4e7f-9a8b-1c2d3e4f5a6b")


class IncidentStore:
    def __init__(self, dsn: str, window_seconds: int = 7200, max_entities: int = 500, on_merge=None, on_touched=None):
        """on_merge(conn, into, other) and on_touched(conn, incident_ids) run inside the batch transaction
        (v3.1: cases follow merged incidents; high-risk incidents open cases)."""
        self.dsn = dsn
        self.window = timedelta(seconds=window_seconds)
        self.max_entities = max_entities
        self.on_merge = on_merge
        self.on_touched = on_touched

    def conn(self):
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5)

    def init(self) -> None:
        with self.conn() as c:
            c.execute("SELECT pg_advisory_xact_lock(4242030)")
            c.execute(SCHEMA)

    def stored_offsets(self, consumer: str) -> dict[tuple, int]:
        with self.conn() as c:
            return {(r["topic"], r["partition"]): r["next_offset"] for r in
                    c.execute("SELECT topic, partition, next_offset FROM stream_offsets WHERE consumer = %s",
                              (consumer,)).fetchall()}

    # -------------------------------------------------- stream side
    def apply_batch(self, consumer: str, findings: list[dict], offsets: dict[tuple, int]) -> dict:
        """findings: finding_fields() dicts in bus order. One transaction: incidents + offsets."""
        out = {"new_incidents": 0, "linked": 0, "merged": 0, "duplicates": 0}
        touched: set = set()
        with self.conn() as c, c.transaction():
            for f in findings:
                if c.execute("SELECT 1 FROM incident_alerts WHERE event_uid = %s", (f["event_uid"],)).fetchone():
                    out["duplicates"] += 1          # replay below the stored offsets cannot happen; belt and braces
                    continue
                ips = [e["entity"] for e in f["entities"]]
                hits = c.execute(
                    "SELECT i.id, i.first_seen, i.created_at, i.entity_count FROM incidents i WHERE i.status = 'open' "
                    "AND i.last_seen >= %s AND i.first_seen <= %s AND EXISTS (SELECT 1 FROM incident_entities e "
                    "WHERE e.incident_id = i.id AND e.entity = ANY(%s)) ORDER BY i.first_seen, i.created_at, i.id "
                    "FOR UPDATE", (f["ts"] - self.window, f["ts"] + self.window, ips)).fetchall()
                if not hits:
                    iid = uuid.uuid5(INCIDENT_NS, f["event_uid"])
                    c.execute("INSERT INTO incidents (id, title, first_seen, last_seen) VALUES (%s, %s, %s, %s)",
                              (iid, f["title"], f["ts"], f["ts"]))
                    out["new_incidents"] += 1
                else:
                    iid = hits[0]["id"]
                    out["linked"] += 1
                    for other in hits[1:]:
                        if hits[0]["entity_count"] + other["entity_count"] > self.max_entities:
                            continue                # too broad to be one intrusion: keep it apart
                        self._merge(c, iid, other["id"])
                        touched.discard(other["id"])
                        out["merged"] += 1
                a = f["attack"] or {}
                c.execute("INSERT INTO incident_alerts (incident_id, event_uid, ts, rule_uid, sid, title, engine, "
                          "severity_id, src_ip, dst_ip, technique, technique_name, tactic, intel) "
                          "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                          (iid, f["event_uid"], f["ts"], f["rule_uid"], f["sid"], f["title"], f["engine"],
                           f["severity_id"], f["src_ip"], f["dst_ip"], a.get("technique"), a.get("name"),
                           a.get("tactic"), f["intel"]))
                for e in f["entities"]:
                    c.execute("INSERT INTO incident_entities (incident_id, entity, zone, criticality, hostname, alerts) "
                              "VALUES (%s,%s,%s,%s,%s,1) ON CONFLICT (incident_id, entity) DO UPDATE SET "
                              "alerts = incident_entities.alerts + 1, "
                              "criticality = CASE WHEN incident_entities.criticality = '' THEN EXCLUDED.criticality "
                              "ELSE incident_entities.criticality END, "
                              "hostname = CASE WHEN incident_entities.hostname = '' THEN EXCLUDED.hostname "
                              "ELSE incident_entities.hostname END",
                              (iid, e["entity"], e["zone"], e["criticality"], e["hostname"]))
                c.execute("UPDATE incidents SET first_seen = least(first_seen, %s), last_seen = greatest(last_seen, %s), "
                          "entity_count = (SELECT count(*) FROM incident_entities WHERE incident_id = %s) WHERE id = %s",
                          (f["ts"], f["ts"], iid, iid))
                touched.add(iid)
            for iid in touched:
                self._refresh(c, iid)
            if self.on_touched and touched:
                out["cases_opened"] = self.on_touched(c, sorted(touched, key=str))
            for (topic, part), nxt in offsets.items():
                c.execute("INSERT INTO stream_offsets (consumer, topic, partition, next_offset) VALUES (%s,%s,%s,%s) "
                          "ON CONFLICT (consumer, topic, partition) DO UPDATE SET next_offset = EXCLUDED.next_offset",
                          (consumer, topic, part, nxt))
        out["touched"] = len(touched)
        return out

    def _merge(self, c, into, other) -> None:
        c.execute("UPDATE incident_alerts SET incident_id = %s WHERE incident_id = %s", (into, other))
        for e in c.execute("SELECT entity, zone, criticality, hostname, alerts FROM incident_entities "
                           "WHERE incident_id = %s", (other,)).fetchall():
            c.execute("INSERT INTO incident_entities (incident_id, entity, zone, criticality, hostname, alerts) "
                      "VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT (incident_id, entity) DO UPDATE SET "
                      "alerts = incident_entities.alerts + EXCLUDED.alerts",
                      (into, e["entity"], e["zone"], e["criticality"], e["hostname"], e["alerts"]))
        c.execute("DELETE FROM incident_entities WHERE incident_id = %s", (other,))
        c.execute("UPDATE incidents i SET first_seen = least(i.first_seen, o.first_seen), "
                  "last_seen = greatest(i.last_seen, o.last_seen) FROM incidents o WHERE i.id = %s AND o.id = %s",
                  (into, other))
        c.execute("UPDATE incidents SET status = 'merged', merged_into = %s, alert_count = 0, entity_count = 0, "
                  "updated_at = now() WHERE id = %s", (into, other))
        if self.on_merge:
            self.on_merge(c, into, other)

    def _refresh(self, c, iid) -> None:
        """Recompute an incident's summary from aggregates (incidents can hold many thousands of findings)."""
        a = c.execute("SELECT count(*) AS n, coalesce(max(severity_id), 0) AS sev, bool_or(intel) AS intel, "
                      "array_remove(array_agg(DISTINCT tactic), NULL) AS tactics, "
                      "array_remove(array_agg(DISTINCT technique), NULL) AS techniques "
                      "FROM incident_alerts WHERE incident_id = %s", (iid,)).fetchone()
        n_ent = c.execute("SELECT count(*) AS n FROM incident_entities WHERE incident_id = %s", (iid,)).fetchone()["n"]
        ents = c.execute("SELECT DISTINCT zone, criticality FROM incident_entities WHERE incident_id = %s "
                         "AND zone = 'internal' AND criticality <> ''", (iid,)).fetchall()
        top = c.execute("SELECT entity FROM incident_entities WHERE incident_id = %s "
                        "ORDER BY (zone = 'internal') DESC, alerts DESC, entity LIMIT 1", (iid,)).fetchone()
        tactics = ordered_tactics(a["tactics"] or [])
        r = risk_score(a["sev"], len(tactics), a["n"], bool(a["intel"]), ents)
        primary = top["entity"] if top else ""
        c.execute("UPDATE incidents SET risk = %s, risk_detail = %s, severity_id = %s, tactics = %s, techniques = %s, "
                  "primary_entity = %s, title = %s, alert_count = %s, entity_count = %s, updated_at = now() WHERE id = %s",
                  (r["score"], Jsonb(r), a["sev"], tactics, sorted(a["techniques"] or []),
                   primary, title_for(tactics, primary), a["n"], n_ent, iid))

    # -------------------------------------------------- API side
    COLS = ("id::text AS id, status, title, risk, risk_detail, severity_id, tactics, techniques, primary_entity, "
            "first_seen, last_seen, alert_count, entity_count, merged_into::text AS merged_into, created_at, updated_at")

    def list(self, status: list[str], min_risk: int, q: str | None, limit: int, offset: int) -> dict:
        where, p = ["status = ANY(%s)", "risk >= %s"], [status, min_risk]
        if q:
            where.append("(title ILIKE %s OR primary_entity = %s OR id::text = %s OR "
                         "EXISTS (SELECT 1 FROM incident_entities e WHERE e.incident_id = incidents.id AND e.entity = %s) "
                         "OR %s = ANY(techniques))")
            like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            p += [like, q, q, q, q]
        w = " AND ".join(where)
        with self.conn() as c:
            total = c.execute(f"SELECT count(*) AS n FROM incidents WHERE {w}", p).fetchone()["n"]
            items = c.execute(f"SELECT {self.COLS} FROM incidents WHERE {w} ORDER BY last_seen DESC, risk DESC "
                              "LIMIT %s OFFSET %s", [*p, limit, offset]).fetchall()
        return {"total": total, "items": items}

    def get(self, iid: str) -> dict | None:
        with self.conn() as c:
            inc = c.execute(f"SELECT {self.COLS} FROM incidents WHERE id = %s", (iid,)).fetchone()
            if not inc:
                return None
            inc["alerts"] = c.execute(
                "SELECT event_uid, ts, rule_uid, sid, title, engine, severity_id, src_ip, dst_ip, technique, "
                "technique_name, tactic, intel FROM incident_alerts WHERE incident_id = %s ORDER BY ts, event_uid "
                "LIMIT 2000", (iid,)).fetchall()
            inc["entities"] = c.execute(
                "SELECT entity, zone, criticality, hostname, alerts FROM incident_entities WHERE incident_id = %s "
                "ORDER BY alerts DESC, entity", (iid,)).fetchall()
        return inc

    def for_event(self, event_uid: str) -> str | None:
        with self.conn() as c:
            r = c.execute("SELECT i.id::text AS id, i.status, i.merged_into::text AS merged_into FROM incident_alerts a "
                          "JOIN incidents i ON i.id = a.incident_id WHERE a.event_uid = %s", (event_uid,)).fetchone()
        return r["id"] if r else None

    def counts(self) -> dict:
        with self.conn() as c:
            r = c.execute("SELECT count(*) FILTER (WHERE status = 'open') AS open, "
                          "count(*) FILTER (WHERE status = 'open' AND risk >= 70) AS high_risk, "
                          "coalesce(max(risk) FILTER (WHERE status = 'open'), 0) AS max_risk FROM incidents").fetchone()
        return {k: int(v) for k, v in r.items()}


def attack_matrix() -> dict:
    """The mapping itself, for the API and the console legend."""
    return {"tactics": [{"name": t, "id": TACTIC_IDS[t]} for t in TACTICS],
            "techniques": {k: {"name": n, "tactic": t} for k, (n, t) in TECHNIQUES.items()},
            "suricata_categories": dict(SURICATA_CATEGORY)}
