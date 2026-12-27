"""Sensor fleet state (PostgreSQL) and the desired custom ruleset, shared by the fleet manager and the API.

A sensor is *online* while its last heartbeat is younger than `offline_after` seconds. The desired ruleset
is rendered from the enabled rows of `custom_rules` (owned by the API) in sid order; its sha256 is what
every sensor must report as applied for the fleet to be "in sync".
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

SENSOR_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,62}$")
EMPTY_SHA = hashlib.sha256(b"").hexdigest()

SCHEMA = """
CREATE TABLE IF NOT EXISTS sensors (
    sensor_id     TEXT PRIMARY KEY,
    hostname      TEXT NOT NULL DEFAULT '',
    site          TEXT NOT NULL DEFAULT '',
    version       TEXT NOT NULL DEFAULT '',
    engine        TEXT NOT NULL DEFAULT '',
    interfaces    TEXT[] NOT NULL DEFAULT '{}',
    registered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    heartbeats    BIGINT NOT NULL DEFAULT 0,
    stats         JSONB NOT NULL DEFAULT '{}',
    applied_sha   TEXT NOT NULL DEFAULT '',
    applied_ok    BOOLEAN NOT NULL DEFAULT FALSE,
    applied_error TEXT NOT NULL DEFAULT '',
    applied_at    TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS rule_bundles (       -- v4.3: every ruleset the fleet distributes, signed once
    version     BIGSERIAL PRIMARY KEY,
    sha256      TEXT NOT NULL,
    count       INTEGER NOT NULL,
    body        TEXT NOT NULL,
    signature   TEXT NOT NULL,
    key_version INTEGER NOT NULL,
    signed_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
"""


def render_ruleset(rules: list[str]) -> tuple[str, str]:
    """(body, sha256) of the custom ruleset file every sensor runs."""
    body = "".join(r.strip() + "\n" for r in rules if r.strip())
    return body, hashlib.sha256(body.encode()).hexdigest()


def valid_sensor_id(sensor_id: str) -> bool:
    return bool(SENSOR_ID_RE.match(sensor_id or ""))


def sensor_view(row: dict, desired_sha: str, offline_after: float, now: datetime | None = None) -> dict:
    """API/metrics view of one sensor row: online flag, heartbeat age, rules in sync."""
    now = now or datetime.now(timezone.utc)
    age = (now - row["last_seen"]).total_seconds()
    online = age <= offline_after
    return {**row, "online": online, "status": "online" if online else "offline",
            "heartbeat_age_seconds": round(age, 1),
            "rules_in_sync": row["applied_sha"] == desired_sha and row["applied_ok"]}


class FleetStore:
    def __init__(self, dsn: str):
        self.dsn = dsn
        self.last_sign_error = ""

    def conn(self):
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5)

    def init(self) -> None:
        with self.conn() as c:
            c.execute("SELECT pg_advisory_xact_lock(4242004)")
            c.execute(SCHEMA)

    # -------------------------------------------------- desired state
    def desired_ruleset(self) -> tuple[str, str, int]:
        with self.conn() as c:
            if c.execute("SELECT to_regclass('custom_rules') AS t").fetchone()["t"] is None:
                rows = []
            else:
                rows = [r["rule"] for r in c.execute(
                    "SELECT rule FROM custom_rules WHERE enabled ORDER BY sid").fetchall()]
        body, sha = render_ruleset(rows)
        return body, sha, len(rows)

    def signed_bundle(self, signer) -> dict | None:
        """The bundle sensors should run: the desired ruleset, signed. A new ruleset gets the next version and
        is signed once (under a lock, so two fleet replicas never sign twice). If signing fails, the newest
        bundle already signed is returned (sensors keep running it); None if there is none yet."""
        from .rulesig import FORMAT, message
        body, sha, n = self.desired_ruleset()
        with self.conn() as c:
            c.execute("SELECT pg_advisory_xact_lock(4242043)")
            latest = c.execute("SELECT version, sha256, count, body, signature, key_version FROM rule_bundles "
                               "ORDER BY version DESC LIMIT 1").fetchone()
            if latest and latest["sha256"] == sha:
                return {**latest, "format": FORMAT}
            try:
                version = c.execute("SELECT nextval(pg_get_serial_sequence('rule_bundles', 'version')) AS v").fetchone()["v"]
                sig, key_version = signer.sign(message(version, sha, n))
            except Exception as ex:  # noqa: BLE001 - SigningError, or no signer configured
                self.last_sign_error = str(ex)[:300]
                return {**latest, "format": FORMAT} if latest else None
            c.execute("INSERT INTO rule_bundles (version, sha256, count, body, signature, key_version) "
                      "VALUES (%s, %s, %s, %s, %s, %s)", (version, sha, n, body, sig, key_version))
            self.last_sign_error = ""
            return {"version": version, "sha256": sha, "count": n, "body": body, "signature": sig,
                    "key_version": key_version, "format": FORMAT}

    # -------------------------------------------------- sensor side
    def register(self, sensor_id: str, hostname: str, site: str, version: str, engine: str,
                 interfaces: list[str]) -> None:
        with self.conn() as c:
            c.execute(
                "INSERT INTO sensors (sensor_id, hostname, site, version, engine, interfaces) "
                "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (sensor_id) DO UPDATE SET hostname = EXCLUDED.hostname, "
                "site = EXCLUDED.site, version = EXCLUDED.version, engine = EXCLUDED.engine, "
                "interfaces = EXCLUDED.interfaces, last_seen = now()",
                (sensor_id, hostname[:200], site[:100], version[:50], engine[:100], [i[:50] for i in interfaces[:16]]))

    def heartbeat(self, sensor_id: str, stats: dict, applied_sha: str, applied_ok: bool, applied_error: str) -> bool:
        with self.conn() as c:
            return c.execute(
                "UPDATE sensors SET last_seen = now(), heartbeats = heartbeats + 1, stats = %s, "
                "applied_at = CASE WHEN applied_sha IS DISTINCT FROM %s OR applied_ok IS DISTINCT FROM %s "
                "THEN now() ELSE applied_at END, applied_sha = %s, applied_ok = %s, applied_error = %s "
                "WHERE sensor_id = %s",
                (Jsonb(stats), applied_sha, applied_ok, applied_sha, applied_ok, applied_error[:2000],
                 sensor_id)).rowcount == 1

    # -------------------------------------------------- read side (API, metrics)
    def sensors(self, offline_after: float) -> tuple[list[dict], str]:
        _, desired, _ = self.desired_ruleset()
        with self.conn() as c:
            rows = c.execute("SELECT sensor_id, hostname, site, version, engine, interfaces, registered_at, "
                             "last_seen, heartbeats, stats, applied_sha, applied_ok, applied_error, applied_at "
                             "FROM sensors ORDER BY sensor_id").fetchall()
            now = c.execute("SELECT now() AS n").fetchone()["n"]          # database clock, like last_seen
        return [sensor_view(r, desired, offline_after, now) for r in rows], desired

    def delete(self, sensor_id: str) -> bool:
        with self.conn() as c:
            return c.execute("DELETE FROM sensors WHERE sensor_id = %s", (sensor_id,)).rowcount == 1
