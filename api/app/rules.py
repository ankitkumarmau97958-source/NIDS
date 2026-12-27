"""Custom (uploaded) Suricata rules: lint, sensor-side validation, desired state, apply status.

Flow:  POST rule -> lint -> /custom/validate/<id>.rules -> validation sensor runs `suricata -T` ->
       store in Postgres -> (v1.5) the fleet manager serves the new desired ruleset -> every sensor agent
       pulls it, its engine hot-reloads, and it reports the applied sha in its heartbeat.
"""
from __future__ import annotations

import json
import os
import re
import time
import uuid
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

from nids_core.fleet import FleetStore

CUSTOM_DIR = Path(os.environ.get("NIDS_CUSTOM_RULES_DIR", "/custom"))
SID_MIN, SID_MAX = 1_100_000, 1_199_999  # custom range (1000000-1099999 is shipped local rules)
FORBIDDEN = ("lua", "luajit", "dataset", "datarep", "iprep", "filestore")  # file / script access
RULE_RE = re.compile(r"^(alert|drop|pass|reject)\s+[a-z0-9-]+\s+[^(]+\((.+)\)\s*$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS custom_rules (
    id          SERIAL PRIMARY KEY,
    sid         INTEGER UNIQUE NOT NULL,
    msg         TEXT NOT NULL,
    rule        TEXT NOT NULL,
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    created_by  TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
"""


class RuleError(ValueError):
    pass


def lint(rule: str) -> dict:
    rule = rule.strip()
    if "\n" in rule or "\r" in rule:
        raise RuleError("exactly one rule per upload (single line)")
    if len(rule) > 4096:
        raise RuleError("rule too long (max 4096 chars)")
    m = RULE_RE.match(rule)
    if not m:
        raise RuleError("not a valid rule: expected '<action> <proto> <src> <sport> -> <dst> <dport> (options)'")
    opts = m.group(2)
    msg = re.search(r'msg:\s*"([^"]{1,200})"\s*;', opts)
    sid = re.search(r"(?<![a-z_])sid:\s*(\d+)\s*;", opts)
    if not msg:
        raise RuleError("rule needs msg:\"...\";")
    if not sid:
        raise RuleError("rule needs sid:N;")
    for key in ("rev", "classtype"):
        if not re.search(rf"(?<![a-z_]){key}:\s*[^;]+;", opts):
            raise RuleError(f"rule needs {key}:...;")
    sid_n = int(sid.group(1))
    if not SID_MIN <= sid_n <= SID_MAX:
        raise RuleError(f"custom rule sid must be in {SID_MIN}-{SID_MAX}")
    for kw in FORBIDDEN:
        if re.search(rf"(?<![a-z_.]){kw}\s*:", opts):
            raise RuleError(f"keyword '{kw}' is not allowed in uploaded rules")
    return {"rule": rule, "sid": sid_n, "msg": msg.group(1)}


class RuleStore:
    def __init__(self, dsn: str, custom_dir: Path = CUSTOM_DIR, offline_after: float = 15.0):
        self.dsn = dsn
        self.dir = custom_dir
        self.fleet = FleetStore(dsn)
        self.offline_after = offline_after

    def _conn(self):
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5)

    def init(self) -> None:
        with self._conn() as c:
            c.execute(SCHEMA)
        self.fleet.init()

    # ---------------------------------------------------------------- database
    def list(self) -> list[dict]:
        with self._conn() as c:
            return c.execute("SELECT id, sid, msg, rule, enabled, created_by, created_at "
                             "FROM custom_rules ORDER BY sid").fetchall()

    def get(self, sid: int) -> dict | None:
        with self._conn() as c:
            return c.execute("SELECT id, sid, msg, rule, enabled, created_by, created_at "
                             "FROM custom_rules WHERE sid = %s", (sid,)).fetchone()

    def add(self, parsed: dict, user: str) -> dict:
        with self._conn() as c:
            return c.execute("INSERT INTO custom_rules (sid, msg, rule, created_by) VALUES (%s, %s, %s, %s) "
                             "RETURNING id, sid, msg, rule, enabled, created_by, created_at",
                             (parsed["sid"], parsed["msg"], parsed["rule"], user)).fetchone()

    def delete(self, sid: int) -> bool:
        with self._conn() as c:
            return c.execute("DELETE FROM custom_rules WHERE sid = %s", (sid,)).rowcount == 1

    # ---------------------------------------------------------------- sensor contract
    def validate_on_sensor(self, rule: str, timeout: float = 45) -> dict:
        vdir = self.dir / "validate"
        vdir.mkdir(parents=True, exist_ok=True)
        rid = uuid.uuid4().hex
        cand, result = vdir / f"{rid}.rules", vdir / f"{rid}.result"
        tmp = vdir / f"{rid}.tmp"
        tmp.write_text(rule + "\n")
        tmp.replace(cand)
        deadline = time.time() + timeout
        try:
            while time.time() < deadline:
                if result.exists():
                    return json.loads(result.read_text())
                time.sleep(0.25)
            return {"ok": False, "error": "sensor did not validate the rule in time", "timeout": True}
        finally:
            for f in (cand, result):
                f.unlink(missing_ok=True)

    # ---------------------------------------------------------------- fleet (v1.5)
    SENSOR_FIELDS = ("sensor_id", "site", "online", "rules_in_sync", "applied_sha", "applied_ok", "applied_error",
                     "applied_at")

    def fleet_status(self) -> dict:
        """Desired ruleset vs what each sensor reports. in_sync: every ONLINE sensor runs the desired ruleset
        (an offline sensor catches up when it reconnects)."""
        sensors, desired = self.fleet.sensors(self.offline_after)
        online = [x for x in sensors if x["online"]]
        failed = [x for x in online if x["applied_sha"] == desired and not x["applied_ok"]]
        return {"desired_sha": desired, "in_sync": bool(online) and all(x["rules_in_sync"] for x in online),
                "failed": [x["sensor_id"] for x in failed],
                "sensors": [{k: x[k] for k in self.SENSOR_FIELDS} for x in sensors]}

    # A sensor running the full ET Open ruleset (~70k rules) needs 2-3 minutes to hot-reload on a busy
    # lab host; give it room, below the console proxy's read timeout (web-ui/nginx.conf).
    APPLY_TIMEOUT = float(os.environ.get("NIDS_RULE_APPLY_TIMEOUT", "300"))

    def wait_applied(self, timeout: float | None = None) -> dict:
        timeout = self.APPLY_TIMEOUT if timeout is None else timeout
        deadline = time.time() + timeout
        st = self.fleet_status()
        while time.time() < deadline and not st["in_sync"] and not st["failed"]:
            time.sleep(0.5)
            st = self.fleet_status()
        return st
