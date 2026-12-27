"""User store and audit log in PostgreSQL.

v4.3: the audit log is tamper-evident and append-only, enforced by PostgreSQL itself:
  * a BEFORE INSERT trigger gives every row a strictly increasing `seq` (taken under a lock, so concurrent
    writers cannot interleave) and a SHA-256 `hash` over the previous row's hash and the row's own fields;
  * UPDATE, DELETE and TRUNCATE raise an error.
`verify_audit()` recomputes every hash and checks every link, so any edited, removed or reordered entry shows
up as the first broken `seq`. (A database superuser who disables the triggers AND rewrites every later hash
could still forge a consistent chain; the head hash returned by the verification is the value to keep
elsewhere, such as in a ticket or a SIEM, to detect that.)
"""
from __future__ import annotations

import json

import psycopg
from psycopg.rows import dict_row

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            SERIAL PRIMARY KEY,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
    disabled      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login    TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS audit_log (
    id        BIGSERIAL PRIMARY KEY,
    ts        TIMESTAMPTZ NOT NULL DEFAULT now(),
    username  TEXT,
    action    TEXT NOT NULL,
    detail    JSONB
);
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS seq BIGINT UNIQUE;
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS prev_hash TEXT;
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS hash TEXT;
CREATE SEQUENCE IF NOT EXISTS audit_log_chain_seq;
CREATE OR REPLACE FUNCTION audit_entry_hash(prev TEXT, seq BIGINT, ts TIMESTAMPTZ, username TEXT, action TEXT,
                                            detail JSONB) RETURNS TEXT LANGUAGE sql IMMUTABLE AS $f$
    SELECT encode(sha256(convert_to(concat_ws('|', prev, seq::text,
                  to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'), coalesce(username, ''), action,
                  coalesce(detail, '{}'::jsonb)::text), 'UTF8')), 'hex')
$f$;
CREATE OR REPLACE FUNCTION audit_chain() RETURNS trigger LANGUAGE plpgsql AS $f$
DECLARE prev TEXT;
BEGIN
    PERFORM pg_advisory_xact_lock(4242050);
    SELECT hash INTO prev FROM audit_log WHERE seq IS NOT NULL ORDER BY seq DESC LIMIT 1;
    NEW.seq := nextval('audit_log_chain_seq');
    NEW.prev_hash := coalesce(prev, repeat('0', 64));
    NEW.hash := audit_entry_hash(NEW.prev_hash, NEW.seq, NEW.ts, NEW.username, NEW.action, NEW.detail);
    RETURN NEW;
END $f$;
CREATE OR REPLACE FUNCTION audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $f$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only (% refused)', TG_OP;
END $f$;
DROP TRIGGER IF EXISTS audit_chain ON audit_log;
CREATE TRIGGER audit_chain BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_chain();
DROP TRIGGER IF EXISTS audit_append_only ON audit_log;
CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_append_only();
DROP TRIGGER IF EXISTS audit_no_truncate ON audit_log;
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit_log FOR EACH STATEMENT EXECUTE FUNCTION audit_append_only();
"""
VERIFY_SQL = """
SELECT seq, hash, prev_hash,
       audit_entry_hash(prev_hash, seq, ts, username, action, detail) AS recomputed,
       lag(hash) OVER (ORDER BY seq) AS previous,
       lag(seq) OVER (ORDER BY seq) AS previous_seq
FROM audit_log WHERE seq IS NOT NULL ORDER BY seq
"""


class UserStore:
    def __init__(self, dsn: str):
        self.dsn = dsn

    def _conn(self):
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5)

    def init(self) -> None:
        with self._conn() as c:
            c.execute("SELECT pg_advisory_xact_lock(4242051)")      # API replicas start concurrently
            c.execute(SCHEMA)

    def verify_audit(self) -> dict:
        """Walk the chain: every hash recomputes, every entry links to the one before, no seq is missing."""
        n, head, first_seq = 0, None, None
        with self._conn() as c:
            for r in c.execute(VERIFY_SQL):
                n += 1
                first_seq = r["seq"] if first_seq is None else first_seq
                problem = None
                if r["recomputed"] != r["hash"]:
                    problem = "entry was modified (hash does not match its contents)"
                elif r["previous"] is not None and r["prev_hash"] != r["previous"]:
                    problem = "chain broken (an entry before it was removed or replaced)"
                elif r["previous_seq"] is not None and r["seq"] != r["previous_seq"] + 1:
                    problem = f"entries {r['previous_seq'] + 1}..{r['seq'] - 1} are missing"
                elif r["previous"] is None and r["prev_hash"] != "0" * 64:
                    problem = "the first entry does not start the chain (earlier entries removed)"
                if problem:
                    return {"ok": False, "entries": n, "broken_at": r["seq"], "problem": problem}
                head = r["hash"]
            legacy = c.execute("SELECT count(*) AS n FROM audit_log WHERE seq IS NULL").fetchone()["n"]
        return {"ok": True, "entries": n, "head": head, "first_seq": first_seq, "unchained_legacy": legacy}

    def ping(self) -> bool:
        try:
            with self._conn() as c:
                return c.execute("SELECT 1 AS ok").fetchone()["ok"] == 1
        except psycopg.Error:
            return False

    def get(self, username: str) -> dict | None:
        with self._conn() as c:
            return c.execute("SELECT id, username, password_hash, role, disabled, created_at, last_login "
                             "FROM users WHERE username = %s", (username,)).fetchone()

    AUTH_CACHE_SECONDS = 5.0

    def get_for_auth(self, username: str) -> dict | None:
        """Role and disabled flag for request authentication, cached for a few seconds per user: a request
        no longer opens a database connection just to re-read them. A role change or a disabled account
        takes effect within AUTH_CACHE_SECONDS."""
        import time
        cache = self.__dict__.setdefault("_auth_cache", {})
        hit = cache.get(username)
        if hit and time.monotonic() - hit[0] < self.AUTH_CACHE_SECONDS:
            return hit[1]
        u = self.get(username)
        row = {"username": u["username"], "role": u["role"], "disabled": u["disabled"]} if u else None
        if len(cache) > 10_000:
            cache.clear()
        cache[username] = (time.monotonic(), row)
        return row

    def list(self) -> list[dict]:
        with self._conn() as c:
            return c.execute("SELECT id, username, role, disabled, created_at, last_login "
                             "FROM users ORDER BY id").fetchall()

    def create(self, username: str, password_hash: str, role: str) -> dict:
        with self._conn() as c:
            return c.execute("INSERT INTO users (username, password_hash, role) VALUES (%s, %s, %s) "
                             "RETURNING id, username, role, disabled, created_at, last_login",
                             (username, password_hash, role)).fetchone()

    def ensure_admin(self, username: str, password_hash: str) -> bool:
        with self._conn() as c:
            cur = c.execute("INSERT INTO users (username, password_hash, role) VALUES (%s, %s, 'admin') "
                            "ON CONFLICT (username) DO NOTHING", (username, password_hash))
            return cur.rowcount == 1

    def touch_login(self, username: str) -> None:
        with self._conn() as c:
            c.execute("UPDATE users SET last_login = now() WHERE username = %s", (username,))

    def audit(self, username: str | None, action: str, detail: dict | None = None) -> None:
        with self._conn() as c:
            c.execute("INSERT INTO audit_log (username, action, detail) VALUES (%s, %s, %s)",
                      (username, action, json.dumps(detail or {})))
