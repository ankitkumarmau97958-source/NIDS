"""IOC store (PostgreSQL), shared by the TI service (feeds + matcher) and the API (search, manual IOCs)."""
from __future__ import annotations

import json

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .ti import IOC, make_ioc

SCHEMA = """
CREATE TABLE IF NOT EXISTS iocs (
    id          BIGSERIAL PRIMARY KEY,
    type        TEXT NOT NULL CHECK (type IN ('ip', 'domain', 'url', 'sha256', 'md5')),
    value       TEXT NOT NULL,
    source      TEXT NOT NULL,
    confidence  SMALLINT NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    threat      TEXT NOT NULL DEFAULT '',
    tags        JSONB NOT NULL DEFAULT '[]'::jsonb,
    reference   TEXT NOT NULL DEFAULT '',
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ,
    created_by  TEXT NOT NULL DEFAULT 'feed',
    UNIQUE (type, value, source)
);
CREATE INDEX IF NOT EXISTS iocs_value_idx ON iocs (value);
CREATE TABLE IF NOT EXISTS ti_feeds (
    name        TEXT PRIMARY KEY,
    kind        TEXT NOT NULL,
    url         TEXT NOT NULL,
    enabled     BOOLEAN NOT NULL,
    last_fetch  TIMESTAMPTZ,
    last_ok     TIMESTAMPTZ,
    iocs        INTEGER NOT NULL DEFAULT 0,
    rejected    INTEGER NOT NULL DEFAULT 0,
    error       TEXT NOT NULL DEFAULT ''
);
"""
COLS = ("id, type, value, source, confidence, threat, tags, reference, first_seen, last_seen, expires_at, "
        "created_by")
ACTIVE = "(expires_at IS NULL OR expires_at > now())"


class IocStore:
    def __init__(self, dsn: str):
        self.dsn = dsn

    def _conn(self):
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5)

    def init(self) -> None:
        """Idempotent. Concurrent `CREATE ... IF NOT EXISTS` from several processes can still collide in
        the catalog, so schema creation is serialised with a transaction-scoped advisory lock."""
        with self._conn() as c:
            c.execute("SELECT pg_advisory_xact_lock(4242001)")
            c.execute(SCHEMA)

    # -------------------------------------------------- feeds
    def upsert_feed_iocs(self, iocs: list[IOC], ttl_days: int) -> int:
        """Insert or refresh every IOC of one fetch; each listed IOC stays active ttl_days after it was last seen."""
        rows = [(i.type, i.value, i.source, i.confidence, i.threat, Jsonb(i.tags), i.reference, ttl_days)
                for i in iocs]
        if not rows:
            return 0
        with self._conn() as c, c.cursor() as cur:
            cur.executemany(
                "INSERT INTO iocs (type, value, source, confidence, threat, tags, reference, expires_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, now() + make_interval(days => %s)) "
                "ON CONFLICT (type, value, source) DO UPDATE SET confidence = EXCLUDED.confidence, "
                "threat = EXCLUDED.threat, tags = EXCLUDED.tags, reference = EXCLUDED.reference, "
                "last_seen = now(), expires_at = EXCLUDED.expires_at", rows)
        return len(rows)

    def feed_state(self, name: str, kind: str, url: str, enabled: bool, ok: bool, iocs: int = 0,
                   rejected: int = 0, error: str = "") -> None:
        with self._conn() as c:
            c.execute(
                "INSERT INTO ti_feeds (name, kind, url, enabled, last_fetch, last_ok, iocs, rejected, error) "
                "VALUES (%s, %s, %s, %s, now(), CASE WHEN %s THEN now() END, %s, %s, %s) "
                "ON CONFLICT (name) DO UPDATE SET kind = EXCLUDED.kind, url = EXCLUDED.url, "
                "enabled = EXCLUDED.enabled, last_fetch = now(), "
                "last_ok = CASE WHEN %s THEN now() ELSE ti_feeds.last_ok END, "
                "iocs = CASE WHEN %s THEN EXCLUDED.iocs ELSE ti_feeds.iocs END, rejected = EXCLUDED.rejected, "
                "error = EXCLUDED.error",
                (name, kind, url, enabled, ok, iocs, rejected, error[:500], ok, ok))

    def feeds(self) -> list[dict]:
        with self._conn() as c:
            return c.execute("SELECT * FROM ti_feeds ORDER BY name").fetchall()

    # -------------------------------------------------- matcher
    def active(self) -> list[IOC]:
        with self._conn() as c:
            rows = c.execute(f"SELECT type, value, source, confidence, threat, tags, reference FROM iocs "
                             f"WHERE {ACTIVE}").fetchall()
        return [IOC(r["type"], r["value"], r["source"], int(r["confidence"]), r["threat"], list(r["tags"] or []),
                    r["reference"]) for r in rows]

    def fingerprint(self) -> str:
        with self._conn() as c:
            r = c.execute(f"SELECT count(*) AS n, coalesce(max(last_seen)::text, '') AS t, "
                          f"coalesce(sum(id), 0) AS s FROM iocs WHERE {ACTIVE}").fetchone()
            return f"{r['n']}:{r['t']}:{r['s']}"

    # -------------------------------------------------- API
    def search(self, q: str | None, type_: str | None, source: str | None, limit: int, offset: int) -> dict:
        where, p = [ACTIVE], []
        if q:
            where.append("value ILIKE %s")
            p.append("%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
        if type_:
            where.append("type = %s")
            p.append(type_)
        if source:
            where.append("source = %s")
            p.append(source)
        w = " AND ".join(where)
        with self._conn() as c:
            total = c.execute(f"SELECT count(*) AS n FROM iocs WHERE {w}", p).fetchone()["n"]
            items = c.execute(f"SELECT {COLS} FROM iocs WHERE {w} ORDER BY last_seen DESC, id DESC "
                              f"LIMIT %s OFFSET %s", [*p, limit, offset]).fetchall()
        return {"total": total, "items": items}

    def add_manual(self, type_: str, value: str, confidence: int, threat: str, tags: list, user: str,
                   ttl_days: int | None) -> dict:
        i = make_ioc(type_, value, "manual", confidence=confidence, threat=threat, tags=tags)
        with self._conn() as c:
            return c.execute(
                "INSERT INTO iocs (type, value, source, confidence, threat, tags, created_by, expires_at) "
                "VALUES (%s, %s, 'manual', %s, %s, %s, %s, CASE WHEN %s::int IS NULL THEN NULL "
                "ELSE now() + make_interval(days => %s::int) END) "
                "ON CONFLICT (type, value, source) DO UPDATE SET confidence = EXCLUDED.confidence, "
                "threat = EXCLUDED.threat, tags = EXCLUDED.tags, last_seen = now(), expires_at = EXCLUDED.expires_at, "
                f"created_by = EXCLUDED.created_by RETURNING {COLS}",
                (i.type, i.value, i.confidence, i.threat, Jsonb(i.tags), user, ttl_days, ttl_days)).fetchone()

    def delete(self, ioc_id: int) -> bool:
        with self._conn() as c:
            return c.execute("DELETE FROM iocs WHERE id = %s", (ioc_id,)).rowcount > 0

    def stats(self) -> dict:
        with self._conn() as c:
            rows = c.execute(f"SELECT source, type, count(*) AS n FROM iocs WHERE {ACTIVE} "
                             "GROUP BY source, type ORDER BY source, type").fetchall()
        return {"active": sum(r["n"] for r in rows), "by_source": json.loads(json.dumps(rows))}
