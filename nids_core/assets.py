"""Asset inventory in PostgreSQL, shared by the API (CRUD) and the enricher (read + refresh)."""
from __future__ import annotations

import json
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .enrich import validate_asset

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    id          SERIAL PRIMARY KEY,
    cidr        CIDR UNIQUE NOT NULL,
    name        TEXT NOT NULL,
    owner       TEXT NOT NULL DEFAULT '',
    criticality TEXT NOT NULL CHECK (criticality IN ('low', 'medium', 'high', 'critical')),
    tags        JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_by  TEXT,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
"""
COLS = "id, host(cidr) || '/' || masklen(cidr) AS cidr, name, owner, criticality, tags, created_by, updated_at"


class AssetStore:
    def __init__(self, dsn: str):
        self.dsn = dsn

    def _conn(self):
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5)

    def init(self, seed_file: Path | None = None) -> int:
        """Create the table; seed it from a JSON file when it is empty. Returns rows seeded."""
        with self._conn() as c:
            c.execute("SELECT pg_advisory_xact_lock(4242002)")   # serialise concurrent first-time creates
            c.execute(SCHEMA)
            if not seed_file or not Path(seed_file).exists():
                return 0
            if c.execute("SELECT count(*) AS n FROM assets").fetchone()["n"]:
                return 0
            seeded = 0
            for a in json.loads(Path(seed_file).read_text(encoding="utf-8")):
                a = validate_asset(a)
                c.execute("INSERT INTO assets (cidr, name, owner, criticality, tags, created_by) "
                          "VALUES (%s, %s, %s, %s, %s, 'seed') ON CONFLICT (cidr) DO NOTHING",
                          (a["cidr"], a["name"], a["owner"], a["criticality"], Jsonb(a["tags"])))
                seeded += 1
            return seeded

    def list(self) -> list[dict]:
        with self._conn() as c:
            return c.execute(f"SELECT {COLS} FROM assets ORDER BY masklen(cidr) DESC, cidr").fetchall()

    def get(self, asset_id: int) -> dict | None:
        with self._conn() as c:
            return c.execute(f"SELECT {COLS} FROM assets WHERE id = %s", (asset_id,)).fetchone()

    def upsert(self, asset: dict, user: str) -> dict:
        a = validate_asset(asset)
        with self._conn() as c:
            return c.execute(
                "INSERT INTO assets (cidr, name, owner, criticality, tags, created_by) VALUES (%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT (cidr) DO UPDATE SET name = EXCLUDED.name, owner = EXCLUDED.owner, "
                "criticality = EXCLUDED.criticality, tags = EXCLUDED.tags, updated_at = now() "
                f"RETURNING {COLS}",
                (a["cidr"], a["name"], a["owner"], a["criticality"], Jsonb(a["tags"]), user)).fetchone()

    def delete(self, asset_id: int) -> bool:
        with self._conn() as c:
            return c.execute("DELETE FROM assets WHERE id = %s", (asset_id,)).rowcount > 0

    def fingerprint(self) -> str:
        """Cheap change detector for the enricher's refresh loop."""
        with self._conn() as c:
            r = c.execute("SELECT count(*) AS n, coalesce(max(updated_at)::text, '') AS t, "
                          "coalesce(sum(id), 0) AS s FROM assets").fetchone()
            return f"{r['n']}:{r['t']}:{r['s']}"
