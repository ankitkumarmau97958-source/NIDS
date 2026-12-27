"""Apply ClickHouse schema files (storage/clickhouse-init/*.sql) in order. Idempotent."""
from __future__ import annotations

import re
from pathlib import Path

from .clickhouse import ClickHouse

SCHEMA_DIR = Path(__file__).resolve().parents[1] / "storage" / "clickhouse-init"


def statements(sql: str) -> list[str]:
    sql = re.sub(r"--[^\n]*", "", sql)
    return [s.strip() for s in sql.split(";") if s.strip()]


def migrate(ch: ClickHouse, schema_dir: Path = SCHEMA_DIR) -> int:
    n = 0
    for f in sorted(schema_dir.glob("*.sql")):
        for stmt in statements(f.read_text(encoding="utf-8")):
            ch.command(stmt)
            n += 1
    return n
