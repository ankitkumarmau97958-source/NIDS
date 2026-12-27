"""Minimal ClickHouse HTTP client (stdlib only).

User-supplied values must always be passed as query *parameters* ({name:Type} placeholders),
never formatted into SQL text. ClickHouse binds them server-side.
"""
from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Mapping


def _escape_param(value: Any) -> str:
    """ClickHouse parses HTTP parameter values in 'escaped' text format."""
    s = value if isinstance(value, str) else str(value)
    return (s.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n")
             .replace("\r", "\\r"))


class ClickHouseError(RuntimeError):
    pass


class ClickHouse:
    def __init__(self, url: str | None = None, user: str | None = None,
                 password: str | None = None, timeout: float = 10.0, database: str = "nids"):
        self.url = url or os.environ.get("NIDS_CH_URL", "http://127.0.0.1:18123")
        user = user or os.environ.get("NIDS_CH_USER", "nids")
        password = password or os.environ.get("NIDS_CH_PASSWORD", "nids")
        self._auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.timeout = timeout
        self.database = database

    def insert_rows(self, table: str, rows: list[dict], dedup_token: str | None = None) -> None:
        """INSERT ... FORMAT JSONEachRow. With dedup_token, re-sending the same batch is a no-op
        (table needs non_replicated_deduplication_window > 0)."""
        if not rows:
            return
        settings = {"date_time_input_format": "best_effort"}
        if dedup_token:
            settings.update(insert_deduplicate=1, insert_deduplication_token=dedup_token)
        body = "\n".join(json.dumps(r, separators=(",", ":")) for r in rows)
        self._post(f"INSERT INTO {self.database}.{table} FORMAT JSONEachRow\n{body}", settings=settings)

    def _post(self, sql: str, params: Mapping[str, Any] | None = None,
              settings: Mapping[str, Any] | None = None) -> str:
        qs = {"database": self.database, **{k: str(v) for k, v in (settings or {}).items()}}
        for k, v in (params or {}).items():
            qs[f"param_{k}"] = _escape_param(v)
        req = urllib.request.Request(self.url + "/?" + urllib.parse.urlencode(qs),
                                     data=sql.encode(), method="POST",
                                     headers={"Authorization": self._auth})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.read().decode()
        except urllib.error.HTTPError as e:
            raise ClickHouseError(e.read().decode(errors="replace")[:500]) from e

    def ping(self) -> bool:
        try:
            return self._post("SELECT 1").strip() == "1"
        except (urllib.error.URLError, OSError, ClickHouseError):
            return False

    def command(self, sql: str, params: Mapping[str, Any] | None = None) -> None:
        self._post(sql, params)

    def query(self, sql: str, params: Mapping[str, Any] | None = None) -> list[dict]:
        out = self._post(sql.rstrip().rstrip(";") + " FORMAT JSON", params)
        return json.loads(out)["data"]

    def scalar(self, sql: str, params: Mapping[str, Any] | None = None):
        rows = self.query(sql, params)
        return next(iter(rows[0].values())) if rows else None
