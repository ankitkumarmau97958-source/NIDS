"""Minimal schema-registry client (Confluent API, served by Redpanda)."""
from __future__ import annotations

import json
import urllib.error
import urllib.request

CT = {"Content-Type": "application/vnd.schemaregistry.v1+json"}


class IncompatibleSchema(RuntimeError):
    """The registry refused a schema because it breaks the subject's compatibility rule."""


def _call(url: str, body: dict | None = None, method: str = "GET") -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=CT)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as ex:
        detail = ex.read().decode(errors="replace")
        if ex.code == 409:
            raise IncompatibleSchema(detail) from None
        raise RuntimeError(f"registry {method} {url}: HTTP {ex.code} {detail[:300]}") from None


def set_compatibility(registry: str, subject: str, level: str = "BACKWARD") -> None:
    _call(f"{registry}/config/{subject}", {"compatibility": level}, "PUT")


def register_schema(registry: str, subject: str, schema: dict) -> int:
    return _call(f"{registry}/subjects/{subject}/versions",
                 {"schemaType": "JSON", "schema": json.dumps(schema)}, "POST")["id"]


def check_compatible(registry: str, subject: str, schema: dict) -> bool:
    r = _call(f"{registry}/compatibility/subjects/{subject}/versions/latest",
              {"schemaType": "JSON", "schema": json.dumps(schema)}, "POST")
    return bool(r.get("is_compatible"))


def fetch_latest_schema(registry: str, subject: str) -> dict:
    return json.loads(_call(f"{registry}/subjects/{subject}/versions/latest")["schema"])
