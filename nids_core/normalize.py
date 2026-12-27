"""Normalise sensor events (Suricata EVE alerts, Zeek JSON logs) into ClickHouse rows.

Input is the bus envelope produced by the sensor shipper:
    {"v": 1, "sensor_id": "...", "type": "eve" | "zeek", "log_type": "...", "event": {...}}
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

ENVELOPE_VERSION = 1


class InvalidEvent(ValueError):
    """Event cannot be stored; it goes to the dead-letter queue with this reason."""


def _int(v, default=0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _str(v) -> str:
    return "" if v is None else str(v)


def _zeek_ts(v) -> str:
    try:
        f = float(v)
    except (TypeError, ValueError):
        raise InvalidEvent("zeek event has no numeric ts")
    if f <= 0:
        raise InvalidEvent("zeek event ts must be positive")
    return datetime.fromtimestamp(f, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")


def _eve_ts(v) -> str:
    if not isinstance(v, str) or len(v) < 19:
        raise InvalidEvent("eve event has no timestamp")
    try:
        dt = datetime.strptime(v, "%Y-%m-%dT%H:%M:%S.%f%z")
    except ValueError:
        try:
            dt = datetime.fromisoformat(v)
        except ValueError:
            raise InvalidEvent(f"bad eve timestamp {v!r}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")


def alert_row(sensor_id: str, e: dict) -> dict:
    if e.get("event_type") != "alert":
        raise InvalidEvent("eve event is not an alert")
    a = e.get("alert")
    if not isinstance(a, dict) or "signature_id" not in a:
        raise InvalidEvent("eve alert has no alert.signature_id")
    return {
        "ts": _eve_ts(e.get("timestamp")),
        "sensor_id": sensor_id,
        "flow_id": _int(e.get("flow_id")),
        "community_id": _str(e.get("community_id")),
        "src_ip": _str(e.get("src_ip")),
        "src_port": _int(e.get("src_port")),
        "dest_ip": _str(e.get("dest_ip")),
        "dest_port": _int(e.get("dest_port")),
        "proto": _str(e.get("proto")),
        "app_proto": _str(e.get("app_proto")),
        "gid": _int(a.get("gid"), 1),
        "sid": _int(a.get("signature_id")),
        "rev": _int(a.get("rev")),
        "signature": _str(a.get("signature")),
        "category": _str(a.get("category")),
        "severity": _int(a.get("severity"), 3),
        "action": _str(a.get("action")),
        "raw": json.dumps(e, separators=(",", ":")),
    }


def zeek_row(sensor_id: str, log_type: str, e: dict) -> dict:
    return {
        "ts": _zeek_ts(e.get("ts")),
        "sensor_id": sensor_id,
        "log_type": log_type or "unknown",
        "uid": _str(e.get("uid")),
        "src_ip": _str(e.get("id.orig_h")),
        "src_port": _int(e.get("id.orig_p")),
        "dest_ip": _str(e.get("id.resp_h")),
        "dest_port": _int(e.get("id.resp_p")),
        "raw": json.dumps(e, separators=(",", ":")),
    }


def parse_envelope(value: bytes) -> dict:
    try:
        env = json.loads(value)
    except (ValueError, UnicodeDecodeError) as ex:
        raise InvalidEvent(f"not JSON: {ex}")
    if not isinstance(env, dict):
        raise InvalidEvent("envelope is not an object")
    return env


def to_row(env: dict) -> tuple[str, dict]:
    """Return (table, row) for a schema-valid envelope."""
    if env.get("v") != ENVELOPE_VERSION:
        raise InvalidEvent(f"unsupported envelope version {env.get('v')!r}")
    sensor = _str(env.get("sensor_id")) or "unknown"
    event = env.get("event")
    if not isinstance(event, dict):
        raise InvalidEvent("envelope.event is not an object")
    if env.get("type") == "eve":
        return "alerts", alert_row(sensor, event)
    if env.get("type") == "zeek":
        return "zeek", zeek_row(sensor, _str(env.get("log_type")), event)
    raise InvalidEvent(f"unknown envelope type {env.get('type')!r}")
