"""Parse Suricata EVE JSON output."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator


@dataclass(frozen=True)
class Alert:
    timestamp: str
    sid: int
    msg: str
    severity: int
    src_ip: str
    dest_ip: str
    proto: str
    category: str


def parse_lines(lines: Iterable[str]) -> Iterator[Alert]:
    """Yield alerts from EVE JSON lines. Non-alert events and malformed lines are skipped."""
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict) or ev.get("event_type") != "alert":
            continue
        a = ev.get("alert") or {}
        if "signature_id" not in a:
            continue
        yield Alert(
            timestamp=ev.get("timestamp", ""),
            sid=int(a["signature_id"]),
            msg=a.get("signature", ""),
            severity=int(a.get("severity", 3)),
            src_ip=ev.get("src_ip", ""),
            dest_ip=ev.get("dest_ip", ""),
            proto=ev.get("proto", ""),
            category=a.get("category", ""),
        )


def parse_file(path: Path) -> list[Alert]:
    if not path.exists():
        return []
    with path.open(encoding="utf-8", errors="replace") as fh:
        return list(parse_lines(fh))


def sid_set(alerts: Iterable[Alert]) -> set[int]:
    return {a.sid for a in alerts}
