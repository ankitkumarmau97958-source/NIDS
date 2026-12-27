"""Prometheus text exposition (format 0.0.4) for the services' JSON stats, without a client library.

Every numeric leaf of a stats snapshot becomes one sample:
    {"consumed": 5, "inserted": {"alerts": 3}}  ->  nids_ingestor_consumed 5
                                                    nids_ingestor_inserted{key="alerts"} 3
Strings and booleans are skipped (booleans become 0/1). Keys are sanitised to the metric-name charset.
"""
from __future__ import annotations

import math
import re

_NAME_BAD = re.compile(r"[^a-zA-Z0-9_]")


def metric_name(*parts: str) -> str:
    name = "_".join(_NAME_BAD.sub("_", p).strip("_") for p in parts if p)
    return name if not name[:1].isdigit() else "_" + name


def escape_label(v) -> str:
    return str(v).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _labels(labels: dict) -> str:
    if not labels:
        return ""
    return "{" + ",".join(f'{metric_name(k)}="{escape_label(v)}"' for k, v in sorted(labels.items())) + "}"


def _num(v) -> float | None:
    if isinstance(v, bool):
        return float(v)
    if isinstance(v, (int, float)) and not (isinstance(v, float) and math.isnan(v)):
        return float(v)
    return None


def _fmt(v: float) -> str:
    if math.isinf(v):
        return "+Inf" if v > 0 else "-Inf"
    return str(int(v)) if v.is_integer() and abs(v) < 2**53 else repr(v)


def samples(prefix: str, stats: dict, labels: dict | None = None) -> list[tuple[str, dict, float]]:
    out = []
    for key, v in stats.items():
        name = metric_name(prefix, key)
        n = _num(v)
        if n is not None:
            out.append((name, dict(labels or {}), n))
        elif isinstance(v, dict):
            for sub, sv in v.items():
                sn = _num(sv)
                if sn is not None:
                    out.append((name, {**(labels or {}), "key": sub}, sn))
    return out


def render(prefix: str, stats: dict, labels: dict | None = None, extra: list | None = None) -> str:
    """Exposition text. extra: more (name, labels, value) samples (e.g. per-sensor gauges)."""
    lines, typed = [], set()
    allv = samples(prefix, stats, labels) + list(extra or [])
    for name, lab, value in sorted(allv, key=lambda s: s[0]):        # one contiguous family per name
        if name not in typed:
            lines.append(f"# TYPE {name} gauge")
            typed.add(name)
        lines.append(f"{name}{_labels(lab)} {_fmt(float(value))}")
    return "\n".join(lines) + "\n"


CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
