"""Flow feature extractor (v2.0): one numeric feature vector per connection, from a common event v1.2
(Zeek conn -> Network Activity with traffic / duration / status_code / flag_history).

Pure and deterministic. The behaviour engine uses these features; the v2.1 classifier scores the same
vector, so the extractor is the single definition of what a "flow feature" is.
"""
from __future__ import annotations

import math

# Zeek conn_state groups
FAILED_STATES = frozenset({"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR"})
ESTABLISHED_STATES = frozenset({"SF", "S1", "S2", "S3", "RSTO", "RSTR"})
CONN_STATES = ("S0", "S1", "SF", "REJ", "S2", "S3", "RSTO", "RSTR", "RSTOS0", "RSTRH", "SH", "SHR", "OTH")
HISTORY_FLAGS = "ShADadFfRrTtWw"      # Zeek history letters (upper = originator, lower = responder)

AUTH_PORTS = frozenset({21, 22, 23, 25, 110, 143, 389, 445, 465, 587, 636, 993, 995, 1433, 3306, 3389, 5432,
                        5900, 5985, 5986})
ADMIN_PORTS = frozenset({22, 23, 135, 139, 445, 3389, 5900, 5985, 5986})
WELL_KNOWN_WEB = frozenset({80, 443, 8080, 8443})
# application protocol as detected by the sensor (Zeek `service`); one-hot, unknown -> svc_none / svc_other
SERVICES = ("http", "ssl", "dns", "ssh", "ftp", "ftp-data", "smtp", "pop3", "dhcp", "snmp", "irc", "radius")

FEATURE_NAMES: tuple[str, ...] = (
    "duration_s", "bytes_out", "bytes_in", "bytes_total", "packets_out", "packets_in", "packets_total",
    "bytes_ratio_out", "packets_ratio_out", "mean_pkt_size_out", "mean_pkt_size_in",
    "bytes_per_s", "packets_per_s", "log_bytes_out", "log_bytes_in",
    "ip_bytes_out", "ip_bytes_in", "ip_bytes_ratio_out", "mean_ip_pkt_out", "mean_ip_pkt_in", "ip_bytes_per_s",
    "log_ip_bytes_out", "log_ip_bytes_in", "log_duration",
    "proto_tcp", "proto_udp", "proto_icmp", "proto_other",
    *(f"svc_{x}" for x in SERVICES), "svc_other", "svc_none",
    "dst_port", "src_port", "dst_port_wellknown", "dst_port_ephemeral", "dst_port_auth", "dst_port_admin",
    "dst_port_web",
    "src_internal", "dst_internal", "internal_to_external", "external_to_internal",
    "failed", "established",
    *(f"state_{s}" for s in CONN_STATES),
    *(f"hist_{c}" for c in HISTORY_FLAGS),
    "history_len",
)


def _num(d: dict, k: str) -> float:
    try:
        return max(float(d.get(k, 0) or 0), 0.0)
    except (TypeError, ValueError):
        return 0.0


def features(ev: dict) -> dict[str, float]:
    """Feature vector (dict in FEATURE_NAMES order) for one flow event. Missing fields count as 0."""
    tr = ev.get("traffic") or {}
    ci = ev.get("connection_info") or {}
    src, dst = ev.get("src_endpoint") or {}, ev.get("dst_endpoint") or {}
    bo, bi, po, pi = (_num(tr, k) for k in ("bytes_out", "bytes_in", "packets_out", "packets_in"))
    ibo, ibi = _num(tr, "ip_bytes_out"), _num(tr, "ip_bytes_in")
    dur = _num(ev, "duration") / 1000.0
    proto = str(ci.get("protocol_name", "")).lower()
    dport, sport = int(dst.get("port", 0) or 0), int(src.get("port", 0) or 0)
    state = str(ev.get("status_code", ""))
    hist = str(ci.get("flag_history", ""))
    s_int, d_int = src.get("zone") == "internal", dst.get("zone") == "internal"
    f = {
        "duration_s": dur, "bytes_out": bo, "bytes_in": bi, "bytes_total": bo + bi,
        "packets_out": po, "packets_in": pi, "packets_total": po + pi,
        "bytes_ratio_out": bo / (bo + bi) if bo + bi else 0.0,
        "packets_ratio_out": po / (po + pi) if po + pi else 0.0,
        "mean_pkt_size_out": bo / po if po else 0.0, "mean_pkt_size_in": bi / pi if pi else 0.0,
        "bytes_per_s": (bo + bi) / dur if dur > 0 else 0.0,
        "packets_per_s": (po + pi) / dur if dur > 0 else 0.0,
        "log_bytes_out": math.log1p(bo), "log_bytes_in": math.log1p(bi),
        "ip_bytes_out": ibo, "ip_bytes_in": ibi,
        "ip_bytes_ratio_out": ibo / (ibo + ibi) if ibo + ibi else 0.0,
        "mean_ip_pkt_out": ibo / po if po else 0.0, "mean_ip_pkt_in": ibi / pi if pi else 0.0,
        "ip_bytes_per_s": (ibo + ibi) / dur if dur > 0 else 0.0,
        "log_ip_bytes_out": math.log1p(ibo), "log_ip_bytes_in": math.log1p(ibi), "log_duration": math.log1p(dur),
        "proto_tcp": float(proto == "tcp"), "proto_udp": float(proto == "udp"),
        "proto_icmp": float(proto.startswith("icmp")),
        "proto_other": float(bool(proto) and proto not in ("tcp", "udp") and not proto.startswith("icmp")),
        "dst_port": float(dport), "src_port": float(sport),
        "dst_port_wellknown": float(0 < dport < 1024), "dst_port_ephemeral": float(dport >= 49152),
        "dst_port_auth": float(dport in AUTH_PORTS), "dst_port_admin": float(dport in ADMIN_PORTS),
        "dst_port_web": float(dport in WELL_KNOWN_WEB),
        "src_internal": float(s_int), "dst_internal": float(d_int),
        "internal_to_external": float(s_int and dst.get("zone") == "external"),
        "external_to_internal": float(src.get("zone") == "external" and d_int),
        "failed": float(state in FAILED_STATES), "established": float(state in ESTABLISHED_STATES),
    }
    svcs = {x.strip().lower() for x in str(ci.get("app_proto", "")).split(",") if x.strip() and x.strip() != "-"}
    for x in SERVICES:
        f[f"svc_{x}"] = float(x in svcs)
    f["svc_other"] = float(bool(svcs - set(SERVICES)))
    f["svc_none"] = float(not svcs)
    for s in CONN_STATES:
        f[f"state_{s}"] = float(state == s)
    for c in HISTORY_FLAGS:
        f[f"hist_{c}"] = float(c in hist)
    f["history_len"] = float(len(hist))
    return {k: f[k] for k in FEATURE_NAMES}


def vector(ev: dict) -> list[float]:
    f = features(ev)
    return [f[k] for k in FEATURE_NAMES]


def is_flow(ev: dict) -> bool:
    return ev.get("class_uid") == 4001 and (ev.get("metadata") or {}).get("log_name") == "zeek.conn"


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum(c / n * math.log2(c / n) for c in counts.values())
