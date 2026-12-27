"""Normaliser: bus envelope (Suricata EVE alert / Zeek log) -> NIDS common event v1 (OCSF-aligned).

The common event is the contract for everything downstream of the bus (storage, correlation, TI, UI).
Schema: storage/schemas/nids-event.json. Golden fixtures: tests/contracts/.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from .normalize import InvalidEvent, _eve_ts, _int, _str, _zeek_ts

SCHEMA_VERSION = "1.7"      # 1.1: + query, http_request, tls, file, threat_intel; 1.2: + traffic, duration,
                            #      status_code, connection_info.flag_history, status; 1.3: + traffic.ip_bytes_*
                            #      and ml; 1.4: + anomaly (host-anomaly evidence on findings); 1.5: + ml.explanation,
                            #      anomaly.explanation (per-feature attributions); 1.6: + ml.input, anomaly.input (model inputs)
                            #      1.7: + ml.route (champion / canary), drift (model input drift findings)
                            #      (all additive)
PRODUCT = {"name": "nids", "vendor_name": "nids-lab"}
EVENT_NS = uuid.UUID("6f3a1d2e-5b4c-4e8f-9a7d-1c2b3e4f5a6b")

# OCSF classes used in v1: (class_uid, class_name, category_uid)
DETECTION_FINDING = (2004, "Detection Finding", 2)
NETWORK_ACTIVITY = (4001, "Network Activity", 4)
HTTP_ACTIVITY = (4002, "HTTP Activity", 4)
DNS_ACTIVITY = (4003, "DNS Activity", 4)
SSH_ACTIVITY = (4007, "SSH Activity", 4)

ZEEK_CLASS = {
    "conn": NETWORK_ACTIVITY, "ssl": NETWORK_ACTIVITY, "weird": NETWORK_ACTIVITY, "files": NETWORK_ACTIVITY,
    "http": HTTP_ACTIVITY, "dns": DNS_ACTIVITY, "ssh": SSH_ACTIVITY, "notice": DETECTION_FINDING,
}
SEVERITY_NAMES = ["Unknown", "Informational", "Low", "Medium", "High", "Critical", "Fatal"]
TCP_ONLY_LOGS = {"http", "ssl", "ssh"}     # Zeek omits `proto` on these
HTTP_ACTIVITY_IDS = {"CONNECT": 1, "DELETE": 2, "GET": 3, "HEAD": 4, "OPTIONS": 5, "POST": 6, "PUT": 7, "TRACE": 8}


def event_uid(topic: str, partition: int, offset: int) -> str:
    """Deterministic id: the same bus message always yields the same event id (replay-safe)."""
    return str(uuid.uuid5(EVENT_NS, f"{topic}:{partition}:{offset}"))


def suricata_severity_id(sev: int) -> int:
    """Suricata 1 (highest) .. 4 -> OCSF High(4) / Medium(3) / Low(2) / Informational(1)."""
    return {1: 4, 2: 3, 3: 2}.get(sev, 1)


def _ch_to_iso(ch_ts: str) -> tuple[int, str]:
    dt = datetime.strptime(ch_ts, "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1000), dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _conn(**fields) -> dict:
    """connection_info without empty optional values (protocol_name is always present)."""
    out = {"protocol_name": fields.pop("protocol_name")}
    out.update({k: v for k, v in fields.items() if v})
    return out


def _endpoint(ip, port) -> dict:
    ep = {"ip": _str(ip)}
    p = _int(port, -1)
    if 0 <= p <= 65535:
        ep["port"] = p
    return ep


def _base(cls, activity_id, severity_id, sensor_id, log_name, ref, ch_ts) -> dict:
    class_uid, class_name, category_uid = cls
    ms, iso = _ch_to_iso(ch_ts)
    return {
        "metadata": {"version": SCHEMA_VERSION, "uid": event_uid(*ref), "product": dict(PRODUCT),
                     "sensor_id": sensor_id, "log_name": log_name,
                     "original_ref": {"topic": ref[0], "partition": ref[1], "offset": ref[2]}},
        "time": ms, "time_dt": iso,
        "class_uid": class_uid, "class_name": class_name, "category_uid": category_uid,
        "activity_id": activity_id, "type_uid": class_uid * 100 + activity_id,
        "severity_id": severity_id, "severity": SEVERITY_NAMES[severity_id],
    }


# ------------------------------------------------------------------ application-layer observables (v1.1)
def _host(h: str) -> str:
    h = _str(h).strip().lower()
    if h.startswith("["):                         # [v6]:port
        return h[1:h.index("]")] if "]" in h else h
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


def _http(host, uri, method, ua, scheme="http") -> dict | None:
    host, uri = _host(host), _str(uri)
    if not host and not uri:
        return None
    if uri.startswith(("http://", "https://")):  # proxy-style absolute URI
        url_string = uri
    else:
        url_string = f"{scheme}://{host}{uri if uri.startswith('/') else '/' + uri}" if host else ""
    url = {k: v for k, v in (("hostname", host), ("path", uri), ("url_string", url_string)) if v}
    out = {"url": url}
    if method:
        out["http_method"] = _str(method).upper()
    if ua:
        out["user_agent"] = _str(ua)[:512]
    return out


def _hashes(e: dict) -> list:
    return [{"algorithm": alg, "value": _str(e[k]).lower()} for k, alg in (("sha256", "SHA-256"), ("md5", "MD5"))
            if e.get(k)]


def _app_from_zeek(log_type: str, e: dict) -> dict:
    out = {}
    if log_type == "dns" and e.get("query"):
        out["query"] = {k: v for k, v in (("hostname", _str(e["query"]).lower().rstrip(".")),
                                          ("type", _str(e.get("qtype_name")))) if v}
    elif log_type == "http":
        h = _http(e.get("host"), e.get("uri"), e.get("method"), e.get("user_agent"))
        if h:
            out["http_request"] = h
    elif log_type == "ssl" and e.get("server_name"):
        out["tls"] = {k: v for k, v in (("sni", _str(e["server_name"]).lower()), ("version", _str(e.get("version")))) if v}
    elif log_type == "files":
        f = {k: v for k, v in (("name", _str(e.get("filename"))), ("mime_type", _str(e.get("mime_type")))) if v}
        if _hashes(e):
            f["hashes"] = _hashes(e)
        if f:
            out["file"] = f
    return out


def _flow_from_zeek(log_type: str, e: dict) -> dict:
    """v1.2 flow observables: byte/packet counters, duration (ms), Zeek conn_state, SSH auth outcome."""
    out = {}
    if log_type == "conn":
        traffic = {k: _int(e.get(f), -1) for k, f in (("bytes_out", "orig_bytes"), ("bytes_in", "resp_bytes"),
                                                       ("packets_out", "orig_pkts"), ("packets_in", "resp_pkts"),
                                                       ("ip_bytes_out", "orig_ip_bytes"),
                                                       ("ip_bytes_in", "resp_ip_bytes"))}
        traffic = {k: v for k, v in traffic.items() if v >= 0}
        if traffic:
            out["traffic"] = traffic
        if _str(e.get("conn_state")):
            out["status_code"] = _str(e["conn_state"])[:16]
    if log_type in ("conn", "ssh") and e.get("duration") is not None:
        try:
            d = float(e["duration"])
            if d >= 0:
                out["duration"] = int(round(d * 1000))
        except (TypeError, ValueError):
            pass
    if log_type == "ssh" and isinstance(e.get("auth_success"), bool):
        out["status_id"], out["status"] = (1, "Success") if e["auth_success"] else (2, "Failure")
    return out


def _app_from_eve(e: dict) -> dict:
    out = {}
    http = e.get("http")
    if isinstance(http, dict):
        h = _http(http.get("hostname"), http.get("url"), http.get("http_method"), http.get("http_user_agent"))
        if h:
            out["http_request"] = h
    tls = e.get("tls")
    if isinstance(tls, dict) and tls.get("sni"):
        out["tls"] = {k: v for k, v in (("sni", _str(tls["sni"]).lower()), ("version", _str(tls.get("version")))) if v}
    dns = e.get("dns")
    if isinstance(dns, dict):
        qs = dns.get("queries") or dns.get("query") or ([dns] if dns.get("rrname") else [])
        if isinstance(qs, list) and qs and isinstance(qs[0], dict) and qs[0].get("rrname"):
            out["query"] = {k: v for k, v in (("hostname", _str(qs[0]["rrname"]).lower().rstrip(".")),
                                              ("type", _str(qs[0].get("rrtype")))) if v}
    fi = e.get("fileinfo")
    if isinstance(fi, dict) and _hashes(fi):
        out["file"] = {"name": _str(fi.get("filename")), "hashes": _hashes(fi)} if fi.get("filename")             else {"hashes": _hashes(fi)}
    return out


def from_eve(sensor_id: str, e: dict, ref: tuple) -> dict:
    if e.get("event_type") != "alert":
        raise InvalidEvent("eve event is not an alert")
    a = e.get("alert")
    if not isinstance(a, dict) or "signature_id" not in a:
        raise InvalidEvent("eve alert has no alert.signature_id")
    sid, gid, rev = _int(a.get("signature_id")), _int(a.get("gid"), 1), _int(a.get("rev"))
    ev = _base(DETECTION_FINDING, 1, suricata_severity_id(_int(a.get("severity"), 3)),
               sensor_id, "suricata.alert", ref, _eve_ts(e.get("timestamp")))
    ev["src_endpoint"] = _endpoint(e.get("src_ip"), e.get("src_port"))
    ev["dst_endpoint"] = _endpoint(e.get("dest_ip"), e.get("dest_port"))
    ev["connection_info"] = _conn(protocol_name=_str(e.get("proto")).lower(), app_proto=_str(e.get("app_proto")),
                                  community_uid=_str(e.get("community_id")))
    ev["finding_info"] = {
        "uid": f"{gid}:{sid}:{rev}", "title": _str(a.get("signature")),
        "types": [_str(a.get("category"))] if a.get("category") else [],
        "analytic": {"uid": str(sid), "name": _str(a.get("signature")), "type": "Rule", "version": str(rev)},
    }
    ev.update(_app_from_eve(e))
    return ev


def from_zeek(sensor_id: str, log_type: str, e: dict, ref: tuple) -> dict:
    log_type = log_type or "unknown"
    cls = ZEEK_CLASS.get(log_type, NETWORK_ACTIVITY)
    if cls is DETECTION_FINDING:
        activity, sev = 1, 3
    elif cls is HTTP_ACTIVITY:
        activity, sev = HTTP_ACTIVITY_IDS.get(_str(e.get("method")).upper(), 99), 1
    else:
        activity, sev = 6, 1                       # Traffic
    ev = _base(cls, activity, sev, sensor_id, f"zeek.{log_type}", ref, _zeek_ts(e.get("ts")))
    ev["src_endpoint"] = _endpoint(e.get("id.orig_h"), e.get("id.orig_p"))
    ev["dst_endpoint"] = _endpoint(e.get("id.resp_h"), e.get("id.resp_p"))
    proto = _str(e.get("proto")).lower() or ("tcp" if log_type in TCP_ONLY_LOGS else "")
    ev["connection_info"] = _conn(protocol_name=proto, app_proto=_str(e.get("service")),
                                  community_uid=_str(e.get("community_id")), uid=_str(e.get("uid")),
                                  flag_history=_str(e.get("history"))[:64] if log_type == "conn" else "")
    if cls is DETECTION_FINDING:
        note = _str(e.get("note")) or "zeek.notice"
        ev["finding_info"] = {"uid": note, "title": _str(e.get("msg")) or note, "types": ["zeek-notice"],
                              "analytic": {"uid": note, "name": note, "type": "Behavioral"}}
    ev.update(_app_from_zeek(log_type, e))
    ev.update(_flow_from_zeek(log_type, e))
    return ev


def normalize(env: dict, ref: tuple) -> dict:
    """Envelope v1 + its bus coordinates (topic, partition, offset) -> common event (not yet enriched)."""
    if env.get("v") != 1:
        raise InvalidEvent(f"unsupported envelope version {env.get('v')!r}")
    sensor = _str(env.get("sensor_id")) or "unknown"
    event = env.get("event")
    if not isinstance(event, dict):
        raise InvalidEvent("envelope.event is not an object")
    if env.get("type") == "eve":
        return from_eve(sensor, event, ref)
    if env.get("type") == "zeek":
        return from_zeek(sensor, _str(env.get("log_type")), event, ref)
    raise InvalidEvent(f"unknown envelope type {env.get('type')!r}")


# ------------------------------------------------------------------ ClickHouse row (nids.events)
def _ep_cols(prefix: str, ep: dict) -> dict:
    return {
        f"{prefix}_ip": ep.get("ip", ""), f"{prefix}_port": int(ep.get("port", 0)),
        f"{prefix}_zone": ep.get("zone", "unknown"), f"{prefix}_hostname": ep.get("hostname", ""),
        f"{prefix}_owner": (ep.get("owner") or {}).get("name", ""),
        f"{prefix}_criticality": ep.get("criticality", ""),
        f"{prefix}_country": (ep.get("location") or {}).get("country", ""),
        f"{prefix}_asn": int((ep.get("autonomous_system") or {}).get("number", 0)),
        f"{prefix}_as_org": (ep.get("autonomous_system") or {}).get("name", ""),
    }


def event_row(ev: dict) -> dict:
    md, ci, fi = ev["metadata"], ev["connection_info"], ev.get("finding_info") or {}
    analytic = fi.get("analytic") or {}
    rule_uid = analytic.get("uid", "")
    return {
        "ts": ev["time_dt"].replace("T", " ").rstrip("Z"),
        "event_id": md["uid"], "sensor_id": md["sensor_id"], "log_name": md["log_name"],
        "class_uid": ev["class_uid"], "class_name": ev["class_name"], "type_uid": ev["type_uid"],
        "severity_id": ev["severity_id"],
        "community_id": ci.get("community_uid", ""), "flow_uid": ci.get("uid", ""),
        "proto": ci.get("protocol_name", ""), "app_proto": ci.get("app_proto", ""),
        **_ep_cols("src", ev["src_endpoint"]), **_ep_cols("dst", ev["dst_endpoint"]),
        "rule_uid": rule_uid, "rule_name": analytic.get("name", ""),
        "orig_topic": md["original_ref"]["topic"], "orig_partition": md["original_ref"]["partition"],
        "orig_offset": md["original_ref"]["offset"],
        "doc": json.dumps(ev, separators=(",", ":"), sort_keys=True),
    }


# ------------------------------------------------------------------ Detection Finding -> nids.alerts row
OCSF_TO_SURICATA_SEVERITY = {6: 1, 5: 1, 4: 1, 3: 2, 2: 3}


def finding_alert_row(ev: dict) -> dict:
    """A Detection Finding from another engine (e.g. TI) as an alerts row, so the console, stats and
    notifications treat it like any other alert. raw = the full finding."""
    fi, ci = ev["finding_info"], ev["connection_info"]
    analytic = fi.get("analytic") or {}
    try:
        sid = int(analytic.get("uid", 0))
    except (TypeError, ValueError):
        raise InvalidEvent("finding analytic.uid must be numeric for the alerts table")
    src, dst = ev["src_endpoint"], ev["dst_endpoint"]
    return {
        "ts": ev["time_dt"].replace("T", " ").rstrip("Z"),
        "sensor_id": ev["metadata"]["sensor_id"],
        "flow_id": 0,
        "community_id": ci.get("community_uid", ""),
        "src_ip": src.get("ip", ""), "src_port": int(src.get("port", 0)),
        "dest_ip": dst.get("ip", ""), "dest_port": int(dst.get("port", 0)),
        "proto": ci.get("protocol_name", "").upper(), "app_proto": ci.get("app_proto", ""),
        "gid": 1, "sid": sid, "rev": _int(analytic.get("version"), 1),
        "signature": fi.get("title", "")[:250],
        "category": (fi.get("types") or ["Detection"])[0],
        "severity": OCSF_TO_SURICATA_SEVERITY.get(int(ev["severity_id"]), 3),
        "action": "allowed",
        "raw": json.dumps(ev, separators=(",", ":")),
    }
