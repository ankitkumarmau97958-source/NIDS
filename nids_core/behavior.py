"""Behaviour engine (v2.0): stateful detectors over enriched flow / DNS / SSH events -> Detection Findings.

Six detectors: port/host scan, brute force, DNS tunnelling, beaconing, exfiltration, lateral movement.
Each one keeps a sliding event-time window per entity key (for example a source IP, or src > dst:port).

Replay safety:
* Window entries are keyed by a deterministic id (the Zeek flow uid or the event uid), so seeing an
  event twice never counts it twice.
* Batches are transactional: the first time a batch touches a window, the window is snapshotted, and
  cooldowns (one finding per detector and key per `cooldown`) are staged. commit() makes both
  permanent; abort() restores the snapshots and drops the staged cooldowns. A Kafka transaction that
  aborts and re-reads its batch therefore produces bit-identical findings, published exactly once.
* Finding ids are uuid5(detector, key, triggering event uid): deterministic.
Pure Python, no Kafka dependency: unit tests drive it with synthetic events.
"""
from __future__ import annotations

import ipaddress
import statistics
import uuid
from dataclasses import dataclass, field

from .flowfeatures import ADMIN_PORTS, AUTH_PORTS, ESTABLISHED_STATES, FAILED_STATES, shannon_entropy
from .ocsf import SCHEMA_VERSION, SEVERITY_NAMES

BEHAVIOR_NS = uuid.UUID("0b7e4c1a-2f3d-4a5b-8c6d-7e8f9a0b1c2d")
TWO_LEVEL_SUFFIXES = frozenset({"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.in",
                                "co.jp", "co.nz", "com.br", "com.cn", "co.za", "com.mx", "com.tr"})


@dataclass
class Params:
    scan_window: int = 60
    scan_ports: int = 20              # distinct failed ports on one host ...
    scan_hosts: int = 20              # ... or distinct hosts (sweep)
    brute_window: int = 60
    brute_attempts: int = 10
    brute_max_duration_ms: int = 30_000
    dns_window: int = 300
    dns_queries: int = 5
    dns_label_len: int = 24
    dns_entropy: float = 3.5
    dns_sub_len: int = 60
    beacon_window: int = 3600
    beacon_min_conns: int = 6
    beacon_max_cv: float = 0.15
    beacon_min_interval_ms: int = 1000
    exfil_window: int = 900
    exfil_bytes: int = 5_000_000
    exfil_ratio: float = 10.0
    lateral_window: int = 600
    lateral_hosts: int = 5
    cooldown: int = 600
    max_keys: int = 100_000           # per detector (oldest-idle keys evicted first)
    max_entries: int = 2_000          # per key

    @classmethod
    def from_env(cls, env: dict) -> "Params":
        p = cls()
        for k, v in vars(cls()).items():
            raw = env.get(f"NIDS_BEHAVIOR_{k.upper()}")
            if raw not in (None, ""):
                setattr(p, k, type(v)(float(raw)) if isinstance(v, int) else type(v)(raw))
        return p


@dataclass(frozen=True)
class Detector:
    name: str
    sid: int
    title: str
    technique: str
    tactic: str
    severity_id: int


DETECTORS = {
    "scan": Detector("scan", 4000001, "NIDS BEHAVIOR network scan", "T1046", "Reconnaissance", 3),
    "bruteforce": Detector("bruteforce", 4000002, "NIDS BEHAVIOR brute force", "T1110", "Credential Access", 4),
    "dns_tunnel": Detector("dns_tunnel", 4000003, "NIDS BEHAVIOR DNS tunnelling", "T1071.004",
                           "Command and Control", 4),
    "beacon": Detector("beacon", 4000004, "NIDS BEHAVIOR beaconing", "T1071", "Command and Control", 4),
    "exfil": Detector("exfil", 4000005, "NIDS BEHAVIOR data exfiltration", "T1048", "Exfiltration", 4),
    "lateral": Detector("lateral", 4000006, "NIDS BEHAVIOR lateral movement", "T1021", "Lateral Movement", 4),
}
BEHAVIOR_SIDS = {d.sid for d in DETECTORS.values()}


# ------------------------------------------------------------------ helpers
def base_domain(host: str) -> str:
    labels = host.lower().rstrip(".").split(".")
    n = 3 if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LEVEL_SUFFIXES else 2
    return ".".join(labels[-n:])


def dns_suspicion(host: str, p: Params) -> dict | None:
    """Features of a query name that looks like encoded data, else None."""
    host = host.lower().rstrip(".")
    base = base_domain(host)
    sub = host[: -len(base)].rstrip(".") if host != base else ""
    if not sub:
        return None
    longest = max(sub.split("."), key=len)
    ent = shannon_entropy(longest)
    if (len(longest) >= p.dns_label_len and ent >= p.dns_entropy) or len(sub) >= p.dns_sub_len:
        return {"sub_len": len(sub), "label_len": len(longest), "entropy": round(ent, 3)}
    return None


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


class Window:
    """Entries uid -> (time_ms, value) within `span_ms` of the newest entry; at most `cap` entries."""
    __slots__ = ("items", "latest", "oldest")

    def __init__(self):
        self.items: dict[str, tuple[int, object]] = {}
        self.latest = 0
        self.oldest = 0

    def add(self, uid: str, t: int, value, span_ms: int, cap: int) -> None:
        if uid not in self.items:
            self.items[uid] = (t, value)
            self.oldest = t if len(self.items) == 1 else min(self.oldest, t)
        self.latest = max(self.latest, t)
        lo = self.latest - span_ms
        if self.oldest < lo or len(self.items) > cap:
            kept = sorted(((u, tv) for u, tv in self.items.items() if tv[0] >= lo), key=lambda x: x[1][0])[-cap:]
            self.items = dict(kept)
            self.oldest = kept[0][1][0] if kept else 0

    def values(self):
        return [v for _, v in self.items.values()]

    def copy(self) -> "Window":
        w = Window()
        w.items, w.latest, w.oldest = dict(self.items), self.latest, self.oldest
        return w

    def times(self):
        return sorted(t for t, _ in self.items.values())


# ------------------------------------------------------------------ detectors: extract -> (key, uid, value)
def _ep(ev, side):
    return ev.get(f"{side}_endpoint") or {}


def _log(ev) -> str:
    return (ev.get("metadata") or {}).get("log_name", "")


def _flow_uid(ev) -> str:
    return (ev.get("connection_info") or {}).get("uid") or ev["metadata"]["uid"]


def x_scan(ev, p):
    if _log(ev) != "zeek.conn" or ev.get("status_code") not in FAILED_STATES:
        return None
    s, d = _ep(ev, "src"), _ep(ev, "dst")
    return s.get("ip", ""), _flow_uid(ev), (d.get("ip", ""), d.get("port", 0))


def e_scan(w: Window, p: Params):
    per_host: dict[str, set] = {}
    for host, port in w.values():
        per_host.setdefault(host, set()).add(port)
    ports = max((len(v) for v in per_host.values()), default=0)
    if ports >= p.scan_ports or len(per_host) >= p.scan_hosts:
        return {"distinct_hosts": len(per_host), "max_ports_per_host": ports, "failed_attempts": len(w.items),
                "kind": "port scan" if ports >= p.scan_ports else "host sweep"}
    return None


def x_brute(ev, p):
    log = _log(ev)
    d = _ep(ev, "dst")
    port = int(d.get("port", 0) or 0)
    if log == "zeek.ssh":
        if ev.get("status_id") != 2:
            return None
    elif log == "zeek.conn":
        if port not in AUTH_PORTS or ev.get("status_code") in FAILED_STATES:
            return None
        if int(ev.get("duration", 0) or 0) > p.brute_max_duration_ms:
            return None
        if int((ev.get("traffic") or {}).get("bytes_in", 0) or 0) <= 0:
            return None                      # the service must have answered
    else:
        return None
    return f"{_ep(ev, 'src').get('ip', '')}>{d.get('ip', '')}:{port}", _flow_uid(ev), 1


def e_brute(w: Window, p: Params):
    n = len(w.items)
    return {"attempts": n} if n >= p.brute_attempts else None


def x_dns(ev, p):
    q = (ev.get("query") or {}).get("hostname", "")
    if _log(ev) != "zeek.dns" or not q or _is_ip(q):
        return None
    sus = dns_suspicion(q, p)
    if not sus:
        return None
    return f"{_ep(ev, 'src').get('ip', '')}>{base_domain(q)}", ev["metadata"]["uid"], {"q": q, **sus}


def e_dns(w: Window, p: Params):
    vals = w.values()
    if len(vals) < p.dns_queries:
        return None
    return {"suspicious_queries": len(vals), "distinct_names": len({v["q"] for v in vals}),
            "max_label_len": max(v["label_len"] for v in vals),
            "mean_entropy": round(statistics.fmean(v["entropy"] for v in vals), 3)}


def x_beacon(ev, p):
    if _log(ev) != "zeek.conn" or _ep(ev, "dst").get("zone") != "external":
        return None
    s, d = _ep(ev, "src"), _ep(ev, "dst")
    return f"{s.get('ip', '')}>{d.get('ip', '')}:{d.get('port', 0)}", _flow_uid(ev), 1


def e_beacon(w: Window, p: Params):
    ts = w.times()
    if len(ts) < p.beacon_min_conns:
        return None
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    mean = statistics.fmean(gaps)
    if mean < p.beacon_min_interval_ms:
        return None
    cv = statistics.pstdev(gaps) / mean
    if cv >= p.beacon_max_cv:
        return None
    return {"connections": len(ts), "mean_interval_s": round(mean / 1000, 3), "interval_cv": round(cv, 4)}


def x_exfil(ev, p):
    s, d = _ep(ev, "src"), _ep(ev, "dst")
    if _log(ev) != "zeek.conn" or s.get("zone") != "internal" or d.get("zone") != "external":
        return None
    tr = ev.get("traffic") or {}
    out, inn = int(tr.get("bytes_out", 0) or 0), int(tr.get("bytes_in", 0) or 0)
    if out <= 0:
        return None
    return f"{s.get('ip', '')}>{d.get('ip', '')}", _flow_uid(ev), (out, inn)


def e_exfil(w: Window, p: Params):
    out = sum(v[0] for v in w.values())
    inn = sum(v[1] for v in w.values())
    if out >= p.exfil_bytes and out >= p.exfil_ratio * max(inn, 1):
        return {"bytes_out": out, "bytes_in": inn, "flows": len(w.items), "ratio": round(out / max(inn, 1), 1)}
    return None


def x_lateral(ev, p):
    s, d = _ep(ev, "src"), _ep(ev, "dst")
    if (_log(ev) != "zeek.conn" or s.get("zone") != "internal" or d.get("zone") != "internal"
            or int(d.get("port", 0) or 0) not in ADMIN_PORTS or ev.get("status_code") not in ESTABLISHED_STATES):
        return None
    return s.get("ip", ""), _flow_uid(ev), (d.get("ip", ""), int(d.get("port", 0)))


def e_lateral(w: Window, p: Params):
    hosts = {h for h, _ in w.values()}
    if len(hosts) >= p.lateral_hosts:
        return {"distinct_hosts": len(hosts), "ports": sorted({port for _, port in w.values()})}
    return None


LOGIC = {   # detector -> (extract, evaluate, window attribute)
    "scan": (x_scan, e_scan, "scan_window"),
    "bruteforce": (x_brute, e_brute, "brute_window"),
    "dns_tunnel": (x_dns, e_dns, "dns_window"),
    "beacon": (x_beacon, e_beacon, "beacon_window"),
    "exfil": (x_exfil, e_exfil, "exfil_window"),
    "lateral": (x_lateral, e_lateral, "lateral_window"),
}


# ------------------------------------------------------------------ engine
@dataclass
class Engine:
    params: Params = field(default_factory=Params)
    enabled: tuple = tuple(DETECTORS)

    def __post_init__(self):
        self.state: dict[str, dict[str, Window]] = {d: {} for d in self.enabled}
        self.fired: dict[tuple, int] = {}       # (detector, key) -> event time of the last committed finding
        self.pending: dict[tuple, int] = {}     # staged by the current batch
        self.journal: dict[tuple, Window | None] = {}   # (detector, key) -> window before this batch
        self.counts = {d: 0 for d in self.enabled}

    # batch hooks (TxService)
    def commit(self) -> None:
        self.fired.update(self.pending)
        self.pending.clear()
        self.journal.clear()
        if len(self.fired) > self.params.max_keys * len(self.enabled):
            newest = max(self.fired.values())
            self.fired = {k: t for k, t in self.fired.items() if newest - t < self.params.cooldown * 1000}

    def abort(self) -> None:
        self.pending.clear()
        for (det, key), before in self.journal.items():
            if before is None:
                self.state[det].pop(key, None)
            else:
                self.state[det][key] = before
        self.journal.clear()

    def keys(self) -> dict[str, int]:
        return {d: len(s) for d, s in self.state.items()}

    def _window(self, det: str, key: str) -> Window:
        s = self.state[det]
        w = s.get(key)
        if w is None:
            if len(s) >= self.params.max_keys:           # evict the most idle keys (10 %)
                for k in sorted(s, key=lambda k: s[k].latest)[: max(1, len(s) // 10)]:
                    del s[k]
            w = s[key] = Window()
            self.journal.setdefault((det, key), None)
        elif (det, key) not in self.journal:
            self.journal[(det, key)] = w.copy()
        return w

    def observe(self, ev: dict, ref: tuple | None = None) -> list[dict]:
        if ev.get("class_uid") == 2004 or not isinstance(ev.get("metadata"), dict):
            return []
        t = int(ev.get("time", 0))
        out = []
        for det in self.enabled:
            extract, evaluate, span_attr = LOGIC[det]
            got = extract(ev, self.params)
            if not got:
                continue
            key, uid, value = got
            if not key:
                continue
            w = self._window(det, key)
            w.add(uid, t, value, getattr(self.params, span_attr) * 1000, self.params.max_entries)
            feats = evaluate(w, self.params)
            if feats is None:
                continue
            last = self.pending.get((det, key), self.fired.get((det, key)))
            if last is not None and abs(t - last) < self.params.cooldown * 1000:
                continue
            self.pending[(det, key)] = t
            self.counts[det] += 1
            out.append(finding(DETECTORS[det], key, ev, feats, w, getattr(self.params, span_attr), ref))
        return out


def finding(d: Detector, key: str, ev: dict, feats: dict, w: Window, window_s: int, ref: tuple | None) -> dict:
    md = ev["metadata"]
    ref = ref or (md["original_ref"]["topic"], md["original_ref"]["partition"], md["original_ref"]["offset"])
    sample = sorted(w.items, key=lambda u: w.items[u][0])[-10:]
    return {
        "metadata": {"version": SCHEMA_VERSION, "product": dict(md.get("product") or {"name": "nids"}),
                     "uid": str(uuid.uuid5(BEHAVIOR_NS, f"{d.name}|{key}|{md['uid']}")),
                     "sensor_id": md["sensor_id"], "log_name": f"behavior.{d.name}",
                     "original_ref": {"topic": ref[0], "partition": ref[1], "offset": ref[2]}},
        "time": ev["time"], "time_dt": ev["time_dt"],
        "class_uid": 2004, "class_name": "Detection Finding", "category_uid": 2, "activity_id": 1,
        "type_uid": 200401, "severity_id": d.severity_id, "severity": SEVERITY_NAMES[d.severity_id],
        "src_endpoint": dict(ev["src_endpoint"]), "dst_endpoint": dict(ev["dst_endpoint"]),
        "connection_info": dict(ev["connection_info"]),
        "finding_info": {
            "uid": f"behavior:{d.name}", "title": f"{d.title} ({key})"[:250], "types": [d.tactic],
            "analytic": {"uid": str(d.sid), "name": d.title, "type": "Behavioral", "version": "1"},
        },
        "behavior": {"detector": d.name, "entity": key, "window_seconds": int(window_s),
                     "evidence_count": len(w.items), "attack_technique": d.technique, "features": feats,
                     "evidence_uids": sample},
    }
