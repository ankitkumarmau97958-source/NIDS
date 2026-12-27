"""Threat intelligence: IOC model, feed parsers (abuse.ch, OTX, MISP), IOC index and event matching.

Everything here is pure (no I/O) so it is unit-testable; services/ti does the fetching and storage.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import uuid
from dataclasses import asdict, dataclass, field
from urllib.parse import urlsplit, urlunsplit

IOC_TYPES = ("ip", "domain", "url", "sha256", "md5")
TI_SID = {"ip": 3000001, "domain": 3000002, "url": 3000003, "sha256": 3000004, "md5": 3000004}
TI_NS = uuid.UUID("0b7c3d52-6a1e-4f0b-8d3c-2e9a7f61c4d8")
FEED_KINDS = ("feodo", "urlhaus", "threatfox", "otx", "misp")


class BadIOC(ValueError):
    pass


@dataclass
class IOC:
    type: str
    value: str
    source: str
    confidence: int = 50          # 0..100
    threat: str = ""              # e.g. botnet_cc, malware_download, phishing
    tags: list = field(default_factory=list)
    reference: str = ""

    def key(self) -> tuple:
        return (self.type, self.value)

    def to_dict(self) -> dict:
        return asdict(self)


# ------------------------------------------------------------------ normalisation
def norm_domain(v: str) -> str:
    v = (v or "").strip().lower().rstrip(".")
    if v.startswith("*."):
        v = v[2:]
    if not v or len(v) > 253 or " " in v or "/" in v or "." not in v:
        raise BadIOC(f"not a domain: {v!r}")
    try:
        ipaddress.ip_address(v)
    except ValueError:
        return v.encode("idna").decode() if not v.isascii() else v
    raise BadIOC(f"IP given as domain: {v!r}")


def norm_ip(v: str) -> str:
    v = (v or "").strip()
    if v.count(":") == 1 and "." in v:          # ip:port (ThreatFox)
        v = v.split(":")[0]
    try:
        return str(ipaddress.ip_address(v.strip("[]")))
    except ValueError:
        raise BadIOC(f"not an IP: {v!r}") from None


def norm_url(v: str) -> str:
    v = (v or "").strip()
    try:
        s = urlsplit(v)
    except ValueError:
        raise BadIOC(f"not a URL: {v!r}") from None
    if s.scheme.lower() not in ("http", "https", "ftp") or not s.hostname:
        raise BadIOC(f"not a URL: {v!r}")
    host = s.hostname.lower()
    default = {"http": 80, "https": 443, "ftp": 21}[s.scheme.lower()]
    try:
        port = s.port
    except ValueError:
        raise BadIOC(f"bad port in URL: {v!r}") from None
    netloc = host if port in (None, default) else f"{host}:{port}"
    if ":" in host and not host.startswith("["):
        netloc = f"[{host}]" if port in (None, default) else f"[{host}]:{port}"
    return urlunsplit((s.scheme.lower(), netloc, s.path or "/", s.query, ""))


def norm_hash(v: str, kind: str) -> str:
    v = (v or "").strip().lower()
    n = {"sha256": 64, "md5": 32}[kind]
    if len(v) != n or any(c not in "0123456789abcdef" for c in v):
        raise BadIOC(f"not a {kind}: {v!r}")
    return v


def normalize(type_: str, value: str) -> str:
    if type_ == "ip":
        return norm_ip(value)
    if type_ == "domain":
        return norm_domain(value)
    if type_ == "url":
        return norm_url(value)
    if type_ in ("sha256", "md5"):
        return norm_hash(value, type_)
    raise BadIOC(f"unknown IOC type {type_!r}")


def make_ioc(type_: str, value: str, source: str, **kw) -> IOC:
    conf = int(kw.pop("confidence", 50) or 0)
    tags = sorted({str(t).strip().lower() for t in (kw.pop("tags", None) or []) if str(t).strip()})[:16]
    return IOC(type_, normalize(type_, value), source, max(0, min(conf, 100)), tags=tags, **kw)


def _collect(out: list, errors: list, fn, *a, **kw):
    try:
        out.append(fn(*a, **kw))
    except BadIOC as ex:
        errors.append(str(ex))


# ------------------------------------------------------------------ feed parsers
def parse_feodo(data: bytes, source: str = "abuse.ch-feodo") -> tuple[list, list]:
    """Feodo Tracker ipblocklist.json: [{ip_address, port, status, malware, ...}]"""
    out, errs = [], []
    for r in json.loads(data):
        _collect(out, errs, make_ioc, "ip", r.get("ip_address", ""), source, confidence=90,
                 threat="botnet_cc", tags=[r.get("malware", ""), r.get("status", "")],
                 reference=f"https://feodotracker.abuse.ch/browse/host/{r.get('ip_address', '')}/")
    return out, errs


def parse_urlhaus_csv(data: bytes, source: str = "abuse.ch-urlhaus") -> tuple[list, list]:
    """URLhaus CSV (csv_recent / csv_online): '#' comments; id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter"""
    out, errs = [], []
    lines = [ln for ln in data.decode("utf-8", "replace").splitlines() if ln.strip() and not ln.startswith("#")]
    for row in csv.reader(lines):
        if len(row) < 8:
            errs.append(f"short URLhaus row: {row[:3]}")
            continue
        status = row[3].strip().lower()
        _collect(out, errs, make_ioc, "url", row[2], source, confidence=85 if status == "online" else 70,
                 threat=row[5] or "malware_download", tags=row[6].split(","), reference=row[7])
    return out, errs


THREATFOX_TYPES = {"ip:port": "ip", "domain": "domain", "url": "url", "sha256_hash": "sha256", "md5_hash": "md5"}


def parse_threatfox(data: bytes, source: str = "abuse.ch-threatfox") -> tuple[list, list]:
    """ThreatFox full/recent JSON export ({id: [record]}) or API response ({query_status, data: [record]})."""
    doc = json.loads(data)
    if isinstance(doc, dict) and "data" in doc and isinstance(doc["data"], list):
        records = doc["data"]
    elif isinstance(doc, dict):
        records = [r for v in doc.values() if isinstance(v, list) for r in v]
    else:
        records = doc
    out, errs = [], []
    for r in records:
        kind = THREATFOX_TYPES.get(r.get("ioc_type", ""))
        if not kind:
            errs.append(f"unsupported ThreatFox type {r.get('ioc_type')!r}")
            continue
        tags = r.get("tags") or []
        if isinstance(tags, str):
            tags = tags.split(",")
        _collect(out, errs, make_ioc, kind, r.get("ioc_value") or r.get("ioc", ""), source,
                 confidence=int(r.get("confidence_level") or 50), threat=r.get("threat_type", ""),
                 tags=[*tags, r.get("malware_printable", "")],
                 reference=r.get("reference") or "")
    return out, errs


OTX_TYPES = {"IPv4": "ip", "IPv6": "ip", "domain": "domain", "hostname": "domain", "URL": "url",
             "FileHash-SHA256": "sha256", "FileHash-MD5": "md5"}


def parse_otx(data: bytes, source: str = "otx") -> tuple[list, list, str | None]:
    """OTX /api/v1/pulses/subscribed page: {results: [pulse{name, tags, indicators[]}], next}. Returns next page URL."""
    doc = json.loads(data)
    out, errs = [], []
    for pulse in doc.get("results", []):
        for ind in pulse.get("indicators", []):
            kind = OTX_TYPES.get(ind.get("type", ""))
            if not kind or ind.get("is_active") == 0:
                continue
            _collect(out, errs, make_ioc, kind, ind.get("indicator", ""), source, confidence=60,
                     threat=(ind.get("role") or pulse.get("name", ""))[:120], tags=pulse.get("tags", []),
                     reference=f"https://otx.alienvault.com/pulse/{pulse.get('id', '')}")
    return out, errs, doc.get("next")


MISP_TYPES = {"ip-dst": "ip", "ip-src": "ip", "domain": "domain", "hostname": "domain", "url": "url",
              "sha256": "sha256", "md5": "md5", "ip-dst|port": "ip", "domain|ip": "domain"}


def parse_misp(data: bytes, source: str = "misp") -> tuple[list, list]:
    """MISP /attributes/restSearch JSON: {response: {Attribute: [{type, value, to_ids, Event{info}, Tag[]}]}}"""
    doc = json.loads(data)
    attrs = (doc.get("response") or {}).get("Attribute", []) if isinstance(doc, dict) else []
    out, errs = [], []
    for a in attrs:
        kind = MISP_TYPES.get(a.get("type", ""))
        if not kind or not a.get("to_ids", True):
            continue
        value = str(a.get("value", "")).split("|")[0]
        _collect(out, errs, make_ioc, kind, value, source, confidence=80,
                 threat=((a.get("Event") or {}).get("info") or a.get("category", ""))[:120],
                 tags=[t.get("name", "") for t in a.get("Tag", []) or []],
                 reference=f"misp:event/{a.get('event_id', '')}")
    return out, errs


PARSERS = {"feodo": parse_feodo, "urlhaus": parse_urlhaus_csv, "threatfox": parse_threatfox, "misp": parse_misp}


# ------------------------------------------------------------------ index + matching
class IocIndex:
    """In-memory lookup: (type, value) -> best IOC plus every source that lists it."""

    def __init__(self, iocs: list[IOC] | None = None):
        self.by_key: dict[tuple, dict] = {}
        for i in iocs or []:
            cur = self.by_key.get(i.key())
            if cur is None:
                self.by_key[i.key()] = {"best": i, "sources": {i.source}}
            else:
                cur["sources"].add(i.source)
                if i.confidence > cur["best"].confidence:
                    cur["best"] = i

    def __len__(self):
        return len(self.by_key)

    def get(self, type_: str, value: str):
        return self.by_key.get((type_, value))

    def domain(self, host: str):
        """Exact domain or any parent domain (IOC badcorp.test matches c2.badcorp.test)."""
        labels = host.split(".")
        for i in range(len(labels) - 1):
            hit = self.get("domain", ".".join(labels[i:]))
            if hit:
                return hit
        return None


def observables(ev: dict) -> list[tuple[str, str, str]]:
    """(ioc_type, normalised value, field path) taken from a common event."""
    out = []

    def add(kind, value, path):
        if not value:
            return
        try:
            out.append((kind, normalize(kind, str(value)), path))
        except BadIOC:
            pass
    add("ip", ev.get("src_endpoint", {}).get("ip"), "src_endpoint.ip")
    add("ip", ev.get("dst_endpoint", {}).get("ip"), "dst_endpoint.ip")
    add("domain", (ev.get("query") or {}).get("hostname"), "query.hostname")
    add("domain", (ev.get("tls") or {}).get("sni"), "tls.sni")
    url = (ev.get("http_request") or {}).get("url") or {}
    add("domain", url.get("hostname"), "http_request.url.hostname")
    add("url", url.get("url_string"), "http_request.url.url_string")
    for h in (ev.get("file") or {}).get("hashes", []) or []:
        kind = {"SHA-256": "sha256", "MD5": "md5"}.get(h.get("algorithm", ""))
        if kind:
            add(kind, h.get("value"), "file.hashes")
    return out


def match(ev: dict, index: IocIndex) -> list[dict]:
    """Every distinct IOC hit in one event: [{ioc, sources, field, observed}] (one per IOC)."""
    hits, seen = [], set()
    for kind, value, path in observables(ev):
        hit = index.domain(value) if kind == "domain" else index.get(kind, value)
        if hit and hit["best"].key() not in seen:
            seen.add(hit["best"].key())
            hits.append({"ioc": hit["best"], "sources": sorted(hit["sources"]), "field": path, "observed": value})
    return hits


def severity_id(confidence: int) -> int:
    """OCSF severity of a TI finding from IOC confidence: High / Medium / Low."""
    return 4 if confidence >= 75 else 3 if confidence >= 50 else 2


SEVERITY_NAMES = ["Unknown", "Informational", "Low", "Medium", "High", "Critical", "Fatal"]


def finding(ev: dict, hit: dict, ref: tuple) -> dict:
    """Detection Finding (common event v1) for one IOC hit on one enriched event.
    ref = (topic, partition, offset) of the enriched event on the bus."""
    ioc: IOC = hit["ioc"]
    sev = severity_id(ioc.confidence)
    src_md = ev["metadata"]
    det = {
        "metadata": {"version": src_md["version"], "product": dict(src_md["product"]),
                     "uid": str(uuid.uuid5(TI_NS, f"{src_md['uid']}|{ioc.type}|{ioc.value}")),
                     "sensor_id": src_md["sensor_id"], "log_name": "ti.match",
                     "original_ref": {"topic": ref[0], "partition": ref[1], "offset": ref[2]}},
        "time": ev["time"], "time_dt": ev["time_dt"],
        "class_uid": 2004, "class_name": "Detection Finding", "category_uid": 2, "activity_id": 1,
        "type_uid": 200401, "severity_id": sev, "severity": SEVERITY_NAMES[sev],
        "src_endpoint": json.loads(json.dumps(ev["src_endpoint"])),
        "dst_endpoint": json.loads(json.dumps(ev["dst_endpoint"])),
        "connection_info": json.loads(json.dumps(ev["connection_info"])),
        "finding_info": {
            "uid": f"ti:{ioc.type}:{ioc.value}",
            "title": f"NIDS TI {ioc.type} match: {ioc.value} ({ioc.threat or 'listed'}; {ioc.source})"[:250],
            "types": ["Threat Intelligence"],
            "analytic": {"uid": str(TI_SID[ioc.type]), "name": f"NIDS TI {ioc.type} match",
                         "type": "Threat Intelligence", "version": "1"},
        },
        "threat_intel": {"ioc": ioc.to_dict(), "sources": hit["sources"], "matched_field": hit["field"],
                         "observed_value": hit["observed"], "source_event_uid": src_md["uid"],
                         "source_log": src_md["log_name"]},
    }
    return det
