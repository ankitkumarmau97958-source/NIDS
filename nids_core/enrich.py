"""Enrichment of common events: network zone, asset inventory, GeoIP country, ASN.

Providers (all local, no network calls on the hot path):
* zone      - internal / external from the configured home networks
* assets    - longest-prefix match over the asset inventory (PostgreSQL `assets`, refreshed periodically)
* geo / asn - CIDR override file (JSON) first, then any MaxMind-format .mmdb files
              (GeoLite2-Country/ASN or DB-IP Lite Country/ASN, both free)
"""
from __future__ import annotations

import ipaddress
import json
import threading
from functools import lru_cache
from pathlib import Path

CRITICALITIES = ("low", "medium", "high", "critical")
DEFAULT_HOME_NETS = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7"


def _net(cidr: str):
    return ipaddress.ip_network(cidr.strip(), strict=False)


def _ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


class PrefixTable:
    """Longest-prefix match over a small list of (network, payload). Fine up to ~10k prefixes."""

    def __init__(self, entries: list[tuple]):
        self.entries = sorted(entries, key=lambda e: e[0].prefixlen, reverse=True)

    def match(self, ip):
        if ip is None:
            return None
        for net, payload in self.entries:
            if ip.version == net.version and ip in net:
                return payload
        return None

    def __len__(self):
        return len(self.entries)


def validate_asset(a: dict) -> dict:
    """Validate and canonicalise one asset record (used by the API and the enricher)."""
    if not isinstance(a, dict):
        raise ValueError("asset must be an object")
    try:
        net = _net(str(a.get("cidr", "")))
    except ValueError:
        raise ValueError("cidr must be an IP address or network, e.g. 10.0.5.23 or 10.0.5.0/24")
    name = str(a.get("name", "")).strip()
    if not 1 <= len(name) <= 128:
        raise ValueError("name must be 1-128 characters")
    crit = str(a.get("criticality", "medium")).lower()
    if crit not in CRITICALITIES:
        raise ValueError(f"criticality must be one of {', '.join(CRITICALITIES)}")
    owner = str(a.get("owner", "") or "").strip()[:128]
    tags = a.get("tags") or []
    if not isinstance(tags, list) or not all(isinstance(t, str) and 0 < len(t) <= 32 for t in tags) or len(tags) > 16:
        raise ValueError("tags must be a list of at most 16 strings of 1-32 characters")
    return {"cidr": str(net), "name": name, "owner": owner, "criticality": crit, "tags": tags}


class GeoProvider:
    def __init__(self, cidr_file: Path | None = None, mmdb_dir: Path | None = None):
        entries, self.sources = [], []
        if cidr_file and Path(cidr_file).exists():
            for row in json.loads(Path(cidr_file).read_text(encoding="utf-8")):
                entries.append((_net(row["cidr"]), {k: row[k] for k in ("country", "asn", "as_org") if k in row}))
            self.sources.append(f"cidr:{Path(cidr_file).name}")
        self.overrides = PrefixTable(entries)
        self.readers = []
        if mmdb_dir and Path(mmdb_dir).is_dir():
            import maxminddb
            for p in sorted(Path(mmdb_dir).glob("*.mmdb")):
                self.readers.append(maxminddb.open_database(str(p)))
                self.sources.append(f"mmdb:{p.name}")
        self.lookup = lru_cache(maxsize=65536)(self._lookup)

    def _lookup(self, ip_str: str) -> dict:
        ip = _ip(ip_str)
        if ip is None:
            return {}
        out = dict(self.overrides.match(ip) or {})
        for r in self.readers:
            if "country" in out and "asn" in out:
                break
            rec = r.get(ip_str)
            if not isinstance(rec, dict):
                continue
            cc = ((rec.get("country") or rec.get("registered_country") or {}).get("iso_code"))
            if cc and "country" not in out:
                out["country"] = str(cc).upper()
            if rec.get("autonomous_system_number") and "asn" not in out:
                out["asn"] = int(rec["autonomous_system_number"])
                out["as_org"] = str(rec.get("autonomous_system_organization") or "")
        return out


class Enricher:
    def __init__(self, geo: GeoProvider, home_nets: str = DEFAULT_HOME_NETS, assets: list[dict] | None = None):
        self.geo = geo
        self.home = [_net(c) for c in home_nets.split(",") if c.strip()]
        self._lock = threading.Lock()
        self.assets = PrefixTable([])
        self.assets_version = 0
        self.set_assets(assets or [])

    def set_assets(self, assets: list[dict]) -> None:
        table = PrefixTable([(_net(a["cidr"]), a) for a in assets])
        with self._lock:
            self.assets = table
            self.assets_version += 1

    def zone(self, ip) -> str:
        if ip is None:
            return "unknown"
        return "internal" if any(ip.version == n.version and ip in n for n in self.home) else "external"

    def endpoint(self, ep: dict) -> dict:
        ip = _ip(ep.get("ip", ""))
        ep["zone"] = self.zone(ip)
        with self._lock:
            asset = self.assets.match(ip)
        if asset:
            ep["hostname"] = asset["name"]
            ep["criticality"] = asset["criticality"]
            if asset.get("owner"):
                ep["owner"] = {"name": asset["owner"]}
        if ip is not None:
            g = self.geo.lookup(str(ip))
            if g.get("country"):
                ep["location"] = {"country": g["country"]}
            if g.get("asn"):
                ep["autonomous_system"] = {"number": int(g["asn"]), "name": g.get("as_org", "")}
        return ep

    def enrich(self, ev: dict) -> dict:
        self.endpoint(ev["src_endpoint"])
        self.endpoint(ev["dst_endpoint"])
        ev["metadata"]["enrichment"] = {"providers": ["zone", "assets", *self.geo.sources],
                                        "assets_version": self.assets_version}
        return ev
