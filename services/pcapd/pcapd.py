"""pcapd (v3.2): serves the packets of one flow from the sensors' capture rings.

GET /pcap?sensor=<id>&src=<ip>&dst=<ip>&proto=tcp&sport=<n>&dport=<n>&start=<epoch>&end=<epoch>
    -> application/vnd.tcpdump.pcap (headers X-Packets, X-Files-Scanned, X-Ring-Start)
GET /          -> stats JSON;  GET /metrics -> Prometheus text (nids_pcapd_*)

Rings are mounted read-only, one directory per sensor: NIDS_PCAP_SENSORS="sensor-lab-01=/pcap/sensor-lab-01,...".
Only the API calls this service (lab network; no host port). Every parameter is validated: IPs parsed, ports
0-65535, window at most NIDS_PCAP_MAX_WINDOW seconds.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from nids_core import metrics  # noqa: E402
from nids_core.pcapring import PROTOS, Flow, extract, ring_files  # noqa: E402
from nids_core.stats import Stats  # noqa: E402

log = logging.getLogger("nids.pcapd")


class Config:
    def __init__(self, env=None):
        e = (env or os.environ).get
        self.sensors = dict(kv.split("=", 1) for kv in e("NIDS_PCAP_SENSORS", "").split(",") if "=" in kv)
        self.port = int(e("NIDS_PCAPD_PORT", "8011"))
        self.max_window = int(e("NIDS_PCAP_MAX_WINDOW", "3600"))
        self.max_packets = int(e("NIDS_PCAP_MAX_PACKETS", "20000"))


class BadRequest(ValueError):
    pass


def parse_request(cfg: Config, qs: dict) -> tuple[str, Flow, float, float]:
    one = {k: v[0] for k, v in qs.items() if v}
    sensor = one.get("sensor", "")
    if sensor not in cfg.sensors:
        raise BadRequest("unknown sensor")
    try:
        src, dst = str(ipaddress.ip_address(one["src"])), str(ipaddress.ip_address(one["dst"]))
        sport, dport = int(one.get("sport", 0)), int(one.get("dport", 0))
        start, end = float(one["start"]), float(one["end"])
    except (KeyError, ValueError):
        raise BadRequest("src, dst, start and end are required; ports are integers") from None
    proto = one.get("proto", "").lower()
    if proto and proto not in PROTOS:
        raise BadRequest("proto must be tcp, udp, icmp or ipv6-icmp")
    if not (0 <= sport <= 65535 and 0 <= dport <= 65535):
        raise BadRequest("port out of range")
    if not 0 < end - start <= cfg.max_window:
        raise BadRequest(f"window must be 0 < end - start <= {cfg.max_window} s")
    return sensor, Flow.of(src, dst, proto or 0, sport, dport), start, end


def ring_status(cfg: Config) -> dict:
    out = {}
    for sensor, d in cfg.sensors.items():
        files = ring_files(d)
        size = 0
        for _, p in files:
            try:
                size += os.path.getsize(p)
            except OSError:
                pass
        out[sensor] = {"files": len(files), "bytes": size, "oldest": files[0][0] if files else None,
                       "newest": files[-1][0] if files else None}
    return out


def make_handler(cfg: Config, stats: Stats):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code: int, body: bytes, ctype: str, headers: dict | None = None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers or {}).items():
                self.send_header(k, str(v))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            u = urlparse(self.path)
            if u.path == "/":
                self._send(200, json.dumps({**stats.snapshot(), "rings": ring_status(cfg)}, default=str).encode(),
                           "application/json")
            elif u.path == "/metrics":
                snap = stats.snapshot()
                rings = ring_status(cfg)
                snap["ring_bytes"] = {s: r["bytes"] for s, r in rings.items()}
                snap["ring_seconds"] = {s: round(time.time() - r["oldest"]) if r["oldest"] else 0 for s, r in rings.items()}
                self._send(200, metrics.render("nids_pcapd", snap).encode(), metrics.CONTENT_TYPE)
            elif u.path == "/pcap":
                try:
                    sensor, flow, start, end = parse_request(cfg, parse_qs(u.query))
                except BadRequest as e:
                    stats.bump("bad_requests")
                    self._send(400, json.dumps({"detail": str(e)}).encode(), "application/json")
                    return
                t = time.monotonic()
                data, meta = extract(cfg.sensors[sensor], flow, start, end, cfg.max_packets)
                stats.bump("extractions")
                stats.bump("packets_served", meta["packets"])
                stats.set("last_extract_ms", int((time.monotonic() - t) * 1000))
                self._send(200, data, "application/vnd.tcpdump.pcap",
                           {"X-Packets": meta["packets"], "X-Files-Scanned": meta["files_scanned"],
                            "X-Ring-Start": meta["ring_start"] or "", "X-Truncated": int(meta["truncated"])})
            else:
                self._send(404, b'{"detail":"not found"}', "application/json")
    return Handler


def main() -> None:  # pragma: no cover
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    cfg = Config()
    stats = Stats(extractions=0, packets_served=0, bad_requests=0, last_extract_ms=0,
                  sensors=",".join(sorted(cfg.sensors)), contract="pcap:ring")
    srv = ThreadingHTTPServer(("0.0.0.0", cfg.port), make_handler(cfg, stats))
    log.warning("pcapd serving %s on :%d", cfg.sensors, cfg.port)
    srv.serve_forever()


if __name__ == "__main__":  # pragma: no cover
    main()
