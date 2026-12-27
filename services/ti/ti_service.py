"""Threat-intelligence service: feed collector + IOC matcher.

* Collector: fetches the configured feeds (abuse.ch Feodo / URLhaus / ThreatFox, AlienVault OTX, MISP) on
  their own schedule, normalises the IOCs and upserts them into PostgreSQL (`iocs`). Feed health goes
  to `ti_feeds`.
* Matcher: events.enriched -> IOC lookup (IP, domain + parent domains, URL, file hash) -> detections.
  Exactly-once via the shared transactional loop. Every finding must pass the common-event contract.
"""
from __future__ import annotations

import json
import logging
import os
import signal
import sys
import threading
import time
import urllib.request
from pathlib import Path

import jsonschema

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from nids_core.normalize import InvalidEvent  # noqa: E402
from nids_core.ti import FEED_KINDS, PARSERS, IocIndex, finding, match, parse_otx  # noqa: E402
from nids_core.txloop import Stats, TxService, serve_health  # noqa: E402

log = logging.getLogger("nids.ti")


class Config:
    def __init__(self):
        e = os.environ.get
        self.name = "ti"
        self.brokers = e("NIDS_KAFKA_BROKERS", "127.0.0.1:19092")
        self.registry = e("NIDS_SCHEMA_REGISTRY", "http://127.0.0.1:18081")
        self.topics = e("NIDS_TI_TOPICS", "events.enriched").split(",")
        self.out_topic = e("NIDS_DETECTIONS_TOPIC", "detections")
        self.dlq = e("NIDS_DLQ_TOPIC", "dlq")
        self.group = e("NIDS_TI_GROUP", "ti-matcher")
        self.txn_id = e("NIDS_TI_TXN_ID", "nids-ti-0")
        self.batch_max = int(e("NIDS_TI_BATCH", "500"))
        self.stall_seconds = float(e("NIDS_TI_STALL_SECONDS", "90"))
        self.http_port = int(e("NIDS_TI_HTTP_PORT", "8003"))
        self.pg_dsn = e("NIDS_PG_DSN", "")
        self.ioc_refresh = float(e("NIDS_IOC_REFRESH_SECONDS", "10"))
        self.feeds_file = Path(e("NIDS_TI_FEEDS_FILE", "/srv/ti/feeds.json"))
        self.out_schema = Path(e("NIDS_EVENT_SCHEMA_FILE", "/srv/schemas/nids-event.json"))


# ------------------------------------------------------------------ feeds
def load_feeds(path: Path) -> list[dict]:
    feeds = json.loads(Path(path).read_text(encoding="utf-8")) if Path(path).exists() else []
    for f in feeds:
        if f.get("kind") not in FEED_KINDS:
            raise ValueError(f"feed {f.get('name')!r}: unknown kind {f.get('kind')!r}")
        f.setdefault("enabled", True)
        f.setdefault("interval_seconds", 3600)
        f.setdefault("ttl_days", 7)
    return feeds


def _http(url: str, headers: dict, body: bytes | None = None, timeout: float = 60) -> bytes:
    req = urllib.request.Request(url, data=body, headers={"User-Agent": "nids-ti/1", **headers},
                                 method="POST" if body is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def fetch_feed(feed: dict, http=_http) -> tuple[list, list]:
    """Fetch + parse one feed. Returns (iocs, rejected-reasons). Raises on transport errors or missing keys."""
    kind, url, name = feed["kind"], feed["url"], feed["name"]
    headers = {}
    key_env = feed.get("api_key_env")
    key = os.environ.get(key_env, "") if key_env else ""
    if key_env and not key:
        raise RuntimeError(f"API key missing: set {key_env}")
    if kind == "otx":
        headers["X-OTX-API-KEY"] = key
        iocs, errs, page = [], [], 0
        while url and page < int(feed.get("max_pages", 20)):
            got, bad, url = parse_otx(http(url, headers), source=name)
            iocs += got
            errs += bad
            page += 1
        return iocs, errs
    if kind == "misp":
        headers.update({"Authorization": key, "Accept": "application/json", "Content-Type": "application/json"})
        body = json.dumps({"returnFormat": "json", "to_ids": 1, "last": feed.get("last", "30d"),
                           "type": ["ip-dst", "ip-src", "domain", "hostname", "url", "sha256", "md5"]}).encode()
        return PARSERS["misp"](http(url, headers, body), source=name)
    if key:
        headers["Auth-Key"] = key            # abuse.ch authenticated endpoints
    return PARSERS[kind](http(url, headers), source=name)


class TIService(TxService):
    def __init__(self, cfg: Config, store=None):
        super().__init__(cfg, Stats(iocs=0, ioc_version=0, matches=0, feeds={}))
        self.validator = jsonschema.Draft7Validator(json.loads(cfg.out_schema.read_text()))
        self.index = IocIndex()
        self.index_lock = threading.Lock()
        self.store = store
        if store is None and cfg.pg_dsn:
            from nids_core.iocs import IocStore
            self.store = IocStore(cfg.pg_dsn)
        self.feeds = load_feeds(cfg.feeds_file)
        self.next_due: dict[str, float] = {}
        self.fetch_now = threading.Event()

    def background(self) -> list:
        if not self.store:
            return []
        while self.running:              # schema first, then the threads that use it
            try:
                self.store.init()
                break
            except Exception as ex:  # noqa: BLE001
                self.stats.set("last_error", f"ioc store: {ex}"[:300])
                time.sleep(3)
        return [self.collect_forever, self.refresh_index_forever]

    # -------------------------------------------------- matcher
    def set_index(self, iocs) -> None:
        idx = IocIndex(iocs)
        with self.index_lock:
            self.index = idx
        self.stats.set("iocs", len(idx))
        self.stats.bump("ioc_version")

    def transform(self, m) -> list[tuple[bytes, dict]]:
        try:
            ev = json.loads(m.value())
        except (ValueError, UnicodeDecodeError) as ex:
            raise InvalidEvent(f"not JSON: {ex}")
        if not isinstance(ev, dict) or "metadata" not in ev:
            raise InvalidEvent("not a common event")
        with self.index_lock:
            idx = self.index
        out = []
        for hit in match(ev, idx):
            det = finding(ev, hit, (m.topic(), m.partition(), m.offset()))
            errs = sorted(self.validator.iter_errors(det), key=lambda er: list(er.path))
            if errs:   # never publish a contract violation
                raise InvalidEvent(f"output contract: {'/'.join(map(str, errs[0].path))}: {errs[0].message[:200]}")
            key = det["connection_info"].get("community_uid") or det["src_endpoint"].get("ip", "")
            out.append((key.encode(), det))
        if out:
            self.stats.bump("matches", len(out))
        return out

    def refresh_index_forever(self) -> None:
        last = None
        while self.running:
            try:
                fp = self.store.fingerprint()
                if fp != last:
                    self.set_index(self.store.active())
                    last = fp
                    log.warning("IOC index loaded: %d indicators", self.stats.snapshot()["iocs"])
            except Exception as ex:  # noqa: BLE001 - keep matching with the last good index
                self.stats.set("last_error", f"ioc index: {ex}"[:300])
            time.sleep(self.cfg.ioc_refresh)

    # -------------------------------------------------- collector
    def collect_once(self, feed: dict) -> dict:
        name = feed["name"]
        if not feed["enabled"]:
            self.store.feed_state(name, feed["kind"], feed["url"], False, ok=False, error="disabled")
            return {"enabled": False}
        try:
            iocs, rejected = fetch_feed(feed)
            n = self.store.upsert_feed_iocs(iocs, int(feed["ttl_days"]))
            self.store.feed_state(name, feed["kind"], feed["url"], True, ok=True, iocs=n, rejected=len(rejected),
                                  error="; ".join(rejected[:3]))
            state = {"ok": True, "iocs": n, "rejected": len(rejected), "at": time.time()}
            log.warning("feed %s: %d IOCs (%d rejected)", name, n, len(rejected))
        except Exception as ex:  # noqa: BLE001 - one broken feed must not stop the others
            self.store.feed_state(name, feed["kind"], feed["url"], True, ok=False, error=str(ex))
            state = {"ok": False, "error": str(ex)[:300], "at": time.time()}
            log.warning("feed %s failed: %s", name, ex)
        feeds = self.stats.snapshot()["feeds"]
        feeds[name] = state
        self.stats.set("feeds", feeds)
        return state

    def collect_forever(self) -> None:
        while self.running:
            try:
                now = time.time()
                for f in self.feeds:
                    if now >= self.next_due.get(f["name"], 0):
                        self.collect_once(f)
                        self.next_due[f["name"]] = time.time() + float(f["interval_seconds"])
            except Exception as ex:  # noqa: BLE001
                self.stats.set("last_error", f"collector: {ex}"[:300])
            self.fetch_now.wait(5)
            if self.fetch_now.is_set():
                self.fetch_now.clear()
                self.next_due.clear()


if __name__ == "__main__":
    import faulthandler
    faulthandler.register(signal.SIGUSR1, all_threads=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    svc = TIService(Config())
    signal.signal(signal.SIGTERM, svc.stop)

    def refresh():
        svc.fetch_now.set()
        return {"refresh": "scheduled"}
    serve_health(svc.stats, svc.cfg.http_port, {"/refresh": refresh}, name="ti")
    svc.run()
