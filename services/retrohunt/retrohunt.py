"""Retro-hunter (v4.4): queues a hunt for every new indicator, runs the hunts, publishes what they find.

See nids_core.retrohunt. GET / -> stats JSON, GET /metrics -> Prometheus.
"""
from __future__ import annotations

import json
import logging
import os
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from confluent_kafka import Producer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from nids_core import metrics  # noqa: E402
from nids_core.clickhouse import ClickHouse  # noqa: E402
from nids_core.retrohunt import RetroStore, hunt  # noqa: E402
from nids_core.stats import Stats  # noqa: E402

log = logging.getLogger("nids.retrohunt")


class Config:
    def __init__(self, env=os.environ):
        e = env.get
        self.pg_dsn = e("NIDS_PG_DSN", "postgresql://nids:nids@127.0.0.1:15432/nids")
        self.ch_url = e("NIDS_CH_URL", "http://127.0.0.1:18123")
        self.ch_user = e("NIDS_CH_USER", "hunter")                    # read-only, bounded (08_hunter.sql)
        self.ch_password = e("NIDS_CH_PASSWORD", "hunter-lab-only")
        self.brokers = e("NIDS_KAFKA_BROKERS", "127.0.0.1:19092")
        self.topic = e("NIDS_RETRO_TOPIC", "detections")
        self.lookback = int(e("NIDS_RETRO_LOOKBACK_DAYS", "365"))
        self.poll = float(e("NIDS_RETRO_POLL_SECONDS", "2"))
        self.http_port = int(e("NIDS_RETRO_HTTP_PORT", "8015"))


class Delivery:
    """Kafka producer whose flush() raises unless every message since the last flush was confirmed."""

    def __init__(self, brokers: str, topic: str):
        self.p = Producer({"bootstrap.servers": brokers, "enable.idempotence": True, "acks": "all",
                           "linger.ms": 20, "message.timeout.ms": 30000})
        self.topic = topic
        self.errors: list = []

    def _cb(self, err, msg):
        if err is not None:
            self.errors.append(str(err))

    def send(self, finding: dict) -> None:
        key = (finding.get("src_endpoint") or {}).get("ip", "").encode()
        self.p.produce(self.topic, json.dumps(finding, separators=(",", ":")).encode(), key=key, on_delivery=self._cb)
        self.p.poll(0)

    def flush(self) -> None:
        left = self.p.flush(30)
        if left or self.errors:
            errs, self.errors = self.errors[:3], []
            raise RuntimeError(f"findings not confirmed by Kafka ({left} pending): {errs}")


class RetroHunter:
    def __init__(self, cfg: Config, store: RetroStore | None = None, ch=None, delivery=None):
        self.cfg = cfg
        self.store = store or RetroStore(cfg.pg_dsn, cfg.lookback)
        self.ch = ch if ch is not None else ClickHouse(url=cfg.ch_url, user=cfg.ch_user, password=cfg.ch_password)
        self.delivery = delivery
        self.stats = Stats(hunts_done=0, hunts_failed=0, queued_total=0, findings_sent=0, events_scanned=0,
                           days_searched=0, truncated_days=0, queue_depth=0, running=0, last_hunt_seconds=0.0)
        self.running = True

    def once(self) -> bool:
        """Queue new indicators, run at most one hunt. True if a hunt ran."""
        self.stats.bump("queued_total", self.store.enqueue_new_iocs())
        job = self.store.claim()
        if not job:
            k = self.store.counts()
            self.stats.set("queue_depth", k["queued"])
            self.stats.set("running", k["running"])
            return False
        t0 = time.monotonic()
        log.warning("hunt #%s: %s %s, %s days back", job["id"], job["ioc_type"], job["ioc_value"], job["lookback_days"])
        try:
            res = hunt(job, self.ch, self.store, self.delivery.send, self.delivery.flush)
            self.store.finish(job["id"], True)
            self.stats.bump("hunts_done")
            self.stats.bump("findings_sent", res["sent"])
            self.stats.bump("events_scanned", res["scanned"])
            self.stats.bump("days_searched", res["days"])
            self.stats.bump("truncated_days", res["truncated"])
            log.warning("hunt #%s done: %s events scanned, %s findings", job["id"], res["scanned"], res["sent"])
        except Exception as ex:  # noqa: BLE001 - recorded as failed with the error; POST /api/v1/retrohunts re-runs it
            self.store.finish(job["id"], False, f"{type(ex).__name__}: {ex}")
            self.stats.bump("hunts_failed")
            self.stats.set("last_error", str(ex)[:300])
            log.error("hunt #%s failed: %s", job["id"], ex)
        self.stats.set("last_hunt_seconds", round(time.monotonic() - t0, 3))
        return True

    def run(self) -> None:
        while self.running:
            try:
                self.store.init()
                if self.delivery is None:
                    self.delivery = Delivery(self.cfg.brokers, self.cfg.topic)
                break
            except Exception as ex:  # noqa: BLE001
                log.warning("waiting for dependencies: %s", ex)
                self.stats.set("last_error", str(ex)[:300])
                time.sleep(3)
        self.stats.set("contract", "postgres:retro_hunts")
        log.warning("retro-hunter started: lookback %s days", self.cfg.lookback)
        while self.running:
            try:
                if not self.once():
                    time.sleep(self.cfg.poll)
            except Exception as ex:  # noqa: BLE001
                self.stats.set("last_error", str(ex)[:300])
                log.error("pass failed: %s", ex)
                time.sleep(self.cfg.poll)


def serve(svc: RetroHunter, port: int) -> None:
    class H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path.split("?")[0] == "/metrics":
                snap = svc.stats.snapshot()
                snap["uptime_seconds"] = time.time() - snap.get("started", time.time())
                body, ctype = metrics.render("nids_retrohunt", snap).encode(), metrics.CONTENT_TYPE
            else:
                body, ctype = json.dumps(svc.stats.snapshot(), default=str).encode(), "application/json"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    threading.Thread(target=ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever, daemon=True).start()


def main() -> None:
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    svc = RetroHunter(Config())
    serve(svc, svc.cfg.http_port)

    def stop(*_):
        svc.running = False
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    svc.run()


if __name__ == "__main__":
    main()
