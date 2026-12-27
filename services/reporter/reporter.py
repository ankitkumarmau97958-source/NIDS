"""Reporter (v3.4): queues each schedule's latest slot once, then generates pending reports (scheduled and
on-demand) as PDF into PostgreSQL. See nids_core.reports for the definitions and the schedule syntax.

GET / -> stats JSON, GET /metrics -> Prometheus. Per schedule: `slot_lag_seconds` (0 when the latest slot has its
report; otherwise how long it is overdue) and `last_report_age_seconds`.
"""
from __future__ import annotations

import json
import logging
import os
import signal
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from nids_core import metrics  # noqa: E402
from nids_core.clickhouse import ClickHouse  # noqa: E402
from nids_core.reports import ReportStore, parse_schedules  # noqa: E402
from nids_core.stats import Stats  # noqa: E402

log = logging.getLogger("nids.reporter")


class Config:
    def __init__(self, env=os.environ):
        e = env.get
        self.pg_dsn = e("NIDS_PG_DSN", "postgresql://nids:nids@127.0.0.1:15432/nids")
        self.ch_url = e("NIDS_CH_URL", "http://127.0.0.1:18123")
        self.ch_user = e("NIDS_CH_USER", "hunter")                       # read-only, bounded (08_hunter.sql)
        self.ch_password = e("NIDS_CH_PASSWORD", "hunter-lab-only")
        self.schedules = parse_schedules(e("NIDS_REPORT_SCHEDULES", "daily=daily@06:00,weekly=weekly@mon/06:00"))
        self.poll = float(e("NIDS_REPORTER_POLL_SECONDS", "2"))
        self.retention_days = int(e("NIDS_REPORT_RETENTION_DAYS", "90"))
        self.http_port = int(e("NIDS_REPORTER_HTTP_PORT", "8013"))


class Reporter:
    def __init__(self, cfg: Config, store: ReportStore | None = None, ch=None):
        self.cfg = cfg
        self.store = store or ReportStore(cfg.pg_dsn)
        self.ch = ch if ch is not None else ClickHouse(url=cfg.ch_url, user=cfg.ch_user, password=cfg.ch_password)
        names = [s.name for s in cfg.schedules]
        self.stats = Stats(schedules=len(names), queued=0, generated=0, failed=0, last_generation_seconds=0.0,
                           pending=0, slot_lag_seconds={n: 0 for n in names},
                           last_report_age_seconds={n: 0 for n in names}, pruned=0)
        self.running = True
        self._pruned = 0.0

    def once(self, now: datetime | None = None) -> None:
        now = now or datetime.now(timezone.utc)
        for sch in self.cfg.schedules:
            rid = self.store.schedule_slot(sch, now)
            if rid:
                self.stats.bump("queued")
                log.warning("queued report #%s for %s, period ending %s", rid, sch.name, sch.latest_slot(now))
        while self.running:
            t0 = time.monotonic()
            r = self.store.generate_next(self.ch)
            if not r:
                break
            if r["status"] == "done":
                self.stats.bump("generated")
                self.stats.set("last_generation_seconds", round(time.monotonic() - t0, 3))
                log.warning("report #%s done: %s pages, %s bytes", r["id"], r["pages"], r["size"])
            else:
                self.stats.bump("failed")
                self.stats.set("last_error", r["error"][:300])
                log.error("report #%s failed (%s): %s", r["id"], r["status"], r["error"])
                break                                                     # retry next pass, not in a tight loop
        self.gauges(now)
        if time.monotonic() - self._pruned > 3600:
            self._pruned = time.monotonic()
            self.stats.bump("pruned", self.prune())

    def gauges(self, now: datetime) -> None:
        done = self.store.latest_done()
        lag, age = {}, {}
        for sch in self.cfg.schedules:
            slot = sch.latest_slot(now)
            end, gen = done.get(sch.name, (None, None))
            lag[sch.name] = 0 if end is not None and end >= slot else round((now - slot).total_seconds(), 1)
            age[sch.name] = round((now - gen).total_seconds(), 1) if gen else -1
        self.stats.set("slot_lag_seconds", lag)
        self.stats.set("last_report_age_seconds", age)
        with self.store.conn() as c:
            self.stats.set("pending", c.execute("SELECT count(*) AS n FROM reports WHERE status = 'pending'").fetchone()["n"])

    def prune(self) -> int:
        with self.store.conn() as c:
            return c.execute("DELETE FROM reports WHERE requested_at < now() - make_interval(days => %s)",
                             (self.cfg.retention_days,)).rowcount

    def run(self) -> None:
        while self.running:
            try:
                self.store.init()
                break
            except Exception as ex:  # noqa: BLE001
                log.warning("waiting for PostgreSQL: %s", ex)
                self.stats.set("last_error", str(ex)[:300])
                time.sleep(3)
        self.stats.set("contract", "postgres:reports")
        log.warning("reporter started: %s", ", ".join(f"{s.name}={s.spec}" for s in self.cfg.schedules) or "no schedules")
        while self.running:
            try:
                self.once()
            except Exception as ex:  # noqa: BLE001
                self.stats.set("last_error", str(ex)[:300])
                log.error("pass failed: %s", ex)
            time.sleep(self.cfg.poll)


def serve(svc: Reporter, port: int) -> None:
    class H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path.split("?")[0] == "/metrics":
                snap = svc.stats.snapshot()
                snap["uptime_seconds"] = time.time() - snap.get("started", time.time())
                body, ctype = metrics.render("nids_reporter", snap).encode(), metrics.CONTENT_TYPE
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
    svc = Reporter(Config())
    serve(svc, svc.cfg.http_port)

    def stop(*_):
        svc.running = False
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    svc.run()


if __name__ == "__main__":
    main()
