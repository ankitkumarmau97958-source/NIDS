"""Alerter: Detection Findings (events.enriched + detections) -> deduplicated, suppressible alert groups.

Exactly-once into PostgreSQL: the consumer position lives in `stream_offsets`, written in the same
transaction as the group updates. On (re)assignment the consumer seeks to the stored offsets, so a crash,
restart, rebalance or replay never double-counts. Kafka commits are only a lag indicator.
"""
from __future__ import annotations

import json
import logging
import os
import signal
import sys
import time

from confluent_kafka import OFFSET_BEGINNING, Consumer, TopicPartition

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from nids_core.alerting import AlertStore, group_fields, is_finding  # noqa: E402
from nids_core.txloop import Stats, serve_health  # noqa: E402

log = logging.getLogger("nids.alerter")


class Config:
    def __init__(self):
        e = os.environ.get
        self.name = "alerter"
        self.brokers = e("NIDS_KAFKA_BROKERS", "127.0.0.1:19092")
        self.topics = e("NIDS_ALERTER_TOPICS", "events.enriched,detections").split(",")
        self.group = e("NIDS_ALERTER_GROUP", "alerter")
        self.pg_dsn = e("NIDS_PG_DSN", "postgresql://nids:nids@127.0.0.1:15432/nids")
        self.window = int(e("NIDS_DEDUP_WINDOW_SECONDS", "900"))
        self.batch_max = int(e("NIDS_ALERTER_BATCH", "1000"))
        self.http_port = int(e("NIDS_ALERTER_HTTP_PORT", "8004"))


def extract(value: bytes) -> tuple[dict, dict] | None:
    """(group fields, event doc) for a finding; None for every other event or unparsable input."""
    if b'"class_uid":2004' not in value:          # fast path: most events are network activity
        return None
    try:
        ev = json.loads(value)
    except (ValueError, UnicodeDecodeError):
        return None
    if not is_finding(ev):
        return None
    try:
        return group_fields(ev), ev
    except (KeyError, TypeError, ValueError):
        return None


class Alerter:
    def __init__(self, cfg: Config, store: AlertStore | None = None):
        self.cfg = cfg
        self.store = store or AlertStore(cfg.pg_dsn, cfg.window)
        self.stats = Stats(findings=0, new_groups=0, deduplicated=0, suppressed=0, skipped=0, window_seconds=cfg.window)
        self.running = True
        self.consumer: Consumer | None = None

    def _on_assign(self, consumer, partitions):
        stored = self.store.stored_offsets(self.cfg.name)
        for tp in partitions:
            tp.offset = stored.get((tp.topic, tp.partition), OFFSET_BEGINNING)
        consumer.assign(partitions)
        log.warning("assigned %s", [(tp.topic, tp.partition, tp.offset) for tp in partitions])

    def connect(self) -> None:
        self.consumer = Consumer({"bootstrap.servers": self.cfg.brokers, "group.id": self.cfg.group,
                                  "enable.auto.commit": False, "auto.offset.reset": "earliest",
                                  "isolation.level": "read_committed",
                                  "session.timeout.ms": 15000, "max.poll.interval.ms": 60000})
        self.consumer.subscribe(self.cfg.topics, on_assign=self._on_assign)

    def process(self, msgs) -> dict:
        findings, offsets, skipped = [], {}, 0
        for m in msgs:
            offsets[(m.topic(), m.partition())] = m.offset() + 1
            got = extract(m.value())
            if got:
                findings.append(got)
            elif b'"class_uid":2004' in (m.value() or b""):
                skipped += 1
        res = self.store.apply_batch(self.cfg.name, findings, offsets)
        self.stats.bump("consumed", len(msgs))
        self.stats.bump("findings", len(findings))
        self.stats.bump("skipped", skipped)
        for k in ("new_groups", "deduplicated", "suppressed"):
            self.stats.bump(k, res[k])
        self.stats.bump("transactions")
        return res

    def run(self) -> None:
        while self.running:
            try:
                self.store.init()
                self.connect()
                break
            except Exception as ex:  # noqa: BLE001
                log.warning("waiting for dependencies: %s", ex)
                self.stats.set("last_error", str(ex)[:300])
                time.sleep(3)
        self.stats.set("contract", "postgres:alert_groups")
        log.warning("alerter started: %s window=%ss", self.cfg.topics, self.cfg.window)
        while self.running:
            try:
                msgs = self.consumer.consume(num_messages=self.cfg.batch_max, timeout=1.0)
                msgs = [m for m in msgs if not m.error()] if msgs else []
                if not msgs:
                    continue
                self.process(msgs)
                last = {(m.topic(), m.partition()): m.offset() + 1 for m in msgs}
                self.consumer.commit(offsets=[TopicPartition(t, p, o) for (t, p), o in last.items()],
                                     asynchronous=True)   # lag indicator only
            except Exception as ex:  # noqa: BLE001 - nothing stored: re-read from the PostgreSQL offsets
                self.stats.set("last_error", str(ex)[:300])
                log.error("batch failed, rewinding to stored offsets: %s", ex)
                try:
                    self.consumer.close()
                except Exception:  # noqa: BLE001
                    pass
                time.sleep(2)
                try:
                    self.connect()
                except Exception as ex2:  # noqa: BLE001
                    log.warning("reconnect failed: %s", ex2)
        self.consumer.close()

    def stop(self, *_):
        self.running = False


if __name__ == "__main__":
    import faulthandler
    faulthandler.register(signal.SIGUSR1, all_threads=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    svc = Alerter(Config())
    signal.signal(signal.SIGTERM, svc.stop)
    serve_health(svc.stats, svc.cfg.http_port, name="alerter")
    svc.run()
