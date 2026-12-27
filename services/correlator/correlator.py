"""Correlator (v3.0): Detection Findings (events.enriched + detections) -> incidents with ATT&CK tactics and risk.

Exactly-once into PostgreSQL like the alerter: the consumer position lives in `stream_offsets` (consumer
"correlator"), written in the same transaction as the incident updates, and the consumer seeks to it on assignment.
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
from nids_core.cases import CaseStore, parse_sla  # noqa: E402
from nids_core.correlation import IncidentStore, correlatable, finding_fields  # noqa: E402
from nids_core.soar import ResponseStore, load_playbooks, parse_protect  # noqa: E402
from nids_core.txloop import Stats, serve_health  # noqa: E402

log = logging.getLogger("nids.correlator")


class Config:
    def __init__(self):
        e = os.environ.get
        self.name = "correlator"
        self.brokers = e("NIDS_KAFKA_BROKERS", "127.0.0.1:19092")
        self.topics = e("NIDS_CORRELATOR_TOPICS", "events.enriched,detections").split(",")
        self.group = e("NIDS_CORRELATOR_GROUP", "correlator")
        self.pg_dsn = e("NIDS_PG_DSN", "postgresql://nids:nids@127.0.0.1:15432/nids")
        self.window = int(e("NIDS_CORRELATION_WINDOW_SECONDS", "7200"))
        self.max_entities = int(e("NIDS_CORRELATION_MAX_ENTITIES", "500"))
        self.batch_max = int(e("NIDS_CORRELATOR_BATCH", "1000"))
        self.case_auto_risk = int(e("NIDS_CASE_AUTO_RISK", "70"))          # v3.1: 101 = never open cases by itself
        self.case_sla = parse_sla(e("NIDS_CASE_SLA", ""))
        self.sweep_seconds = float(e("NIDS_CASE_SWEEP_SECONDS", "15"))
        self.http_port = int(e("NIDS_CORRELATOR_HTTP_PORT", "8010"))
        self.soar_backends = tuple(b for b in e("NIDS_SOAR_BACKENDS", "nft-lab-01").split(",") if b)    # v3.3
        self.soar_protect = parse_protect(e("NIDS_SOAR_PROTECT"))
        self.playbooks = load_playbooks(e("NIDS_SOAR_PLAYBOOKS", ""), self.soar_backends)


def extract(value: bytes) -> dict | None:
    """finding_fields() for a correlatable finding; None for every other event or unparsable input."""
    if b'"class_uid":2004' not in value:          # fast path: most events are network activity
        return None
    try:
        ev = json.loads(value)
    except (ValueError, UnicodeDecodeError):
        return None
    try:
        return finding_fields(ev) if correlatable(ev) else None
    except (KeyError, TypeError, ValueError):
        return None


class Correlator:
    def __init__(self, cfg: Config, store: IncidentStore | None = None, cases: CaseStore | None = None,
                 response: ResponseStore | None = None):
        self.cfg = cfg
        self.cases = cases or CaseStore(cfg.pg_dsn, cfg.case_sla)
        self.response = response or ResponseStore(cfg.pg_dsn, cfg.soar_backends, protect=cfg.soar_protect,
                                                  playbooks=cfg.playbooks)
        self._proposed = 0
        self.store = store or IncidentStore(
            cfg.pg_dsn, cfg.window, cfg.max_entities, on_merge=self.cases.on_merge, on_touched=self._touched)
        self.stats = Stats(findings=0, new_incidents=0, linked=0, merged=0, duplicates=0, skipped=0,
                           window_seconds=cfg.window, open_incidents=0, high_risk_incidents=0, max_risk=0,
                           cases_opened=0, cases_open=0, cases_unassigned=0, cases_sla_breached=0, sla_breaches=0,
                           playbooks=len(cfg.playbooks), playbook_proposals=0)
        self.running = True
        self.consumer: Consumer | None = None
        self._counted = 0.0
        self._swept = 0.0

    def _touched(self, c, ids) -> int:
        """Inside the incident transaction: cases first (so a playbook can comment on the case), then playbooks."""
        opened = self.cases.on_incidents(c, ids, self.cfg.case_auto_risk)
        self._proposed += self.response.on_incidents(c, ids)
        return opened

    def refresh_counts(self, every: float = 10.0) -> None:
        """Open / high-risk incident gauges for Prometheus (HighRiskIncident alert)."""
        if time.monotonic() - self._counted < every:
            return
        self._counted = time.monotonic()
        try:
            c = self.store.counts()
        except Exception as ex:  # noqa: BLE001 - gauges are best effort
            log.warning("incident counts failed: %s", ex)
            return
        self.stats.set("open_incidents", c["open"])
        self.stats.set("high_risk_incidents", c["high_risk"])
        self.stats.set("max_risk", c["max_risk"])

    def sweep_cases(self) -> None:
        """SLA sweeper: record each breach once on its case's timeline; case gauges for Prometheus."""
        if time.monotonic() - self._swept < self.cfg.sweep_seconds:
            return
        self._swept = time.monotonic()
        try:
            self.stats.bump("sla_breaches", self.cases.sweep())
            k = self.cases.counts()
        except Exception as ex:  # noqa: BLE001 - best effort, retried next round
            log.warning("case sweep failed: %s", ex)
            return
        self.stats.set("cases_open", k["open"])
        self.stats.set("cases_unassigned", k["unassigned"])
        self.stats.set("cases_sla_breached", k["breached"])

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
        self._proposed = 0
        res = self.store.apply_batch(self.cfg.name, findings, offsets)
        self.stats.bump("playbook_proposals", self._proposed)         # counted once the transaction committed
        self.stats.bump("consumed", len(msgs))
        self.stats.bump("findings", len(findings))
        self.stats.bump("skipped", skipped)
        for k in ("new_incidents", "linked", "merged", "duplicates"):
            self.stats.bump(k, res[k])
        self.stats.bump("cases_opened", res.get("cases_opened", 0))
        self.stats.bump("transactions")
        return res

    def run(self) -> None:
        while self.running:
            try:
                self.store.init()
                self.cases.init()
                self.response.init()
                self.connect()
                break
            except Exception as ex:  # noqa: BLE001
                log.warning("waiting for dependencies: %s", ex)
                self.stats.set("last_error", str(ex)[:300])
                time.sleep(3)
        self.stats.set("contract", "postgres:incidents")
        log.warning("correlator started: %s window=%ss", self.cfg.topics, self.cfg.window)
        while self.running:
            try:
                self.refresh_counts()
                self.sweep_cases()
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
    svc = Correlator(Config())
    signal.signal(signal.SIGTERM, svc.stop)
    serve_health(svc.stats, svc.cfg.http_port, name="correlator")
    svc.run()
