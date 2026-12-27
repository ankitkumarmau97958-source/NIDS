"""Exactly-once consume -> transform -> produce loop on Kafka transactions, shared by the stream services
(enricher, TI matcher).

Each batch is one transaction holding the produced records, any dead-lettered inputs, and the consumer
offsets. A crash or error aborts it, and the batch is re-read from the committed offsets. Readers use
isolation.level=read_committed, so they never see partial or duplicated batches.

A watchdog guards against hangs inside the client library: a batch in flight longer than
`stall_seconds` makes the process exit, and the supervisor restarts it. The new instance fences the
old transactional id, so exactly-once still holds. (librdkafka was seen to hang in
send_offsets_to_transaction after a broker restart, ignoring its timeout.)
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from confluent_kafka import Consumer, Producer, TopicPartition

from .normalize import InvalidEvent
from .registry import IncompatibleSchema, register_schema, set_compatibility
from .stats import Stats  # noqa: F401  (re-exported: services import it from here)

log = logging.getLogger("nids.txloop")


class TxService:
    """Subclasses implement transform(msg) -> list of (key: bytes, record: dict) for the output topic,
    raising InvalidEvent to dead-letter the input. cfg needs: name, brokers, registry, topics, out_topic,
    dlq, group, txn_id, batch_max, stall_seconds, out_schema (Path)."""

    def __init__(self, cfg, stats: Stats | None = None):
        self.cfg = cfg
        self.stats = stats or Stats()
        self.running = True
        self.consumer: Consumer | None = None
        self.producer: Producer | None = None
        self.busy_since: float | None = None

    # -------------------------------------------------- hooks
    def transform(self, msg) -> list[tuple[bytes, dict]]:
        raise NotImplementedError

    def background(self) -> list:
        """Extra daemon threads (callables) started with the service."""
        return []

    def on_commit(self) -> None:
        """Called after a batch's transaction committed (stateful services make staged state permanent)."""

    def on_abort(self) -> None:
        """Called after a batch's transaction aborted; the batch will be re-read from committed offsets."""

    # -------------------------------------------------- watchdog
    def watchdog_forever(self, exit_fn=os._exit) -> None:
        while self.running:
            time.sleep(min(5.0, self.cfg.stall_seconds / 3))
            started = self.busy_since
            if started is not None and time.time() - started > self.cfg.stall_seconds:
                log.critical("batch stalled for %.0fs inside a Kafka transaction; exiting for a clean restart",
                             time.time() - started)
                logging.shutdown()
                exit_fn(70)
                return

    # -------------------------------------------------- contract
    def register_contract(self) -> bool:
        """Publish the output schema under BACKWARD compatibility. When the registry refuses a breaking
        change, this service publishes nothing (returns False)."""
        subject = f"{self.cfg.out_topic}-value"
        set_compatibility(self.cfg.registry, subject, "BACKWARD")
        try:
            sid = register_schema(self.cfg.registry, subject, json.loads(self.cfg.out_schema.read_text()))
        except IncompatibleSchema as ex:
            self.stats.set("last_error", f"contract rejected by registry: {ex}"[:300])
            self.stats.set("contract", "rejected")
            log.error("output schema rejected by registry, not publishing: %s", ex)
            return False
        self.stats.set("contract", f"{subject} id={sid}")
        log.warning("contract registered: %s id=%s", subject, sid)
        return True

    # -------------------------------------------------- kafka
    def connect(self) -> None:
        self.producer = Producer({"bootstrap.servers": self.cfg.brokers, "transactional.id": self.cfg.txn_id,
                                  "enable.idempotence": True, "acks": "all", "linger.ms": 10,
                                  "compression.type": "zstd", "transaction.timeout.ms": 60000})
        self.producer.init_transactions(30)
        self.consumer = Consumer({"bootstrap.servers": self.cfg.brokers, "group.id": self.cfg.group,
                                  "enable.auto.commit": False, "auto.offset.reset": "earliest",
                                  "isolation.level": "read_committed",
                                  "session.timeout.ms": 15000, "max.poll.interval.ms": 60000})
        self.consumer.subscribe(self.cfg.topics)

    def run_batch(self) -> int:
        msgs = self.consumer.consume(num_messages=self.cfg.batch_max, timeout=1.0)
        msgs = [m for m in msgs if not m.error()] if msgs else []
        if not msgs:
            return 0
        offsets: dict[tuple, int] = {}
        self.busy_since = time.time()
        self.producer.begin_transaction()
        try:
            produced = dead = 0
            for m in msgs:
                offsets[(m.topic(), m.partition())] = m.offset() + 1
                try:
                    out = self.transform(m)
                except InvalidEvent as ex:
                    self.producer.produce(self.cfg.dlq, value=m.value(), key=m.key(), headers=[
                        ("error", str(ex).encode()), ("stage", self.cfg.name.encode()),
                        ("source_topic", m.topic().encode()), ("source_partition", str(m.partition()).encode()),
                        ("source_offset", str(m.offset()).encode())])
                    dead += 1
                    continue
                for key, record in out:
                    self.producer.produce(self.cfg.out_topic, key=key,
                                          value=json.dumps(record, separators=(",", ":")).encode())
                    produced += 1
                self.producer.poll(0)
            self.producer.send_offsets_to_transaction(
                [TopicPartition(t, p, o) for (t, p), o in offsets.items()],
                self.consumer.consumer_group_metadata(), 30)
            self.producer.commit_transaction(30)
        except Exception:
            self.stats.bump("aborted")
            try:
                self.producer.abort_transaction(30)
            except Exception:  # noqa: BLE001
                pass
            self.on_abort()
            raise
        finally:
            self.busy_since = None
        self.on_commit()
        self.stats.bump("consumed", len(msgs))
        self.stats.bump("produced", produced)
        self.stats.bump("dead_lettered", dead)
        self.stats.bump("transactions")
        return len(msgs)

    def _close(self):
        try:
            if self.consumer:
                self.consumer.close()
        except Exception:  # noqa: BLE001
            pass
        self.consumer = None

    def run(self) -> None:
        for fn in [*self.background(), self.watchdog_forever]:
            threading.Thread(target=fn, daemon=True).start()
        while self.running:
            try:
                if not self.register_contract():
                    while self.running:          # stay up (health shows why), publish nothing
                        time.sleep(5)
                    return
                self.connect()
                break
            except Exception as ex:  # noqa: BLE001
                log.warning("waiting for bus: %s", ex)
                self.stats.set("last_error", str(ex)[:300])
                time.sleep(3)
        log.warning("%s started: %s -> %s (txn %s)", self.cfg.name, self.cfg.topics, self.cfg.out_topic,
                    self.cfg.txn_id)
        while self.running:
            try:
                self.run_batch()
            except Exception as ex:  # noqa: BLE001 - aborted batch is re-read from the committed offsets
                self.stats.set("last_error", str(ex)[:300])
                log.error("batch aborted, re-reading from committed offsets: %s", ex)
                self._close()
                time.sleep(2)
                try:
                    self.connect()
                except Exception as ex2:  # noqa: BLE001
                    log.warning("reconnect failed: %s", ex2)
        self._close()

    def stop(self, *_):
        self.running = False


def serve_health(stats: Stats, port: int, extra_routes: dict | None = None, name: str = "") -> None:
    """GET / -> stats JSON; GET /metrics -> Prometheus text (nids_<name>_*); extra_routes maps a path to a
    zero-arg callable returning JSON-able data."""
    from nids_core import metrics
    routes = extra_routes or {}
    prefix = "nids_" + (name or "service")

    class H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            path = self.path.split("?")[0]
            if path == "/metrics":
                snap = stats.snapshot()
                snap["uptime_seconds"] = time.time() - snap.get("started", time.time())
                body, ctype = metrics.render(prefix, snap).encode(), metrics.CONTENT_TYPE
            else:
                fn = routes.get(path)
                body, ctype = json.dumps(fn() if fn else stats.snapshot(), default=str).encode(), "application/json"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    threading.Thread(target=ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever, daemon=True).start()
