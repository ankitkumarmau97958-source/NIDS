"""Kafka -> ClickHouse ingestor.

Guarantees
* At-least-once consumption: offsets are committed only after ClickHouse accepted the rows and
  dead-lettered messages are acknowledged by the broker.
* No duplicates on replay: every insert carries a dedup token built from topic/partition/offset
  range, so a batch re-delivered after a crash is dropped by ClickHouse.
* Poison messages never block the pipeline: schema or normalisation failures go to the DLQ topic
  with the reason and the source coordinates in headers.
* ClickHouse outage: the batch is retried with backoff; nothing is committed meanwhile.
"""
from __future__ import annotations

import json
import logging
import os
import signal
import threading
import time
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import jsonschema
from confluent_kafka import Consumer, KafkaException, Producer, TopicPartition

from nids_core import metrics
from nids_core.labels import SUBJECT as LABELS_SUBJECT
from nids_core.labels import TOPIC as LABELS_TOPIC
from nids_core.labels import label_row
from nids_core.clickhouse import ClickHouse, ClickHouseError
from nids_core.normalize import InvalidEvent, parse_envelope, to_row
from nids_core.ocsf import event_row, finding_alert_row
from nids_core.registry import fetch_latest_schema, register_schema, set_compatibility

log = logging.getLogger("nids.ingestor")

SCHEMA_FILE = Path(os.environ.get("NIDS_SCHEMA_FILE", "/srv/schemas/sensor-event.json"))
SUBJECTS = ("sensor.eve-value", "sensor.zeek-value")      # registered here (sensor contract)
EVENTS_TOPIC = "events.enriched"                          # contract owned by the enricher
DETECTIONS_TOPIC = "detections"                           # contract owned by the TI service (same schema)
TABLE_FOR_TOPIC = {"sensor.eve": "alerts", "sensor.zeek": "zeek", EVENTS_TOPIC: "events",
                   DETECTIONS_TOPIC: "alerts",            # alerts: Suricata + engine findings
                   LABELS_TOPIC: "labels"}                # v2.4: analyst verdicts
LABEL_SCHEMA_FILE = SCHEMA_FILE.parent / "nids-label.json"


def _row_for(topic: str, doc: dict) -> tuple[str, dict]:
    if topic == EVENTS_TOPIC:
        return "events", event_row(doc)
    if topic == LABELS_TOPIC:
        return "labels", label_row(doc)
    if topic == DETECTIONS_TOPIC:
        if doc.get("class_uid") != 2004:
            raise InvalidEvent("detections topic only carries Detection Findings (class_uid 2004)")
        return "alerts", finding_alert_row(doc)
    return to_row(doc)


class Config:
    def __init__(self):
        e = os.environ.get
        self.brokers = e("NIDS_KAFKA_BROKERS", "127.0.0.1:19092")
        self.registry = e("NIDS_SCHEMA_REGISTRY", "http://127.0.0.1:18081")
        self.topics = e("NIDS_INGEST_TOPICS", "sensor.eve,sensor.zeek,events.enriched,detections,labels").split(",")
        self.dlq = e("NIDS_DLQ_TOPIC", "dlq")
        self.group = e("NIDS_INGEST_GROUP", "clickhouse-ingest")
        self.ch_url = e("NIDS_CH_URL", "http://127.0.0.1:18123")
        self.batch_max = int(e("NIDS_INGEST_BATCH", "500"))
        self.batch_wait = float(e("NIDS_INGEST_WAIT_SECONDS", "0.3"))
        self.http_port = int(e("NIDS_INGEST_HTTP_PORT", "8001"))


# ------------------------------------------------------------------ core (unit-testable)
class Batch:
    """Messages polled together; rows grouped per (table, topic, partition) for idempotent inserts."""

    def __init__(self, stored: dict[tuple, int] | None = None):
        self.rows: dict[tuple, list] = defaultdict(list)
        self.offsets: dict[tuple, list] = defaultdict(list)
        self.dead: list[tuple] = []          # (msg, reason)
        self.commit: dict[tuple, int] = {}   # (topic, partition) -> next offset
        self.stored = stored if stored is not None else {}  # (topic, partition) -> max stored offset
        self.skipped = 0
        self.count = 0

    def add(self, msg, validator) -> None:
        """validator: one Draft7Validator, or a dict topic -> validator."""
        if isinstance(validator, dict):
            validator = validator[msg.topic()]
        key = (msg.topic(), msg.partition())
        self.commit[key] = msg.offset() + 1
        self.count += 1
        if msg.offset() <= self.stored.get(key, -1):
            self.skipped += 1                # already in ClickHouse (replay / re-delivery)
            return
        try:
            env = parse_envelope(msg.value())
            errors = sorted(validator.iter_errors(env), key=lambda er: list(er.path))
            if errors:
                path = "/".join(str(p) for p in errors[0].path) or "(root)"
                raise InvalidEvent(f"schema: {path}: {errors[0].message[:200]}")
            table, row = _row_for(msg.topic(), env)
            expected = TABLE_FOR_TOPIC.get(msg.topic())
            if expected and table != expected:
                raise InvalidEvent(f"event type {env.get('type')!r} does not belong on topic {msg.topic()}")
        except InvalidEvent as ex:
            self.dead.append((msg, str(ex)))
            return
        row["kafka_topic"], row["kafka_partition"], row["kafka_offset"] = msg.topic(), msg.partition(), msg.offset()
        self.rows[(table, *key)].append(row)
        self.offsets[(table, *key)].append(msg.offset())

    def inserts(self):
        for (table, topic, part), rows in self.rows.items():
            offs = self.offsets[(table, topic, part)]
            yield table, rows, f"{table}:{topic}:{part}:{min(offs)}-{max(offs)}"


class Stats:
    def __init__(self):
        self.lock = threading.Lock()
        self.data = {"consumed": 0, "inserted": {"alerts": 0, "zeek": 0, "events": 0, "labels": 0}, "dead_lettered": 0,
                     "skipped_already_stored": 0,
                     "insert_retries": 0, "last_error": "", "last_commit": 0.0, "started": time.time()}

    def bump(self, key, n=1, sub=None):
        with self.lock:
            if sub:
                self.data[key][sub] += n
            else:
                self.data[key] += n

    def set(self, key, value):
        with self.lock:
            self.data[key] = value

    def snapshot(self):
        with self.lock:
            return json.loads(json.dumps(self.data))


class Ingestor:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.ch = ClickHouse(url=cfg.ch_url)
        self.stats = Stats()
        self.running = True
        self.validator: dict[str, jsonschema.Draft7Validator] = {}
        self.consumer: Consumer | None = None
        self.producer: Producer | None = None
        self.stored: dict[tuple, int] = {}

    def load_stored_offsets(self) -> None:
        """Highest Kafka offset already stored per (topic, partition): the exactly-once watermark."""
        stored = {}
        for topic, table in TABLE_FOR_TOPIC.items():
            if topic not in self.cfg.topics:
                continue
            for r in self.ch.query(f"SELECT kafka_partition AS p, max(kafka_offset) AS o FROM nids.{table} "
                                   "WHERE kafka_partition >= 0 AND kafka_topic = {t:String} GROUP BY p",
                                   {"t": topic}):
                stored[(topic, int(r["p"]))] = int(r["o"])
        self.stored = stored
        log.warning("stored offset watermarks: %s", stored)

    # -------------------------------------------------- setup
    def setup_schema(self) -> None:
        schema = json.loads(SCHEMA_FILE.read_text())
        for subject in SUBJECTS:
            set_compatibility(self.cfg.registry, subject, "BACKWARD")
            sid = register_schema(self.cfg.registry, subject, schema)
            log.warning("schema registered: %s id=%s", subject, sid)
        if LABELS_TOPIC in self.cfg.topics:
            # the label contract: registered by its producer (labeler) too; identical schema, idempotent. Doing it
            # here as well means the ingestor never waits for the labeler to start.
            set_compatibility(self.cfg.registry, LABELS_SUBJECT, "BACKWARD")
            register_schema(self.cfg.registry, LABELS_SUBJECT, json.loads(LABEL_SCHEMA_FILE.read_text()))
        # validate against what the registry serves (single source of truth); the events.enriched
        # contract is registered by the enricher, so wait for it (setup is retried by run()).
        self.validator = {t: jsonschema.Draft7Validator(fetch_latest_schema(self.cfg.registry, f"{t}-value"))
                          for t in self.cfg.topics}

    def connect(self) -> None:
        self.load_stored_offsets()
        self.consumer = Consumer({
            "bootstrap.servers": self.cfg.brokers, "group.id": self.cfg.group,
            "enable.auto.commit": False, "auto.offset.reset": "earliest",
            "isolation.level": "read_committed",          # never see aborted enricher transactions
            # max.poll.interval.ms is also the group's rebalance timeout: keep it short so a rebalance after a
            # broker restart can never wait ~10 min for a member that is gone (seen in the v1.4 gate). A longer
            # ClickHouse outage just drops us from the group; the batch is re-delivered and the watermark skips it.
            "session.timeout.ms": 15000, "max.poll.interval.ms": 60000,
        })
        self.consumer.subscribe(self.cfg.topics)
        self.producer = Producer({"bootstrap.servers": self.cfg.brokers, "acks": "all",
                                  "enable.idempotence": True})

    # -------------------------------------------------- loop
    def poll_batch(self) -> Batch:
        b = Batch(self.stored)
        deadline = time.time() + self.cfg.batch_wait
        while b.count < self.cfg.batch_max and self.running:
            remaining = deadline - time.time()
            if remaining <= 0 and b.count:
                break
            msg = self.consumer.poll(max(0.05, remaining) if b.count else 1.0)
            if msg is None:
                if b.count:
                    break
                continue
            if msg.error():
                log.warning("consumer error: %s", msg.error())
                continue
            b.add(msg, self.validator)
            self.stats.bump("consumed")
        return b

    def write(self, b: Batch) -> None:
        if b.skipped:
            self.stats.bump("skipped_already_stored", b.skipped)
        for table, rows, token in b.inserts():
            delay = 0.5
            while True:
                try:
                    self.ch.insert_rows(table, rows, dedup_token=token)
                    self.stats.bump("inserted", len(rows), sub=table)
                    topic, part = rows[0]["kafka_topic"], rows[0]["kafka_partition"]
                    self.stored[(topic, part)] = max(self.stored.get((topic, part), -1),
                                                     max(r["kafka_offset"] for r in rows))
                    break
                except (ClickHouseError, OSError) as ex:
                    self.stats.bump("insert_retries")
                    self.stats.set("last_error", f"clickhouse: {ex}"[:300])
                    log.warning("insert into %s failed (%s); retrying in %.1fs", table, ex, delay)
                    time.sleep(delay)
                    delay = min(delay * 2, 10)
                    if not self.running:
                        raise
        for msg, reason in b.dead:
            self.producer.produce(self.cfg.dlq, value=msg.value(), key=msg.key(), headers=[
                ("error", reason.encode()), ("stage", b"ingestor"), ("source_topic", msg.topic().encode()),
                ("source_partition", str(msg.partition()).encode()),
                ("source_offset", str(msg.offset()).encode())])
        if b.dead:
            remaining = self.producer.flush(30)
            if remaining:
                raise KafkaException(f"{remaining} DLQ messages not acknowledged")
            self.stats.bump("dead_lettered", len(b.dead))
        if b.commit:
            self.consumer.commit(offsets=[TopicPartition(t, p, o) for (t, p), o in b.commit.items()],
                                 asynchronous=False)
            self.stats.set("last_commit", time.time())

    def run(self) -> None:
        while self.running:
            try:
                self.setup_schema()
                self.connect()
                break
            except Exception as ex:  # noqa: BLE001
                log.warning("waiting for bus/registry: %s", ex)
                time.sleep(3)
        log.warning("ingestor started: topics=%s group=%s", self.cfg.topics, self.cfg.group)
        while self.running:
            try:
                b = self.poll_batch()
                if b.count:
                    self.write(b)
            except Exception as ex:  # noqa: BLE001 - uncommitted batch is re-delivered
                self.stats.set("last_error", str(ex)[:300])
                log.error("batch failed, will be re-delivered: %s", ex)
                time.sleep(2)
                try:
                    self.consumer.close()
                except Exception:  # noqa: BLE001
                    pass
                self.connect()
        self.consumer.close()

    def stop(self, *_):
        self.running = False


def serve_health(ing: Ingestor, port: int) -> None:
    class H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            snap = ing.stats.snapshot()
            if self.path.split("?")[0] == "/metrics":
                snap["uptime_seconds"] = time.time() - snap.get("started", time.time())
                snap["seconds_since_commit"] = time.time() - snap["last_commit"] if snap.get("last_commit") else -1
                body, ctype = metrics.render("nids_ingestor", snap).encode(), metrics.CONTENT_TYPE
            else:
                body, ctype = json.dumps(snap).encode(), "application/json"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    threading.Thread(target=ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever, daemon=True).start()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    ing = Ingestor(Config())
    signal.signal(signal.SIGTERM, ing.stop)
    serve_health(ing, ing.cfg.http_port)
    ing.run()
