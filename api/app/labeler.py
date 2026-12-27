"""Labeler (v2.4): relays analyst verdicts from the PostgreSQL outbox to the `labels` topic.

Run:  python -m app.labeler   (same image as the API)

* The API appends each verdict to `alert_feedback` (unpublished). This loop produces the unpublished rows in
  order (key = alert_id, idempotent producer, acks=all), waits for the broker's acknowledgement, and only
  then marks them published: a verdict is never lost.
* A crash after producing but before marking re-produces the same label_uid. The topic is compacted by key,
  and nids.labels collapses (alert_id, revision), so the training set never holds a label twice.
* Every record is validated against the registered `labels-value` contract before it is produced; an invalid
  one is left unpublished and counted (it would be a bug in the API, not something to drop silently).
"""
from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path

import jsonschema

from nids_core import labels as L
from nids_core.registry import fetch_latest_schema, register_schema, set_compatibility
from nids_core.stats import Stats

log = logging.getLogger("nids.labeler")


class Config:
    def __init__(self, env=None):
        e = (os.environ if env is None else env).get
        self.pg_dsn = e("NIDS_PG_DSN", "postgresql://nids:nids@127.0.0.1:15432/nids")
        self.brokers = e("NIDS_KAFKA_BROKERS", "127.0.0.1:19092")
        self.registry = e("NIDS_SCHEMA_REGISTRY", "http://127.0.0.1:18081")
        self.schema_file = Path(e("NIDS_LABEL_SCHEMA_FILE", "/srv/schemas/nids-label.json"))
        self.poll = float(e("NIDS_LABELER_POLL_SECONDS", "1"))
        self.http_port = int(e("NIDS_LABELER_HTTP_PORT", "8009"))


class Labeler:
    def __init__(self, cfg: Config, store: L.FeedbackStore | None = None, producer=None):
        self.cfg = cfg
        self.store = store or L.FeedbackStore(cfg.pg_dsn)
        self.producer = producer
        self.validator: jsonschema.Draft7Validator | None = None
        self.stats = Stats(published=0, invalid=0, pending=0, errors=0, contract="", last_error="")
        self.running = True

    def init(self) -> None:
        self.store.init()
        schema = json.loads(self.cfg.schema_file.read_text(encoding="utf-8"))
        set_compatibility(self.cfg.registry, L.SUBJECT, "BACKWARD")
        sid = register_schema(self.cfg.registry, L.SUBJECT, schema)
        self.validator = jsonschema.Draft7Validator(fetch_latest_schema(self.cfg.registry, L.SUBJECT))
        self.stats.set("contract", f"{L.SUBJECT}:{sid}")
        if self.producer is None:
            from confluent_kafka import Producer
            self.producer = Producer({"bootstrap.servers": self.cfg.brokers, "acks": "all",
                                      "enable.idempotence": True, "linger.ms": 5})

    def tick(self) -> int:
        rows = self.store.pending()
        ok, failed = [], []

        def done(err, msg, rid):
            (failed if err else ok).append(rid)
        for r in rows:
            lab = r["label"] if isinstance(r["label"], dict) else json.loads(r["label"])
            errs = list(self.validator.iter_errors(lab))
            if errs:
                self.stats.bump("invalid")
                self.stats.set("last_error", f"label {r['id']}: {errs[0].message[:200]}")
                log.error("label %s violates the contract: %s", r["id"], errs[0].message)
                break                                  # keep order: later labels wait for the fix
            self.producer.produce(L.TOPIC, key=lab["alert_id"].encode(),
                                  value=json.dumps(lab, separators=(",", ":")).encode(),
                                  on_delivery=lambda err, msg, rid=r["id"]: done(err, msg, rid))
        if rows:
            if self.producer.flush(30):
                raise RuntimeError("broker did not acknowledge all labels")
            self.store.mark_published(ok)
            self.stats.bump("published", len(ok))
            if failed:
                raise RuntimeError(f"{len(failed)} labels were not delivered")
        self.stats.set("pending", self.store.counts()["pending"])
        return len(ok)

    def run(self) -> None:
        while self.running:
            try:
                self.init()
                break
            except Exception as e:  # noqa: BLE001
                log.warning("waiting for dependencies: %s", e)
                self.stats.set("last_error", str(e)[:300])
                time.sleep(3)
        log.warning("labeler started: %s -> topic %s", self.cfg.pg_dsn.split("@")[-1], L.TOPIC)
        while self.running:
            try:
                if self.tick() == 0:
                    time.sleep(self.cfg.poll)
            except Exception as e:  # noqa: BLE001 - nothing is marked published; retried next tick
                self.stats.bump("errors")
                self.stats.set("last_error", str(e)[:300])
                log.error("relay failed: %s", e)
                time.sleep(2)


if __name__ == "__main__":
    import signal

    from nids_core.txloop import serve_health
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    lb = Labeler(Config())
    signal.signal(signal.SIGTERM, lambda *_: setattr(lb, "running", False))
    serve_health(lb.stats, lb.cfg.http_port, name="labeler")
    lb.run()
