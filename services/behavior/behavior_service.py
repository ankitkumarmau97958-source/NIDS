"""Behaviour engine service (v2.0): events.enriched -> six stateful detectors -> detections.

Exactly-once through the shared transactional loop. The detector state lives in memory: a finding's
cooldown becomes permanent only when its transaction commits (on_commit), so an aborted, re-read batch
emits its findings again and they are published once. After a restart the windows start empty (see
README: known limitations).
"""
from __future__ import annotations

import json
import logging
import os
import signal
import sys
from pathlib import Path

import jsonschema

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from nids_core.behavior import DETECTORS, Engine, Params  # noqa: E402
from nids_core.normalize import InvalidEvent  # noqa: E402
from nids_core.txloop import Stats, TxService, serve_health  # noqa: E402

log = logging.getLogger("nids.behavior")


class Config:
    def __init__(self, env=None):
        env = os.environ if env is None else env
        e = env.get
        self.name = "behavior"
        self.brokers = e("NIDS_KAFKA_BROKERS", "127.0.0.1:19092")
        self.registry = e("NIDS_SCHEMA_REGISTRY", "http://127.0.0.1:18081")
        self.topics = e("NIDS_BEHAVIOR_TOPICS", "events.enriched").split(",")
        self.out_topic = e("NIDS_DETECTIONS_TOPIC", "detections")
        self.dlq = e("NIDS_DLQ_TOPIC", "dlq")
        self.group = e("NIDS_BEHAVIOR_GROUP", "behavior-engine")
        self.txn_id = e("NIDS_BEHAVIOR_TXN_ID", "nids-behavior-0")
        self.batch_max = int(e("NIDS_BEHAVIOR_BATCH", "500"))
        self.stall_seconds = float(e("NIDS_BEHAVIOR_STALL_SECONDS", "90"))
        self.http_port = int(e("NIDS_BEHAVIOR_HTTP_PORT", "8006"))
        self.out_schema = Path(e("NIDS_EVENT_SCHEMA_FILE", "/srv/schemas/nids-event.json"))
        enabled = [d.strip() for d in e("NIDS_BEHAVIOR_DETECTORS", ",".join(DETECTORS)).split(",") if d.strip()]
        unknown = set(enabled) - set(DETECTORS)
        if unknown:
            raise ValueError(f"unknown behaviour detectors: {sorted(unknown)}")
        self.detectors = tuple(enabled)
        self.params = Params.from_env(env)


class BehaviorService(TxService):
    def __init__(self, cfg: Config):
        super().__init__(cfg, Stats(findings={d: 0 for d in cfg.detectors}, keys={d: 0 for d in cfg.detectors},
                                    flows=0))
        self.validator = jsonschema.Draft7Validator(json.loads(cfg.out_schema.read_text(encoding="utf-8")))
        self.engine = Engine(cfg.params, cfg.detectors)

    def transform(self, m) -> list[tuple[bytes, dict]]:
        try:
            ev = json.loads(m.value())
        except (ValueError, UnicodeDecodeError) as ex:
            raise InvalidEvent(f"not JSON: {ex}")
        if not isinstance(ev, dict) or "metadata" not in ev:
            raise InvalidEvent("not a common event")
        if ev.get("metadata", {}).get("log_name") == "zeek.conn":
            self.stats.bump("flows")
        out = []
        for det in self.engine.observe(ev, (m.topic(), m.partition(), m.offset())):
            errs = sorted(self.validator.iter_errors(det), key=lambda er: list(er.path))
            if errs:   # never publish a contract violation
                raise InvalidEvent(f"output contract: {'/'.join(map(str, errs[0].path))}: {errs[0].message[:200]}")
            out.append((det["behavior"]["entity"].encode(), det))
        return out

    def on_commit(self) -> None:
        self.engine.commit()
        self.stats.set("findings", dict(self.engine.counts))
        self.stats.set("keys", self.engine.keys())

    def on_abort(self) -> None:
        self.engine.abort()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    svc = BehaviorService(Config())
    signal.signal(signal.SIGTERM, svc.stop)
    serve_health(svc.stats, svc.cfg.http_port, {"/params": lambda: vars(svc.cfg.params)}, name="behavior")
    svc.run()
