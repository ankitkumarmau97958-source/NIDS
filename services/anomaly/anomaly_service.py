"""Host-anomaly service (v2.2): events.enriched (Zeek conn flows) -> host baselines -> IF + autoencoder -> detections.

Every connection is added to its originating host's current window. When a host completes a window of 10
connections, the window is featurised against the host's own baseline, scored by an Isolation Forest and an
autoencoder (ONNX), and becomes a Detection Finding (sid 4200001) when both models call it anomalous.

Exactly-once through the shared transactional loop: the hosts a batch touched are rolled back when it aborts.
The baselines are saved to NIDS_ANOMALY_STATE after commits (at most every NIDS_ANOMALY_SAVE_SECONDS), so a
restart keeps what the hosts have taught it; learning since the last save is lost, never duplicated.
"""
from __future__ import annotations

import json
import logging
import os
import signal
import sys
import time
from pathlib import Path

import jsonschema

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from nids_core.hostbaseline import ANOMALY_THRESHOLD, AnomalyScorer, HostBaselines, anomaly_finding  # noqa: E402
from nids_core.learnmode import LearnRecorder, learn_sensors  # noqa: E402
from nids_core.normalize import InvalidEvent  # noqa: E402
from nids_core.txloop import Stats, TxService, serve_health  # noqa: E402

log = logging.getLogger("nids.anomaly")


class Config:
    def __init__(self, env=None):
        env = os.environ if env is None else env
        e = env.get
        self.name = "anomaly"
        self.brokers = e("NIDS_KAFKA_BROKERS", "127.0.0.1:19092")
        self.registry = e("NIDS_SCHEMA_REGISTRY", "http://127.0.0.1:18081")
        self.topics = e("NIDS_ANOMALY_TOPICS", "events.enriched").split(",")
        self.out_topic = e("NIDS_DETECTIONS_TOPIC", "detections")
        self.dlq = e("NIDS_DLQ_TOPIC", "dlq")
        self.group = e("NIDS_ANOMALY_GROUP", "host-anomaly")
        self.txn_id = e("NIDS_ANOMALY_TXN_ID", "nids-anomaly-0")
        self.batch_max = int(e("NIDS_ANOMALY_BATCH", "500"))
        self.stall_seconds = float(e("NIDS_ANOMALY_STALL_SECONDS", "90"))
        self.http_port = int(e("NIDS_ANOMALY_HTTP_PORT", "8008"))
        self.out_schema = Path(e("NIDS_EVENT_SCHEMA_FILE", "/srv/schemas/nids-event.json"))
        self.model_dir = Path(e("NIDS_ANOMALY_MODEL_DIR", "/srv/models/host-anomaly"))
        s = e("NIDS_ANOMALY_STATE", "")
        self.state_file = Path(s) if s else None
        self.save_seconds = float(e("NIDS_ANOMALY_SAVE_SECONDS", "30"))
        # deployment learn mode: these sensors' would-be alerts become benign training rows (nids_core/learnmode.py)
        self.learn_sensors = learn_sensors(e("NIDS_ANOMALY_LEARN_SENSORS", "") or e("NIDS_ML_LEARN_SENSORS", ""))
        lf = e("NIDS_ANOMALY_LEARN_FILE", "")
        self.learn_file = Path(lf) if lf else None
        self.learn_warmup = float(e("NIDS_ML_LEARN_WARMUP_SECONDS", "900"))


class AnomalyService(TxService):
    def __init__(self, cfg: Config, scorer: AnomalyScorer | None = None):
        super().__init__(cfg, Stats(windows=0, flagged=0, cold_windows=0, hosts=0, warm_hosts=0, model="",
                                    thresholds={}, restored_hosts=0, saves=0,
                                    learn_sensors=sorted(cfg.learn_sensors), learn_recorded=0, learn_dropped=0))
        self.validator = jsonschema.Draft7Validator(json.loads(cfg.out_schema.read_text(encoding="utf-8")))
        self.scorer = scorer or AnomalyScorer(cfg.model_dir)
        self.baselines = HostBaselines()
        self.learn = LearnRecorder(cfg.learn_sensors, cfg.learn_file, "host-anomaly", warmup=cfg.learn_warmup)
        self.last_save = time.monotonic()
        if cfg.state_file and self.baselines.load(cfg.state_file):
            self.stats.set("restored_hosts", len(self.baselines.profiles))
            log.warning("restored baselines of %d hosts from %s", len(self.baselines.profiles), cfg.state_file)
        self.stats.set("model", self.scorer.version)
        self.stats.set("thresholds", dict(self.scorer.thresholds))
        self._host_stats()

    def _host_stats(self) -> None:
        self.stats.set("hosts", len(self.baselines.profiles))
        self.stats.set("warm_hosts", sum(not p.cold for p in self.baselines.profiles.values()))

    def transform(self, m) -> list[tuple[bytes, dict]]:
        try:
            ev = json.loads(m.value())
        except (ValueError, UnicodeDecodeError) as ex:
            raise InvalidEvent(f"not JSON: {ex}")
        if not isinstance(ev, dict) or "metadata" not in ev:
            raise InvalidEvent("not a common event")
        if self.baselines.journal is None:
            self.baselines.begin()
        w = self.baselines.observe(ev)
        if w is None:
            return []
        s = self.scorer.score([w.vector])[0]
        self.stats.bump("windows")
        if w.baseline["cold"]:
            self.stats.bump("cold_windows")
        if s["score"] < ANOMALY_THRESHOLD:
            return []
        sensor = ev["metadata"].get("sensor_id", "")
        if self.learn.active(sensor):              # learn mode: record what would alert, never alert
            self.learn.record(sensor, w.vector, s["score"], self.scorer.version)
            return []
        det = anomaly_finding(w, s, self.scorer.version, self.scorer.thresholds, (m.topic(), m.partition(), m.offset()),
                              self.scorer.explain(w.vector))
        errs = sorted(self.validator.iter_errors(det), key=lambda er: list(er.path))
        if errs:
            raise InvalidEvent(f"output contract: {'/'.join(map(str, errs[0].path))}: {errs[0].message[:200]}")
        self.stats.bump("flagged")
        return [(w.entity.encode(), det)]

    def on_commit(self) -> None:
        self.learn.commit()
        self.stats.set("learn_recorded", self.learn.recorded)
        self.stats.set("learn_dropped", self.learn.dropped)
        self.baselines.commit()
        self._host_stats()
        if self.cfg.state_file and time.monotonic() - self.last_save >= self.cfg.save_seconds:
            self.save()

    def on_abort(self) -> None:
        self.learn.abort()
        self.baselines.abort()

    def save(self) -> None:
        try:
            self.cfg.state_file.parent.mkdir(parents=True, exist_ok=True)
            self.baselines.save(self.cfg.state_file)
            self.stats.bump("saves")
        except OSError as ex:
            log.error("could not save baselines: %s", ex)
        self.last_save = time.monotonic()


def baselines_view(svc: AnomalyService) -> dict:
    """GET /hosts: per host, windows learned and whether its baseline is warm (no flow contents)."""
    for _ in range(3):              # the consumer thread may be resizing the table; retry
        try:
            items = list(svc.baselines.profiles.items())[-500:]
            break
        except RuntimeError:
            items = []
    return {k.split("|", 1)[1]: {"windows": p.windows, "warm": not p.cold, "dsts": len(p.dsts)} for k, p in items}


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    svc = AnomalyService(Config())
    signal.signal(signal.SIGTERM, svc.stop)
    serve_health(svc.stats, svc.cfg.http_port, {"/model": lambda: svc.scorer.meta, "/hosts": lambda: baselines_view(svc)},
                 name="anomaly")
    svc.run()
    if svc.cfg.state_file:          # clean stop (SIGTERM): the loop has finished its last batch
        svc.save()
