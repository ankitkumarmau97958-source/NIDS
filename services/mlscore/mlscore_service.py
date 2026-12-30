"""Flow classifier service (v2.1): events.enriched (Zeek conn flows) -> ONNX model -> detections.

Each flow gets the UNSW-style connection-context counts (last 100 flows of its sensor) and is scored by the
XGBoost model exported to ONNX (models/flow-xgb). A score at or above the model's threshold becomes a
Detection Finding (sid 4100001) with the score and the flow's key features. Exactly-once through the shared
transactional loop; the context rings are rolled back when a batch aborts.

v2.5 MLOps:
- Models come from the MLflow registry (NIDS_MODEL_REGISTRY): the `champion` alias serves; a `challenger` runs in
  shadow (scored, compared, never alerting) or decides NIDS_MLSCORE_CANARY_PERCENT % of flows (deterministic by
  event uid). Alias moves are picked up between transactions. Without a registry the baked model serves.
- Input drift: every scored row feeds a PSI monitor (nids_core/drift.py). A window whose PSI reaches the
  threshold becomes a drift finding (sid 4300001). The reference restarts with each new champion, or when an
  operator sets the registered model's `drift_reset` tag. Its state is saved to NIDS_MLSCORE_STATE.
"""
from __future__ import annotations

import copy
import hashlib
import json
import logging
import os
import signal
import sys
import time
from pathlib import Path

import jsonschema

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from nids_core.flowfeatures import features, is_flow  # noqa: E402
from nids_core.drift import DriftMonitor, drift_finding  # noqa: E402
from nids_core.learnmode import LearnRecorder, learn_sensors  # noqa: E402
from nids_core.flowmodel import ML_FEATURES, FlowContext, Scorer, ml_finding, ml_vector  # noqa: E402
from nids_core.modelregistry import Registry  # noqa: E402
from nids_core.modelserving import ModelManager  # noqa: E402
from nids_core.normalize import InvalidEvent  # noqa: E402
from nids_core.txloop import Stats, TxService, serve_health  # noqa: E402

log = logging.getLogger("nids.mlscore")
EVIDENCE = ("duration_s", "ip_bytes_out", "ip_bytes_in", "packets_out", "packets_in")


class Config:
    def __init__(self, env=None):
        env = os.environ if env is None else env
        e = env.get
        self.name = "mlscore"
        self.brokers = e("NIDS_KAFKA_BROKERS", "127.0.0.1:19092")
        self.registry = e("NIDS_SCHEMA_REGISTRY", "http://127.0.0.1:18081")
        self.topics = e("NIDS_MLSCORE_TOPICS", "events.enriched").split(",")
        self.out_topic = e("NIDS_DETECTIONS_TOPIC", "detections")
        self.dlq = e("NIDS_DLQ_TOPIC", "dlq")
        self.group = e("NIDS_MLSCORE_GROUP", "ml-scorer")
        self.txn_id = e("NIDS_MLSCORE_TXN_ID", "nids-mlscore-0")
        # a flagged flow costs a TreeSHAP explanation (~50 ms idle, ~300 ms on a loaded host): keep a batch of
        # all-flagged flows well inside the stall watchdog
        self.batch_max = int(e("NIDS_MLSCORE_BATCH", "50"))
        self.stall_seconds = float(e("NIDS_MLSCORE_STALL_SECONDS", "90"))
        self.http_port = int(e("NIDS_MLSCORE_HTTP_PORT", "8007"))
        self.out_schema = Path(e("NIDS_EVENT_SCHEMA_FILE", "/srv/schemas/nids-event.json"))
        self.model_dir = Path(e("NIDS_MODEL_DIR", "/srv/models/flow-xgb"))
        t = e("NIDS_MLSCORE_THRESHOLD", "")
        self.threshold = float(t) if t else None          # default: the model's own threshold
        # v2.5 registry, canary, drift
        self.model_registry = e("NIDS_MODEL_REGISTRY", "")       # e.g. http://mlflow:5000; empty: baked model only
        self.model_name = e("NIDS_MODEL_NAME", "flow-xgb")
        self.registry_poll = float(e("NIDS_MODEL_POLL_SECONDS", "10"))
        self.registry_wait = float(e("NIDS_MODEL_REGISTRY_WAIT_SECONDS", "60"))
        self.cache_dir = Path(e("NIDS_MODEL_CACHE", "/var/lib/nids/mlscore/models"))
        self.canary_percent = max(0.0, min(100.0, float(e("NIDS_MLSCORE_CANARY_PERCENT", "0"))))
        self.drift_reference = int(e("NIDS_DRIFT_REFERENCE_FLOWS", "600"))
        self.drift_window = int(e("NIDS_DRIFT_WINDOW_FLOWS", "300"))
        self.drift_threshold = float(e("NIDS_DRIFT_PSI_THRESHOLD", "0.25"))
        self.state_file = e("NIDS_MLSCORE_STATE", "")
        self.save_seconds = float(e("NIDS_MLSCORE_SAVE_SECONDS", "10"))
        # deployment learn mode: these sensors' would-be alerts become benign training rows (nids_core/learnmode.py)
        self.learn_sensors = learn_sensors(e("NIDS_ML_LEARN_SENSORS", ""))
        lf = e("NIDS_MLSCORE_LEARN_FILE", "")
        self.learn_file = Path(lf) if lf else None
        self.learn_warmup = float(e("NIDS_ML_LEARN_WARMUP_SECONDS", "900"))


def canary_bucket(uid: str) -> float:
    """Deterministic 0-100 bucket of an event uid: the same flow always takes the same route."""
    return int(hashlib.sha256(uid.encode()).hexdigest()[:8], 16) % 10000 / 100


class MLScoreService(TxService):
    def __init__(self, cfg: Config, scorer: Scorer | None = None, manager: ModelManager | None = None):
        super().__init__(cfg, Stats(scored=0, flagged=0, model="", threshold=0.0, score_buckets={},
                                    model_source="", registry_ok=False, challenger="", canary_percent=0.0,
                                    canary_routed=0, shadow_scored=0, shadow_flagged=0, shadow_agree=0,
                                    shadow_disagree=0, model_swaps=0, drift_state="", drift_reference_ready=False,
                                    drift_windows=0, drift_alerts=0, drift_warmup_skipped=0, drift_psi_max=0.0, drift_psi={}, saves=0,
                                    learn_sensors=sorted(cfg.learn_sensors), learn_scored=0, learn_recorded=0,
                                    learn_dropped=0))
        self.validator = jsonschema.Draft7Validator(json.loads(cfg.out_schema.read_text(encoding="utf-8")))
        if manager is None:
            reg = Registry(cfg.model_registry) if cfg.model_registry and scorer is None else None
            manager = ModelManager(cfg.model_name, cfg.model_dir, reg, cfg.cache_dir, Scorer, cfg.registry_poll)
            if scorer is not None:                   # tests: a given scorer, no registry
                from nids_core.modelserving import Loaded
                manager.champion = Loaded("champion", "baked", scorer, scorer.version)
            else:
                manager.start(cfg.registry_wait)
        self.models = manager
        self.learn = LearnRecorder(cfg.learn_sensors, cfg.learn_file, "flow-xgb", warmup=cfg.learn_warmup)
        self.contexts: dict[str, FlowContext] = {}
        self.journal: dict[str, FlowContext | None] = {}
        self.buckets = {f"{i / 10:.1f}": 0 for i in range(10)}
        self.drift = self._load_drift()
        self.drift_before: DriftMonitor | None = None
        self.drift_dirty, self.drift_save_now = False, False
        self.last_save = time.monotonic()
        self.stats.set("canary_percent", cfg.canary_percent)
        self.stats.set("drift_threshold", cfg.drift_threshold)
        self._model_stats()
        self._drift_stats()

    # ------------------------------------------------------------------ models
    @property
    def scorer(self) -> Scorer:
        return self.models.champion.scorer

    def _threshold(self, scorer) -> float:
        return self.cfg.threshold if self.cfg.threshold is not None else float(scorer.threshold)

    @property
    def threshold(self) -> float:
        return self._threshold(self.scorer)

    def _model_stats(self) -> None:
        st = self.models.status()
        self.stats.set("model", self.models.champion.label)
        self.stats.set("threshold", self.threshold)
        self.stats.set("model_source", st["source"])
        self.stats.set("registry_ok", st["registry_ok"])
        self.stats.set("challenger", self.models.challenger.label if self.models.challenger else "")
        self.stats.set("score_buckets", dict(self.buckets))

    def background(self) -> list:
        if self.models.registry is None:
            return []
        return [lambda: self.models.poll_forever(lambda: self.running)]

    def run_batch(self) -> int:
        changed = self.models.apply_pending()
        if changed["champion"] or changed["challenger"]:
            self.stats.bump("model_swaps")
        if changed["champion"] or changed["drift_token"] is not None:
            self.drift.reset(self.models.drift_token, self.models.champion.label)    # a new reference
            self.drift_dirty = self.drift_save_now = True
            self._save_drift()
        self._model_stats()
        self.stats.set("registry_ok", self.models.registry_ok)
        return super().run_batch()

    # ------------------------------------------------------------------ drift state
    def _new_drift(self) -> DriftMonitor:
        m = DriftMonitor(ML_FEATURES, self.cfg.drift_reference, self.cfg.drift_window, self.cfg.drift_threshold)
        m.reset(self.models.drift_token, self.models.champion.label)
        return m

    def _load_drift(self) -> DriftMonitor:
        path = Path(self.cfg.state_file) if self.cfg.state_file else None
        if path and path.exists():
            try:
                m = DriftMonitor.from_dict(json.loads(path.read_text(encoding="utf-8")))
                same = (m.model == self.models.champion.label and m.token == self.models.drift_token and
                        m.features == ML_FEATURES and m.reference_size == self.cfg.drift_reference and
                        m.window == self.cfg.drift_window)
                if same:
                    m.threshold = self.cfg.drift_threshold
                    return m
                log.warning("saved drift state is for another model, token or window: new reference")
            except (ValueError, KeyError, TypeError) as ex:
                log.error("unreadable drift state %s: %s", path, ex)
        return self._new_drift()

    def _save_drift(self) -> None:
        if not self.cfg.state_file or not self.drift_dirty:
            return
        path = Path(self.cfg.state_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.drift.to_dict()), encoding="utf-8")
        os.replace(tmp, path)
        self.drift_dirty = self.drift_save_now = False
        self.last_save = time.monotonic()
        self.stats.bump("saves")

    def _drift_stats(self) -> None:
        st = self.drift.status()
        self.stats.set("drift_state", st["state"])
        self.stats.set("drift_reference_ready", self.drift.ready)
        self.stats.set("drift_windows", st["windows"])
        last = st["last"] or {}
        self.stats.set("drift_psi_max", float(last.get("psi_max", 0.0)))
        self.stats.set("drift_psi", {t["feature"]: t["psi"] for t in last.get("top", [])})

    def drift_status(self) -> dict:
        snap = self.stats.snapshot()
        return {**self.drift.status(), "models": self.models.status(), "canary_percent": self.cfg.canary_percent,
                "counters": {k: snap.get(k, 0) for k in ("scored", "flagged", "shadow_scored", "shadow_flagged",
                                                         "shadow_agree", "shadow_disagree", "canary_routed",
                                                         "model_swaps", "drift_alerts")}}

    def _observe_drift(self, row, ev, m) -> list:
        if self.drift_before is None:
            self.drift_before = self.drift.copy()
        was_ready = self.drift.ready
        rep = self.drift.observe(row)
        self.drift_dirty = True
        if self.drift.ready and not was_ready:
            self.drift_save_now = True
        if rep is None:
            return []
        self.drift_save_now = True
        if not rep["drifted"]:
            return []
        det = drift_finding(rep, ev, self.models.champion.label, (m.topic(), m.partition(), m.offset()),
                            self.drift.token)
        self._validate(det)
        self.stats.bump("drift_alerts")
        return [(b"model-drift", det)]

    # ------------------------------------------------------------------ scoring
    def _context(self, sensor: str) -> FlowContext:
        ctx = self.contexts.get(sensor)
        if sensor not in self.journal:
            self.journal[sensor] = copy.deepcopy(ctx)
        if ctx is None:
            ctx = self.contexts[sensor] = FlowContext()
        return ctx

    def _validate(self, det: dict) -> None:
        errs = sorted(self.validator.iter_errors(det), key=lambda er: list(er.path))
        if errs:
            raise InvalidEvent(f"output contract: {'/'.join(map(str, errs[0].path))}: {errs[0].message[:200]}")

    def transform(self, m) -> list[tuple[bytes, dict]]:
        try:
            ev = json.loads(m.value())
        except (ValueError, UnicodeDecodeError) as ex:
            raise InvalidEvent(f"not JSON: {ex}")
        if not isinstance(ev, dict) or "metadata" not in ev:
            raise InvalidEvent("not a common event")
        if not is_flow(ev) or "traffic" not in ev:
            return []
        sensor = ev["metadata"].get("sensor_id", "")
        ctx = self._context(sensor)
        row = ml_vector(ev, ctx.observe(ev))
        if self.learn.active(sensor):              # learn mode: score, record what would alert, never alert
            champ = self.models.champion
            score = champ.scorer.score_matrix([row])[0]
            self.stats.bump("learn_scored")
            if score >= self._threshold(champ.scorer):
                self.learn.record(sensor, row, score, champ.scorer.version)
            return []
        champ, chal = self.models.champion, self.models.challenger
        decider, route = champ, "champion"
        if chal is not None and self.cfg.canary_percent > 0 and \
                canary_bucket(str(ev["metadata"].get("uid", ""))) < self.cfg.canary_percent:
            decider, route = chal, "canary"
            self.stats.bump("canary_routed")
        score = decider.scorer.score_matrix([row])[0]
        threshold = self._threshold(decider.scorer)
        if chal is not None:                       # champion vs challenger on the same row
            other = champ if decider is chal else chal
            oscore = other.scorer.score_matrix([row])[0]
            s_ch, s_cl = (score, oscore) if decider is champ else (oscore, score)
            f_ch, f_cl = s_ch >= self._threshold(champ.scorer), s_cl >= self._threshold(chal.scorer)
            self.stats.bump("shadow_scored")
            self.stats.bump("shadow_flagged", int(f_cl))
            self.stats.bump("shadow_agree" if f_ch == f_cl else "shadow_disagree")
        self.stats.bump("scored")
        self.buckets[f"{min(int(score * 10), 9) / 10:.1f}"] += 1
        # the ct_* context counts are defined over the last CONTEXT_SIZE connections: rows scored while a
        # sensor's ring is still filling (service start) would bias the drift reference, so they are left out
        out = self._observe_drift(row, ev, m) if len(ctx.ring) == ctx.ring.maxlen else []
        if not out and len(ctx.ring) < ctx.ring.maxlen:
            self.stats.bump("drift_warmup_skipped")
        if score < threshold:
            return out
        f = features(ev)
        det = ml_finding(ev, score, decider.label, threshold, {k: round(f[k], 3) for k in EVIDENCE},
                         (m.topic(), m.partition(), m.offset()), decider.scorer.explain(row), row)
        det["ml"]["route"] = route
        self._validate(det)
        self.stats.bump("flagged")
        return [(det["src_endpoint"].get("ip", "").encode(), det), *out]

    def on_commit(self) -> None:
        self.learn.commit()
        self.stats.set("learn_recorded", self.learn.recorded)
        self.stats.set("learn_dropped", self.learn.dropped)
        self.journal.clear()
        self.drift_before = None
        self.stats.set("score_buckets", dict(self.buckets))
        self._drift_stats()
        if self.drift_save_now or (self.drift_dirty and time.monotonic() - self.last_save >= self.cfg.save_seconds):
            self._save_drift()

    def on_abort(self) -> None:
        self.learn.abort()
        for sensor, before in self.journal.items():
            if before is None:
                self.contexts.pop(sensor, None)
            else:
                self.contexts[sensor] = before
        self.journal.clear()
        if self.drift_before is not None:
            self.drift = self.drift_before
            self.drift_before = None

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    svc = MLScoreService(Config())
    signal.signal(signal.SIGTERM, svc.stop)
    serve_health(svc.stats, svc.cfg.http_port, {"/model": lambda: svc.scorer.meta, "/drift": svc.drift_status},
                 name="mlscore")
    svc.run()
