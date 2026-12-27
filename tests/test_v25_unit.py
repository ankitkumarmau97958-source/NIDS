"""v2.5 unit tests: PSI drift monitor, registry-backed serving (champion / challenger, shadow, canary),
drift findings in the flow scorer, retraining decision and registration. (Live: tests/test_v25_live.py.)"""
import json
import shutil
import sys
from pathlib import Path

import jsonschema
import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "mlscore"))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))

import mlscore_service  # noqa: E402
import retrain  # noqa: E402
from nids_core.drift import DRIFT_SID, DriftMonitor, bin_index, fit_bins, psi  # noqa: E402
from nids_core.flowmodel import ML_FEATURES, Scorer  # noqa: E402
from nids_core.modelregistry import CHALLENGER, CHAMPION, NotFound  # noqa: E402
from nids_core.modelserving import DRIFT_RESET_TAG, ModelManager, metadata_metrics  # noqa: E402
from nids_core.ocsf import SCHEMA_VERSION  # noqa: E402
from test_v20_unit import conn  # noqa: E402
from test_v21_unit import Msg  # noqa: E402

MODEL = ROOT / "models" / "flow-xgb"
SCHEMA = json.loads((ROOT / "storage/schemas/nids-event.json").read_text(encoding="utf-8"))
SAMPLE = np.load(MODEL / "holdout_sample.npz")


def benign_rows():
    return SAMPLE["x"][SAMPLE["y"] == 0]


# TC-142 PSI drift monitor --------------------------------------------------------------------------------
def test_tc142_psi_basics():
    e = np.array([0.25, 0.25, 0.5])
    assert psi(e, e) == 0.0
    assert psi(e, np.array([0.5, 0.25, 0.25])) > 0.25          # a real shift
    assert psi(np.array([0.5, 0.5, 0.0]), np.array([0.5, 0.4, 0.1])) > 0.25, "a bin the reference never saw counts"
    edges = fit_bins(np.array([0, 0, 0, 0, 1, 1, 5.0]))
    assert list(bin_index(edges, np.array([0, 0.5, 1, 5, 9]))) == [0, 1, 1, 2, 3], "<= edge, one bin per value"


def test_tc142_same_distribution_is_stable_and_a_shift_is_not():
    rows = benign_rows()
    rng = np.random.default_rng(1)
    idx = rng.permutation(len(rows))
    m = DriftMonitor(ML_FEATURES, reference_size=600, window=300)
    assert all(m.observe(r) is None for r in rows[idx[:600]]) and m.ready
    same = [x for x in (m.observe(r) for r in rows[idx[600:1200]]) if x]
    assert len(same) == 2 and all(not w["drifted"] and w["psi_max"] < 0.15 for w in same), same
    attacks = SAMPLE["x"][SAMPLE["y"] == 1][:600]
    shifted = [x for x in (m.observe(r) for r in attacks) if x]
    assert len(shifted) == 2 and all(w["drifted"] for w in shifted)
    top = shifted[0]["top"]
    assert top == sorted(top, key=lambda t: -t["psi"]) and top[0]["psi"] == shifted[0]["psi_max"]
    assert [w["window"] for w in same + shifted] == [0, 1, 2, 3]


def test_tc142_new_value_of_a_constant_feature_is_drift():
    m = DriftMonitor(("a", "b"), reference_size=50, window=40)
    for i in range(50):
        m.observe([float(i % 5), 0.0])                  # b is always 0 in the reference
    rep = None
    for i in range(40):
        rep = m.observe([float(i % 5), 1.0 if i % 2 else 0.0]) or rep
    assert rep["drifted"] and rep["top"][0]["feature"] == "b"


def test_tc142_state_round_trips_and_copies_are_independent():
    rows = benign_rows()[:700]
    m = DriftMonitor(ML_FEATURES, reference_size=600, window=300)
    for r in rows:
        m.observe(r)
    restored = DriftMonitor.from_dict(json.loads(json.dumps(m.to_dict())))
    snap = m.copy()
    tail = benign_rows()[700:900]
    a = [m.observe(r) for r in tail]
    b = [restored.observe(r) for r in tail]
    assert a == b and m.n == restored.n
    assert snap.n == 100 and snap.fingerprint == m.fingerprint, "a copy does not move with the original"
    with pytest.raises(ValueError):
        m.observe([1.0, 2.0])


# TC-143 registry-backed serving ----------------------------------------------------------------------------
class FakeRegistry:
    """In-memory stand-in for the MLflow REST client (the real one is exercised live, TC-146)."""

    def __init__(self, tmp: Path, up: bool = True):
        import uuid
        self.tmp, self.up = tmp / uuid.uuid4().hex[:8], up
        self.models: dict[str, dict] = {}

    def healthy(self):
        return self.up

    def _m(self, name):
        return self.models.setdefault(name, {"versions": {}, "aliases": {}, "tags": {}})

    def versions(self, name):
        return [{"version": v, **d["mv"]} for v, d in sorted(self._m(name)["versions"].items(), key=lambda x: int(x[0]))]

    def version(self, name, version):
        try:
            return {"version": str(version), **self._m(name)["versions"][str(version)]["mv"]}
        except KeyError:
            raise NotFound(version)

    def register_dir(self, name, model_dir, metrics=None, params=None, tags=None, description=""):
        m = self._m(name)
        v = str(len(m["versions"]) + 1)
        dest = self.tmp / "store" / name / v
        shutil.copytree(model_dir, dest)
        m["versions"][v] = {"dir": dest, "mv": {"run_id": f"run{v}", "tags": [{"key": k, "value": str(x)} for k, x in (tags or {}).items()]},
                            "metrics": dict(metrics or {})}
        return {"version": v, "status": "READY", "run_id": f"run{v}"}

    def run(self, run_id):
        for m in self.models.values():
            for v, d in m["versions"].items():
                if d["mv"]["run_id"] == run_id:
                    return {"data": {"metrics": [{"key": k, "value": x} for k, x in d["metrics"].items()]}}
        raise NotFound(run_id)

    def aliases(self, name):
        return dict(self._m(name)["aliases"])

    def set_alias(self, name, alias, version):
        self._m(name)["aliases"][alias] = str(version)

    def delete_alias(self, name, alias):
        self._m(name)["aliases"].pop(alias, None)

    def by_alias(self, name, alias):
        v = self._m(name)["aliases"].get(alias)
        return None if v is None else self.version(name, v)

    def tags(self, name):
        return dict(self._m(name)["tags"])

    def set_tag(self, name, key, value):
        self._m(name)["tags"][key] = value

    def download(self, name, version, dest):
        shutil.copytree(self._m(name)["versions"][str(version)]["dir"], dest)
        return dest


def manager(tmp_path, reg=None):
    return ModelManager("flow-xgb", MODEL, reg, tmp_path / "cache", Scorer, poll_seconds=0.01)


def test_tc143_bootstrap_registers_the_baked_model_as_champion(tmp_path):
    reg = FakeRegistry(tmp_path)
    mm = manager(tmp_path, reg)
    mm.start(wait_seconds=0)
    assert [v["version"] for v in reg.versions("flow-xgb")] == ["1"] and reg.aliases("flow-xgb") == {CHAMPION: "1"}
    assert mm.source == "registry" and mm.champion.version == "1" and mm.champion.label == "flow-xgb:1+r1"
    assert reg.run("run1")["data"]["metrics"], "evaluation metrics travel with the version"
    mm2 = manager(tmp_path, reg)                     # a second start does not register again
    mm2.start(wait_seconds=0)
    assert len(reg.versions("flow-xgb")) == 1


def test_tc143_registry_down_serves_the_baked_model(tmp_path):
    mm = manager(tmp_path, FakeRegistry(tmp_path, up=False))
    mm.registry.versions = lambda name: (_ for _ in ()).throw(OSError("connection refused"))
    mm.start(wait_seconds=0)
    assert mm.source == "baked" and mm.champion.label == "flow-xgb:1" and "registry" in mm.last_error


def test_tc143_alias_moves_are_staged_and_applied_between_batches(tmp_path):
    reg = FakeRegistry(tmp_path)
    mm = manager(tmp_path, reg)
    mm.start(wait_seconds=0)
    reg.register_dir("flow-xgb", MODEL)
    reg.set_alias("flow-xgb", CHALLENGER, "2")
    mm.poll_once()
    assert mm.challenger is None, "nothing changes until the service applies it"
    ch = mm.apply_pending()
    assert ch["challenger"] and mm.challenger.version == "2" and mm.challenger.label == "flow-xgb:1+r2"
    reg.set_alias("flow-xgb", CHAMPION, "2")             # promotion: challenger == champion
    mm.poll_once()
    ch = mm.apply_pending()
    assert ch["champion"] and ch["challenger"] and mm.champion.version == "2" and mm.challenger is None
    reg.set_tag("flow-xgb", DRIFT_RESET_TAG, "t1")
    mm.poll_once()
    assert mm.apply_pending()["drift_token"] == "t1" and mm.apply_pending()["drift_token"] is None


def test_tc143_a_tampered_registry_download_is_refused(tmp_path):
    reg = FakeRegistry(tmp_path)
    mm = manager(tmp_path, reg)
    mm.start(wait_seconds=0)
    reg.register_dir("flow-xgb", MODEL)
    onnx = reg._m("flow-xgb")["versions"]["2"]["dir"] / "model.onnx"
    raw = bytearray(onnx.read_bytes())
    raw[-1] ^= 0xFF
    onnx.write_bytes(bytes(raw))
    reg.set_alias("flow-xgb", CHAMPION, "2")
    mm.poll_once()
    assert mm.registry_ok is False and "digest" in mm.last_error and mm.champion.version == "1"


# TC-144 the scorer: shadow, canary, drift findings ------------------------------------------------------
def service(tmp_path, reg=None, **env):
    cfg = mlscore_service.Config({"NIDS_EVENT_SCHEMA_FILE": str(ROOT / "storage/schemas/nids-event.json"),
                                  "NIDS_MODEL_DIR": str(MODEL), "NIDS_MLSCORE_STATE": str(tmp_path / "drift.json"),
                                  "NIDS_DRIFT_REFERENCE_FLOWS": "60", "NIDS_DRIFT_WINDOW_FLOWS": "30", **env})
    mm = manager(tmp_path, reg or FakeRegistry(tmp_path))
    mm.start(wait_seconds=0)
    return mlscore_service.MLScoreService(cfg, manager=mm)


def flows(n, start=0, big=False):
    """Stationary synthetic traffic: sources drawn from a fixed pool, so the connection-context counts keep one
    distribution from call to call (only `big` changes it)."""
    rng = np.random.default_rng(abs(start) + 7)
    out = []
    for i in range(n):
        ev = conn(f"10.0.0.{int(rng.integers(1, 9))}", "198.51.100.9", 443, start + i,
                  out=150_000 if big else 300 + i % 9, inn=400 if big else 9000 + 37 * (i % 11), dur=4.0 if big else 0.2)
        out.append(ev)
    return out


def batch(svc, evs, base=0):
    outs = []
    for i, ev in enumerate(evs):
        outs += svc.transform(Msg(ev, base + i))
    svc.on_commit()
    return outs


def test_tc144_shadow_scores_the_challenger_without_alerting(tmp_path):
    reg = FakeRegistry(tmp_path)
    svc = service(tmp_path, reg, NIDS_MLSCORE_THRESHOLD="0.0")
    reg.register_dir("flow-xgb", MODEL)
    reg.set_alias("flow-xgb", CHALLENGER, "2")
    svc.models.poll_once()
    svc.models.apply_pending()
    out = [d for _, d in batch(svc, flows(5)) if d["finding_info"]["analytic"]["uid"] == "4100001"]
    assert len(out) == 5 and {d["ml"]["model"] for d in out} == {"flow-xgb:1+r1"} and {d["ml"]["route"] for d in out} == {"champion"}
    s = svc.stats.snapshot()
    assert s["shadow_scored"] == 5 and s["shadow_agree"] == 5 and s["canary_routed"] == 0
    for d in out:
        jsonschema.validate(d, SCHEMA)


def test_tc144_canary_routes_a_deterministic_share(tmp_path):
    reg = FakeRegistry(tmp_path)
    svc = service(tmp_path, reg, NIDS_MLSCORE_THRESHOLD="0.0", NIDS_MLSCORE_CANARY_PERCENT="25")
    reg.register_dir("flow-xgb", MODEL)
    reg.set_alias("flow-xgb", CHALLENGER, "2")
    svc.models.poll_once()
    svc.models.apply_pending()
    evs = flows(400)
    out = [d for _, d in batch(svc, evs) if d["finding_info"]["analytic"]["uid"] == "4100001"]
    canary = [d for d in out if d["ml"]["route"] == "canary"]
    assert 60 <= len(canary) <= 140 and {d["ml"]["model"] for d in canary} == {"flow-xgb:1+r2"}
    want = {e["metadata"]["uid"] for e in evs if mlscore_service.canary_bucket(e["metadata"]["uid"]) < 25}
    assert {d["ml"]["source_event_uid"] for d in canary} == want, "same flow, same route"


def test_tc144_drift_finding_when_inputs_shift_and_none_when_stable(tmp_path):
    # PSI noise of a same-distribution window is about (bins - 1) * (1/reference + 1/window): 60 / 30 flows would
    # already read ~0.45, so this uses 400 / 200 (~0.07); 1.01 keeps the classifier from alerting (no TreeSHAP cost)
    svc = service(tmp_path, NIDS_DRIFT_REFERENCE_FLOWS="400", NIDS_DRIFT_WINDOW_FLOWS="200", NIDS_MLSCORE_THRESHOLD="1.01")
    is_drift = (lambda d: d["finding_info"]["analytic"]["uid"] == str(DRIFT_SID))
    batch(svc, flows(100, start=-1000))          # warm the connection-context rings (ct_* counts) first
    svc.drift.reset("", svc.models.champion.label)
    assert not [d for _, d in batch(svc, flows(400)) if is_drift(d)] and svc.drift.ready     # the reference
    stable = [d for _, d in batch(svc, flows(200, start=1000)) if d["finding_info"]["analytic"]["uid"] == str(DRIFT_SID)]
    assert stable == [] and svc.stats.snapshot()["drift_windows"] == 1
    drifted = [d for _, d in batch(svc, flows(200, start=2000, big=True)) if d["finding_info"]["analytic"]["uid"] == str(DRIFT_SID)]
    assert len(drifted) == 1
    d = drifted[0]
    jsonschema.validate(d, SCHEMA)
    assert d["drift"]["psi_max"] >= d["drift"]["threshold"] and d["drift"]["model"] == "flow-xgb:1+r1"
    assert d["metadata"]["log_name"] == "ml.drift" and d["src_endpoint"]["ip"] == "0.0.0.0" and d["severity_id"] in (3, 4)
    st = svc.stats.snapshot()
    assert st["drift_alerts"] == 1 and st["drift_psi_max"] == d["drift"]["psi_max"] and st["drift_threshold"] == 0.25
    assert json.loads((tmp_path / "drift.json").read_text())["windows"] == 2, "a closed window is saved at once"


def test_tc144_context_warmup_rows_stay_out_of_the_reference(tmp_path):
    svc = service(tmp_path, NIDS_MLSCORE_THRESHOLD="1.01")
    batch(svc, flows(99))
    assert svc.drift.status()["reference_rows"] == 0 and svc.stats.snapshot()["drift_warmup_skipped"] == 99
    batch(svc, flows(5, start=500))
    assert svc.drift.status()["reference_rows"] == 5, "from the 100th connection of the sensor on"


def test_tc144_abort_restores_drift_state_and_restart_resumes_it(tmp_path):
    svc = service(tmp_path)
    batch(svc, flows(170))
    n_before = svc.drift.n
    for i, ev in enumerate(flows(10, start=500)):
        svc.transform(Msg(ev, 900 + i))
    svc.on_abort()
    assert svc.drift.n == n_before, "an aborted batch is re-read, so it must not count twice"
    svc.drift_dirty = True
    svc._save_drift()
    again = service(tmp_path)
    assert again.drift.ready and again.drift.n == n_before and again.drift.fingerprint == svc.drift.fingerprint


def test_tc144_new_champion_or_operator_reset_starts_a_new_reference(tmp_path):
    reg = FakeRegistry(tmp_path)
    svc = service(tmp_path, reg)
    batch(svc, flows(170))
    assert svc.drift.ready
    svc.consumer = type("NoMessages", (), {"consume": lambda self, **kw: []})()
    reg.set_tag("flow-xgb", DRIFT_RESET_TAG, "operator-1")
    svc.models.poll_once()
    assert svc.run_batch() == 0                  # the swap happens at the batch boundary
    assert not svc.drift.ready and svc.drift.token == "operator-1"
    assert json.loads((tmp_path / "drift.json").read_text())["token"] == "operator-1"
    other = service(tmp_path, reg)               # a restart keeps the new reference state
    assert other.drift.token == "operator-1"
    reg.register_dir("flow-xgb", MODEL)
    reg.set_alias("flow-xgb", CHAMPION, "2")
    batch(other, flows(170))
    assert other.drift.ready
    other.consumer = svc.consumer
    other.models.poll_once()
    other.run_batch()
    assert other.models.champion.version == "2" and not other.drift.ready and other.drift.model == "flow-xgb:1+r2"
    assert other.stats.snapshot()["model_swaps"] == 1


# TC-145 retraining --------------------------------------------------------------------------------------
def test_tc145_decide_allows_only_bounded_regressions():
    champ = {"unsw_holdout_20pct.f1": 0.95, "lab_seed2.f1": 0.99, "unsw_holdout_20pct.fpr": 0.02, "lab_seed2.fpr": 0.003}
    assert retrain.decide(champ, dict(champ))["promotable"]
    assert retrain.decide(champ, {**champ, "lab_seed2.f1": 0.986})["promotable"], "within the tolerance"
    bad = retrain.decide(champ, {**champ, "unsw_holdout_20pct.fpr": 0.05})
    assert not bad["promotable"] and not bad["metrics"]["unsw_holdout_20pct.fpr"]["ok"]
    assert not retrain.decide(champ, {k: v for k, v in champ.items() if k != "lab_seed2.f1"})["promotable"]


def test_tc145_retrain_registers_a_challenger_or_promotes(tmp_path, monkeypatch):
    monkeypatch.setattr(retrain, "OUT", tmp_path / "retrain")
    reg = FakeRegistry(tmp_path)
    mm = manager(tmp_path, reg)
    mm.start(wait_seconds=0)

    def fake_train(model_dir, version):
        shutil.copytree(MODEL, model_dir)
        meta = json.loads((model_dir / "metadata.json").read_text())
        meta["version"] = version
        (model_dir / "metadata.json").write_text(json.dumps(meta))
    rep = retrain.retrain(reg, train_fn=fake_train, labels=False)
    assert rep["registered"] == "2" and rep["alias"] == CHALLENGER and rep["decision"]["promotable"]
    assert reg.aliases("flow-xgb") == {CHAMPION: "1", CHALLENGER: "2"}
    rep = retrain.retrain(reg, train_fn=fake_train, labels=False, promote=True)
    assert rep["registered"] == "3" and reg.aliases("flow-xgb") == {CHAMPION: "3"}
    assert metadata_metrics(json.loads((MODEL / "metadata.json").read_text()))["lab_seed2.f1"] > 0.9


# TC-146 (unit part) contract v1.7 and wiring -------------------------------------------------------------
def test_tc146_contract_v1_7_and_frozen_v1_6():
    assert SCHEMA_VERSION >= "1.7"
    assert SCHEMA["properties"]["ml"]["properties"]["route"]["enum"] == ["champion", "canary"]
    assert {"model", "psi_max", "threshold", "top"} <= set(SCHEMA["properties"]["drift"]["required"])
    pub = sorted((ROOT / "tests/contracts/published/v1.6").glob("*.json"))
    assert len(pub) >= 14
    v = jsonschema.Draft7Validator(SCHEMA)
    for f in pub:
        doc = json.loads(f.read_text(encoding="utf-8"))
        assert doc["metadata"]["version"] == "1.6" and not list(v.iter_errors(doc)), f.name


def test_tc146_compose_prometheus_and_dashboard_wiring():
    import yaml
    dc = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    assert dc["mlflow"]["image"].startswith("ghcr.io/mlflow/mlflow:") and "--serve-artifacts" in dc["mlflow"]["command"]
    env = dc["mlscore"]["environment"]
    assert env["NIDS_MODEL_REGISTRY"] == "http://mlflow:5000" and env["NIDS_MLSCORE_STATE"].startswith("/var/lib/nids/mlscore")
    assert dc["mlscore"]["depends_on"]["mlflow"]["condition"] == "service_healthy"
    assert dc["api"]["environment"]["NIDS_MODEL_REGISTRY"] == "http://mlflow:5000"
    rules = yaml.safe_load((ROOT / "ops/prometheus/alerts.yml").read_text(encoding="utf-8"))
    names = {r["alert"]: r for g in rules["groups"] for r in g["rules"]}
    assert "nids_mlscore_drift_psi_max" in names["ModelInputDrift"]["expr"] and "ModelRegistryUnreachable" in names
    import gen_dashboard
    assert any("nids_mlscore_drift_psi_max" in e for e in gen_dashboard.exprs(gen_dashboard.build()))
    import lab
    assert {"nids_mlflow-data", "nids_mlscore-state"} <= set(lab.LOG_VOLUMES), "a fresh lab starts a fresh registry"


def test_tc146_model_registry_setting_does_not_shadow_the_schema_registry():
    cfg = mlscore_service.Config({"NIDS_SCHEMA_REGISTRY": "http://redpanda:8081", "NIDS_MODEL_REGISTRY": "http://mlflow:5000"})
    assert cfg.registry == "http://redpanda:8081" and cfg.model_registry == "http://mlflow:5000"
