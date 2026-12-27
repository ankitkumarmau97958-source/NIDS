"""v2.3 unit tests (no lab): exact TreeSHAP, the shipped explainers, explanations on findings, contract v1.5
(TC-131 .. TC-133). The live gate (every ML alert explained, shown in the console) is test_v23_live.py."""
import itertools
import json
import math
import shutil
import sys
import time
from pathlib import Path

import jsonschema
import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

from nids_core import treeshap  # noqa: E402
from nids_core.flowmodel import ML_FEATURES, ModelError, Scorer  # noqa: E402
from nids_core.hostbaseline import ANOMALY_FEATURES, AnomalyScorer  # noqa: E402
from nids_core.ocsf import SCHEMA_VERSION  # noqa: E402

FLOW = ROOT / "models" / "flow-xgb"
ANOM = ROOT / "models" / "host-anomaly"
SCHEMA = json.loads((ROOT / "storage/schemas/nids-event.json").read_text(encoding="utf-8"))


# TC-131 TreeSHAP is exact --------------------------------------------------------------------------------
def brute_force_shap(arrays: dict, x: np.ndarray) -> np.ndarray:
    """Shapley values by enumerating every coalition, with the path-dependent value function
    v(S) = sum over leaves of value * prod over path features (1[x follows] if in S else zero fraction)."""
    feat, zero, lo, hi, val = (arrays[k] for k in ("feat", "zero", "lo", "hi", "value"))
    le = bool(arrays["le"])
    n = int(arrays["n_features"])
    follows = np.where(feat >= 0, (lo < x[feat.clip(0)]) & (x[feat.clip(0)] <= hi) if le
                       else (lo <= x[feat.clip(0)]) & (x[feat.clip(0)] < hi), True)

    def v(s: set) -> float:
        w = np.where(feat < 0, 1.0, np.where(np.isin(feat, list(s)), follows.astype(float), zero))
        return float((w.prod(axis=1) * val).sum())
    phi = np.zeros(n)
    for i in range(n):
        others = [j for j in range(n) if j != i]
        for k in range(n):
            for s in itertools.combinations(others, k):
                wgt = math.factorial(k) * math.factorial(n - k - 1) / math.factorial(n)
                phi[i] += wgt * (v(set(s) | {i}) - v(set(s)))
    return phi


def toy_paths():
    """Two hand-made trees over 4 features, with a feature repeated on a path."""
    t1 = [[(0, 0.5, True, 0.6), (1, 1.0, True, 0.5)], [(0, 0.5, True, 0.6), (1, 1.0, False, 0.5)],
          [(0, 0.5, False, 0.4), (0, 2.0, True, 0.75)], [(0, 0.5, False, 0.4), (0, 2.0, False, 0.25)]]
    v1 = [1.0, -2.0, 0.5, 3.0]
    t2 = [[(2, 0.0, True, 0.3), (3, 5.0, True, 0.9)], [(2, 0.0, True, 0.3), (3, 5.0, False, 0.1)],
          [(2, 0.0, False, 0.7), (1, -1.0, True, 0.2)], [(2, 0.0, False, 0.7), (1, -1.0, False, 0.8)]]
    v2 = [0.2, 4.0, -1.0, 0.7]
    return t1 + t2, v1 + v2


@pytest.mark.parametrize("le", [False, True])
def test_tc131_treeshap_equals_brute_force_shapley(le):
    paths, values = toy_paths()
    arrays = treeshap._merge(paths, values, 4, 0.0, le)
    ex = treeshap.TreeExplainer(arrays=arrays)
    rng = np.random.default_rng(3)
    for x in rng.normal(scale=2.0, size=(25, 4)).astype(np.float32):
        assert np.allclose(ex.shap_values(x)[0], brute_force_shap(arrays, x), atol=1e-9)


def test_tc131_local_accuracy_and_null_player_padding():
    paths, values = toy_paths()
    arrays = treeshap._merge(paths, values, 6, 0.0, False)        # features 4, 5 never used
    arrays["base"] = np.float64(sum(v * np.prod([p[3] for p in path]) for path, v in zip(paths, values)))
    ex = treeshap.TreeExplainer(arrays=arrays)
    x = np.asarray([0.7, 0.2, -0.5, 9.0, 1.0, 1.0], dtype=np.float32)
    phi = ex.shap_values(x)[0]
    out = sum(v for path, v in zip(paths, values)
              if all((x[f] < t) == left for f, t, left, _ in path))
    assert phi.sum() + ex.base == pytest.approx(out)
    assert phi[4] == phi[5] == 0.0


def test_tc131_matches_xgboost_and_isolation_forest():
    xgb = pytest.importorskip("xgboost")
    from sklearn.ensemble import IsolationForest
    rng = np.random.default_rng(0)
    x = rng.normal(size=(1500, 8)).astype(np.float32)
    y = ((x[:, 0] + x[:, 1] * x[:, 2]) > 0).astype(int)
    m = xgb.XGBClassifier(n_estimators=30, max_depth=5, n_jobs=1, random_state=1).fit(x, y)
    ex = treeshap.TreeExplainer(arrays=treeshap.from_xgboost(m.get_booster(), 8))
    ref = m.get_booster().predict(xgb.DMatrix(x[:40]), pred_contribs=True)
    assert np.abs(ex.shap_values(x[:40]) - ref[:, :-1]).max() < 1e-4 and ex.base == pytest.approx(ref[0, -1], abs=1e-5)
    iso = IsolationForest(n_estimators=30, max_samples=64, random_state=0).fit(x)
    ie = treeshap.TreeExplainer(arrays=treeshap.from_isolation_forest(iso))
    from sklearn.ensemble._iforest import _average_path_length
    eh = -np.log2(-iso.score_samples(x[:40])) * _average_path_length(np.array([64]))[0]
    assert np.abs(ie.shap_values(x[:40]).sum(axis=1) + ie.base - eh).max() < 1e-9


# TC-132 shipped explainers ----------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def flow():
    return Scorer(FLOW)


@pytest.fixture(scope="module")
def anom():
    return AnomalyScorer(ANOM)


def test_tc132_flow_explanation_adds_up_to_the_onnx_score(flow):
    meta = flow.meta["explainer"]
    assert meta["method"] == "treeshap" and meta["parity_max_abs_diff"] < 1e-3
    d = np.load(FLOW / "holdout_sample.npz")
    x = d["x"][:60]
    p = np.asarray(flow.score_matrix(x))
    for row, s in zip(x, p):
        e = flow.explain(row)
        assert len(e["top"]) == 6 and [t["feature"] for t in e["top"]] == sorted(
            (t["feature"] for t in e["top"]), key=lambda f: -abs(next(c["contribution"] for c in e["top"] if c["feature"] == f)))
        assert all(t["feature"] in ML_FEATURES for t in e["top"])
        if 1e-4 < s < 1 - 1e-4:                         # float32 probabilities saturate near 0 and 1
            total = e["base"] + sum(t["contribution"] for t in e["top"]) + e["other"]
            assert total == pytest.approx(math.log(s / (1 - s)), abs=0.01)


def test_tc132_anomaly_explanation_is_consistent(anom):
    from sklearn.ensemble._iforest import _average_path_length
    c = float(_average_path_length(np.array([anom.meta["params"]["iforest"]["max_samples"]]))[0])
    x = np.load(ANOM / "test_sample.npz")["x"][:40]
    iso, _ = anom.raw_scores(x)
    for row, s in zip(x, iso):
        e = anom.explain(row)
        assert len(e["top"]) == 6 and all(t["feature"] in ANOMALY_FEATURES for t in e["top"])
        assert all(0 <= t["autoencoder"] <= 1 for t in e["top"]) and sum(t["autoencoder"] for t in e["top"]) <= 1.0001
        z = ((row - anom.mean) / anom.scale).astype(np.float32)
        toward = -anom.explainer.shap_values(z)[0]
        assert e["base_path_length"] - toward.sum() == pytest.approx(-math.log2(s) * c, abs=1e-3)


def test_tc132_tampered_explainers_are_refused(tmp_path):
    for src, name, cls in ((FLOW, "explainer.npz", Scorer), (ANOM, "iforest_explainer.npz", AnomalyScorer)):
        d = tmp_path / src.name
        shutil.copytree(src, d)
        with open(d / name, "ab") as fh:
            fh.write(b"\0")
        with pytest.raises(ModelError):
            cls(d)


def test_tc132_explanations_are_fast_enough_for_the_pipeline(flow, anom):
    """A batch made only of flagged flows must explain in under half the lab's stall watchdog (45 s)."""
    import yaml
    sys.path.insert(0, str(ROOT / "services" / "mlscore"))
    import mlscore_service
    batch = mlscore_service.Config({}).batch_max
    stall = float(yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
                  ["services"]["mlscore"]["environment"]["NIDS_MLSCORE_STALL_SECONDS"])
    x = np.load(FLOW / "holdout_sample.npz")["x"][:20]
    t = time.perf_counter()
    for row in x:
        flow.explain(row)
    per = (time.perf_counter() - t) / len(x)
    assert per * batch < stall / 2, f"{per * 1000:.0f} ms per explanation x {batch}"
    # host anomaly: at most one explanation per closed window (WINDOW flows), so a batch of all-alerting windows
    # costs batch / WINDOW explanations; same bound against the anomaly service's own watchdog
    sys.path.insert(0, str(ROOT / "services" / "anomaly"))
    import anomaly_service
    from nids_core.hostbaseline import WINDOW
    acfg = anomaly_service.Config({})
    astall = float(yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
                   ["services"]["anomaly"]["environment"]["NIDS_ANOMALY_STALL_SECONDS"])
    xa = np.load(ANOM / "test_sample.npz")["x"][:20]
    t = time.perf_counter()
    for row in xa:
        anom.explain(row)
    aper = (time.perf_counter() - t) / len(xa)
    assert aper * (acfg.batch_max / WINDOW) < astall / 2, f"{aper * 1000:.0f} ms per explanation"


# TC-133 findings and contract -------------------------------------------------------------------------------
def test_tc133_contract_v1_5_adds_explanations_only():
    assert SCHEMA_VERSION >= "1.5"
    assert "explanation" in SCHEMA["properties"]["ml"]["properties"]
    assert "explanation" in SCHEMA["properties"]["anomaly"]["properties"]
    assert "explanation" not in SCHEMA["properties"]["ml"]["required"]
    assert len(list((ROOT / "tests/contracts/published/v1.4").glob("*.json"))) >= 14


def test_tc133_flow_findings_carry_explanations():
    import test_v21_unit as v21
    svc = v21.service(NIDS_MLSCORE_THRESHOLD="0.0")
    det = svc.transform(v21.Msg(v21.conn("10.0.0.5", "198.51.100.9", 443, 0), 1))[0][1]
    jsonschema.validate(det, SCHEMA)
    e = det["ml"]["explanation"]
    assert e["method"] == "treeshap" and len(e["top"]) == 6 and e["output"] == "log-odds"


def test_tc133_anomaly_findings_carry_explanations():
    import test_v22_unit as v22
    svc = v22.service()
    host, hist, attack = v22.real_host()
    out = [d for i, ev in enumerate(hist + attack) for d in svc.transform(v22.Msg(ev, i))]
    assert len(out) == 1
    det = out[0][1]
    jsonschema.validate(det, SCHEMA)
    e = det["anomaly"]["explanation"]
    assert e["method"] == "treeshap+reconstruction" and len(e["top"]) == 6
    feats = [t["feature"] for t in e["top"]]
    assert {"failed_ratio", "z_failed_ratio", "uniq_dport_ratio", "new_dport_ratio"} & set(feats), feats


def test_tc133_images_ship_the_explainers():
    assert "explainer.npz" in (ROOT / "services/mlscore/Dockerfile").read_text(encoding="utf-8")
    assert "iforest_explainer.npz" in (ROOT / "services/anomaly/Dockerfile").read_text(encoding="utf-8")
    ui = (ROOT / "web-ui/src/components/AlertDrawer.tsx").read_text(encoding="utf-8")
    assert 'data-testid="alert-explanation"' in ui and 'data-testid="explain-row"' in ui
