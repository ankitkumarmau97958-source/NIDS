"""Train the v2.2 host-anomaly detectors (Isolation Forest + autoencoder -> ONNX) on benign office traffic.

    python tools/train_anomaly_model.py        # writes models/host-anomaly/{iforest,autoencoder}.onnx, metadata.json

Corpora (tools/gen_office.py, run through Zeek in Docker): seed 21 trains (benign only, no labels used),
seed 22 calibrates the thresholds (benign only), seed 23 evaluates (benign hosts plus compromised hosts and
external attackers). Deterministic: fixed seeds, single-threaded.

Window labels for evaluation: benign = no attack flow in the window; attack = at least half attack flows;
windows in between are reported but not scored.
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from nids_core.flowmodel import sha256_file  # noqa: E402
from nids_core.hostbaseline import (ANOMALY_FEATURES, WINDOW, AnomalyScorer, host_windows)  # noqa: E402

MODEL_DIR = Path(os.environ["NIDS_ANOMALY_OUT"]) if os.environ.get("NIDS_ANOMALY_OUT") else ROOT / "models" / "host-anomaly"
OFFICE_DIR = ROOT / "data" / "pcaps" / "office"
TRAIN_SEED, CALIB_SEED, TEST_SEED = 21, 22, 23
# Thresholds are quantiles of the scores of benign calibration windows. The autoencoder is the sharper detector
# (it sees how features co-vary); the Isolation Forest confirms. A window is anomalous when both exceed.
QUANTILES = {"autoencoder": 0.995, "iforest": 0.90}
IFOREST = {"n_estimators": 200, "max_samples": 256, "random_state": 42, "n_jobs": 1}
AUTOENCODER = {"hidden_layer_sizes": (16, 6, 16), "activation": "tanh", "alpha": 1e-4, "max_iter": 600,
               "random_state": 42, "early_stopping": True, "validation_fraction": 0.1, "n_iter_no_change": 25}


def corpus(seed: int):
    """Host windows of one corpus and, per window, the fraction of its flows that are attacks."""
    import gen_office
    import run_zeek
    pcap = OFFICE_DIR / f"office_s{seed}.pcap"
    plan = None
    if not pcap.exists():
        pcap, plan = gen_office.generate(OFFICE_DIR, seed)
    evs = run_zeek.events(run_zeek.run_zeek(pcap, ROOT / "data" / "output" / "zeek" / pcap.stem))
    attack_uid = {(e.get("connection_info") or {}).get("uid") for e in evs
                  if gen_office.is_attack(e["src_endpoint"].get("ip", ""), e["dst_endpoint"].get("ip", ""))}
    wins = host_windows(evs)
    x = np.asarray([w.vector for w in wins], dtype=np.float32)
    frac = np.asarray([sum(u in attack_uid for u in w.uids) / len(w.uids) for w in wins])
    return wins, x, frac, pcap


def load_feedback() -> tuple[np.ndarray, int]:
    """v2.4: windows analysts marked false positive are normal by definition, so they join the benign training
    data; true positives are counted (the detectors stay unsupervised)."""
    import build_training_set
    x, y, _ = build_training_set.load("host-anomaly")
    x = np.asarray(x, dtype=np.float32).reshape(-1, len(ANOMALY_FEATURES))
    y = np.asarray(y, dtype=np.int32)
    return x[y == 0], int((y == 1).sum())


def to_onnx(model, n: int, opset: dict):
    from skl2onnx import convert_sklearn
    from skl2onnx.common.data_types import FloatTensorType
    return convert_sklearn(model, initial_types=[("input", FloatTensorType([None, n]))], target_opset=opset)


def evaluate(scorer: AnomalyScorer, wins, x, frac) -> dict:
    s = scorer.score(x)
    flag = np.asarray([v["score"] >= 1.0 for v in s])
    ben, att = frac == 0, frac >= 0.5
    by_entity: dict[str, list[bool]] = {}
    for w, f, a in zip(wins, flag, att):
        if a:
            by_entity.setdefault(w.entity, []).append(bool(f))
    return {"windows": int(len(x)), "benign_windows": int(ben.sum()), "attack_windows": int(att.sum()),
            "mixed_windows": int((~ben & ~att).sum()),
            "benign_fpr": round(float(flag[ben].mean()), 4) if ben.any() else 0.0,
            "attack_recall": round(float(flag[att].mean()), 4) if att.any() else 0.0,
            "attacking_hosts": len(by_entity),
            "attacking_hosts_detected": sum(any(v) for v in by_entity.values()),
            "per_host_recall": {k: round(sum(v) / len(v), 3) for k, v in sorted(by_entity.items())}}


def main() -> dict:
    from sklearn.ensemble import IsolationForest
    from sklearn.neural_network import MLPRegressor
    t0 = time.time()
    _, xtr, ftr, ptr = corpus(TRAIN_SEED)
    assert not ftr.any(), "training corpus must be benign"
    xfp, n_tp = load_feedback()
    print(f"analyst feedback: {len(xfp)} false-positive windows join the benign training data ({n_tp} true positives)")
    xtr = np.vstack([xtr, xfp]) if len(xfp) else xtr
    mean, scale = xtr.mean(axis=0), xtr.std(axis=0)
    scale[scale < 1e-6] = 1.0
    z = (xtr - mean) / scale
    iso = IsolationForest(**IFOREST).fit(z)
    ae = MLPRegressor(**AUTOENCODER).fit(z, z)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    for name, m in (("iforest", iso), ("autoencoder", ae)):
        onx = to_onnx(m, z.shape[1], {"": 17, "ai.onnx.ml": 3})
        (MODEL_DIR / f"{name}.onnx").write_bytes(onx.SerializeToString())
    # ONNX parity with scikit-learn on the training windows
    meta = {"name": "host-anomaly", "version": 1, "window": WINDOW, "features": list(ANOMALY_FEATURES),
            "scaler": {"mean": [float(v) for v in mean], "scale": [float(v) for v in scale]},
            "models": {n: {"sha256": sha256_file(MODEL_DIR / f"{n}.onnx"), "threshold": 1.0}
                       for n in ("iforest", "autoencoder")}}
    meta["models"]["iforest"]["offset"] = float(iso.offset_)
    # TreeSHAP explainer of the forest's mean path length (v2.3), on the standardised features it sees
    from nids_core import treeshap
    exp_path = MODEL_DIR / "iforest_explainer.npz"
    treeshap.save(treeshap.from_isolation_forest(iso), exp_path)
    ex = treeshap.TreeExplainer(exp_path)
    from sklearn.ensemble._iforest import _average_path_length
    c = float(_average_path_length(np.array([iso.max_samples_]))[0])
    eh = -np.log2(-iso.score_samples(z[:200])) * c                    # mean path length per window
    acc = float(np.abs(ex.shap_values(z[:200]).sum(axis=1) + ex.base - eh).max())
    assert acc < 1e-3, f"TreeSHAP local accuracy failed: {acc}"
    meta["explainers"] = {"iforest": {"file": exp_path.name, "sha256": sha256_file(exp_path), "method": "treeshap",
                                      "output": "mean path length (shorter = more anomalous)", "base": ex.base,
                                      "local_accuracy_max_abs_diff": acc},
                          "autoencoder": {"method": "per-feature share of the reconstruction error (exact)"}}
    (MODEL_DIR / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8", newline="\n")
    sc = AnomalyScorer(MODEL_DIR)
    iso_onnx, err_onnx = sc.raw_scores(xtr)
    assert np.abs(iso_onnx + iso.score_samples(z)).max() < 1e-4, "iforest ONNX parity"
    assert np.abs(err_onnx - ((ae.predict(z) - z) ** 2).mean(axis=1)).max() < 1e-3, "autoencoder ONNX parity"
    # thresholds on a separate benign corpus
    wc, xc, fc, pc = corpus(CALIB_SEED)
    assert not fc.any(), "calibration corpus must be benign"
    iso_c, err_c = sc.raw_scores(xc)
    meta["models"]["iforest"]["threshold"] = float(np.quantile(iso_c, QUANTILES["iforest"]))
    meta["models"]["autoencoder"]["threshold"] = float(np.quantile(err_c, QUANTILES["autoencoder"]))
    (MODEL_DIR / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8", newline="\n")
    sc = AnomalyScorer(MODEL_DIR)
    wt, xt, ft, pt = corpus(TEST_SEED)
    meta["metrics"] = {"calibration": evaluate(sc, wc, xc, fc), "test": evaluate(sc, wt, xt, ft)}
    meta["params"] = {"iforest": IFOREST, "autoencoder": {**AUTOENCODER, "hidden_layer_sizes": list(
        AUTOENCODER["hidden_layer_sizes"])}, "quantiles": QUANTILES, "decision": "both models above threshold"}
    meta["training"] = {"corpora": {p.name: sha256_file(p) for p in (ptr, pc, pt)},
                        "train_windows": int(len(xtr)), "feedback_false_positive_windows": int(len(xfp)),
                        "feedback_true_positives": n_tp, "autoencoder_iterations": int(ae.n_iter_),
                        "seconds": round(time.time() - t0, 1)}
    (MODEL_DIR / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8", newline="\n")
    np.savez_compressed(MODEL_DIR / "test_sample.npz", x=xt[:400], expected=np.asarray(
        [v["score"] for v in sc.score(xt[:400])], dtype=np.float32))
    return meta


if __name__ == "__main__":
    m = main()
    print(json.dumps(m["metrics"], indent=2))
