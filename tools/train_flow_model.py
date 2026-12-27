"""Train the v2.1 flow classifier (XGBoost -> ONNX) on UNSW-NB15 + labelled lab traffic.

    python tools/train_flow_model.py            # writes models/flow-xgb/{model.onnx,metadata.json,metrics.json}

Inputs (downloaded once, see README):
  data/datasets/unsw-nb15/UNSW_NB15_training-set.csv   (175,341 rows)
  data/datasets/unsw-nb15/UNSW_NB15_testing-set.csv    (82,332 rows)
Lab corpus: tools/gen_lab_flows.py seeds 1 (train) and 2 (test), run through Zeek (Docker).
Deterministic: fixed seeds, single-threaded training.
"""
from __future__ import annotations

import csv
import json
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from nids_core.flowfeatures import is_flow  # noqa: E402
from nids_core.flowmodel import ML_FEATURES, FlowContext, ml_vector, sha256_file, unsw_event  # noqa: E402

DATA = ROOT / "data" / "datasets" / "unsw-nb15"
UNSW_TRAIN = DATA / "UNSW_NB15_training-set.csv"
UNSW_TEST = DATA / "UNSW_NB15_testing-set.csv"
UNSW_SHA256 = {UNSW_TRAIN.name: "bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa",
               UNSW_TEST.name: "734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559"}
MODEL_DIR = ROOT / "models" / "flow-xgb"
LAB_DIR = ROOT / "data" / "pcaps" / "lab-flows"
PARAMS = {"n_estimators": 400, "max_depth": 8, "learning_rate": 0.1, "subsample": 0.9, "colsample_bytree": 0.9,
          "min_child_weight": 1, "tree_method": "hist", "random_state": 42, "n_jobs": 1, "eval_metric": "logloss"}
THRESHOLD = 0.7      # precision-oriented: UNSW hold-out FPR 2.2 % (5.7 % at 0.5) for -0.006 F1
# Lab flows weigh 20x: UNSW-NB15's benign traffic profile differs from modern web traffic (flows shaped like
# an ordinary HTTPS download are 95 % "Exploits" there), and the lab corpus is what anchors benign web use.
LAB_WEIGHT = 20.0
# v2.4: analyst verdicts (tools/build_training_set.py) are the most trusted labels: each counts like 50 rows
FEEDBACK_WEIGHT = 50.0


def load_feedback() -> tuple[np.ndarray, np.ndarray]:
    """Analyst-labelled flows (true positive = 1, false positive = 0), in this model's feature order."""
    import build_training_set
    x, y, _ = build_training_set.load("flow-xgb")
    return (np.asarray(x, dtype=np.float32).reshape(-1, len(ML_FEATURES)), np.asarray(y, dtype=np.int32))


def check_datasets() -> None:
    for p in (UNSW_TRAIN, UNSW_TEST):
        if not p.exists():
            raise FileNotFoundError(f"{p} missing: see README (v2.1) for the download")
        if sha256_file(p) != UNSW_SHA256[p.name]:
            raise ValueError(f"{p} does not match the expected SHA-256")


def load_unsw(path: Path) -> tuple[np.ndarray, np.ndarray, list[str]]:
    xs, ys, cats = [], [], []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            xs.append(ml_vector(unsw_event(row)))
            ys.append(int(row["label"]))
            cats.append(row["attack_cat"].strip() or "Normal")
    return np.asarray(xs, dtype=np.float32), np.asarray(ys, dtype=np.int32), cats


def load_lab(seed: int) -> tuple[np.ndarray, np.ndarray]:
    import gen_lab_flows
    import run_zeek
    xs, ys = [], []
    for kind, pcap in gen_lab_flows.generate(LAB_DIR, seed).items():
        evs = run_zeek.events(run_zeek.run_zeek(pcap, ROOT / "data" / "output" / "zeek" / pcap.stem))
        ctx = FlowContext()
        for e in evs:                                    # time order, as the live scorer sees them
            if is_flow(e):
                xs.append(ml_vector(e, ctx.observe(e)))
                ys.append(int(gen_lab_flows.is_malicious(e["src_endpoint"].get("ip", ""),
                                                         e["dst_endpoint"].get("ip", ""))))
    return np.asarray(xs, dtype=np.float32), np.asarray(ys, dtype=np.int32)


def metrics(y, p, threshold=THRESHOLD) -> dict:
    from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
    yhat = (np.asarray(p) >= threshold).astype(int)
    neg = y == 0
    return {"n": int(len(y)), "positives": int(y.sum()),
            "f1": round(float(f1_score(y, yhat)), 4), "precision": round(float(precision_score(y, yhat)), 4),
            "recall": round(float(recall_score(y, yhat)), 4), "accuracy": round(float(accuracy_score(y, yhat)), 4),
            "fpr": round(float(yhat[neg].mean()) if neg.any() else 0.0, 4),
            "roc_auc": round(float(roc_auc_score(y, p)), 4)}


def fit(x, y, w=None):
    from xgboost import XGBClassifier
    m = XGBClassifier(**PARAMS)
    m.fit(x, y, sample_weight=w)
    return m


def weights(n_unsw: int, n_lab: int) -> np.ndarray:
    return np.concatenate([np.ones(n_unsw), np.full(n_lab, LAB_WEIGHT)])


def to_onnx(model, path: Path) -> None:
    import onnxmltools
    from onnxmltools.convert.common.data_types import FloatTensorType
    onx = onnxmltools.convert_xgboost(model, initial_types=[("input", FloatTensorType([None, len(ML_FEATURES)]))],
                                      target_opset=15)
    path.write_bytes(onx.SerializeToString())


def main(model_dir: Path | None = None, version: int = 1) -> dict:
    """Train and write the model directory (default: the shipped models/flow-xgb). tools/retrain.py passes a
    candidate directory and the next version number."""
    t0 = time.time()
    out_dir = Path(model_dir) if model_dir else MODEL_DIR
    check_datasets()
    xa, ya, _ = load_unsw(UNSW_TRAIN)
    xb, yb, cats_b = load_unsw(UNSW_TEST)
    xl1, yl1 = load_lab(1)
    xl2, yl2 = load_lab(2)
    print(f"unsw train {xa.shape} test {xb.shape}; lab train {xl1.shape} ({yl1.sum()} attack) "
          f"test {xl2.shape} ({yl2.sum()} attack); {time.time() - t0:.0f}s")

    # protocol A (reported): stratified 80/20 over all of UNSW-NB15 + lab seed 1; lab seed 2 held out
    from sklearn.model_selection import train_test_split
    xu, yu = np.vstack([xa, xb]), np.concatenate([ya, yb])
    xu_tr, xu_te, yu_tr, yu_te = train_test_split(xu, yu, test_size=0.2, stratify=yu, random_state=42)
    xf, yf = load_feedback()
    print(f"analyst feedback: {len(yf)} rows ({int(yf.sum())} true positives)")
    model = fit(np.vstack([xu_tr, xl1, xf]), np.concatenate([yu_tr, yl1, yf]),
                np.concatenate([weights(len(yu_tr), len(yl1)), np.full(len(yf), FEEDBACK_WEIGHT)]))
    report = {"unsw_holdout_20pct": metrics(yu_te, model.predict_proba(xu_te)[:, 1]),
              "lab_seed2": metrics(yl2, model.predict_proba(xl2)[:, 1])}
    # protocol B (informational): official UNSW-NB15 partition, train on training-set, test on testing-set
    off = fit(np.vstack([xa, xl1]), np.concatenate([ya, yl1]), weights(len(ya), len(yl1)))
    pb = off.predict_proba(xb)[:, 1]
    report["unsw_official_split"] = metrics(yb, pb)
    per_cat = {}
    for c in sorted(set(cats_b)):
        idx = np.array([x == c for x in cats_b])
        hit = (pb[idx] >= THRESHOLD).mean()
        per_cat[c] = {"n": int(idx.sum()), ("detected" if c != "Normal" else "flagged"): round(float(hit), 4)}
    report["unsw_official_per_category"] = per_cat

    out_dir.mkdir(parents=True, exist_ok=True)
    onnx_path = out_dir / "model.onnx"
    to_onnx(model, onnx_path)
    # parity: ONNX Runtime must reproduce XGBoost on held-out rows
    import onnxruntime as ort
    sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    out = [o.name for o in sess.get_outputs() if "prob" in o.name.lower()][0]
    sample = xu_te[:5000]
    diff = float(np.abs(sess.run([out], {"input": sample})[0][:, 1] - model.predict_proba(sample)[:, 1]).max())
    assert diff < 1e-4, f"ONNX parity failed: max |diff| = {diff}"
    import onnxmltools
    import xgboost

    from nids_core import treeshap
    # TreeSHAP explainer (v2.3): per-leaf paths with training covers; must agree with XGBoost's own SHAP
    exp_path = out_dir / "explainer.npz"
    treeshap.save(treeshap.from_xgboost(model.get_booster(), len(ML_FEATURES)), exp_path)
    ex = treeshap.TreeExplainer(exp_path)
    ref = model.get_booster().predict(xgboost.DMatrix(sample[:200]), pred_contribs=True)
    shap_diff = float(np.abs(ex.shap_values(sample[:200]) - ref[:, :-1]).max())
    assert shap_diff < 1e-3 and abs(ex.base - float(ref[0, -1])) < 1e-4, f"TreeSHAP parity failed: {shap_diff}"
    meta = {"name": "flow-xgb", "version": int(version), "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "task": "binary: malicious flow", "features": list(ML_FEATURES), "threshold": THRESHOLD,
            "sha256": sha256_file(onnx_path), "params": PARAMS,
            "training_data": {"unsw-nb15": UNSW_SHA256, "unsw_rows_used": int(len(yu_tr)),
                              "lab_seed": 1, "lab_rows": int(len(yl1)),
                              "feedback": {"rows": int(len(yf)), "true_positive": int(yf.sum()),
                                           "weight": FEEDBACK_WEIGHT}},
            "metrics": report, "onnx_parity_max_abs_diff": diff,
            "explainer": {"file": exp_path.name, "sha256": sha256_file(exp_path), "method": "treeshap",
                          "output": "log-odds", "base": ex.base, "parity_max_abs_diff": shap_diff},
            "libs": {"xgboost": xgboost.__version__, "onnxmltools": onnxmltools.__version__}}
    (out_dir / "metadata.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    # a fixed held-out sample (+ expected scores) lets tests check the shipped model without the datasets
    rng = np.random.default_rng(7)
    pick = rng.choice(len(xu_te), 2000, replace=False)
    lab_pick = rng.choice(len(xl2), min(1000, len(xl2)), replace=False)
    xs = np.vstack([xu_te[pick], xl2[lab_pick]])
    ys = np.concatenate([yu_te[pick], yl2[lab_pick]])
    np.savez_compressed(out_dir / "holdout_sample.npz", x=xs, y=ys, p=model.predict_proba(xs)[:, 1])
    print(json.dumps(report, indent=2))
    print(f"done in {time.time() - t0:.0f}s; parity {diff:.2e}")
    return meta


if __name__ == "__main__":
    main()
