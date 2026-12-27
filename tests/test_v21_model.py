"""v2.1 release gate, offline half (TC-118): the shipped ONNX model, scored by the production Scorer, reaches
F1 >= 0.95 on the UNSW-NB15 hold-out (stratified 20 %, the protocol used for training) and on held-out lab
traffic (seed 2) run through real Zeek. Needs the UNSW-NB15 CSVs (README v2.1) and Docker with Zeek."""
import numpy as np
import pytest

import train_flow_model as t
from nids_core.flowmodel import Scorer


def f1(y, p, th):
    yhat = np.asarray(p) >= th
    tp, fp, fn = int((yhat & (y == 1)).sum()), int((yhat & (y == 0)).sum()), int((~yhat & (y == 1)).sum())
    return 2 * tp / (2 * tp + fp + fn)


@pytest.fixture(scope="module")
def scorer():
    return Scorer(t.MODEL_DIR)


def test_tc118_gate_unsw_holdout_f1(scorer):
    t.check_datasets()                                    # present and byte-identical to the training data
    from sklearn.model_selection import train_test_split
    xa, ya, _ = t.load_unsw(t.UNSW_TRAIN)
    xb, yb, _ = t.load_unsw(t.UNSW_TEST)
    xu, yu = np.vstack([xa, xb]), np.concatenate([ya, yb])
    _, x_te, _, y_te = train_test_split(xu, yu, test_size=0.2, stratify=yu, random_state=42)
    score = f1(y_te, scorer.score_matrix(x_te), scorer.threshold)
    print(f"UNSW-NB15 hold-out F1 = {score:.4f} on {len(y_te)} flows")
    assert score >= 0.95


def test_tc118_gate_lab_holdout_f1(scorer):
    import run_zeek
    if not run_zeek.zeek_available():
        pytest.fail("Docker with the Zeek image is required for the v2.1 gate")
    x, y = t.load_lab(2)
    assert y.sum() > 500 and (y == 0).sum() > 500
    p = scorer.score_matrix(x)
    score = f1(y, p, scorer.threshold)
    fpr = float((np.asarray(p)[y == 0] >= scorer.threshold).mean())
    print(f"lab seed-2 F1 = {score:.4f}, FPR = {fpr:.4f}")
    assert score >= 0.95 and fpr <= 0.02
