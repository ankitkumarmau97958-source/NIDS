"""v2.2 release gate, offline half (TC-126): the shipped host-anomaly models, run by the production scorer on
office traffic processed by real Zeek, keep the false-positive rate at or below 1 % of benign host windows on
corpora they never saw (seed 25: benign only; seed 23: benign hosts next to compromised ones), and still find
the attacks. Needs Docker with the Zeek image."""
import numpy as np
import pytest

import train_anomaly_model as t
from nids_core.hostbaseline import AnomalyScorer


@pytest.fixture(scope="module")
def scorer():
    import run_zeek
    if not run_zeek.zeek_available():
        pytest.fail("Docker with the Zeek image is required for the v2.2 gate")
    return AnomalyScorer(t.MODEL_DIR)


def flagged(scorer, x):
    return np.asarray([v["score"] >= 1.0 for v in scorer.score(x)])


@pytest.fixture(scope="module")
def test_corpus(scorer):
    wins, x, frac, _ = t.corpus(t.TEST_SEED)
    return wins, frac, flagged(scorer, x)


def test_tc126_gate_benign_fp_rate_on_unseen_baseline(scorer, test_corpus):
    _, x, frac, _ = t.corpus(25)
    assert not frac.any() and len(x) > 400
    f25 = flagged(scorer, x)
    _, frac23, f23 = test_corpus
    ben = np.concatenate([f25, f23[frac23 == 0]])
    print(f"benign windows: seed 25 FPR {f25.mean():.4f} ({f25.sum()}/{len(f25)}), "
          f"overall {ben.mean():.4f} ({ben.sum()}/{len(ben)})")
    assert ben.mean() <= 0.01 and f25.mean() <= 0.01


def test_tc126_gate_attacks_are_found(test_corpus):
    wins, frac, flag = test_corpus
    att = frac >= 0.5
    hosts: dict[str, bool] = {}
    for w, f, a in zip(wins, flag, att):
        if a:
            hosts[w.entity] = hosts.get(w.entity, False) or bool(f)
    print(f"attack windows recall {flag[att].mean():.3f}, hosts {sum(hosts.values())}/{len(hosts)}")
    assert att.sum() >= 80 and flag[att].mean() >= 0.8
    assert len(hosts) == 9 and sum(hosts.values()) >= 7
