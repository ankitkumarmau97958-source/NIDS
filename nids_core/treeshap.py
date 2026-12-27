"""Exact path-dependent TreeSHAP (Lundberg et al., 2018) for tree ensembles, vectorised over leaves with numpy.

An explainer is exported at training time as flat per-leaf arrays (explainer.npz, digest in the model metadata):

    value[L]       leaf output (already scaled as the ensemble sums it)
    feat[L, D]     distinct features on the leaf's path, -1 = padding
    zero[L, D]     "zero fraction" of each path feature: product over the path's splits on that feature of
                   cover(child taken) / cover(parent), the share of training data that followed this path
    lo[L, D], hi[L, D]
                   the interval a sample's feature value must lie in to follow the path (all splits merged)
    base           expected model output (the SHAP base value)
    le             split rule: True for "x <= t goes left" (scikit-learn), False for "x < t" (XGBoost)

For a sample x, a path feature's "one fraction" is 1 when x satisfies its interval, else 0. Each leaf's
contribution is then the Shapley value of a product game over its path features (EXTEND / UNWIND of the
paper's Algorithm 2). Padding entries have zero = one = 1: such a player never changes the game, so it adds
nothing and leaves everyone else's Shapley value unchanged. Results satisfy local accuracy:
base + sum(phi) = model output.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np


class TreeExplainer:
    def __init__(self, path: Path | None = None, arrays: dict | None = None):
        a = arrays if arrays is not None else dict(np.load(path, allow_pickle=False))
        self.value = np.asarray(a["value"], dtype=np.float64)
        self.feat = np.asarray(a["feat"], dtype=np.int32)
        self.zero = np.asarray(a["zero"], dtype=np.float64)
        self.lo = np.asarray(a["lo"], dtype=np.float32)
        self.hi = np.asarray(a["hi"], dtype=np.float32)
        self.base = float(np.asarray(a["base"]))
        self.le = bool(np.asarray(a["le"]))
        self.n_features = int(np.asarray(a["n_features"]))
        # group leaves by the number of distinct features on their path, so short paths carry no padding
        n_real = (self.feat >= 0).sum(axis=1)
        self.groups = []
        for d in sorted(set(n_real.tolist())):
            sel = n_real == d
            if d == 0:                                    # single-leaf tree: no feature gets credit
                continue
            self.groups.append((self.feat[sel, :d], self.zero[sel, :d], self.lo[sel, :d], self.hi[sel, :d],
                                self.value[sel]))

    def shap_values(self, x) -> np.ndarray:
        """phi[n, n_features] for samples x[n, n_features] (float32, as the model sees them)."""
        x = np.atleast_2d(np.asarray(x, dtype=np.float32))
        return np.stack([self._one(row) for row in x])

    def _one(self, x: np.ndarray) -> np.ndarray:
        phi = np.zeros(self.n_features)
        for g in self.groups:
            phi += self._group(x, *g)
        return phi

    def _group(self, x, feat, zero, lo, hi, value) -> np.ndarray:
        L, D = feat.shape
        xv = x[feat]                                              # (L, D) value of each path feature
        inside = (lo < xv) & (xv <= hi) if self.le else (lo <= xv) & (xv < hi)
        one = inside.astype(np.float64)                           # one fraction: 1 if x follows the path
        # EXTEND: path weights of the product game; element 0 is the root dummy (zero = one = 1)
        n = D + 1
        pw = np.zeros((L, n + 1))
        pw[:, 0] = 1.0
        for d in range(1, n):                                     # add path element d-1 at unique depth d
            z, o = zero[:, d - 1], one[:, d - 1]
            for i in range(d - 1, -1, -1):
                pw[:, i + 1] += o * pw[:, i] * (i + 1) / (d + 1)
                pw[:, i] = z * pw[:, i] * (d - i) / (d + 1)
        ud = D
        # UNWIND every element at once ((L, D) arrays); one fractions are 0 or 1
        has_o = inside
        has_z = zero != 0
        safe_z = np.where(has_z, zero, 1.0)
        total = np.zeros((L, D))
        nxt = np.repeat(pw[:, ud:ud + 1], D, axis=1)
        for i in range(ud - 1, -1, -1):
            p_i = pw[:, i:i + 1]
            tmp = nxt * ((ud + 1) / (i + 1))
            total = np.where(has_o, total + tmp,
                             np.where(has_z, total + (p_i / safe_z) * ((ud + 1) / (ud - i)), total))
            nxt = np.where(has_o, p_i - tmp * zero * ((ud - i) / (ud + 1)), nxt)
        contrib = total * (one - zero) * value[:, None]
        return np.bincount(feat.ravel(), weights=contrib.ravel(), minlength=self.n_features)


# ------------------------------------------------------------------ exporters (training time only)
def _merge(paths: list[list[tuple]], values: list[float], n_features: int, base: float, le: bool) -> dict:
    """paths[l] = [(feature, threshold, went_left, cover_ratio), ...] root to leaf."""
    depth = max((len({p[0] for p in path}) for path in paths), default=1) or 1
    L = len(paths)
    feat = np.full((L, depth), -1, dtype=np.int32)
    zero = np.ones((L, depth))
    lo = np.full((L, depth), -np.inf, dtype=np.float32)
    hi = np.full((L, depth), np.inf, dtype=np.float32)
    for li, path in enumerate(paths):
        slots: dict[int, int] = {}
        for f, t, left, ratio in path:
            k = slots.setdefault(f, len(slots))
            feat[li, k] = f
            zero[li, k] *= ratio
            if left:
                hi[li, k] = min(hi[li, k], np.float32(t))
            else:
                lo[li, k] = max(lo[li, k], np.float32(t))
    return {"value": np.asarray(values, dtype=np.float64), "feat": feat, "zero": zero, "lo": lo, "hi": hi,
            "base": np.float64(base), "le": np.bool_(le), "n_features": np.int32(n_features)}


def _expected(paths, values) -> float:
    """Cover-weighted mean output of one tree (product of cover ratios along each path)."""
    return float(sum(v * np.prod([p[3] for p in path]) for path, v in zip(paths, values)))


def from_xgboost(booster, n_features: int) -> dict:
    """XGBoost booster (binary:logistic) -> explainer arrays in margin (log-odds) units. Splits: x < t goes
    'yes'; our features are never missing, so the missing branch is ignored."""
    import json

    import xgboost
    # XGBoost's own bias term = base margin + expected tree outputs; recover the base margin from it
    bias = float(booster.predict(xgboost.DMatrix(np.zeros((1, n_features), dtype=np.float32)), pred_contribs=True)[0, -1])
    paths, values, expected = [], [], 0.0
    for dump in booster.get_dump(dump_format="json", with_stats=True):
        tree = json.loads(dump)
        tp, tv = [], []

        def walk(node, path):
            if "leaf" in node:
                tp.append(path)
                tv.append(float(node["leaf"]))
                return
            f = int(node["split"].lstrip("f"))
            kids = {c["nodeid"]: c for c in node["children"]}
            for child_id, left in ((node["yes"], True), (node["no"], False)):
                c = kids[child_id]
                walk(c, path + [(f, float(node["split_condition"]), left, float(c["cover"]) / float(node["cover"]))])
        walk(tree, [])
        expected += _expected(tp, tv)
        paths += tp
        values += tv
    return _merge(paths, values, n_features, bias, le=False)


def from_isolation_forest(iso) -> dict:
    """scikit-learn IsolationForest -> explainer of the mean path length E[h(x)] (what score_samples maps
    through 2^(-E[h]/c)); a feature that shortens the path (negative phi) pushes towards anomalous."""
    from sklearn.ensemble._iforest import _average_path_length
    paths, values, expected = [], [], 0.0
    n_trees = len(iso.estimators_)
    for est, feats in zip(iso.estimators_, iso.estimators_features_):
        t = est.tree_
        tp, tv = [], []

        def walk(node, depth, path):
            if t.children_left[node] == -1:
                n = t.n_node_samples[node]
                tp.append(path)
                tv.append((depth + float(_average_path_length(np.array([n]))[0])) / n_trees)
                return
            f = int(feats[t.feature[node]])
            for child, left in ((t.children_left[node], True), (t.children_right[node], False)):
                walk(child, depth + 1, path + [(f, float(t.threshold[node]), left,
                                                t.n_node_samples[child] / t.n_node_samples[node])])
        walk(0, 0, [])
        expected += _expected(tp, tv)
        paths += tp
        values += tv
    return _merge(paths, values, iso.n_features_in_, expected, le=True)


def save(arrays: dict, path: Path) -> None:
    np.savez_compressed(path, **arrays)
