"""Model-input drift (v2.5): Population Stability Index per feature, reference vs tumbling windows.

PSI = sum over bins of (a - e) * ln(a / e), with e the bin's share in the reference and a its share in the window
(both floored at EPS, so a bin the reference never saw still counts). The usual reading is < 0.1 stable,
0.1-0.25 moderate shift, >= 0.25 significant shift. A window drifts when any feature reaches the threshold.

Bins are the reference's deciles, deduplicated, so a feature with few distinct values (flags, protocol one-hots,
small counts) gets one bin per value rather than ten empty ones. Values are binned "<= edge", which keeps the
reference's most common value (often 0) in a bin of its own, separate from anything larger.

Reference: the first `reference_size` rows after a (re)set, i.e. this site's traffic under the model in service,
not the public training data, which no site's traffic resembles feature by feature. A new champion model, or an
operator's reset, starts a new reference. The state is small and JSON-serialisable (persisted by the service).
"""
from __future__ import annotations

import hashlib
import json

import numpy as np

EPS = 1e-4
DEFAULT_THRESHOLD = 0.25


def fit_bins(column: np.ndarray, bins: int = 10) -> np.ndarray:
    # quantiles taken from observed values (no interpolation): edges sit on values the reference really has
    qs = np.quantile(column, np.linspace(0, 1, bins + 1)[1:-1], method="inverted_cdf") if len(column) else np.array([])
    return np.unique(np.concatenate([qs, [column.max()]])) if len(column) else np.array([0.0])


def bin_index(edges: np.ndarray, x: np.ndarray) -> np.ndarray:
    """Bin of each value: 0 for x <= edges[0], i for edges[i-1] < x <= edges[i], len(edges) above the last."""
    return np.searchsorted(edges, x, side="left")


def proportions(counts: np.ndarray) -> np.ndarray:
    n = counts.sum()
    p = counts / n if n else np.zeros_like(counts, dtype=float)
    return np.maximum(p, EPS)


def psi(expected: np.ndarray, actual: np.ndarray) -> float:
    e, a = np.maximum(expected, EPS), np.maximum(actual, EPS)
    return float(np.sum((a - e) * np.log(a / e)))


class DriftMonitor:
    """Feed rows one at a time with observe(); it returns a window report each time a window completes."""

    def __init__(self, features: tuple[str, ...] | list[str], reference_size: int = 600, window: int = 300,
                 threshold: float = DEFAULT_THRESHOLD, bins: int = 10, top: int = 5):
        self.features = tuple(features)
        self.reference_size, self.window, self.threshold = int(reference_size), int(window), float(threshold)
        self.bins, self.top = int(bins), int(top)
        self.reset("")

    # ------------------------------------------------------------------ state
    def reset(self, token: str, model: str = "") -> None:
        self.token, self.model = token, model
        self.ref_rows: list[list[float]] = []
        self.edges: list[np.ndarray] | None = None
        self.expected: list[np.ndarray] | None = None
        self.counts: list[np.ndarray] | None = None
        self.n = 0
        self.windows = 0
        self.last: dict | None = None
        self.fingerprint = ""

    @property
    def ready(self) -> bool:
        return self.edges is not None

    def _fit(self) -> None:
        x = np.asarray(self.ref_rows, dtype=float)
        self.edges = [fit_bins(x[:, j], self.bins) for j in range(x.shape[1])]
        self.expected = [proportions(np.bincount(bin_index(e, x[:, j]), minlength=len(e) + 1).astype(float))
                         for j, e in enumerate(self.edges)]
        self.counts = [np.zeros(len(e) + 1) for e in self.edges]
        self.ref_rows = []
        h = hashlib.sha256(json.dumps([e.round(9).tolist() for e in self.edges]).encode())
        h.update(f"{self.token}|{self.model}".encode())
        self.fingerprint = h.hexdigest()[:16]

    def observe(self, row) -> dict | None:
        if len(row) != len(self.features):
            raise ValueError(f"row has {len(row)} values, monitor expects {len(self.features)}")
        if not self.ready:
            self.ref_rows.append([float(v) for v in row])
            if len(self.ref_rows) >= self.reference_size:
                self._fit()
            return None
        for j, v in enumerate(row):
            self.counts[j][int(bin_index(self.edges[j], np.asarray([float(v)]))[0])] += 1
        self.n += 1
        if self.n < self.window:
            return None
        return self._close_window()

    def _close_window(self) -> dict:
        values = [psi(self.expected[j], proportions(self.counts[j])) for j in range(len(self.features))]
        order = sorted(range(len(values)), key=lambda j: -values[j])
        rep = {"window": self.windows, "flows": self.n, "psi_max": round(max(values), 4),
               "threshold": self.threshold, "drifted": max(values) >= self.threshold,
               "features_drifted": sum(v >= self.threshold for v in values),
               "top": [{"feature": self.features[j], "psi": round(values[j], 4)} for j in order[:self.top]],
               "reference": self.fingerprint, "reference_size": self.reference_size}
        self.windows += 1
        self.counts = [np.zeros_like(c) for c in self.counts]
        self.n = 0
        self.last = rep
        return rep

    def status(self) -> dict:
        return {"state": "monitoring" if self.ready else "collecting_reference",
                "reference_rows": self.reference_size if self.ready else len(self.ref_rows),
                "reference_size": self.reference_size, "window": self.window, "window_rows": self.n,
                "windows": self.windows, "threshold": self.threshold, "token": self.token, "model": self.model,
                "reference": self.fingerprint, "last": self.last}

    # ------------------------------------------------------------------ snapshot / persistence
    def to_dict(self) -> dict:
        return {"features": list(self.features), "reference_size": self.reference_size, "window": self.window,
                "threshold": self.threshold, "bins": self.bins, "top": self.top, "token": self.token,
                "model": self.model, "ref_rows": self.ref_rows,
                "edges": None if self.edges is None else [e.tolist() for e in self.edges],
                "expected": None if self.expected is None else [e.tolist() for e in self.expected],
                "counts": None if self.counts is None else [c.tolist() for c in self.counts],
                "n": self.n, "windows": self.windows, "last": self.last, "fingerprint": self.fingerprint}

    @classmethod
    def from_dict(cls, d: dict) -> "DriftMonitor":
        m = cls(d["features"], d["reference_size"], d["window"], d["threshold"], d["bins"], d.get("top", 5))
        m.token, m.model = d.get("token", ""), d.get("model", "")
        m.ref_rows = [list(r) for r in d.get("ref_rows") or []]
        arr = (lambda xs: None if xs is None else [np.asarray(x, dtype=float) for x in xs])
        m.edges, m.expected, m.counts = arr(d.get("edges")), arr(d.get("expected")), arr(d.get("counts"))
        m.n, m.windows, m.last, m.fingerprint = int(d.get("n", 0)), int(d.get("windows", 0)), d.get("last"), \
            d.get("fingerprint", "")
        return m

    def copy(self) -> "DriftMonitor":
        return DriftMonitor.from_dict(json.loads(json.dumps(self.to_dict())))


# ------------------------------------------------------------------ findings
DRIFT_SID = 4300001
DRIFT_NS = "4b7e2d19-6c3a-4f58-8e21-9d0c7a6b5e43"
UNSPECIFIED = "0.0.0.0"          # drift concerns a model's whole input, not one flow: no endpoints


def drift_finding(rep: dict, ev: dict, model: str, ref: tuple, token: str = "") -> dict:
    """Detection Finding for a drifted window. `ev` is the flow that closed the window (time, sensor)."""
    import uuid
    from .ocsf import SCHEMA_VERSION, SEVERITY_NAMES
    md = ev["metadata"]
    sev = 4 if rep["psi_max"] >= 2 * rep["threshold"] else 3
    lead = rep["top"][0]
    return {
        "metadata": {"version": SCHEMA_VERSION, "product": dict(md.get("product") or {"name": "nids"}),
                     "uid": str(uuid.uuid5(uuid.UUID(DRIFT_NS), f"{model}|{rep['reference']}|{token}|{rep['window']}")),
                     "sensor_id": md["sensor_id"], "log_name": "ml.drift",
                     "original_ref": {"topic": ref[0], "partition": ref[1], "offset": ref[2]}},
        "time": ev["time"], "time_dt": ev["time_dt"],
        "class_uid": 2004, "class_name": "Detection Finding", "category_uid": 2, "activity_id": 1,
        "type_uid": 200401, "severity_id": sev, "severity": SEVERITY_NAMES[sev],
        "src_endpoint": {"ip": UNSPECIFIED}, "dst_endpoint": {"ip": UNSPECIFIED},
        "connection_info": {"protocol_name": "other"},
        "finding_info": {"uid": "ml:drift",
                         "title": f"NIDS model input drift ({model}: PSI {rep['psi_max']:.2f} on {lead['feature']})"[:250],
                         "types": ["Machine Learning", "Model Drift"],
                         "analytic": {"uid": str(DRIFT_SID), "name": "NIDS model input drift", "type": "Machine Learning",
                                      "version": model.rsplit(":", 1)[-1]}},
        "drift": {"model": model, "method": "psi", "psi_max": rep["psi_max"], "threshold": rep["threshold"],
                  "features_drifted": rep["features_drifted"], "window": rep["window"], "window_flows": rep["flows"],
                  "reference": rep["reference"], "reference_size": rep["reference_size"],
                  "top": [dict(t) for t in rep["top"]]},
    }
