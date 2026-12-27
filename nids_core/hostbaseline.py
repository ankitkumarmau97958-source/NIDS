"""Host baselines and anomaly scoring (v2.2): Isolation Forest + autoencoder over per-host flow windows.

The unit scored is a host window: the last WINDOW connections a host originated. Windows count flows, not
seconds, so offline corpora, replayed PCAPs and live traffic give the same windows whatever the replay speed.

Each window becomes ANOMALY_FEATURES:
  * window features: what the host did (fan-out to destinations and ports, failures, protocol mix, volumes);
  * baseline features: how that differs from the host's own past (destinations and ports it never used
    before, z-scores of its window statistics against an exponentially weighted mean and variance).
    A host's first WARM_WINDOWS windows are "cold": no baseline yet, baseline features are 0 and `cold` is 1.

Both models were trained on benign traffic only (no attack labels). A window is anomalous when BOTH the
Isolation Forest score and the autoencoder reconstruction error exceed their thresholds, each calibrated on a
separate benign corpus; the finding's score is min(iforest / t_iforest, autoencoder / t_autoencoder), so 1.0 is
the alert threshold.
"""
from __future__ import annotations

import copy
import json
import math
from collections import Counter, OrderedDict
from pathlib import Path

from .flowfeatures import features, is_flow
from .flowmodel import ModelError, sha256_file

WINDOW = 10
WARM_WINDOWS = 3
ALPHA = 0.2                  # EWMA weight of the newest window
Z_CLIP = 8.0
MAX_DSTS = 512               # remembered destinations per host (oldest forgotten first)
MAX_PORTS = 256

WINDOW_FEATURES: tuple[str, ...] = (
    "uniq_dst_ratio", "uniq_dport_ratio", "top_dport_share", "low_dport_ratio", "internal_dst_ratio",
    "failed_ratio", "established_ratio", "udp_ratio", "icmp_ratio",
    "mean_log_out", "std_log_out", "mean_log_in", "std_log_in", "mean_log_dur", "mean_log_pkts", "log_out_in",
)
Z_STATS = ("mean_log_out", "mean_log_in", "uniq_dst_ratio", "uniq_dport_ratio", "failed_ratio", "log_out_in")
BASELINE_FEATURES: tuple[str, ...] = ("cold", "new_dst_ratio", "new_dport_ratio", *(f"z_{s}" for s in Z_STATS))
ANOMALY_FEATURES: tuple[str, ...] = WINDOW_FEATURES + BASELINE_FEATURES


def flow_summary(ev: dict) -> dict:
    f = features(ev)
    d = ev.get("dst_endpoint") or {}
    return {"uid": (ev.get("connection_info") or {}).get("uid") or ev["metadata"]["uid"],
            "dst": d.get("ip", ""), "dport": int(d.get("port", 0) or 0), "internal": d.get("zone") == "internal",
            "out": f["ip_bytes_out"], "in": f["ip_bytes_in"], "dur": f["duration_s"], "pkts": f["packets_total"],
            "failed": f["failed"], "established": f["established"], "udp": f["proto_udp"], "icmp": f["proto_icmp"]}


def _mean_std(xs: list[float]) -> tuple[float, float]:
    m = sum(xs) / len(xs)
    return m, math.sqrt(sum((x - m) ** 2 for x in xs) / len(xs))


def window_stats(flows: list[dict]) -> dict[str, float]:
    n = len(flows)
    ports = Counter(fl["dport"] for fl in flows)
    lo, li = _mean_std([math.log1p(fl["out"]) for fl in flows]), _mean_std([math.log1p(fl["in"]) for fl in flows])
    return {
        "uniq_dst_ratio": len({fl["dst"] for fl in flows}) / n, "uniq_dport_ratio": len(ports) / n,
        "top_dport_share": ports.most_common(1)[0][1] / n,
        "low_dport_ratio": sum(1 for fl in flows if 0 < fl["dport"] < 1024) / n,
        "internal_dst_ratio": sum(fl["internal"] for fl in flows) / n,
        "failed_ratio": sum(fl["failed"] for fl in flows) / n,
        "established_ratio": sum(fl["established"] for fl in flows) / n,
        "udp_ratio": sum(fl["udp"] for fl in flows) / n, "icmp_ratio": sum(fl["icmp"] for fl in flows) / n,
        "mean_log_out": lo[0], "std_log_out": lo[1], "mean_log_in": li[0], "std_log_in": li[1],
        "mean_log_dur": sum(math.log1p(fl["dur"]) for fl in flows) / n,
        "mean_log_pkts": sum(math.log1p(fl["pkts"]) for fl in flows) / n,
        "log_out_in": math.log1p(sum(fl["out"] for fl in flows)) - math.log1p(sum(fl["in"] for fl in flows)),
    }


class HostProfile:
    """What one host normally does: destinations and ports it has used, and EWMA mean / variance of its
    window statistics."""

    def __init__(self):
        self.windows = 0
        self.dsts: OrderedDict[str, None] = OrderedDict()
        self.ports: OrderedDict[int, None] = OrderedDict()
        self.mean: dict[str, float] = {}
        self.var: dict[str, float] = {}

    @property
    def cold(self) -> bool:
        return self.windows < WARM_WINDOWS

    def baseline(self, stats: dict, flows: list[dict]) -> dict[str, float]:
        if self.cold:
            return {"cold": 1.0, **dict.fromkeys(BASELINE_FEATURES[1:], 0.0)}
        out = {"cold": 0.0,
               "new_dst_ratio": sum(fl["dst"] not in self.dsts for fl in flows) / len(flows),
               "new_dport_ratio": sum(fl["dport"] not in self.ports for fl in flows) / len(flows)}
        for s in Z_STATS:
            sd = math.sqrt(self.var[s]) + 0.1            # floor: a perfectly regular host is not infinitely sure
            out[f"z_{s}"] = max(-Z_CLIP, min(Z_CLIP, (stats[s] - self.mean[s]) / sd))
        return out

    def learn(self, stats: dict, flows: list[dict]) -> None:
        for fl in flows:
            self.dsts[fl["dst"]] = None
            self.dsts.move_to_end(fl["dst"])
            self.ports[fl["dport"]] = None
            self.ports.move_to_end(fl["dport"])
        while len(self.dsts) > MAX_DSTS:
            self.dsts.popitem(last=False)
        while len(self.ports) > MAX_PORTS:
            self.ports.popitem(last=False)
        for s in Z_STATS:
            if s not in self.mean:
                self.mean[s], self.var[s] = stats[s], 0.0
            else:
                d = stats[s] - self.mean[s]
                self.mean[s] += ALPHA * d
                self.var[s] = (1 - ALPHA) * (self.var[s] + ALPHA * d * d)
        self.windows += 1

    def to_dict(self) -> dict:
        return {"windows": self.windows, "dsts": list(self.dsts), "ports": list(self.ports),
                "mean": self.mean, "var": self.var}

    @classmethod
    def from_dict(cls, d: dict) -> "HostProfile":
        p = cls()
        p.windows = int(d["windows"])
        p.dsts = OrderedDict.fromkeys(d["dsts"])
        p.ports = OrderedDict.fromkeys(int(x) for x in d["ports"])
        p.mean, p.var = dict(d["mean"]), dict(d["var"])
        return p


class HostWindow:
    __slots__ = ("entity", "vector", "stats", "baseline", "uids", "ev", "windows")

    def __init__(self, entity, vector, stats, baseline, uids, ev, windows):
        self.entity, self.vector, self.stats, self.baseline = entity, vector, stats, baseline
        self.uids, self.ev, self.windows = uids, ev, windows


class HostBaselines:
    """Per (sensor, host) pending flows and profile. observe() returns a HostWindow each time a host
    completes WINDOW originated flows; the profile learns the window after it is featurised. Supports
    journaling (snapshot of touched hosts, restored when a batch aborts) and persistence."""

    def __init__(self, window: int = WINDOW, max_hosts: int = 50_000):
        self.window, self.max_hosts = window, max_hosts
        self.pending: dict[str, list[dict]] = {}
        self.profiles: OrderedDict[str, HostProfile] = OrderedDict()
        self.journal: dict[str, tuple] | None = None

    @staticmethod
    def key(ev: dict) -> str | None:
        ip = (ev.get("src_endpoint") or {}).get("ip")
        return f"{ev['metadata'].get('sensor_id', '')}|{ip}" if ip else None

    def begin(self) -> None:
        self.journal = {}

    def _touch(self, k: str) -> None:
        if self.journal is not None and k not in self.journal:
            self.journal[k] = (copy.deepcopy(self.pending.get(k)), copy.deepcopy(self.profiles.get(k)))

    def observe(self, ev: dict) -> HostWindow | None:
        if not is_flow(ev) or "traffic" not in ev:
            return None
        k = self.key(ev)
        if k is None:
            return None
        self._touch(k)
        buf = self.pending.setdefault(k, [])
        buf.append(flow_summary(ev))
        if len(buf) < self.window:
            return None
        flows = self.pending.pop(k)
        prof = self.profiles.get(k)
        if prof is None:
            prof = self.profiles[k] = HostProfile()
        self.profiles.move_to_end(k)
        stats = window_stats(flows)
        base = prof.baseline(stats, flows)
        prof.learn(stats, flows)
        vec = [float(stats[f]) for f in WINDOW_FEATURES] + [float(base[f]) for f in BASELINE_FEATURES]
        return HostWindow(k.split("|", 1)[1], vec, stats, base, [fl["uid"] for fl in flows], ev, prof.windows)

    def commit(self) -> None:
        self.journal = None
        while len(self.profiles) > self.max_hosts:          # forget the longest-idle hosts
            k, _ = self.profiles.popitem(last=False)
            self.pending.pop(k, None)

    def abort(self) -> None:
        for k, (pend, prof) in (self.journal or {}).items():
            if pend is None:
                self.pending.pop(k, None)
            else:
                self.pending[k] = pend
            if prof is None:
                self.profiles.pop(k, None)
            else:
                self.profiles[k] = prof
        self.journal = None

    # ------------------------------------------------------------ persistence (survives restarts)
    def save(self, path: Path) -> None:
        path = Path(path)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"v": 1, "window": self.window, "pending": self.pending,
                                   "profiles": {k: p.to_dict() for k, p in self.profiles.items()}}),
                       encoding="utf-8")
        tmp.replace(path)

    def load(self, path: Path) -> bool:
        path = Path(path)
        if not path.exists():
            return False
        d = json.loads(path.read_text(encoding="utf-8"))
        if d.get("v") != 1 or d.get("window") != self.window:
            return False
        self.pending = {k: list(v) for k, v in d["pending"].items()}
        self.profiles = OrderedDict((k, HostProfile.from_dict(p)) for k, p in d["profiles"].items())
        return True


def host_windows(events: list[dict], window: int = WINDOW) -> list[HostWindow]:
    """All completed host windows of an event stream, in order (training and evaluation)."""
    hb = HostBaselines(window)
    return [w for w in (hb.observe(e) for e in events) if w is not None]


# ------------------------------------------------------------------ scorer
class AnomalyScorer:
    """Runs both ONNX models of a model directory on standardised window features. Refuses models whose
    digests or feature list do not match their metadata or this code."""

    def __init__(self, model_dir: Path):
        import os
        os.environ.setdefault("ORT_DISABLE_TELEMETRY", "1")
        import numpy as np
        import onnxruntime as ort
        if hasattr(ort, "disable_telemetry_events"):
            ort.disable_telemetry_events()
        model_dir = Path(model_dir)
        self.meta = json.loads((model_dir / "metadata.json").read_text(encoding="utf-8"))
        if tuple(self.meta["features"]) != ANOMALY_FEATURES or int(self.meta["window"]) != WINDOW:
            raise ModelError("model was trained on different window features than this code extracts")
        self.sessions = {}
        so = ort.SessionOptions()
        so.intra_op_num_threads = 1
        for name in ("iforest", "autoencoder"):
            path = model_dir / f"{name}.onnx"
            if sha256_file(path) != self.meta["models"][name]["sha256"]:
                raise ModelError(f"{path} does not match its metadata digest")
            self.sessions[name] = ort.InferenceSession(str(path), so, providers=["CPUExecutionProvider"])
        self.mean = np.asarray(self.meta["scaler"]["mean"], dtype=np.float32)
        self.scale = np.asarray(self.meta["scaler"]["scale"], dtype=np.float32)
        self.thresholds = {k: float(v["threshold"]) for k, v in self.meta["models"].items()}
        self.iforest_offset = float(self.meta["models"]["iforest"]["offset"])
        self.explainer = None
        ex = (self.meta.get("explainers") or {}).get("iforest")
        if ex:
            from .treeshap import TreeExplainer
            p = model_dir / ex["file"]
            if sha256_file(p) != ex["sha256"]:
                raise ModelError(f"{p} does not match its metadata digest")
            self.explainer = TreeExplainer(p)
        self.version = f"{self.meta['name']}:{self.meta['version']}"

    def raw_scores(self, rows) -> tuple:
        """(iforest anomaly score, autoencoder reconstruction error) per row; higher = more anomalous."""
        import numpy as np
        x = (np.asarray(rows, dtype=np.float32) - self.mean) / self.scale
        s = self.sessions["iforest"]
        outs = s.run(None, {s.get_inputs()[0].name: x})
        # the ONNX graph returns decision_function = score_samples - offset; the anomaly score is -score_samples,
        # in (0, 1], about 0.5 for ordinary points and towards 1 for isolated ones
        iso = -(np.asarray(outs[1]).reshape(-1) + self.iforest_offset)
        a = self.sessions["autoencoder"]
        rec = np.asarray(a.run(None, {a.get_inputs()[0].name: x})[0]).reshape(x.shape)
        err = ((rec - x) ** 2).mean(axis=1)
        return iso, err

    def explain(self, vector, top: int = 6) -> dict | None:
        """Why a window is anomalous, per feature:
        * iforest: TreeSHAP of the mean isolation path length, sign flipped so that positive = towards anomalous
          (base_path_length - sum(all contributions) = the window's mean path length);
        * autoencoder: the feature's share of the reconstruction error (exact; shares sum to 1).
        Features are ranked by the mean of their two shares of the evidence."""
        if self.explainer is None:
            return None
        import numpy as np
        x = ((np.asarray([vector], dtype=np.float32) - self.mean) / self.scale).astype(np.float32)
        a = self.sessions["autoencoder"]
        rec = np.asarray(a.run(None, {a.get_inputs()[0].name: x})[0]).reshape(x.shape)[0]
        sq = (rec - x[0]) ** 2
        ae = sq / max(float(sq.sum()), 1e-12)
        toward = -self.explainer.shap_values(x)[0]
        pos = np.clip(toward, 0, None)
        iso = pos / max(float(pos.sum()), 1e-12)
        rank = np.argsort(-(ae + iso) / 2)
        keep = rank[:top]
        return {"method": "treeshap+reconstruction", "base_path_length": round(self.explainer.base, 4),
                "top": [{"feature": ANOMALY_FEATURES[i], "value": round(float(vector[i]), 4),
                         "iforest": round(float(toward[i]), 5), "autoencoder": round(float(ae[i]), 4)} for i in keep],
                "other_iforest": round(float(toward[rank[top:]].sum()), 5)}

    def score(self, rows) -> list[dict]:
        if len(rows) == 0:
            return []
        iso, err = self.raw_scores(rows)
        ti, ta = self.thresholds["iforest"], self.thresholds["autoencoder"]
        return [{"iforest": round(float(i), 5), "autoencoder": round(float(e), 5),
                 "score": round(float(min(i / ti, e / ta)), 4)} for i, e in zip(iso, err)]


# ------------------------------------------------------------------ findings
ANOMALY_SID = 4200001
ANOMALY_NS = "4b8c1f2e-7d3a-4e5f-8a6b-9c0d1e2f3a4b"
ANOMALY_THRESHOLD = 1.0


def deviations(w: HostWindow, top: int = 4) -> dict[str, float]:
    """For the analyst: the share of never-seen destinations and ports, then the largest z-scores against the
    host's baseline (empty for a cold host)."""
    out = {k: round(w.baseline[k], 3) for k in ("new_dst_ratio", "new_dport_ratio") if w.baseline[k]}
    zs = sorted(((k, round(v, 3)) for k, v in w.baseline.items() if k.startswith("z_") and abs(v) >= 1),
                key=lambda kv: -abs(kv[1]))
    return {**out, **dict(zs[:top])}


def anomaly_finding(w: HostWindow, s: dict, model: str, thresholds: dict, ref: tuple,
                    explanation: dict | None = None) -> dict:
    import uuid
    from .ocsf import SCHEMA_VERSION, SEVERITY_NAMES
    ev, md = w.ev, w.ev["metadata"]
    sev = 4 if s["score"] >= 2.0 else 3
    return {
        "metadata": {"version": SCHEMA_VERSION, "product": dict(md.get("product") or {"name": "nids"}),
                     "uid": str(uuid.uuid5(uuid.UUID(ANOMALY_NS), f"{model}|{md.get('sensor_id', '')}|{w.entity}|{w.windows}|{md['uid']}")),
                     "sensor_id": md["sensor_id"], "log_name": "ml.anomaly",
                     "original_ref": {"topic": ref[0], "partition": ref[1], "offset": ref[2]}},
        "time": ev["time"], "time_dt": ev["time_dt"],
        "class_uid": 2004, "class_name": "Detection Finding", "category_uid": 2, "activity_id": 1,
        "type_uid": 200401, "severity_id": sev, "severity": SEVERITY_NAMES[sev],
        "src_endpoint": dict(ev["src_endpoint"]), "dst_endpoint": dict(ev["dst_endpoint"]),
        "connection_info": dict(ev["connection_info"]),
        "finding_info": {"uid": "ml:anomaly", "title": f"NIDS anomalous host behaviour ({w.entity})"[:250],
                         "types": ["Machine Learning"],
                         "analytic": {"uid": str(ANOMALY_SID), "name": "NIDS anomalous host behaviour",
                                      "type": "Machine Learning", "version": model.rsplit(":", 1)[-1]}},
        "anomaly": {"model": model, "entity": w.entity, "score": s["score"], "threshold": ANOMALY_THRESHOLD,
                    "scores": {"iforest": s["iforest"], "autoencoder": s["autoencoder"]},
                    "thresholds": dict(thresholds), "window_flows": len(w.uids), "host_windows": w.windows,
                    "cold": bool(w.baseline["cold"]),
                    "window": {k: round(w.stats[k], 3) for k in ("uniq_dst_ratio", "uniq_dport_ratio",
                                                                  "failed_ratio", "mean_log_out", "log_out_in")},
                    "deviations": deviations(w), "evidence_uids": list(w.uids),
                    **({"explanation": explanation} if explanation else {}),
                    "input": [float(v) for v in w.vector]},
    }
