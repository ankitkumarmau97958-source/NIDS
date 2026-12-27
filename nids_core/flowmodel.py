"""Flow classifier (v2.1): the model's feature subset, the UNSW-NB15 -> common-event mapping, and the ONNX scorer.

Train/serve parity: the training rows (UNSW-NB15, lab PCAPs through Zeek) and the live flows all become common
events v1.3, and both go through `flowfeatures.features()`. The model uses only the features both sources
can provide: volumes at IP level, packets, duration, protocol, detected service and connection state. It
never uses IPs, ports, zones or TCP flag history, which the UNSW-NB15 partition files do not carry. Nor
does it use the detected service: in UNSW-NB15 the service is almost a label proxy (every ssl / dhcp flow
is an attack, 99 % of ssh flows are benign), which would flag ordinary HTTPS and miss SSH brute force.
"""
from __future__ import annotations

import hashlib
import json
from collections import deque
from pathlib import Path

from .flowfeatures import CONN_STATES, features

# UNSW-NB15 connection-context counts over the last 100 connections (current one included). The dataset
# ships them precomputed; FlowContext computes the same counts for lab and live flows.
CT_FEATURES = ("ct_srv_src", "ct_dst_ltm", "ct_src_ltm", "ct_src_dport_ltm", "ct_dst_sport_ltm", "ct_dst_src_ltm",
               "ct_srv_dst")
CONTEXT_SIZE = 100

BASE_FEATURES: tuple[str, ...] = (
    "duration_s", "log_duration", "packets_out", "packets_in", "packets_total", "packets_ratio_out", "packets_per_s",
    "ip_bytes_out", "ip_bytes_in", "ip_bytes_ratio_out", "mean_ip_pkt_out", "mean_ip_pkt_in", "ip_bytes_per_s",
    "log_ip_bytes_out", "log_ip_bytes_in",
    "proto_tcp", "proto_udp", "proto_icmp", "proto_other",
    "failed", "established", *(f"state_{s}" for s in CONN_STATES),
)
ML_FEATURES: tuple[str, ...] = BASE_FEATURES + CT_FEATURES

# Argus (UNSW-NB15) transaction state -> nearest Zeek conn_state
ARGUS_TO_ZEEK = {
    ("tcp", "FIN"): "SF", ("tcp", "CON"): "S1", ("tcp", "INT"): "S0", ("tcp", "REQ"): "S0", ("tcp", "RST"): "RSTO",
    ("tcp", "ACC"): "S1", ("tcp", "CLO"): "SF",
    ("udp", "CON"): "SF", ("udp", "INT"): "S0", ("udp", "REQ"): "S0", ("udp", "FIN"): "SF",
}


def zeek_state(proto: str, argus_state: str) -> str:
    proto, st = proto.lower(), argus_state.upper()
    if (proto, st) in ARGUS_TO_ZEEK:
        return ARGUS_TO_ZEEK[(proto, st)]
    if st in ("CON", "FIN", "CLO"):
        return "SF"
    if st in ("INT", "REQ"):
        return "S0"
    return "OTH"


class FlowContext:
    """The last CONTEXT_SIZE flows (src, dst, sport, dport, service); observe() returns the ct_* counts
    for a new flow, itself included, as UNSW-NB15 defines them."""

    def __init__(self, size: int = CONTEXT_SIZE):
        self.ring: deque = deque(maxlen=size)

    @staticmethod
    def key(ev: dict) -> tuple:
        s, d = ev.get("src_endpoint") or {}, ev.get("dst_endpoint") or {}
        svc = str((ev.get("connection_info") or {}).get("app_proto", "") or "-").split(",")[0].strip().lower() or "-"
        return s.get("ip", ""), d.get("ip", ""), int(s.get("port", 0) or 0), int(d.get("port", 0) or 0), svc

    def observe(self, ev: dict) -> dict:
        k = self.key(ev)
        self.ring.append(k)
        src, dst, sport, dport, svc = k
        c = dict.fromkeys(CT_FEATURES, 0)
        for s2, d2, sp2, dp2, sv2 in self.ring:
            c["ct_srv_src"] += sv2 == svc and s2 == src
            c["ct_dst_ltm"] += d2 == dst
            c["ct_src_ltm"] += s2 == src
            c["ct_src_dport_ltm"] += s2 == src and dp2 == dport
            c["ct_dst_sport_ltm"] += d2 == dst and sp2 == sport
            c["ct_dst_src_ltm"] += s2 == src and d2 == dst
            c["ct_srv_dst"] += sv2 == svc and d2 == dst
        return c


def unsw_event(row: dict) -> dict:
    """One UNSW-NB15 partition row -> the parts of a common event that flow features read."""
    def num(k):
        try:
            return max(float(row.get(k, 0) or 0), 0.0)
        except ValueError:
            return 0.0
    proto = str(row.get("proto", "")).strip().lower()
    svc = str(row.get("service", "")).strip().lower()
    return {
        "class_uid": 4001, "metadata": {"log_name": "zeek.conn"},
        "duration": int(round(num("dur") * 1000)),
        "traffic": {"packets_out": int(num("spkts")), "packets_in": int(num("dpkts")),
                    "ip_bytes_out": int(num("sbytes")), "ip_bytes_in": int(num("dbytes"))},
        "status_code": zeek_state(proto, str(row.get("state", ""))),
        "connection_info": {"protocol_name": proto, **({"app_proto": svc} if svc and svc != "-" else {})},
        "src_endpoint": {}, "dst_endpoint": {},
        "_ct": {k: num(k) for k in CT_FEATURES},       # precomputed by the dataset
    }


def ml_vector(ev: dict, ct: dict | None = None) -> list[float]:
    """Model input row: flow features + context counts (from `ct`, else the event's precomputed `_ct`)."""
    f = features(ev)
    ct = ct if ct is not None else (ev.get("_ct") or {})
    return [f[k] for k in BASE_FEATURES] + [float(ct.get(k, 0)) for k in CT_FEATURES]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class ModelError(Exception):
    pass


class Scorer:
    """ONNX Runtime scorer for a model directory (model.onnx + metadata.json). Refuses a model whose digest or
    feature list does not match the metadata or this code."""

    def __init__(self, model_dir: Path):
        import os
        os.environ.setdefault("ORT_DISABLE_TELEMETRY", "1")   # must be set before onnxruntime is imported
        import onnxruntime as ort
        if hasattr(ort, "disable_telemetry_events"):
            ort.disable_telemetry_events()       # no usage telemetry from a security sensor
        model_dir = Path(model_dir)
        self.meta = json.loads((model_dir / "metadata.json").read_text(encoding="utf-8"))
        onnx_path = model_dir / "model.onnx"
        if sha256_file(onnx_path) != self.meta["sha256"]:
            raise ModelError(f"{onnx_path} does not match its metadata digest")
        if tuple(self.meta["features"]) != ML_FEATURES:
            raise ModelError("model was trained on a different feature list than this code extracts")
        self.threshold = float(self.meta["threshold"])
        self.version = f"{self.meta['name']}:{self.meta['version']}"
        so = ort.SessionOptions()
        so.intra_op_num_threads = 1
        self.session = ort.InferenceSession(str(onnx_path), so, providers=["CPUExecutionProvider"])
        self.input = self.session.get_inputs()[0].name
        outs = self.session.get_outputs()
        self.prob_output = next((o.name for o in outs if "prob" in o.name.lower()), outs[-1].name)
        self.explainer = None
        ex = self.meta.get("explainer")
        if ex:
            from .treeshap import TreeExplainer
            p = model_dir / ex["file"]
            if sha256_file(p) != ex["sha256"]:
                raise ModelError(f"{p} does not match its metadata digest")
            self.explainer = TreeExplainer(p)

    def explain(self, row, top: int = 6) -> dict | None:
        """TreeSHAP of one feature row in log-odds: base + sum(top) + other = logit(score)."""
        if self.explainer is None:
            return None
        import numpy as np
        phi = self.explainer.shap_values(np.asarray([row], dtype=np.float32))[0]
        order = np.argsort(-np.abs(phi))
        keep = order[:top]
        return {"method": "treeshap", "output": "log-odds", "base": round(self.explainer.base, 5),
                "top": [{"feature": ML_FEATURES[i], "value": round(float(row[i]), 4),
                         "contribution": round(float(phi[i]), 5)} for i in keep],
                "other": round(float(phi[order[top:]].sum()), 5)}

    def score_matrix(self, rows) -> list[float]:
        """Malicious-class probability for each feature row."""
        import numpy as np
        if len(rows) == 0:
            return []
        x = np.asarray(rows, dtype=np.float32)
        probs = self.session.run([self.prob_output], {self.input: x})[0]
        if isinstance(probs, list):            # ZipMap output: list of {class: prob}
            return [float(p.get(1, p.get("1", 0.0))) for p in probs]
        probs = np.asarray(probs)
        return [float(v) for v in (probs[:, 1] if probs.ndim == 2 else probs)]

    def score_events(self, events: list[dict], context: "FlowContext | None" = None) -> list[float]:
        """Score flows in arrival order; `context` carries the connection history between calls."""
        ctx = context if context is not None else FlowContext()
        return self.score_matrix([ml_vector(e, ctx.observe(e)) for e in events])


# ------------------------------------------------------------------ findings
ML_SID = 4100001
ML_NS = "8d2f6a3c-1e4b-4c5d-9a7e-2b3c4d5e6f70"


def severity_for(score: float) -> int:
    """OCSF severity: High at >= 0.9, else Medium."""
    return 4 if score >= 0.9 else 3


def ml_finding(ev: dict, score: float, model: str, threshold: float, top: dict | None, ref: tuple,
               explanation: dict | None = None, row: list | None = None) -> dict:
    import uuid
    from .ocsf import SCHEMA_VERSION, SEVERITY_NAMES
    md = ev["metadata"]
    sev = severity_for(score)
    return {
        "metadata": {"version": SCHEMA_VERSION, "product": dict(md.get("product") or {"name": "nids"}),
                     "uid": str(uuid.uuid5(uuid.UUID(ML_NS), f"{model}|{md['uid']}")),
                     "sensor_id": md["sensor_id"], "log_name": "ml.flow",
                     "original_ref": {"topic": ref[0], "partition": ref[1], "offset": ref[2]}},
        "time": ev["time"], "time_dt": ev["time_dt"],
        "class_uid": 2004, "class_name": "Detection Finding", "category_uid": 2, "activity_id": 1,
        "type_uid": 200401, "severity_id": sev, "severity": SEVERITY_NAMES[sev],
        "src_endpoint": dict(ev["src_endpoint"]), "dst_endpoint": dict(ev["dst_endpoint"]),
        "connection_info": dict(ev["connection_info"]),
        "finding_info": {"uid": "ml:flow", "title": f"NIDS ML malicious flow (score {score:.2f})",
                         "types": ["Machine Learning"],
                         "analytic": {"uid": str(ML_SID), "name": "NIDS ML malicious flow", "type": "Machine Learning",
                                      "version": model.rsplit(":", 1)[-1]}},
        "ml": {"model": model, "score": round(float(score), 4), "threshold": threshold,
               "source_event_uid": md["uid"], **({"features": top} if top else {}),
               **({"explanation": explanation} if explanation else {}),
               **({"input": [float(v) for v in row]} if row is not None else {})},
    }
