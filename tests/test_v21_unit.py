"""v2.1 unit tests (no lab): flow classifier features, UNSW mapping, context counts, ONNX artifact integrity,
scorer service (TC-115 .. TC-118). The F1 gate on the real datasets is in test_v21_model.py."""
import copy
import json
import shutil
import sys
from pathlib import Path

import jsonschema
import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "mlscore"))

import mlscore_service  # noqa: E402
from nids_core import flowmodel  # noqa: E402
from nids_core.flowfeatures import FEATURE_NAMES  # noqa: E402
from nids_core.flowmodel import (CT_FEATURES, ML_FEATURES, FlowContext, ModelError, Scorer, ml_vector,  # noqa: E402
                                 unsw_event, zeek_state)

MODEL = ROOT / "models" / "flow-xgb"
SCHEMA = json.loads((ROOT / "storage/schemas/nids-event.json").read_text(encoding="utf-8"))
sys.path.insert(0, str(ROOT / "tests"))
from test_v20_unit import conn  # noqa: E402  (v1.3 flow events through the real normaliser + enricher)


# TC-115 features and mapping ----------------------------------------------------------------------------
def test_tc115_feature_sets():
    assert len(FEATURE_NAMES) >= 80 and len(set(FEATURE_NAMES)) == len(FEATURE_NAMES)
    assert set(ML_FEATURES[:-len(CT_FEATURES)]) <= set(FEATURE_NAMES)
    banned = {"src_port", "dst_port", "src_internal", "dst_internal", "internal_to_external", "external_to_internal"}
    assert not banned & set(ML_FEATURES) and not any(f.startswith("hist_") for f in ML_FEATURES), \
        "the model must not use fields the UNSW-NB15 partition files lack"


@pytest.mark.parametrize("proto,state,want", [("tcp", "FIN", "SF"), ("tcp", "INT", "S0"), ("tcp", "CON", "S1"),
                                              ("tcp", "RST", "RSTO"), ("udp", "CON", "SF"), ("udp", "INT", "S0"),
                                              ("arp", "INT", "S0"), ("ospf", "ECO", "OTH"), ("unas", "URN", "OTH")])
def test_tc115_argus_states_map_to_zeek(proto, state, want):
    assert zeek_state(proto, state) == want


def test_tc115_unsw_row_and_zeek_flow_agree():
    row = {"dur": "1.5", "proto": "tcp", "service": "http", "state": "FIN", "spkts": "10", "dpkts": "8",
           "sbytes": "1200", "dbytes": "9000", **{k: "3" for k in CT_FEATURES}}
    u = dict(zip(ML_FEATURES, ml_vector(unsw_event(row))))
    z_ev = conn("10.0.0.5", "198.51.100.9", 80, 0, dur=1.5)
    z_ev["traffic"].update(packets_out=10, packets_in=8, ip_bytes_out=1200, ip_bytes_in=9000)
    z_ev["connection_info"]["app_proto"] = "http"
    z = dict(zip(ML_FEATURES, ml_vector(z_ev, {k: 3 for k in CT_FEATURES})))
    assert u == z, {k: (u[k], z[k]) for k in u if u[k] != z[k]}
    assert u["state_SF"] == 1 and u["ip_bytes_ratio_out"] == pytest.approx(1200 / 10200)
    assert u["ct_srv_src"] == 3 and u["log_duration"] > 0
    f = flowmodel.features(unsw_event({**row, "service": "-"}))
    assert f["svc_none"] == 1 and f["svc_http"] == 0 and flowmodel.features(unsw_event(row))["svc_http"] == 1


def test_tc115_context_counts_match_unsw_definitions():
    ctx = FlowContext(size=4)
    flows = [conn("10.0.0.1", "10.0.0.9", 80, 0, sport=1000), conn("10.0.0.1", "10.0.0.9", 80, 1, sport=1001),
             conn("10.0.0.2", "10.0.0.9", 22, 2, sport=1000), conn("10.0.0.1", "10.0.0.8", 80, 3, sport=1000)]
    for f in flows:
        f["connection_info"]["app_proto"] = "http" if f["dst_endpoint"]["port"] == 80 else "ssh"
    got = [ctx.observe(f) for f in flows]
    assert got[0] == {"ct_srv_src": 1, "ct_dst_ltm": 1, "ct_src_ltm": 1, "ct_src_dport_ltm": 1, "ct_dst_sport_ltm": 1,
                      "ct_dst_src_ltm": 1, "ct_srv_dst": 1}
    assert got[1]["ct_dst_src_ltm"] == 2 and got[1]["ct_src_dport_ltm"] == 2 and got[1]["ct_dst_sport_ltm"] == 1
    assert got[2]["ct_dst_ltm"] == 3 and got[2]["ct_dst_sport_ltm"] == 2 and got[2]["ct_srv_src"] == 1
    assert got[3]["ct_src_ltm"] == 3 and got[3]["ct_srv_src"] == 3 and got[3]["ct_srv_dst"] == 1
    ctx.observe(flows[2])                         # ring now f1 f2 f3 f2: f0 fell out
    assert ctx.observe(flows[0])["ct_dst_src_ltm"] == 1     # f1 fell out too; only f0 itself remains


# TC-116 model artifact -----------------------------------------------------------------------------------
def test_tc116_artifact_integrity_and_metadata():
    meta = json.loads((MODEL / "metadata.json").read_text(encoding="utf-8"))
    assert meta["features"] == list(ML_FEATURES)
    assert meta["sha256"] == flowmodel.sha256_file(MODEL / "model.onnx")
    assert meta["onnx_parity_max_abs_diff"] < 1e-4 and 0 < meta["threshold"] < 1
    m = meta["metrics"]
    assert m["unsw_holdout_20pct"]["f1"] >= 0.95 and m["lab_seed2"]["f1"] >= 0.95
    assert m["unsw_holdout_20pct"]["n"] > 50_000 and m["lab_seed2"]["positives"] > 500
    assert set(meta["training_data"]["unsw-nb15"]) == {"UNSW_NB15_training-set.csv", "UNSW_NB15_testing-set.csv"}


def test_tc116_onnx_reproduces_training_scores_on_shipped_sample():
    s = Scorer(MODEL)
    d = np.load(MODEL / "holdout_sample.npz")
    got = np.asarray(s.score_matrix(d["x"]))
    assert np.abs(got - d["p"]).max() < 1e-4
    yhat = got >= s.threshold
    tp, fp, fn = int((yhat & (d["y"] == 1)).sum()), int((yhat & (d["y"] == 0)).sum()), int((~yhat & (d["y"] == 1)).sum())
    assert 2 * tp / (2 * tp + fp + fn) >= 0.95


def test_tc116_scorer_refuses_tampered_or_mismatched_model(tmp_path):
    bad = tmp_path / "m"
    shutil.copytree(MODEL, bad)
    raw = bytearray((bad / "model.onnx").read_bytes())
    raw[-1] ^= 0xFF
    (bad / "model.onnx").write_bytes(bytes(raw))
    with pytest.raises(ModelError):
        Scorer(bad)
    shutil.copy(MODEL / "model.onnx", bad / "model.onnx")
    meta = json.loads((bad / "metadata.json").read_text(encoding="utf-8"))
    meta["features"] = meta["features"][::-1]
    (bad / "metadata.json").write_text(json.dumps(meta), encoding="utf-8")
    with pytest.raises(ModelError):
        Scorer(bad)


def test_tc116_obvious_flows_score_as_expected():
    s = Scorer(MODEL)
    ctx = FlowContext()
    benign = conn("10.0.0.5", "198.51.100.9", 443, 0, out=900, inn=60_000, dur=1.2)
    benign["traffic"].update(packets_out=20, packets_in=45, ip_bytes_out=1700, ip_bytes_in=62_000)
    benign["connection_info"]["app_proto"] = "ssl"
    assert s.score_events([benign], ctx)[0] < s.threshold, "an ordinary HTTPS download must not be flagged"
    scan = []
    for p in range(1, 60):
        e = conn("203.0.113.200", "10.0.0.10", p, p * 0.01, state="REJ", out=0, inn=0, dur=0.0, sport=55555)
        e["traffic"].update(packets_out=1, packets_in=1, ip_bytes_out=44, ip_bytes_in=40)
        scan.append(e)
    assert np.mean(np.asarray(s.score_events(scan, ctx)[20:]) >= s.threshold) >= 0.9, "a port scan must be flagged"


# TC-117 scorer service -----------------------------------------------------------------------------------
class Msg:
    def __init__(self, ev, offset):
        self._v, self._o = json.dumps(ev).encode(), offset

    def value(self):
        return self._v

    def topic(self):
        return "events.enriched"

    def partition(self):
        return 1

    def offset(self):
        return self._o


def service(**env):
    return mlscore_service.MLScoreService(mlscore_service.Config(
        {"NIDS_EVENT_SCHEMA_FILE": str(ROOT / "storage/schemas/nids-event.json"), "NIDS_MODEL_DIR": str(MODEL), **env}))


def test_tc117_service_flags_with_valid_findings_and_ignores_non_flows():
    svc = service(NIDS_MLSCORE_THRESHOLD="0.0")                   # flag everything: exercise the finding path
    ev = conn("10.0.0.5", "198.51.100.9", 443, 0)
    out = svc.transform(Msg(ev, 7))
    assert len(out) == 1
    det = out[0][1]
    jsonschema.validate(det, SCHEMA)
    assert det["finding_info"]["analytic"]["uid"] == "4100001" and det["ml"]["model"] == "flow-xgb:1"
    assert det["ml"]["source_event_uid"] == ev["metadata"]["uid"] and set(det["ml"]["features"]) == set(mlscore_service.EVIDENCE)
    assert det["metadata"]["original_ref"] == {"topic": "events.enriched", "partition": 1, "offset": 7}
    assert det["metadata"]["uid"] == svc.transform(Msg(ev, 7))[0][1]["metadata"]["uid"], "deterministic finding id"
    dns = {**copy.deepcopy(ev), "metadata": {**ev["metadata"], "log_name": "zeek.dns"}}
    assert svc.transform(Msg(dns, 8)) == []
    assert svc.transform(Msg({"class_uid": 2004, "metadata": {"log_name": "suricata.alert"}}, 9)) == []
    assert service().threshold == json.loads((MODEL / "metadata.json").read_text())["threshold"]


def test_tc117_abort_rolls_back_context():
    svc = service()
    evs = [conn("10.0.0.5", "10.0.0.9", 80, i) for i in range(5)]
    for i, e in enumerate(evs[:3]):
        svc.transform(Msg(e, i))
    svc.on_commit()
    for i, e in enumerate(evs[3:]):
        svc.transform(Msg(e, 3 + i))
    sensor = evs[0]["metadata"]["sensor_id"]
    assert len(svc.contexts[sensor].ring) == 5
    svc.on_abort()
    assert len(svc.contexts[sensor].ring) == 3
    fresh = service()
    for i, e in enumerate(evs[:1]):
        fresh.transform(Msg(e, i))
    fresh.on_abort()
    assert sensor not in fresh.contexts


def test_tc117_compose_prometheus_and_metrics_wiring():
    import yaml
    c = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]["mlscore"]
    assert "18007:8007" in c["ports"][0]
    df = (ROOT / "services/mlscore/Dockerfile").read_text(encoding="utf-8")
    assert "models/flow-xgb/model.onnx" in df and "onnxruntime==" in df
    prom = yaml.safe_load((ROOT / "ops/prometheus/prometheus.yml").read_text(encoding="utf-8"))
    assert {"job_name": "mlscore", "static_configs": [{"targets": ["mlscore:8007"]}]} in prom["scrape_configs"]
