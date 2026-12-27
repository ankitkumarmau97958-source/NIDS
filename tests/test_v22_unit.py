"""v2.2 unit tests (no lab): host windows and baselines, journaling and persistence, the ONNX anomaly models and
the anomaly service (TC-123 .. TC-125). The FP-rate gate on Zeek-processed office traffic is in test_v22_model.py."""
import copy
import json
import shutil
import sys
from pathlib import Path

import jsonschema
import numpy as np
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "anomaly"))
sys.path.insert(0, str(ROOT / "tests"))

import anomaly_service  # noqa: E402
from nids_core import hostbaseline as hb  # noqa: E402
from nids_core.flowmodel import ModelError  # noqa: E402
from nids_core.hostbaseline import (ANOMALY_FEATURES, WARM_WINDOWS, WINDOW, AnomalyScorer, HostBaselines,  # noqa: E402
                                    HostProfile, host_windows)
from test_v20_unit import conn  # noqa: E402
from test_v21_unit import Msg  # noqa: E402

MODEL = ROOT / "models" / "host-anomaly"
SCHEMA = json.loads((ROOT / "storage/schemas/nids-event.json").read_text(encoding="utf-8"))


def flow(src, dst, dport, i, **kw):
    e = conn(src, dst, dport, i * 0.5, **kw)
    t = e["traffic"]
    t.setdefault("ip_bytes_out", t["bytes_out"] + 40 * t["packets_out"])
    t.setdefault("ip_bytes_in", t["bytes_in"] + 40 * t["packets_in"])
    return e


def office_host(ip, n, sites=("198.51.100.10", "198.51.100.11", "198.51.100.12"), start=0):
    """A host that browses a few favourite sites over HTTPS."""
    return [flow(ip, sites[i % len(sites)], 443, start + i, out=900 + 37 * (i % 5), inn=20_000 + 911 * (i % 7),
                 dur=0.8) for i in range(n)]


def scan(ip, n, start=0, victim="10.78.0.9"):
    return [flow(ip, victim, 1000 + i, start + i, state="REJ", out=0, inn=0, dur=0.0) for i in range(n)]


def real_host():
    """Real Zeek events (office corpus, tools/gen_office.py): 60 benign flows of one host (calibration seed 22)
    and 10 flows of an internal port scan (test seed 23), re-attributed to that host."""
    fx = json.loads((ROOT / "tests/fixtures/office_host.json").read_text(encoding="utf-8"))
    attack = copy.deepcopy(fx["scan"])
    for e in attack:
        e["src_endpoint"]["ip"] = fx["host"]
    return fx["host"], fx["normal"], attack


# TC-123 host windows and baselines -----------------------------------------------------------------------
def test_tc123_feature_list_has_no_addresses_or_ports():
    assert len(ANOMALY_FEATURES) == len(set(ANOMALY_FEATURES)) == 25
    assert not {"src_ip", "dst_ip", "src_port", "dst_port", "sport", "dport", "uid"} & set(ANOMALY_FEATURES)
    assert WINDOW == 10 and WARM_WINDOWS == 3


def test_tc123_a_window_every_ten_flows_per_host():
    a, b = office_host("10.77.1.5", 25), office_host("10.77.1.6", 9)
    mixed = [e for pair in zip(a, b) for e in pair] + a[9:]
    wins = host_windows(mixed)
    assert [w.entity for w in wins] == ["10.77.1.5", "10.77.1.5"], "only completed windows, per originating host"
    assert len(wins[0].uids) == WINDOW and all(len(w.vector) == len(ANOMALY_FEATURES) for w in wins)
    assert wins[0].uids == [e["connection_info"]["uid"] for e in a[:10]]


def test_tc123_cold_then_warm_baseline_sees_novelty_and_deviation():
    hist = office_host("10.77.1.5", 10 * (WARM_WINDOWS + 2))
    wins = host_windows(hist + scan("10.77.1.5", 10, start=len(hist)))
    base = [dict(zip(ANOMALY_FEATURES, w.vector)) for w in wins]
    assert [b["cold"] for b in base[:WARM_WINDOWS]] == [1.0] * WARM_WINDOWS
    assert all(b["new_dst_ratio"] == 0 and b["z_failed_ratio"] == 0 for b in base[:WARM_WINDOWS]), "cold: no baseline"
    normal, attack = base[-2], base[-1]
    assert normal["cold"] == 0 and normal["new_dst_ratio"] == 0 and abs(normal["z_failed_ratio"]) < 1
    assert attack["new_dst_ratio"] == 1 and attack["new_dport_ratio"] == 1
    assert attack["z_failed_ratio"] == hb.Z_CLIP and attack["uniq_dport_ratio"] == 1 and attack["failed_ratio"] == 1


def test_tc123_profile_is_bounded_and_ewma_is_stable():
    p = HostProfile()
    flows = [{"dst": f"10.0.{i // 250}.{i % 250}", "dport": i} for i in range(2000)]
    for i in range(0, 2000, 10):
        p.learn(dict.fromkeys(hb.Z_STATS, 1.0), flows[i:i + 10])
    assert len(p.dsts) == hb.MAX_DSTS and len(p.ports) == hb.MAX_PORTS
    assert "10.0.7.249" in p.dsts and "10.0.0.0" not in p.dsts, "oldest destinations are forgotten first"
    assert p.mean["failed_ratio"] == pytest.approx(1.0) and p.var["failed_ratio"] == pytest.approx(0.0)


# TC-124 journaling and persistence -----------------------------------------------------------------------
def test_tc124_abort_restores_touched_hosts_exactly():
    hbs = HostBaselines()
    hbs.begin()
    for e in office_host("10.77.1.5", 34):
        hbs.observe(e)
    hbs.commit()
    snap = json.dumps({k: v.to_dict() for k, v in hbs.profiles.items()}), json.dumps(hbs.pending)
    hbs.begin()
    for e in office_host("10.77.1.5", 13, start=34) + office_host("10.77.9.9", 12):
        hbs.observe(e)
    hbs.abort()
    assert (json.dumps({k: v.to_dict() for k, v in hbs.profiles.items()}), json.dumps(hbs.pending)) == snap
    assert not any("10.77.9.9" in k for k in list(hbs.profiles) + list(hbs.pending)), "new host forgotten on abort"


def test_tc124_replayed_batch_gives_identical_windows():
    evs = office_host("10.77.1.5", 40)
    a = HostBaselines()
    a.begin()
    first = [w.vector for w in map(a.observe, evs[:25]) if w]
    a.abort()
    a.begin()
    again = [w.vector for w in map(a.observe, evs[:25]) if w]
    assert first == again and len(first) == 2


def test_tc124_save_and_load_roundtrip(tmp_path):
    evs = office_host("10.77.1.5", 47)
    a = HostBaselines()
    for e in evs[:33]:
        a.observe(e)
    a.save(tmp_path / "b.json")
    b = HostBaselines()
    assert b.load(tmp_path / "b.json") and not (tmp_path / "b.tmp").exists()
    rest_a = [w.vector for w in map(a.observe, evs[33:]) if w]
    rest_b = [w.vector for w in map(b.observe, evs[33:]) if w]
    assert rest_a == rest_b and len(rest_a) == 1, "a restored service continues exactly where it saved"
    assert not HostBaselines(window=5).load(tmp_path / "b.json"), "state of a different window size is ignored"


def test_tc124_idle_hosts_are_evicted_on_commit():
    hbs = HostBaselines(max_hosts=3)
    for h in range(5):
        for e in office_host(f"10.77.2.{h}", 10):
            hbs.observe(e)
    hbs.commit()
    assert [k.split("|")[1] for k in hbs.profiles] == ["10.77.2.2", "10.77.2.3", "10.77.2.4"]


# TC-125 models and service ---------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def scorer():
    return AnomalyScorer(MODEL)


def test_tc125_artifacts_match_metadata_and_reproduce_shipped_scores(scorer):
    meta = scorer.meta
    assert meta["features"] == list(ANOMALY_FEATURES) and meta["window"] == WINDOW
    assert meta["metrics"]["test"]["benign_fpr"] <= 0.01 and meta["metrics"]["calibration"]["benign_fpr"] <= 0.01
    s = np.load(MODEL / "test_sample.npz")
    got = [v["score"] for v in scorer.score(s["x"])]
    assert np.allclose(got, s["expected"], atol=1e-3)


def test_tc125_tampered_model_is_refused(tmp_path):
    bad = tmp_path / "m"
    shutil.copytree(MODEL, bad)
    with open(bad / "autoencoder.onnx", "ab") as fh:
        fh.write(b"\0")
    with pytest.raises(ModelError):
        AnomalyScorer(bad)
    shutil.copytree(MODEL, tmp_path / "f")
    meta = json.loads((tmp_path / "f" / "metadata.json").read_text())
    meta["features"] = meta["features"][::-1]
    (tmp_path / "f" / "metadata.json").write_text(json.dumps(meta))
    with pytest.raises(ModelError):
        AnomalyScorer(tmp_path / "f")


def test_tc125_scan_from_known_host_flagged_its_normal_traffic_not(scorer):
    _, hist, attack = real_host()
    wins = host_windows(hist + attack)
    s = scorer.score([w.vector for w in wins])
    assert all(v["score"] < 1 for v in s[:-1]), f"normal windows of the host: {[v['score'] for v in s[:-1]]}"
    assert s[-1]["score"] >= 1 and s[-1]["iforest"] >= scorer.thresholds["iforest"]


def service(tmp_path=None, **env):
    e = {"NIDS_EVENT_SCHEMA_FILE": str(ROOT / "storage/schemas/nids-event.json"), "NIDS_ANOMALY_MODEL_DIR": str(MODEL)}
    if tmp_path:
        e["NIDS_ANOMALY_STATE"] = str(tmp_path / "state" / "baselines.json")
        e["NIDS_ANOMALY_SAVE_SECONDS"] = "0"
    return anomaly_service.AnomalyService(anomaly_service.Config({**e, **env}))


def test_tc125_service_emits_valid_deterministic_findings(tmp_path):
    svc = service()
    host, hist, attack = real_host()
    evs = hist + attack
    out = []
    for i, e in enumerate(evs):
        out += svc.transform(Msg(e, i))
    svc.on_commit()
    assert len(out) == 1
    key, det = out[0]
    jsonschema.validate(det, SCHEMA)
    a = det["anomaly"]
    assert key == host.encode() and a["entity"] == host and a["model"] == "host-anomaly:1"
    assert a["score"] >= a["threshold"] == 1.0 and a["window_flows"] == 10 and not a["cold"]
    assert a["evidence_uids"] == [e["connection_info"]["uid"] for e in attack]
    assert a["deviations"]["new_dst_ratio"] == 1 and det["finding_info"]["analytic"]["uid"] == "4200001"
    assert det["metadata"]["original_ref"] == {"topic": "events.enriched", "partition": 1, "offset": 69}
    st = svc.stats.snapshot()
    assert st["windows"] == 7 and st["flagged"] == 1 and st["hosts"] == 1 and st["warm_hosts"] == 1
    again = service()
    out2 = [d for i, e in enumerate(evs) for d in again.transform(Msg(e, i))]
    assert out2[0][1]["metadata"]["uid"] == det["metadata"]["uid"], "replay gives the same finding id"


def test_tc125_service_abort_and_restart_keep_baselines(tmp_path):
    svc = service(tmp_path)
    evs = office_host("10.77.1.5", 45)
    for i, e in enumerate(evs[:30]):
        svc.transform(Msg(e, i))
    svc.on_commit()                                   # SAVE_SECONDS=0: saved on every commit
    for i, e in enumerate(evs[30:]):
        svc.transform(Msg(e, 30 + i))
    svc.on_abort()
    assert svc.baselines.profiles[next(iter(svc.baselines.profiles))].windows == 3
    restarted = service(tmp_path)
    assert restarted.stats.snapshot()["restored_hosts"] == 1
    assert restarted.baselines.profiles[next(iter(restarted.baselines.profiles))].windows == 3
    assert not service().baselines.profiles, "without a state file the service starts empty"


def test_tc125_ignores_non_flows():
    svc = service()
    e = flow("10.77.1.5", "198.51.100.9", 443, 0)
    dns = {**e, "metadata": {**e["metadata"], "log_name": "zeek.dns"}}
    assert svc.transform(Msg(dns, 1)) == [] and not svc.baselines.pending
    assert svc.transform(Msg({"class_uid": 2004, "metadata": {"log_name": "suricata.alert"}}, 2)) == []


def test_tc125_compose_prometheus_and_dashboard_wiring():
    c = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    s = c["services"]["anomaly"]
    assert "18008:8008" in s["ports"][0] and "anomaly-state" in c["volumes"]
    assert s["environment"]["NIDS_ANOMALY_STATE"].startswith("/var/lib/nids/anomaly/")
    df = (ROOT / "services/anomaly/Dockerfile").read_text(encoding="utf-8")
    assert "models/host-anomaly/iforest.onnx" in df and "ORT_DISABLE_TELEMETRY=1" in df and "USER anomaly" in df
    prom = yaml.safe_load((ROOT / "ops/prometheus/prometheus.yml").read_text(encoding="utf-8"))
    assert {"job_name": "anomaly", "static_configs": [{"targets": ["anomaly:8008"]}]} in prom["scrape_configs"]
    assert "anomaly" in (ROOT / "ops/prometheus/alerts.yml").read_text(encoding="utf-8")
    dash = (ROOT / "ops/grafana/dashboards/nids-overview.json").read_text(encoding="utf-8")
    assert "nids_anomaly_windows" in dash and "nids_anomaly_warm_hosts" in dash
