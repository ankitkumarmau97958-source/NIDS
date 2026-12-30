"""Deployment (tools/deploy.py, home sensor, ML learn mode): unit tests, no Docker."""
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))

import test_v21_unit as t21  # noqa: E402  (ML scorer helpers: Msg, service, conn)
import test_v22_unit as t22  # noqa: E402  (host-anomaly helpers: real_host, service)
from nids_core.learnmode import LearnRecorder, learn_sensors  # noqa: E402


def rows(p: Path) -> list[dict]:
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []


def test_dep01_learn_recorder_commits_aborts_and_caps(tmp_path):
    assert learn_sensors(" sensor-home, ,x ") == {"sensor-home", "x"} and learn_sensors(None) == frozenset()
    p = tmp_path / "l.jsonl"
    r = LearnRecorder(frozenset({"s"}), p, "m", max_bytes=400)
    assert r.active("s") and not r.active("t") and not LearnRecorder(frozenset(), p, "m").active("s")
    r.record("s", [1, 2], 0.9, "m:3")
    r.abort()
    r.commit()
    assert rows(p) == [], "an aborted batch writes nothing"
    for _ in range(5):
        r.record("s", [0.5] * 10, 0.9)
    r.commit()
    got = rows(p)
    assert 1 <= len(got) < 5 and r.dropped == 5 - len(got), "the file stops growing at max_bytes"
    assert got[0]["label"] == 0 and got[0]["model"] == "m" and got[0]["input"] == [0.5] * 10
    warm = LearnRecorder(frozenset({"s"}), tmp_path / "w.jsonl", "m", warmup=60)
    warm.record("s", [1.0], 0.9)
    warm.commit()
    assert warm.warmup_skipped == 1 and rows(tmp_path / "w.jsonl") == [], "the start-up burst is not learned"


def test_dep02_mlscore_learn_mode_records_instead_of_alerting(tmp_path):
    ev = t21.conn("10.0.0.5", "198.51.100.9", 443, 0)
    sensor = ev["metadata"]["sensor_id"]
    lf = tmp_path / "learn-flow.jsonl"
    svc = t21.service(NIDS_MLSCORE_THRESHOLD="0.0", NIDS_ML_LEARN_SENSORS=sensor, NIDS_MLSCORE_LEARN_FILE=str(lf),
                      NIDS_ML_LEARN_WARMUP_SECONDS="0")
    assert svc.transform(t21.Msg(ev, 1)) == [], "a learn-mode sensor never alerts"
    svc.on_commit()
    got = rows(lf)
    assert len(got) == 1 and got[0]["sensor"] == sensor and got[0]["model"] == "flow-xgb:1"
    assert len(got[0]["input"]) == len(json.loads((t21.MODEL / "metadata.json").read_text())["features"])
    st = svc.stats.snapshot()
    assert st["learn_scored"] == 1 and st["learn_recorded"] == 1 and st["flagged"] == 0
    other = t21.service(NIDS_MLSCORE_THRESHOLD="0.0", NIDS_ML_LEARN_SENSORS="sensor-home",
                        NIDS_MLSCORE_LEARN_FILE=str(tmp_path / "x.jsonl"))
    assert len(other.transform(t21.Msg(ev, 2))) == 1, "other sensors still alert"


def test_dep03_anomaly_learn_mode_records_instead_of_alerting(tmp_path):
    host, hist, attack = t22.real_host()
    evs = hist + attack
    sensor = evs[-1]["metadata"]["sensor_id"]
    lf = tmp_path / "learn-anomaly.jsonl"
    svc = t22.service(NIDS_ML_LEARN_SENSORS=sensor, NIDS_ANOMALY_LEARN_FILE=str(lf), NIDS_ML_LEARN_WARMUP_SECONDS="0")
    out = [d for i, e in enumerate(evs) for d in svc.transform(t22.Msg(e, i))]
    svc.on_commit()
    assert out == [], "a learn-mode sensor never alerts"
    got = rows(lf)
    assert len(got) == 1 and got[0]["model"] == "host-anomaly:1" and got[0]["score"] >= 1
    assert svc.stats.snapshot()["flagged"] == 0


def test_dep04_compose_home_profile_and_learn_wiring():
    s = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    for name in ("sensor-home", "zeek-home", "vector-home"):
        assert s[name]["profiles"] == ["home"], f"{name} must stay out of the lab profile"
    assert s["vector-home"]["environment"]["NIDS_SENSOR_ID"] == "sensor-home"
    for name in ("mlscore", "anomaly"):
        env = s[name]["environment"]
        assert env["NIDS_ML_LEARN_SENSORS"] == "${NIDS_ML_LEARN_SENSORS:-}", "learn mode is off unless deploy.env sets it"
    assert s["anomaly"]["environment"]["NIDS_ANOMALY_MODEL_DIR"].endswith(":-/srv/models/host-anomaly}")
    assert s["anomaly"]["environment"]["NIDS_ANOMALY_LEARN_SENSORS"] == "${NIDS_ANOMALY_LEARN_SENSORS:-}"
    for f in ("sensor/home.sh", "sensor/zeek_home.sh"):
        assert b"\r\n" not in (ROOT / f).read_bytes(), f"{f} must use LF line endings"


def test_dep05_feedback_merge_dedupes_caps_and_keeps_labels(tmp_path):
    import deploy
    fb = tmp_path / "feedback"
    fb.mkdir()
    (fb / "flow-xgb.jsonl").write_text(json.dumps({"label": 1, "input": [9.0], "model": "flow-xgb:1"}) + "\n",
                                       encoding="utf-8")
    learn = tmp_path / "learn.jsonl"
    learn.write_text("".join(json.dumps({"label": 0, "input": [float(i % 7)], "model": "flow-xgb:1"}) + "\n"
                             for i in range(50)), encoding="utf-8")
    n = deploy.merge_learn_rows(learn, fb / "flow-xgb.jsonl", cap=5)
    got = rows(fb / "flow-xgb.jsonl")
    assert n == 5 and len(got) == 6, "7 distinct rows, capped at 5, appended to the 1 analyst label"
    assert got[0]["label"] == 1 and all(r["label"] == 0 for r in got[1:])
    assert len({tuple(r["input"]) for r in got[1:]}) == 5
    assert deploy.merge_learn_rows(tmp_path / "missing.jsonl", fb / "flow-xgb.jsonl") == 0


def test_dep06_anomaly_gate_rejects_lost_attack_detection(tmp_path):
    import deploy
    base = {"test.attack_recall": 0.955, "test.attacking_hosts_detected": 8, "test.benign_fpr": 0.007}
    assert deploy.anomaly_gate(base, {**base, "test.attack_recall": 0.94})[0], "within 2 points is fine"
    assert not deploy.anomaly_gate(base, {**base, "test.attack_recall": 0.741})[0]
    assert not deploy.anomaly_gate(base, {**base, "test.attacking_hosts_detected": 7})[0]
    assert not deploy.anomaly_gate(base, {**base, "test.benign_fpr": 0.02})[0]
    d = tmp_path / "m"
    d.mkdir()
    (d / "metadata.json").write_text(json.dumps({"metrics": {"test": {"attack_recall": 0.9, "benign_fpr": 0.01,
                                                                      "attacking_hosts_detected": 6}}}))
    assert deploy.anomaly_metrics(d) == {"test.attack_recall": 0.9, "test.attacking_hosts_detected": 6.0,
                                         "test.benign_fpr": 0.01}
    assert deploy.anomaly_metrics(ROOT / "models" / "host-anomaly")["test.attacking_hosts_detected"] >= 1
