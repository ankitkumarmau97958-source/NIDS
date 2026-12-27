"""v2.4 unit tests (no lab): analyst labels, the outbox relay, label ingestion and the training-set builder
(TC-136 .. TC-138). The end-to-end gate (a verdict in the console lands in the training set) is test_v24_live.py."""
import json
import re
import sys
from pathlib import Path

import jsonschema
import numpy as np
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "api"))
sys.path.insert(0, str(ROOT / "services" / "ingestor"))

import build_training_set as bts  # noqa: E402
from nids_core import labels as L  # noqa: E402
from nids_core.ocsf import SCHEMA_VERSION  # noqa: E402

LABEL_SCHEMA = json.loads((ROOT / "storage/schemas/nids-label.json").read_text(encoding="utf-8"))
EVENT_SCHEMA = json.loads((ROOT / "storage/schemas/nids-event.json").read_text(encoding="utf-8"))
AID = "11111111-2222-4333-8444-555555555555"


def ml_alert(inp=None, model="flow-xgb:1"):
    finding = {"class_uid": 2004, "metadata": {"uid": "f-uid-1"},
               "ml": {"model": model, "score": 0.97, "threshold": 0.7, "input": inp or [0.5] * 41}}
    return {"id": AID, "ts": "2026-12-20T10:00:00.123456Z", "sid": 4100001, "signature": "NIDS ML malicious flow",
            "sensor_id": "sensor-lab-01", "src_ip": "203.0.113.9", "dest_ip": "10.0.0.5", "raw": finding}


def suricata_alert():
    return {"id": AID, "ts": "2026-12-20T10:00:00Z", "sid": 1000003, "signature": "SQLi", "sensor_id": "s",
            "src_ip": "1.2.3.4", "dest_ip": "10.0.0.5", "raw": {"event_type": "alert"}}


# TC-136 label contract -------------------------------------------------------------------------------------
def test_tc136_ml_label_carries_model_and_input_and_validates():
    lab = L.build_label(ml_alert(), 1, "false_positive", "alice", "known scanner")
    jsonschema.validate(lab, LABEL_SCHEMA)
    assert lab["label"] == 0 and lab["verdict"] == "false_positive" and lab["finding_uid"] == "f-uid-1"
    assert lab["model"] == "flow-xgb:1" and len(lab["input"]) == 41 and lab["note"] == "known scanner"
    assert lab["label_uid"] == L.label_uid(AID, 1) != L.label_uid(AID, 2), "stable per revision"
    tp = L.build_label(ml_alert(), 2, "true_positive", "bob", None)
    assert tp["label"] == 1 and "note" not in tp


def test_tc136_sensor_alert_label_has_no_training_input():
    lab = L.build_label(suricata_alert(), 1, "true_positive", "alice", None)
    jsonschema.validate(lab, LABEL_SCHEMA)
    assert "input" not in lab and "model" not in lab and lab["finding_uid"] == ""
    with pytest.raises(ValueError):
        L.build_label(suricata_alert(), 1, "maybe", "alice", None)
    bad = {**lab, "label": 2}
    assert list(jsonschema.Draft7Validator(LABEL_SCHEMA).iter_errors(bad))


def test_tc136_contract_v1_6_findings_carry_their_model_input():
    assert SCHEMA_VERSION >= "1.6"
    assert "input" in EVENT_SCHEMA["properties"]["ml"]["properties"]
    assert "input" in EVENT_SCHEMA["properties"]["anomaly"]["properties"]
    assert len(list((ROOT / "tests/contracts/published/v1.5").glob("*.json"))) >= 14
    import test_v21_unit as v21
    svc = v21.service(NIDS_MLSCORE_THRESHOLD="0.0")
    ev = v21.conn("10.0.0.5", "198.51.100.9", 443, 0)
    det = svc.transform(v21.Msg(ev, 1))[0][1]
    jsonschema.validate(det, EVENT_SCHEMA)
    from nids_core.flowmodel import ML_FEATURES
    assert len(det["ml"]["input"]) == len(ML_FEATURES)
    assert svc.scorer.score_matrix([det["ml"]["input"]])[0] == pytest.approx(det["ml"]["score"], abs=1e-4), \
        "the stored input reproduces the score"
    import test_v22_unit as v22
    asvc = v22.service()
    host, hist, attack = v22.real_host()
    adet = [d for i, e in enumerate(hist + attack) for d in asvc.transform(v22.Msg(e, i))][0][1]
    assert asvc.scorer.score([adet["anomaly"]["input"]])[0]["score"] == pytest.approx(adet["anomaly"]["score"], abs=1e-3)


# TC-137 relay and ingestion ----------------------------------------------------------------------------------
class FakeStore:
    def __init__(self, labels):
        self.rows = [{"id": i + 1, "label": lab} for i, lab in enumerate(labels)]
        self.published: list[int] = []

    def init(self):
        pass

    def pending(self, limit=200):
        return [r for r in self.rows if r["id"] not in self.published][:limit]

    def mark_published(self, ids):
        self.published += ids

    def counts(self):
        return {"total": len(self.rows), "pending": len(self.pending())}


class FakeProducer:
    def __init__(self, fail_keys=()):
        self.sent, self.fail, self._cbs = [], set(fail_keys), []

    def produce(self, topic, key, value, on_delivery):
        self.sent.append((topic, key, json.loads(value)))
        self._cbs.append((on_delivery, key))

    def flush(self, timeout):
        for cb, key in self._cbs:
            cb("broker error" if key in self.fail else None, None)
        self._cbs = []
        return 0


def labeler(store, producer):
    from app import labeler as lb
    import jsonschema as js
    lab = lb.Labeler(lb.Config({"NIDS_LABEL_SCHEMA_FILE": str(ROOT / "storage/schemas/nids-label.json")}),
                     store=store, producer=producer)
    lab.validator = js.Draft7Validator(LABEL_SCHEMA)
    return lab


def test_tc137_labeler_publishes_in_order_and_marks_only_delivered():
    labs = [L.build_label({**ml_alert(), "id": f"11111111-2222-4333-8444-55555555555{i}"}, 1, "true_positive", "a", None)
            for i in range(3)]
    st, pr = FakeStore(labs), FakeProducer()
    lb = labeler(st, pr)
    assert lb.tick() == 3 and st.published == [1, 2, 3]
    assert [s[2]["alert_id"] for s in pr.sent] == [x["alert_id"] for x in labs]
    assert all(t == "labels" and k == v["alert_id"].encode() for t, k, v in pr.sent)
    assert lb.tick() == 0 and lb.stats.snapshot()["published"] == 3


def test_tc137_undelivered_or_invalid_labels_stay_in_the_outbox():
    labs = [L.build_label({**ml_alert(), "id": f"11111111-2222-4333-8444-55555555555{i}"}, 1, "true_positive", "a", None)
            for i in range(3)]
    st = FakeStore(labs)
    lb = labeler(st, FakeProducer(fail_keys={labs[1]["alert_id"].encode()}))
    with pytest.raises(RuntimeError):
        lb.tick()
    assert st.published == [1, 3], "the failed label is retried on the next tick"
    bad = FakeStore([{**labs[0], "verdict": "maybe"}, labs[1]])
    lb2 = labeler(bad, FakeProducer())
    assert lb2.tick() == 0 and bad.published == [] and lb2.stats.snapshot()["invalid"] == 1, \
        "an invalid label blocks the queue (order) instead of being dropped"


def test_tc137_ingestor_writes_labels_rows_matching_the_table():
    import ingestor
    lab = L.build_label(ml_alert(), 3, "false_positive", "alice", "n")

    class Msg:
        def topic(self): return "labels"
        def partition(self): return 0
        def offset(self): return 7
        def value(self): return json.dumps(lab).encode()
        def key(self): return lab["alert_id"].encode()
    b = ingestor.Batch()
    b.add(Msg(), {"labels": jsonschema.Draft7Validator(LABEL_SCHEMA)})
    assert not b.dead
    (table, rows, token), = list(b.inserts())
    assert table == "labels" and token == "labels:labels:0:7-7"
    sql = (ROOT / "storage/clickhouse-init/07_labels.sql").read_text(encoding="utf-8")
    cols = set(re.findall(r"^\s{4}(\w+)\s", sql, re.M))
    assert set(rows[0]) <= cols, set(rows[0]) - cols
    assert rows[0]["label"] == 0 and rows[0]["revision"] == 3 and len(rows[0]["input"]) == 41
    assert "labels" in ingestor.Config().topics and ingestor.TABLE_FOR_TOPIC["labels"] == "labels"


# TC-138 training set ------------------------------------------------------------------------------------------
class FakeCH:
    def __init__(self, rows):
        self.rows = rows

    def query(self, sql, params=None):
        assert "argMax" in sql and "nids.labels" in sql
        # an alias equal to a column ClickHouse would also resolve inside argMax(..., revision): ILLEGAL_AGGREGATION
        assert "AS revision" not in sql
        return self.rows


def cur(aid, label, model, n, rev=1):
    return {"alert_id": aid, "rev": rev, "label_uid": L.label_uid(aid, rev), "label": label,
            "verdict": "true_positive" if label else "false_positive", "model": model, "input": [0.25] * n,
            "sid": 4100001, "labelled_at": "2026-12-20 10:00:00.000"}


def test_tc138_builder_writes_one_file_per_model_and_skips_mismatches(tmp_path):
    rows = [cur("a1", 1, "flow-xgb:1", 41), cur("a2", 0, "flow-xgb:1", 41, rev=2), cur("a3", 0, "host-anomaly:1", 25),
            cur("a4", 1, "", 0), cur("a5", 1, "flow-xgb:1", 40), cur("a6", 1, "unknown:3", 5)]
    rep = bts.build(FakeCH(rows), tmp_path)
    assert rep["labels"] == 6 and rep["other_alerts"] == 1 and rep["skipped"] == 2
    assert rep["models"]["flow-xgb"] == {"rows": 2, "true_positive": 1, "false_positive": 1}
    assert rep["models"]["host-anomaly"]["false_positive"] == 1
    x, y, recs = bts.load("flow-xgb", tmp_path)
    assert y == [1, 0] and len(x[0]) == 41 and recs[1]["revision"] == 2
    man = json.loads((tmp_path / "manifest.json").read_text())
    assert set(man["files"]) == {"flow-xgb.jsonl", "host-anomaly.jsonl"}
    bts.build(FakeCH(rows[2:3]), tmp_path)
    assert not (tmp_path / "flow-xgb.jsonl").exists(), "a model without labels keeps no stale file"


def test_tc138_training_scripts_read_the_feedback(tmp_path, monkeypatch):
    rows = [cur("a1", 1, "flow-xgb:1", 41), cur("a2", 0, "flow-xgb:1", 41),
            cur("a3", 0, "host-anomaly:1", 25), cur("a4", 1, "host-anomaly:1", 25)]
    bts.build(FakeCH(rows), tmp_path)
    monkeypatch.setattr(bts, "OUT", tmp_path)
    monkeypatch.setattr(bts.load, "__defaults__", (tmp_path,))
    import train_anomaly_model
    import train_flow_model
    xf, yf = train_flow_model.load_feedback()
    assert xf.shape == (2, 41) and xf.dtype == np.float32 and list(yf) == [1, 0]
    xa, n_tp = train_anomaly_model.load_feedback()
    assert xa.shape == (1, 25) and n_tp == 1, "only false-positive windows join the benign training data"
    src = (ROOT / "tools/train_flow_model.py").read_text(encoding="utf-8")
    assert "np.vstack([xu_tr, xl1, xf])" in src and "FEEDBACK_WEIGHT" in src


def test_tc138_wiring_api_permission_compose_topic_and_metrics():
    from app.security import PERMISSIONS
    assert "alerts:label" in PERMISSIONS["analyst"] and "alerts:label" not in PERMISSIONS["viewer"]
    main = (ROOT / "api/app/main.py").read_text(encoding="utf-8")
    assert '"/api/v1/alerts/{alert_id}/feedback"' in main and 'perm("alerts:label")' in main
    c = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    lb = c["services"]["labeler"]
    assert lb["command"] == ["python", "-m", "app.labeler"] and "18009:8009" in lb["ports"][0]
    assert "rpk topic create labels" in c["services"]["bus-init"]["command"][0] and "cleanup.policy=compact" in \
        c["services"]["bus-init"]["command"][0]
    assert "COPY storage/schemas" in (ROOT / "api/Dockerfile").read_text(encoding="utf-8")
    assert "confluent-kafka" in (ROOT / "api/requirements.txt").read_text(encoding="utf-8")
    prom = yaml.safe_load((ROOT / "ops/prometheus/prometheus.yml").read_text(encoding="utf-8"))
    assert {"job_name": "labeler", "static_configs": [{"targets": ["labeler:8009"]}]} in prom["scrape_configs"]
    ui = (ROOT / "web-ui/src/components/AlertDrawer.tsx").read_text(encoding="utf-8")
    assert 'data-testid="verdict-tp"' in ui and 'data-testid="verdict-fp"' in ui
