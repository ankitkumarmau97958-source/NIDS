"""v1.1 message-bus integration tests: TC-50 .. TC-56 (Redpanda, ingestor, failure drills)."""
import json
import time
import urllib.request
import uuid

import pytest
from confluent_kafka import Consumer, Producer
from confluent_kafka.admin import AdminClient

import lab

TGT = lab.TARGET_IP


def http_json(url):
    with urllib.request.urlopen(url, timeout=10) as r:
        return json.loads(r.read())


def sqli_attacks(n: int) -> str:
    """n distinct SQLi requests carrying a unique marker; returns the marker."""
    mark = uuid.uuid4().hex[:10]
    cmds = "; ".join(f"curl -s -o /dev/null 'http://{TGT}/b?m={mark}-{i}&id=1%20UNION%20SELECT%201'"
                     for i in range(n))
    lab.exec_in("attacker", cmds)
    return mark


def stored(ch, mark: str) -> int:
    return int(ch.scalar("SELECT count() FROM nids.alerts WHERE sid = 1000003 AND position(raw, {m:String}) > 0",
                         {"m": mark}))


def wait_stored(ch, mark, want, timeout=90):
    deadline = time.time() + timeout
    n = 0
    while time.time() < deadline:
        n = stored(ch, mark)
        if n >= want:
            time.sleep(3)              # make sure no duplicates trail in
            return stored(ch, mark)
        time.sleep(1)
    return n


def svc(action, name, timeout=180):
    lab.compose(action, name, timeout=timeout)


def wait_healthy(check, timeout=180):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if check():
                return True
        except Exception:  # noqa: BLE001
            pass
        time.sleep(2)
    return False


# TC-50 ------------------------------------------------------------------------------------------
def test_tc50_topics_schema_registry_and_ingestor(lab_ch):
    md = AdminClient({"bootstrap.servers": lab.KAFKA}).list_topics(timeout=10).topics
    assert len(md["sensor.eve"].partitions) == 3 and len(md["sensor.zeek"].partitions) == 3 and "dlq" in md
    subjects = http_json(lab.REGISTRY_URL + "/subjects")
    assert {"sensor.eve-value", "sensor.zeek-value"} <= set(subjects)
    schema = json.loads(http_json(lab.REGISTRY_URL + "/subjects/sensor.eve-value/versions/latest")["schema"])
    assert schema["title"].startswith("NIDS sensor event envelope")
    deadline = time.time() + 60                 # on a brand-new lab the first events take a moment
    while time.time() < deadline and lab.ingestor_stats().get("consumed", 0) == 0:
        time.sleep(1)
    s = lab.ingestor_stats()
    assert s["started"] > 0 and s["consumed"] > 0, s


# TC-51 ------------------------------------------------------------------------------------------
def test_tc51_alerts_flow_through_kafka_envelope(lab_ch):
    mark = sqli_attacks(1)
    assert wait_stored(lab_ch, mark, 1) == 1
    row = lab_ch.query("SELECT kafka_partition, kafka_offset, sensor_id FROM nids.alerts "
                       "WHERE position(raw, {m:String}) > 0", {"m": mark})[0]
    assert int(row["kafka_partition"]) in (0, 1, 2) and int(row["kafka_offset"]) >= 0
    c = Consumer({"bootstrap.servers": lab.KAFKA, "group.id": "test-" + mark, "auto.offset.reset": "earliest"})
    c.subscribe(["sensor.eve"])
    found, deadline = None, time.time() + 30
    while time.time() < deadline and not found:
        m = c.poll(1.0)
        if m and not m.error() and mark.encode() in m.value():
            found = json.loads(m.value())
    c.close()
    assert found and found["v"] == 1 and found["type"] == "eve" and found["sensor_id"] == "sensor-lab-01"
    assert found["event"]["alert"]["signature_id"] == 1000003


# TC-52 ------------------------------------------------------------------------------------------
def test_tc52_broker_outage_no_loss_no_duplicates(lab_ch):
    svc("stop", "redpanda")
    try:
        mark = sqli_attacks(5)
        time.sleep(10)
        assert stored(lab_ch, mark) == 0, "events must not bypass the bus"
    finally:
        svc("start", "redpanda")
    assert wait_healthy(lambda: "healthy" in lab.status().split("redpanda", 1)[1].splitlines()[0])
    assert wait_stored(lab_ch, mark, 5, timeout=120) == 5


# TC-53 ------------------------------------------------------------------------------------------
def test_tc53_ingestor_down_then_catches_up_exactly_once(lab_ch):
    svc("stop", "ingestor")
    try:
        mark = sqli_attacks(5)
        time.sleep(8)
        assert stored(lab_ch, mark) == 0
    finally:
        svc("start", "ingestor")
    assert wait_stored(lab_ch, mark, 5) == 5


# TC-54 ------------------------------------------------------------------------------------------
def test_tc54_clickhouse_outage_is_retried(lab_ch):
    before = lab.ingestor_stats()["insert_retries"]
    svc("stop", "clickhouse")
    try:
        mark = sqli_attacks(3)
        time.sleep(10)
    finally:
        svc("start", "clickhouse")
    assert wait_healthy(lambda: lab_ch.ping())
    assert wait_stored(lab_ch, mark, 3, timeout=120) == 3
    assert lab.ingestor_stats()["insert_retries"] > before


# TC-55 ------------------------------------------------------------------------------------------
def test_tc55_poison_messages_go_to_dlq_and_pipeline_continues(lab_ch):
    mark = uuid.uuid4().hex[:10]
    p = Producer({"bootstrap.servers": lab.KAFKA})
    good_event = {"timestamp": "2026-12-16T06:30:29.000000+0000", "event_type": "alert", "src_ip": "198.51.100.9",
                  "dest_ip": TGT, "proto": "TCP", "community_id": "1:x", "flow_id": 1, "marker": mark,
                  "alert": {"signature_id": 1000003, "signature": "NIDS LOCAL SQL injection UNION SELECT in URI",
                            "severity": 1, "gid": 1, "rev": 1, "category": "Web Application Attack"}}
    poison = [
        b"{not json " + mark.encode(),
        json.dumps({"v": 1, "sensor_id": "s", "type": "eve", "event": {"marker": mark}}).encode(),   # schema
        json.dumps({"v": 9, "sensor_id": "s", "type": "eve", "event": {"marker": mark}}).encode(),   # version
    ]
    for v in poison:
        p.produce("sensor.eve", v)
    p.produce("sensor.eve", json.dumps({"v": 1, "sensor_id": "test-producer", "type": "eve", "log_type": "alert",
                                        "event": good_event}).encode())
    assert p.flush(10) == 0
    assert wait_stored(lab_ch, mark, 1) == 1, "valid message after poison ones must still be stored"
    c = Consumer({"bootstrap.servers": lab.KAFKA, "group.id": "dlq-test-" + mark, "auto.offset.reset": "earliest"})
    c.subscribe(["dlq"])
    dead, deadline = [], time.time() + 30
    while time.time() < deadline and len(dead) < 3:
        m = c.poll(1.0)
        if m and not m.error() and mark.encode() in m.value():
            h = {k: v.decode() for k, v in m.headers()}
            if h.get("stage") == "ingestor":          # v1.2: the enricher dead-letters them too
                dead.append(h)
    c.close()
    assert len(dead) == 3
    reasons = sorted(d["error"] for d in dead)
    assert reasons[0].startswith("not JSON") and any(r.startswith("schema:") for r in reasons)
    assert all(d["source_topic"] == "sensor.eve" and d["source_offset"].isdigit() for d in dead)


# TC-56 ------------------------------------------------------------------------------------------
def test_tc56_full_replay_from_offset_zero_creates_no_duplicates(lab_ch):
    total_before = int(lab_ch.scalar("SELECT count() FROM nids.alerts"))
    # what was stored before the replay, per partition: new alerts may still arrive meanwhile (late flows of
    # earlier tests on a busy host); the replay itself must add nothing at or below these offsets
    stored = {(r["t"], int(r["p"])): (int(r["m"]), int(r["c"])) for r in lab_ch.query(
        "SELECT kafka_topic AS t, kafka_partition AS p, max(kafka_offset) AS m, count() AS c FROM nids.alerts "
        "WHERE kafka_offset >= 0 GROUP BY t, p")}
    zeek_before = int(lab_ch.scalar("SELECT count() FROM nids.zeek"))
    svc("stop", "ingestor")
    res = lab.compose("exec", "-T", "redpanda", "rpk", "group", "seek", "clickhouse-ingest", "--to", "start",
                      check=False)
    assert res.returncode == 0, res.stdout + res.stderr
    svc("start", "ingestor")
    deadline = time.time() + 90
    while time.time() < deadline and lab.ingestor_stats().get("skipped_already_stored", 0) < total_before:
        time.sleep(1)
    s = lab.ingestor_stats()
    assert s.get("skipped_already_stored", 0) >= total_before, s
    time.sleep(3)
    for (t, p), (m, c) in stored.items():
        now = int(lab_ch.scalar("SELECT count() FROM nids.alerts WHERE kafka_topic = {t:String} AND "
                                "kafka_partition = {p:Int32} AND kafka_offset BETWEEN 0 AND {m:Int64}",
                                {"t": t, "p": p, "m": m}))
        assert now == c, f"{t}[{p}]: {c} rows up to offset {m} before the replay, {now} after"
    assert int(lab_ch.scalar("SELECT count() FROM nids.zeek")) >= zeek_before   # new conn logs may arrive
    dup = lab_ch.scalar("SELECT count() FROM (SELECT kafka_topic, kafka_partition, kafka_offset, count() c "
                        "FROM nids.alerts WHERE kafka_offset >= 0 "
                        "GROUP BY kafka_topic, kafka_partition, kafka_offset HAVING c > 1)")
    assert int(dup) == 0
