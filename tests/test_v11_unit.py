"""v1.1 unit tests (no Docker): normaliser, envelope schema, ingestor batching / exactly-once logic."""
import json
import sys
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "ingestor"))

from ingestor import Batch  # noqa: E402
from nids_core.normalize import InvalidEvent, alert_row, parse_envelope, to_row, zeek_row  # noqa: E402

SCHEMA = json.loads((ROOT / "storage" / "schemas" / "sensor-event.json").read_text())
VALIDATOR = jsonschema.Draft7Validator(SCHEMA)

EVE = {"timestamp": "2026-12-16T06:30:29.848999+0000", "flow_id": 123, "event_type": "alert",
       "src_ip": "203.0.113.5", "src_port": 4444, "dest_ip": "172.28.0.10", "dest_port": 80, "proto": "TCP",
       "app_proto": "http", "community_id": "1:abc=",
       "alert": {"action": "allowed", "gid": 1, "signature_id": 1000003, "rev": 1,
                 "signature": "NIDS LOCAL SQL injection", "category": "Web Application Attack", "severity": 1}}
# ts 1797402629.848999 = 2026-12-16 06:30:29.848999 UTC
ZEEK = {"ts": 1797402629.848999, "uid": "Cabc", "id.orig_h": "203.0.113.5", "id.orig_p": 4444,
        "id.resp_h": "172.28.0.10", "id.resp_p": 80, "method": "GET"}


def env(type_="eve", event=None, **kw):
    e = {"v": 1, "sensor_id": "s1", "type": type_, "log_type": "alert" if type_ == "eve" else "http",
         "event": event if event is not None else (EVE if type_ == "eve" else ZEEK)}
    e.update(kw)
    return e


# TC-47 normaliser ---------------------------------------------------------------------------
def test_tc47_alert_row_mapping():
    r = alert_row("s1", EVE)
    assert r["ts"] == "2026-12-16 06:30:29.848999"
    assert (r["sid"], r["severity"], r["src_ip"], r["dest_port"], r["community_id"]) == (1000003, 1, "203.0.113.5", 80, "1:abc=")
    assert json.loads(r["raw"]) == EVE


def test_tc47_zeek_row_mapping():
    r = zeek_row("s1", "http", ZEEK)
    assert r["ts"] == "2026-12-16 06:30:29.848999" and r["log_type"] == "http"
    assert (r["src_ip"], r["src_port"], r["dest_ip"], r["dest_port"], r["uid"]) == ("203.0.113.5", 4444, "172.28.0.10", 80, "Cabc")


@pytest.mark.parametrize("bad", [
    b"not json", b"[1,2]", json.dumps(env(v=2)).encode(), json.dumps(env(type_="netflow")).encode(),
    json.dumps(env(event={**EVE, "event_type": "flow"})).encode(),
    json.dumps(env(event={**EVE, "timestamp": "yesterday"})).encode(),
    json.dumps(env("zeek", event={**ZEEK, "ts": "x"})).encode(),
])
def test_tc47_invalid_events_raise(bad):
    with pytest.raises(InvalidEvent):
        to_row(parse_envelope(bad))


# TC-48 schema ---------------------------------------------------------------------------------
def test_tc48_schema_accepts_valid_envelopes():
    assert not list(VALIDATOR.iter_errors(env()))
    assert not list(VALIDATOR.iter_errors(env("zeek")))


@pytest.mark.parametrize("bad", [
    env(v=2), env(sensor_id=""), env(type_="flow"), env(event="x"),
    env(event={k: v for k, v in EVE.items() if k != "alert"}),
    env(event={**EVE, "alert": {"signature_id": "1000003"}}),
    {k: v for k, v in env("zeek").items() if k != "log_type"},
    env("zeek", event={"uid": "x"}),
])
def test_tc48_schema_rejects(bad):
    assert list(VALIDATOR.iter_errors(bad))


# TC-49 batching / exactly-once -------------------------------------------------------------------
class Msg:
    def __init__(self, topic, partition, offset, value):
        self._t, self._p, self._o = topic, partition, offset
        self._v = value if isinstance(value, bytes) else json.dumps(value).encode()

    def topic(self): return self._t
    def partition(self): return self._p
    def offset(self): return self._o
    def value(self): return self._v
    def key(self): return None


def test_tc49_batch_groups_by_partition_routes_dlq_and_tracks_commits():
    b = Batch()
    b.add(Msg("sensor.eve", 0, 10, env()), VALIDATOR)
    b.add(Msg("sensor.eve", 0, 11, b"garbage"), VALIDATOR)
    b.add(Msg("sensor.eve", 1, 5, env()), VALIDATOR)
    b.add(Msg("sensor.zeek", 2, 7, env("zeek")), VALIDATOR)
    b.add(Msg("sensor.zeek", 2, 8, env()), VALIDATOR)          # eve event on the zeek topic
    ins = {(t, tok): rows for t, rows, tok in b.inserts()}
    assert set(ins) == {("alerts", "alerts:sensor.eve:0:10-10"), ("alerts", "alerts:sensor.eve:1:5-5"),
                        ("zeek", "zeek:sensor.zeek:2:7-7")}
    row = ins[("alerts", "alerts:sensor.eve:0:10-10")][0]
    assert (row["kafka_partition"], row["kafka_offset"]) == (0, 10)
    assert [reason for _, reason in b.dead] == ["not JSON: Expecting value: line 1 column 1 (char 0)",
                                                "event type 'eve' does not belong on topic sensor.zeek"]
    assert b.commit == {("sensor.eve", 0): 12, ("sensor.eve", 1): 6, ("sensor.zeek", 2): 9}


def test_tc49_already_stored_offsets_are_skipped_but_committed():
    b = Batch(stored={("sensor.eve", 0): 11})
    for off in (10, 11, 12):
        b.add(Msg("sensor.eve", 0, off, env()), VALIDATOR)
    rows = [r for _, rs, _ in b.inserts() for r in rs]
    assert [r["kafka_offset"] for r in rows] == [12] and b.skipped == 2
    assert b.commit == {("sensor.eve", 0): 13}
