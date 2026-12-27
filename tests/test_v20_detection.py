"""v2.0 release gate, offline half (TC-109): real Zeek (Docker) over each behaviour PCAP -> v1.2 events ->
behaviour engine. Each detector fires on its PCAP, exactly once and alone; the benign PCAP fires nothing."""
import json

import jsonschema
import pytest

import gen_pcaps
import run_zeek
from nids_core.behavior import Engine
from nids_core.flowfeatures import FEATURE_NAMES, is_flow, vector


@pytest.fixture(scope="module")
def zeek_events(root):
    if not run_zeek.zeek_available():
        pytest.fail(f"Docker with image {run_zeek.ZEEK_IMAGE} is required for the v2.0 gate")
    pcaps = gen_pcaps.generate_behavior(root / "data" / "pcaps" / "behavior")
    return {name: run_zeek.events(run_zeek.run_zeek(path, root / "data" / "output" / "zeek" / name))
            for name, path in pcaps.items()}


def findings(evs):
    eng = Engine()
    out = [f for ev in evs for f in eng.observe(ev)]
    eng.commit()
    return out


@pytest.mark.parametrize("pcap", sorted(gen_pcaps.BEHAVIOR_EXPECTED))
def test_tc109_gate_detector_fires_on_its_pcap(pcap, zeek_events, root):
    det, entity = gen_pcaps.BEHAVIOR_EXPECTED[pcap]
    got = findings(zeek_events[pcap])
    assert [(f["behavior"]["detector"], f["behavior"]["entity"]) for f in got] == [(det, entity)]
    schema = json.loads((root / "storage/schemas/nids-event.json").read_text(encoding="utf-8"))
    jsonschema.validate(got[0], schema)


def test_tc109_gate_benign_pcap_is_silent(zeek_events):
    evs = zeek_events["bhv_benign"]
    assert sum(1 for e in evs if is_flow(e)) >= 20, "benign PCAP must carry real traffic"
    assert findings(evs) == []


def test_tc109_benign_mixed_with_each_attack_changes_nothing(zeek_events):
    """Interleaving the benign traffic must neither hide an attack nor add a finding."""
    for pcap, (det, entity) in gen_pcaps.BEHAVIOR_EXPECTED.items():
        mixed = sorted(zeek_events[pcap] + zeek_events["bhv_benign"], key=lambda e: e["time"])
        assert [(f["behavior"]["detector"], f["behavior"]["entity"]) for f in findings(mixed)] == [(det, entity)]


def test_tc109_zeek_flows_carry_v1_2_fields_and_features(zeek_events):
    exfil = [e for e in zeek_events["bhv_exfil"] if is_flow(e)]
    assert len(exfil) == 1
    e = exfil[0]
    assert e["traffic"]["bytes_out"] == 6_000_000 and e["traffic"]["bytes_in"] == 20_000
    assert e["status_code"] == "SF" and e["duration"] > 0 and e["connection_info"]["flag_history"].startswith("ShAD")
    v = dict(zip(FEATURE_NAMES, vector(e)))
    assert v["internal_to_external"] == 1 and v["bytes_ratio_out"] > 0.99
    scan = [e for e in zeek_events["bhv_scan"] if is_flow(e)]
    assert scan and all(e["status_code"] == "REJ" for e in scan)
