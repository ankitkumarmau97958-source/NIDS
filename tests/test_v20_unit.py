"""v2.0 unit tests (no Docker): contract v1.2 flow fields, flow features, the six behaviour detectors,
replay / abort semantics of the engine, service wiring (TC-104 .. TC-109)."""
import copy
import json
import sys
from pathlib import Path

import jsonschema
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "behavior"))

import behavior_service  # noqa: E402
from nids_core import flowfeatures  # noqa: E402
from nids_core.behavior import BEHAVIOR_SIDS, DETECTORS, Engine, Params, base_domain, dns_suspicion  # noqa: E402
from nids_core.enrich import Enricher, GeoProvider  # noqa: E402
from nids_core.ocsf import SCHEMA_VERSION, finding_alert_row, normalize  # noqa: E402

SCHEMA = json.loads((ROOT / "storage/schemas/nids-event.json").read_text(encoding="utf-8"))
VALIDATOR = jsonschema.Draft7Validator(SCHEMA)
ENRICHER = Enricher(GeoProvider(ROOT / "enrichment" / "geo-lab.json"),
                    "172.28.0.0/16,10.0.0.0/8,192.168.0.0/16", [])
T0 = 1_797_400_000.0
_off = [0]


def zeek(log_type: str, rec: dict) -> dict:
    _off[0] += 1
    env = {"v": 1, "sensor_id": "sensor-lab-01", "type": "zeek", "log_type": log_type, "event": rec}
    return ENRICHER.enrich(normalize(env, ("sensor.zeek", 0, _off[0])))


def conn(src, dst, dport, t, state="SF", out=200, inn=300, dur=0.2, uid=None, sport=40000):
    _off[0] += 1
    return zeek("conn", {"ts": T0 + t, "uid": uid or f"C{_off[0]}", "id.orig_h": src, "id.orig_p": sport,
                         "id.resp_h": dst, "id.resp_p": dport, "proto": "tcp", "duration": dur,
                         "orig_bytes": out, "resp_bytes": inn, "orig_pkts": 5, "resp_pkts": 5,
                         "conn_state": state, "history": "ShADadFf" if state == "SF" else "Sr"})


def dns(src, q, t):
    return zeek("dns", {"ts": T0 + t, "uid": f"D{_off[0]}", "id.orig_h": src, "id.orig_p": 5353,
                        "id.resp_h": "10.0.0.53", "id.resp_p": 53, "proto": "udp", "query": q, "qtype_name": "A"})


def run(events, engine=None):
    eng = engine or Engine()
    out = [f for ev in events for f in eng.observe(ev)]
    eng.commit()
    return out


def kinds(findings):
    return [(f["behavior"]["detector"], f["behavior"]["entity"]) for f in findings]


# TC-104 contract v1.2 ----------------------------------------------------------------------------
def test_tc104_conn_carries_traffic_duration_state_and_history():
    ev = conn("10.0.0.5", "203.0.113.9", 443, 0, out=5000, inn=70, dur=1.5)
    assert ev["metadata"]["version"] == SCHEMA_VERSION and SCHEMA_VERSION >= "1.2"
    assert ev["traffic"] == {"bytes_out": 5000, "bytes_in": 70, "packets_out": 5, "packets_in": 5}
    assert ev["duration"] == 1500 and ev["status_code"] == "SF"
    assert ev["connection_info"]["flag_history"] == "ShADadFf"
    assert list(VALIDATOR.iter_errors(ev)) == []


def test_tc104_flow_fields_are_optional_and_only_on_conn():
    bare = zeek("conn", {"ts": T0, "uid": "Cx", "id.orig_h": "10.0.0.1", "id.orig_p": 1, "id.resp_h": "10.0.0.2",
                         "id.resp_p": 2, "proto": "udp"})
    assert not {"traffic", "duration", "status_code"} & set(bare)
    assert "flag_history" not in bare["connection_info"]
    h = zeek("http", {"ts": T0, "uid": "Ch", "id.orig_h": "10.0.0.1", "id.orig_p": 1, "id.resp_h": "10.0.0.2",
                      "id.resp_p": 80, "method": "GET", "host": "a.test", "uri": "/", "orig_bytes": 5})
    assert "traffic" not in h
    neg = zeek("conn", {"ts": T0, "uid": "Cn", "id.orig_h": "10.0.0.1", "id.orig_p": 1, "id.resp_h": "10.0.0.2",
                        "id.resp_p": 2, "proto": "tcp", "orig_bytes": -4, "duration": "x"})
    assert "traffic" not in neg and "duration" not in neg
    assert list(VALIDATOR.iter_errors(bare)) == [] and list(VALIDATOR.iter_errors(neg)) == []


@pytest.mark.parametrize("ok,status", [(True, (1, "Success")), (False, (2, "Failure"))])
def test_tc104_ssh_auth_outcome(ok, status):
    ev = zeek("ssh", {"ts": T0, "uid": "Cs", "id.orig_h": "10.0.0.1", "id.orig_p": 1, "id.resp_h": "10.0.0.2",
                      "id.resp_p": 22, "auth_success": ok})
    assert (ev["status_id"], ev["status"]) == status
    unknown = zeek("ssh", {"ts": T0, "uid": "Cs2", "id.orig_h": "10.0.0.1", "id.orig_p": 1, "id.resp_h": "10.0.0.2",
                           "id.resp_p": 22})
    assert "status_id" not in unknown


def test_tc104_v1_1_events_still_validate_and_v1_1_frozen():
    pub = sorted((ROOT / "tests/contracts/published/v1.1").glob("*.json"))
    assert len(pub) >= 14
    for f in pub:
        doc = json.loads(f.read_text(encoding="utf-8"))
        assert doc["metadata"]["version"] == "1.1"
        assert list(VALIDATOR.iter_errors(doc)) == [], f.name


def test_tc104_schema_change_is_backward_compatible_with_v1_1():
    """Every v1.1 property keeps its definition; v1.2 only adds optional properties."""
    old_props = {"metadata", "time", "time_dt", "class_uid", "class_name", "category_uid", "activity_id",
                 "type_uid", "severity_id", "severity", "src_endpoint", "dst_endpoint", "connection_info",
                 "finding_info", "query", "http_request", "tls", "file", "threat_intel"}
    assert old_props <= set(SCHEMA["properties"])
    added = set(SCHEMA["properties"]) - old_props
    assert {"traffic", "duration", "status_code", "status_id", "status", "behavior"} <= added <= {"traffic", "duration", "status_code", "status_id", "status", "behavior",
                                                                           "ml", "anomaly", "drift"}
    assert not added & set(SCHEMA["required"])
    old = json.loads(json.dumps(SCHEMA["properties"]["connection_info"]))
    assert set(old["properties"]) == {"protocol_name", "app_proto", "community_uid", "uid", "flag_history"}


# TC-105 flow features -------------------------------------------------------------------------------
def test_tc105_feature_vector_is_complete_and_deterministic():
    ev = conn("10.0.0.5", "203.0.113.9", 443, 0, out=5000, inn=1000, dur=2.0)
    f = flowfeatures.features(ev)
    assert list(f) == list(flowfeatures.FEATURE_NAMES) and len(f) >= 55
    assert len(set(flowfeatures.FEATURE_NAMES)) == len(flowfeatures.FEATURE_NAMES)
    assert f["bytes_total"] == 6000 and f["bytes_per_s"] == 3000 and f["mean_pkt_size_out"] == 1000
    assert f["internal_to_external"] == 1 and f["dst_port_web"] == 1 and f["state_SF"] == 1 and f["established"] == 1
    assert f["hist_S"] == f["hist_h"] == 1 and f["hist_R"] == 0
    assert flowfeatures.vector(copy.deepcopy(ev)) == flowfeatures.vector(ev)
    assert all(isinstance(v, float) for v in flowfeatures.vector(ev))


def test_tc105_features_tolerate_missing_fields():
    f = flowfeatures.features({"class_uid": 4001})
    assert len(f) == len(flowfeatures.FEATURE_NAMES) and f["svc_none"] == 1
    assert all(v == 0 for k, v in f.items() if k != "svc_none")
    assert flowfeatures.shannon_entropy("aaaa") == 0 and flowfeatures.shannon_entropy("ab") == 1


# TC-106 detectors ------------------------------------------------------------------------------------
def test_tc106_scan_fires_at_threshold_only():
    att, tgt = "203.0.113.7", "10.0.0.10"
    below = [conn(att, tgt, p, i * 0.1, state="REJ", out=0, inn=0) for i, p in enumerate(range(1, 20))]
    assert run(below) == []
    found = run(below + [conn(att, tgt, 99, 2.0, state="REJ", out=0, inn=0)])
    assert kinds(found) == [("scan", att)]
    assert found[0]["behavior"]["features"]["max_ports_per_host"] == 20
    # same 20 ports but successful connections: not a scan
    assert run([conn(att, tgt, p, i * 0.1) for i, p in enumerate(range(1, 30))]) == []
    # spread over more than the 60 s window: no scan
    assert run([conn(att, tgt, p, i * 4.0, state="S0", out=0, inn=0) for i, p in enumerate(range(1, 30))]) == []


def test_tc106_host_sweep():
    found = run([conn("10.0.0.9", f"10.0.1.{i}", 445, i * 0.2, state="S0", out=0, inn=0) for i in range(25)])
    assert kinds(found) == [("scan", "10.0.0.9")] and found[0]["behavior"]["features"]["kind"] == "host sweep"


def test_tc106_bruteforce():
    att, tgt = "203.0.113.8", "10.0.0.10"
    tries = [conn(att, tgt, 22, i * 2.0, dur=0.5, uid=f"B{i}") for i in range(10)]
    assert kinds(run(tries[:9])) == []
    assert kinds(run(tries)) == [("bruteforce", f"{att}>{tgt}:22")]
    # ssh.log of the same flows does not double count (keyed by flow uid)
    ssh = [zeek("ssh", {"ts": T0 + i * 2.0, "uid": f"B{i}", "id.orig_h": att, "id.orig_p": 1, "id.resp_h": tgt,
                        "id.resp_p": 22, "auth_success": False}) for i in range(9)]
    assert run(tries[:5] + ssh[:4]) == []
    # long interactive sessions and unanswered SYNs are not login attempts
    assert run([conn(att, tgt, 22, i * 2.0, dur=600) for i in range(12)]) == []
    assert run([conn(att, tgt, 22, i * 2.0, state="S0", inn=0) for i in range(12)]) == []
    # not an authentication port
    assert run([conn(att, tgt, 8081, i * 2.0) for i in range(12)]) == []


def test_tc106_dns_tunnel_and_benign_names():
    p = Params()
    assert base_domain("a.b.example.co.uk") == "example.co.uk" and base_domain("x.y.test") == "y.test"
    assert dns_suspicion("www.example.com", p) is None
    assert dns_suspicion("d1a2b3c4d5e6f7.cloudfront.net", p) is None
    assert dns_suspicion("mzxw6ytboi2ggzljnzsxemlomvzgk3tu.t.evil.test", p)
    chunks = ["mzxw6ytboi2ggzljnzsxemlomvzgk3tu", "onugk4tfmqqhizlymvzhi2lomrxw4ztm", "nbswy3dpeb3w64tmmqqgc3te",
              "gezdgnbvgy3tqojqgezdgnbvgy3tqojq", "mfrggzdfmztwq2lknnwg23tpobyxe43u"]
    qs = [dns("10.0.0.5", f"{c}.{i}.evil.test", i) for i, c in enumerate(chunks)]
    assert run(qs[:4]) == []
    assert kinds(run(qs)) == [("dns_tunnel", "10.0.0.5>evil.test")]
    normal = [dns("10.0.0.6", n, i) for i, n in enumerate(["www.example.com", "mail.example.com", "a.b.c.example.org",
                                                         "img-cdn01.static.example.net", "api.example.com"] * 3)]
    assert run(normal) == []


def test_tc106_beacon_regular_vs_jittered():
    src, c2 = "10.0.0.5", "198.51.100.4"
    regular = [conn(src, c2, 443, 30.0 * i + (0.3 if i % 2 else 0)) for i in range(6)]
    assert kinds(run(regular)) == [("beacon", f"{src}>{c2}:443")]
    assert run(regular[:5]) == []
    jitter = [conn(src, c2, 443, t) for t in (0, 3, 40, 47, 130, 131, 200)]
    assert run(jitter) == []
    fast = [conn(src, c2, 443, 0.2 * i) for i in range(20)]           # floods are not beacons
    assert run(fast) == []
    internal = [conn(src, "10.0.0.7", 443, 30.0 * i) for i in range(8)]   # only external destinations
    assert run(internal) == []


def test_tc106_exfil_volume_and_ratio():
    src, dst = "10.0.0.5", "198.51.100.5"
    parts = [conn(src, dst, 443, i, out=1_300_000, inn=4000) for i in range(4)]
    assert run(parts[:3]) == []
    found = run(parts)
    assert kinds(found) == [("exfil", f"{src}>{dst}")] and found[0]["behavior"]["features"]["bytes_out"] == 5_200_000
    # symmetric transfer (sync / video call) is not exfiltration
    assert run([conn(src, dst, 443, i, out=2_000_000, inn=1_500_000) for i in range(4)]) == []
    # outside -> in is a download, not exfil
    assert run([conn(dst, src, 443, i, out=2_000_000, inn=100) for i in range(4)]) == []


def test_tc106_lateral_movement():
    src = "10.0.0.5"
    hops = [conn(src, f"10.0.2.{i}", 445 if i % 2 else 3389, i) for i in range(5)]
    assert run(hops[:4]) == []
    assert kinds(run(hops)) == [("lateral", src)]
    assert run([conn(src, f"10.0.2.{i}", 80, i) for i in range(8)]) == []                 # not admin ports
    assert run([conn(src, f"10.0.2.{i}", 445, i, state="REJ", inn=0) for i in range(8)]) == []           # failed attempts
    one_host = run([conn(src, "10.0.2.9", 445, i, uid=f"L{i}") for i in range(10)])        # one host only
    assert "lateral" not in {d for d, _ in kinds(one_host)}


def test_tc106_findings_satisfy_contract_and_map_to_alert_rows():
    evs = [conn("203.0.113.7", "10.0.0.10", p, p * 0.1, state="REJ", out=0, inn=0) for p in range(1, 25)]
    f = run(evs)[0]
    assert list(VALIDATOR.iter_errors(f)) == []
    assert f["finding_info"]["analytic"]["uid"] == "4000001" and f["behavior"]["attack_technique"] == "T1046"
    assert f["metadata"]["log_name"] == "behavior.scan" and len(f["behavior"]["evidence_uids"]) <= 10
    row = finding_alert_row(f)
    assert row["sid"] == 4000001 and row["category"] == "Reconnaissance" and row["severity"] == 2
    assert {d.sid for d in DETECTORS.values()} == BEHAVIOR_SIDS == set(range(4000001, 4000007))
    assert len({d.technique for d in DETECTORS.values()}) == 6


# TC-107 replay / exactly-once semantics -----------------------------------------------------------------
def scan_events(att="203.0.113.7"):
    return [conn(att, "10.0.0.10", p, p * 0.1, state="REJ", out=0, inn=0, uid=f"S{att}{p}") for p in range(1, 31)]


def test_tc107_duplicates_never_count_twice():
    evs = scan_events()[:19]
    assert run(evs + copy.deepcopy(evs)) == []


def test_tc107_cooldown_one_finding_per_key():
    eng = Engine()
    assert len(run(scan_events(), eng)) == 1
    assert run(scan_events(), eng) == []                                  # same scan replayed after commit


def test_tc107_aborted_batch_fires_again_identically():
    eng = Engine()
    evs = scan_events()
    first = [f for ev in evs for f in eng.observe(ev)]
    eng.abort()                                                           # transaction aborted
    again = [f for ev in evs for f in eng.observe(ev)]                    # batch re-read
    eng.commit()
    assert len(first) == len(again) == 1 and first[0]["metadata"]["uid"] == again[0]["metadata"]["uid"]
    assert [f for ev in evs for f in eng.observe(ev)] == []
    # abort restores the windows exactly: a fresh engine and a rolled-back one agree
    eng2, other = Engine(), scan_events("203.0.113.99")
    for ev in other[:10]:
        eng2.observe(ev)
    eng2.abort()
    assert "203.0.113.99" not in eng2.state["scan"]
    for ev in other[:10]:
        eng2.observe(ev)
    eng2.commit()
    for ev in other[10:15]:
        eng2.observe(ev)
    eng2.abort()
    assert len(eng2.state["scan"]["203.0.113.99"].items) == 10


def test_tc107_out_of_order_events_and_finding_ids_are_deterministic():
    evs = scan_events()
    a, b = run(list(reversed(evs))), run(list(reversed(evs)))
    assert kinds(a) == [("scan", "203.0.113.7")] and a[0]["metadata"]["uid"] == b[0]["metadata"]["uid"]


def test_tc107_state_is_bounded():
    eng = Engine(Params(max_keys=50, max_entries=10))
    for i in range(300):
        eng.observe(conn(f"10.9.{i // 250}.{i % 250}", "10.0.0.10", 1000 + i, i * 0.01, state="REJ", inn=0))
    for i in range(40):
        eng.observe(conn("10.8.0.1", "10.0.0.10", 2000 + i, i * 0.01, state="REJ", inn=0))
    assert len(eng.state["scan"]) <= 50
    assert all(len(w.items) <= 10 for w in eng.state["scan"].values())


def test_tc107_suricata_alerts_and_findings_are_ignored():
    det = run(scan_events())[0]
    assert Engine().observe(det) == []
    assert Engine().observe({"class_uid": 2004, "metadata": {}}) == []


# TC-108 service wiring ----------------------------------------------------------------------------------
def test_tc108_config_and_params_from_env():
    cfg = behavior_service.Config({"NIDS_BEHAVIOR_SCAN_PORTS": "7", "NIDS_BEHAVIOR_BEACON_MAX_CV": "0.2",
                                   "NIDS_BEHAVIOR_DETECTORS": "scan,beacon"})
    assert cfg.params.scan_ports == 7 and cfg.params.beacon_max_cv == 0.2 and cfg.detectors == ("scan", "beacon")
    with pytest.raises(ValueError):
        behavior_service.Config({"NIDS_BEHAVIOR_DETECTORS": "scan,teleport"})
    assert cfg.out_topic == "detections" and cfg.topics == ["events.enriched"]


class Msg:
    def __init__(self, value, offset):
        self._v, self._o = value, offset

    def value(self):
        return self._v

    def topic(self):
        return "events.enriched"

    def partition(self):
        return 0

    def offset(self):
        return self._o


def test_tc108_service_transform_validates_and_stages_until_commit():
    from nids_core.normalize import InvalidEvent
    cfg = behavior_service.Config({"NIDS_EVENT_SCHEMA_FILE": str(ROOT / "storage/schemas/nids-event.json")})
    svc = behavior_service.BehaviorService(cfg)
    out = []
    for i, ev in enumerate(scan_events("203.0.113.44")):
        out += svc.transform(Msg(json.dumps(ev).encode(), i))
    assert len(out) == 1 and out[0][0] == b"203.0.113.44"
    assert out[0][1]["metadata"]["original_ref"] == {"topic": "events.enriched", "partition": 0, "offset": 19}
    svc.on_abort()
    assert sum(len(svc.transform(Msg(json.dumps(ev).encode(), i)))
               for i, ev in enumerate(scan_events("203.0.113.44"))) == 1
    svc.on_commit()
    assert svc.stats.snapshot()["findings"]["scan"] == 2 and svc.stats.snapshot()["keys"]["scan"] == 1
    with pytest.raises(InvalidEvent):
        svc.transform(Msg(b"{not json", 99))


def test_tc108_compose_prometheus_and_txloop_hooks():
    c = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    b = c["behavior"]
    assert b["environment"]["NIDS_KAFKA_BROKERS"] == "redpanda:9092" and "18006:8006" in b["ports"][0]
    alerts = (ROOT / "ops/prometheus/alerts.yml").read_text(encoding="utf-8")
    assert "behavior" in alerts.split("PipelineServiceDown")[1].split("\n")[1]
    src = (ROOT / "nids_core/txloop.py").read_text(encoding="utf-8")
    assert src.index("self.on_abort()") < src.index("self.on_commit()")
    import ast
    tree = ast.parse((ROOT / "services/behavior/behavior_service.py").read_text(encoding="utf-8"))
    mods = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert "nids_core.txloop" in mods
