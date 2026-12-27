"""v3.0 unit tests: correlator - ATT&CK mapping, entities, risk, finding extraction, wiring (TC-151 .. TC-155).

The incident store (linking, merging, exactly-once) runs against PostgreSQL in test_v30_live.py.
"""
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "services" / "correlator"))
sys.path.insert(0, str(ROOT / "api"))

from nids_core import correlation as cor  # noqa: E402
from nids_core.behavior import DETECTORS  # noqa: E402
import correlator  # noqa: E402


def finding(src="198.18.1.10", dst="172.28.0.12", sev=4, uid="e1", t=1_700_000_000_000, **extra):
    ev = {"class_uid": 2004, "metadata": {"uid": uid, "log_name": "suricata.alert"}, "time": t, "severity_id": sev,
          "src_endpoint": {"ip": src, "zone": "external"},
          "dst_endpoint": {"ip": dst, "zone": "internal", "criticality": "high", "hostname": "web-1"},
          "finding_info": {"title": "NIDS LOCAL SQL injection", "types": ["Web Application Attack"],
                           "analytic": {"uid": "1000003"}}}
    ev.update(extra)
    return ev


def behaviour(name, **kw):
    d = DETECTORS[name]
    return finding(finding_info={"title": d.title, "types": [d.tactic], "analytic": {"uid": str(d.sid)}},
                   behavior={"detector": d.name, "attack_technique": d.technique}, **kw)


# TC-151 ATT&CK mapping -------------------------------------------------------------------------------
def test_tc151_every_behaviour_detector_maps_to_its_technique_and_tactic():
    for d in DETECTORS.values():
        a = cor.attack_of(behaviour(d.name))
        assert a and a["technique"] == d.technique, d.name
        assert a["tactic"] == d.tactic and a["tactic_id"] == cor.TACTIC_IDS[d.tactic]


def test_tc151_suricata_classtypes_sid_overrides_ti_and_ml():
    assert cor.attack_of(finding())["tactic"] == "Initial Access"
    assert cor.attack_of(finding())["technique"] == "T1190"
    ssh = finding(finding_info={"title": "ssh", "types": ["Attempted Administrator Privilege Gain"],
                                "analytic": {"uid": "1000002"}})
    assert cor.attack_of(ssh)["technique"] == "T1110"            # sid override beats the classtype
    other = finding(finding_info={"title": "x", "types": ["Attempted Administrator Privilege Gain"],
                                  "analytic": {"uid": "2000001"}})
    assert cor.attack_of(other)["tactic"] == "Privilege Escalation"
    assert cor.attack_of(finding(finding_info={"title": "x", "types": ["Misc activity"], "analytic": {"uid": "9"}})) is None
    ti = finding(threat_intel={"ioc": {"type": "ip", "value": "198.18.1.10"}})
    assert cor.attack_of(ti)["tactic"] == "Command and Control"
    assert cor.attack_of(finding(threat_intel={"ioc": {"type": "sha256", "value": "ab"}}))["technique"] == "T1105"
    assert cor.attack_of(finding(ml={"score": 0.9})) is None
    assert cor.attack_of(finding(anomaly={"score": 9})) is None


def test_tc151_mapping_tables_are_consistent():
    assert set(cor.TACTIC_IDS) == set(cor.TACTICS)
    assert all(t in cor.TACTICS for _, t in cor.TECHNIQUES.values())
    assert all(v in cor.TECHNIQUES for v in cor.SURICATA_CATEGORY.values())
    assert all(v in cor.TECHNIQUES for v in cor.SURICATA_SID.values())
    assert all(d.technique in cor.TECHNIQUES for d in DETECTORS.values())
    m = cor.attack_matrix()
    assert [t["name"] for t in m["tactics"]] == list(cor.TACTICS)
    json.dumps(m)


# TC-152 entities -------------------------------------------------------------------------------------
def test_tc152_entities_skip_unlinkable_addresses():
    assert [e["entity"] for e in cor.entities(finding())] == ["198.18.1.10", "172.28.0.12"]
    e = cor.entities(finding())[1]
    assert e["role"] == "destination" and e["zone"] == "internal" and e["criticality"] == "high"
    for bad in ("0.0.0.0", "::", "255.255.255.255", "224.0.0.251", "ff02::1", "127.0.0.1", "", "not-an-ip"):
        assert not cor.linkable(bad), bad
    assert cor.entities(finding(src="0.0.0.0", dst="0.0.0.0")) == []
    assert [e["entity"] for e in cor.entities(finding(src="10.1.1.1", dst="10.1.1.1"))] == ["10.1.1.1"]
    assert cor.linkable("2001:db8::1")


def test_tc152_drift_findings_are_not_correlated():
    from nids_core.drift import drift_finding
    rep = {"window": 1, "flows": 300, "psi_max": 0.9, "threshold": 0.25, "drifted": True, "features_drifted": 3,
           "top": [{"feature": "a", "psi": 0.9}]}
    ev = {"time": 1_700_000_000_000, "time_dt": "2023-11-14T22:13:20Z",
          "metadata": {"uid": "x", "sensor_id": "s", "original_ref": {"topic": "t", "partition": 0, "offset": 1}}}
    try:
        d = drift_finding(rep, ev, "flow-xgb:1", "ref", "tok")
    except (KeyError, TypeError):
        d = finding(src="0.0.0.0", dst="0.0.0.0", drift=rep)
    assert not cor.correlatable(d)
    assert cor.correlatable(finding())
    assert not cor.correlatable({"class_uid": 4001, "src_endpoint": {"ip": "1.2.3.4"}})


# TC-153 risk -----------------------------------------------------------------------------------------
def test_tc153_risk_parts_and_cap():
    one = cor.risk([{"severity_id": 3, "tactic": "Reconnaissance", "intel": False}], [])
    assert one == {"score": 30, "base": 30, "stages": 0, "asset": 0, "intel": 0, "volume": 0, "tactics": 1, "alerts": 1}
    chain = [{"severity_id": 4, "tactic": t, "intel": False} for t in
             ("Reconnaissance", "Initial Access", "Command and Control", "Lateral Movement", "Exfiltration")]
    r = cor.risk(chain, [{"zone": "internal", "criticality": "high"}, {"zone": "external", "criticality": "critical"}])
    assert (r["base"], r["stages"], r["asset"], r["score"]) == (50, 30, 10, 90)
    r = cor.risk(chain * 10 + [{"severity_id": 5, "tactic": None, "intel": True}],
                 [{"zone": "internal", "criticality": "critical"}])
    assert r["volume"] == 10 and r["intel"] == 10 and r["score"] == 100        # capped
    assert cor.risk([{"severity_id": 2, "tactic": None, "intel": False}] * 10, [])["volume"] == 5
    assert cor.risk([], [])["score"] == 0


def test_tc153_more_stages_never_lower_risk():
    alerts = []
    last = -1
    for t in cor.TACTICS:
        alerts.append({"severity_id": 3, "tactic": t, "intel": False})
        s = cor.risk(alerts, [])["score"]
        assert s >= last
        last = s
    # the store computes risk from SQL aggregates: same answer as from the findings themselves
    alerts = [{"severity_id": s, "tactic": t, "intel": i} for s, t, i in
              ((3, "Reconnaissance", False), (4, "Exfiltration", True), (2, None, False))]
    ents = [{"zone": "internal", "criticality": "medium"}]
    assert cor.risk_score(4, 2, 3, True, ents) == cor.risk(alerts, ents)


def test_tc153_title_and_tactic_order():
    t = cor.ordered_tactics(["Exfiltration", "Reconnaissance", "Command and Control", "Reconnaissance"])
    assert t == ["Reconnaissance", "Command and Control", "Exfiltration"]
    assert cor.title_for(t, "172.28.0.12").startswith("Multi-stage attack involving 172.28.0.12 (Reconnaissance → ")
    assert cor.title_for(["Reconnaissance"], "x").startswith("Suspicious activity")
    assert len(cor.title_for(list(cor.TACTICS) * 10, "x" * 300)) <= 250


# TC-154 extraction -----------------------------------------------------------------------------------
def test_tc154_extract_findings_only():
    f = correlator.extract(json.dumps(finding(), separators=(",", ":")).encode())
    assert f["event_uid"] == "e1" and f["sid"] == 1000003 and f["severity_id"] == 4
    assert f["attack"]["technique"] == "T1190" and len(f["entities"]) == 2
    assert f["ts"].year == 2023 and f["ts"].tzinfo is not None
    assert correlator.extract(b'{"class_uid":4001,"src_endpoint":{"ip":"1.1.1.1"}}') is None
    assert correlator.extract(b'{"class_uid":2004, broken') is None
    assert correlator.extract(b'{"class_uid":2004}') is None
    no_ent = finding(src="0.0.0.0", dst="0.0.0.0")
    assert correlator.extract(json.dumps(no_ent, separators=(",", ":")).encode()) is None


class FakeMsg:
    def __init__(self, topic, part, off, value):
        self._t, self._p, self._o, self._v = topic, part, off, value

    def topic(self): return self._t
    def partition(self): return self._p
    def offset(self): return self._o
    def value(self): return self._v
    def error(self): return None


class FakeStore:
    def __init__(self):
        self.calls = []

    def apply_batch(self, consumer, findings, offsets):
        self.calls.append((consumer, findings, offsets))
        return {"new_incidents": 1, "linked": len(findings) - 1, "merged": 0, "duplicates": 0}


def test_tc154_process_stores_findings_with_offsets_in_one_call():
    store = FakeStore()
    svc = correlator.Correlator(correlator.Config(), store=store)
    raw = lambda ev: json.dumps(ev, separators=(",", ":")).encode()  # noqa: E731
    msgs = [FakeMsg("detections", 0, 5, raw(finding(uid="a"))), FakeMsg("events.enriched", 1, 9, b'{"class_uid":4001}'),
            FakeMsg("detections", 0, 6, raw(finding(uid="b"))), FakeMsg("detections", 1, 2, b'{"class_uid":2004}')]
    svc.process(msgs)
    consumer, found, offsets = store.calls[0]
    assert consumer == "correlator" and [f["event_uid"] for f in found] == ["a", "b"]
    assert offsets == {("detections", 0): 7, ("events.enriched", 1): 10, ("detections", 1): 3}
    s = svc.stats.snapshot()
    assert (s["findings"], s["consumed"], s["new_incidents"], s["linked"], s["skipped"]) == (2, 4, 1, 1, 1)


# TC-155 wiring ---------------------------------------------------------------------------------------
def test_tc155_compose_prometheus_and_permissions():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    c = compose["correlator"]
    assert c["ports"] == ["127.0.0.1:18010:8010"] and "postgres" in c["depends_on"]
    assert "NIDS_PG_DSN" in c["environment"]
    prom = yaml.safe_load((ROOT / "ops/prometheus/prometheus.yml").read_text(encoding="utf-8"))
    jobs = {j["job_name"]: j for j in prom["scrape_configs"]}
    assert jobs["correlator"]["static_configs"][0]["targets"] == ["correlator:8010"]
    cfg = correlator.Config()
    assert (cfg.name, cfg.http_port, cfg.window) == ("correlator", 8010, 7200)
    assert cfg.topics == ["events.enriched", "detections"]
    from app.security import PERMISSIONS
    assert "incidents:read" in PERMISSIONS["viewer"]
    src = (ROOT / "api" / "app" / "main.py").read_text(encoding="utf-8")
    for route in ('"/api/v1/incidents"', '"/api/v1/incidents/{iid}"', '"/api/v1/attack"'):
        assert route in src
    docker = (ROOT / "services" / "correlator" / "Dockerfile").read_text(encoding="utf-8")
    assert "correlator.py" in docker and "USER correlator" in docker
