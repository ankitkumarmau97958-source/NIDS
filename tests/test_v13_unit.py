"""v1.3 unit tests (no Docker): TI feed parsers, IOC normalisation, matching, TI findings, ingestor routing."""
import json
import sys
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in ("services/ti", "services/ingestor", "tests/contracts", "tools"):
    sys.path.insert(0, str(ROOT / p))

import ti_service  # noqa: E402
from ingestor import Batch  # noqa: E402
from nids_core.normalize import InvalidEvent  # noqa: E402
from nids_core.ocsf import finding_alert_row  # noqa: E402
from nids_core.ti import (BadIOC, IocIndex, finding, make_ioc, match, normalize, observables,  # noqa: E402
                          parse_feodo, parse_misp, parse_otx, parse_threatfox, parse_urlhaus_csv, severity_id)

FEEDS = ROOT / "tools" / "feeds"
GOLD = ROOT / "tests" / "contracts" / "expected"
SCHEMA = json.loads((ROOT / "storage" / "schemas" / "nids-event.json").read_text())
V = jsonschema.Draft7Validator(SCHEMA)


def gold(name):
    return json.loads((GOLD / f"{name}.json").read_text())


def lab_index():
    iocs = []
    for fn, f in ((parse_feodo, "feodo/ipblocklist.json"), (parse_urlhaus_csv, "urlhaus/csv_recent.txt"),
                  (parse_threatfox, "threatfox/recent.json"), (parse_misp, "misp/attributes/restSearch")):
        iocs += fn((FEEDS / f).read_bytes())[0]
    for page in ("subscribed", "subscribed_page2"):
        iocs += parse_otx((FEEDS / "otx" / "pulses" / page).read_bytes())[0]
    return IocIndex(iocs)


# TC-68 feed parsers --------------------------------------------------------------------------------
def test_tc68_feodo():
    iocs, rej = parse_feodo((FEEDS / "feodo/ipblocklist.json").read_bytes())
    assert [(i.type, i.value, i.confidence, i.threat) for i in iocs] == [
        ("ip", "203.0.113.66", 90, "botnet_cc"), ("ip", "198.51.100.99", 90, "botnet_cc")]
    assert iocs[0].tags == ["dridex", "online"] and len(rej) == 1 and "999.1.1.1" in rej[0]


def test_tc68_urlhaus_csv_skips_comments_and_normalises():
    iocs, rej = parse_urlhaus_csv((FEEDS / "urlhaus/csv_recent.txt").read_bytes())
    assert [i.value for i in iocs] == ["http://malware-drop.test/payload.exe", "http://cdn.shady.test:8080/a/b.bin?x=1"]
    assert [i.confidence for i in iocs] == [85, 70]           # online vs offline
    assert iocs[0].reference.startswith("https://urlhaus.abuse.ch/url/") and len(rej) == 1


def test_tc68_threatfox_export_and_api_shapes():
    iocs, rej = parse_threatfox((FEEDS / "threatfox/recent.json").read_bytes())
    assert {(i.type, i.value) for i in iocs} == {
        ("domain", "badcorp.test"), ("ip", "192.0.2.200"),
        ("sha256", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")}
    assert rej == ["unsupported ThreatFox type 'ja3_fingerprint'"]
    api = json.dumps({"query_status": "ok", "data": [{"ioc": "Evil.TEST", "ioc_type": "domain", "confidence_level": 60,
                                                      "threat_type": "payload_delivery", "tags": ["x"]}]}).encode()
    assert [(i.value, i.confidence, i.tags) for i in parse_threatfox(api)[0]] == [("evil.test", 60, ["x"])]


def test_tc68_otx_skips_inactive_and_unsupported():
    iocs, rej, nxt = parse_otx((FEEDS / "otx/pulses/subscribed").read_bytes())
    assert [(i.type, i.value) for i in iocs] == [("domain", "phish-login.test"), ("ip", "198.51.100.77")]
    assert nxt == "http://feeds/otx/pulses/subscribed_page2" and rej == []
    assert iocs[0].threat == "phishing" and "credential-theft" in iocs[0].tags


def test_tc68_misp_honours_to_ids_and_composite_types():
    iocs, _ = parse_misp((FEEDS / "misp/attributes/restSearch").read_bytes())
    assert [(i.type, i.value) for i in iocs] == [("domain", "apt-exfil.test"), ("ip", "192.0.2.201")]
    assert iocs[0].tags == ["apt-lab", "tlp:amber"] and iocs[0].reference == "misp:event/77"


def test_tc68_fetch_feed_auth_headers_pagination_and_post(monkeypatch):
    calls = []

    def fake_http(url, headers, body=None):
        calls.append((url, dict(headers), body))
        name = url.rsplit("/", 1)[-1]
        return (FEEDS / "otx/pulses" / name).read_bytes() if "otx" in url else \
            (FEEDS / "misp/attributes/restSearch").read_bytes()
    monkeypatch.setenv("K_OTX", "otx-secret")
    monkeypatch.setenv("K_MISP", "misp-secret")
    iocs, _ = ti_service.fetch_feed({"name": "otx", "kind": "otx", "api_key_env": "K_OTX",
                                     "url": "http://feeds/otx/pulses/subscribed"}, http=fake_http)
    assert len(calls) == 2 and all(c[1]["X-OTX-API-KEY"] == "otx-secret" for c in calls)
    assert {i.value for i in iocs} == {"phish-login.test", "198.51.100.77", "http://phish-login.test/verify"}
    calls.clear()
    ti_service.fetch_feed({"name": "misp", "kind": "misp", "api_key_env": "K_MISP",
                           "url": "http://feeds/misp/attributes/restSearch"}, http=fake_http)
    (url, headers, body), = calls
    assert headers["Authorization"] == "misp-secret" and json.loads(body)["to_ids"] == 1
    monkeypatch.delenv("K_OTX")
    with pytest.raises(RuntimeError, match="API key missing: set K_OTX"):
        ti_service.fetch_feed({"name": "otx", "kind": "otx", "api_key_env": "K_OTX", "url": "x"}, http=fake_http)


def test_tc68_feed_config_validation(tmp_path):
    p = tmp_path / "f.json"
    p.write_text(json.dumps([{"name": "x", "kind": "rss", "url": "http://x"}]))
    with pytest.raises(ValueError, match="unknown kind"):
        ti_service.load_feeds(p)
    real = ti_service.load_feeds(ROOT / "ti" / "feeds.json")
    assert {f["kind"] for f in real} == {"feodo", "urlhaus", "threatfox", "otx", "misp"}
    assert not any(f["enabled"] for f in real), "real feeds are opt-in"
    assert all(f["url"].startswith("https://") for f in real)


# TC-69 normalisation ------------------------------------------------------------------------------
@pytest.mark.parametrize("type_,raw,want", [
    ("domain", "C2.BadCorp.TEST.", "c2.badcorp.test"),
    ("domain", "*.evil.test", "evil.test"),
    ("ip", "192.0.2.200:4444", "192.0.2.200"),
    ("ip", "2001:DB8::1", "2001:db8::1"),
    ("url", "HTTP://Malware-Drop.TEST:80/payload.exe", "http://malware-drop.test/payload.exe"),
    ("url", "https://x.test:8443", "https://x.test:8443/"),
    ("url", "http://[2001:db8::1]:8080/a", "http://[2001:db8::1]:8080/a"),
    ("sha256", "275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F",
     "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"),
])
def test_tc69_normalise(type_, raw, want):
    assert normalize(type_, raw) == want


@pytest.mark.parametrize("type_,raw", [("domain", "1.2.3.4"), ("domain", "localhost"), ("domain", "a b.test"),
                                       ("ip", "evil.test"), ("url", "javascript:alert(1)"), ("url", "http://"),
                                       ("sha256", "abc"), ("md5", "z" * 32), ("cidr", "10.0.0.0/8")])
def test_tc69_bad_indicators_rejected(type_, raw):
    with pytest.raises(BadIOC):
        normalize(type_, raw)


# TC-70 matching -----------------------------------------------------------------------------------
def test_tc70_index_merges_sources_and_keeps_best_confidence():
    idx = IocIndex([make_ioc("ip", "203.0.113.66", "a", confidence=40), make_ioc("ip", "203.0.113.66", "b", confidence=95),
                    make_ioc("domain", "badcorp.test", "c")])
    hit = idx.get("ip", "203.0.113.66")
    assert hit["best"].source == "b" and hit["sources"] == {"a", "b"} and len(idx) == 2
    assert idx.domain("deep.c2.badcorp.test")["best"].value == "badcorp.test"
    assert idx.domain("badcorp.test.evil") is None and idx.domain("notbadcorp.test") is None


def test_tc70_observables_from_every_app_layer():
    assert ("domain", "apt-exfil.test", "tls.sni") in observables(gold("zeek_ssl_sni"))
    assert ("url", "http://malware-drop.test/payload.exe", "http_request.url.url_string") in observables(gold("zeek_http_full_url"))
    assert ("domain", "c2.badcorp.test", "query.hostname") in observables(gold("eve_alert_dns_tls"))
    assert ("sha256", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "file.hashes") \
        in observables(gold("zeek_files_hash"))


@pytest.mark.parametrize("name,want", [
    ("zeek_ssl_sni", {("ip", "203.0.113.66"), ("domain", "apt-exfil.test")}),
    ("zeek_http_full_url", {("url", "http://malware-drop.test/payload.exe")}),
    ("eve_alert_dns_tls", {("domain", "badcorp.test")}),
    ("zeek_files_hash", {("sha256", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")}),
    ("zeek_conn", set()),                          # 198.51.100.7 is not listed
    ("eve_sqli_internal", set()),
])
def test_tc70_match_lab_feeds_against_golden_events(name, want):
    hits = match(gold(name), lab_index())
    assert {h["ioc"].key() for h in hits} == want
    assert len(hits) == len(want), "one finding per IOC per event"


def test_tc70_findings_satisfy_contract_and_are_deterministic():
    idx = lab_index()
    ev = gold("zeek_ssl_sni")
    for hit in match(ev, idx):
        a, b = finding(ev, hit, ("events.enriched", 2, 9)), finding(ev, hit, ("events.enriched", 2, 9))
        assert a == b and list(V.iter_errors(a)) == []
        assert a["metadata"]["uid"] != ev["metadata"]["uid"]
        assert a["threat_intel"]["source_event_uid"] == ev["metadata"]["uid"]
        assert a["metadata"]["original_ref"] == {"topic": "events.enriched", "partition": 2, "offset": 9}
        assert a["finding_info"]["types"] == ["Threat Intelligence"]
    assert [severity_id(c) for c in (100, 75, 74, 50, 49, 0)] == [4, 4, 3, 3, 2, 2]


# TC-71 TI service transform ---------------------------------------------------------------------------
class Msg:
    def __init__(self, value, topic="events.enriched", partition=0, offset=5):
        self._v, self._t, self._p, self._o = value, topic, partition, offset
    def value(self): return self._v
    def topic(self): return self._t
    def partition(self): return self._p
    def offset(self): return self._o
    def key(self): return None
    def error(self): return None


@pytest.fixture
def svc(monkeypatch, tmp_path):
    monkeypatch.setenv("NIDS_EVENT_SCHEMA_FILE", str(ROOT / "storage" / "schemas" / "nids-event.json"))
    monkeypatch.setenv("NIDS_TI_FEEDS_FILE", str(tmp_path / "none.json"))
    monkeypatch.setenv("NIDS_PG_DSN", "")
    s = ti_service.TIService(ti_service.Config())
    s.set_index(list(lab_index().by_key[k]["best"] for k in lab_index().by_key))
    return s


def test_tc71_transform_emits_one_detection_per_ioc(svc):
    out = svc.transform(Msg(json.dumps(gold("zeek_ssl_sni")).encode()))
    titles = sorted(d["finding_info"]["analytic"]["name"] for _, d in out)
    assert titles == ["NIDS TI domain match", "NIDS TI ip match"]
    assert all(k for k, _ in out), "every detection is keyed (community id or source IP)"
    assert svc.transform(Msg(json.dumps(gold("zeek_conn")).encode())) == []
    assert svc.stats.snapshot()["matches"] == 2


@pytest.mark.parametrize("value,reason", [(b"{bad", "not JSON"), (b"[1]", "not a common event")])
def test_tc71_transform_rejects_garbage(svc, value, reason):
    with pytest.raises(InvalidEvent, match=reason):
        svc.transform(Msg(value))


def test_tc71_transform_never_publishes_contract_violation(svc, monkeypatch):
    real = ti_service.finding
    monkeypatch.setattr(ti_service, "finding", lambda *a: {**real(*a), "severity_id": 99})
    with pytest.raises(InvalidEvent, match="output contract"):
        svc.transform(Msg(json.dumps(gold("zeek_ssl_sni")).encode()))


class FakeStore:
    def __init__(self):
        self.states, self.upserts = {}, []

    def upsert_feed_iocs(self, iocs, ttl):
        self.upserts.append((len(iocs), ttl))
        return len(iocs)

    def feed_state(self, name, kind, url, enabled, ok, iocs=0, rejected=0, error=""):
        self.states[name] = {"ok": ok, "iocs": iocs, "error": error, "enabled": enabled}


def test_tc71_one_broken_feed_does_not_stop_the_others(svc, monkeypatch):
    svc.store = FakeStore()

    def fake_fetch(feed):
        if feed["name"] == "bad":
            raise OSError("HTTP 404")
        return [make_ioc("ip", "192.0.2.9", feed["name"])], ["one bad row"]
    monkeypatch.setattr(ti_service, "fetch_feed", fake_fetch)
    for f in ({"name": "bad", "kind": "feodo", "url": "u", "enabled": True, "ttl_days": 7},
              {"name": "good", "kind": "feodo", "url": "u", "enabled": True, "ttl_days": 3},
              {"name": "off", "kind": "feodo", "url": "u", "enabled": False, "ttl_days": 3}):
        svc.collect_once(f)
    st = svc.store.states
    assert st["bad"] == {"ok": False, "iocs": 0, "error": "HTTP 404", "enabled": True}
    assert st["good"]["ok"] and st["good"]["iocs"] == 1 and st["good"]["error"] == "one bad row"
    assert st["off"]["enabled"] is False and svc.store.upserts == [(1, 3)]


# TC-72 ingestor: detections -> alerts ------------------------------------------------------------------
def test_tc72_finding_becomes_alert_row():
    det = finding(gold("zeek_ssl_sni"), match(gold("zeek_ssl_sni"), lab_index())[0], ("events.enriched", 0, 1))
    row = finding_alert_row(det)
    assert (row["sid"], row["severity"], row["category"], row["dest_ip"]) == \
        (3000001, 1, "Threat Intelligence", "203.0.113.66")
    assert row["signature"].startswith("NIDS TI ip match: 203.0.113.66") and json.loads(row["raw"]) == det


def test_tc72_batch_routes_detections_with_per_topic_watermark():
    det = finding(gold("zeek_ssl_sni"), match(gold("zeek_ssl_sni"), lab_index())[0], ("events.enriched", 0, 1))
    not_finding = gold("zeek_conn")
    vals = {"detections": V}
    b = Batch(stored={("sensor.eve", 0): 50})          # sensor.eve offsets must not hide detections offsets
    b.add(Msg(json.dumps(det).encode(), "detections", 0, 7), vals)
    b.add(Msg(json.dumps(not_finding).encode(), "detections", 0, 8), vals)
    ins = list(b.inserts())
    assert [(t, tok) for t, _, tok in ins] == [("alerts", "alerts:detections:0:7-7")]
    assert ins[0][1][0]["kafka_topic"] == "detections" and b.skipped == 0
    assert "only carries Detection Findings" in b.dead[0][1]


# TC-73 gate PCAP is well-formed ---------------------------------------------------------------------
def test_tc73_ioc_pcap_contains_every_expected_indicator(tmp_path):
    import gen_pcaps
    from scapy.all import DNSQR, Raw, rdpcap
    pkts = rdpcap(str(gen_pcaps.generate_ti(tmp_path)))
    payload = b"".join(bytes(p[Raw].load) for p in pkts if Raw in p)
    qnames = {p[DNSQR].qname.decode().rstrip(".") for p in pkts if DNSQR in p}
    assert {"c2.badcorp.test", gen_pcaps.TI_BENIGN_DOMAIN} <= qnames
    assert b"apt-exfil.test" in payload and b"Host: malware-drop.test" in payload
    assert any(p.haslayer("IP") and p["IP"].dst == "203.0.113.66" for p in pkts)
    idx = lab_index()
    for (kind, value, source), observed in gen_pcaps.TI_EXPECTED.items():
        hit = idx.domain(observed) if kind == "domain" else idx.get(kind, observed)
        assert hit and hit["best"].value == value and source in hit["sources"], (kind, value)
    assert idx.domain(gen_pcaps.TI_BENIGN_DOMAIN) is None
