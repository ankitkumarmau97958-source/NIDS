"""v1.3 integration tests: threat-intel feeds, IOC matching, gate PCAP (TC-74 .. TC-79)."""
import json
import sys
import time
import urllib.request
import uuid

import httpx
import pytest
from confluent_kafka import Producer

import lab

sys.path.insert(0, str(lab.ROOT / "tools"))
import gen_pcaps  # noqa: E402

TI_SIDS = (3000001, 3000002, 3000003, 3000004)
TGT = lab.TARGET_IP


@pytest.fixture(scope="module")
def admin(lab_ch):
    with httpx.Client(base_url=lab.API_URL, timeout=60) as c:
        r = c.post("/api/v1/auth/login", json={"username": lab.ADMIN_USER, "password": lab.ADMIN_PASSWORD})
        assert r.status_code == 200, r.text
        c.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
        yield c


def client_for(admin, role):
    name, pw = f"{role}-{uuid.uuid4().hex[:6]}", "Pass-" + uuid.uuid4().hex
    assert admin.post("/api/v1/users", json={"username": name, "password": pw, "role": role}).status_code == 201
    c = httpx.Client(base_url=lab.API_URL, timeout=60)
    c.headers["Authorization"] = "Bearer " + c.post("/api/v1/auth/login", json={"username": name, "password": pw}).json()["access_token"]
    return c


def ti_alerts(ch, since: str, where: str = "1", params=None):
    return ch.query("SELECT toString(alert_id) AS id, sid, signature, severity, src_ip, dest_ip, kafka_topic, raw "
                    "FROM nids.alerts WHERE sid IN (3000001, 3000002, 3000003, 3000004) "
                    "AND ingest_ts >= parseDateTime64BestEffort({since:String}, 3, 'UTC') AND " + where,
                    {"since": since, **(params or {})})


def now_ch(ch) -> str:
    return str(ch.scalar("SELECT now64(3, 'UTC') AS t"))


def replay(pcap_path):
    lab.sh(["docker", "cp", str(pcap_path), "nids-attacker-1:/tmp/replay.pcap"])
    lab.sh(["docker", "cp", str(lab.ROOT / "tools" / "replay" / "replay.py"), "nids-attacker-1:/tmp/replay.py"])
    r = lab.exec_in("attacker", "python3 /tmp/replay.py /tmp/replay.pcap")
    assert "replayed" in r.stdout, r.stdout + r.stderr


def wait_ti_iocs(timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = lab.ti_stats()
        if s.get("iocs", 0) >= 12:
            return s
        time.sleep(1)
    return lab.ti_stats()


# TC-74 ------------------------------------------------------------------------------------------
def test_tc74_feeds_collected_with_health_and_failure_isolation(lab_ch, admin):
    wait_ti_iocs()
    r = admin.get("/api/v1/ti/feeds").json()
    feeds = {f["name"]: f for f in r["feeds"]}
    for name in ("abuse.ch-feodo", "abuse.ch-urlhaus", "abuse.ch-threatfox", "otx", "misp"):
        assert feeds[name]["last_ok"] and feeds[name]["iocs"] > 0 and feeds[name]["enabled"], feeds[name]
    assert feeds["broken-feed"]["last_ok"] is None and "404" in feeds["broken-feed"]["error"]
    assert feeds["abuse.ch-feodo"]["rejected"] == 1                      # 999.1.1.1 in the feed
    by_src = {(x["source"], x["type"]): x["n"] for x in r["by_source"]}
    assert by_src[("otx", "url")] == 1, "OTX page 2 must be followed"
    assert by_src[("abuse.ch-threatfox", "sha256")] == 1
    vals = {i["value"] for i in admin.get("/api/v1/iocs", params={"limit": 500}).json()["items"]}
    assert "apt-exfil.test" in vals and "not-for-ids.test" not in vals    # MISP to_ids=false skipped
    assert "198.51.100.78" not in vals                                   # OTX inactive skipped
    s = lab.ti_stats()
    assert s["contract"].startswith("detections-value") and s["iocs"] >= 12


# TC-75 (release gate) -----------------------------------------------------------------------------
def test_tc75_gate_known_ioc_pcap_produces_ti_alerts(lab_ch, tmp_path):
    wait_ti_iocs()
    since = now_ch(lab_ch)
    replay(gen_pcaps.generate_ti(tmp_path))
    want = {(kind, value) for (kind, value, _src) in gen_pcaps.TI_EXPECTED}
    deadline, found = time.time() + 90, {}
    while time.time() < deadline and set(found) != want:
        for a in ti_alerts(lab_ch, since):
            ioc = json.loads(a["raw"])["threat_intel"]["ioc"]
            found[(ioc["type"], ioc["value"])] = a
        time.sleep(1)
    assert set(found) == want, f"missing TI alerts: {want - set(found)}"
    for (kind, value, source), observed in gen_pcaps.TI_EXPECTED.items():
        a = found[(kind, value)]
        ti = json.loads(a["raw"])["threat_intel"]
        assert source in ti["sources"] and ti["observed_value"] == observed
        assert a["kafka_topic"] == "detections" and a["src_ip"] == gen_pcaps.TI_CLIENT
        assert int(a["severity"]) == 1                    # all lab indicators have confidence >= 75
    assert {int(a["sid"]) for a in found.values()} == {3000001, 3000002, 3000003}
    # benign control flow never alerts
    benign = ti_alerts(lab_ch, since, "position(raw, {d:String}) > 0", {"d": gen_pcaps.TI_BENIGN_DOMAIN})
    assert benign == []


def test_tc75_ti_alerts_reach_api_and_notifications(lab_ch, admin):
    rows = admin.get("/api/v1/alerts", params={"sid": 3000003, "limit": 5}).json()["items"]
    assert rows, "TI alert not visible through the API"
    detail = admin.get(f"/api/v1/alerts/{rows[0]['id']}").json()
    assert detail["category"] == "Threat Intelligence"
    assert detail["raw"]["threat_intel"]["ioc"]["value"] == "http://malware-drop.test/payload.exe"
    # regression: context must come from the finding itself, never from a sensor.eve event that happens
    # to sit at the same partition/offset as the detections-topic record
    enr = detail["enrichment"]
    assert (enr["src"]["ip"], enr["dst"]["ip"]) == (detail["src_ip"], detail["dest_ip"])
    assert enr["event_id"] == detail["raw"]["metadata"]["uid"]
    deadline = time.time() + 30
    while time.time() < deadline:
        with urllib.request.urlopen(lab.SINK_URL + "/messages", timeout=5) as r:
            msgs = json.loads(r.read())
        if any(m["kind"] == "webhook" and "NIDS TI url match" in json.dumps(m) for m in msgs):
            break
        time.sleep(1)
    else:
        pytest.fail("high-confidence TI alert was not notified")


# TC-76 ------------------------------------------------------------------------------------------
def test_tc76_manual_ioc_rbac_live_match_and_removal(lab_ch, admin):
    viewer, analyst = client_for(admin, "viewer"), client_for(admin, "analyst")
    mark = uuid.uuid4().hex[:10]
    url = f"http://{TGT}/ti-manual-{mark}"
    try:
        assert viewer.post("/api/v1/iocs", json={"type": "url", "value": url}).status_code == 403
        assert analyst.post("/api/v1/iocs", json={"type": "url", "value": "javascript:x"}).status_code == 422
        assert analyst.post("/api/v1/iocs", json={"type": "domain", "value": "10.0.0.1"}).status_code == 422
        r = analyst.post("/api/v1/iocs", json={"type": "url", "value": url.replace("http://", "HTTP://"),
                                               "confidence": 60, "threat": "lab-manual", "tags": ["Test"]})
        assert r.status_code == 201, r.text
        ioc = r.json()          # scheme/host normalised, path kept, tags lower-cased
        assert (ioc["source"], ioc["value"], ioc["tags"]) == ("manual", url, ["test"])
        assert ioc["created_by"].startswith("analyst-")
        assert viewer.get("/api/v1/iocs", params={"q": mark, "source": "manual"}).json()["total"] == 1

        version = lab.ti_stats()["ioc_version"]
        deadline = time.time() + 20
        while time.time() < deadline and lab.ti_stats()["ioc_version"] == version:
            time.sleep(1)
        since = now_ch(lab_ch)
        lab.exec_in("attacker", f"curl -s -o /dev/null '{url}'")          # real traffic through the sensor
        deadline, hits = time.time() + 60, []
        while time.time() < deadline and not hits:
            hits = ti_alerts(lab_ch, since, "sid = 3000003 AND position(raw, {m:String}) > 0", {"m": mark})
            time.sleep(1)
        assert hits, "manual IOC did not match live traffic"
        assert int(hits[0]["severity"]) == 2                               # confidence 60 -> medium

        for i in viewer.get("/api/v1/iocs", params={"q": mark}).json()["items"]:
            assert analyst.delete(f"/api/v1/iocs/{i['id']}").status_code == 403
            assert admin.delete(f"/api/v1/iocs/{i['id']}").status_code == 200
        version = lab.ti_stats()["ioc_version"]
        deadline = time.time() + 20
        while time.time() < deadline and lab.ti_stats()["ioc_version"] == version:
            time.sleep(1)
        since = now_ch(lab_ch)
        lab.exec_in("attacker", f"curl -s -o /dev/null '{url}'")
        time.sleep(12)
        assert ti_alerts(lab_ch, since, "position(raw, {m:String}) > 0", {"m": mark}) == [], \
            "deleted IOC still matching"
    finally:
        viewer.close()
        analyst.close()


# TC-77 ------------------------------------------------------------------------------------------
def test_tc77_ti_matcher_crash_mid_stream_is_exactly_once(lab_ch):
    wait_ti_iocs()
    sensor = "ti-eos-" + uuid.uuid4().hex[:8]
    n = 300
    p = Producer({"bootstrap.servers": lab.KAFKA, "enable.idempotence": True})
    for i in range(n):
        ev = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime()), "event_type": "alert",
              "src_ip": "172.28.0.25", "src_port": 30000 + i, "dest_ip": "203.0.113.66", "dest_port": 443,
              "proto": "TCP", "alert": {"signature_id": 1999999, "severity": 3, "signature": "NIDS TEST synthetic"}}
        p.produce("sensor.eve", json.dumps({"v": 1, "sensor_id": sensor, "type": "eve", "event": ev}).encode())
    assert p.flush(20) == 0
    time.sleep(1)
    lab.compose("kill", "ti", timeout=60)
    time.sleep(2)
    lab.compose("start", "ti", timeout=120)
    deadline, rows = time.time() + 180, []
    while time.time() < deadline:
        rows = lab_ch.query("SELECT JSONExtractString(raw, 'metadata', 'uid') AS uid FROM nids.alerts "
                            "WHERE sid = 3000001 AND sensor_id = {s:String}", {"s": sensor})
        if len(rows) >= n:
            time.sleep(3)
            rows = lab_ch.query("SELECT JSONExtractString(raw, 'metadata', 'uid') AS uid FROM nids.alerts "
                                "WHERE sid = 3000001 AND sensor_id = {s:String}", {"s": sensor})
            break
        time.sleep(1)
    assert len(rows) == n, f"expected exactly {n} TI alerts, got {len(rows)}"
    assert len({r["uid"] for r in rows}) == n


# TC-78 ------------------------------------------------------------------------------------------
def test_tc78_contract_v1_1_registered_and_old_events_still_valid(lab_ch):
    import jsonschema
    from nids_core.registry import fetch_latest_schema
    for subject in ("events.enriched-value", "detections-value"):
        schema = fetch_latest_schema(lab.REGISTRY_URL, subject)
        assert "threat_intel" in schema["properties"] and "tls" in schema["properties"]
        for f in sorted((lab.ROOT / "tests" / "contracts" / "published").glob("v*/*.json")):
            jsonschema.validate(json.loads(f.read_text()), schema)
    with urllib.request.urlopen(f"{lab.REGISTRY_URL}/subjects/events.enriched-value/versions", timeout=10) as r:
        versions = json.loads(r.read())
    assert len(versions) >= 1
    row = lab_ch.query("SELECT doc FROM nids.events WHERE log_name = 'zeek.dns' ORDER BY ts DESC LIMIT 1")
    ver = json.loads(row[0]["doc"])["metadata"]["version"] if row else ""
    assert tuple(map(int, ver.split("."))) >= (1, 1), ver        # 1.1 or any later additive minor


# TC-79 ------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def browser(lab_ch):
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    b = p.chromium.launch(channel="msedge", headless=True)
    yield b
    b.close()
    p.stop()


def test_tc79_ui_shows_threat_intel_section(browser, lab_ch):
    page = browser.new_page(viewport={"width": 1400, "height": 1000})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(lab.UI_URL)
    if page.locator("#u").count():
        page.fill("#u", lab.ADMIN_USER)
        page.fill("#p", lab.ADMIN_PASSWORD)
        page.click("button[type=submit]")
    page.wait_for_selector("[data-testid=alert-table]")
    page.get_by_role("button", name="All").click()
    page.fill("[data-testid=search]", "3000003")
    page.wait_for_selector("[data-testid=alert-row][data-sid='3000003']", timeout=30000)
    page.locator("[data-testid=alert-row][data-sid='3000003']").first.click()
    page.wait_for_selector("[data-testid=alert-ti]")
    close = page.get_by_role("button", name="Close").bounding_box()
    assert close and close["x"] + close["width"] <= 1400, "drawer overflows the viewport (long indicator)"
    drawer = page.locator("[data-testid=alert-drawer]")
    assert drawer.evaluate("d => d.scrollWidth <= d.clientWidth"), "drawer has horizontal overflow"
    src_ip = page.locator("[data-testid=ctx-source] dd.mono").first.inner_text().rsplit(":", 1)[0]
    assert src_ip in page.inner_text("[data-testid=alert-drawer] dl.kv"), "context must belong to this alert"
    assert page.inner_text("[data-testid=ti-indicator]").startswith("url: http://")
    assert "abuse.ch-urlhaus" in page.inner_text("[data-testid=ti-sources]") or \
        "manual" in page.inner_text("[data-testid=ti-sources]")
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-ti-alert.png"))
    page.keyboard.press("Escape")
    assert not errors, errors
    page.close()
