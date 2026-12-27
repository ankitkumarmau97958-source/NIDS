"""v1.2 integration tests: normaliser + enricher (TC-61 .. TC-67)."""
import json
import time
import urllib.request
import uuid

import httpx
import jsonschema
import pytest
from confluent_kafka import Consumer, Producer
from confluent_kafka.admin import AdminClient

import lab
from nids_core.registry import IncompatibleSchema, check_compatible, fetch_latest_schema, register_schema

TGT = lab.TARGET_IP
SUBJECT = "events.enriched-value"


def http_json(url):
    with urllib.request.urlopen(url, timeout=10) as r:
        return json.loads(r.read())


@pytest.fixture(scope="module")
def admin(lab_ch):
    with httpx.Client(base_url=lab.API_URL, timeout=60) as c:
        r = c.post("/api/v1/auth/login", json={"username": lab.ADMIN_USER, "password": lab.ADMIN_PASSWORD})
        assert r.status_code == 200, r.text
        c.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
        yield c


def client_for(admin, role):
    name = f"{role}-{uuid.uuid4().hex[:6]}"
    pw = "Pass-" + uuid.uuid4().hex
    assert admin.post("/api/v1/users", json={"username": name, "password": pw, "role": role}).status_code == 201
    c = httpx.Client(base_url=lab.API_URL, timeout=60)
    tok = c.post("/api/v1/auth/login", json={"username": name, "password": pw}).json()["access_token"]
    c.headers["Authorization"] = f"Bearer {tok}"
    return c


SYNTH_SID = 1999999          # outside every real rule range: never confused with live detections


def synthetic_alerts(sensor_id, dests, sid=SYNTH_SID, severity=3):
    """Publish alerts straight onto sensor.eve, as a remote sensor would. Returns count sent."""
    p = Producer({"bootstrap.servers": lab.KAFKA, "enable.idempotence": True})
    for i, dst in enumerate(dests):
        ev = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime()), "event_type": "alert",
              "src_ip": "172.28.0.25", "src_port": 40000 + i, "dest_ip": dst, "dest_port": 443, "proto": "TCP",
              "app_proto": "tls", "flow_id": i + 1,
              "alert": {"signature_id": sid, "gid": 1, "rev": 1, "severity": severity,
                        "signature": "NIDS TEST synthetic alert", "category": "Misc activity"}}
        p.produce("sensor.eve", key=dst.encode(),
                  value=json.dumps({"v": 1, "sensor_id": sensor_id, "type": "eve", "event": ev}).encode())
    assert p.flush(20) == 0
    return len(dests)


def events_for_sensor(ch, sensor_id):
    return ch.query("SELECT toString(event_id) AS id, dst_ip, dst_zone, dst_hostname, dst_criticality, dst_country, "
                    "dst_asn, dst_as_org, src_hostname, src_zone, orig_partition, orig_offset, doc "
                    "FROM nids.events WHERE sensor_id = {s:String}", {"s": sensor_id})


def wait_events(ch, sensor_id, want, timeout=60):
    deadline, rows = time.time() + timeout, []
    while time.time() < deadline:
        rows = events_for_sensor(ch, sensor_id)
        if len(rows) >= want:
            time.sleep(2)               # anything trailing would be a duplicate
            return events_for_sensor(ch, sensor_id)
        time.sleep(0.5)
    return rows


# TC-61 ------------------------------------------------------------------------------------------
def test_tc61_topic_contract_and_enricher_up(lab_ch):
    md = AdminClient({"bootstrap.servers": lab.KAFKA}).list_topics(timeout=10).topics
    assert len(md["events.enriched"].partitions) == 3
    assert SUBJECT in http_json(lab.REGISTRY_URL + "/subjects")
    assert http_json(f"{lab.REGISTRY_URL}/config/{SUBJECT}")["compatibilityLevel"] == "BACKWARD"
    schema = fetch_latest_schema(lab.REGISTRY_URL, SUBJECT)
    local = json.loads((lab.ROOT / "storage" / "schemas" / "nids-event.json").read_text())
    # the registry rewrites relative $refs against $id; semantically identical
    served = json.dumps(schema, sort_keys=True).replace(local["$id"] + "#", "#")
    assert json.loads(served) == local, "registry must serve exactly the schema in the repo"
    doc = json.loads((lab.ROOT / "tests" / "contracts" / "expected" / "eve_sqli_internal.json").read_text())
    jsonschema.validate(doc, schema)                       # absolute $ref resolves offline (via $id)
    s = lab.enricher_stats()
    assert s["contract"].startswith(SUBJECT) and s["assets"] >= 3, s
    assert "cidr:geo-lab.json" in s["geo_sources"]
    # generate traffic rather than rely on ambient Zeek logs (sparse, and earlier tests restart the ingestor,
    # which resets its counters)
    deadline = time.time() + 90
    while time.time() < deadline and lab.ingestor_stats()["inserted"]["events"] == 0:
        lab.exec_in("attacker", f"curl -s -o /dev/null -m 3 http://{lab.TARGET_IP}/tc61-{int(time.time())}")
        time.sleep(3)
    assert lab.ingestor_stats()["inserted"]["events"] > 0


# TC-62 ------------------------------------------------------------------------------------------
def test_tc62_registry_enforces_backward_compatible_contract(lab_ch):
    current = fetch_latest_schema(lab.REGISTRY_URL, SUBJECT)
    additive = json.loads(json.dumps(current))
    additive["properties"]["risk_score"] = {"type": "integer", "minimum": 0, "maximum": 100}
    assert check_compatible(lab.REGISTRY_URL, SUBJECT, additive) is True
    retyped = json.loads(json.dumps(current))
    retyped["properties"]["time"] = {"type": "string"}                     # breaking: retype a field
    assert check_compatible(lab.REGISTRY_URL, SUBJECT, retyped) is False
    before = http_json(f"{lab.REGISTRY_URL}/subjects/{SUBJECT}/versions")
    with pytest.raises(IncompatibleSchema):
        register_schema(lab.REGISTRY_URL, SUBJECT, retyped)
    assert http_json(f"{lab.REGISTRY_URL}/subjects/{SUBJECT}/versions") == before


# TC-63 ------------------------------------------------------------------------------------------
def test_tc63_live_attack_is_normalised_and_enriched_with_asset_context(lab_ch, admin):
    mark = uuid.uuid4().hex[:10]
    lab.exec_in("attacker", f"curl -s -o /dev/null 'http://{TGT}/e?m={mark}&id=1%20UNION%20SELECT%201'")
    deadline, alert = time.time() + 60, None
    while time.time() < deadline and not alert:
        rows = lab_ch.query("SELECT toString(alert_id) AS id, kafka_partition AS p, kafka_offset AS o FROM nids.alerts "
                            "WHERE sid = 1000003 AND position(raw, {m:String}) > 0", {"m": mark})
        alert = rows[0] if rows else None
        time.sleep(0.5)
    assert alert, "alert not stored"
    ev = None
    while time.time() < deadline and not ev:
        rows = lab_ch.query("SELECT * FROM nids.events WHERE orig_topic = 'sensor.eve' AND orig_partition = {p:Int32} "
                            "AND orig_offset = {o:Int64}", {"p": int(alert["p"]), "o": int(alert["o"])})
        ev = rows[0] if rows else None
        time.sleep(0.5)
    assert ev, "no enriched event for the alert"
    assert (int(ev["class_uid"]), int(ev["severity_id"]), ev["log_name"]) == (2004, 4, "suricata.alert")
    assert (ev["dst_hostname"], ev["dst_criticality"], ev["dst_owner"], ev["dst_zone"]) == \
        ("web-01", "high", "web-team", "internal")
    assert (ev["src_ip"], ev["src_hostname"], ev["src_zone"]) == (lab.ATTACKER_IP, "lab-net", "internal")
    assert ev["rule_uid"] == "1000003"
    # stored document satisfies the contract the registry serves
    jsonschema.validate(json.loads(ev["doc"]), fetch_latest_schema(lab.REGISTRY_URL, SUBJECT))

    detail = admin.get(f"/api/v1/alerts/{alert['id']}").json()
    assert detail["enrichment"]["dst"]["hostname"] == "web-01"
    assert detail["enrichment"]["dst"]["criticality"] == "high"
    assert detail["enrichment"]["src"]["zone"] == "internal"
    got = admin.get(f"/api/v1/events/{detail['enrichment']['event_id']}").json()
    assert got["doc"]["metadata"]["original_ref"] == {"topic": "sensor.eve", "partition": int(alert["p"]),
                                                      "offset": int(alert["o"])}
    listed = admin.get("/api/v1/events", params={"hostname": "web-01", "class_uid": 2004, "limit": 500}).json()
    assert any(i["event_id"] == got["event_id"] for i in listed["items"])


# TC-64 ------------------------------------------------------------------------------------------
def test_tc64_external_destination_gets_geo_and_asn(lab_ch, admin):
    sensor = "geo-" + uuid.uuid4().hex[:8]
    synthetic_alerts(sensor, ["203.0.113.77", "192.0.2.9", "8.8.4.4"])
    rows = {r["dst_ip"]: r for r in wait_events(lab_ch, sensor, 3)}
    assert len(rows) == 3
    nl, us, unknown = rows["203.0.113.77"], rows["192.0.2.9"], rows["8.8.4.4"]
    assert (nl["dst_country"], int(nl["dst_asn"]), nl["dst_as_org"], nl["dst_zone"]) == \
        ("NL", 64498, "TEST-NET-3 Lab Cloud", "external")
    assert (us["dst_country"], int(us["dst_asn"])) == ("US", 64496)
    assert (unknown["dst_country"], int(unknown["dst_asn"]), unknown["dst_zone"]) == ("", 0, "external")
    assert all(r["src_hostname"] == "hr-laptop-12" for r in rows.values())
    r = admin.get("/api/v1/events", params={"country": "nl", "zone": "external", "limit": 500}).json()
    assert any(i["dst"]["ip"] == "203.0.113.77" and i["dst"]["asn"] == 64498 for i in r["items"])
    assert admin.get("/api/v1/events", params={"class_uid": 1234}).status_code == 422
    assert admin.get("/api/v1/events", params={"ip": "1.2.3"}).status_code == 422


# TC-65 ------------------------------------------------------------------------------------------
def test_tc65_asset_api_rbac_and_hot_reload_into_enrichment(lab_ch, admin):
    viewer, analyst = client_for(admin, "viewer"), client_for(admin, "analyst")
    try:
        assert len(viewer.get("/api/v1/assets").json()) >= 3
        body = {"cidr": "198.51.100.0/24", "name": "partner-gw", "owner": "partner-team", "criticality": "critical",
                "tags": ["partner"]}
        assert viewer.post("/api/v1/assets", json=body).status_code == 403
        assert analyst.post("/api/v1/assets", json={**body, "cidr": "nonsense"}).status_code == 422
        assert analyst.post("/api/v1/assets", json={**body, "criticality": "extreme"}).status_code == 422
        r = analyst.post("/api/v1/assets", json=body)
        assert r.status_code == 201, r.text
        asset = r.json()
        assert asset["cidr"] == "198.51.100.0/24" and asset["created_by"].startswith("analyst-")
        # update in place (same cidr)
        assert analyst.post("/api/v1/assets", json={**body, "owner": "partner-ops"}).json()["id"] == asset["id"]

        deadline = time.time() + 20                      # enricher refreshes the inventory every 3 s
        version = lab.enricher_stats()["assets_version"]
        sensor = "asset-" + uuid.uuid4().hex[:8]
        while time.time() < deadline and lab.enricher_stats()["assets_version"] == version:
            time.sleep(1)
        synthetic_alerts(sensor, ["198.51.100.20"])
        row = wait_events(lab_ch, sensor, 1)[0]
        assert (row["dst_hostname"], row["dst_criticality"], row["dst_country"]) == ("partner-gw", "critical", "DE")
        assert json.loads(row["doc"])["dst_endpoint"]["owner"] == {"name": "partner-ops"}

        assert analyst.delete(f"/api/v1/assets/{asset['id']}").status_code == 403     # admin only
        assert admin.delete(f"/api/v1/assets/{asset['id']}").status_code == 200
        assert admin.delete(f"/api/v1/assets/{asset['id']}").status_code == 404
    finally:
        viewer.close()
        analyst.close()


# TC-66 ------------------------------------------------------------------------------------------
def test_tc66_enricher_crash_mid_stream_is_exactly_once(lab_ch):
    sensor = "eos-" + uuid.uuid4().hex[:8]
    n = 400
    synthetic_alerts(sensor, [f"203.0.113.{(i % 250) + 1}" for i in range(n)])
    lab.compose("kill", "enricher", timeout=60)          # hard crash, in-flight transaction is abandoned
    time.sleep(2)
    lab.compose("start", "enricher", timeout=120)
    rows = wait_events(lab_ch, sensor, n, timeout=120)
    ids = [r["id"] for r in rows]
    coords = {(r["orig_partition"], r["orig_offset"]) for r in rows}
    assert len(rows) == n, f"expected exactly {n} events, got {len(rows)}"
    assert len(set(ids)) == n and len(coords) == n
    dup = lab_ch.scalar("SELECT count() FROM (SELECT event_id, count() c FROM nids.events GROUP BY event_id HAVING c > 1)")
    assert int(dup) == 0
    # only this test's Suricata alerts: some synthetic destinations (203.0.113.66) are lab TI indicators, and
    # their TI findings land in nids.alerts too, under another sid
    assert int(lab_ch.scalar("SELECT count() FROM nids.alerts WHERE sensor_id = {s:String} AND sid = {sid:UInt32}",
                             {"s": sensor, "sid": SYNTH_SID})) == n


def test_tc66_broker_restart_enrichment_resumes_exactly_once(lab_ch):
    """Regression: after a broker restart librdkafka hung in send_offsets_to_transaction. The watchdog
    must restart the enricher, and every event must still arrive exactly once."""
    sensor = "brk-" + uuid.uuid4().hex[:8]
    synthetic_alerts(sensor, [f"192.0.2.{i + 1}" for i in range(50)])
    lab.compose("restart", "redpanda", timeout=180)
    deadline = time.time() + 120
    while time.time() < deadline:
        try:
            if "sensor.eve" in AdminClient({"bootstrap.servers": lab.KAFKA}).list_topics(timeout=5).topics:
                break
        except Exception:  # noqa: BLE001
            pass
        time.sleep(2)
    synthetic_alerts(sensor, [f"198.51.100.{i + 1}" for i in range(50)])
    rows = wait_events(lab_ch, sensor, 100, timeout=240)
    assert len(rows) == 100, f"expected exactly 100 enriched events after broker restart, got {len(rows)}"
    assert len({r["id"] for r in rows}) == 100


def test_tc66_poison_is_dead_lettered_by_enricher_with_stage_header(lab_ch):
    mark = uuid.uuid4().hex[:10]
    p = Producer({"bootstrap.servers": lab.KAFKA})
    p.produce("sensor.zeek", json.dumps({"v": 1, "sensor_id": "s", "type": "zeek", "log_type": "conn",
                                         "event": {"ts": "not-a-number", "marker": mark}}).encode())
    assert p.flush(10) == 0
    c = Consumer({"bootstrap.servers": lab.KAFKA, "group.id": "dlq-v12-" + mark, "auto.offset.reset": "earliest"})
    c.subscribe(["dlq"])
    stages, deadline = {}, time.time() + 30
    while time.time() < deadline and len(stages) < 2:
        m = c.poll(1.0)
        if m and not m.error() and mark.encode() in m.value():
            h = {k: v.decode() for k, v in m.headers()}
            stages[h["stage"]] = h
    c.close()
    assert set(stages) == {"enricher", "ingestor"}
    assert stages["enricher"]["error"].startswith("input schema") and stages["enricher"]["source_topic"] == "sensor.zeek"
    assert lab.enricher_stats()["dead_lettered"] >= 1


# TC-67 ------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def browser(lab_ch):
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    b = p.chromium.launch(channel="msedge", headless=True)
    yield b
    b.close()
    p.stop()


def test_tc67_ui_alert_drawer_shows_enrichment_context(browser, lab_ch):
    mark = uuid.uuid4().hex[:8]
    lab.exec_in("attacker", f"curl -s -o /dev/null 'http://{TGT}/ctx?m={mark}&id=1%20UNION%20SELECT%201'")
    page = browser.new_page(viewport={"width": 1400, "height": 1000})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(lab.UI_URL)
    if page.locator("#u").count():
        page.fill("#u", lab.ADMIN_USER)
        page.fill("#p", lab.ADMIN_PASSWORD)
        page.click("button[type=submit]")
    page.wait_for_selector("[data-testid=alert-row][data-sid='1000003']", timeout=30000)
    page.locator("[data-testid=alert-row][data-sid='1000003']").first.click()
    page.wait_for_selector("[data-testid=ctx-destination]", timeout=15000)
    dst = page.locator("[data-testid=ctx-destination]")
    assert dst.locator("[data-testid=ctx-asset]").inner_text() == "web-01"
    assert "high" in dst.inner_text() and "internal" in dst.inner_text()
    assert page.locator("[data-testid=ctx-source] [data-testid=ctx-asset]").inner_text() == "lab-net"
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-alert-context.png"))
    page.keyboard.press("Escape")
    assert not errors, errors
    page.close()
