"""v3.2 integration tests: packets per alert, entity graph, hunting (TC-174 .. TC-178).

Gate (TC-174): pivot alert -> packets. A real SQL-injection request from the lab attacker raises a Suricata alert;
the API serves that alert's flow from the sensor's capture ring as a pcap holding the handshake, the request
with the injection and the server's answer, both directions, nothing from other flows.
"""
import contextlib
import io
import random
import time
import uuid

import httpx
import pytest

import lab

MARK = uuid.uuid4().hex[:8]
ATT, TGT = lab.ATTACKER_IP, lab.TARGET_IP


def login(username, password):
    c = httpx.Client(base_url=lab.API_URL, timeout=120)
    r = c.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    c.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
    c.username = username
    return c


@pytest.fixture(scope="module")
def admin(lab_ch):
    with contextlib.closing(login(lab.ADMIN_USER, lab.ADMIN_PASSWORD)) as c:
        yield c


def user(admin, role):
    name, pw = f"{role}-{MARK}-{uuid.uuid4().hex[:4]}", f"{role.title()}-Pass-2026!"
    assert admin.post("/api/v1/users", json={"username": name, "password": pw, "role": role}).status_code == 201
    return login(name, pw)


@pytest.fixture(scope="module")
def analyst(admin):
    with contextlib.closing(user(admin, "analyst")) as c:
        yield c


@pytest.fixture(scope="module")
def viewer(admin):
    with contextlib.closing(user(admin, "viewer")) as c:
        yield c


def wait_for(fn, timeout, every=1.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        v = fn()
        if v:
            return v
        time.sleep(every)
    return fn()


def attack(service, target, port) -> float:
    """One real HTTP request with a SQL injection from a fixed source port (so the alert is ours). Returns
    the time just before it was sent."""
    t0 = time.time() - 2
    r = lab.exec_in(service, f"curl -s -o /dev/null --local-port {port} "
                             f"'http://{target}/products?id=1%20UNION%20SELECT%20{MARK},2--'", timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    return t0


def alert_for(client, src_port, since: float, sensor=None, timeout=120):
    """Our alert: this source port AND raised after our request. Earlier tests (the TC-85 storm: 300 requests
    from ephemeral ports) leave SQL-injection alerts whose source port can collide with ours."""
    from datetime import datetime

    def ts(a):
        return datetime.fromisoformat(a["ts"].replace("Z", "+00:00")).timestamp()

    def get():
        r = client.get("/api/v1/alerts", params={"sid": 1000003, "limit": 200})
        items = [a for a in r.json()["items"] if a["src_port"] == src_port and ts(a) >= since
                 and (not sensor or a["sensor_id"] == sensor)]
        return items[0] if items else None
    a = wait_for(get, timeout)
    assert a, f"no SQL-injection alert from source port {src_port}"
    return a


def packets(data: bytes):
    from scapy.utils import PcapReader
    with PcapReader(io.BytesIO(data)) as r:
        return list(r)


@pytest.fixture(scope="module")
def sqli(lab_ch, analyst):
    port = random.randint(40000, 60000)
    t0 = attack("attacker", TGT, port)
    return {"port": port, "alert": alert_for(analyst, port, t0)}


# TC-174 (release gate) pivot alert -> packets ----------------------------------------------------------------
def test_tc174_gate_alert_pivots_to_its_packets(analyst, viewer, admin, sqli):
    from scapy.layers.inet import IP, TCP
    a = sqli["alert"]
    assert viewer.get(f"/api/v1/alerts/{a['id']}/pcap").status_code == 403          # payloads: analysts only
    r = wait_for(lambda: (x := analyst.get(f"/api/v1/alerts/{a['id']}/pcap")).status_code == 200 and x, 30)
    assert r, analyst.get(f"/api/v1/alerts/{a['id']}/pcap").text
    assert r.headers["content-type"] == "application/vnd.tcpdump.pcap"
    assert f'filename="alert-{a["id"]}.pcap"' in r.headers["content-disposition"]
    pk = packets(r.content)
    assert int(r.headers["x-packets"]) == len(pk) >= 6
    ends = {((p[IP].src, p[TCP].sport), (p[IP].dst, p[TCP].dport)) for p in pk}
    assert ends == {((ATT, sqli["port"]), (TGT, 80)), ((TGT, 80), (ATT, sqli["port"]))}   # this flow, both ways
    flags = [str(p[TCP].flags) for p in pk]
    assert flags[0] == "S" and "SA" in flags                                          # from the handshake on
    payload = b"".join(bytes(p[TCP].payload) for p in pk)
    assert b"UNION%20SELECT%20" + MARK.encode() in payload                            # the request the rule matched
    assert b"HTTP/1.1" in payload                                                     # and the server's answer
    ts = [float(p.time) for p in pk]
    assert ts == sorted(ts)
    alert_t = time.mktime(time.strptime(a["ts"][:19], "%Y-%m-%dT%H:%M:%S")) - time.timezone
    assert abs(ts[0] - alert_t) < 60
    # an empty window is refused plainly (not passed on to the packet store)
    r = analyst.get(f"/api/v1/alerts/{a['id']}/pcap", params={"before": 0, "after": 0})
    assert r.status_code == 422 and "window is empty" in r.text, r.text
    assert analyst.get(f"/api/v1/alerts/{uuid.uuid4()}/pcap").status_code == 404
    log = admin.get("/api/v1/audit", params={"action": "pcap_download", "limit": 50}).json()
    assert any(e["username"] == analyst.username and a["id"] in str(e["detail"]) for e in log)


def test_tc174_branch_sensor_has_its_own_ring(analyst):
    port = random.randint(40000, 60000)
    t0 = attack("attacker2", "172.29.0.10", port)
    a = alert_for(analyst, port, t0, sensor="sensor-lab-02")
    r = wait_for(lambda: (x := analyst.get(f"/api/v1/alerts/{a['id']}/pcap")).status_code == 200 and x, 30)
    assert r and int(r.headers["x-packets"]) >= 6
    from scapy.layers.inet import IP
    assert {p[IP].dst for p in packets(r.content)} == {"172.29.0.10", "172.29.0.66"}
    rings = httpx.get(lab.PCAPD_URL, timeout=10).json()["rings"]
    assert rings["sensor-lab-01"]["files"] >= 1 and rings["sensor-lab-02"]["files"] >= 1


def test_tc175_findings_without_capture_say_so(analyst):
    import json
    from confluent_kafka import Producer
    src = f"198.21.{random.randint(0, 255)}.{random.randint(1, 254)}"
    ev = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".000000+0000", "event_type": "alert",
          "src_ip": src, "src_port": 1234, "dest_ip": TGT, "dest_port": 80, "proto": "TCP",
          "alert": {"signature_id": 1000003, "severity": 1, "signature": "NIDS TEST no capture", "category": "x"}}
    p = Producer({"bootstrap.servers": lab.KAFKA})
    p.produce("sensor.eve", json.dumps({"v": 1, "sensor_id": "no-capture-sensor", "type": "eve", "event": ev}).encode())
    p.flush(30)
    def get():
        r = analyst.get("/api/v1/alerts", params={"sid": 1000003, "src_ip": src, "limit": 5}).json()["items"]
        return r[0] if r else None
    a = wait_for(get, 90)
    assert a
    r = analyst.get(f"/api/v1/alerts/{a['id']}/pcap")
    assert r.status_code == 404 and "no packet capture" in r.json()["detail"]


# TC-176 entity graph ---------------------------------------------------------------------------------------------
def test_tc176_entity_graph_of_the_attacker(analyst, viewer, sqli):
    def peer():
        g = viewer.get(f"/api/v1/entities/{ATT}", params={"hours": 1}).json()
        e = next((x for x in g["edges"] if x["target"] == TGT), None)
        return (g, e) if e and e["findings"] >= 1 else None
    got = wait_for(peer, 90, every=3)
    assert got, viewer.get(f"/api/v1/entities/{ATT}", params={"hours": 1}).json()
    g, e = got
    assert g["center"] == ATT and g["nodes"][0]["center"] and g["nodes"][0]["id"] == ATT
    assert e["outbound"] >= 1 and 80 in e["ports"] and e["events"] >= e["findings"]
    assert g["alerts"] >= 1
    tgt = next(n for n in g["nodes"] if n["id"] == TGT)
    assert tgt["zone"] == "internal"
    for bad in ("not-an-ip", "172.28.0.10' OR '1'='1", "1.2.3.4.5"):
        assert viewer.get(f"/api/v1/entities/{bad}").status_code == 422
    assert viewer.get(f"/api/v1/entities/{ATT}", params={"hours": 0}).status_code == 422
    back = viewer.get(f"/api/v1/entities/{TGT}", params={"hours": 1}).json()
    assert ATT in {x["target"] for x in back["edges"]}                                 # the pivot works both ways


# TC-177 hunting ------------------------------------------------------------------------------------------------------
def test_tc177_hunt_is_read_only_bounded_and_audited(analyst, viewer, admin, sqli):
    q = f"SELECT src_ip, src_port, signature FROM nids.alerts WHERE sid = 1000003 AND src_port = {sqli['port']}"
    assert viewer.post("/api/v1/hunt", json={"sql": q}).status_code == 403
    r = analyst.post("/api/v1/hunt", json={"sql": q})
    assert r.status_code == 200, r.text
    res = r.json()
    assert [c["name"] for c in res["columns"]] == ["src_ip", "src_port", "signature"]
    assert res["row_count"] >= 1 and res["rows"][0][:2] == [ATT, sqli["port"]]
    assert res["elapsed_ms"] >= 0 and res["rows_read"] >= 1 and not res["truncated"]
    big = analyst.post("/api/v1/hunt", json={"sql": "SELECT arrayJoin(range(50000)) AS n"}).json()
    assert big["row_count"] == 10000 and big["truncated"]                              # result rows are capped
    for bad in ("DROP TABLE nids.alerts", "SELECT 1; DROP TABLE nids.alerts", "SELECT * FROM system.users",
                "SELECT * FROM url('http://feeds/x', CSV, 'a String')", "SELECT 1 SETTINGS readonly = 0",
                "SELECT * FROM nids.nope"):
        r = analyst.post("/api/v1/hunt", json={"sql": bad})
        assert r.status_code == 422, (bad, r.text)
    assert int(lab_ch_count()) > 0                                                     # nothing was dropped
    # the fence behind the validator: the hunter user itself cannot write or change settings
    hunter = httpx.Client(base_url="http://127.0.0.1:18123", auth=("hunter", "hunter-lab-only"), timeout=30)
    assert hunter.post("/", content="SELECT count() FROM nids.alerts").status_code == 200
    for stmt in ("INSERT INTO nids.alerts (sid) VALUES (1)", "ALTER TABLE nids.alerts DELETE WHERE 1",
                 "CREATE TABLE nids.x (a UInt8) ENGINE = Memory"):
        assert hunter.post("/", content=stmt).status_code != 200, stmt
    assert hunter.post("/?readonly=0", content="SELECT 1").status_code != 200
    hunter.close()
    log = admin.get("/api/v1/audit", params={"action": "hunt_run", "limit": 100}).json()
    assert any(e["username"] == analyst.username for e in log)
    refused = admin.get("/api/v1/audit", params={"action": "hunt_refused", "limit": 100}).json()
    assert any("DROP TABLE" in str(e["detail"]) for e in refused)


def lab_ch_count():
    return httpx.post("http://127.0.0.1:18123/", content="SELECT count() FROM nids.alerts",
                      auth=("nids", "nids"), timeout=30).text.strip()


def test_tc177_saved_hunts(analyst, admin):
    name = f"SQLi sources {MARK}"
    sql = "SELECT src_ip, count() AS n FROM nids.alerts WHERE sid = 1000003 GROUP BY src_ip ORDER BY n DESC"
    r = analyst.post("/api/v1/hunts", json={"name": name, "sql": sql})
    assert r.status_code == 201, r.text
    hid = r.json()["id"]
    assert analyst.post("/api/v1/hunts", json={"name": name, "sql": sql}).status_code == 409
    assert analyst.post("/api/v1/hunts", json={"name": name + "x", "sql": "DROP TABLE nids.alerts"}).status_code == 422
    listing = analyst.get("/api/v1/hunts").json()
    assert name in {h["name"] for h in listing["saved"]} and len(listing["examples"]) >= 4
    for ex in listing["examples"]:
        assert analyst.post("/api/v1/hunt", json={"sql": ex["sql"]}).status_code == 200, ex["name"]
    other = user(admin, "analyst")
    assert other.delete(f"/api/v1/hunts/{hid}").status_code == 403
    other.close()
    assert analyst.delete(f"/api/v1/hunts/{hid}").status_code == 200
    assert analyst.delete(f"/api/v1/hunts/{hid}").status_code == 404


# TC-178 console ---------------------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def browser(lab_ch):
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    b = p.chromium.launch(channel="msedge", headless=True)
    yield b
    b.close()
    p.stop()


def test_tc178_console_packets_pivot_and_hunt(browser, analyst, sqli):
    a = sqli["alert"]
    ctx = browser.new_context(viewport={"width": 1400, "height": 1000}, accept_downloads=True)
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(lab.UI_URL)
    page.fill("#u", analyst.username)
    page.fill("#p", "Analyst-Pass-2026!")
    page.click("button[type=submit]")
    page.wait_for_selector("[data-testid=alert-table]")
    page.get_by_role("button", name="All").click()
    page.fill("[data-testid=search]", "1000003")
    row = f"[data-testid=alert-row][data-id='{a['id']}']"
    page.wait_for_selector(row, timeout=30000)
    page.locator(row).click()
    page.wait_for_selector("[data-testid=alert-pcap]")
    with page.expect_download() as dl:
        page.click("[data-testid=alert-pcap]")
    path = dl.value.path()
    data = open(path, "rb").read()
    assert data[:4] == b"\xd4\xc3\xb2\xa1" and len(packets(data)) >= 6
    page.wait_for_selector("[data-testid=pcap-msg]:has-text('packets downloaded')")
    # pivot: source IP -> entity graph -> peer
    page.click("[data-testid=pivot-src]")
    page.wait_for_selector(f"[data-testid=entity-drawer][data-ip='{ATT}'] [data-testid=entity-graph]")
    page.wait_for_selector(f"[data-testid=graph-node][data-ip='{TGT}']")
    assert int(page.locator(f"[data-testid=graph-edge][data-target='{TGT}']").get_attribute("data-findings")) >= 1
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-entity.png"))
    page.click(f"[data-testid=entity-peer][data-ip='{TGT}'] button")
    page.wait_for_selector(f"[data-testid=entity-drawer][data-ip='{TGT}']")
    page.click("[data-testid=entity-back]")
    page.wait_for_selector(f"[data-testid=entity-drawer][data-ip='{ATT}']")
    drawer = page.locator("[data-testid=entity-drawer]")
    assert drawer.evaluate("d => d.scrollWidth <= d.clientWidth"), "drawer has horizontal overflow"
    page.keyboard.press("Escape")
    # hunt
    page.get_by_role("tab", name="Hunt").click()
    page.fill("[data-testid=hunt-sql]", f"SELECT src_ip, src_port FROM nids.alerts WHERE src_port = {sqli['port']} AND sid = 1000003")
    page.click("[data-testid=hunt-run]")
    page.wait_for_selector("[data-testid=hunt-row]")
    assert ATT in page.inner_text("[data-testid=hunt-table]")
    page.fill("[data-testid=hunt-sql]", "DROP TABLE nids.alerts")
    page.click("[data-testid=hunt-run]")
    page.wait_for_selector("[data-testid=hunt-error]")
    page.select_option("[data-testid=hunt-load]", index=1)
    page.click("[data-testid=hunt-run]")
    page.wait_for_selector("[data-testid=hunt-summary]")
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-hunt.png"), full_page=True)
    assert not errors, errors
    ctx.close()
