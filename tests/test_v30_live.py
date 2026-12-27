"""v3.0 integration tests: correlator - incidents, ATT&CK, risk (TC-156 .. TC-160).

Gate (TC-157): a multi-stage attack PCAP (scan -> SQL injection -> C2 beaconing -> lateral movement ->
exfiltration, tools/gen_pcaps.multistage) replayed onto the live lab becomes exactly one incident that spans the
kill chain, with a high risk score; every finding the pipeline raised for it is part of that incident.
"""
import contextlib
import json
import random
import sys
import time
import uuid

import httpx
import pytest
from confluent_kafka import Producer

import lab

sys.path.insert(0, str(lab.ROOT / "tools"))
sys.path.insert(0, str(lab.ROOT / "tests"))
import gen_pcaps  # noqa: E402
from nids_core.correlation import ordered_tactics  # noqa: E402
from test_v20_live import replay  # noqa: E402

MARK = uuid.uuid4().hex[:8]
STAGES = ["Reconnaissance", "Initial Access", "Command and Control", "Lateral Movement", "Exfiltration"]


def login(username, password):
    c = httpx.Client(base_url=lab.API_URL, timeout=60)
    r = c.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    c.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
    return c


@pytest.fixture(scope="module")
def admin(lab_ch):
    with contextlib.closing(login(lab.ADMIN_USER, lab.ADMIN_PASSWORD)) as c:
        yield c


def wait_for(fn, timeout, every=2.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        v = fn()
        if v:
            return v
        time.sleep(every)
    return fn()


def incidents(client, q, status=("open", "closed", "merged")):
    r = client.get("/api/v1/incidents", params={"q": q, "status": list(status), "limit": 500})
    assert r.status_code == 200, r.text
    return r.json()["items"]


def detail(client, iid):
    r = client.get(f"/api/v1/incidents/{iid}")
    assert r.status_code == 200, r.text
    return r.json()


def produce(src, dst, n, sid=1999998, sev=2, sensor="corr-test"):
    """Synthetic Suricata alerts straight onto the sensor bus (they reach the correlator via events.enriched)."""
    p = Producer({"bootstrap.servers": lab.KAFKA, "enable.idempotence": True})
    for i in range(n):
        t = time.time()
        ev = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{i % 1000:03d}000+0000",
              "event_type": "alert", "src_ip": src, "src_port": 20000 + i, "dest_ip": dst, "dest_port": 80,
              "proto": "TCP", "alert": {"signature_id": sid, "severity": sev, "signature": "NIDS TEST correlation",
                                        "category": "Web Application Attack"}}
        p.produce("sensor.eve", json.dumps({"v": 1, "sensor_id": sensor, "type": "eve", "event": ev}).encode(),
                  key=src.encode())
    assert p.flush(30) == 0


# TC-156 incident store on PostgreSQL: linking, window, merging, exactly-once ---------------------------------
STORE_CHECK = r'''
import json, os, sys, uuid
from datetime import datetime, timedelta, timezone
sys.path.insert(0, "/srv")
import psycopg
from nids_core.correlation import IncidentStore
base = os.environ["NIDS_PG_DSN"]
db = "nids_corr_test"
with psycopg.connect(base, autocommit=True) as c:
    c.execute(f"DROP DATABASE IF EXISTS {db}")
    c.execute(f"CREATE DATABASE {db}")
dsn = base.rsplit("/", 1)[0] + "/" + db
s = IncidentStore(dsn, window_seconds=3600)
s.init(); s.init()                                   # idempotent
t0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
def f(uid, src, dst, sec, tactic=None, sev=3, intel=False):
    ents = [{"entity": ip, "role": r, "zone": "internal" if ip.startswith("10.") else "external",
             "criticality": "high" if ip == "10.0.0.5" else "", "hostname": ""}
            for ip, r in ((src, "source"), (dst, "destination"))]
    return {"event_uid": uid, "ts": t0 + timedelta(seconds=sec), "rule_uid": "r", "sid": 1, "title": uid,
            "engine": "test", "severity_id": sev, "src_ip": src, "dst_ip": dst, "intel": intel,
            "attack": {"technique": "T", "name": "n", "tactic": tactic} if tactic else None, "entities": ents}
out = {}
out["b1"] = s.apply_batch("t", [f("A", "198.18.0.1", "10.0.0.5", 0, "Reconnaissance"),
                                 f("B", "198.18.0.2", "10.0.0.9", 1, "Initial Access")], {("x", 0): 2})
out["b2"] = s.apply_batch("t", [f("C", "10.0.0.5", "198.18.0.3", 60, "Command and Control", 4)], {("x", 0): 3})
out["b2_replay"] = s.apply_batch("t", [f("C", "10.0.0.5", "198.18.0.3", 60, "Command and Control", 4)], {("x", 0): 3})
out["b3"] = s.apply_batch("t", [f("D", "198.18.0.2", "10.0.0.5", 120, "Exfiltration", 4, True)], {("x", 0): 4, ("y", 1): 7})
out["b4"] = s.apply_batch("t", [f("E", "198.18.0.1", "10.0.0.5", 3 * 3600, "Reconnaissance")], {("x", 0): 5})
late = s.list(["open"], 0, "E", 10, 0)["items"]
with psycopg.connect(dsn) as c:
    c.execute("UPDATE incidents SET status = 'closed' WHERE id = %s", (late[0]["id"],))
out["b5"] = s.apply_batch("t", [f("F", "198.18.0.1", "10.0.0.5", 3 * 3600 + 10)], {("x", 0): 6})
out["offsets"] = {f"{k[0]}:{k[1]}": v for k, v in s.stored_offsets("t").items()}
out["open"] = s.list(["open"], 0, None, 50, 0)["items"]
out["merged"] = s.list(["merged"], 0, None, 50, 0)["items"]
out["closed"] = s.list(["closed"], 0, None, 50, 0)["items"]
main = [i for i in out["open"] if i["alert_count"] == 4]
out["main"] = s.get(main[0]["id"]) if main else None
out["for_event_D"] = s.for_event("D")
out["by_technique"] = s.list(["open"], 0, "T", 50, 0)["total"]
out["by_ip"] = s.list(["open", "closed"], 0, "198.18.0.3", 50, 0)["total"]
out["counts"] = s.counts()
with psycopg.connect(base, autocommit=True) as c:
    c.execute(f"DROP DATABASE IF EXISTS {db} WITH (FORCE)")
print("RESULT " + json.dumps(out, default=str))
'''


def test_tc156_store_links_windows_merges_and_is_exactly_once(lab_ch, tmp_path):
    script = tmp_path / "corr_store_check.py"
    script.write_text(STORE_CHECK, encoding="utf-8")
    lab.sh(["docker", "cp", str(script), "nids-correlator-1:/tmp/corr_store_check.py"])
    r = lab.exec_in("correlator", "python /tmp/corr_store_check.py", timeout=120)
    line = next((x for x in r.stdout.splitlines() if x.startswith("RESULT ")), None)
    assert line, r.stdout + r.stderr
    out = json.loads(line[7:])
    assert out["b1"]["new_incidents"] == 2                         # unrelated findings: two incidents
    assert out["b2"]["linked"] == 1 and out["b2"]["new_incidents"] == 0   # shares 10.0.0.5 within the window
    assert out["b2_replay"]["duplicates"] == 1                     # a replayed finding is never counted twice
    assert out["b3"]["merged"] == 1                                # D touches both: they merge into the oldest
    assert out["b4"]["new_incidents"] == 1                         # 3 h later: outside the 1 h window
    assert out["b5"]["new_incidents"] == 1                         # a closed incident is never extended
    assert out["offsets"] == {"x:0": 6, "y:1": 7}
    assert len(out["merged"]) == 1 and len(out["closed"]) == 1 and len(out["open"]) == 2
    main = out["main"]
    assert main, out["open"]
    assert out["merged"][0]["merged_into"] == main["id"] == out["for_event_D"]
    assert [a["event_uid"] for a in main["alerts"]] == ["A", "B", "C", "D"]
    assert main["tactics"] == ["Reconnaissance", "Initial Access", "Command and Control", "Exfiltration"]
    rd = main["risk_detail"]
    assert (rd["base"], rd["stages"], rd["asset"], rd["intel"]) == (50, 30, 10, 10) and main["risk"] == 100
    assert main["primary_entity"] == "10.0.0.5" and main["entity_count"] == 5
    assert {e["entity"]: e["alerts"] for e in main["entities"]}["10.0.0.5"] == 3
    assert out["by_technique"] >= 1 and out["by_ip"] == 1
    assert out["counts"]["open"] == 2


# TC-157 (release gate) multi-stage PCAP -> one incident --------------------------------------------------------
@pytest.fixture(scope="module")
def attack(lab_ch, tmp_path_factory, admin):
    from scapy.utils import wrpcap
    net = random.randint(1, 250)
    victim = f"172.28.0.{random.choice([11, 12, 13, 14])}"
    hosts = gen_pcaps.multistage_hosts(net, victim)
    path = tmp_path_factory.mktemp("v30") / "multistage.pcap"
    wrpcap(str(path), gen_pcaps.multistage(net, victim))
    since = str(lab_ch.scalar("SELECT now64(3, 'UTC') AS t")).replace(" ", "T")
    replay(path, max_gap=gen_pcaps.BEACON_INTERVAL + 1.0)

    def complete():
        items = [i for i in incidents(admin, hosts["attacker"], ("open",))]
        return items if items and set(STAGES) <= set(items[0]["tactics"]) else None
    wait_for(complete, 300)
    time.sleep(10)                                     # late findings (ML scores, zeek conn timeouts)
    lab.wait_correlator_idle()
    return {"hosts": hosts, "since": since}


def test_tc157_gate_multistage_pcap_becomes_one_incident(admin, lab_ch, attack):
    h = attack["hosts"]
    ips = [h["attacker"], h["victim"], h["c2"], h["drop"], *h["neighbours"]]
    found = {}
    for ip in ips:
        for i in incidents(admin, ip, ("open",)):
            # the search is free text: "172.28.0.12" also matches 172.28.0.128 (a lab service). Keep only
            # incidents that really involve one of the attack's hosts.
            ents = {e["entity"] for e in detail(admin, i["id"])["entities"]}
            if ents & set(ips):
                found[i["id"]] = i
    assert len(found) == 1, f"expected one incident, got {len(found)}: {[i['title'] for i in found.values()]}"
    inc = detail(admin, next(iter(found)))
    assert set(STAGES) <= set(inc["tactics"]), inc["tactics"]
    assert inc["tactics"] == ordered_tactics(inc["tactics"])     # ATT&CK kill-chain order
    assert inc["risk"] >= 80, inc["risk_detail"]
    assert inc["risk_detail"]["stages"] == 30
    assert {"T1046", "T1190", "T1071", "T1021", "T1048"} <= set(inc["techniques"]), inc["techniques"]
    assert inc["title"].startswith("Multi-stage attack")
    assert h["victim"] == inc["primary_entity"]
    ents = {e["entity"] for e in inc["entities"]}
    assert {h["attacker"], h["victim"], h["c2"], h["drop"]} <= ents
    # every finding the pipeline stored for this attack's own hosts (a random /24, unique to this run) is in the
    # incident, none twice. The victim is left out of the count: it is a real lab address that earlier findings may
    # involve within the correlation window, and the incident rightly links those too.
    ext = [h["attacker"], h["c2"], h["drop"], *h["neighbours"]]
    ip_list = "', '".join(ext)
    stored = lambda: int(lab_ch.scalar(  # noqa: E731
        f"SELECT count() AS n FROM nids.alerts WHERE (src_ip IN ('{ip_list}') OR dest_ip IN ('{ip_list}')) "
        "AND ingest_ts >= parseDateTime64BestEffort({since:String}, 3, 'UTC')", {"since": attack["since"]}))
    mine = [a for a in inc["alerts"] if a["src_ip"] in ext or a["dst_ip"] in ext]
    n = wait_for(lambda: stored() if stored() == len(mine) else None, 60) or stored()
    assert n == len(mine) > 0, (n, len(mine))
    assert inc["alert_count"] == len(inc["alerts"])
    assert len({a["event_uid"] for a in inc["alerts"]}) == len(inc["alerts"])
    ts = [a["ts"] for a in inc["alerts"]]
    assert ts == sorted(ts)


# TC-158 exactly-once across a correlator crash and restart ------------------------------------------------------
def test_tc158_correlator_crash_and_restart_count_exactly_once(admin):
    src, dst = f"198.19.{random.randint(0, 255)}.{random.randint(1, 254)}", f"10.252.{random.randint(0, 255)}.7"
    produce(src, dst, 150)
    lab.compose("kill", "correlator", timeout=60)
    produce(src, dst, 150)
    lab.compose("start", "correlator", timeout=120)
    assert wait_for(lambda: lab.correlator_stats().get("contract"), 120)

    def total():
        items = incidents(admin, src)
        return sum(i["alert_count"] for i in items), items
    assert wait_for(lambda: total()[0] >= 300, 180), total()
    lab.wait_correlator_idle()
    lab.compose("restart", "correlator", timeout=120)              # clean restart: no replay double-count
    assert wait_for(lambda: lab.correlator_stats().get("contract"), 120)
    time.sleep(5)
    n, items = total()
    assert n == 300 and len(items) == 1, (n, [(i["id"], i["alert_count"]) for i in items])
    inc = detail(admin, items[0]["id"])
    assert inc["tactics"] == ["Initial Access"] and inc["risk_detail"]["volume"] == 10
    assert {e["entity"]: e["alerts"] for e in inc["entities"]} == {src: 300, dst: 300}


# TC-159 API: filters, detail, ATT&CK matrix, RBAC -------------------------------------------------------------------
def test_tc159_api_filters_matrix_and_rbac(admin, attack):
    h = attack["hosts"]
    inc = incidents(admin, h["victim"], ("open",))[0]
    r = admin.get("/api/v1/incidents", params={"min_risk": inc["risk"], "limit": 500})
    assert inc["id"] in {i["id"] for i in r.json()["items"]}
    r = admin.get("/api/v1/incidents", params={"min_risk": min(100, inc["risk"] + 1), "limit": 500})
    assert inc["id"] not in {i["id"] for i in r.json()["items"]}
    assert inc["id"] in {i["id"] for i in incidents(admin, "T1048", ("open",))}
    assert inc["id"] in {i["id"] for i in incidents(admin, inc["id"], ("open",))}
    assert admin.get("/api/v1/incidents", params={"min_risk": 101}).status_code == 422
    assert admin.get("/api/v1/incidents", params={"status": "bogus"}).status_code == 422
    assert admin.get(f"/api/v1/incidents/{uuid.uuid4()}").status_code == 404
    assert admin.get("/api/v1/incidents/not-a-uuid").status_code == 422
    m = admin.get("/api/v1/attack").json()
    assert [t["id"] for t in m["tactics"]][:3] == ["TA0043", "TA0042", "TA0001"] and len(m["tactics"]) == 14
    assert m["techniques"]["T1048"]["tactic"] == "Exfiltration"
    with httpx.Client(base_url=lab.API_URL, timeout=30) as anon:
        assert anon.get("/api/v1/incidents").status_code == 401
    name, pw = f"viewer-{MARK}", "Viewer-Pass-2026!"
    assert admin.post("/api/v1/users", json={"username": name, "password": pw, "role": "viewer"}).status_code == 201
    with contextlib.closing(login(name, pw)) as viewer:
        assert viewer.get(f"/api/v1/incidents/{inc['id']}").status_code == 200
        assert viewer.get("/api/v1/attack").status_code == 200
    assert "nids_correlator_findings" in httpx.get(lab.CORRELATOR_URL + "/metrics", timeout=10).text


# TC-160 console ------------------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def browser(lab_ch):
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    b = p.chromium.launch(channel="msedge", headless=True)
    yield b
    b.close()
    p.stop()


def test_tc160_console_incidents_page(browser, admin, attack):
    h = attack["hosts"]
    inc = incidents(admin, h["victim"], ("open",))[0]
    page = browser.new_page(viewport={"width": 1400, "height": 1000})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(lab.UI_URL)
    if page.locator("#u").count():
        page.fill("#u", lab.ADMIN_USER)
        page.fill("#p", lab.ADMIN_PASSWORD)
        page.click("button[type=submit]")
    page.wait_for_selector("[data-testid=alert-table]")
    page.get_by_role("tab", name="Incidents").click()
    page.wait_for_selector("[data-testid=incident-table]")
    page.fill("[data-testid=incident-search]", h["victim"])
    row = f"[data-testid=incident-row][data-incident-id='{inc['id']}']"
    page.wait_for_selector(row, timeout=30000)
    assert page.locator(f"{row} [data-testid=incident-risk]").get_attribute("data-risk") == str(inc["risk"])
    assert "Exfiltration" in page.inner_text(f"{row} [data-testid=incident-tactics]")
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-incidents.png"), full_page=True)
    page.locator(row).click()
    page.wait_for_selector("[data-testid=incident-drawer] [data-testid=killchain]")
    hits = page.locator("[data-testid=killchain] li[data-hit='1']")
    assert {hits.nth(i).get_attribute("data-tactic") for i in range(hits.count())} >= set(STAGES)
    assert page.locator("[data-testid=incident-finding]").count() == inc["alert_count"]
    assert page.locator(f"[data-testid=incident-entity][data-entity='{h['victim']}']").count() == 1
    assert page.locator("[data-testid=risk-breakdown] tr[data-part=stages]").inner_text().strip().endswith("+30")
    drawer = page.locator("[data-testid=incident-drawer]")
    assert drawer.evaluate("d => d.scrollWidth <= d.clientWidth"), "drawer has horizontal overflow"
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-incident.png"))
    page.keyboard.press("Escape")
    assert not errors, errors
    page.close()
