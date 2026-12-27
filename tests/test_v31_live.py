"""v3.1 integration tests: case management - assign, comment, SLA, timeline (TC-164 .. TC-168).

Gate (TC-164): the analyst workflow end to end through the API - open a case from an incident, assign, comment,
work, hold, resume, resolve with a resolution, close, reopen - with every step on the case timeline and in the
audit log, the workflow rules enforced, and RBAC applied.
"""
import contextlib
import json
import random
import time
import uuid

import httpx
import pytest
from confluent_kafka import Producer

import lab

MARK = uuid.uuid4().hex[:8]


def login(username, password):
    c = httpx.Client(base_url=lab.API_URL, timeout=60)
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
    r = admin.post("/api/v1/users", json={"username": name, "password": pw, "role": role})
    assert r.status_code == 201, r.text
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


def produce(src, dst, n, category="Web Application Attack", sev=2, sid=1999997):
    """Synthetic Suricata alerts onto the sensor bus (classtype picks the ATT&CK tactic)."""
    p = Producer({"bootstrap.servers": lab.KAFKA, "enable.idempotence": True})
    for i in range(n):
        ev = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{i % 1000:03d}000+0000",
              "event_type": "alert", "src_ip": src, "src_port": 20000 + i, "dest_ip": dst, "dest_port": 80,
              "proto": "TCP", "alert": {"signature_id": sid, "severity": sev, "signature": f"NIDS TEST case {category}",
                                        "category": category}}
        p.produce("sensor.eve", json.dumps({"v": 1, "sensor_id": "case-test", "type": "eve", "event": ev}).encode(),
                  key=src.encode())
    assert p.flush(30) == 0


def fresh():
    return f"198.20.{random.randint(0, 255)}.{random.randint(1, 254)}", f"10.253.{random.randint(0, 255)}.{random.randint(1, 254)}"


def incident_for(client, ip, n=1, timeout=120):
    def get():
        r = client.get("/api/v1/incidents", params={"q": ip, "limit": 50})
        items = [i for i in r.json()["items"] if i["alert_count"] >= n]
        return items[0] if items else None
    inc = wait_for(get, timeout)
    assert inc, f"no incident for {ip}"
    return inc


def sql(statement: str) -> str:
    r = lab.exec_in("postgres", f'psql -U nids -d nids -tA -c "{statement}"', timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    return r.stdout.strip()


def kinds(case):
    return [(t["kind"], t["actor"]) for t in case["timeline"] if t["type"] == "event"]


# TC-164 (release gate) analyst workflow end to end --------------------------------------------------------------
def test_tc164_gate_case_workflow_end_to_end(admin, analyst, viewer):
    src, dst = fresh()
    produce(src, dst, 3)                                               # low risk: no automatic case
    inc = incident_for(analyst, src, 3)
    assert inc["risk"] < 70
    time.sleep(2)
    assert analyst.get(f"/api/v1/incidents/{inc['id']}").json()["case_id"] is None
    # RBAC: viewers read, never write
    assert viewer.post("/api/v1/cases", json={"incident_id": inc["id"]}).status_code == 403
    r = analyst.post("/api/v1/cases", json={"incident_id": inc["id"], "description": "web attack on " + dst})
    assert r.status_code == 201, r.text
    case = r.json()
    cid = case["id"]
    assert case["status"] == "new" and case["priority"] == "P4" and case["created_by"] == analyst.username
    assert case["title"] == inc["title"] and [i["id"] for i in case["incidents"]] == [inc["id"]]
    assert case["sla"]["ack"]["state"] == "pending" and case["sla"]["resolve"]["state"] == "pending"
    assert analyst.post("/api/v1/cases", json={"incident_id": inc["id"]}).status_code == 409   # one case per incident
    assert analyst.get(f"/api/v1/incidents/{inc['id']}").json()["case_id"] == cid
    # assign: only active analysts / admins
    assert analyst.post(f"/api/v1/cases/{cid}/assign", json={"assignee": viewer.username}).status_code == 422
    assert analyst.post(f"/api/v1/cases/{cid}/assign", json={"assignee": "nobody-" + MARK}).status_code == 422
    names = {u["username"] for u in viewer.get("/api/v1/cases/assignees").json()}
    assert analyst.username in names and viewer.username not in names
    case = analyst.post(f"/api/v1/cases/{cid}/assign", json={"assignee": analyst.username}).json()
    assert case["assignee"] == analyst.username
    assert analyst.post(f"/api/v1/cases/{cid}/assign", json={"assignee": analyst.username}).status_code == 409
    # comments
    assert viewer.post(f"/api/v1/cases/{cid}/comments", json={"body": "x"}).status_code == 403
    assert analyst.post(f"/api/v1/cases/{cid}/comments", json={"body": ""}).status_code == 422
    r = analyst.post(f"/api/v1/cases/{cid}/comments", json={"body": "Checked the web server logs: <b>exploit</b> worked."})
    assert r.status_code == 201
    # workflow rules
    assert analyst.post(f"/api/v1/cases/{cid}/status", json={"status": "closed"}).status_code == 409
    case = analyst.post(f"/api/v1/cases/{cid}/status", json={"status": "in_progress"}).json()
    assert case["status"] == "in_progress" and case["acknowledged_at"] and case["sla"]["ack"]["state"] == "met"
    case = analyst.post(f"/api/v1/cases/{cid}/status", json={"status": "on_hold", "note": "waiting for the web team"}).json()
    assert case["hold_since"] and case["sla"]["resolve"]["paused"]
    due_on_hold = case["resolve_due"]
    time.sleep(2)
    case = analyst.post(f"/api/v1/cases/{cid}/status", json={"status": "in_progress"}).json()
    assert case["hold_since"] is None and case["resolve_due"] > due_on_hold          # hold time not counted
    assert analyst.post(f"/api/v1/cases/{cid}/status", json={"status": "resolved"}).status_code == 422
    case = analyst.post(f"/api/v1/cases/{cid}/status", json={"status": "resolved", "resolution": "true_positive"}).json()
    assert case["status"] == "resolved" and case["resolution"] == "true_positive" and case["sla"]["resolve"]["state"] == "met"
    case = analyst.post(f"/api/v1/cases/{cid}/status", json={"status": "closed"}).json()
    assert case["status"] == "closed" and case["closed_at"]
    case = analyst.post(f"/api/v1/cases/{cid}/status", json={"status": "in_progress", "note": "reopened"}).json()
    assert case["status"] == "in_progress" and case["resolution"] is None and case["closed_at"] is None
    case = admin.post(f"/api/v1/cases/{cid}/status", json={"status": "resolved", "resolution": "benign"}).json()
    case = admin.post(f"/api/v1/cases/{cid}/status", json={"status": "closed"}).json()
    # the timeline tells the whole story, in order, with who did what
    case = viewer.get(f"/api/v1/cases/{cid}").json()
    a, ad = analyst.username, lab.ADMIN_USER
    assert kinds(case) == [("created", a), ("incident_linked", a), ("assigned", a), ("comment", a), ("status", a),
                           ("status", a), ("status", a), ("status", a), ("status", a), ("status", a), ("status", ad),
                           ("status", ad)]
    moves = [(t["detail"]["from"], t["detail"]["to"]) for t in case["timeline"] if t["kind"] == "status"]
    assert moves == [("new", "in_progress"), ("in_progress", "on_hold"), ("on_hold", "in_progress"),
                     ("in_progress", "resolved"), ("resolved", "closed"), ("closed", "in_progress"),
                     ("in_progress", "resolved"), ("resolved", "closed")]
    assert case["comments"][0]["detail"]["body"].endswith("exploit</b> worked.")
    assert sum(1 for t in case["timeline"] if t["type"] == "finding") == 3          # the incident's findings
    ts = [t["ts"] for t in case["timeline"]]
    assert ts == sorted(ts)
    # list filters
    mine = analyst.get("/api/v1/cases", params={"assignee": "me", "status": ["closed"]}).json()["items"]
    assert cid in {c["id"] for c in mine}
    assert cid not in {c["id"] for c in analyst.get("/api/v1/cases").json()["items"]}   # default view: open only
    assert cid in {c["id"] for c in analyst.get("/api/v1/cases", params={"q": inc["id"], "status": ["closed"]}).json()["items"]}
    assert analyst.get("/api/v1/cases/999999999").status_code == 404
    # audited
    log = admin.get("/api/v1/audit", params={"limit": 500}).json()
    log = log["items"] if isinstance(log, dict) else log
    mine = [e["action"] for e in log if e["username"] == a and str(cid) in json.dumps(e.get("detail"))]
    for action in ("case_created", "case_assigned", "case_comment", "case_in_progress", "case_on_hold",
                   "case_resolved", "case_closed"):
        assert action in mine, (action, mine)


# TC-165 high-risk incidents open a case by themselves; priority follows risk ------------------------------------
def test_tc165_correlator_opens_one_case_for_a_high_risk_incident(admin):
    src, dst = fresh()
    for cat in ("Detection of a Network Scan", "Web Application Attack", "A Network Trojan was detected",
                "Attempted Denial of Service"):
        produce(src, dst, 2, category=cat, sev=1)                 # high severity, four tactics: risk 50 + 30 = 80
    inc = incident_for(admin, src, 8)
    assert wait_for(lambda: admin.get(f"/api/v1/incidents/{inc['id']}").json()["risk"] >= 80, 30)
    cid = wait_for(lambda: admin.get(f"/api/v1/incidents/{inc['id']}").json()["case_id"], 60)
    assert cid, "no case opened"
    case = admin.get(f"/api/v1/cases/{cid}").json()
    assert case["created_by"] == "correlator" and case["priority"] == "P2" and case["status"] == "new"
    assert case["assignee"] is None and kinds(case)[:2] == [("created", "correlator"), ("incident_linked", "correlator")]
    unassigned = admin.get("/api/v1/cases", params={"assignee": ""}).json()["items"]
    assert cid in {c["id"] for c in unassigned}
    # more findings: risk 90 (volume) -> priority raised to P1, still one case; a restart opens nothing twice
    produce(src, dst, 45, category="Web Application Attack", sev=1)
    assert wait_for(lambda: admin.get(f"/api/v1/cases/{cid}").json()["priority"] == "P1", 90)
    lab.compose("restart", "correlator", timeout=120)
    assert wait_for(lambda: lab.correlator_stats().get("contract"), 120)
    produce(src, dst, 1, category="Web Application Attack", sev=1)
    time.sleep(8)
    lab.wait_correlator_idle()
    n = sql(f"SELECT count(*) FROM case_incidents WHERE incident_id = '{inc['id']}'")
    assert n == "1"
    case = admin.get(f"/api/v1/cases/{cid}").json()
    prio = [t["detail"] for t in case["timeline"] if t["kind"] == "priority"]
    assert [(p["from"], p["to"]) for p in prio] == [("P2", "P1")]


# TC-166 SLA breaches: recorded once, listed, exported; hold pauses the resolution clock ---------------------------
def test_tc166_sla_breach_is_recorded_once_and_exported(analyst):
    case = analyst.post("/api/v1/cases", json={"title": f"SLA test {MARK}", "priority": "P3"}).json()
    cid = case["id"]
    sql(f"UPDATE cases SET ack_due = now() - make_interval(mins => 1) WHERE id = {cid}")

    def breaches():
        c = analyst.get(f"/api/v1/cases/{cid}").json()
        return [t for t in c["timeline"] if t["kind"] == "sla_breach"]
    got = wait_for(breaches, 60)
    assert [b["detail"]["clock"] for b in got] == ["ack"] and got[0]["actor"] == "sla"
    assert cid in {c["id"] for c in analyst.get("/api/v1/cases", params={"breached": True}).json()["items"]}
    assert cid not in {c["id"] for c in analyst.get("/api/v1/cases", params={"breached": False}).json()["items"]}
    assert wait_for(lambda: lab.correlator_stats().get("cases_sla_breached", 0) >= 1, 60)
    m = httpx.get(lab.CORRELATOR_URL + "/metrics", timeout=10).text
    assert "nids_correlator_cases_sla_breached" in m
    time.sleep(12)                                                     # two more sweeps
    assert len(breaches()) == 1
    # late acknowledgement stays breached; on hold the resolution clock cannot breach
    c = analyst.post(f"/api/v1/cases/{cid}/status", json={"status": "on_hold"}).json()
    assert c["sla"]["ack"]["state"] == "breached"
    sql(f"UPDATE cases SET resolve_due = now() - make_interval(mins => 1) WHERE id = {cid}")
    time.sleep(12)
    assert [b["detail"]["clock"] for b in breaches()] == ["ack"]
    c = analyst.get(f"/api/v1/cases/{cid}").json()
    assert c["sla"]["resolve"]["paused"] and c["sla"]["resolve"]["state"] == "breached"   # overdue once it resumes
    c = analyst.post(f"/api/v1/cases/{cid}/status", json={"status": "resolved", "resolution": "false_positive"}).json()
    assert c["sla"]["resolve"]["state"] in ("met", "breached")
    rules = httpx.get(lab.PROM_URL + "/api/v1/rules", timeout=10).json()["data"]["groups"]
    assert "CaseSlaBreached" in {r["name"] for g in rules for r in g["rules"]}


# TC-167 a case follows its incident when the correlator merges it ----------------------------------------------------
def test_tc167_case_follows_a_merged_incident(analyst):
    a_src, a_dst = fresh()
    b_src, b_dst = fresh()
    produce(a_src, a_dst, 1)
    older = incident_for(analyst, a_src)
    time.sleep(1)
    produce(b_src, b_dst, 1)
    newer = incident_for(analyst, b_src)
    assert older["id"] != newer["id"]
    case = analyst.post("/api/v1/cases", json={"incident_id": newer["id"]}).json()
    produce(a_dst, b_dst, 1)                                          # touches both: newer merges into older
    assert wait_for(lambda: analyst.get(f"/api/v1/incidents/{newer['id']}").json()["status"] == "merged", 90)
    c = wait_for(lambda: (x := analyst.get(f"/api/v1/cases/{case['id']}").json())
                 and [i["id"] for i in x["incidents"]] == [older["id"]] and x, 30)
    assert c, analyst.get(f"/api/v1/cases/{case['id']}").json()["incidents"]
    assert any(t["kind"] == "incident_merged" for t in c["timeline"])
    assert analyst.get(f"/api/v1/incidents/{older['id']}").json()["case_id"] == case["id"]


# TC-168 console ------------------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def browser(lab_ch):
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    b = p.chromium.launch(channel="msedge", headless=True)
    yield b
    b.close()
    p.stop()


def test_tc168_console_case_workflow(browser, analyst):
    src, dst = fresh()
    produce(src, dst, 2)
    inc = incident_for(analyst, src, 2)
    page = browser.new_page(viewport={"width": 1400, "height": 1000})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(lab.UI_URL)
    page.fill("#u", analyst.username)
    page.fill("#p", "Analyst-Pass-2026!")
    page.click("button[type=submit]")
    page.wait_for_selector("[data-testid=alert-table]")
    # open a case from the incident drawer
    page.get_by_role("tab", name="Incidents").click()
    page.fill("[data-testid=incident-search]", src)
    page.locator(f"[data-testid=incident-row][data-incident-id='{inc['id']}']").click()
    page.click("[data-testid=incident-create-case]")
    page.wait_for_selector("[data-testid=case-drawer]")
    page.wait_for_selector("[data-testid=case-take]")
    page.click("[data-testid=case-take]")
    page.wait_for_selector(f"[data-testid=drawer-assignee]:has-text('{analyst.username}')")
    page.fill("[data-testid=case-comment]", "Isolating the host now.")
    page.click("[data-testid=case-comment-send]")
    page.wait_for_selector("[data-testid=timeline-entry][data-kind=comment]")
    page.click("[data-testid=case-to-in_progress]")
    page.wait_for_selector("[data-testid=drawer-case-status][data-status=in_progress]")
    page.select_option("[data-testid=case-resolution]", "true_positive")
    page.click("[data-testid=case-to-resolved]")
    page.wait_for_selector("[data-testid=drawer-case-status][data-status=resolved]")
    assert page.locator("[data-testid=sla-ack][data-state=met]").count() == 1
    assert page.locator("[data-testid=timeline-entry][data-kind=status]").count() == 2
    assert page.locator("[data-testid=timeline-entry][data-kind=finding]").count() == 2
    drawer = page.locator("[data-testid=case-drawer]")
    assert drawer.evaluate("d => d.scrollWidth <= d.clientWidth"), "drawer has horizontal overflow"
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-case.png"))
    page.keyboard.press("Escape")
    # the Cases tab lists it under resolved / closed
    page.get_by_role("tab", name="Cases").click()
    page.click("[data-testid=case-view-done]")
    cid = analyst.get(f"/api/v1/incidents/{inc['id']}").json()["case_id"]
    page.wait_for_selector(f"[data-testid=case-row][data-case-id='{cid}']")
    assert page.inner_text(f"[data-testid=case-row][data-case-id='{cid}'] [data-testid=case-status]") == "Resolved"
    page.click("[data-testid=case-view-open]")
    page.wait_for_selector("[data-testid=case-table]")
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-cases.png"), full_page=True)
    assert not errors, errors
    page.close()
