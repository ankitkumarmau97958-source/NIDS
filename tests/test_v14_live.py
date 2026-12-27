"""v1.4 integration tests: alert dedup, exactly-once alert groups, suppression, triage, RBAC (TC-85 .. TC-91)."""
import json
import random
import re
import sys
import time
import urllib.request
import uuid

import httpx
import pytest
from confluent_kafka import Producer

import lab

sys.path.insert(0, str(lab.ROOT / "api"))
from app.security import PERMISSIONS  # noqa: E402

ATT, TGT = lab.ATTACKER_IP, lab.TARGET_IP
SYN_SID = 1999999                       # synthetic test signature (never a real rule)
ALL = ["open", "acknowledged", "closed", "suppressed"]


# ------------------------------------------------------------------ helpers
@pytest.fixture(scope="module")
def admin(lab_ch):
    with httpx.Client(base_url=lab.API_URL, timeout=60) as c:
        r = c.post("/api/v1/auth/login", json={"username": lab.ADMIN_USER, "password": lab.ADMIN_PASSWORD})
        assert r.status_code == 200, r.text
        c.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
        yield c


def new_user(admin, role):
    name, pw = f"{role}-{uuid.uuid4().hex[:6]}", "Pass-" + uuid.uuid4().hex
    assert admin.post("/api/v1/users", json={"username": name, "password": pw, "role": role}).status_code == 201
    return name, pw


def client_for(admin, role):
    name, pw = new_user(admin, role)
    c = httpx.Client(base_url=lab.API_URL, timeout=60)
    c.headers["Authorization"] = "Bearer " + c.post("/api/v1/auth/login",
                                                    json={"username": name, "password": pw}).json()["access_token"]
    c.username = name
    return c


@pytest.fixture(scope="module")
def viewer(admin):
    return client_for(admin, "viewer")


@pytest.fixture(scope="module")
def analyst(admin):
    return client_for(admin, "analyst")


def sink(method="GET", path="/messages"):
    req = urllib.request.Request(lab.SINK_URL + path, method=method)
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read())


def hooks_with(text):
    return [m for m in sink() if m["kind"] == "webhook" and text in m["payload"]["text"]]


def wait_for(fn, timeout=60.0, every=0.5):
    deadline, last = time.time() + timeout, None
    while time.time() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(every)
    return last


def fresh_ip():
    return f"10.250.{random.randint(0, 255)}.{random.randint(1, 254)}"


def produce(src, n=1, sev=3, ts=None, sensor="dedup-test"):
    """Synthetic Suricata alerts (sid 1999999) straight onto the sensor bus; ts: epoch seconds."""
    p = Producer({"bootstrap.servers": lab.KAFKA, "enable.idempotence": True})
    for i in range(n):
        t = ts if ts is not None else time.time()
        ev = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{i % 1000:03d}000+0000",
              "event_type": "alert", "src_ip": src, "src_port": 20000 + i % 40000, "dest_ip": TGT, "dest_port": 80,
              "proto": "TCP", "alert": {"signature_id": SYN_SID, "severity": sev,
                                        "signature": "NIDS TEST synthetic", "category": "Test"}}
        p.produce("sensor.eve", json.dumps({"v": 1, "sensor_id": sensor, "type": "eve", "event": ev}).encode(),
                  key=src.encode())
    assert p.flush(30) == 0


def groups_for(client, src, status=ALL):
    r = client.get("/api/v1/alert-groups", params={"q": src, "status": status, "limit": 500})
    assert r.status_code == 200, r.text
    return sorted((g for g in r.json()["items"] if g["src_ip"] == src), key=lambda g: g["id"])


def wait_events(client, src, n, timeout=90.0, status=ALL):
    """Wait until the groups for src hold exactly n findings in total (and stay there)."""
    got = wait_for(lambda: (gs := groups_for(client, src, status)) and sum(g["count"] for g in gs) >= n and gs,
                   timeout)
    lab.wait_alerter_idle()
    return groups_for(client, src, status) if got else []


# TC-85 (release gate) -------------------------------------------------------------------------------
def test_tc85_gate_duplicate_storm_collapses_to_one_alert(lab_ch, admin):
    n = 300
    lab.wait_alerter_idle()
    lab.close_groups(admin, "SQL injection", ATT)
    time.sleep(3)
    sink("DELETE")
    since = str(lab_ch.scalar("SELECT now64(6, 'UTC') AS t"))
    lab.exec_in("attacker", f'for i in $(seq 1 {n}); do curl -s -o /dev/null '
                            f'"http://{TGT}/storm?id=$i%20UNION%20SELECT%201,2--"; done', timeout=600)

    def raw_count():
        return int(lab_ch.scalar("SELECT count() AS n FROM nids.alerts WHERE sid = 1000003 AND src_ip = {a:String} "
                                 "AND dest_ip = {t:String} AND ts >= parseDateTime64BestEffort({s:String}, 6, 'UTC')",
                                 {"a": ATT, "t": TGT, "s": since}))
    assert wait_for(lambda: raw_count() >= n, 120), f"only {raw_count()} raw alerts for {n} attacks"
    lab.wait_alerter_idle(quiet=3)
    storm = [g for g in groups_for(admin, ATT, ["open", "acknowledged"]) if g["sid"] == 1000003 and g["dst_ip"] == TGT]
    assert len(storm) == 1, f"storm must collapse to ONE alert, got {len(storm)}: {storm}"
    g = storm[0]
    total = int(lab_ch.scalar("SELECT count() AS n FROM nids.alerts WHERE sid = 1000003 AND src_ip = {a:String} "
                              "AND dest_ip = {t:String} AND ts >= parseDateTime64BestEffort({s:String}, 6, 'UTC')",
                              {"a": ATT, "t": TGT, "s": g["first_seen"]}))
    assert g["count"] == total >= n, (g["count"], total)
    print(f"\n{total} raw SQLi alerts -> 1 alert group (count {g['count']})")
    time.sleep(6)                                   # notifier polls every 2 s
    texts = [m["payload"]["text"] for m in sink() if m["kind"] == "webhook"]
    assert sum(t.count("(sid 1000003)") for t in texts) == 1, texts
    detail = admin.get(f"/api/v1/alert-groups/{g['id']}").json()
    assert str(detail["sample"]["finding_info"]["analytic"]["uid"]) == "1000003" and len(detail["occurrences"]) == 50


# TC-86 exactly-once ---------------------------------------------------------------------------------
def test_tc86_alerter_crash_mid_stream_counts_exactly_once(lab_ch, admin):
    src, n = fresh_ip(), 3000
    base = lab.alerter_stats().get("findings", 0)
    produce(src, n)
    wait_for(lambda: lab.alerter_stats().get("findings", 0) - base > 100, 60, 0.1)
    lab.compose("kill", "alerter", timeout=60)
    time.sleep(2)
    lab.compose("start", "alerter", timeout=120)
    gs = wait_events(admin, src, n, 180)
    assert [g["count"] for g in gs] == [n], f"expected one group of {n}, got {[(g['id'], g['count']) for g in gs]}"
    lab.compose("restart", "alerter", timeout=120)                # clean restart: no replay double-count
    assert wait_for(lambda: lab.alerter_stats().get("contract") == "postgres:alert_groups", 60)
    lab.wait_alerter_idle(quiet=3)
    assert [g["count"] for g in groups_for(admin, src)] == [n]


# TC-87 dedup window ---------------------------------------------------------------------------------
def test_tc87_window_and_closed_groups_start_new_alerts(admin, analyst):
    src, t0 = fresh_ip(), time.time() - 7200
    for k, offset in enumerate((0, 300, 2400)):                 # +5 min folds in, +40 min is a new alert
        produce(src, ts=t0 + offset)
        assert wait_events(admin, src, k + 1)
    gs = groups_for(admin, src)
    assert [g["count"] for g in gs] == [2, 1]
    assert analyst.post(f"/api/v1/alert-groups/{gs[1]['id']}/status", json={"status": "closed"}).status_code == 200
    produce(src, ts=t0 + 2460)                                  # inside the window, but the group is closed
    gs = wait_events(admin, src, 4)
    assert [(g["count"], g["status"]) for g in gs] == [(2, "open"), (1, "closed"), (1, "open")]


# TC-88 suppression ----------------------------------------------------------------------------------
def test_tc88_suppressed_findings_counted_not_notified(lab_ch, admin, analyst, viewer):
    src = fresh_ip()
    body = {"rule_uid": str(SYN_SID), "src_cidr": src, "reason": "lab scanner", "days": 1}
    assert viewer.post("/api/v1/suppressions", json=body).status_code == 403
    assert analyst.post("/api/v1/suppressions", json={**body, "src_cidr": "nope"}).status_code == 422
    assert analyst.post("/api/v1/suppressions", json={"reason": "everything"}).status_code == 422
    assert analyst.post("/api/v1/suppressions", json={**body, "days": 365}).status_code == 422
    s = analyst.post("/api/v1/suppressions", json=body)
    assert s.status_code == 201, s.text
    sup = s.json()
    assert sup["src_cidr"] == f"{src}/32" and sup["created_by"] == analyst.username
    sink("DELETE")
    produce(src, 25, sev=1)
    gs = wait_events(admin, src, 25)
    assert [(g["count"], g["status"], g["suppression_id"]) for g in gs] == [(25, "suppressed", sup["id"])]
    assert groups_for(admin, src, ["open", "acknowledged"]) == [], "suppressed alerts must not be in the default view"
    assert admin.get("/api/v1/alert-groups", params={"q": src}).json()["total"] == 0
    hits = {x["id"]: x for x in viewer.get("/api/v1/suppressions").json()}[sup["id"]]
    assert hits["hits"] == 25 and hits["active"]
    time.sleep(5)
    assert hooks_with(src) == [], "suppressed findings must not notify"
    assert analyst.post(f"/api/v1/alert-groups/{gs[0]['id']}/status", json={"status": "closed"}).status_code == 409
    # raw alerts are still stored (suppression only affects alerting)
    assert int(lab_ch.scalar("SELECT count() AS n FROM nids.alerts WHERE src_ip = {s:String}", {"s": src})) == 25
    assert analyst.delete(f"/api/v1/suppressions/{sup['id']}").status_code == 403
    assert admin.delete(f"/api/v1/suppressions/{sup['id']}").status_code == 200
    assert admin.delete(f"/api/v1/suppressions/{sup['id']}").status_code == 404
    produce(src, 1, sev=1)
    gs = wait_events(admin, src, 26)
    assert [(g["count"], g["status"]) for g in gs] == [(25, "suppressed"), (1, "open")]
    assert wait_for(lambda: hooks_with(src), 30), "after removing the suppression the alert must notify"


# TC-89 triage ---------------------------------------------------------------------------------------
def test_tc89_triage_lifecycle_rbac_and_audit(admin, analyst, viewer):
    src = fresh_ip()
    sink("DELETE")
    produce(src, sev=1)
    g = wait_events(admin, src, 1)[0]
    assert g["status"] == "open" and wait_for(lambda: hooks_with(src), 30)
    url = f"/api/v1/alert-groups/{g['id']}/status"
    assert viewer.post(url, json={"status": "acknowledged"}).status_code == 403
    assert analyst.post(url, json={"status": "bogus"}).status_code == 422
    assert analyst.post(url, json={"status": "acknowledged", "assignee": "no-such-user"}).status_code == 422
    assert analyst.post("/api/v1/alert-groups/999999999/status", json={"status": "closed"}).status_code == 404
    r = analyst.post(url, json={"status": "acknowledged", "note": "looking", "assignee": analyst.username})
    assert r.status_code == 200, r.text
    assert (r.json()["status"], r.json()["assignee"], r.json()["updated_by"]) == \
        ("acknowledged", analyst.username, analyst.username)
    produce(src, sev=1)                                   # repeat while acknowledged: folds in, no new notification
    gs = wait_events(admin, src, 2)
    assert [(x["count"], x["status"], x["note"]) for x in gs] == [(2, "acknowledged", "looking")]
    time.sleep(5)
    assert len(hooks_with(src)) == 1
    assert analyst.post(url, json={"status": "closed"}).json()["status"] == "closed"
    produce(src, sev=1)                                   # after close: a NEW alert that notifies again
    gs = wait_events(admin, src, 3)
    assert [(x["count"], x["status"]) for x in gs] == [(2, "closed"), (1, "open")] and gs[1]["id"] > g["id"]
    assert wait_for(lambda: len(hooks_with(src)) == 2, 30)
    detail = viewer.get(f"/api/v1/alert-groups/{g['id']}").json()
    assert detail["count"] == 2 and len(detail["occurrences"]) == 2 and detail["sample"]["class_uid"] == 2004
    assert viewer.get("/api/v1/alert-groups/999999999").status_code == 404
    assert analyst.get("/api/v1/audit").status_code == 403
    log = admin.get("/api/v1/audit", params={"limit": 500}).json()
    detail_of = (lambda d: json.loads(d) if isinstance(d, str) else (d or {}))
    mine = [(e["action"], e["username"]) for e in log if detail_of(e["detail"]).get("id") == g["id"]]
    assert ("group_acknowledged", analyst.username) in mine and ("group_closed", analyst.username) in mine


# TC-90 RBAC matrix ----------------------------------------------------------------------------------
def _routes():
    src = (lab.ROOT / "api" / "app" / "main.py").read_text()
    for method, path, sig in re.findall(r'@app\.(get|post|put|patch|delete)\("([^"]+)"[^\n]*\)\ndef \w+\((.*?)\):\n',
                                        src, re.S):
        m = re.search(r'perm\("([^"]+)"\)', sig)
        if m:
            concrete = re.sub(r"\{(alert_id|event_id)\}", str(uuid.uuid4()), path)
            yield method, re.sub(r"\{\w+\}", "999999999", concrete), m.group(1)


def test_tc90_rbac_matrix_every_endpoint_every_role(admin, analyst, viewer):
    routes = list(_routes())
    assert len(routes) >= 26
    anon = httpx.Client(base_url=lab.API_URL, timeout=60)
    clients = {"viewer": viewer, "analyst": analyst, "admin": admin}
    failures = []
    for method, path, perm in routes:
        kw = {"json": []} if method in ("post", "put", "patch") else {}      # invalid body: never mutates
        if anon.request(method.upper(), path, **kw).status_code != 401:
            failures.append(f"anonymous {method.upper()} {path} not 401")
        for role, c in clients.items():
            code = c.request(method.upper(), path, **kw).status_code
            allowed = perm in PERMISSIONS[role]
            if allowed and code in (401, 403) or not allowed and code != 403:
                failures.append(f"{role} {method.upper()} {path} ({perm}) -> {code}")
    assert not failures, "\n".join(failures)
    me = {r: c.get("/api/v1/auth/me").json() for r, c in clients.items()}
    assert {r: set(m["permissions"]) for r, m in me.items()} == {r: set(PERMISSIONS[r]) for r in clients}


# TC-91 UI -------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def browser(lab_ch):
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    b = p.chromium.launch(channel="msedge", headless=True)
    yield b
    b.close()
    p.stop()


def ui_login(browser, user, pw):
    page = browser.new_context(viewport={"width": 1400, "height": 1000}).new_page()
    page.errors = []
    page.on("pageerror", lambda e: page.errors.append(str(e)))
    page.goto(lab.UI_URL)
    page.fill("#u", user)
    page.fill("#p", pw)
    page.click("button[type=submit]")
    page.wait_for_selector("[data-testid=alert-table]")
    return page


def test_tc91_ui_groups_triage_and_suppressions(browser, admin):
    src = fresh_ip()
    produce(src, 7, sev=2)
    assert wait_events(admin, src, 7)
    page = ui_login(browser, lab.ADMIN_USER, lab.ADMIN_PASSWORD)
    page.get_by_role("tab", name="Alert groups").click()
    page.fill("[data-testid=group-search]", src)
    row = page.locator("[data-testid=group-row]", has_text=src)
    row.wait_for(timeout=15000)
    assert row.count() == 1 and row.locator("[data-testid=group-count]").inner_text() == "7"
    assert wait_for(lambda: "1 alert from 7 findings" in page.inner_text("[data-testid=group-summary]"), 15),         page.inner_text("[data-testid=group-summary]")
    row.click()
    page.wait_for_selector("[data-testid=group-drawer]")
    assert page.inner_text("[data-testid=drawer-count]") == "7"
    page.click("[data-testid=btn-ack]")
    page.wait_for_selector("[data-testid=btn-close]")
    wait_for(lambda: "acknowledged" in row.locator("[data-testid=group-status]").inner_text(), 10)
    assert "acknowledged" in row.locator("[data-testid=group-status]").inner_text()
    page.click("[data-testid=btn-close]")
    page.wait_for_selector("[data-testid=btn-reopen]")
    page.keyboard.press("Escape")
    row.wait_for(state="detached", timeout=10000)                 # closed alerts leave the Active view
    assert groups_for(admin, src)[0]["status"] == "closed"
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-groups.png"))
    # suppressions page
    page.get_by_role("tab", name="Suppressions").click()
    page.fill("[data-testid=supp-rule]", str(SYN_SID))
    page.fill("[data-testid=supp-src]", src)
    page.fill("[data-testid=supp-reason]", "ui test suppression")
    page.click("[data-testid=supp-submit]")
    page.wait_for_selector("[data-testid=supp-msg]")
    page.locator("[data-testid=supp-row]", has_text=src).wait_for(timeout=10000)
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-suppressions.png"))
    assert not page.errors, page.errors
    # a viewer sees the groups but no triage or suppression controls
    name, pw = new_user(admin, "viewer")
    vp = ui_login(browser, name, pw)
    vp.get_by_role("tab", name="Alert groups").click()
    vp.locator("[data-testid=group-row]").first.click()
    vp.wait_for_selector("[data-testid=group-drawer]")
    vp.wait_for_selector("[data-testid=drawer-count]")
    assert vp.locator("[data-testid=btn-ack], [data-testid=btn-close], [data-testid=btn-reopen]").count() == 0
    vp.keyboard.press("Escape")
    vp.get_by_role("tab", name="Suppressions").click()
    vp.wait_for_selector("[data-testid=supp-table]")
    assert vp.locator("[data-testid=supp-submit]").count() == 0
    assert not vp.errors, vp.errors


def test_tc91_ui_proxy_survives_api_recreation(lab_ch):
    """Regression: nginx resolved `api` once at start; a recreated api container (new IP) gave 502 for good."""
    lab.compose("up", "-d", "--force-recreate", "--no-deps", "api", timeout=180)
    assert wait_for(lab.api_ready, 120), "api did not come back"
    assert wait_for(lambda: httpx.get(lab.UI_URL + "/health").status_code == 200, 30), "UI proxy still stale"
    r = httpx.post(lab.UI_URL + "/api/v1/auth/login", json={"username": lab.ADMIN_USER, "password": lab.ADMIN_PASSWORD})
    assert r.status_code == 200
