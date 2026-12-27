"""v1.0 integration tests: custom rules (TC-41/42), notifications (TC-43/44), UI (TC-45/46)."""
import json
import time
import urllib.request
import uuid

import httpx
import pytest

import lab

ATT, TGT = lab.ATTACKER_IP, lab.TARGET_IP
MARK = uuid.uuid4().hex[:8]
CUSTOM_SID = 1_100_000 + int(MARK[:4], 16) % 90_000
CUSTOM_RULE = (f'alert http any any -> $HOME_NET any (msg:"CUSTOM probe {MARK}"; flow:established,to_server; '
               f'http.uri; content:"/probe-{MARK}"; classtype:web-application-attack; sid:{CUSTOM_SID}; rev:1;)')


@pytest.fixture(scope="module")
def http(lab_ch):
    with httpx.Client(base_url=lab.API_URL, timeout=400) as c:
        r = c.post("/api/v1/auth/login", json={"username": lab.ADMIN_USER, "password": lab.ADMIN_PASSWORD})
        assert r.status_code == 200, r.text
        c.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
        yield c


def wait_alert(ch, where: str, timeout=30.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        rows = ch.query(f"SELECT sid, signature FROM nids.alerts WHERE {where}")
        if rows:
            return rows
        time.sleep(0.5)
    return []


def sink(method="GET", path="/messages"):
    req = urllib.request.Request(lab.SINK_URL + path, method=method)
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read())


def wait_sink(pred, timeout=30.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        msgs = [m for m in sink() if pred(m)]
        if msgs:
            return msgs
        time.sleep(0.5)
    return []


# TC-41 -------------------------------------------------------------------------------------
def test_tc41_upload_custom_rule_hot_reload_and_detect(http, lab_ch):
    t0 = time.time()
    r = http.post("/api/v1/rules", json={"rule": CUSTOM_RULE})
    assert r.status_code == 201, r.text
    assert r.json()["applied"] is True
    print(f"\nrule validate+reload took {time.time() - t0:.1f}s")
    listing = http.get("/api/v1/rules").json()
    assert listing["in_sync"] and any(x["sid"] == CUSTOM_SID for x in listing["items"])
    log = lab.compose("logs", "sensor-live", check=False).stdout
    assert "rule_sync" in log and "reload" in log
    lab.exec_in("attacker", f"curl -s -o /dev/null 'http://{TGT}/probe-{MARK}'")
    assert wait_alert(lab_ch, f"sid = {CUSTOM_SID} AND src_ip = '{ATT}'"), "custom rule did not fire"
    # suricata kept running (no restart): sensor container uptime unaffected
    assert "running" in lab.status().split("sensor-live", 1)[1].splitlines()[0].lower()


def test_tc41_existing_rules_still_fire_after_hot_reload(lab_ch):
    """Regression: a live reload re-reads suricata.yaml; settings passed only on the command line
    were silently lost (local rules + HOME_NET), so detection stopped after the first upload."""
    stats = lab.ruleset_stats()
    assert int(stats["rules_loaded"]) > 10000 and int(stats["rules_failed"]) == 0, stats
    lab.exec_in("attacker", f"curl -s -o /dev/null 'http://{TGT}/rl?id=1%20UNION%20SELECT%20{MARK}'; "
                            f"curl -s -o /dev/null -A 'sqlmap/1.8#stable' 'http://{TGT}/rl2?{MARK}'")
    assert wait_alert(lab_ch, "sid = 1000003 AND ingest_ts > now() - INTERVAL 30 SECOND"), "local rule lost"
    assert wait_alert(lab_ch, "sid = 2008538 AND ingest_ts > now() - INTERVAL 30 SECOND"), "ET/HOME_NET lost"


def test_tc41_rule_rejected_by_suricata_engine(http):
    bad = CUSTOM_RULE.replace(f"sid:{CUSTOM_SID}", f"sid:{CUSTOM_SID + 1}").replace(
        "http.uri;", "http.uri; no_such_keyword:1;")
    r = http.post("/api/v1/rules", json={"rule": bad})
    assert r.status_code == 422, r.text
    detail = r.json()["detail"]
    assert detail["message"] == "rule rejected by Suricata" and "no_such_keyword" in detail["error"]
    assert not any(x["sid"] == CUSTOM_SID + 1 for x in http.get("/api/v1/rules").json()["items"])
    assert http.get("/api/v1/rules").json()["in_sync"]


def test_tc42_rule_permissions_duplicates_and_lint(http):
    assert http.post("/api/v1/rules", json={"rule": CUSTOM_RULE}).status_code == 409
    assert http.post("/api/v1/rules", json={"rule": CUSTOM_RULE.replace(f"sid:{CUSTOM_SID}", "sid:1000001")}
                     ).status_code == 422
    name, pw = "ro-" + MARK, "Viewer-Pass-" + MARK
    assert http.post("/api/v1/users", json={"username": name, "password": pw, "role": "viewer"}).status_code == 201
    with httpx.Client(base_url=lab.API_URL, timeout=30) as v:
        tok = v.post("/api/v1/auth/login", json={"username": name, "password": pw}).json()["access_token"]
        v.headers["Authorization"] = f"Bearer {tok}"
        assert v.get("/api/v1/rules").status_code == 200
        assert v.post("/api/v1/rules", json={"rule": CUSTOM_RULE.replace(str(CUSTOM_SID), str(CUSTOM_SID + 2))}
                      ).status_code == 403
        assert v.delete(f"/api/v1/rules/{CUSTOM_SID}").status_code == 403


def test_tc42_delete_rule_stops_detection(http, lab_ch):
    sid = CUSTOM_SID + 3
    rule = CUSTOM_RULE.replace(f"sid:{CUSTOM_SID}", f"sid:{sid}").replace(f"/probe-{MARK}", f"/gone-{MARK}")
    assert http.post("/api/v1/rules", json={"rule": rule}).json()["applied"] is True
    d = http.delete(f"/api/v1/rules/{sid}")
    assert d.status_code == 200 and d.json()["applied"] is True
    lab.exec_in("attacker", f"curl -s -o /dev/null 'http://{TGT}/gone-{MARK}'")
    time.sleep(8)
    assert not lab_ch.query(f"SELECT sid FROM nids.alerts WHERE sid = {sid}")
    assert http.delete(f"/api/v1/rules/{sid}").status_code == 404


# TC-43 -------------------------------------------------------------------------------------
def test_tc43_high_severity_alert_notifies_webhook_and_email(lab_ch, http):
    # v1.4: a repeat of an already-open alert is deduplicated (no new notification), so start a new group
    lab.wait_alerter_idle()
    lab.close_groups(http, "SQL injection", ATT)
    sink("DELETE")
    t0 = time.time()
    lab.exec_in("attacker", f"curl -s -o /dev/null 'http://{TGT}/n?id=1%20UNION%20SELECT%20{MARK},2--'")
    hooks = wait_sink(lambda m: m["kind"] == "webhook" and "SQL injection" in m["payload"]["text"])
    assert hooks, sink()
    print(f"\nwebhook latency {hooks[0]['received'] - t0:.1f}s")
    text = hooks[0]["payload"]["text"]
    assert "[HIGH]" in text and ATT in text and "sid 1000003" in text
    mails = wait_sink(lambda m: m["kind"] == "email" and "SQL injection" in m["body"])
    assert mails and mails[0]["subject"].startswith("[NIDS]") and mails[0]["rcpt_tos"] == ["soc@lab.local"]


def test_tc43_medium_severity_is_not_notified(lab_ch):
    time.sleep(4)          # let any in-flight high alerts drain
    sink("DELETE")
    lab.exec_in("attacker", f"ping -c 200 -i 0.01 -q {TGT}")   # ICMP flood -> severity 2
    assert wait_alert(lab_ch, f"sid = 1000004 AND ingest_ts > now() - INTERVAL 30 SECOND")
    time.sleep(6)
    assert not [m for m in sink() if "1000004" in json.dumps(m)]


def test_tc44_webhook_outage_is_retried_without_loss_or_duplicates(lab_ch, http):
    time.sleep(4)
    lab.wait_alerter_idle()
    lab.close_groups(http, "traversal", ATT)
    sink("DELETE")
    sink("POST", "/fail?n=2")   # next 2 webhook deliveries fail with HTTP 500
    lab.exec_in("attacker", f"curl -s -o /dev/null --path-as-is 'http://{TGT}/o?f=../../../../{MARK}'")
    hooks = wait_sink(lambda m: m["kind"] == "webhook" and "Directory traversal" in m["payload"]["text"], 45)
    assert hooks, sink()
    failed = [m for m in sink() if m["kind"] == "webhook_failed"]
    assert len(failed) == 2
    mails = [m for m in sink() if m["kind"] == "email" and "Directory traversal" in m["body"]]
    assert len(mails) == 1, "e-mail channel must not be blocked or duplicated by the webhook outage"
    time.sleep(5)
    assert len([m for m in sink() if m["kind"] == "webhook"]) == len(hooks), "no duplicate deliveries"


# TC-45 / TC-46 UI ----------------------------------------------------------------------------
def test_tc45_ui_served_with_security_headers_and_api_proxy(lab_ch):
    r = httpx.get(lab.UI_URL + "/")
    assert r.status_code == 200 and '<div id="root">' in r.text
    for h in ("content-security-policy", "x-frame-options", "x-content-type-options"):
        assert h in r.headers
    assert httpx.get(lab.UI_URL + "/some/deep/link").status_code == 200       # SPA fallback
    assert httpx.get(lab.UI_URL + "/api/v1/alerts").status_code == 401         # proxied, still protected
    assert httpx.get(lab.UI_URL + "/health").json()["status"] == "ok"


@pytest.fixture(scope="module")
def browser(lab_ch):
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    b = p.chromium.launch(channel="msedge", headless=True)
    yield b
    b.close()
    p.stop()


def test_tc46_ui_login_dashboard_live_alert_within_5s_and_detail(browser):
    page = browser.new_page(viewport={"width": 1400, "height": 1000})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(lab.UI_URL)
    page.fill("#u", lab.ADMIN_USER)
    page.fill("#p", "wrong-password-1")
    page.click("button[type=submit]")
    page.wait_for_selector("[data-testid=login-error]")
    page.fill("#p", lab.ADMIN_PASSWORD)
    page.click("button[type=submit]")
    page.wait_for_selector("[data-testid=alert-table]")
    page.wait_for_selector("[data-testid=alert-row]")
    assert int(page.inner_text("[data-testid=kpi-total]")) > 0
    page.wait_for_selector("[data-testid=timeline] svg")
    assert page.locator("[data-testid=top-signatures] .barrow").count() > 0

    page.fill("[data-testid=search]", "1000003")          # focus the table on SQLi alerts
    page.wait_for_timeout(2500)
    # KPI tiles follow the filter: they must equal the table's count
    table_total = page.inner_text("section[aria-label=Alerts] h2")
    assert f"({page.inner_text('[data-testid=kpi-total]')})" in table_total, table_total
    before = set(page.locator("[data-testid=alert-row]").evaluate_all("rs => rs.map(r => r.innerText)"))
    t0 = time.time()
    lab.exec_in("attacker", f"curl -s -o /dev/null 'http://{TGT}/ui?id=1%20UNION%20SELECT%20{MARK},2--'")
    attack_done = time.time()
    deadline = attack_done + 10
    seen_at = None
    while time.time() < deadline:
        rows = page.locator("[data-testid=alert-row][data-sid='1000003']").evaluate_all("rs => rs.map(r => r.innerText)")
        if any(r not in before for r in rows):
            seen_at = time.time()
            break
        page.wait_for_timeout(100)
    assert seen_at, "new SQLi alert never appeared in the UI"
    latency = seen_at - attack_done
    print(f"\nattack -> visible in UI: {latency:.2f}s (attack command took {attack_done - t0:.2f}s)")
    assert latency < 5.0

    page.locator("[data-testid=alert-row]").first.click()
    page.wait_for_selector("[data-testid=alert-raw]")
    raw = json.loads(page.inner_text("[data-testid=alert-raw]"))
    assert raw["event_type"] == "alert" and raw["alert"]["signature_id"] == 1000003
    page.keyboard.press("Escape")
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-dashboard.png"), full_page=True)
    assert not errors, errors
    page.close()


def test_tc46_ui_rule_upload(browser):
    page = browser.new_page(viewport={"width": 1400, "height": 900})
    page.goto(lab.UI_URL)
    if page.locator("#u").count():
        page.fill("#u", lab.ADMIN_USER)
        page.fill("#p", lab.ADMIN_PASSWORD)
        page.click("button[type=submit]")
    page.get_by_role("tab", name="Rules").click()
    sid = CUSTOM_SID + 4
    page.fill("[data-testid=rule-input]", CUSTOM_RULE.replace(f"sid:{CUSTOM_SID}", f"sid:{sid}")
              .replace(f"/probe-{MARK}", f"/ui-{MARK}"))
    page.click("[data-testid=rule-submit]")
    msg = page.wait_for_selector("[data-testid=rule-message]", timeout=400_000)
    assert "live on the sensor" in msg.inner_text()
    page.wait_for_selector(f"[data-testid=rule-row] >> text={sid}")
    page.fill("[data-testid=rule-input]", "alert http any any -> any any (msg:\"x\"; sid:5; rev:1; classtype:misc-activity;)")
    page.click("[data-testid=rule-submit]")
    page.wait_for_selector("[data-testid=rule-message].error")
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-rules.png"), full_page=True)
    page.close()
