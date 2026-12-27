"""v3.3 integration tests: playbooks propose, people approve, the responder blocks (TC-184 .. TC-188).

Gate (TC-184): "Block applied only after approval". A high-risk incident from the lab attacker makes the playbook
propose blocking it. While the proposal waits, the attacker still reaches the target, and nothing (a playbook,
a viewer, an analyst, a hand-written UPDATE) can approve it. Once an admin approves, the responder drops the
attacker's traffic at the target within seconds, while other hosts still get through. Reverting lifts the block.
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
ATTACKER, CLIENT, TARGET = "172.28.0.66", "172.28.0.25", "172.28.0.10"
PLAYBOOK = "playbook:contain-attack-source"


def login(username, password):
    c = httpx.Client(base_url=lab.API_URL, timeout=60)
    r = c.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    c.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
    c.username, c.password = username, password
    return c


@pytest.fixture(scope="module")
def admin(lab_ch):
    deadline = time.time() + 120
    while time.time() < deadline and not lab.responder_stats().get("backend_up"):
        time.sleep(2)
    assert lab.responder_stats().get("backend_up"), lab.compose("logs", "--tail", "40", "responder", check=False).stdout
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


@pytest.fixture(scope="module")
def admin2(admin):
    with contextlib.closing(user(admin, "admin")) as c:
        yield c


def wait_for(fn, timeout, every=0.5):
    deadline = time.time() + timeout
    while time.time() < deadline:
        v = fn()
        if v:
            return v
        time.sleep(every)
    return fn()


def produce(src, dst, n, category, sev=1, sid=1999996):
    p = Producer({"bootstrap.servers": lab.KAFKA, "enable.idempotence": True})
    for i in range(n):
        ev = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{i % 1000:03d}000+0000",
              "event_type": "alert", "src_ip": src, "src_port": 30000 + i, "dest_ip": dst, "dest_port": 80,
              "proto": "TCP", "alert": {"signature_id": sid, "severity": sev, "signature": f"NIDS TEST soar {category}",
                                        "category": category}}
        p.produce("sensor.eve", json.dumps({"v": 1, "sensor_id": "soar-test", "type": "eve", "event": ev}).encode(),
                  key=src.encode())
    assert p.flush(30) == 0


def reach(service, timeout=3) -> bool:
    """Can `service` fetch the target's web page? (HTTP 200 within the timeout)"""
    r = lab.exec_in(service, f"curl -s -o /dev/null -w '%{{http_code}}' --max-time {timeout} http://{TARGET}/", timeout=60)
    return r.stdout.strip() == "200"


def blocks() -> list:
    r = httpx.get(f"{lab.RESPONDER_URL}/blocks", timeout=5)
    assert r.status_code == 200, r.text
    return r.json()


def sql(statement: str) -> tuple[int, str]:
    r = lab.exec_in("postgres", f'psql -U nids -d nids -v ON_ERROR_STOP=1 -tA -c "{statement}"', timeout=60)
    return r.returncode, r.stdout + r.stderr


def action(client, aid) -> dict:
    r = client.get(f"/api/v1/response/actions/{aid}")
    assert r.status_code == 200, r.text
    return r.json()


def wait_status(client, aid, status, timeout=20) -> dict:
    got = wait_for(lambda: (a := action(client, aid))["status"] == status and a, timeout)
    assert got, action(client, aid)
    return got


def clear(client, target, keep_proposed=False):
    """Revert / reject whatever is still active for `target` (a previous run, an earlier test). keep_proposed:
    leave a pending proposal alone (a playbook may already have proposed it for an earlier incident, and it
    never re-proposes a target a person rejected for the same incident)."""
    states = ["approved", "applied"] if keep_proposed else ["proposed", "approved", "applied"]
    for a in client.get("/api/v1/response/actions", params={"target": target, "status": states}).json()["items"]:
        if a["status"] == "proposed":
            client.post(f"/api/v1/response/actions/{a['id']}/reject", json={"note": "test cleanup"})
        else:
            client.post(f"/api/v1/response/actions/{a['id']}/revert", json={"note": "test cleanup"})
    assert wait_for(lambda: target not in blocks(), 30), blocks()


def fake_ip():
    return f"198.51.100.{random.randint(1, 254)}"


# TC-184 (release gate) block applied only after approval -------------------------------------------------------
def test_tc184_gate_block_applied_only_after_approval(admin, analyst, viewer, lab_ch):
    clear(admin, ATTACKER, keep_proposed=True)
    assert reach("attacker") and reach("client"), "lab traffic must flow before the test"
    out = lab.exec_in("nft-agent", "nft list table inet nids_block")
    assert out.returncode == 0 and "ip saddr @block4" in out.stdout, out.stdout + out.stderr
    # a multi-stage, high-severity incident from the attacker: the playbook proposes a block
    dst = f"10.252.{random.randint(0, 255)}.{random.randint(1, 254)}"
    for cat in ("Web Application Attack", "Attempted Information Leak", "A Network Trojan was detected",
                "Attempted Denial of Service"):                     # 4 tactics, severity 1: risk >= 80
        produce(ATTACKER, dst, 2, cat)

    def proposal():
        items = admin.get("/api/v1/response/actions", params={"target": ATTACKER, "status": ["proposed"]}).json()["items"]
        return items[0] if items else None
    prop = wait_for(proposal, 90)
    assert prop, (lab.correlator_stats(), admin.get("/api/v1/incidents", params={"q": ATTACKER}).json())
    assert prop["requested_by"] == PLAYBOOK and prop["playbook"] == "contain-attack-source"
    assert prop["backend"] == "nft-lab-01" and prop["decided_by"] is None and prop["incident_id"]
    aid = prop["id"]
    assert "playbook_proposals" in lab.correlator_stats()      # the proposal may predate a correlator restart
    # the playbook commented on the incident's case
    inc = admin.get(f"/api/v1/incidents/{prop['incident_id']}").json()
    if inc.get("case_id"):
        case = admin.get(f"/api/v1/cases/{inc['case_id']}").json()
        assert any(t["actor"] == PLAYBOOK and t["kind"] == "comment" for t in case["timeline"]), case["timeline"][-5:]

    # --- not approved: nothing is blocked, however long we wait (several responder passes and a reconcile)
    time.sleep(12)
    assert action(admin, aid)["status"] == "proposed"
    assert ATTACKER not in blocks()
    assert reach("attacker"), "blocked before approval"

    # --- nobody but a person with response:approve, other than the requester, can approve
    assert viewer.post(f"/api/v1/response/actions/{aid}/approve", json={}).status_code == 403
    assert analyst.post(f"/api/v1/response/actions/{aid}/approve", json={}).status_code == 403
    # ... not even by writing to the database directly: PostgreSQL refuses it
    for stmt in (f"UPDATE response_actions SET status = 'approved' WHERE id = {aid}",
                 f"UPDATE response_actions SET status = 'applied', applied_at = now() WHERE id = {aid}",
                 f"UPDATE response_actions SET status = 'approved', decision = 'approve', decided_by = 'playbook:x', "
                 f"decided_at = now() WHERE id = {aid}",
                 f"UPDATE response_actions SET status = 'approved', decision = 'approve', decided_by = requested_by, "
                 f"decided_at = now() WHERE id = {aid}"):
        code, out = sql(stmt)
        assert code != 0 and "violates check constraint" in out, (stmt, out)
    time.sleep(3)
    assert action(admin, aid)["status"] == "proposed" and ATTACKER not in blocks() and reach("attacker")

    # --- approved by an admin: applied within seconds; the attacker is cut off, other hosts are not
    t0 = time.time()
    r = admin.post(f"/api/v1/response/actions/{aid}/approve", json={"note": f"gate {MARK}"})
    assert r.status_code == 200 and r.json()["status"] == "approved", r.text
    a = wait_status(admin, aid, "applied", 20)
    applied_in = time.time() - t0
    assert a["decided_by"] == lab.ADMIN_USER and a["applied_at"] >= a["decided_at"] and a["expires_at"]
    assert ATTACKER in blocks()
    assert wait_for(lambda: not reach("attacker", 2), 15), "attacker still reaches the target after approval"
    assert reach("client"), "the block hit a host it should not"
    kinds = [(e["kind"], e["actor"]) for e in a["events"]]
    assert kinds[:3] == [("proposed", PLAYBOOK), ("approved", lab.ADMIN_USER), ("applied", "responder")], kinds
    log = admin.get("/api/v1/audit", params={"limit": 500}).json()
    log = log["items"] if isinstance(log, dict) else log
    assert any(e["action"] == "response_approved" and str(aid) in json.dumps(e.get("detail")) for e in log)
    # --- reverted by an analyst: the attacker gets through again
    r = analyst.post(f"/api/v1/response/actions/{aid}/revert", json={"note": "contained"})
    assert r.status_code == 200, r.text
    a = wait_status(admin, aid, "reverted", 20)
    assert a["reverted_by"] == analyst.username
    assert ATTACKER not in blocks()
    assert wait_for(lambda: reach("attacker"), 15), "attacker still blocked after revert"
    # the responder lives in the target's network namespace: one long-lived database connection, not a SYN
    # burst every second (which the sensor would report as a port scan from the target)
    st = lab.responder_stats()
    assert st["pg_connects"] <= 2, st
    scans = lab_ch.scalar("SELECT count() FROM nids.alerts WHERE sid = 1000001 AND src_ip = '172.28.0.10'")
    assert int(scans) == 0, "the responder's own database traffic looks like a port scan"
    print(f"\nblock applied {applied_in:.1f} s after approval")


# TC-185 manual proposals: four eyes, protected targets, duplicates, reject, expiry -----------------------------
def test_tc185_manual_proposals_follow_the_rules(admin, admin2, analyst, viewer):
    ip = fake_ip()
    clear(admin, ip)
    assert viewer.post("/api/v1/response/actions", json={"target": ip}).status_code == 403
    for bad, code in ((TARGET, 422), ("127.0.0.1", 422), ("10.0.0.0/8", 422), ("nonsense", 422)):
        r = analyst.post("/api/v1/response/actions", json={"target": bad})
        assert r.status_code == code, (bad, r.text)
    assert analyst.post("/api/v1/response/actions", json={"target": ip, "backend": "nope"}).status_code == 422
    assert analyst.post("/api/v1/response/actions", json={"target": ip, "duration_seconds": 10}).status_code == 422
    r = analyst.post("/api/v1/response/actions", json={"target": ip, "duration_seconds": 600, "reason": f"scanner {MARK}"})
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["status"] == "proposed" and a["requested_by"] == analyst.username
    assert analyst.post("/api/v1/response/actions", json={"target": ip}).status_code == 409        # one active per IP
    # an admin rejects it: nothing is applied
    r = admin.post(f"/api/v1/response/actions/{a['id']}/reject", json={"note": "not convinced"})
    assert r.status_code == 200 and r.json()["status"] == "rejected"
    assert admin2.post(f"/api/v1/response/actions/{a['id']}/approve", json={}).status_code == 409    # decided
    assert analyst.post(f"/api/v1/response/actions/{a['id']}/revert", json={}).status_code == 409
    time.sleep(3)
    assert ip not in blocks()
    # an admin's own request needs a second admin
    r = admin.post("/api/v1/response/actions", json={"target": ip, "duration_seconds": 600})
    assert r.status_code == 201, r.text
    b = r.json()
    r = admin.post(f"/api/v1/response/actions/{b['id']}/approve", json={})
    assert r.status_code == 403 and "four-eyes" in r.text
    assert admin2.post(f"/api/v1/response/actions/{b['id']}/approve", json={}).status_code == 200
    b = wait_status(admin, b["id"], "applied", 20)
    assert ip in blocks() and b["decided_by"] == admin2.username
    assert admin.post(f"/api/v1/response/actions/{b['id']}/revert", json={}).status_code == 200
    wait_status(admin, b["id"], "reverted", 20)
    assert ip not in blocks()
    # a proposal nobody decides expires (backdated here), and can then no longer be approved
    ip2 = fake_ip()
    clear(admin, ip2)
    c = analyst.post("/api/v1/response/actions", json={"target": ip2}).json()
    code, out = sql(f"UPDATE response_actions SET requested_at = now() - interval '3 days' WHERE id = {c['id']}")
    assert code == 0, out
    wait_status(admin, c["id"], "expired", 20)
    assert admin.post(f"/api/v1/response/actions/{c['id']}/approve", json={}).status_code == 409
    assert ip2 not in blocks()
    # listing and RBAC on reads
    assert viewer.get("/api/v1/response/actions", params={"target": ip}).json()["total"] >= 2
    books = viewer.get("/api/v1/playbooks").json()
    assert {p["name"] for p in books["playbooks"]} >= {"contain-attack-source"} and books["backends"] == ["nft-lab-01"]
    assert httpx.get(f"{lab.API_URL}/api/v1/response/actions").status_code == 401


# TC-186 blocks end by themselves ------------------------------------------------------------------------------
def test_tc186_block_expires_on_time(admin, analyst):
    ip = fake_ip()
    clear(admin, ip)
    a = analyst.post("/api/v1/response/actions", json={"target": ip, "duration_seconds": 60}).json()
    assert admin.post(f"/api/v1/response/actions/{a['id']}/approve", json={}).status_code == 200
    wait_status(admin, a["id"], "applied", 20)
    listed = lab.exec_in("nft-agent", "nft list set inet nids_block block4").stdout
    assert ip in listed and "timeout 1m" in listed, listed                 # the kernel ends it too
    a = wait_status(admin, a["id"], "reverted", 90)
    assert a["reverted_by"] == "ttl" and ip not in blocks()


# TC-187 the responder reconciles, survives restarts and applies what was approved while it was down -----------
def test_tc187_responder_reconciles_and_recovers(admin, analyst):
    ip, rogue, later = fake_ip(), "203.0.113.77", f"198.51.100.{random.randint(1, 254)}"
    for x in (ip, later):
        clear(admin, x)
    a = analyst.post("/api/v1/response/actions", json={"target": ip, "duration_seconds": 3600}).json()
    admin.post(f"/api/v1/response/actions/{a['id']}/approve", json={})
    wait_status(admin, a["id"], "applied", 20)
    # the block vanishes from the kernel (reboot) and a rogue one appears: reconciliation repairs both
    assert lab.exec_in("nft-agent", f"nft delete element inet nids_block block4 {{ {ip} }}").returncode == 0
    assert lab.exec_in("nft-agent", f"nft add element inet nids_block block4 {{ {rogue} timeout 1h }}").returncode == 0
    assert wait_for(lambda: ip in (b := blocks()) and rogue not in b, 30), blocks()
    st = lab.responder_stats()
    assert st["agent_added"] >= 1 and st["agent_removed"] >= 1           # the agent repaired both by itself
    # responder down: an approval is recorded but nothing applied; on restart it is applied once
    lab.compose("stop", "responder", timeout=120)
    try:
        b = analyst.post("/api/v1/response/actions", json={"target": later, "duration_seconds": 3600}).json()
        assert admin.post(f"/api/v1/response/actions/{b['id']}/approve", json={}).status_code == 200
        time.sleep(4)
        assert action(admin, b["id"])["status"] == "approved"
    finally:
        lab.compose("start", "responder", timeout=120)
    assert wait_for(lambda: lab.responder_stats().get("backend_up"), 60)
    b = wait_status(admin, b["id"], "applied", 30)
    assert {ip, later} <= set(blocks())
    assert [e["kind"] for e in b["events"]].count("applied") == 1
    assert [e["kind"] for e in action(admin, a["id"])["events"]].count("applied") == 1          # not re-applied
    for x in (a["id"], b["id"]):
        admin.post(f"/api/v1/response/actions/{x}/revert", json={})
        wait_status(admin, x, "reverted", 20)
    assert not ({ip, later} & set(blocks()))


# TC-188 console: propose, four eyes, approve, unblock -----------------------------------------------------------
@pytest.fixture(scope="module")
def browser(lab_ch):
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    b = p.chromium.launch(channel="msedge", headless=True)
    yield b
    b.close()
    p.stop()


def ui_login(browser, c):
    page = browser.new_page(viewport={"width": 1400, "height": 1000})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(lab.UI_URL)
    page.fill("#u", c.username)
    page.fill("#p", c.password)
    page.click("button[type=submit]")
    page.wait_for_selector("[data-testid=alert-table]")
    page.get_by_role("tab", name="Response").click()
    page.wait_for_selector("[data-testid=response-table]")
    return page, errors


def test_tc188_console_response_workflow(browser, admin, analyst, viewer):
    ip = fake_ip()
    clear(admin, ip)
    # the analyst proposes; the row says it needs another approver and offers no approve button
    page, errors = ui_login(browser, analyst)
    page.fill("[data-testid=response-propose-target]", ip)
    page.select_option("[data-testid=response-propose-duration]", "900")
    page.fill("[data-testid=response-propose-reason]", f"ui test {MARK}")
    page.click("[data-testid=response-propose]")
    page.wait_for_selector("[data-testid=response-propose-msg]")
    row = f"[data-testid=response-row][data-target='{ip}']"
    page.wait_for_selector(row)
    assert page.locator(f"{row} [data-testid=response-four-eyes]").count() == 1
    assert page.locator(f"{row} [data-testid=response-approve]").count() == 0
    page.fill("[data-testid=response-propose-target]", TARGET)                       # protected: refused, explained
    page.click("[data-testid=response-propose]")
    page.wait_for_selector("[data-testid=response-propose-error]:has-text('protected')")
    assert page.locator("[data-testid=playbooks] li[data-name=contain-attack-source]").count() == 1
    page.close()
    # the admin approves it
    page, errors2 = ui_login(browser, admin)
    page.wait_for_selector(f"{row} [data-testid=response-approve]")
    page.fill(f"{row} [data-testid=response-note]", "confirmed")
    page.click(f"{row} [data-testid=response-approve]")
    page.click("[data-testid=response-view-active]")
    page.wait_for_selector(f"{row}[data-status=applied]", timeout=20000)
    assert ip in blocks()
    assert page.inner_text(f"{row} [data-testid=response-status]") == "Blocked"
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-response.png"), full_page=True)
    page.click(f"{row} [data-testid=response-revert]")
    page.click("[data-testid=response-view-history]")
    page.wait_for_selector(f"{row}[data-status=reverted]", timeout=20000)
    assert ip not in blocks()
    page.close()
    # a viewer sees the tab, but cannot propose or decide
    page, errors3 = ui_login(browser, viewer)
    assert page.locator("[data-testid=response-propose]").count() == 0
    page.click("[data-testid=response-view-history]")
    page.wait_for_selector(row)
    assert page.locator("[data-testid=response-approve], [data-testid=response-revert]").count() == 0
    page.close()
    assert not (errors + errors2 + errors3), errors + errors2 + errors3
