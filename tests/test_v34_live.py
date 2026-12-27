"""v3.4 integration tests: scheduled PDF reports, MTTD / MTTA / MTTR, ATT&CK heatmap (TC-194 .. TC-198).

Gate (TC-194): "Report generated on schedule". The lab schedule `lab=every:60` must produce exactly one report
per minute slot. Each report must be finished within 30 s of its slot, cover the minute before it with no gap
or overlap, and contain what happened in that minute (an incident's technique on the ATT&CK heatmap and its MTTD).
"""
import contextlib
import io
import json
import random
import time
import uuid
from datetime import datetime, timezone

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
    c.username, c.password = username, password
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


def produce(src, dst, n, category, sev=2, sid=1999995):
    p = Producer({"bootstrap.servers": lab.KAFKA, "enable.idempotence": True})
    for i in range(n):
        ev = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{i % 1000:03d}000+0000",
              "event_type": "alert", "src_ip": src, "src_port": 40000 + i, "dest_ip": dst, "dest_port": 80,
              "proto": "TCP", "alert": {"signature_id": sid, "severity": sev, "signature": f"NIDS TEST report {category}",
                                        "category": category}}
        p.produce("sensor.eve", json.dumps({"v": 1, "sensor_id": "report-test", "type": "eve", "event": ev}).encode(),
                  key=src.encode())
    assert p.flush(30) == 0


def fresh():
    return f"198.22.{random.randint(0, 255)}.{random.randint(1, 254)}", f"10.251.{random.randint(0, 255)}.{random.randint(1, 254)}"


def incident_for(client, ip, timeout=120):
    def get():
        items = client.get("/api/v1/incidents", params={"q": ip, "limit": 50}).json()["items"]
        return items[0] if items else None
    inc = wait_for(get, timeout)
    assert inc, f"no incident for {ip}"
    return inc


def ts(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def slot_report(client, slot: float):
    items = client.get("/api/v1/reports", params={"schedule": "lab", "limit": 20}).json()["items"]
    return [r for r in items if abs(ts(r["period_end"]) - slot) < 0.5]


def pdf_text(data: bytes) -> str:
    import pypdf
    return "\n".join(p.extract_text() for p in pypdf.PdfReader(io.BytesIO(data)).pages)


def sql(statement: str) -> tuple[int, str]:
    r = lab.exec_in("postgres", f'psql -U nids -d nids -v ON_ERROR_STOP=1 -tA -c "{statement}"', timeout=60)
    return r.returncode, (r.stdout + r.stderr).strip()


# TC-194 (release gate) a report on every slot of the schedule --------------------------------------------------
def test_tc194_gate_report_generated_on_schedule(admin):
    st = lab.reporter_stats()
    assert st.get("contract") == "postgres:reports" and st["schedules"] >= 1, st
    assert {s["name"]: s["spec"] for s in admin.get("/api/v1/reports/schedules").json()}["lab"] == "every:60"
    # something happens: an incident with a technique only this test produces right now (T1498, Impact)
    src, dst = fresh()
    produce(src, dst, 3, "Attempted Denial of Service")
    inc = incident_for(admin, src)
    first = ts(inc["first_seen"])
    slot = (int(first) // 60 + 1) * 60                     # the first slot whose period contains the incident
    # the slot's report: created once, finished within 30 s of the slot
    got = wait_for(lambda: (r := slot_report(admin, slot)) and r[0]["status"] == "done" and r, slot + 60 - time.time())
    assert got, (slot, admin.get("/api/v1/reports", params={"schedule": "lab"}).json()["items"][:3], lab.reporter_stats())
    assert len(got) == 1
    rep = got[0]
    delay = ts(rep["generated_at"]) - slot
    assert 0 <= delay < 30, f"generated {delay:.1f} s after its slot"
    assert ts(rep["period_start"]) == slot - 60 and rep["requested_by"] == "scheduler" and rep["pages"] >= 2
    detail = admin.get(f"/api/v1/reports/{rep['id']}").json()
    summary = detail["summary"]
    assert summary["incidents"]["total"] >= 1 and summary["mttd"]["n"] >= 1
    impact = next(t for t in summary["heatmap"]["tactics"] if t["name"] == "Impact")
    assert any(x["technique"] == "T1498" and x["findings"] >= 3 for x in impact["techniques"]), impact
    r = admin.get(f"/api/v1/reports/{rep['id']}/pdf")
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf" and r.content.startswith(b"%PDF-")
    import hashlib
    assert hashlib.sha256(r.content).hexdigest() == r.headers["x-sha256"] == rep["sha256"]
    text = pdf_text(r.content)
    period = datetime.fromtimestamp(slot - 60, timezone.utc).strftime("%Y-%m-%d %H:%M")
    for want in ("NIDS security report: lab (every:60)", period, "MTTD", "T1498", "MITRE ATT&CK heatmap"):
        assert want in text, want
    # the next slot follows on, without a gap or an overlap
    nxt = wait_for(lambda: (x := slot_report(admin, slot + 60)) and x[0]["status"] == "done" and x, slot + 120 - time.time() + 30)
    assert nxt and len(nxt) == 1, nxt
    assert nxt[0]["period_start"] == rep["period_end"]
    assert ts(nxt[0]["generated_at"]) - (slot + 60) < 30
    assert lab.reporter_stats()["slot_lag_seconds"]["lab"] == 0
    print(f"\nslot report generated {delay:.1f} s after the slot")


# TC-195 restarts and outages never duplicate a slot; the latest missed one is caught up -----------------------
def test_tc195_restart_and_outage_keep_one_report_per_slot(admin):
    lab.compose("restart", "reporter", timeout=120)
    assert wait_for(lambda: lab.reporter_stats().get("contract"), 60)
    code, out = sql("SELECT count(*) FROM (SELECT schedule, period_end FROM reports WHERE schedule IS NOT NULL "
                    "GROUP BY 1, 2 HAVING count(*) > 1) d")
    assert code == 0 and out == "0", out
    # the database refuses a second report for a slot
    code, out = sql("INSERT INTO reports (title, schedule, period_start, period_end, requested_by) "
                    "SELECT title, schedule, period_start, period_end, 'x' FROM reports WHERE schedule = 'lab' LIMIT 1")
    assert code != 0 and "duplicate key" in out, out
    # down for more than two slots: only the latest missed slot is generated, then the schedule goes on
    lab.compose("stop", "reporter", timeout=120)
    down_at = time.time()
    try:
        time.sleep(150)
    finally:
        lab.compose("start", "reporter", timeout=120)
    latest = int(time.time()) // 60 * 60
    got = wait_for(lambda: (r := slot_report(admin, latest)) and r[0]["status"] == "done" and r, 45)
    assert got, admin.get("/api/v1/reports", params={"schedule": "lab"}).json()["items"][:3]
    skipped = [s for s in range((int(down_at) // 60 + 1) * 60, latest, 60) if slot_report(admin, s)]
    assert skipped == [], f"missed slots were back-filled: {skipped}"
    assert wait_for(lambda: lab.reporter_stats()["slot_lag_seconds"]["lab"] == 0, 30)


# TC-196 on-demand reports through the API ---------------------------------------------------------------------
def test_tc196_on_demand_report(admin, analyst, viewer):
    assert viewer.post("/api/v1/reports", json={"hours": 1}).status_code == 403
    assert analyst.post("/api/v1/reports", json={}).status_code == 422
    assert analyst.post("/api/v1/reports", json={"start": "2026-01-01T00:00:00Z", "end": "2026-06-01T00:00:00Z"}).status_code == 422
    assert analyst.post("/api/v1/reports", json={"start": "2026-02-01T00:00:00Z", "end": "2026-01-01T00:00:00Z"}).status_code == 422
    r = analyst.post("/api/v1/reports", json={"hours": 2, "title": f"incident review {MARK}"})
    assert r.status_code == 202, r.text
    rid = r.json()["id"]
    assert r.json()["status"] == "pending" and r.json()["schedule"] is None
    pending = viewer.get(f"/api/v1/reports/{rid}/pdf")
    assert pending.status_code in (200, 409)                                     # may already be done
    rep = wait_for(lambda: (x := viewer.get(f"/api/v1/reports/{rid}").json())["status"] == "done" and x, 60)
    assert rep, viewer.get(f"/api/v1/reports/{rid}").json()
    assert rep["requested_by"] == analyst.username
    pdf = viewer.get(f"/api/v1/reports/{rid}/pdf")
    assert pdf.status_code == 200 and f"incident review {MARK}" in pdf_text(pdf.content)
    assert viewer.get("/api/v1/reports/99999999").status_code == 404
    assert httpx.get(f"{lab.API_URL}/api/v1/reports").status_code == 401
    log = admin.get("/api/v1/audit", params={"limit": 500}).json()
    log = log["items"] if isinstance(log, dict) else log
    assert any(e["action"] == "report_requested" and e["username"] == analyst.username for e in log)
    assert any(e["action"] == "report_download" and e["username"] == viewer.username for e in log)


# TC-197 live SOC metrics: MTTD, MTTA, MTTR and the heatmap move with what happens ------------------------------
def test_tc197_soc_metrics_follow_incidents_and_cases(analyst, viewer):
    before = viewer.get("/api/v1/soc-metrics", params={"hours": 1}).json()
    src, dst = fresh()
    produce(src, dst, 2, "Attempted Administrator Privilege Gain")                # T1068, Privilege Escalation
    inc = incident_for(analyst, src)
    case = analyst.post("/api/v1/cases", json={"incident_id": inc["id"]}).json()
    analyst.post(f"/api/v1/cases/{case['id']}/status", json={"status": "in_progress"})
    analyst.post(f"/api/v1/cases/{case['id']}/status", json={"status": "resolved", "resolution": "true_positive"})
    after = viewer.get("/api/v1/soc-metrics", params={"hours": 1}).json()
    assert after["mttd"]["n"] >= before["mttd"]["n"] + 1
    assert 0 <= after["mttd"]["median"] < 120
    assert after["mtta"]["n"] >= before["mtta"]["n"] + 1 and after["mttr"]["n"] >= before["mttr"]["n"] + 1
    pe = next(t for t in after["heatmap"]["tactics"] if t["name"] == "Privilege Escalation")
    assert any(x["technique"] == "T1068" and x["findings"] >= 2 for x in pe["techniques"]), pe
    assert after["alerts"]["available"] is True
    assert viewer.get("/api/v1/soc-metrics", params={"hours": 0}).status_code == 422


# TC-198 console: KPIs, heatmap, reports, download ---------------------------------------------------------------
@pytest.fixture(scope="module")
def browser(lab_ch):
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    b = p.chromium.launch(channel="msedge", headless=True)
    yield b
    b.close()
    p.stop()


def test_tc198_console_reports_page(browser, analyst):
    page = browser.new_page(viewport={"width": 1500, "height": 1000}, accept_downloads=True)
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(lab.UI_URL)
    page.fill("#u", analyst.username)
    page.fill("#p", analyst.password)
    page.click("button[type=submit]")
    page.wait_for_selector("[data-testid=alert-table]")
    page.get_by_role("tab", name="Reports").click()
    page.wait_for_selector("[data-testid=soc-kpi][data-kpi=mttd]")
    assert page.locator("[data-testid=soc-kpi]").count() == 4
    assert page.locator("[data-testid=heat-col]").count() == 14
    page.wait_for_selector("[data-testid=heat-cell][data-technique=T1498]")
    cell = page.locator("[data-testid=heat-cell][data-technique=T1498]").first
    assert "Impact" in cell.get_attribute("title")
    page.wait_for_selector("[data-testid=report-row][data-status=done]")
    page.click("[data-testid=report-generate]")
    page.wait_for_selector("[data-testid=report-msg]")
    with page.expect_download() as dl:
        page.locator("[data-testid=report-row][data-status=done] [data-testid=report-download]").first.click()
    data = open(dl.value.path(), "rb").read()
    assert data.startswith(b"%PDF-")
    page.click("[data-testid=report-period-168]")
    page.wait_for_selector("[data-testid=report-period-168][aria-pressed=true]")
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-reports.png"), full_page=True)
    assert not errors, errors
    page.close()
