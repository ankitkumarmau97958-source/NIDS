"""v2.2 integration tests: host baselines + Isolation Forest / autoencoder on the live pipeline (TC-127 .. TC-130).

An office corpus never used in training or calibration (tools/gen_office.py seed 24: 16 hosts, six of them
compromised after a clean warm-up, plus three external attackers) is replayed with its packet timing kept
(durations are model inputs) onto the lab bridge -> live Zeek -> enricher -> events.enriched -> anomaly ->
detections -> alerts / groups / UI.

The live corpus has about 80 benign host windows, so one false positive is already about 1.2 %; the 1 % gate on
900+ benign windows is the offline TC-126. Live, at most one benign window may be flagged.
"""
import json
import sys
import time
import urllib.parse
import urllib.request

import httpx
import pytest

import lab

sys.path.insert(0, str(lab.ROOT / "tools"))
import gen_office  # noqa: E402
from nids_core.hostbaseline import ANOMALY_SID  # noqa: E402

SEED = 24


def wait_for(fn, timeout, every=2.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        v = fn()
        if v:
            return v
        time.sleep(every)
    return fn()


@pytest.fixture(scope="module")
def admin(lab_ch):
    with httpx.Client(base_url=lab.API_URL, timeout=60) as c:
        r = c.post("/api/v1/auth/login", json={"username": lab.ADMIN_USER, "password": lab.ADMIN_PASSWORD})
        assert r.status_code == 200, r.text
        c.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
        yield c


def findings(lab_ch, since):
    return lab_ch.query(
        "SELECT JSONExtractString(raw, 'anomaly', 'entity') AS entity, JSONExtractFloat(raw, 'anomaly', 'score') AS score, "
        "JSONExtractString(raw, 'metadata', 'uid') AS uid FROM nids.alerts "
        "WHERE sid = {sid:UInt32} AND ingest_ts >= parseDateTime64BestEffort({s:String}, 3, 'UTC')",
        {"sid": ANOMALY_SID, "s": since})


@pytest.fixture(scope="module")
def gate(lab_ch):
    """Replay the seed-24 office corpus once; collect per-host flow counts and every anomaly finding."""
    pcap = lab.ROOT / "data" / "pcaps" / "office" / f"office_s{SEED}.pcap"
    hosts, flows, attacks = gen_office.CORPORA[SEED]
    if not pcap.exists():
        pcap, plan = gen_office.generate(pcap.parent, SEED)
    else:
        plan = gen_office.office(SEED, hosts, 0, attacks)[1]   # the plan is drawn before any traffic
    since = str(lab_ch.scalar("SELECT now64(3, 'UTC') AS t"))
    lab.sh(["docker", "cp", str(pcap), "nids-attacker-1:/tmp/office.pcap"])
    lab.sh(["docker", "cp", str(lab.ROOT / "tools" / "replay" / "replay.py"), "nids-attacker-1:/tmp/replay.py"])
    t0 = time.time()
    r = lab.exec_in("attacker", "python3 /tmp/replay.py /tmp/office.pcap --max-gap 0.06", timeout=1800)
    assert "replayed" in r.stdout, r.stdout + r.stderr
    print(f"replayed {pcap.name} in {time.time() - t0:.0f} s")
    office = "isIPAddressInRange(src_ip, '10.77.0.0/16') OR isIPAddressInRange(src_ip, '203.0.113.128/25')"

    def per_host():
        return {r["src_ip"]: int(r["n"]) for r in lab_ch.query(
            "SELECT src_ip, count() AS n FROM nids.events WHERE log_name = 'zeek.conn' "
            f"AND ingest_ts >= parseDateTime64BestEffort({{s:String}}, 3, 'UTC') AND ({office}) GROUP BY src_ip",
            {"s": since})}

    def settled():                         # Zeek logs unanswered SYNs when their inactivity timer expires
        a = sum(per_host().values())
        time.sleep(30)
        return a == sum(per_host().values()) and a > 0
    wait_for(settled, 600, every=1)
    time.sleep(10)                         # scorer lag
    return {"since": since, "plan": plan, "per_host": per_host(), "findings": findings(lab_ch, since)}


# TC-127 -----------------------------------------------------------------------------------------------
def test_tc127_service_up_with_model_contract_and_metrics(lab_ch):
    s = lab.anomaly_stats()
    assert s["contract"].startswith("detections") and s["model"] == "host-anomaly:1"
    assert set(s["thresholds"]) == {"iforest", "autoencoder"}
    with urllib.request.urlopen(lab.ANOMALY_URL + "/metrics", timeout=5) as r:
        body = r.read().decode()
    assert "nids_anomaly_windows" in body and "nids_anomaly_warm_hosts" in body
    with urllib.request.urlopen(lab.ANOMALY_URL + "/model", timeout=5) as r:
        assert json.loads(r.read())["metrics"]["test"]["benign_fpr"] <= 0.01

    def target_up():
        q = urllib.parse.quote('up{job="anomaly"}')
        with urllib.request.urlopen(f"{lab.PROM_URL}/api/v1/query?query={q}", timeout=5) as r:
            res = json.loads(r.read())["data"]["result"]
        return res and res[0]["value"][1] == "1"
    assert wait_for(target_up, 60), "Prometheus does not scrape the anomaly service"


# TC-128 (release gate) --------------------------------------------------------------------------------
def test_tc128_gate_live_benign_fp_and_detection(gate):
    plan, per_host, det = gate["plan"], gate["per_host"], gate["findings"]
    benign_hosts = {h for h in per_host if h.startswith("10.77.") and h not in plan}
    assert len(benign_hosts) >= 8, per_host
    benign_windows = sum(per_host[h] // 10 for h in benign_hosts)
    fp = [d for d in det if d["entity"] in benign_hosts]
    flagged = {d["entity"] for d in det if d["entity"] in plan}
    print(f"live: benign windows {benign_windows}, false positives {len(fp)} "
          f"({len(fp) / max(benign_windows, 1):.4f}); attacking hosts flagged {len(flagged)}/{len(plan)}: "
          f"{sorted(plan[h] for h in flagged)}")
    assert benign_windows >= 60
    assert len(fp) <= 1, fp
    assert len(flagged) >= 7, f"missed: {sorted(plan[h] for h in set(plan) - flagged)}"
    assert all(d["score"] >= 1.0 for d in det)


def test_tc128_findings_are_unique(gate):
    uids = [d["uid"] for d in gate["findings"]]
    assert len(uids) == len(set(uids))


# TC-129 -----------------------------------------------------------------------------------------------
def test_tc129_findings_reach_api_groups(gate, admin):
    items = admin.get("/api/v1/alerts", params={"sid": ANOMALY_SID, "limit": 5}).json()["items"]
    assert items
    d = admin.get(f"/api/v1/alerts/{items[0]['id']}").json()
    a = d["raw"]["anomaly"]
    assert d["category"] == "Machine Learning" and a["model"] == "host-anomaly:1" and a["score"] >= a["threshold"]
    assert len(a["evidence_uids"]) == a["window_flows"] == 10
    groups = admin.get("/api/v1/alert-groups", params={"q": "NIDS anomalous host behaviour"}).json()
    assert any(g["sid"] == ANOMALY_SID for g in groups["items"])


@pytest.fixture(scope="module")
def browser(lab_ch):
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    b = p.chromium.launch(channel="msedge", headless=True)
    yield b
    b.close()
    p.stop()


def test_tc129_ui_shows_anomaly_evidence(gate, browser):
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
    page.fill("[data-testid=search]", str(ANOMALY_SID))
    row = f"[data-testid=alert-row][data-sid='{ANOMALY_SID}']"
    page.wait_for_selector(row, timeout=30000)
    page.locator(row).first.click()
    page.wait_for_selector("[data-testid=alert-anomaly]")
    assert page.inner_text("[data-testid=anomaly-model]") == "host-anomaly:1"
    assert float(page.inner_text("[data-testid=anomaly-score]")) >= 1.0
    assert page.locator("[data-testid=anomaly-model-autoencoder]").count() == 1
    drawer = page.locator("[data-testid=alert-drawer]")
    assert drawer.evaluate("d => d.scrollWidth <= d.clientWidth"), "drawer has horizontal overflow"
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-anomaly-alert.png"))
    page.keyboard.press("Escape")
    assert not errors, errors
    page.close()


# TC-130 -----------------------------------------------------------------------------------------------
def test_tc130_restart_keeps_baselines_and_emits_no_duplicates(gate, lab_ch):
    def hosts():
        with urllib.request.urlopen(lab.ANOMALY_URL + "/hosts", timeout=5) as r:
            return json.loads(r.read())
    before = hosts()
    office_hosts = [h for h in before if h.startswith("10.77.") and before[h]["warm"]]
    assert len(office_hosts) >= 8
    q = ("SELECT JSONExtractString(raw, 'metadata', 'uid') AS uid, count() AS c FROM nids.alerts "
         "WHERE sid = {sid:UInt32} AND ingest_ts >= parseDateTime64BestEffort({s:String}, 3, 'UTC') GROUP BY uid")
    lab.compose("restart", "anomaly", timeout=120)
    assert wait_for(lambda: lab.anomaly_stats().get("contract", "").startswith("detections"), 60)
    s = lab.anomaly_stats()
    assert s["restored_hosts"] >= len(office_hosts)
    after = hosts()
    assert all(after[h]["windows"] >= before[h]["windows"] for h in office_hosts), "baselines lost on restart"
    time.sleep(10)
    rows = lab_ch.query(q, {"sid": ANOMALY_SID, "s": gate["since"]})
    assert all(int(r["c"]) == 1 for r in rows), "a finding was emitted twice"
