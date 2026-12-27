"""v2.0 integration tests: behaviour engine on the live pipeline (TC-110 .. TC-114).

PCAPs are replayed from the attacker container onto the lab bridge; the live Zeek sensor turns them into
conn / dns / ssh logs -> sensor.zeek -> enricher -> events.enriched -> behaviour engine -> detections ->
ingestor (nids.alerts) + alerter (groups, notifications) -> API / UI.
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
import gen_pcaps  # noqa: E402
from nids_core.behavior import DETECTORS  # noqa: E402

SID = {d.name: d.sid for d in DETECTORS.values()}


def replay(path, max_gap=0.05):
    lab.sh(["docker", "cp", str(path), "nids-attacker-1:/tmp/replay.pcap"])
    lab.sh(["docker", "cp", str(lab.ROOT / "tools" / "replay" / "replay.py"), "nids-attacker-1:/tmp/replay.py"])
    r = lab.exec_in("attacker", f"python3 /tmp/replay.py /tmp/replay.pcap --max-gap {max_gap}", timeout=300)
    assert "replayed" in r.stdout, r.stdout + r.stderr


def behavior_alerts(ch, since, where="1", params=None):
    return ch.query("SELECT sid, src_ip, dest_ip, signature, category, severity, raw, "
                    "JSONExtractString(raw, 'behavior', 'detector') AS detector, "
                    "JSONExtractString(raw, 'behavior', 'entity') AS entity FROM nids.alerts "
                    "WHERE sid BETWEEN 4000001 AND 4000006 "
                    "AND ingest_ts >= parseDateTime64BestEffort({since:String}, 3, 'UTC') AND " + where,
                    {"since": since, **(params or {})})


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


@pytest.fixture(scope="module")
def gate(lab_ch, tmp_path_factory):
    """Replay the benign control and every behaviour PCAP once; collect the resulting behaviour alerts."""
    since = str(lab_ch.scalar("SELECT now64(3, 'UTC') AS t"))
    pcaps = gen_pcaps.generate_behavior(tmp_path_factory.mktemp("bhv"))
    replay(pcaps["bhv_benign"])
    for name in sorted(gen_pcaps.BEHAVIOR_EXPECTED):
        replay(pcaps[name], max_gap=gen_pcaps.BEACON_INTERVAL + 1.0 if name == "bhv_beacon" else 0.05)
    want = {(SID[d], e) for d, e in gen_pcaps.BEHAVIOR_EXPECTED.values()}

    def complete():
        got = {(int(a["sid"]), a["entity"]) for a in behavior_alerts(lab_ch, since)}
        return want <= got
    wait_for(complete, 180)
    time.sleep(10)                                    # anything late (duplicates, benign) shows up too
    return {"since": since, "alerts": behavior_alerts(lab_ch, since)}


# TC-110 ------------------------------------------------------------------------------------------
def test_tc110_behavior_service_up_with_contract_and_metrics(lab_ch):
    s = lab.behavior_stats()
    # An earlier suite restarts Redpanda (TC-6x), which may abort an in-flight transaction; that
    # is the exactly-once recovery path (TC-107/TC-111 check its result), so only require that the
    # service has been committing transactions.
    assert s["contract"].startswith("detections-value") and s.get("transactions", 0) > s.get("aborted", 0)
    assert set(s["findings"]) == set(SID)
    with urllib.request.urlopen(lab.BEHAVIOR_URL + "/metrics", timeout=5) as r:
        body = r.read().decode()
    assert 'nids_behavior_findings{key="exfil"}' in body and "nids_behavior_consumed" in body
    with urllib.request.urlopen(lab.BEHAVIOR_URL + "/params", timeout=5) as r:
        assert json.loads(r.read())["scan_ports"] == 20

    def target_up():
        q = urllib.parse.quote('up{job="behavior"}')
        with urllib.request.urlopen(f"{lab.PROM_URL}/api/v1/query?query={q}", timeout=5) as r:
            res = json.loads(r.read())["data"]["result"]
        return res and res[0]["value"][1] == "1"
    assert wait_for(target_up, 60), "Prometheus does not scrape the behaviour engine"


# TC-111 (release gate) -----------------------------------------------------------------------------
@pytest.mark.parametrize("pcap", sorted(gen_pcaps.BEHAVIOR_EXPECTED))
def test_tc111_gate_each_detector_fires_on_its_pcap(pcap, gate):
    det, entity = gen_pcaps.BEHAVIOR_EXPECTED[pcap]
    rows = [a for a in gate["alerts"] if a["entity"] == entity]
    assert [(int(a["sid"]), a["detector"]) for a in rows] == [(SID[det], det)], \
        f"{pcap}: expected exactly one {det} finding for {entity}, got {[(a['sid'], a['detector']) for a in rows]}"
    raw = json.loads(rows[0]["raw"])
    assert raw["behavior"]["attack_technique"] == DETECTORS[det].technique
    assert raw["metadata"]["log_name"] == f"behavior.{det}" and tuple(map(int, raw["metadata"]["version"].split("."))) >= (1, 2)
    assert rows[0]["category"] == DETECTORS[det].tactic


def test_tc111_gate_benign_traffic_is_silent(gate, lab_ch):
    benign = [a for a in gate["alerts"] if a["src_ip"] in gen_pcaps.BENIGN_HOSTS or
              a["dest_ip"] in gen_pcaps.BENIGN_HOSTS]
    assert benign == [], [(a["detector"], a["entity"]) for a in benign]
    # the benign flows did reach the engine as v1.2 flow events
    n = lab_ch.scalar("SELECT count() FROM nids.events WHERE log_name = 'zeek.conn' AND src_ip = {s:String} "
                      "AND JSONHas(doc, 'traffic') AND JSONExtractString(doc, 'metadata', 'version') NOT IN ('1.0', '1.1')",
                      {"s": gen_pcaps.B_BENIGN})
    assert int(n) >= 20


def test_tc111_no_unexpected_behaviour_findings(gate):
    expected = {e for _, e in gen_pcaps.BEHAVIOR_EXPECTED.values()}
    lab_ips = [a for a in gate["alerts"] if a["entity"] not in expected and a["src_ip"].startswith("10.66.")]
    assert lab_ips == [], [(a["detector"], a["entity"]) for a in lab_ips]


# TC-112 -------------------------------------------------------------------------------------------
def test_tc112_findings_reach_api_groups_and_notifications(gate, admin):
    items = admin.get("/api/v1/alerts", params={"sid": SID["exfil"], "limit": 5}).json()["items"]
    assert items, "behaviour alert not visible through the API"
    d = admin.get(f"/api/v1/alerts/{items[0]['id']}").json()
    assert d["raw"]["behavior"]["detector"] == "exfil" and d["raw"]["behavior"]["features"]["bytes_out"] >= 5_000_000
    assert d["category"] == "Exfiltration"
    groups = admin.get("/api/v1/alert-groups", params={"q": "NIDS BEHAVIOR"}).json()
    sids = {g["sid"] for g in groups["items"]}
    assert set(SID.values()) <= sids, sids

    def notified():
        with urllib.request.urlopen(lab.SINK_URL + "/messages", timeout=5) as r:
            msgs = json.loads(r.read())
        return any(m["kind"] == "webhook" and "NIDS BEHAVIOR data exfiltration" in json.dumps(m) for m in msgs)
    assert wait_for(notified, 30), "high-severity behaviour finding was not notified"


# TC-113 -------------------------------------------------------------------------------------------
def test_tc113_restart_emits_no_duplicates(gate, lab_ch):
    before = len(behavior_alerts(lab_ch, gate["since"]))
    consumed = lab.behavior_stats()["consumed"]
    assert consumed > 0
    lab.compose("restart", "behavior", timeout=120)
    assert wait_for(lambda: lab.behavior_stats().get("contract", "").startswith("detections"), 60)
    time.sleep(10)
    assert lab.behavior_stats()["consumed"] < consumed, "restart must resume from committed offsets"
    assert len(behavior_alerts(lab_ch, gate["since"])) == before


# TC-114 -------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def browser(lab_ch):
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    b = p.chromium.launch(channel="msedge", headless=True)
    yield b
    b.close()
    p.stop()


def test_tc114_ui_shows_behaviour_evidence(gate, browser):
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
    sid = str(SID["beacon"])
    page.fill("[data-testid=search]", sid)
    page.wait_for_selector(f"[data-testid=alert-row][data-sid='{sid}']", timeout=30000)
    page.locator(f"[data-testid=alert-row][data-sid='{sid}']").first.click()
    page.wait_for_selector("[data-testid=alert-behavior]")
    assert page.inner_text("[data-testid=bhv-detector]") == "beacon"
    assert page.inner_text("[data-testid=bhv-entity]") == gen_pcaps.BEHAVIOR_EXPECTED["bhv_beacon"][1]
    assert float(page.inner_text("[data-testid=bhv-f-interval_cv]")) < 0.15
    link = page.locator("[data-testid=alert-behavior] a").first
    assert link.get_attribute("href") == "https://attack.mitre.org/techniques/T1071/"
    drawer = page.locator("[data-testid=alert-drawer]")
    assert drawer.evaluate("d => d.scrollWidth <= d.clientWidth"), "drawer has horizontal overflow"
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-behavior-alert.png"))
    page.keyboard.press("Escape")
    assert not errors, errors
    page.close()
