"""v2.3 integration tests: explanations on every ML alert, end to end (TC-134 .. TC-135).

Fresh lab traffic (gen_lab_flows seed 4, never used before) is replayed with its timing kept. The flow
classifier and the host-anomaly service both raise findings. Every one of them must reach storage and the API
with a per-feature explanation, and the console must show its top features.
"""
import json
import math
import sys
import time

import httpx
import pytest

import lab

sys.path.insert(0, str(lab.ROOT / "tools"))
sys.path.insert(0, str(lab.ROOT / "tests"))
import gen_lab_flows  # noqa: E402
from nids_core.flowmodel import ML_SID  # noqa: E402
from nids_core.hostbaseline import ANOMALY_SID  # noqa: E402
from test_v21_live import flow_count, replay, wait_for  # noqa: E402

LAB_NETS = (gen_lab_flows.BENIGN_NET, gen_lab_flows.VICTIM_NET, gen_lab_flows.ATTACKER_NET)


@pytest.fixture(scope="module")
def run(lab_ch, tmp_path_factory):
    from scapy.utils import wrpcap
    since = str(lab_ch.scalar("SELECT now64(3, 'UTC') AS t"))
    d = tmp_path_factory.mktemp("explain")
    pk_benign, pk_attack = gen_lab_flows.benign(4, flows=120), gen_lab_flows.attack(4, flows=250)
    wrpcap(str(d / "benign.pcap"), pk_benign)
    wrpcap(str(d / "attack.pcap"), pk_attack)
    expected = flow_count(pk_benign) + flow_count(pk_attack)
    replay(d / "benign.pcap", 1.0)
    replay(d / "attack.pcap", 1.0)
    where = ("log_name = 'zeek.conn' AND ingest_ts >= parseDateTime64BestEffort({s:String}, 3, 'UTC') AND ("
             + " OR ".join(f"isIPAddressInRange(src_ip, '{n}') OR isIPAddressInRange(dst_ip, '{n}')" for n in LAB_NETS)
             + ")")
    wait_for(lambda: lab_ch.scalar(f"SELECT count() FROM nids.events WHERE {where}", {"s": since}) >= 0.95 * expected,
             420, every=10)
    time.sleep(15)
    rows = lab_ch.query("SELECT sid, raw FROM nids.alerts WHERE sid IN ({a:UInt32}, {b:UInt32}) "
                        "AND ingest_ts >= parseDateTime64BestEffort({s:String}, 3, 'UTC')",
                        {"a": ML_SID, "b": ANOMALY_SID, "s": since})
    return {"since": since, "alerts": [{"sid": int(r["sid"]), "raw": json.loads(r["raw"])} for r in rows]}


# TC-134 (release gate) ----------------------------------------------------------------------------------
def test_tc134_gate_every_ml_alert_is_explained(run):
    ml = [a["raw"] for a in run["alerts"] if a["sid"] == ML_SID]
    an = [a["raw"] for a in run["alerts"] if a["sid"] == ANOMALY_SID]
    print(f"ML findings {len(ml)}, anomaly findings {len(an)}")
    assert len(ml) >= 100 and len(an) >= 3
    for f in ml:
        e = f["ml"].get("explanation")
        assert e and e["method"] == "treeshap" and len(e["top"]) >= 3, f["metadata"]["uid"]
        margin = e["base"] + sum(t["contribution"] for t in e["top"]) + e["other"]
        assert 1 / (1 + math.exp(-margin)) == pytest.approx(f["ml"]["score"], abs=2e-3), "attributions must add up"
    for f in an:
        e = f["anomaly"].get("explanation")
        assert e and e["method"] == "treeshap+reconstruction" and len(e["top"]) >= 3, f["metadata"]["uid"]
        assert all(0 <= t["autoencoder"] <= 1 for t in e["top"])


def test_tc134_api_serves_explanations(run, lab_ch):
    with httpx.Client(base_url=lab.API_URL, timeout=60) as c:
        r = c.post("/api/v1/auth/login", json={"username": lab.ADMIN_USER, "password": lab.ADMIN_PASSWORD})
        c.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
        for sid, key in ((ML_SID, "ml"), (ANOMALY_SID, "anomaly")):
            items = c.get("/api/v1/alerts", params={"sid": sid, "limit": 5}).json()["items"]
            assert items, key
            for it in items:
                d = c.get(f"/api/v1/alerts/{it['id']}").json()
                assert d["raw"][key]["explanation"]["top"], key


# TC-135 ---------------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def browser(lab_ch):
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    b = p.chromium.launch(channel="msedge", headless=True)
    yield b
    b.close()
    p.stop()


@pytest.mark.parametrize("sid,section", [(ML_SID, "alert-ml"), (ANOMALY_SID, "alert-anomaly")])
def test_tc135_console_shows_top_features(run, browser, sid, section):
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
    page.fill("[data-testid=search]", str(sid))
    row = f"[data-testid=alert-row][data-sid='{sid}']"
    page.wait_for_selector(row, timeout=30000)
    page.locator(row).first.click()
    page.wait_for_selector(f"[data-testid={section}] [data-testid=alert-explanation]")
    rows = page.locator(f"[data-testid={section}] [data-testid=explain-row]")
    assert rows.count() >= 3 and rows.first.is_visible()
    vals = page.locator(f"[data-testid={section}] [data-testid^=explain-val-]").all_inner_texts()
    assert len(vals) == rows.count() and all(v[0] in "+−" for v in vals), vals
    drawer = page.locator("[data-testid=alert-drawer]")
    assert drawer.evaluate("d => d.scrollWidth <= d.clientWidth"), "drawer has horizontal overflow"
    page.locator(f"[data-testid={section}]").scroll_into_view_if_needed()
    page.screenshot(path=str(lab.ROOT / "data" / "output" / f"ui-explain-{sid}.png"))
    page.keyboard.press("Escape")
    assert not errors, errors
    page.close()
