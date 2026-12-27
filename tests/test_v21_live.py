"""v2.1 integration tests: the ONNX flow classifier on the live pipeline (TC-119 .. TC-122).

Fresh lab traffic (gen_lab_flows seed 3, never used in training) is replayed with its timing preserved onto the
lab bridge -> live Zeek -> enricher -> events.enriched -> mlscore -> detections -> alerts / groups / UI.
"""
import json
import re
import sys
import time
import urllib.parse
import urllib.request

import httpx
import pytest

import lab

sys.path.insert(0, str(lab.ROOT / "tools"))
import gen_lab_flows  # noqa: E402
from nids_core.flowmodel import ML_SID  # noqa: E402

LAB_NETS = (gen_lab_flows.BENIGN_NET, gen_lab_flows.VICTIM_NET, gen_lab_flows.ATTACKER_NET)


# the shipped model, as served: baked ("flow-xgb:1") or from the v2.5 registry ("flow-xgb:1+r<version>")
FLOW_MODEL = r"flow-xgb:1(\+r\d+)?"

def wait_for(fn, timeout, every=2.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        v = fn()
        if v:
            return v
        time.sleep(every)
    return fn()


def replay(pcap, max_gap):
    lab.sh(["docker", "cp", str(pcap), "nids-attacker-1:/tmp/replay.pcap"])
    lab.sh(["docker", "cp", str(lab.ROOT / "tools" / "replay" / "replay.py"), "nids-attacker-1:/tmp/replay.py"])
    r = lab.exec_in("attacker", f"python3 /tmp/replay.py /tmp/replay.pcap --max-gap {max_gap}", timeout=900)
    assert "replayed" in r.stdout, r.stdout + r.stderr


def flow_count(pkts) -> int:
    """Distinct connections in a packet list, as Zeek would count them (ICMP: one per endpoint pair)."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    keys = set()
    for p in pkts:
        ip = p[IP]
        a, b = sorted([ip.src, ip.dst])
        if TCP in p or UDP in p:
            l4 = p[TCP] if TCP in p else p[UDP]
            ends = sorted([(ip.src, l4.sport), (ip.dst, l4.dport)])
            keys.add((ip.proto, *ends))
        elif ICMP in p:
            keys.add(("icmp", a, b))
    return len(keys)


def is_attack_ip(ip: str) -> bool:
    return gen_lab_flows.is_malicious(ip, "")


@pytest.fixture(scope="module")
def admin(lab_ch):
    with httpx.Client(base_url=lab.API_URL, timeout=60) as c:
        r = c.post("/api/v1/auth/login", json={"username": lab.ADMIN_USER, "password": lab.ADMIN_PASSWORD})
        assert r.status_code == 200, r.text
        c.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
        yield c


@pytest.fixture(scope="module")
def gate(lab_ch, tmp_path_factory):
    """Replay seed-3 benign and attack traffic; collect every lab flow and every ML finding for it."""
    from scapy.utils import wrpcap
    since = str(lab_ch.scalar("SELECT now64(3, 'UTC') AS t"))
    d = tmp_path_factory.mktemp("mlflows")
    pk_benign, pk_attack = gen_lab_flows.benign(3, flows=250), gen_lab_flows.attack(3, flows=250)
    wrpcap(str(d / "benign.pcap"), pk_benign)
    wrpcap(str(d / "attack.pcap"), pk_attack)
    expected = flow_count(pk_benign) + flow_count(pk_attack)
    replay(d / "benign.pcap", 1.0)                          # keep the timing: durations are model inputs
    replay(d / "attack.pcap", 1.0)
    where = ("log_name = 'zeek.conn' AND ingest_ts >= parseDateTime64BestEffort({s:String}, 3, 'UTC') "
             "AND (" + " OR ".join(f"isIPAddressInRange(src_ip, '{n}') OR isIPAddressInRange(dst_ip, '{n}')"
                                   for n in LAB_NETS) + ")")
    params = {"s": since}

    def flows():
        return lab_ch.query(f"SELECT toString(event_id) AS uid, src_ip, dst_ip FROM nids.events WHERE {where}", params)
    # Zeek logs unanswered SYNs and one-way UDP only when their inactivity timers expire (minutes)
    wait_for(lambda: len(flows()) >= 0.95 * expected, 420, every=10)
    time.sleep(10)                                          # scorer lag
    fl = flows()
    det = lab_ch.query("SELECT JSONExtractString(raw, 'ml', 'source_event_uid') AS uid, "
                       "JSONExtractFloat(raw, 'ml', 'score') AS score, src_ip, dest_ip FROM nids.alerts "
                       "WHERE sid = {sid:UInt32} AND ingest_ts >= parseDateTime64BestEffort({s:String}, 3, 'UTC')",
                       {"sid": ML_SID, "s": since})
    return {"since": since, "flows": fl, "findings": det}


# TC-119 ------------------------------------------------------------------------------------------
def test_tc119_scorer_up_with_model_contract_and_metrics(lab_ch):
    s = lab.mlscore_stats()
    assert s["contract"].startswith("detections-value") and re.fullmatch(FLOW_MODEL, s["model"]) and s["threshold"] == 0.7
    with urllib.request.urlopen(lab.MLSCORE_URL + "/model", timeout=5) as r:
        meta = json.loads(r.read())
    assert meta["metrics"]["unsw_holdout_20pct"]["f1"] >= 0.95 and len(meta["features"]) == 41
    with urllib.request.urlopen(lab.MLSCORE_URL + "/metrics", timeout=5) as r:
        body = r.read().decode()
    assert "nids_mlscore_scored" in body and 'nids_mlscore_score_buckets{key="0.9"}' in body

    def target_up():
        q = urllib.parse.quote('up{job="mlscore"}')
        with urllib.request.urlopen(f"{lab.PROM_URL}/api/v1/query?query={q}", timeout=5) as r:
            res = json.loads(r.read())["data"]["result"]
        return res and res[0]["value"][1] == "1"
    assert wait_for(target_up, 60), "Prometheus does not scrape the ML scorer"


# TC-120 (release gate) ----------------------------------------------------------------------------
def test_tc120_gate_live_precision_recall_and_benign_fpr(gate):
    attack = {f["uid"] for f in gate["flows"] if is_attack_ip(f["src_ip"]) or is_attack_ip(f["dst_ip"])}
    benign = {f["uid"] for f in gate["flows"]} - attack
    flagged = {d["uid"] for d in gate["findings"]}
    assert len(attack) >= 200 and len(benign) >= 200, (len(attack), len(benign))
    tp, fp = len(flagged & attack), len(flagged & benign)
    precision = tp / max(tp + fp, 1)
    recall = tp / len(attack)
    f1 = 2 * precision * recall / max(precision + recall, 1e-9)
    fpr = fp / len(benign)
    print(f"live: flows attack={len(attack)} benign={len(benign)} flagged={len(flagged)} "
          f"precision={precision:.4f} recall={recall:.4f} F1={f1:.4f} benign FPR={fpr:.4f}")
    assert f1 >= 0.95 and fpr <= 0.02


def test_tc120_one_finding_per_flow(gate):
    uids = [d["uid"] for d in gate["findings"]]
    assert len(uids) == len(set(uids)), "a flow was scored into more than one finding"
    assert all(0.7 <= float(d["score"]) <= 1.0 for d in gate["findings"])


# TC-121 -------------------------------------------------------------------------------------------
def test_tc121_findings_reach_api_groups(gate, admin):
    items = admin.get("/api/v1/alerts", params={"sid": ML_SID, "limit": 5}).json()["items"]
    assert items
    d = admin.get(f"/api/v1/alerts/{items[0]['id']}").json()
    assert d["category"] == "Machine Learning" and re.fullmatch(FLOW_MODEL, d["raw"]["ml"]["model"])
    assert d["raw"]["ml"]["score"] >= d["raw"]["ml"]["threshold"]
    groups = admin.get("/api/v1/alert-groups", params={"q": "NIDS ML malicious flow"}).json()
    assert any(g["sid"] == ML_SID for g in groups["items"])


@pytest.fixture(scope="module")
def browser(lab_ch):
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    b = p.chromium.launch(channel="msedge", headless=True)
    yield b
    b.close()
    p.stop()


def test_tc121_ui_shows_ml_evidence(gate, browser):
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
    page.fill("[data-testid=search]", str(ML_SID))
    page.wait_for_selector(f"[data-testid=alert-row][data-sid='{ML_SID}']", timeout=30000)
    page.locator(f"[data-testid=alert-row][data-sid='{ML_SID}']").first.click()
    page.wait_for_selector("[data-testid=alert-ml]")
    assert re.fullmatch(FLOW_MODEL, page.inner_text("[data-testid=ml-model]"))
    assert float(page.inner_text("[data-testid=ml-score]")) >= 0.7
    assert page.locator("[data-testid=ml-f-ip_bytes_out]").count() == 1
    drawer = page.locator("[data-testid=alert-drawer]")
    assert drawer.evaluate("d => d.scrollWidth <= d.clientWidth"), "drawer has horizontal overflow"
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-ml-alert.png"))
    page.keyboard.press("Escape")
    assert not errors, errors
    page.close()


# TC-122 -------------------------------------------------------------------------------------------
def test_tc122_restart_emits_no_duplicates(gate, lab_ch):
    # Count per flow uid, not in total: Zeek keeps logging late flows (unanswered SYNs expire on
    # an inactivity timer), so new findings may legitimately appear after the restart.
    q = ("SELECT JSONExtractString(raw, 'ml', 'source_event_uid') AS uid, count() AS c FROM nids.alerts "
         "WHERE sid = {sid:UInt32} AND ingest_ts >= parseDateTime64BestEffort({s:String}, 3, 'UTC') GROUP BY uid")
    before = {r["uid"] for r in lab_ch.query(q, {"sid": ML_SID, "s": gate["since"]})}
    lab.compose("restart", "mlscore", timeout=120)
    assert wait_for(lambda: lab.mlscore_stats().get("contract", "").startswith("detections"), 60)
    time.sleep(10)
    after = {r["uid"]: int(r["c"]) for r in lab_ch.query(q, {"sid": ML_SID, "s": gate["since"]})}
    assert before <= set(after)
    assert {u: c for u, c in after.items() if c > 1} == {}, "a flow was re-scored after restart"
