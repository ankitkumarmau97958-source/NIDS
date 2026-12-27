"""v2.4 integration tests: analyst verdict -> outbox -> topic `labels` -> ClickHouse -> training set (TC-139 .. TC-141).

Fresh traffic raises a flow-classifier alert, a host-anomaly alert and a Suricata alert. An analyst labels them
(API and console); the verdicts must reach the `labels` topic and nids.labels, and build_training_set must turn
the ML ones into training rows equal to the models' inputs, which the training scripts then load.
"""
import contextlib
import json
import sys
import time
import urllib.parse
import urllib.request
import uuid

import httpx
import numpy as np
import pytest

import lab

sys.path.insert(0, str(lab.ROOT / "tools"))
sys.path.insert(0, str(lab.ROOT / "tests"))
import build_training_set as bts  # noqa: E402
import gen_lab_flows  # noqa: E402
from nids_core.flowmodel import ML_SID  # noqa: E402
from nids_core.hostbaseline import ANOMALY_SID  # noqa: E402
from test_v21_live import replay, wait_for  # noqa: E402

MARK = uuid.uuid4().hex[:8]
SQLI_SID = 1000003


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


@pytest.fixture(scope="module")
def analyst(admin):
    name, pw = f"analyst-{MARK}", "Analyst-Pass-2026!"
    r = admin.post("/api/v1/users", json={"username": name, "password": pw, "role": "analyst"})
    assert r.status_code == 201, r.text
    with contextlib.closing(login(name, pw)) as c:
        yield c


@pytest.fixture(scope="module")
def viewer(admin):
    name, pw = f"viewer-{MARK}", "Viewer-Pass-2026!"
    assert admin.post("/api/v1/users", json={"username": name, "password": pw, "role": "viewer"}).status_code == 201
    with contextlib.closing(login(name, pw)) as c:
        yield c


@pytest.fixture(scope="module")
def alerts(lab_ch, admin, tmp_path_factory):
    """One alert of each kind, raised by fresh traffic."""
    from scapy.utils import wrpcap
    since = str(lab_ch.scalar("SELECT now64(3, 'UTC') AS t"))
    d = tmp_path_factory.mktemp("labels")
    wrpcap(str(d / "attack.pcap"), gen_lab_flows.attack(5, flows=150))
    replay(d / "attack.pcap", 1.0)
    lab.exec_in("attacker", f"curl -s -o /dev/null 'http://{lab.TARGET_IP}/fb?id=1%20UNION%20SELECT%20{MARK},2--'")

    def first(sid, extra=""):
        params = {"sid": sid, "limit": 50} | ({"q": extra} if extra else {})
        r = admin.get("/api/v1/alerts", params=params)
        assert r.status_code == 200, r.text
        items = r.json()["items"]
        return [a for a in items if a["ts"] >= since.replace(" ", "T")]
    got = {}
    for key, sid in (("ml", ML_SID), ("anomaly", ANOMALY_SID), ("suricata", SQLI_SID)):
        got[key] = wait_for(lambda s=sid: first(s), 420, every=5)
        assert got[key], f"no {key} alert"
    return {k: v[0] for k, v in got.items()} | {"ml_more": got["ml"][1:4]}


# TC-139 -----------------------------------------------------------------------------------------------
def test_tc139_verdicts_are_recorded_with_revisions_and_rbac(alerts, analyst, viewer):
    a = alerts["ml"]
    r = viewer.post(f"/api/v1/alerts/{a['id']}/feedback", json={"verdict": "true_positive"})
    assert r.status_code == 403, "viewers cannot label"
    r1 = analyst.post(f"/api/v1/alerts/{a['id']}/feedback", json={"verdict": "true_positive"})
    assert r1.status_code == 201, r1.text
    r2 = analyst.post(f"/api/v1/alerts/{a['id']}/feedback", json={"verdict": "false_positive", "note": "lab replay"})
    b = r2.json()
    assert b["revision"] == r1.json()["revision"] + 1 and b["verdict"] == "false_positive" and b["model"].startswith("flow-xgb:1")
    d = analyst.get(f"/api/v1/alerts/{a['id']}").json()
    assert d["feedback"]["verdict"] == "false_positive" and d["feedback"]["revision"] == b["revision"]
    for key, verdict in (("anomaly", "true_positive"), ("suricata", "true_positive")):
        assert analyst.post(f"/api/v1/alerts/{alerts[key]['id']}/feedback", json={"verdict": verdict}).status_code == 201
    for m in alerts["ml_more"]:
        assert analyst.post(f"/api/v1/alerts/{m['id']}/feedback", json={"verdict": "true_positive"}).status_code == 201
    bad = analyst.post(f"/api/v1/alerts/{a['id']}/feedback", json={"verdict": "maybe"})
    assert bad.status_code == 422
    assert analyst.post(f"/api/v1/alerts/{uuid.uuid4()}/feedback", json={"verdict": "true_positive"}).status_code == 404


# TC-140 (release gate) --------------------------------------------------------------------------------
def test_tc140_gate_labels_land_in_the_training_set(alerts, analyst, admin, lab_ch):
    ids = [alerts[k]["id"] for k in ("ml", "anomaly", "suricata")] + [m["id"] for m in alerts["ml_more"]]
    # 1. the labeler drains the outbox to the topic, 2. the ingestor writes nids.labels
    assert wait_for(lambda: all(x["published"] for x in admin.get("/api/v1/labels").json()["items"]
                                if x["alert_id"] in ids), 60), "labels not published"
    q = ("SELECT toString(alert_id) AS a, max(revision) AS rev, argMax(verdict, revision) AS verdict, "
         "argMax(input, revision) AS input, argMax(model, revision) AS model FROM nids.labels "
         "WHERE toString(alert_id) IN {ids:Array(String)} GROUP BY alert_id")
    assert wait_for(lambda: len(lab_ch.query(q, {"ids": ids})) == len(ids), 60), "labels did not reach ClickHouse"
    cur = {r["a"]: r for r in lab_ch.query(q, {"ids": ids})}
    assert cur[alerts["ml"]["id"]]["verdict"] == "false_positive" and int(cur[alerts["ml"]["id"]]["rev"]) == 2
    # the topic holds them too (compacted by alert id)
    st = lab.labeler_stats()
    assert st["contract"].startswith("labels-value") and st["published"] >= len(ids) + 1 and st["pending"] == 0
    # 3. the training set: build, then load exactly as the training scripts do
    rep = bts.build(lab_ch)
    assert rep["models"]["flow-xgb"]["rows"] >= 1 + len(alerts["ml_more"])
    assert rep["models"]["host-anomaly"]["true_positive"] >= 1 and rep["other_alerts"] >= 1
    x, y, recs = bts.load("flow-xgb")
    by = {r["alert_id"]: r for r in recs}
    ml = admin.get(f"/api/v1/alerts/{alerts['ml']['id']}").json()["raw"]["ml"]
    row = by[alerts["ml"]["id"]]
    assert row["label"] == 0 and row["input"] == pytest.approx(ml["input"]), "training row = the model's input"
    import train_anomaly_model
    import train_flow_model
    xf, yf = train_flow_model.load_feedback()
    assert len(yf) == len(y) and 0 in set(yf.tolist()) and xf.shape[1] == len(ml["input"])
    from nids_core.flowmodel import Scorer
    s = Scorer(train_flow_model.MODEL_DIR)
    i = [r["alert_id"] for r in recs].index(alerts["ml"]["id"])
    assert s.score_matrix(xf[i:i + 1])[0] == pytest.approx(ml["score"], abs=1e-3), "the row reproduces the alert"
    xa, n_tp = train_anomaly_model.load_feedback()
    assert n_tp >= 1 and xa.shape[1] == 25


def test_tc140_labeler_restart_loses_and_duplicates_nothing(alerts, analyst, admin, lab_ch):
    lab.compose("stop", "labeler", timeout=120)
    try:
        for m in alerts["ml_more"]:
            assert analyst.post(f"/api/v1/alerts/{m['id']}/feedback", json={"verdict": "false_positive"}).status_code == 201
        assert admin.get("/api/v1/labels").json()["pending"] >= len(alerts["ml_more"]), "queued while the relay is down"
    finally:
        lab.compose("start", "labeler", timeout=120)
    assert wait_for(lambda: admin.get("/api/v1/labels").json()["pending"] == 0, 90)
    ids = [m["id"] for m in alerts["ml_more"]]
    q = ("SELECT toString(alert_id) AS a, revision, count() AS c FROM nids.labels FINAL "
         "WHERE toString(alert_id) IN {ids:Array(String)} GROUP BY alert_id, revision")
    assert wait_for(lambda: len(lab_ch.query(q, {"ids": ids})) == 2 * len(ids), 60)
    assert all(int(r["c"]) == 1 for r in lab_ch.query(q, {"ids": ids}))
    with urllib.request.urlopen(lab.LABELER_URL + "/metrics", timeout=5) as r:
        assert "nids_labeler_published" in r.read().decode()

    def target_up():
        q2 = urllib.parse.quote('up{job="labeler"}')
        with urllib.request.urlopen(f"{lab.PROM_URL}/api/v1/query?query={q2}", timeout=5) as r:
            res = json.loads(r.read())["data"]["result"]
        return res and res[0]["value"][1] == "1"
    assert wait_for(target_up, 60), "Prometheus does not scrape the labeler"


# TC-141 -----------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def browser(lab_ch):
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    b = p.chromium.launch(channel="msedge", headless=True)
    yield b
    b.close()
    p.stop()


def test_tc141_console_labels_an_alert(alerts, browser, admin, lab_ch):
    a = alerts["anomaly"]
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
    page.wait_for_selector("[data-testid=alert-verdict]")
    page.fill("[data-testid=verdict-note]", f"ui-{MARK}")
    page.click("[data-testid=verdict-fp]")
    page.wait_for_selector("[data-testid=verdict-current][data-verdict=false_positive]", timeout=15000)
    assert page.locator("[data-testid=verdict-fp]").is_disabled()
    drawer = page.locator("[data-testid=alert-drawer]")
    assert drawer.evaluate("d => d.scrollWidth <= d.clientWidth"), "drawer has horizontal overflow"
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-verdict.png"))
    page.keyboard.press("Escape")
    assert not errors, errors
    page.close()
    note = f"ui-{MARK}"
    assert wait_for(lambda: lab_ch.scalar("SELECT count() FROM nids.labels WHERE note = {n:String}", {"n": note}) == 1, 60)
    audit = admin.get("/api/v1/audit", params={"limit": 50}).json()
    items = audit["items"] if isinstance(audit, dict) else audit
    assert any(x["action"] == "alert_labelled" for x in items)
