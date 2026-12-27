"""v2.5 integration tests: model registry, input drift, shadow / promotion / rollback (TC-146 .. TC-150).

Gate (TC-147): drifted data triggers an alert. An operator starts a new drift reference; benign lab traffic
becomes the reference and a second benign corpus stays below the PSI threshold; then benign traffic with a
shifted mix (tools/gen_lab_flows.drifted: uploads, media relay, health checks) must raise a drift finding in the
API and the ModelInputDrift alert in Prometheus.
"""
import contextlib
import sys
import time
import uuid

import httpx
import pytest

import lab

sys.path.insert(0, str(lab.ROOT / "tools"))
sys.path.insert(0, str(lab.ROOT / "tests"))
import gen_lab_flows  # noqa: E402
import retrain  # noqa: E402
from nids_core.drift import DRIFT_SID  # noqa: E402
from nids_core.flowmodel import ML_SID  # noqa: E402
from nids_core.modelregistry import Registry  # noqa: E402
from test_v21_live import replay, wait_for  # noqa: E402

MARK = uuid.uuid4().hex[:8]
MODEL = lab.ROOT / "models" / "flow-xgb"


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


def user(admin, role):
    name, pw = f"{role}-{MARK}", f"{role.title()}-Pass-2026!"
    r = admin.post("/api/v1/users", json={"username": name, "password": pw, "role": role})
    assert r.status_code == 201, r.text
    return login(name, pw)


def stats() -> dict:
    return lab.mlscore_stats()


def drift() -> dict:
    return lab.mlscore_drift()


def pcap(tmp_path_factory, name, pkts):
    from scapy.utils import wrpcap
    p = tmp_path_factory.mktemp("v25") / f"{name}.pcap"
    wrpcap(str(p), pkts)
    return p


def alerts(admin, sid, since):
    r = admin.get("/api/v1/alerts", params={"sid": sid, "limit": 100})
    assert r.status_code == 200, r.text
    return [a for a in r.json()["items"] if a["ts"] >= since]


def now_iso(lab_ch) -> str:
    return str(lab_ch.scalar("SELECT now64(3, 'UTC') AS t")).replace(" ", "T")


# TC-146 registry, serving, API, RBAC ------------------------------------------------------------------------
def test_tc146_scorer_serves_the_registry_champion(admin, lab_ch):
    reg = Registry(lab.MLFLOW_URL)
    assert wait_for(reg.healthy, 120), "MLflow is not up"
    assert wait_for(lambda: stats().get("model_source") == "registry", 120), stats()
    s = stats()
    assert s["model"] == "flow-xgb:1+r1" and s["registry_ok"] is True and s["threshold"] == 0.7
    assert reg.aliases("flow-xgb") == {"champion": "1"}
    r = admin.get("/api/v1/models")
    assert r.status_code == 200, r.text
    m = {x["name"]: x for x in r.json()["items"]}["flow-xgb"]
    v1 = m["versions"][-1]
    assert m["served"] and v1["version"] == "1" and v1["aliases"] == ["champion"] and v1["tags"]["origin"] == "bootstrap"
    assert v1["metrics"]["unsw_holdout_20pct.f1"] > 0.9 and v1["metrics"]["lab_seed2.f1"] > 0.95
    assert m["serving"]["models"]["champion"]["label"] == "flow-xgb:1+r1"
    with contextlib.closing(user(admin, "viewer")) as viewer, contextlib.closing(user(admin, "analyst")) as analyst:
        assert viewer.get("/api/v1/models").status_code == 200
        assert analyst.post("/api/v1/models/flow-xgb/aliases", json={"alias": "champion", "version": "1"}).status_code == 403
        assert viewer.post("/api/v1/models/flow-xgb/drift/reset").status_code == 403
    assert admin.post("/api/v1/models/flow-xgb/aliases", json={"alias": "champion", "version": "99"}).status_code == 404
    assert admin.post("/api/v1/models/nope/drift/reset").status_code == 404
    assert admin.post("/api/v1/models/flow-xgb/aliases", json={"alias": "boss", "version": "1"}).status_code == 422


# TC-147 gate: drifted data triggers an alert ------------------------------------------------------------
@pytest.fixture(scope="module")
def drift_run(admin, lab_ch, tmp_path_factory):
    r = admin.post("/api/v1/models/flow-xgb/drift/reset")
    assert r.status_code == 200, r.text
    token = r.json()["drift_reset"]
    assert wait_for(lambda: drift().get("token") == token and drift()["state"] == "collecting_reference", 60), drift()
    alerts_before = stats()["drift_alerts"]
    since = now_iso(lab_ch)
    replay(pcap(tmp_path_factory, "reference", gen_lab_flows.benign(61, 700)), 0.02)
    assert wait_for(lambda: drift()["state"] == "monitoring", 180), f"reference not collected: {drift()}"
    replay(pcap(tmp_path_factory, "same", gen_lab_flows.benign(62, 450)), 0.02)
    assert wait_for(lambda: drift()["windows"] >= 1, 180), drift()
    stable = drift()
    stable_alerts = stats()["drift_alerts"] - alerts_before
    replay(pcap(tmp_path_factory, "drifted", gen_lab_flows.drifted(63, 700)), 0.02)
    got = wait_for(lambda: alerts(admin, DRIFT_SID, since), 240)
    return {"token": token, "stable": stable, "stable_alerts": stable_alerts, "alerts": got, "since": since}


def test_tc147_gate_drifted_data_triggers_an_alert(drift_run, admin):
    st = drift_run["stable"]
    print(f"\nstable windows: {st['windows']}, last max PSI {st['last']['psi_max']}: {st['last']['top'][:3]}")
    assert drift_run["stable_alerts"] == 0 and not st["last"]["drifted"], "same-distribution traffic must not alert"
    assert drift_run["alerts"], "drifted traffic must raise a drift alert"
    a = admin.get(f"/api/v1/alerts/{drift_run['alerts'][0]['id']}").json()
    d = a["raw"]["drift"]
    print(f"drift alert: max PSI {d['psi_max']} on {[t['feature'] for t in d['top']]}")
    assert a["sid"] == DRIFT_SID and a["category"] == "Machine Learning" and d["psi_max"] >= d["threshold"] == 0.25
    assert d["model"] == "flow-xgb:1+r1" and len(d["top"]) >= 3 and d["features_drifted"] >= 1
    assert a["raw"]["metadata"]["log_name"] == "ml.drift"


def test_tc147_prometheus_alert_and_metrics(drift_run):
    def firing():
        r = httpx.get(lab.PROM_URL + "/api/v1/alerts", timeout=10).json()["data"]["alerts"]
        return [x for x in r if x["labels"]["alertname"] == "ModelInputDrift" and x["state"] == "firing"]
    assert wait_for(firing, 90), "ModelInputDrift must fire"
    q = httpx.get(lab.PROM_URL + "/api/v1/query", params={"query": "nids_mlscore_drift_alerts"}, timeout=10).json()
    assert float(q["data"]["result"][0]["value"][1]) >= 1


# TC-150 restart keeps the reference ----------------------------------------------------------------------
def test_tc150_restart_keeps_reference_and_champion(drift_run):
    before = drift()
    assert before["state"] == "monitoring"
    lab.compose("restart", "mlscore", timeout=120)
    assert wait_for(lambda: _safe(drift).get("reference") == before["reference"], 120), _safe(drift)
    after = drift()
    assert after["token"] == drift_run["token"] and after["windows"] >= before["windows"]
    assert stats()["model"] == "flow-xgb:1+r1" and stats()["model_source"] == "registry"


def _safe(fn):
    try:
        return fn()
    except Exception:  # noqa: BLE001 - service restarting
        return {}


# TC-148 retrain -> challenger in shadow -> promote -> rollback ------------------------------------------------
def test_tc148_challenger_shadow_promotion_and_rollback(admin, lab_ch, tmp_path_factory, drift_run):
    reg = Registry(lab.MLFLOW_URL)
    # a retrained candidate (here the same artifacts: training takes minutes and is covered by TC-145)
    rep = retrain.retrain(reg, "flow-xgb", from_dir=MODEL, labels=False)
    v = rep["registered"]
    assert rep["alias"] == "challenger" and rep["decision"]["promotable"]
    assert wait_for(lambda: stats().get("challenger") == f"flow-xgb:1+r{v}", 60), stats()
    before = stats()
    replay(pcap(tmp_path_factory, "attack", gen_lab_flows.attack(7, flows=150)), 1.0)
    assert wait_for(lambda: stats()["shadow_scored"] - before["shadow_scored"] >= 100, 120), stats()
    s = stats()
    assert s["shadow_disagree"] == before["shadow_disagree"], "identical models must agree on every flow"
    assert s["shadow_flagged"] > before["shadow_flagged"], "the challenger sees the attacks too"
    m = {x["name"]: x for x in admin.get("/api/v1/models").json()["items"]}["flow-xgb"]
    assert m["serving"]["models"]["challenger"]["version"] == v and m["serving"]["counters"]["shadow_agree"] > 0
    # promote
    r = admin.post("/api/v1/models/flow-xgb/aliases", json={"alias": "champion", "version": v})
    assert r.status_code == 200 and r.json()["aliases"] == {"champion": v}, r.text
    assert wait_for(lambda: stats().get("model") == f"flow-xgb:1+r{v}" and stats().get("challenger") == "", 60), stats()
    d = drift()
    assert d["model"] == f"flow-xgb:1+r{v}" and d["state"] == "collecting_reference", "a new champion, a new reference"
    since = now_iso(lab_ch)
    replay(pcap(tmp_path_factory, "attack2", gen_lab_flows.attack(8, flows=120)), 1.0)
    got = wait_for(lambda: alerts(admin, ML_SID, since), 180)
    assert got
    raw = admin.get(f"/api/v1/alerts/{got[0]['id']}").json()["raw"]
    assert raw["ml"]["model"] == f"flow-xgb:1+r{v}" and raw["ml"]["route"] == "champion"
    # rollback
    r = admin.post("/api/v1/models/flow-xgb/aliases", json={"alias": "champion", "version": "1"})
    assert r.status_code == 200
    assert wait_for(lambda: stats().get("model") == "flow-xgb:1+r1", 60), stats()
    assert stats()["model_swaps"] >= 3
    acts = [x["action"] for x in admin.get("/api/v1/audit", params={"limit": 100}).json()]
    assert acts.count("model_alias_set") >= 2 and "model_drift_reset" in acts


# TC-149 console -----------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def browser(lab_ch):
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    b = p.chromium.launch(channel="msedge", headless=True)
    yield b
    b.close()
    p.stop()


def test_tc149_console_models_page_and_drift_alert(browser, drift_run):
    page = browser.new_page(viewport={"width": 1400, "height": 1000})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(lab.UI_URL)
    if page.locator("#u").count():
        page.fill("#u", lab.ADMIN_USER)
        page.fill("#p", lab.ADMIN_PASSWORD)
        page.click("button[type=submit]")
    page.wait_for_selector("[data-testid=alert-table]")
    page.get_by_role("tab", name="Models").click()
    card = "[data-testid=model-card][data-model=flow-xgb]"
    page.wait_for_selector(f"{card} [data-testid=serving-champion]")
    assert page.inner_text(f"{card} [data-testid=serving-champion]").startswith("flow-xgb:1+r")
    assert page.locator(f"{card} [data-testid=model-version]").count() >= 1
    assert page.locator(f"{card} [data-testid=model-version][data-aliases*=champion]").count() == 1
    assert page.locator(f"{card} [data-testid=drift-state]").get_attribute("data-state") in ("collecting_reference", "monitoring")
    assert page.locator(f"{card} [data-testid=drift-reset]").count() == 1, "admins may start a new reference"
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-models.png"), full_page=True)
    # the drift alert explains itself in the drawer
    page.get_by_role("tab", name="Alerts").click()
    page.wait_for_selector("[data-testid=alert-table]")
    page.get_by_role("button", name="All").click()
    page.fill("[data-testid=search]", str(DRIFT_SID))
    row = f"[data-testid=alert-row][data-sid='{DRIFT_SID}']"
    page.wait_for_selector(row, timeout=30000)
    page.locator(row).first.click()
    page.wait_for_selector("[data-testid=alert-drift]")
    assert page.locator("[data-testid=alert-drift-row]").count() >= 3
    drawer = page.locator("[data-testid=alert-drawer]")
    assert drawer.evaluate("d => d.scrollWidth <= d.clientWidth"), "drawer has horizontal overflow"
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-drift-alert.png"))
    page.keyboard.press("Escape")
    assert not errors, errors
    page.close()
