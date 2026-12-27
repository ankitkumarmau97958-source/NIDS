"""v1.5 integration tests: multi-sensor fleet, rule push, offline buffering + replay, Prometheus, Grafana
(TC-97 .. TC-103)."""
import json
import time
import uuid

import grpc
import httpx
import pytest

import lab
from nids_core.fleetpb import fleet_pb2, fleet_pb2_grpc

S1, S2 = lab.SENSORS
T1, T2, A2 = lab.TARGET_IP, lab.TARGET2_IP, lab.ATTACKER2_IP
NET = f"{lab.PROJECT}_lab"
SITE2_UPLINKS = (f"{lab.PROJECT}-vector-2-1", f"{lab.PROJECT}-sensor-2-agent-1")
ALIASES = {SITE2_UPLINKS[0]: "vector-2", SITE2_UPLINKS[1]: "sensor-2-agent"}   # compose service DNS names


def reconnect(container: str):
    lab.sh(["docker", "network", "connect", "--alias", ALIASES[container], NET, container], check=False)


# ------------------------------------------------------------------ helpers
@pytest.fixture(scope="module")
def admin(lab_ch):
    with httpx.Client(base_url=lab.API_URL, timeout=400) as c:
        r = c.post("/api/v1/auth/login", json={"username": lab.ADMIN_USER, "password": lab.ADMIN_PASSWORD})
        assert r.status_code == 200, r.text
        c.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
        yield c


def client_for(admin, role):
    name, pw = f"{role}-{uuid.uuid4().hex[:6]}", "Pass-" + uuid.uuid4().hex
    assert admin.post("/api/v1/users", json={"username": name, "password": pw, "role": role}).status_code == 201
    c = httpx.Client(base_url=lab.API_URL, timeout=60)
    c.headers["Authorization"] = "Bearer " + c.post("/api/v1/auth/login",
                                                    json={"username": name, "password": pw}).json()["access_token"]
    return c, name, pw


def wait_for(fn, timeout=60.0, every=1.0):
    deadline, last = time.time() + timeout, None
    while time.time() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(every)
    return last


def sensors(admin) -> dict:
    return {s["sensor_id"]: s for s in admin.get("/api/v1/sensors").json()["items"]}


def stub(cn: str = "sensor-lab-01"):
    """v4.3: the fleet speaks mutual TLS only; act as sensor `cn` with a certificate from the lab CA."""
    return fleet_pb2_grpc.FleetStub(lab.fleet_channel(cn))


def prom(query: str) -> list:
    r = httpx.get(lab.PROM_URL + "/api/v1/query", params={"query": query}, timeout=10).json()
    assert r["status"] == "success", r
    return r["data"]["result"]


def prom_alerts(name: str, sensor_id: str) -> list:
    r = httpx.get(lab.PROM_URL + "/api/v1/alerts", timeout=10).json()["data"]["alerts"]
    return [a for a in r if a["labels"].get("alertname") == name and a["labels"].get("sensor_id") == sensor_id]


def count_alerts(ch, where: str, params: dict) -> int:
    return int(ch.scalar(f"SELECT count() AS n FROM nids.alerts WHERE {where}", params))


def site2_offline():
    for c in SITE2_UPLINKS:
        lab.sh(["docker", "network", "disconnect", NET, c], check=False)


def site2_online():
    for c in SITE2_UPLINKS:
        reconnect(c)


def sqli(service: str, target: str, mark: str, n: int):
    r = lab.exec_in(service, f'for i in $(seq 1 {n}); do curl -s -o /dev/null -m 5 '
                             f'"http://{target}/{mark}?id=$i%20UNION%20SELECT%201,2--"; done', timeout=600)
    assert r.returncode == 0, r.stderr


# TC-97 fleet registration + health ------------------------------------------------------------------
def test_tc97_both_sensors_registered_online_with_health(lab_ch, admin):
    lab.exec_in("attacker", f"curl -s -o /dev/null http://{T1}/")
    lab.exec_in("attacker2", f"curl -s -o /dev/null http://{T2}/")
    got = wait_for(lambda: (s := sensors(admin)) and all(s.get(x, {}).get("stats", {}).get("packets", 0) > 0
                                                         for x in (S1, S2)) and s, 60)
    assert got, sensors(admin)
    for sid, site in ((S1, "hq"), (S2, "branch")):
        s = got[sid]
        assert s["online"] and s["status"] == "online" and s["site"] == site and s["rules_in_sync"], s
        assert s["engine"].startswith("suricata 8") and s["stats"]["engine_up"] and s["heartbeat_age_seconds"] < 10
        assert s["stats"]["rules_loaded"] > 5 and s["interfaces"] == ["eth0"]
    assert got[S1]["stats"]["rules_loaded"] > 10000 > got[S2]["stats"]["rules_loaded"]     # ET Open only at HQ
    viewer, _, _ = client_for(admin, "viewer")
    assert viewer.get("/api/v1/sensors").json()["online"] >= 2
    assert viewer.delete(f"/api/v1/sensors/{S2}").status_code == 403
    assert httpx.get(lab.API_URL + "/api/v1/sensors").status_code == 401


def test_tc97_fleet_grpc_rejects_bad_token_and_ids(lab_ch):
    s = stub()
    with pytest.raises(grpc.RpcError) as e:
        s.Heartbeat(fleet_pb2.HeartbeatRequest(sensor_id=S1), metadata=(("x-nids-token", "nope"),), timeout=5)
    assert e.value.code() == grpc.StatusCode.UNAUTHENTICATED
    md = (("x-nids-token", lab.FLEET_TOKEN),)
    with pytest.raises(grpc.RpcError) as e:
        s.Register(fleet_pb2.RegisterRequest(sensor_id="../etc"), metadata=md, timeout=5)
    assert e.value.code() == grpc.StatusCode.INVALID_ARGUMENT
    ghost = "sensor-ghost-01"
    with pytest.raises(grpc.RpcError) as e:
        stub(ghost).Heartbeat(fleet_pb2.HeartbeatRequest(sensor_id=ghost), metadata=md, timeout=5)
    assert e.value.code() == grpc.StatusCode.NOT_FOUND
    assert lab.fleet_stats()["auth_failures"] >= 1


def test_tc97_decommissioned_sensor_re_registers(lab_ch, admin):
    assert admin.delete(f"/api/v1/sensors/{S2}").status_code == 200
    assert S2 not in sensors(admin)
    assert wait_for(lambda: sensors(admin).get(S2, {}).get("online"), 30), "agent must re-register"
    assert admin.delete("/api/v1/sensors/no-such-sensor").status_code == 404


# TC-98 detection per site ---------------------------------------------------------------------------
def test_tc98_alerts_carry_their_sensor_and_site_context(lab_ch, admin):
    mark = "ms" + uuid.uuid4().hex[:8]
    sqli("attacker", T1, mark, 1)
    sqli("attacker2", T2, mark, 1)
    where = "sid = 1000003 AND positionCaseInsensitive(raw, {m:String}) > 0"
    assert wait_for(lambda: count_alerts(lab_ch, where, {"m": mark}) >= 2, 60)
    rows = {r["sensor_id"]: r for r in lab_ch.query(
        f"SELECT sensor_id, src_ip, dest_ip FROM nids.alerts WHERE {where}", {"m": mark})}
    assert (rows[S1]["dest_ip"], rows[S2]["dest_ip"], rows[S2]["src_ip"]) == (T1, T2, A2)
    only2 = admin.get("/api/v1/alerts", params={"sensor_id": S2, "sid": 1000003, "limit": 500}).json()
    assert only2["total"] >= 1 and {a["sensor_id"] for a in only2["items"]} == {S2}
    assert admin.get("/api/v1/alerts", params={"sensor_id": "Bad Id"}).status_code == 422
    ev = wait_for(lambda: lab_ch.query("SELECT doc FROM nids.events WHERE sensor_id = {s:String} AND class_uid = 2004 "
                                       "AND positionCaseInsensitive(doc, {m:String}) > 0 LIMIT 1", {"s": S2, "m": mark}), 60)
    doc = json.loads(ev[0]["doc"])
    assert doc["dst_endpoint"]["zone"] == "internal", "branch network must be part of HOME_NETS"


# TC-99 rule push to the whole fleet ------------------------------------------------------------------
def test_tc99_custom_rule_pushed_to_every_sensor(lab_ch, admin):
    mark = uuid.uuid4().hex[:8]
    sid = 1_100_000 + int(mark[:4], 16) % 90_000
    rule = (f'alert http any any -> $HOME_NET any (msg:"FLEET probe {mark}"; flow:established,to_server; '
            f'http.uri; content:"/fleet-{mark}"; classtype:web-application-attack; sid:{sid}; rev:1;)')
    r = admin.post("/api/v1/rules", json={"rule": rule})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["applied"] is True, body["sensors"]
    by = {s["sensor_id"]: s for s in body["sensors"]}
    assert by[S1]["applied_sha"] == by[S2]["applied_sha"] == body["desired_sha"] and by[S2]["rules_in_sync"]
    try:
        lab.exec_in("attacker", f"curl -s -o /dev/null http://{T1}/fleet-{mark}")
        lab.exec_in("attacker2", f"curl -s -o /dev/null http://{T2}/fleet-{mark}")
        assert wait_for(lambda: {r["sensor_id"] for r in lab_ch.query(
            "SELECT DISTINCT sensor_id FROM nids.alerts WHERE sid = {s:UInt32}", {"s": sid})} == {S1, S2}, 60), \
            "custom rule must fire on both sites"
        listing = admin.get("/api/v1/rules").json()
        assert listing["in_sync"] and listing["sensor"]["ok"] and len(listing["sensors"]) >= 2
    finally:
        d = admin.delete(f"/api/v1/rules/{sid}")
    assert d.status_code == 200 and d.json()["applied"] is True
    assert all(s["rules_in_sync"] for s in d.json()["sensors"] if s["online"])


# TC-100 (release gate): sensor offline, then replays its buffered data --------------------------------
def test_tc100_gate_sensor_offline_buffers_and_replays_exactly_once(lab_ch, admin):
    n, mark = 60, "off" + uuid.uuid4().hex[:8]
    rmark = uuid.uuid4().hex[:8]
    rsid = 1_100_000 + int(rmark[:4], 16) % 90_000
    where = "sensor_id = {s:String} AND sid = 1000003 AND positionCaseInsensitive(raw, {m:String}) > 0"
    params = {"s": S2, "m": mark}
    try:
        site2_offline()
        t0 = time.time()
        # 1. the fleet notices: API, metrics and a Prometheus alert
        assert wait_for(lambda: not sensors(admin)[S2]["online"], 40), "sensor-lab-02 should be offline"
        print(f"\noffline detected after {time.time() - t0:.0f}s")
        assert sensors(admin)[S1]["online"], "the other site must stay online"
        assert wait_for(lambda: [a for a in prom_alerts("SensorOffline", S2) if a["state"] == "firing"], 60), \
            "SensorOffline alert must fire"
        # 2. attacks at the offline site are detected and kept locally, nothing reaches the backend
        sqli("attacker2", T2, mark, n)
        local = wait_for(lambda: int(lab.exec_in("sensor-2", f"grep -c '{mark}' /var/log/suricata/eve.json").stdout
                                     .strip() or 0) >= n and True, 30)
        assert local, "sensor must keep detecting while offline"
        # 3. a rule deployed while the site is offline goes live on the online sensors right away
        rule = (f'alert http any any -> $HOME_NET any (msg:"OFFLINE catch-up {rmark}"; flow:established,to_server; '
                f'http.uri; content:"/late-{rmark}"; classtype:web-application-attack; sid:{rsid}; rev:1;)')
        r = admin.post("/api/v1/rules", json={"rule": rule})
        assert r.status_code == 201 and r.json()["applied"] is True, r.text
        by = {s["sensor_id"]: s for s in r.json()["sensors"]}
        assert by[S1]["rules_in_sync"] and not by[S2]["online"] and not by[S2]["rules_in_sync"]
        # 4. the shipper restarts while offline (power cycle): its disk buffer must survive
        lab.compose("restart", "vector-2", timeout=120)
        time.sleep(5)
        assert count_alerts(lab_ch, where, params) == 0, "nothing may arrive while the site is offline"
    finally:
        site2_online()
    t1 = time.time()
    # 5. reconnect: every buffered alert arrives exactly once
    assert wait_for(lambda: count_alerts(lab_ch, where, params) >= n, 180), \
        f"replayed only {count_alerts(lab_ch, where, params)} of {n}"
    print(f"replay of {n} buffered alerts took {time.time() - t1:.0f}s")
    time.sleep(10)
    rows = lab_ch.query(f"SELECT flow_id, ts FROM nids.alerts WHERE {where}", params)
    assert len(rows) == n and len({r["flow_id"] for r in rows}) == n, f"{len(rows)} rows for {n} attacks"
    # the enriched copies too (exactly-once through the enricher)
    assert wait_for(lambda: int(lab_ch.scalar(
        "SELECT count() AS n FROM nids.events WHERE sensor_id = {s:String} AND class_uid = 2004 "
        "AND positionCaseInsensitive(doc, {m:String}) > 0", params)) == n, 60)
    # 6. back online, catches up on the rule deployed while it was away, and the alert resolves
    assert wait_for(lambda: (s := sensors(admin)[S2])["online"] and s["rules_in_sync"], 60), sensors(admin)[S2]
    try:
        lab.exec_in("attacker2", f"curl -s -o /dev/null http://{T2}/late-{rmark}")
        assert wait_for(lambda: count_alerts(lab_ch, "sid = {r:UInt32} AND sensor_id = {s:String}",
                                             {"r": rsid, "s": S2}) == 1, 60)
    finally:
        admin.delete(f"/api/v1/rules/{rsid}")
    assert wait_for(lambda: not prom_alerts("SensorOffline", S2), 60), "SensorOffline must resolve"


# TC-101 Prometheus ----------------------------------------------------------------------------------
def test_tc101_prometheus_scrapes_every_component(lab_ch):
    def all_up():
        t = httpx.get(lab.PROM_URL + "/api/v1/targets", timeout=10).json()["data"]["activeTargets"]
        return t if t and all(x["health"] == "up" for x in t) else None
    targets = wait_for(all_up, 60)
    assert targets, [(x["labels"]["job"], x["health"], x.get("lastError")) for x in
                     httpx.get(lab.PROM_URL + "/api/v1/targets").json()["data"]["activeTargets"]]
    assert {x["labels"]["job"] for x in targets} >= {"ingestor", "enricher", "ti", "alerter", "fleet", "shipper"}
    assert {r["metric"]["sensor_id"]: r["value"][1] for r in prom("nids_sensor_up")} == {S1: "1", S2: "1"}
    assert {r["metric"]["sensor_id"] for r in prom("sum by (sensor_id) (vector_buffer_size_events)")} == {S1, S2}
    assert float(prom("sum(nids_ingestor_consumed)")[0]["value"][1]) > 0
    assert float(prom("sum(nids_enricher_transactions)")[0]["value"][1]) > 0
    rules = httpx.get(lab.PROM_URL + "/api/v1/rules", timeout=10).json()["data"]["groups"]
    names = {r["name"] for g in rules for r in g["rules"]}
    assert {"SensorOffline", "PipelineServiceDown", "ShipperUnreachable"} <= names
    assert all(r["health"] == "ok" for g in rules for r in g["rules"]), "an alert rule fails to evaluate"


# TC-102 Grafana -------------------------------------------------------------------------------------
def test_tc102_grafana_dashboard_provisioned_and_every_panel_has_data(lab_ch):
    import gen_dashboard
    assert wait_for(lambda: httpx.get(lab.GRAFANA_URL + "/api/health", timeout=5).status_code == 200, 60)
    auth = ("admin", "ChangeMe-Grafana-2026")
    ds = httpx.get(lab.GRAFANA_URL + "/api/datasources/uid/nids-prom", auth=auth, timeout=10)
    assert ds.status_code == 200 and ds.json()["url"] == "http://prometheus:9090"
    health = httpx.get(lab.GRAFANA_URL + "/api/datasources/uid/nids-prom/health", auth=auth, timeout=10).json()
    assert health["status"] == "OK", health
    dash = httpx.get(lab.GRAFANA_URL + "/api/dashboards/uid/nids-overview", timeout=10)   # anonymous viewer
    assert dash.status_code == 200 and dash.json()["dashboard"]["title"] == "NIDS overview"
    assert httpx.post(lab.GRAFANA_URL + "/api/dashboards/db", json={"dashboard": {"title": "x"}},
                      timeout=10).status_code in (401, 403), "anonymous users must be read-only"
    empty = [e for e in gen_dashboard.exprs(dash.json()["dashboard"]) if not prom(e)]
    assert not empty, f"panels without data: {empty}"


# TC-103 UI ------------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def browser(lab_ch):
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    b = p.chromium.launch(channel="msedge", headless=True)
    yield b
    b.close()
    p.stop()


def test_tc103_ui_sensors_page_shows_fleet_and_offline_state(browser, admin):
    _, name, pw = client_for(admin, "viewer")
    page = browser.new_context(viewport={"width": 1400, "height": 1000}).new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(lab.UI_URL)
    page.fill("#u", name)
    page.fill("#p", pw)
    page.click("button[type=submit]")
    page.wait_for_selector("[data-testid=alert-table]")
    page.get_by_role("tab", name="Sensors").click()
    page.wait_for_selector(f"[data-testid=sensor-row][data-sensor-id={S2}]")
    assert "2 of 2 online" in page.inner_text("[data-testid=sensors-summary]")
    row2 = page.locator(f"[data-testid=sensor-row][data-sensor-id={S2}]")
    assert "online" in row2.locator("[data-testid=sensor-status]").inner_text()
    assert "in sync" in row2.locator("[data-testid=sensor-rules]").inner_text()
    lab.sh(["docker", "network", "disconnect", NET, SITE2_UPLINKS[1]], check=False)     # agent only
    try:
        assert wait_for(lambda: "offline" in row2.locator("[data-testid=sensor-status]").inner_text(), 40)
        assert "1 of 2 online" in page.inner_text("[data-testid=sensors-summary]")
        page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-sensors-offline.png"))
    finally:
        reconnect(SITE2_UPLINKS[1])
    assert wait_for(lambda: "online" in row2.locator("[data-testid=sensor-status]").inner_text()
                    and "offline" not in row2.locator("[data-testid=sensor-status]").inner_text(), 40)
    assert not errors, errors
