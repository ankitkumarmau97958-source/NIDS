"""v3.5 integration tests: optional inline IPS (Suricata on NFQUEUE) that fails open (TC-202 .. TC-205).

Gate (TC-202): "Traffic passes when engine stops". With the engine running, the gateway forwards benign requests
and drops an exploit. With the engine stopped or crashed, traffic keeps flowing (uninspected) with at most a
blip, and the guard reports the bypass. With the engine back, inspection resumes by itself.
"""
import contextlib
import time

import httpx
import pytest

import lab

WEB = "172.31.0.10"
BENIGN = f"http://{WEB}/"
EXPLOIT = f"http://{WEB}/index.html?q=NIDS-IPS-BLOCK"


def wait_for(fn, timeout, every=0.5):
    deadline = time.time() + timeout
    while time.time() < deadline:
        v = fn()
        if v:
            return v
        time.sleep(every)
    return fn()


def http(url, timeout=3) -> str:
    r = lab.exec_in("attacker3", f"curl -s -o /dev/null -w '%{{http_code}}' --max-time {timeout} '{url}'", timeout=60)
    return r.stdout.strip() or "000"


def guard() -> dict:
    return lab.ipsguard_stats()


def inspecting(timeout=90) -> bool:
    return bool(wait_for(lambda: guard().get("inline") == 1 and http(BENIGN) == "200", timeout, every=1))


def loop(seconds: float, name: str):
    """Start a request loop in attacker3 (one request every 0.25 s, 1 s timeout); returns a reader."""
    n = int(seconds / 0.25)
    lab.exec_in("attacker3", f"rm -f /tmp/{name}; (for i in $(seq 1 {n}); do "
                f"echo \"$(date +%s.%N) $(curl -s -o /dev/null -w '%{{http_code}}' --max-time 1 {BENIGN})\" >> /tmp/{name}; "
                f"sleep 0.25; done) >/dev/null 2>&1 &")

    def read():
        out = lab.exec_in("attacker3", f"cat /tmp/{name}").stdout.split("\n")
        return [(float(t), c) for t, c in (line.split() for line in out if line.strip())]
    return read


@pytest.fixture(scope="module")
def ips(lab_ch):
    assert inspecting(), (guard(), lab.compose("logs", "--tail", "30", "ips-engine", "ips-guard", check=False).stdout)
    yield
    lab.compose("start", "ips-engine", timeout=120)                     # leave it inspecting for later tests
    with contextlib.suppress(Exception):
        lab.exec_in("ips-engine", "true")
    inspecting()


# TC-202 (release gate) traffic passes when the engine stops ------------------------------------------------------
def test_tc202_gate_traffic_passes_when_engine_stops(ips):
    # inspecting: benign passes, the exploit is dropped inline
    assert http(BENIGN) == "200"
    assert http(EXPLOIT, timeout=4) == "000", "exploit not blocked while the engine runs"
    assert http(BENIGN) == "200"
    g0 = guard()
    # stop the engine in the middle of steady traffic
    read = loop(24, "stop.log")
    time.sleep(4)
    t_stop = time.time()
    lab.compose("stop", "-t", "5", "ips-engine", timeout=120)
    time.sleep(12)
    # down: traffic flows, uninspected - including the request it used to drop
    assert http(BENIGN) == "200"
    assert http(EXPLOIT) == "200", "engine down but traffic not passing (fail-open did not happen)"
    g1 = guard()
    assert g1["inline"] == 0 and g1["mode"] == "open" and g1["engine_up"] == 0
    assert g1["bypass_events"] == g0["bypass_events"] + 1
    time.sleep(10)
    rows = read()
    assert len(rows) >= 60, rows[-5:]
    after = [c for t, c in rows if t > t_stop + 3]                      # once the stop has happened
    assert after and all(c == "200" for c in after), after
    lost = [t for t, c in rows if c != "200"]
    assert len(lost) <= 4, f"{len(lost)} requests failed around the stop: {lost}"
    # back: inspection resumes by itself and blocks again
    lab.compose("start", "ips-engine", timeout=120)
    assert inspecting(), guard()
    assert http(EXPLOIT, timeout=4) == "000" and http(BENIGN) == "200"
    print(f"\n{len(lost)} of {len(rows)} requests lost around the stop")


# TC-203 a crashed engine (SIGKILL) and a hung one (SIGSTOP) also fail open ----------------------------------------
def test_tc203_crashed_and_hung_engine_fail_open(ips):
    lab.compose("kill", "-s", "KILL", "ips-engine", timeout=60)
    assert wait_for(lambda: http(BENIGN, 1) == "200" and http(EXPLOIT, 1) == "200", 10), "crash: traffic blocked"
    lab.compose("start", "ips-engine", timeout=120)
    assert inspecting(), guard()
    # hung: the process still holds the queue, so only the guard can let traffic through
    lab.compose("kill", "-s", "STOP", "ips-engine", timeout=60)
    try:
        t0 = time.time()
        ok = wait_for(lambda: http(BENIGN, 1) == "200" and guard().get("inline") == 0, 15)
        took = time.time() - t0
        assert ok, ("hung engine: traffic not passing", guard())
        assert took < 10, f"bypass took {took:.1f} s"
        assert http(EXPLOIT, 2) == "200"
    finally:
        lab.compose("kill", "-s", "CONT", "ips-engine", timeout=60)
    assert inspecting(), guard()
    assert http(EXPLOIT, timeout=4) == "000"


# TC-204 inline drops reach the platform as blocked alerts --------------------------------------------------------
def test_tc204_blocked_alerts_reach_the_platform(ips):
    marker = f"NIDS-IPS-BLOCK-{int(time.time())}"
    assert http(f"http://{WEB}/{marker}", timeout=3) == "000"
    with contextlib.closing(httpx.Client(base_url=lab.API_URL, timeout=30)) as c:
        tok = c.post("/api/v1/auth/login", json={"username": lab.ADMIN_USER, "password": lab.ADMIN_PASSWORD}).json()
        c.headers["Authorization"] = f"Bearer {tok['access_token']}"

        def found():
            items = c.get("/api/v1/alerts", params={"sid": 1100001, "sensor_id": "sensor-ips-01", "limit": 50}).json()["items"]
            return [a for a in items if a["src_ip"] == "172.30.0.66" and a["dest_ip"] == WEB]
        got = wait_for(found, 60, every=2)
        assert got, "no alert from the inline sensor"
        assert got[0]["action"] == "blocked" and got[0]["sensor_id"] == "sensor-ips-01"


# TC-205 monitoring: the bypass is visible and alerted -------------------------------------------------------------
def test_tc205_bypass_is_monitored(ips):
    m = httpx.get(f"{lab.IPSGUARD_URL}/metrics", timeout=5).text
    assert "nids_ipsguard_inline 1" in m and "nids_ipsguard_engine_up 1" in m
    st = guard()
    assert st["seconds_degraded"] > 0 and st["transitions"] >= 4 and st["failure_mode"] == "open"
    def target():
        r = httpx.get(f"{lab.PROM_URL}/api/v1/targets", timeout=10).json()
        return {t["labels"]["job"]: t["health"] for t in r["data"]["activeTargets"]}.get("ipsguard") == "up"
    assert wait_for(target, 60, every=3), "Prometheus does not scrape the IPS guard"
    rules = httpx.get(f"{lab.PROM_URL}/api/v1/rules", timeout=10).json()
    assert "InlineIPSBypassed" in {r["name"] for g in rules["data"]["groups"] for r in g["rules"]}
