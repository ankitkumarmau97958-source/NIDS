"""Control the v0.5 live lab stack (docker compose profile "live").

    python tools/lab.py up      # start (fresh logs) and wait until ready
    python tools/lab.py status
    python tools/lab.py down
"""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nids_core.clickhouse import ClickHouse  # noqa: E402
from nids_core.migrate import migrate  # noqa: E402

API_URL = "http://127.0.0.1:18000"
ADMIN_USER, ADMIN_PASSWORD = "admin", "ChangeMe-Admin-2026"  # dev defaults from docker-compose.yml

PROJECT = "nids"
COMPOSE = ["docker", "compose", "-p", PROJECT, "--profile", "live"]
# state wiped by a fresh start (ET rules and ClickHouse data volume are kept; tables truncated)
LOG_VOLUMES = [f"{PROJECT}_ips-logs", f"{PROJECT}_vector-ips-data", f"{PROJECT}_responder-state", f"{PROJECT}_suricata-logs", f"{PROJECT}_zeek-logs", f"{PROJECT}_vector-data",
               f"{PROJECT}_pg-data", f"{PROJECT}_custom-rules", f"{PROJECT}_redpanda-data",
               # bus offsets and stored rows must be reset together (exactly-once watermarks)
               f"{PROJECT}_clickhouse-data", f"{PROJECT}_clickhouse-cold",
               # v1.5 second site + fleet state (sensor2-rules is kept, like the ET Open cache)
               f"{PROJECT}_sensor2-logs", f"{PROJECT}_sensor2-custom", f"{PROJECT}_vector2-data",
               f"{PROJECT}_prometheus-data",
               # v2.5 model registry and drift reference: a fresh lab bootstraps version 1 again
               f"{PROJECT}_mlflow-data", f"{PROJECT}_mlscore-state",
               # v3.2 packet rings
               f"{PROJECT}_pcap-1", f"{PROJECT}_pcap-2"]
KAFKA = "127.0.0.1:19092"
REGISTRY_URL = "http://127.0.0.1:18081"
INGESTOR_URL = "http://127.0.0.1:18001"
ENRICHER_URL = "http://127.0.0.1:18002"
TI_URL = "http://127.0.0.1:18003"
ALERTER_URL = "http://127.0.0.1:18004"
FLEET_URL = "http://127.0.0.1:18005"
BEHAVIOR_URL = "http://127.0.0.1:18006"
MLSCORE_URL = "http://127.0.0.1:18007"
ANOMALY_URL = "http://127.0.0.1:18008"
LABELER_URL = "http://127.0.0.1:18009"
CORRELATOR_URL = "http://127.0.0.1:18010"
PCAPD_URL = "http://127.0.0.1:18011"
RESPONDER_URL = "http://127.0.0.1:18012"     # v3.3
REPORTER_URL = "http://127.0.0.1:18013"      # v3.4
IPSGUARD_URL = "http://127.0.0.1:18014"      # v3.5
RETRO_URL = "http://127.0.0.1:18015"         # v4.4
MLFLOW_URL = "http://127.0.0.1:15000"
FLEET_GRPC = "127.0.0.1:15051"
VAULT_URL = "http://127.0.0.1:18200"                    # v4.3 (dev mode: lab only)
KEYCLOAK_URL = "http://localhost:18180"                 # v4.3 SSO; must match the issuer in tokens
VAULT_TOKEN = "dev-only-vault-root-token"


def vault(method: str, path: str, body: dict | None = None) -> dict:
    import json as _json
    import urllib.request
    req = urllib.request.Request(f"{VAULT_URL}/v1/{path}", method=method,
                                 data=_json.dumps(body).encode() if body is not None else None,
                                 headers={"X-Vault-Token": VAULT_TOKEN, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        raw = r.read()
        return _json.loads(raw) if raw else {}


def issue_cert(cn: str, role: str = "sensor") -> dict:
    """A client certificate from the lab CA (Vault PKI), as a provisioning system would hand a new sensor."""
    return vault("POST", f"pki/issue/{role}", {"common_name": cn, "ttl": "1h"})["data"]


def fleet_channel(cn: str, cert: dict | None = None):
    """mTLS channel to the fleet manager acting as sensor `cn` (v4.3)."""
    import grpc
    c = cert or issue_cert(cn)
    creds = grpc.ssl_channel_credentials(root_certificates=c["issuing_ca"].encode(),
                                         private_key=c["private_key"].encode(),
                                         certificate_chain=c["certificate"].encode())
    return grpc.secure_channel(FLEET_GRPC, creds, options=[("grpc.ssl_target_name_override", "fleet")])
FLEET_TOKEN = "dev-only-fleet-enrollment-token-0123"           # dev default from docker-compose.yml
PROM_URL = "http://127.0.0.1:19090"
GRAFANA_URL = "http://127.0.0.1:13000"
SENSORS = ("sensor-lab-01", "sensor-lab-02")
UI_URL = "http://127.0.0.1:18080"
SINK_URL = "http://127.0.0.1:18025"


def build_ui() -> None:
    """Build the React bundle (web-ui/dist) that the web-ui image serves."""
    ui = ROOT / "web-ui"
    npm = "npm.cmd" if sys.platform == "win32" else "npm"
    if not (ui / "node_modules").exists():
        sh([npm, "ci" if (ui / "package-lock.json").exists() else "install"], timeout=900, cwd=ui)
    sh([npm, "run", "build"], timeout=600, cwd=ui)
TARGET_IP, ATTACKER_IP, CLIENT_IP = "172.28.0.10", "172.28.0.66", "172.28.0.25"
TARGET2_IP, ATTACKER2_IP = "172.29.0.10", "172.29.0.66"          # v1.5 branch site (sensor-lab-02)


def sh(args, check=True, timeout=None, cwd=None) -> subprocess.CompletedProcess:
    res = subprocess.run(args, cwd=cwd or ROOT, capture_output=True, text=True, encoding="utf-8",
                         errors="replace", timeout=timeout)
    if check and res.returncode != 0:
        raise RuntimeError(f"{' '.join(args)} failed ({res.returncode}):\n{res.stdout}\n{res.stderr}")
    return res


def compose(*args, check=True, timeout=None):
    return sh([*COMPOSE, *args], check=check, timeout=timeout)


def exec_in(service: str, cmd: str, check=False, timeout=120) -> subprocess.CompletedProcess:
    return compose("exec", "-T", service, "sh", "-c", cmd, check=check, timeout=timeout)


def sensor_log() -> str:
    return exec_in("sensor-live", "cat /var/log/suricata/suricata.log 2>/dev/null").stdout


def ruleset_stats() -> dict:
    """Ask the running Suricata engine (unix socket) how many rules it has loaded."""
    import json
    out = exec_in("sensor-live", "suricatasc -c ruleset-stats /var/run/suricata/suricata-command.socket 2>/dev/null",
                  timeout=60).stdout.strip().splitlines()
    try:
        return json.loads(out[-1])["message"][0]
    except (IndexError, ValueError, KeyError, TypeError):
        return {}


def suricata_ready() -> bool:
    return int(ruleset_stats().get("rules_loaded", 0)) > 0


def down(remove_logs: bool = False) -> None:
    compose("down", "--remove-orphans", check=False, timeout=300)
    if remove_logs:
        for v in LOG_VOLUMES:
            sh(["docker", "volume", "rm", "-f", v], check=False)


def up(fresh: bool = True, timeout: float = 900) -> ClickHouse:
    """Start the stack. fresh=True clears sensor/zeek/vector state and truncates tables."""
    if fresh:
        down(remove_logs=True)
    build_ui()
    import os
    skip = {x for x in os.environ.get("NIDS_LAB_SKIP", "").split(",") if x}   # dev iteration only, never the gate
    services = [x for x in compose("config", "--services").stdout.split() if x not in skip | {"sensor"}] if skip else []
    try:
        compose("up", "-d", "--build", *services, timeout=1800)
    except RuntimeError as ex:      # Docker Desktop sometimes fails one container of a large start: retry once
        print(f"[lab] compose up failed, retrying once:\n{str(ex)[-2000:]}", flush=True)
        time.sleep(15)
        compose("up", "-d", "--build", *services, timeout=1800)
    ch = ClickHouse()
    deadline = time.time() + timeout
    while time.time() < deadline:
        if ch.ping():
            break
        time.sleep(2)
    else:
        raise TimeoutError("ClickHouse not reachable")
    migrate(ch)
    if fresh:
        ch.command("TRUNCATE TABLE IF EXISTS nids.alerts")
        ch.command("TRUNCATE TABLE IF EXISTS nids.zeek")
        ch.command("TRUNCATE TABLE IF EXISTS nids.events")
    while time.time() < deadline:  # first start downloads ET Open: can take minutes
        if suricata_ready():
            break
        time.sleep(3)
    else:
        raise TimeoutError("Suricata did not start:\n" + sensor_log()[-3000:])
    while time.time() < deadline:
        if api_ready():
            break
        time.sleep(2)
    else:
        raise TimeoutError("API not healthy:\n" + compose("logs", "--tail", "40", "api", check=False).stdout)
    while time.time() < deadline:
        if ingestor_stats().get("started"):
            break
        time.sleep(2)
    else:
        raise TimeoutError("ingestor not up:\n" + compose("logs", "--tail", "40", "ingestor", check=False).stdout)
    while time.time() < deadline:
        s = enricher_stats()
        if s.get("contract", "").startswith("events.enriched") and s.get("assets", 0) > 0:
            break
        time.sleep(2)
    else:
        raise TimeoutError("enricher not up:\n" + compose("logs", "--tail", "40", "enricher", check=False).stdout)
    while time.time() < deadline:
        s = ti_stats()
        if s.get("contract", "").startswith("detections") and s.get("iocs", 0) > 0:
            break
        time.sleep(2)
    else:
        raise TimeoutError("TI service not up:\n" + compose("logs", "--tail", "40", "ti", check=False).stdout)
    while time.time() < deadline:
        if mlscore_stats().get("contract", "").startswith("detections"):
            break
        time.sleep(2)
    else:
        raise TimeoutError("ML scorer not up: " + compose("logs", "--tail", "40", "mlscore", check=False).stdout)
    while time.time() < deadline:
        if anomaly_stats().get("contract", "").startswith("detections"):
            break
        time.sleep(2)
    else:
        raise TimeoutError("host-anomaly service not up: " + compose("logs", "--tail", "40", "anomaly", check=False).stdout)
    while time.time() < deadline:
        if behavior_stats().get("contract", "").startswith("detections"):
            break
        time.sleep(2)
    else:
        raise TimeoutError("behaviour engine not up:\n" + compose("logs", "--tail", "40", "behavior", check=False).stdout)
    while time.time() < deadline:
        if alerter_stats().get("contract"):
            break
        time.sleep(2)
    else:
        raise TimeoutError("alerter not up:\n" + compose("logs", "--tail", "40", "alerter", check=False).stdout)
    while time.time() < deadline:
        if correlator_stats().get("contract"):
            break
        time.sleep(2)
    else:
        raise TimeoutError("correlator not up:\n" + compose("logs", "--tail", "40", "correlator", check=False).stdout)
    while time.time() < deadline:   # v3.3
        s = responder_stats()
        if s.get("contract") and s.get("backend_up"):
            break
        time.sleep(2)
    else:
        raise TimeoutError("responder not up:\n" + compose("logs", "--tail", "40", "responder", check=False).stdout)
    while time.time() < deadline:   # v3.4
        if reporter_stats().get("contract"):
            break
        time.sleep(2)
    else:
        raise TimeoutError("reporter not up:\n" + compose("logs", "--tail", "40", "reporter", check=False).stdout)
    while time.time() < deadline:   # v4.4
        if retro_stats().get("contract"):
            break
        time.sleep(2)
    else:
        raise TimeoutError("retro-hunter not up:\n" + compose("logs", "--tail", "40", "retrohunt", check=False).stdout)
    while time.time() < deadline:   # v4.3: the SSO realm is up and configured (MFA required)
        if compose("ps", "-a", "--format", "{{.Service}} {{.State}} {{.ExitCode}}", "kc-init",
                   check=False).stdout.strip().endswith("exited 0"):
            break
        time.sleep(3)
    else:
        raise TimeoutError("keycloak not configured:\n" + compose("logs", "--tail", "40", "keycloak", "kc-init",
                                                                  check=False).stdout)
    while time.time() < deadline:   # v3.5: the inline engine answers and the gateway inspects
        if ipsguard_stats().get("inline") == 1:
            break
        time.sleep(2)
    else:
        raise TimeoutError("inline IPS not inspecting:\n" + compose("logs", "--tail", "40", "ips-engine", "ips-guard",
                                                                     check=False).stdout)
    while time.time() < deadline:   # v1.5: both sensors registered, online and running the desired ruleset
        f = fleet_stats()
        ok = {x["sensor_id"] for x in f.get("sensors", []) if x["online"] and x["rules_in_sync"]
              and (x["stats"] or {}).get("engine_up") and x["interfaces"]}
        if ok >= set(SENSORS):
            break
        time.sleep(2)
    else:
        raise TimeoutError(f"sensors not online in the fleet: {fleet_stats()}\n"
                           + compose("logs", "--tail", "30", "fleet", "sensor-agent", "sensor-2-agent",
                                     check=False).stdout)
    time.sleep(3)  # let zeek + vector settle
    return ch


def _stats(url: str) -> dict:
    import json
    import urllib.request
    try:
        with urllib.request.urlopen(url, timeout=3) as r:
            return json.loads(r.read())
    except (OSError, ValueError):
        return {}


def ingestor_stats() -> dict:
    return _stats(INGESTOR_URL)


def enricher_stats() -> dict:
    return _stats(ENRICHER_URL)


def ti_stats() -> dict:
    return _stats(TI_URL)


def mlscore_stats() -> dict:
    return _stats(MLSCORE_URL)


def anomaly_stats() -> dict:
    return _stats(ANOMALY_URL)


def labeler_stats() -> dict:
    return _stats(LABELER_URL)


def mlscore_drift() -> dict:
    return _stats(MLSCORE_URL + "/drift")


def behavior_stats() -> dict:
    return _stats(BEHAVIOR_URL)


def alerter_stats() -> dict:
    return _stats(ALERTER_URL)


def correlator_stats() -> dict:
    return _stats(CORRELATOR_URL)


def retro_stats() -> dict:
    return _stats(RETRO_URL)


def ipsguard_stats() -> dict:
    return _stats(IPSGUARD_URL)


def reporter_stats() -> dict:
    return _stats(REPORTER_URL)


def responder_stats() -> dict:
    return _stats(RESPONDER_URL)


def wait_correlator_idle(quiet: float = 3.0, timeout: float = 60.0) -> dict:
    """Wait until the correlator has consumed everything (no new findings for `quiet` seconds)."""
    deadline, last, since = time.time() + timeout, None, time.time()
    while time.time() < deadline:
        s = correlator_stats()
        cur = (s.get("findings"), s.get("consumed"))
        if cur != last:
            last, since = cur, time.time()
        elif time.time() - since >= quiet:
            return s
        time.sleep(0.25)
    return correlator_stats()


def fleet_stats() -> dict:
    return _stats(FLEET_URL)


def sensor(sensor_id: str) -> dict:
    return next((x for x in fleet_stats().get("sensors", []) if x["sensor_id"] == sensor_id), {})


def close_groups(client, q: str, src_ip: str | None = None) -> int:
    """Close every open/acknowledged alert group matching q (signature substring, rule uid or IP) so that the
    next occurrence starts a new group and notifies again (v1.4 dedup). client: an authenticated httpx client."""
    r = client.get("/api/v1/alert-groups", params={"q": q, "status": ["open", "acknowledged"], "limit": 500})
    r.raise_for_status()
    n = 0
    for g in r.json()["items"]:
        if src_ip is None or g["src_ip"] == src_ip:
            client.post(f"/api/v1/alert-groups/{g['id']}/status", json={"status": "closed"}).raise_for_status()
            n += 1
    return n


def wait_alerter_idle(quiet: float = 2.0, timeout: float = 30.0) -> dict:
    """Wait until the alerter has consumed everything (no new findings for `quiet` seconds)."""
    deadline, last, since = time.time() + timeout, None, time.time()
    while time.time() < deadline:
        s = alerter_stats()
        cur = (s.get("findings"), s.get("consumed"))
        if cur != last:
            last, since = cur, time.time()
        elif time.time() - since >= quiet:
            return s
        time.sleep(0.25)
    return alerter_stats()


def api_ready() -> bool:
    import json
    import urllib.request
    try:
        with urllib.request.urlopen(API_URL + "/health", timeout=3) as r:
            return json.loads(r.read()).get("status") == "ok"
    except OSError:
        return False


def status() -> str:
    return compose("ps", "--format", "table {{.Service}}\t{{.State}}\t{{.Status}}", check=False).stdout


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "up":
        up()
        print(status())
    elif cmd == "down":
        down()
    else:
        print(status())
