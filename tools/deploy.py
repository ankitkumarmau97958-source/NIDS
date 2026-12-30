"""Run the NIDS as a long-lived deployment on this machine (lab + home sensor), keeping its data.

    python tools/deploy.py start       start or resume everything, wait until healthy (data is kept)
    python tools/deploy.py stop        stop all containers (data is kept)
    python tools/deploy.py status      containers, home-sensor throughput, recent home alerts
    python tools/deploy.py autostart   start the NIDS and the home capture when you sign in to Windows
    python tools/deploy.py noautostart remove that again
    python tools/deploy.py learn-status  how much the ML learn mode has recorded so far
    python tools/deploy.py learn-finish  retrain both ML models on it and switch ML alerts back on

Settings live in deploy.env (not in git; the lab and the release gate never read it). A new deployment
starts in ML learn mode for sensor-home: the ML and anomaly models record that sensor's would-be alerts
as benign training rows instead of alerting (nids_core/learnmode.py), until `learn-finish`.

Unlike `tools/lab.py up`, nothing here deletes data. The home sensor needs the Windows capture
(tools/home_capture.ps1, Npcap from the Wireshark installer); `start` launches it when available.
"""
import json
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lab  # noqa: E402

ROOT = lab.ROOT
ENV_FILE = ROOT / "deploy.env"
LEARN_DIR = ROOT / "data" / "learn"
FEEDBACK = ROOT / "data" / "datasets" / "feedback"
LOCAL_ANOMALY = ROOT / "models-local" / "host-anomaly"
LEARN_FILES = {"flow-xgb": ("mlscore", "/var/lib/nids/mlscore/learn-flow-xgb.jsonl"),
               "host-anomaly": ("anomaly", "/var/lib/nids/anomaly/learn-host-anomaly.jsonl")}
DEFAULT_ENV = {"NIDS_ML_LEARN_SENSORS": "sensor-home"}
HOME_PCAPS = ROOT / "data" / "home-pcaps"
CAPTURE = ROOT / "tools" / "home_capture.ps1"
STARTUP = Path(os.environ.get("APPDATA", "")) / "Microsoft/Windows/Start Menu/Programs/Startup" / "NIDS.cmd"


def read_env() -> dict:
    if not ENV_FILE.exists():
        return {}
    out = {}
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def write_env(env: dict) -> None:
    ENV_FILE.write_text("# NIDS deployment settings (tools/deploy.py); not used by the lab or the release gate\n"
                        + "".join(f"{k}={v}\n" for k, v in sorted(env.items())), encoding="utf-8", newline="\n")


def setup() -> None:
    """Point every compose call at the deployment: home profile and deploy.env (created on first use)."""
    if not ENV_FILE.exists():
        write_env({**DEFAULT_ENV, "NIDS_LEARN_STARTED": time.strftime("%Y-%m-%d")})
        print(f"[deploy] created {ENV_FILE.name}: ML learn mode ON for sensor-home")
    if "--env-file" not in lab.COMPOSE:
        lab.COMPOSE.extend(["--profile", "home", "--env-file", str(ENV_FILE)])


def wait_docker(timeout: float = 600) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if lab.sh(["docker", "info"], check=False, timeout=30).returncode == 0:
                return
        except subprocess.TimeoutExpired:      # engine still booting
            pass
        print("[deploy] waiting for Docker Desktop...", flush=True)
        time.sleep(5)
    sys.exit("Docker is not running. Start Docker Desktop and try again.")


def dumpcap() -> str | None:
    for p in (os.environ.get("ProgramFiles", r"C:\Program Files") + r"\Wireshark\dumpcap.exe",
              os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)") + r"\Wireshark\dumpcap.exe"):
        if os.path.exists(p):
            return p
    return shutil.which("dumpcap")


def capture_running() -> bool:
    if os.name != "nt":
        return False
    out = lab.sh(["powershell", "-NoProfile", "-Command",
                  "Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | "
                  "Where-Object { $_.CommandLine -like '*home_capture.ps1*' -and $_.ProcessId -ne $PID } | Measure-Object | "
                  "Select-Object -ExpandProperty Count"], check=False).stdout.strip()
    return out not in ("", "0")


def start_capture() -> None:
    if os.name != "nt":
        print("[deploy] home capture: Windows only (on Linux, point a sensor at the interface instead)")
        return
    if not dumpcap():
        print("[deploy] home capture NOT started: install Wireshark (with Npcap) first, see docs/DEPLOY.md")
        return
    if capture_running():
        print("[deploy] home capture already running")
        return
    subprocess.Popen(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden",
                      "-File", str(CAPTURE)], cwd=ROOT, close_fds=True, stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     creationflags=0x08000000 | 0x00000200)  # no window, own process group
    print("[deploy] home capture started (log: data/home-pcaps/capture.log)")


def stop_capture() -> None:
    if os.name == "nt":
        lab.sh(["powershell", "-NoProfile", "-Command",
                "Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | "
                "Where-Object { $_.CommandLine -like '*home_capture.ps1*' -and $_.ProcessId -ne $PID } | "
                "ForEach-Object { Stop-Process -Id $_.ProcessId -Force }; "
                "Get-Process dumpcap -ErrorAction SilentlyContinue | "
                "Where-Object { $_.Path -like '*Wireshark*' } | Stop-Process -Force"], check=False)


def start() -> None:
    wait_docker()
    for d in ("incoming", "suricata", "zeek"):
        (HOME_PCAPS / d).mkdir(parents=True, exist_ok=True)
    print("[deploy] starting the NIDS (keeps existing data; first start takes 10-15 min)", flush=True)
    lab.up(fresh=False, timeout=1500)
    start_capture()
    print(lab.status())
    print("[deploy] ready: console http://127.0.0.1:18080")


def stop() -> None:
    stop_capture()
    lab.compose("stop", timeout=600, check=False)
    print("[deploy] stopped (data kept). Start again with: python tools/deploy.py start")


def status() -> None:
    print(lab.status())
    print(f"[deploy] home capture running: {capture_running()}")
    for d in ("incoming", "suricata", "zeek"):
        p = HOME_PCAPS / d
        n = len(list(p.glob("*.pcap"))) if p.exists() else 0
        print(f"[deploy] waiting files in {d}: {n}")
    try:
        ch = lab.ClickHouse()
        rows = ch.scalar("SELECT count() FROM nids.zeek WHERE sensor_id = 'sensor-home' AND ts > now() - INTERVAL 1 HOUR")
        alerts = ch.scalar("SELECT count() FROM nids.alerts WHERE sensor_id = 'sensor-home' AND ts > now() - INTERVAL 24 HOUR")
        print(f"[deploy] home sensor: {rows} Zeek records in the last hour, {alerts} alerts in 24 h")
    except Exception as ex:  # noqa: BLE001
        print(f"[deploy] ClickHouse not reachable: {ex}")


def merge_learn_rows(learn: Path, feedback: Path, cap: int = 5000, seed: int = 7) -> int:
    """Append distinct learn-mode rows (benign, label 0) to a model's feedback training file; at most cap."""
    if not learn.exists():
        return 0
    seen, uniq = set(), []
    for line in learn.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        key = tuple(round(float(v), 4) for v in r["input"])
        if key in seen:
            continue
        seen.add(key)
        uniq.append({"model": r.get("model", ""), "label": 0, "verdict": "learn_mode", "sid": 0,
                     "input": [float(v) for v in r["input"]]})
    if len(uniq) > cap:
        uniq = random.Random(seed).sample(uniq, cap)
    feedback.parent.mkdir(parents=True, exist_ok=True)
    with feedback.open("a", encoding="utf-8", newline="\n") as f:
        f.write("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in uniq))
    return len(uniq)


# a retrained anomaly model is used only if it still catches the evaluation attacks (tools/train_anomaly_model.py)
ANOMALY_GATE = {"test.attack_recall": -0.02, "test.attacking_hosts_detected": 0, "test.benign_fpr": +0.005}


def anomaly_metrics(model_dir: Path) -> dict:
    m = json.loads((model_dir / "metadata.json").read_text(encoding="utf-8")).get("metrics", {})
    return {k: float(m.get(k.split(".")[0], {}).get(k.split(".")[1], 0)) for k in ANOMALY_GATE}


def anomaly_gate(base: dict, cand: dict) -> tuple[bool, dict]:
    rows, ok = {}, True
    for k, slack in ANOMALY_GATE.items():
        good = cand[k] <= base[k] + slack if k.endswith("fpr") else cand[k] >= base[k] + slack
        rows[k] = {"deployed": base[k], "candidate": cand[k], "ok": good}
        ok &= good
    return ok, rows


def train_anomaly_gated(env: dict) -> bool:
    """Train with all home rows, then 1/2, 1/4, 1/8; keep the first candidate that passes the gate."""
    feedback = FEEDBACK / "host-anomaly.jsonl"
    analyst = feedback.read_text(encoding="utf-8") if feedback.exists() else ""
    learn = LEARN_DIR / "host-anomaly.jsonl"
    deployed = LOCAL_ANOMALY if env.get("NIDS_ANOMALY_MODEL_DIR", "").startswith("/srv/models-local") \
        else ROOT / "models" / "host-anomaly"
    base = anomaly_metrics(deployed)
    total = len({line for line in learn.read_text(encoding="utf-8").splitlines() if line.strip()})
    cand_dir = LOCAL_ANOMALY.with_name("host-anomaly.candidate")
    try:
        for cap in sorted({max(10, total // d) for d in (1, 2, 4, 8)}, reverse=True):
            feedback.write_text(analyst, encoding="utf-8", newline="\n")
            n = merge_learn_rows(learn, feedback, cap=cap)
            shutil.rmtree(cand_dir, ignore_errors=True)
            if not run_py("tools/train_anomaly_model.py", env={"NIDS_ANOMALY_OUT": str(cand_dir)}):
                continue
            ok, rows = anomaly_gate(base, anomaly_metrics(cand_dir))
            print(f"[deploy] anomaly model with {n} home rows: {'PASS' if ok else 'fail'} {json.dumps(rows)}")
            if ok:
                shutil.rmtree(LOCAL_ANOMALY, ignore_errors=True)
                cand_dir.rename(LOCAL_ANOMALY)
                env["NIDS_ANOMALY_MODEL_DIR"] = "/srv/models-local/host-anomaly"
                env.pop("NIDS_ANOMALY_LEARN_SENSORS", None)
                return True
        env["NIDS_ANOMALY_LEARN_SENSORS"] = "sensor-home"
        return False
    finally:
        shutil.rmtree(cand_dir, ignore_errors=True)
        feedback.write_text(analyst, encoding="utf-8", newline="\n")


def learn_status() -> None:
    env = read_env()
    sensors = env.get("NIDS_ML_LEARN_SENSORS", "")
    if env.get("NIDS_ANOMALY_LEARN_SENSORS") and not sensors:
        print(f"[deploy] anomaly model still learning for {env['NIDS_ANOMALY_LEARN_SENSORS']} "
              "(its retraining did not pass the attack-detection gate)")
    print(f"[deploy] learn mode: {'ON for ' + sensors if sensors else 'OFF'} (started {env.get('NIDS_LEARN_STARTED', '?')})")
    for label, get in (("flow classifier", lab.mlscore_stats), ("host anomaly", lab.anomaly_stats)):
        s = get()
        print(f"[deploy] {label}: {s.get('learn_recorded', 0)} would-be alerts recorded since its last restart, "
              f"{s.get('learn_dropped', 0)} dropped (file full)")
    for model, (svc, path) in LEARN_FILES.items():
        r = lab.compose("exec", "-T", svc, "sh", "-c", f"wc -l < {path} 2>/dev/null || echo 0", check=False)
        print(f"[deploy] {model}: {r.stdout.strip() or 0} rows in total")
    print("[deploy] when the home network has been used normally for a few days: python tools/deploy.py learn-finish")


def run_py(*args, env=None) -> bool:
    print(f"[deploy] $ python {' '.join(args)}", flush=True)
    r = subprocess.run([sys.executable, *args], cwd=ROOT, env={**os.environ, **(env or {})})
    return r.returncode == 0


def learn_finish() -> None:
    import build_training_set
    LEARN_DIR.mkdir(parents=True, exist_ok=True)
    got = {}
    for model, (svc, path) in LEARN_FILES.items():
        dst = LEARN_DIR / f"{model}.jsonl"
        dst.unlink(missing_ok=True)
        lab.compose("cp", f"{svc}:{path}", str(dst), check=False)
        got[model] = sum(1 for _ in dst.open(encoding="utf-8")) if dst.exists() else 0
        print(f"[deploy] {model}: {got[model]} learn-mode rows")
    if not any(got.values()):
        sys.exit("[deploy] nothing recorded yet: let the home sensor run for a while first")
    report = build_training_set.build(lab.ClickHouse())      # the analysts' labels first (rewrites the files)
    print(f"[deploy] analyst labels: {report['models']}")
    added = {m: merge_learn_rows(LEARN_DIR / f"{m}.jsonl", FEEDBACK / f"{m}.jsonl") for m in LEARN_FILES}
    print(f"[deploy] added as benign training rows: {added}")

    env = read_env()
    results = {}
    if added["flow-xgb"]:       # registry flow: champion only if it is at least as good on the evaluation sets
        results["flow-xgb"] = run_py("tools/retrain.py", "--no-labels", "--promote")
    if added["host-anomaly"]:   # trained into models-local/ (your traffic stays out of the repository)
        results["host-anomaly"] = train_anomaly_gated(env)
    env["NIDS_ML_LEARN_SENSORS"] = ""
    env["NIDS_LEARN_FINISHED"] = time.strftime("%Y-%m-%d")
    write_env(env)
    for model, (svc, path) in LEARN_FILES.items():
        if model == "host-anomaly" and env.get("NIDS_ANOMALY_LEARN_SENSORS"):
            continue                                   # still learning: keep its rows
        lab.compose("exec", "-T", svc, "rm", "-f", path, check=False)
    lab.compose("up", "-d", "mlscore", "anomaly", timeout=600)
    print(f"[deploy] retrained: {results}")
    if env.get("NIDS_ANOMALY_LEARN_SENSORS"):
        print("[deploy] flow classifier alerts are on again for sensor-home; the anomaly model could not learn your "
              "traffic without losing attack detection, so it stays in learn mode (shipped model kept)")
    else:
        print("[deploy] learn mode OFF: ML and anomaly alerts are on again for sensor-home")
    print("[deploy] (flow model: see the console Models page; if it was not promoted, the old champion stays)")


def autostart(on: bool) -> None:
    if os.name != "nt":
        sys.exit("autostart is for Windows; on Linux use a systemd unit that runs `deploy.py start`.")
    if on:
        py = ROOT / ".venv" / "Scripts" / "python.exe"
        log = ROOT / "data" / "home-pcaps" / "autostart.log"
        STARTUP.write_text("@echo off\r\n"
                           f'cd /d "{ROOT}"\r\n'
                           f'start "NIDS" /min cmd /c ""{py}" tools\\deploy.py start > "{log}" 2>&1"\r\n',
                           encoding="ascii")
        print(f"[deploy] autostart installed: {STARTUP}")
        print("[deploy] also enable Docker Desktop > Settings > General > 'Start Docker Desktop when you sign in'")
    else:
        STARTUP.unlink(missing_ok=True)
        print("[deploy] autostart removed")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    setup()
    {"start": start, "stop": stop, "status": status, "learn-status": learn_status, "learn-finish": learn_finish,
     "autostart": lambda: autostart(True), "noautostart": lambda: autostart(False)}.get(
        cmd, lambda: sys.exit(__doc__))()
