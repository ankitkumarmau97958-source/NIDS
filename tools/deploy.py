"""Run the NIDS as a long-lived deployment on this machine (lab + home sensor), keeping its data.

    python tools/deploy.py start       start or resume everything, wait until healthy (data is kept)
    python tools/deploy.py stop        stop all containers (data is kept)
    python tools/deploy.py status      containers, home-sensor throughput, recent home alerts
    python tools/deploy.py autostart   start the NIDS and the home capture when you sign in to Windows
    python tools/deploy.py noautostart remove that again

Unlike `tools/lab.py up`, nothing here deletes data. The home sensor needs the Windows capture
(tools/home_capture.ps1, Npcap from the Wireshark installer); `start` launches it when available.
"""
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lab  # noqa: E402

ROOT = lab.ROOT
lab.COMPOSE.extend(["--profile", "home"])
HOME_PCAPS = ROOT / "data" / "home-pcaps"
CAPTURE = ROOT / "tools" / "home_capture.ps1"
STARTUP = Path(os.environ.get("APPDATA", "")) / "Microsoft/Windows/Start Menu/Programs/Startup" / "NIDS.cmd"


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
    {"start": start, "stop": stop, "status": status,
     "autostart": lambda: autostart(True), "noautostart": lambda: autostart(False)}.get(
        cmd, lambda: sys.exit(__doc__))()
