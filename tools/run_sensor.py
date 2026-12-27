"""Run the Dockerised Suricata sensor over data/pcaps and return per-scenario alerts."""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nids_core.eve import Alert, parse_file  # noqa: E402


def docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def run_sensor() -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "compose", "run", "--rm", "sensor"], cwd=ROOT,
                          capture_output=True, text=True, encoding="utf-8", errors="replace")


def collect(output_dir: Path = ROOT / "data" / "output") -> dict[str, list[Alert]]:
    return {d.name: parse_file(d / "eve.json") for d in sorted(output_dir.iterdir()) if d.is_dir()}


if __name__ == "__main__":
    res = run_sensor()
    print(res.stdout, res.stderr)
    for name, alerts in collect().items():
        print(f"{name:16s} {sorted({a.sid for a in alerts})}")
    sys.exit(res.returncode)
