"""Run Zeek offline (Docker, zeek/zeek image) over PCAPs and turn its logs into enriched common events.

    python tools/run_zeek.py data/pcaps/behavior          # prints per-PCAP behaviour findings

Packet timestamps come from the PCAP, so timing-based detectors (beaconing) see the exact cadence.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nids_core.enrich import Enricher, GeoProvider  # noqa: E402
from nids_core.ocsf import normalize  # noqa: E402

ZEEK_IMAGE = os.environ.get("ZEEK_IMAGE", "zeek/zeek:" + os.environ.get("ZEEK_TAG", "lts"))
LOGS = ("conn", "dns", "ssh", "http", "ssl")
HOME_NETS = "172.28.0.0/16,172.29.0.0/16,10.0.0.0/8,192.168.0.0/16,fc00::/7"


def zeek_available() -> bool:
    if not shutil.which("docker"):
        return False
    r = subprocess.run(["docker", "image", "inspect", ZEEK_IMAGE], capture_output=True)
    return r.returncode == 0


def run_zeek(pcap: Path, out_dir: Path) -> dict[str, list[dict]]:
    """zeek -r on one PCAP; returns {log_type: [records]} in file order."""
    out_dir.mkdir(parents=True, exist_ok=True)
    for f in out_dir.glob("*.log"):
        f.unlink()
    shutil.copy(pcap, out_dir / "in.pcap")
    cmd = ["docker", "run", "--rm", "-v", f"{out_dir.resolve()}:/work", "-w", "/work", ZEEK_IMAGE,
           "zeek", "-C", "-r", "/work/in.pcap", "LogAscii::use_json=T"]
    env = {**os.environ, "MSYS_NO_PATHCONV": "1"}
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=600)
    if r.returncode != 0:
        raise RuntimeError(f"zeek failed on {pcap.name}: {r.stderr[-2000:]}")
    (out_dir / "in.pcap").unlink()
    logs = {}
    for lt in LOGS:
        f = out_dir / f"{lt}.log"
        logs[lt] = [json.loads(line) for line in f.read_text(encoding="utf-8").splitlines() if line.startswith("{")] \
            if f.exists() else []
    return logs


def events(logs: dict[str, list[dict]], sensor_id: str = "sensor-offline", enricher: Enricher | None = None) -> list[dict]:
    """Zeek records -> normalised + enriched common events, ordered by event time."""
    enricher = enricher or Enricher(GeoProvider(ROOT / "enrichment" / "geo-lab.json"), HOME_NETS, [])
    out, offset = [], 0
    for lt, recs in logs.items():
        for rec in recs:
            env = {"v": 1, "sensor_id": sensor_id, "type": "zeek", "log_type": lt, "event": rec}
            out.append(enricher.enrich(normalize(env, ("sensor.zeek", 0, offset))))
            offset += 1
    return sorted(out, key=lambda e: e["time"])


if __name__ == "__main__":
    from nids_core.behavior import Engine
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "data" / "pcaps" / "behavior"
    for pcap in sorted(src.glob("*.pcap")):
        evs = events(run_zeek(pcap, ROOT / "data" / "output" / "zeek" / pcap.stem))
        eng = Engine()
        found = [f for ev in evs for f in eng.observe(ev)]
        eng.commit()
        print(f"{pcap.stem:16s} events={len(evs):5d} findings={[(f['behavior']['detector'], f['behavior']['entity']) for f in found]}")
