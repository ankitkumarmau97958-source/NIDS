import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))


@pytest.fixture(scope="session")
def root() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def scenarios() -> dict:
    return json.loads((ROOT / "tests" / "scenarios.json").read_text())


@pytest.fixture(scope="session")
def pcaps(tmp_path_factory) -> dict:
    """Generate all scenario PCAPs into data/pcaps (also used by the Docker sensor)."""
    import gen_pcaps
    return gen_pcaps.generate(ROOT / "data" / "pcaps")


@pytest.fixture(scope="session")
def lab_ch():
    """Start the live lab once per test session (fresh state); tear down at the end
    unless NIDS_KEEP_LAB=1."""
    import os

    import lab
    import run_sensor
    if not run_sensor.docker_available():
        pytest.skip("Docker daemon not available - start Docker Desktop")
    # NIDS_REUSE_LAB=1: attach to an already running lab (fast iteration). The release gate
    # always starts fresh.
    client = lab.up(fresh=os.environ.get("NIDS_REUSE_LAB") != "1")
    yield client
    if os.environ.get("NIDS_KEEP_LAB") != "1":
        lab.down()


@pytest.fixture(scope="session")
def sensor_results(pcaps):
    """Run Suricata in Docker over all PCAPs once per session."""
    import run_sensor
    if not run_sensor.docker_available():
        pytest.skip("Docker daemon not available - start Docker Desktop")
    res = run_sensor.run_sensor()
    return {"proc": res, "alerts": run_sensor.collect()}
