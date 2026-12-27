"""v0.1 integration tests: TC-05 .. TC-12 (Suricata in Docker over generated PCAPs)."""
import json

import pytest

SCENARIO_TC = {
    "benign": "TC-05", "portscan": "TC-06", "ssh_bruteforce": "TC-07", "sqli": "TC-08",
    "icmp_flood": "TC-09", "dns_tunnel": "TC-10", "path_traversal": "TC-11",
}


def test_tc12_sensor_pipeline_runs(sensor_results, scenarios):
    proc = sensor_results["proc"]
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "rules OK" in proc.stdout
    assert set(sensor_results["alerts"]) >= set(scenarios), "missing output folder for a PCAP"


@pytest.mark.parametrize("scenario", list(SCENARIO_TC), ids=lambda s: f"{SCENARIO_TC[s]}-{s}")
def test_scenario_detects_exactly_expected_sids(scenario, sensor_results, scenarios):
    got = {a.sid for a in sensor_results["alerts"].get(scenario, [])}
    expected = set(scenarios[scenario]["expected_sids"])
    assert got == expected, f"{scenario}: expected {sorted(expected)}, got {sorted(got)}"


def test_tc12_every_alert_has_required_fields(sensor_results):
    for name, alerts in sensor_results["alerts"].items():
        for a in alerts:
            assert a.timestamp and a.src_ip and a.dest_ip and a.msg.startswith("NIDS LOCAL"), (name, a)


def test_tc12_summary_report(sensor_results, root):
    summary = {n: sorted({a.sid for a in al}) for n, al in sensor_results["alerts"].items()}
    (root / "data" / "output" / "summary.json").write_text(json.dumps(summary, indent=2))
