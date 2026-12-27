"""v0.1 unit tests: TC-01 .. TC-04 (no Docker needed)."""
import re

from scapy.layers.inet import IP, TCP
from scapy.utils import rdpcap

from nids_core.eve import parse_lines, sid_set


# TC-01 -------------------------------------------------------------------------------
def test_tc01_project_structure(root):
    required = ["VERSION", "README.md", "docker-compose.yml", "sensor/run_pcaps.sh",
                "rules/local.rules", "tools/gen_pcaps.py", "tools/release_gate.py",
                "nids_core/eve.py", "tests/scenarios.json",
                "docs/NIDS_Architecture_Phases_Versions.pdf",
                # v0.5
                "sensor/live.sh", "sensor/zeek.sh", "pipeline/vector.yaml",
                "storage/clickhouse-init/01_schema.sql", "nids_core/clickhouse.py", "tools/lab.py"]
    missing = [r for r in required if not (root / r).exists()]
    assert not missing, f"missing: {missing}"
    assert re.fullmatch(r"\d+\.\d+\.\d+", (root / "VERSION").read_text().strip())


def test_tc01_shell_script_has_unix_line_endings(root):
    for script in (root / "sensor").glob("*.sh"):
        assert b"\r\n" not in script.read_bytes(), script.name


# TC-02 -------------------------------------------------------------------------------
def test_tc02_all_scenario_pcaps_generated(pcaps, scenarios):
    assert set(pcaps) == set(scenarios), "generator and scenarios.json are out of sync"
    for name, path in pcaps.items():
        pkts = rdpcap(str(path))
        assert len(pkts) > 0, name
        assert all(IP in p for p in pkts), f"{name}: non-IP packet"


def test_tc02_pcaps_are_deterministic(pcaps, tmp_path):
    import gen_pcaps
    again = gen_pcaps.generate(tmp_path)
    for name in pcaps:
        assert pcaps[name].read_bytes() == again[name].read_bytes(), name


def test_tc02_portscan_shape(pcaps):
    syns = [p for p in rdpcap(str(pcaps["portscan"])) if TCP in p and p[TCP].flags == "S"]
    assert len({p[TCP].dport for p in syns}) == 100


# TC-03 -------------------------------------------------------------------------------
RULE_RE = re.compile(r"^(alert|drop|pass|reject)\s+\S+\s+[^(]+\((.*)\)\s*$")


def _rules(root):
    lines = (root / "rules" / "local.rules").read_text().splitlines()
    return [l for l in lines if l.strip() and not l.lstrip().startswith("#")]


def test_tc03_rules_are_well_formed(root):
    rules = _rules(root)
    assert rules
    sids = []
    for r in rules:
        m = RULE_RE.match(r)
        assert m, f"bad rule syntax: {r}"
        opts = m.group(2)
        for key in ("msg:", "classtype:", "sid:", "rev:"):
            assert key in opts, f"{key} missing in: {r}"
        sid = int(re.search(r"sid:(\d+);", opts).group(1))
        assert 1_000_000 <= sid <= 1_999_999, f"sid {sid} outside local range"
        sids.append(sid)
    assert len(sids) == len(set(sids)), "duplicate SIDs"


def test_tc03_every_expected_sid_has_a_rule(root, scenarios):
    defined = {int(s) for s in re.findall(r"sid:(\d+);", "\n".join(_rules(root)))}
    expected = {sid for s in scenarios.values() for sid in s["expected_sids"]}
    assert expected <= defined, f"no rule for {expected - defined}"


# TC-04 -------------------------------------------------------------------------------
SAMPLE_EVE = [
    '{"timestamp":"2026-12-14T10:00:00Z","event_type":"alert","src_ip":"1.2.3.4","dest_ip":"10.0.0.10",'
    '"proto":"TCP","alert":{"signature_id":1000001,"signature":"scan","severity":2,"category":"recon"}}',
    '{"timestamp":"2026-12-14T10:00:01Z","event_type":"flow","src_ip":"1.2.3.4"}',
    'this is not json',
    '',
    '{"event_type":"alert","alert":{}}',
    '[1,2,3]',
    '{"timestamp":"t","event_type":"alert","alert":{"signature_id":"1000003","signature":"sqli"}}',
]


def test_tc04_eve_parser_extracts_alerts_only():
    alerts = list(parse_lines(SAMPLE_EVE))
    assert sid_set(alerts) == {1000001, 1000003}
    first = alerts[0]
    assert (first.src_ip, first.dest_ip, first.severity, first.proto) == ("1.2.3.4", "10.0.0.10", 2, "TCP")


def test_tc04_eve_parser_handles_empty_input():
    assert list(parse_lines([])) == []
