"""v1.2 unit tests (no Docker): common event contract (golden fixtures), OCSF mapping, enrichment."""
import copy
import json
import re
import sys
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "enricher"))
sys.path.insert(0, str(ROOT / "tests" / "contracts"))

import regen  # noqa: E402
from enricher import Processor  # noqa: E402
from nids_core.enrich import Enricher, GeoProvider, PrefixTable, validate_asset  # noqa: E402
from nids_core.normalize import InvalidEvent  # noqa: E402
from nids_core.ocsf import (DETECTION_FINDING, ZEEK_CLASS, event_row, event_uid, normalize,  # noqa: E402
                            suricata_severity_id)

EVENT_SCHEMA = json.loads((ROOT / "storage" / "schemas" / "nids-event.json").read_text())
SENSOR_SCHEMA = json.loads((ROOT / "storage" / "schemas" / "sensor-event.json").read_text())
EV_VALIDATOR = jsonschema.Draft7Validator(EVENT_SCHEMA)
CASES = regen.cases()
EXPECTED = ROOT / "tests" / "contracts" / "expected"


def errors(doc):
    return [f"{'/'.join(map(str, e.path))}: {e.message}" for e in EV_VALIDATOR.iter_errors(doc)]


# TC-57 contract: golden fixtures -------------------------------------------------------------------
def test_tc57_event_schema_is_valid_draft7():
    jsonschema.Draft7Validator.check_schema(EVENT_SCHEMA)


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_tc57_normaliser_output_matches_golden_contract(case):
    """Any change in output must be a deliberate, reviewed change of tests/contracts/expected/."""
    got = json.loads(json.dumps(regen.produce(copy.deepcopy(case), regen.make_enricher())))
    want = json.loads((EXPECTED / f"{case['name']}.json").read_text())
    assert got == want


PUBLISHED = ROOT / "tests" / "contracts" / "published"


@pytest.mark.parametrize("path", sorted(EXPECTED.glob("*.json")) + sorted(PUBLISHED.glob("v*/*.json")),
                         ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_tc57_every_published_golden_still_validates(path):
    """Backward compatibility: consumers using the current schema must accept every event shape ever
    published under major version 1. Each release's outputs are frozen in contracts/published/<ver>/
    and never deleted."""
    assert errors(json.loads(path.read_text())) == []


def test_tc57_every_case_has_a_golden_and_every_golden_a_case():
    assert {c["name"] for c in CASES} == {p.stem for p in EXPECTED.glob("*.json")}
    assert all(c["envelope"]["type"] in ("eve", "zeek") for c in CASES)
    covered = {c["envelope"].get("log_type") for c in CASES if c["envelope"]["type"] == "zeek"}
    assert {"conn", "dns", "http", "ssh", "notice", "weird"} <= covered


@pytest.mark.parametrize("bad", [
    lambda e: e.pop("metadata"),
    lambda e: e["metadata"].update(uid="not-a-uuid"),
    lambda e: e["metadata"].update(version="2.0"),
    lambda e: e.update(class_uid=9999),
    lambda e: e.update(severity_id=9),
    lambda e: e.update(time="yesterday"),
    lambda e: e["src_endpoint"].update(port=70000),
    lambda e: e["dst_endpoint"].update(zone="dmz"),
    lambda e: e["dst_endpoint"].update(location={"country": "Netherlands"}),
    lambda e: e.pop("finding_info"),                      # required for detection findings
    lambda e: e["connection_info"].pop("protocol_name"),
], ids=["no-metadata", "bad-uid", "major-2", "class", "severity", "time", "port", "zone", "country",
        "finding-missing", "no-protocol"])
def test_tc57_schema_rejects_contract_violations(bad):
    ev = json.loads((EXPECTED / "eve_sqli_internal.json").read_text())
    bad(ev)
    assert errors(ev)


def test_tc57_clickhouse_row_has_exactly_the_events_table_columns():
    sql = (ROOT / "storage" / "clickhouse-init" / "05_events.sql").read_text()
    body = sql[sql.index("(") + 1: sql.index("ENGINE")]
    cols = {m.group(1) for m in re.finditer(r"^\s+([a-z_]+)\s+[A-Z]", body, re.M)}
    defaults = {"ingest_ts", "kafka_partition", "kafka_offset"}
    for path in EXPECTED.glob("*.json"):
        row = event_row(json.loads(path.read_text()))
        assert set(row) == cols - defaults, path.stem
        assert re.match(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}$", row["ts"])
        assert json.loads(row["doc"])["metadata"]["uid"] == row["event_id"]


# TC-58 OCSF mapping ------------------------------------------------------------------------------
def test_tc58_severity_and_class_mapping():
    assert [suricata_severity_id(s) for s in (1, 2, 3, 4, 0)] == [4, 3, 2, 1, 1]
    assert ZEEK_CLASS["notice"] is DETECTION_FINDING
    assert {ZEEK_CLASS[k][0] for k in ("conn", "http", "dns", "ssh")} == {4001, 4002, 4003, 4007}


def test_tc58_event_id_is_deterministic_per_bus_coordinate():
    a, b = event_uid("sensor.eve", 0, 41), event_uid("sensor.eve", 0, 41)
    assert a == b and a != event_uid("sensor.eve", 1, 41) and a != event_uid("sensor.zeek", 0, 41)
    case = CASES[0]
    e1 = normalize(case["envelope"], ("sensor.eve", 0, 41))
    e2 = normalize(case["envelope"], ("sensor.eve", 0, 41))
    assert e1 == e2


@pytest.mark.parametrize("env,reason", [
    ({"v": 2, "sensor_id": "s", "type": "eve", "event": {}}, "unsupported envelope version"),
    ({"v": 1, "sensor_id": "s", "type": "eve", "event": []}, "not an object"),
    ({"v": 1, "sensor_id": "s", "type": "pcap", "event": {}}, "unknown envelope type"),
    ({"v": 1, "sensor_id": "s", "type": "eve", "event": {"event_type": "flow"}}, "not an alert"),
    ({"v": 1, "sensor_id": "s", "type": "eve", "event": {"event_type": "alert", "alert": {}}}, "signature_id"),
    ({"v": 1, "sensor_id": "s", "type": "eve", "event": {"event_type": "alert", "timestamp": "nope",
                                                         "alert": {"signature_id": 1}}}, "timestamp"),
    ({"v": 1, "sensor_id": "s", "type": "zeek", "log_type": "conn", "event": {"ts": -5}}, "ts must be positive"),
])
def test_tc58_normaliser_rejects_bad_input(env, reason):
    with pytest.raises(InvalidEvent, match=reason):
        normalize(env, ("sensor.eve", 0, 0))


# TC-59 enrichment -------------------------------------------------------------------------------
def test_tc59_asset_longest_prefix_and_zone():
    e = regen.make_enricher()
    web = e.endpoint({"ip": "172.28.0.10"})
    other = e.endpoint({"ip": "172.28.0.99"})
    out = e.endpoint({"ip": "8.8.8.8"})
    bad = e.endpoint({"ip": "not-an-ip"})
    assert (web["hostname"], web["criticality"], web["owner"], web["zone"]) == ("web-01", "high", {"name": "web-team"}, "internal")
    assert (other["hostname"], other["criticality"]) == ("lab-net", "low")
    assert out == {"ip": "8.8.8.8", "zone": "external"}
    assert bad == {"ip": "not-an-ip", "zone": "unknown"}


def test_tc59_asset_inventory_hot_swap_bumps_version():
    e = regen.make_enricher()
    v = e.assets_version
    e.set_assets([validate_asset({"cidr": "172.28.0.10", "name": "web-01-renamed", "criticality": "critical"})])
    ep = e.endpoint({"ip": "172.28.0.10"})
    assert (ep["hostname"], ep["criticality"], e.assets_version) == ("web-01-renamed", "critical", v + 1)
    assert "hostname" not in e.endpoint({"ip": "172.28.0.25"})


def make_mmdb(path):
    from mmdb_writer import MMDBWriter
    from netaddr import IPSet
    w = MMDBWriter(ip_version=6, ipv4_compatible=True, database_type="NIDS-Test")
    w.insert_network(IPSet(["8.8.8.0/24"]), {"country": {"iso_code": "US"}, "autonomous_system_number": 15169,
                                             "autonomous_system_organization": "GOOGLE"})
    w.insert_network(IPSet(["203.0.113.0/24"]), {"country": {"iso_code": "AU"}, "autonomous_system_number": 1})
    w.insert_network(IPSet(["2a00:1450::/32"]), {"registered_country": {"iso_code": "ie"}})
    w.to_db_file(str(path))


def test_tc59_mmdb_geo_and_asn_with_cidr_overrides_first(tmp_path):
    make_mmdb(tmp_path / "test.mmdb")
    geo = GeoProvider(ROOT / "enrichment" / "geo-lab.json", tmp_path)
    assert geo.sources == ["cidr:geo-lab.json", "mmdb:test.mmdb"]
    assert geo.lookup("8.8.8.8") == {"country": "US", "asn": 15169, "as_org": "GOOGLE"}
    # lab override wins over the database for the same range
    assert geo.lookup("203.0.113.9") == {"country": "NL", "asn": 64498, "as_org": "TEST-NET-3 Lab Cloud"}
    assert geo.lookup("2a00:1450::5") == {"country": "IE"}
    assert geo.lookup("1.1.1.1") == {} and geo.lookup("garbage") == {}
    e = Enricher(geo, "10.0.0.0/8")
    ep = e.endpoint({"ip": "8.8.8.8", "port": 53})
    assert ep == {"ip": "8.8.8.8", "port": 53, "zone": "external", "location": {"country": "US"},
                  "autonomous_system": {"number": 15169, "name": "GOOGLE"}}
    assert errors({**json.loads((EXPECTED / "zeek_dns.json").read_text()), "dst_endpoint": ep}) == []


def test_tc59_geo_without_any_source_is_empty(tmp_path):
    geo = GeoProvider(tmp_path / "missing.json", tmp_path / "nodir")
    assert geo.sources == [] and geo.lookup("8.8.8.8") == {}


@pytest.mark.parametrize("asset,msg", [
    ({"cidr": "300.1.1.1", "name": "x"}, "cidr"),
    ({"cidr": "10.0.0.0/8", "name": ""}, "name"),
    ({"cidr": "10.0.0.0/8", "name": "x", "criticality": "extreme"}, "criticality"),
    ({"cidr": "10.0.0.0/8", "name": "x", "tags": "dmz"}, "tags"),
    ({"cidr": "10.0.0.0/8", "name": "x", "tags": ["x" * 33]}, "tags"),
])
def test_tc59_asset_validation(asset, msg):
    with pytest.raises(ValueError, match=msg):
        validate_asset(asset)


def test_tc59_asset_canonicalisation():
    a = validate_asset({"cidr": "10.1.2.3/8", "name": " db ", "criticality": "HIGH"})
    assert a == {"cidr": "10.0.0.0/8", "name": "db", "owner": "", "criticality": "high", "tags": []}
    t = PrefixTable([(__import__("ipaddress").ip_network("10.0.0.0/8"), "a")])
    assert t.match(__import__("ipaddress").ip_address("::1")) is None


# TC-60 enricher processing step -------------------------------------------------------------------
def proc():
    return Processor(regen.make_enricher(), SENSOR_SCHEMA, EVENT_SCHEMA)


def test_tc60_processor_produces_contract_valid_events():
    for c in CASES:
        ev = proc().process(json.dumps(c["envelope"]).encode(), c["topic"], c["partition"], c["offset"])
        assert errors(ev) == [] and ev["metadata"]["original_ref"]["offset"] == c["offset"]


@pytest.mark.parametrize("value,topic,reason", [
    (b"{oops", "sensor.eve", "not JSON"),
    (json.dumps({"v": 1, "sensor_id": "s", "type": "eve", "event": {"event_type": "alert"}}).encode(),
     "sensor.eve", "input schema"),
    (json.dumps(CASES[0]["envelope"]).encode(), "sensor.zeek", "does not belong on topic"),
])
def test_tc60_processor_rejects_to_dlq(value, topic, reason):
    with pytest.raises(InvalidEvent, match=reason):
        proc().process(value, topic, 0, 1)


def test_tc60_processor_never_publishes_a_contract_violation(monkeypatch):
    p = proc()
    real = p.enricher.enrich

    def broken(ev):
        ev = real(ev)
        ev["severity_id"] = 42                     # simulated normaliser bug
        return ev
    monkeypatch.setattr(p.enricher, "enrich", broken)
    with pytest.raises(InvalidEvent, match="output contract: severity_id"):
        p.process(json.dumps(CASES[0]["envelope"]).encode(), "sensor.eve", 0, 1)


# TC-60 API query builders ------------------------------------------------------------------------
def test_tc60_no_select_alias_shadows_its_own_column():
    """ClickHouse resolves SELECT aliases inside WHERE: `toString(event_id) AS event_id` turns
    `WHERE event_id = toUUID(..)` into a String/UUID comparison (regression seen in v1.2 dev)."""
    sys.path.insert(0, str(ROOT / "api"))
    from app import queries
    sqls = [queries.ALERT_COLUMNS, queries.EVENT_COLUMNS, queries.event_detail(), queries.event_for_source(),
            queries.alert_coords(), queries.events_list(None, None, 2004, "10.0.0.1", "internal", "nl", "web", 5, 0)[0]]
    for sql in sqls:
        for fn, col, alias in re.findall(r"(\w+)\((\w+)\)\s+AS\s+(\w+)", sql):
            assert col != alias, f"{fn}({col}) AS {alias} shadows the column: {sql[:80]}"


def test_tc60_events_query_binds_every_user_value():
    sys.path.insert(0, str(ROOT / "api"))
    from app import queries
    evil = "x' OR 1=1 --"
    sql, p = queries.events_list(None, None, None, None, None, None, evil, 10, 0)
    assert evil not in sql and p["hostname"] == evil
    with pytest.raises(ValueError):
        queries.events_list(None, None, None, "10.0.0.1' --", None, None, None, 10, 0)


def test_tc60_watchdog_exits_when_a_transaction_hangs():
    import time
    import types
    from enricher import Service
    calls = []
    fake = types.SimpleNamespace(running=True, busy_since=time.time() - 5,
                                 cfg=types.SimpleNamespace(stall_seconds=0.3))

    def exit_fn(code):
        calls.append(code)
        fake.running = False
    Service.watchdog_forever(fake, exit_fn=exit_fn)
    assert calls == [70]
    idle = types.SimpleNamespace(running=True, busy_since=None, cfg=types.SimpleNamespace(stall_seconds=0.3))
    import threading
    t = threading.Thread(target=Service.watchdog_forever, args=(idle,), kwargs={"exit_fn": calls.append}, daemon=True)
    t.start()
    time.sleep(0.5)
    idle.running = False
    t.join(2)
    assert calls == [70], "an idle service must never be restarted"
