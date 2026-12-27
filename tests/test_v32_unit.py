"""v3.2 unit tests: packet ring + flow extraction, pcapd requests, hunt validation, entity graph (TC-169 .. TC-173)."""
import struct
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "services" / "pcapd"))

from nids_core import hunt, pcapring as pr  # noqa: E402
import pcapd  # noqa: E402


def eth_ipv4(src, dst, proto, sport=0, dport=0, payload=b"", vlan=False):
    import ipaddress
    l4 = struct.pack("!HH", sport, dport) + b"\x00" * (16 if proto == 6 else 4) if proto in (6, 17) else b"\x08\x00\x00\x00"
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4) + len(payload), 1, 0, 64, proto, 0,
                     ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed)
    tag = b"\x81\x00\x00\x05" if vlan else b""
    return b"\x00\x11\x22\x33\x44\x55" + b"\x66\x77\x88\x99\xaa\xbb" + tag + b"\x08\x00" + ip + l4 + payload


def eth_ipv6(src, dst, sport, dport):
    import ipaddress
    l4 = struct.pack("!HH", sport, dport) + b"\x00" * 4
    ip = struct.pack("!IHBB16s16s", 0x60000000, len(l4), 17, 64, ipaddress.ip_address(src).packed,
                     ipaddress.ip_address(dst).packed)
    return b"\x00" * 12 + b"\x86\xdd" + ip + l4


# TC-169 ring and extraction ------------------------------------------------------------------------------
def test_tc169_parse_ipv4_ipv6_vlan_and_non_ip():
    p = pr.parse(eth_ipv4("10.0.0.1", "10.0.0.2", 6, 1234, 80))
    assert p[2:] == (6, 1234, 80)
    assert pr.parse(eth_ipv4("10.0.0.1", "10.0.0.2", 17, 5, 53, vlan=True))[2:] == (17, 5, 53)
    assert pr.parse(eth_ipv4("10.0.0.1", "10.0.0.2", 1))[2:] == (1, 0, 0)
    assert pr.parse(eth_ipv6("2001:db8::1", "2001:db8::2", 7, 9))[2:] == (17, 7, 9)
    assert pr.parse(b"\x00" * 12 + b"\x08\x06" + b"\x00" * 28) is None          # ARP
    assert pr.parse(b"\x00" * 10) is None


def test_tc169_ring_rotates_and_extracts_both_directions(tmp_path):
    ring = pr.Ring(str(tmp_path), file_bytes=4000, files=3)
    t0 = time.time() - 600
    frames = [eth_ipv4("172.28.0.66", "172.28.0.10", 6, 40000, 80, b"GET /?q=UNION SELECT"),
              eth_ipv4("172.28.0.10", "172.28.0.66", 6, 80, 40000, b"HTTP/1.1 200 OK"),
              eth_ipv4("172.28.0.66", "172.28.0.10", 6, 40001, 80),                # other flow, same hosts
              eth_ipv4("172.28.0.25", "172.28.0.10", 17, 5000, 53)]
    for i in range(200):
        ring.write(t0 + i, frames[i % 4])
    ring.f.flush()
    files = pr.ring_files(str(tmp_path))
    assert len(files) == 3 and files == sorted(files)                               # oldest deleted
    flow = pr.Flow.of("172.28.0.66", "172.28.0.10", "tcp", 40000, 80)
    data, meta = pr.extract(str(tmp_path), flow, t0, t0 + 300)
    out = tmp_path / "out.pcap"
    out.write_bytes(data)
    got = list(pr.read_pcap(str(out)))
    assert meta["packets"] == len(got) > 0 and not meta["truncated"]
    assert all(pr.matches(flow, pr.parse(f)) for _, f in got)
    assert {pr.parse(f)[3] for _, f in got} == {40000, 80}                           # both directions
    assert all(files[0][0] - 1e-3 <= ts <= t0 + 300 for ts, _ in got)                     # older packets rotated away
    assert files[0][0] > t0
    # window outside the ring: nothing; reversed flow arguments: same packets; any-port flow: more
    assert pr.extract(str(tmp_path), flow, t0 - 900, t0 - 800)[1]["packets"] == 0
    rev = pr.Flow.of("172.28.0.10", "172.28.0.66", "tcp", 80, 40000)
    assert pr.extract(str(tmp_path), rev, t0, t0 + 300)[1]["packets"] == meta["packets"]
    hosts = pr.Flow.of("172.28.0.66", "172.28.0.10")
    assert pr.extract(str(tmp_path), hosts, t0, t0 + 300)[1]["packets"] > meta["packets"]
    capped = pr.extract(str(tmp_path), hosts, t0, t0 + 300, max_packets=5)[1]
    assert capped["packets"] == 5 and capped["truncated"]


def test_tc169_truncated_tail_and_foreign_files_are_tolerated(tmp_path):
    ring = pr.Ring(str(tmp_path), file_bytes=1 << 20, files=2)
    t0 = time.time() - 10
    for i in range(5):
        ring.write(t0 + i, eth_ipv4("10.0.0.1", "10.0.0.2", 17, 1, 2))
    ring.f.flush()
    path = pr.ring_files(str(tmp_path))[0][1]
    with open(path, "ab") as f:
        f.write(struct.pack("<IIII", int(t0), 0, 500, 500) + b"\x00" * 10)        # half-written record
    assert len(list(pr.read_pcap(path))) == 5
    (tmp_path / "notes.txt").write_text("x")
    (tmp_path / "cap-bad.pcap").write_bytes(b"junk")
    assert len(pr.ring_files(str(tmp_path))) == 1
    bad = tmp_path / "pad.pcap"
    bad.write_bytes(b"\x00" * 24)                                                  # 24 bytes, wrong magic
    with pytest.raises(ValueError):
        list(pr.read_pcap(str(bad)))
    assert list(pr.read_pcap(str(tmp_path / "notes.txt"))) == []                    # shorter than a header


# TC-170 pcapd request validation ---------------------------------------------------------------------------
def test_tc170_pcapd_validates_every_parameter():
    cfg = pcapd.Config({"NIDS_PCAP_SENSORS": "sensor-lab-01=/pcap/a,sensor-branch-02=/pcap/b",
                        "NIDS_PCAP_MAX_WINDOW": "600"})
    assert cfg.sensors == {"sensor-lab-01": "/pcap/a", "sensor-branch-02": "/pcap/b"}
    ok = {"sensor": ["sensor-lab-01"], "src": ["172.28.0.66"], "dst": ["172.28.0.10"], "proto": ["TCP"],
          "sport": ["40000"], "dport": ["80"], "start": ["100"], "end": ["200"]}
    sensor, flow, start, end = pcapd.parse_request(cfg, ok)
    assert sensor == "sensor-lab-01" and flow.proto == 6 and (flow.pa, flow.pb) == (40000, 80) and end - start == 100
    for bad in ({"sensor": ["../etc"]}, {"src": ["not-ip"]}, {"dport": ["70000"]}, {"proto": ["gre"]},
                {"end": ["50"]}, {"end": ["100000"]}, {"start": ["x"]}):
        with pytest.raises(pcapd.BadRequest):
            pcapd.parse_request(cfg, {**ok, **bad})
    with pytest.raises(pcapd.BadRequest):
        pcapd.parse_request(cfg, {k: v for k, v in ok.items() if k != "dst"})


# TC-171 hunt validation ------------------------------------------------------------------------------------
@pytest.mark.parametrize("sql", [
    "SELECT 1", "select src_ip, count() from nids.events group by src_ip;",
    "WITH t AS (SELECT * FROM nids.alerts) SELECT count() FROM t",
    "-- comment\nSELECT formatDateTime(ts, '%F') AS d FROM nids.alerts LIMIT 5",
    "/* why */ SELECT signature FROM nids.alerts WHERE signature ILIKE '%union%'",
])
def test_tc171_hunt_accepts_read_queries(sql):
    assert hunt.validate(sql).lower().lstrip().startswith(("select", "with", "--", "/*"))
    assert not hunt.validate(sql).endswith(";")


@pytest.mark.parametrize("sql,why", [
    ("", "empty"), ("DROP TABLE nids.alerts", "one SELECT"), ("INSERT INTO nids.alerts SELECT * FROM nids.alerts", "one SELECT"),
    ("SELECT 1; DROP TABLE nids.alerts", "one statement"), ("SELECT 1 FORMAT CSV", "FORMAT"),
    ("SELECT 1 SETTINGS readonly = 0", "SETTINGS"), ("SELECT * FROM system.users", "system"),
    ("SELECT * FROM url('http://evil/x', CSV, 'a String')", "table functions"),
    ("SELECT * FROM remote('ch:9000', nids.alerts)", "table functions"),
    ("SELECT * FROM file('/etc/passwd', LineAsString)", "table functions"),
    ("SELECT 1 INTO OUTFILE '/tmp/x'", "OUTFILE"), ("SET readonly = 0", "one SELECT"),
    ("SELECT '" + "x" * 9000 + "'", "longer"),
])
def test_tc171_hunt_refuses_everything_else(sql, why):
    with pytest.raises(hunt.HuntError) as e:
        hunt.validate(sql)
    assert why.lower() in str(e.value).lower()


def test_tc171_hunter_user_is_read_only_and_bounded():
    s = (ROOT / "storage" / "clickhouse-init" / "08_hunter.sql").read_text(encoding="utf-8")
    assert "readonly = 1" in s and "GRANT SELECT ON nids.* TO hunter" in s and "max_execution_time" in s
    assert "max_result_rows = 10000" in s
    assert "GRANT ALL" not in s.upper() and "*.*" not in s
    for _, q in hunt.EXAMPLES:
        hunt.validate(q)


# TC-172 entity graph ---------------------------------------------------------------------------------------
def test_tc172_graph_nodes_and_edges():
    peers = [{"peer": "198.18.1.10", "events": 30, "findings": 4, "outbound": 2, "inbound": 28, "bytes_sent": 100,
              "bytes_received": 5000, "ports": [80, 443], "zone": "external", "hostname": "", "country": "NL",
              "first_seen": "a", "last_seen": "b"},
             {"peer": "172.28.0.25", "events": 3, "findings": 0, "outbound": 3, "inbound": 0, "bytes_sent": 1,
              "bytes_received": 2, "ports": [53], "zone": "internal", "hostname": "client", "country": "",
              "first_seen": "a", "last_seen": "b"}]
    g = hunt.graph("172.28.0.10", {"zone": "internal", "hostname": "web", "events": 33}, peers)
    assert g["center"] == "172.28.0.10" and g["nodes"][0]["center"] and len(g["nodes"]) == 3
    assert [e["target"] for e in g["edges"]] == ["198.18.1.10", "172.28.0.25"]
    assert g["edges"][0]["findings"] == 4 and g["edges"][0]["ports"] == [80, 443]
    assert hunt.graph("10.0.0.1", None, [])["nodes"][0]["zone"] == "unknown"
    assert hunt.check_ip("2001:db8::1") == "2001:db8::1"
    with pytest.raises(hunt.HuntError):
        hunt.check_ip("10.0.0.1' OR 1=1")
    assert "{ip:String}" in hunt.GRAPH_SQL and "{hours:UInt32}" in hunt.GRAPH_SQL     # bound, never formatted


# TC-173 wiring ------------------------------------------------------------------------------------------
def test_tc173_compose_api_permissions_and_ui_wiring():
    import yaml
    sys.path.insert(0, str(ROOT / "api"))
    from app.security import PERMISSIONS
    for perm in ("pcap:read", "hunt:run"):
        assert perm in PERMISSIONS["analyst"] and perm not in PERMISSIONS["viewer"]
    svc = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    assert svc["pcap-capture"]["network_mode"] == "service:target" and "NET_RAW" in svc["pcap-capture"]["cap_add"]
    assert svc["pcap-capture-2"]["network_mode"] == "service:target2"
    assert all(v.endswith(":ro") for v in svc["pcapd"]["volumes"])
    sensors = dict(kv.split("=") for kv in svc["pcapd"]["environment"]["NIDS_PCAP_SENSORS"].split(","))
    agents = {svc[a]["environment"]["NIDS_SENSOR_ID"] for a in ("sensor-agent", "sensor-2-agent")}
    assert set(sensors) == agents                                   # every sensor has a ring
    assert svc["api"]["environment"]["NIDS_PCAPD_URL"] == "http://pcapd:8011"
    assert svc["api"]["environment"]["NIDS_CH_HUNTER_USER"] == "hunter"
    prom = yaml.safe_load((ROOT / "ops/prometheus/prometheus.yml").read_text(encoding="utf-8"))
    assert {"job_name": "pcapd", "static_configs": [{"targets": ["pcapd:8011"]}]} in prom["scrape_configs"]
    src = (ROOT / "api" / "app" / "main.py").read_text(encoding="utf-8")
    for route in ('"/api/v1/alerts/{alert_id}/pcap"', '"/api/v1/entities/{ip}"', '"/api/v1/hunt"', '"/api/v1/hunts"'):
        assert route in src, route
    assert "hunt_run(hunter," in src                                 # hunts never run as the ingest user
    ui = (ROOT / "web-ui" / "src" / "components" / "AlertDrawer.tsx").read_text(encoding="utf-8")
    assert "alert-pcap" in ui and "EntityDrawer" in ui
