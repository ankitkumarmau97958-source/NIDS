"""v3.3 unit tests: response actions, playbooks, enforcement backends (TC-179 .. TC-183)."""
import base64
import datetime as dt
import json
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nids_core import responders as rs  # noqa: E402
from nids_core import soar  # noqa: E402

PROTECT = soar.parse_protect("172.28.0.0/28,10.9.0.0/16,fd00::/64," + soar.DEFAULT_PROTECT)


# TC-179 targets, durations, decisions ------------------------------------------------------------------------
@pytest.mark.parametrize("ip,want", [("198.51.100.7", "198.51.100.7"), (" 172.28.0.66 ", "172.28.0.66"),
                                     ("2001:db8::0:1", "2001:db8::1")])
def test_tc179_blockable_targets_are_canonical(ip, want):
    assert soar.check_target(ip, PROTECT) == want


@pytest.mark.parametrize("ip,why", [("172.28.0.10", "protected"), ("10.9.4.4", "protected"), ("fd00::5", "protected"),
                                    ("127.0.0.1", "special"), ("0.0.0.0", "special"), ("224.0.0.1", "special"),
                                    ("255.255.255.255", "special"), ("169.254.1.1", "special"), ("fe80::1", "special"),
                                    ("10.0.0.0/8", "not an IP"), ("example.com", "not an IP"), ("", "not an IP")])
def test_tc179_refused_targets(ip, why):
    with pytest.raises(soar.ResponseError, match=why):
        soar.check_target(ip, PROTECT)


def test_tc179_durations_protect_list_and_decisions():
    assert soar.check_duration("3600") == 3600
    for bad in (59, 30 * 86400 + 1, "x", None):
        with pytest.raises(soar.ResponseError):
            soar.check_duration(bad)
    with pytest.raises(ValueError, match="bad protected"):
        soar.parse_protect("10.0.0.0/8,nonsense")
    assert soar.parse_protect("") == []
    proposed = {"status": "proposed", "requested_by": "alice"}
    soar.check_decision(proposed, "bob", True)                         # another person: fine
    soar.check_decision(proposed, "alice", False)                      # withdrawing your own: fine
    with pytest.raises(soar.Forbidden, match="four-eyes"):
        soar.check_decision(proposed, "alice", True)
    for machine in ("correlator", "responder", "system", "playbook:contain-attack-source"):
        with pytest.raises(soar.Forbidden, match="person"):
            soar.check_decision(proposed, machine, True)
    for st in ("approved", "applied", "rejected", "expired", "reverted"):
        with pytest.raises(soar.Conflict):
            soar.check_decision({"status": st, "requested_by": "alice"}, "bob", True)
    # the database states the same rule (the live tests prove PostgreSQL enforces it)
    for constraint in ("approved_by_a_person", "four_eyes", "applied_after_approval", "rejected_by_a_person"):
        assert f"CONSTRAINT {constraint} CHECK" in soar.SCHEMA
    assert "WHERE status IN ('proposed', 'approved', 'applied', 'reverting')" in soar.SCHEMA


# TC-180 playbooks ---------------------------------------------------------------------------------------------
def pb(**kw):
    base = {"name": "p-one", "when": {"min_risk": 70}, "steps": [{"do": "block_ip", "backend": "nft-a"}]}
    base.update(kw)
    return {"playbooks": [base]}


def test_tc180_shipped_playbooks_are_valid():
    books = soar.load_playbooks(str(ROOT / "ops" / "soar" / "playbooks.json"), ("nft-lab-01",))
    assert [b.name for b in books] == ["contain-attack-source", "contain-c2-destination"]
    assert all(s.do in soar.STEP_TYPES for b in books for s in b.steps)
    assert soar.load_playbooks("") == []


@pytest.mark.parametrize("doc,msg", [
    ({}, "want"), (pb(name="Bad Name"), "name must"), (pb(when={"risk": 3}), "unknown condition"),
    (pb(when={"min_risk": 101}), "0..100"), (pb(when={"tactics_any": ["Hacking"]}), "unknown ATT&CK"),
    (pb(steps=[]), "no steps"), (pb(steps=[{"do": "shutdown"}]), "'do' must"),
    (pb(steps=[{"do": "block_ip", "targets": "everyone"}]), "targets must"),
    (pb(steps=[{"do": "block_ip", "duration": 5}]), "duration"),
    (pb(steps=[{"do": "block_ip", "backend": "nope"}]), "unknown backend"),
    (pb(steps=[{"do": "case_comment"}]), "needs text"),
    ({"playbooks": [pb()["playbooks"][0], pb()["playbooks"][0]]}, "duplicate")])
def test_tc180_invalid_playbooks_are_refused(doc, msg):
    with pytest.raises(ValueError, match=msg):
        soar.parse_playbooks(doc, ("nft-a",))


def test_tc180_matching_and_target_selection():
    p = soar.parse_playbooks(pb(when={"min_risk": 70, "min_tactics": 2, "tactics_any": ["Exfiltration"]}))[0]
    inc = {"risk": 75, "status": "open", "tactics": ["Discovery", "Exfiltration"]}
    assert p.matches(inc)
    assert not p.matches({**inc, "risk": 69})
    assert not p.matches({**inc, "status": "closed"})
    assert not p.matches({**inc, "tactics": ["Exfiltration"]})               # min_tactics
    assert not p.matches({**inc, "tactics": ["Discovery", "Execution"]})     # tactics_any
    p.enabled = False
    assert not p.matches(inc)
    alerts = [{"src_ip": "198.51.100.7", "dst_ip": "172.28.0.10"}, {"src_ip": "172.28.0.66", "dst_ip": "203.0.113.9"},
              {"src_ip": "198.51.100.7", "dst_ip": "127.0.0.1"}, {"src_ip": "", "dst_ip": "10.9.1.1"}]
    zones = {"172.28.0.66": "internal", "172.28.0.10": "internal", "198.51.100.7": "external"}
    assert soar.select_targets("sources", alerts, zones, PROTECT) == ["172.28.0.66", "198.51.100.7"]
    assert soar.select_targets("external_sources", alerts, zones, PROTECT) == ["198.51.100.7"]
    assert soar.select_targets("destinations", alerts, zones, PROTECT) == ["203.0.113.9"]   # protected/special out
    assert soar.select_targets("external_destinations", alerts, zones, PROTECT) == ["203.0.113.9"]
    assert soar.render("{playbook} risk {risk} {nope}", playbook="x", risk=80) == "x risk 80 {nope}"


# TC-181 nftables ----------------------------------------------------------------------------------------------
class FakeNft:
    def __init__(self, table_exists=False):
        self.calls, self.table, self.elems = [], table_exists, {"block4": [], "block6": []}

    def __call__(self, argv, stdin=None):
        self.calls.append((argv, stdin))
        a = argv[1:]
        if a[:3] == ["list", "table", "inet"]:
            if not self.table:
                raise rs.BackendError("Error: No such file or directory")
            return ""
        if a == ["-f", "-"]:
            self.table = True
            return ""
        if a[:2] == ["add", "element"]:
            self.elems[a[4]].append(a[6].split()[0])
            return ""
        if a[:2] == ["delete", "element"]:
            if a[6] not in self.elems[a[4]]:
                raise rs.BackendError("Error: Could not process rule: No such file or directory")
            self.elems[a[4]].remove(a[6])
            return ""
        if a[:3] == ["-j", "list", "set"]:
            s = a[5]
            elem = [{"elem": {"val": v, "timeout": 60, "expires": 50}} if i % 2 else v for i, v in enumerate(self.elems[s])]
            return json.dumps({"nftables": [{"metainfo": {}}, {"set": {"name": s, "elem": elem}}]})
        raise AssertionError(argv)


def test_tc181_nftables_setup_add_remove_list():
    fake = FakeNft()
    b = rs.NftBackend("nft", fake)
    b.setup()
    script = fake.calls[-1][1]
    assert "add table inet nids_block" in script and "flags timeout" in script
    for chain in ("input", "output", "forward"):
        assert f"add chain inet nids_block {chain} {{ type filter hook {chain} priority -5; policy accept; }}" in script
    assert "input ip saddr @block4 counter drop" in script and "output ip daddr @block4 counter drop" in script
    assert "input ip6 saddr @block6 counter drop" in script
    n = len(fake.calls)
    b.setup()                                                          # present: left alone (no duplicate rules)
    assert len(fake.calls) == n + 1
    b.add("198.51.100.7", 3600)
    b.add("2001:db8::1", 90)
    assert fake.calls[-2][0] == ["nft", "add", "element", "inet", "nids_block", "block4", "{", "198.51.100.7 timeout 3600s", "}"]
    assert fake.calls[-1][0][5] == "block6"
    b.add("203.0.113.5", 60)
    assert b.list() == {"198.51.100.7": "", "203.0.113.5": "", "2001:db8::1": ""}
    b.remove("198.51.100.7")
    b.remove("198.51.100.7")                                           # gone already (kernel timeout): fine
    assert set(b.list()) == {"203.0.113.5", "2001:db8::1"}
    with pytest.raises(ValueError):
        b.add("1.2.3.4; flush ruleset", 60)                            # never reaches nft


# TC-182 OPNsense against a mock -------------------------------------------------------------------------------
class Mock:
    def __init__(self, handler):
        self.requests = []
        mock = self

        class H(BaseHTTPRequestHandler):
            def _do(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                mock.requests.append((self.command, self.path, dict(self.headers), body))
                code, out, ctype = handler(self.command, self.path, dict(self.headers), body)
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.end_headers()
                self.wfile.write(out)
            do_GET = do_POST = _do

            def log_message(self, *a):
                pass
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def close(self):
        self.srv.shutdown()


def test_tc182_opnsense_alias_backend():
    alias = set()
    auth = "Basic " + base64.b64encode(b"key1:sec1").decode()

    def handler(method, path, headers, body):
        if headers.get("Authorization") != auth:
            return 401, b'{"status":401}', "application/json"
        if path == "/api/firewall/alias_util/list/nids_block" and method == "GET":
            return 200, json.dumps({"rows": [{"ip": ip} for ip in sorted(alias)]}).encode(), "application/json"
        if path.startswith("/api/firewall/alias_util/") and method == "POST":
            op, ip = path.split("/")[4], json.loads(body)["address"]
            (alias.add if op == "add" else alias.discard)(ip)
            return 200, b'{"status":"done"}', "application/json"
        return 404, b"{}", "application/json"
    m = Mock(handler)
    try:
        b = rs.OpnsenseBackend(m.url, "key1", "sec1")
        b.setup()
        b.add("198.51.100.7", 60)
        b.add("2001:db8::1", 60)
        assert b.list() == {"198.51.100.7": "", "2001:db8::1": ""}
        b.remove("198.51.100.7")
        assert b.list() == {"2001:db8::1": ""}
        assert all(r[2].get("Content-Type") == "application/json" for r in m.requests if r[0] == "POST")
        with pytest.raises(rs.BackendError, match="HTTP 401"):
            rs.OpnsenseBackend(m.url, "key1", "wrong").list()
        with pytest.raises(rs.BackendError, match="HTTP 404"):
            rs.OpnsenseBackend(m.url, "key1", "sec1", alias="missing").setup()
    finally:
        m.close()
    with pytest.raises(rs.BackendError):
        rs.OpnsenseBackend("", "k", "s")
    with pytest.raises(rs.BackendError, match="127.0.0.1"):
        rs.OpnsenseBackend("http://127.0.0.1:9", "k", "s").list()      # nothing listens: a clear error


# TC-183 AWS SigV4 + network ACL against a mock ----------------------------------------------------------------
def test_tc183_sigv4_matches_the_aws_test_suite():
    # aws-sig-v4-test-suite "get-vanilla"
    h = rs.sigv4_headers("GET", "https://example.amazonaws.com/", {}, b"", "us-east-1", "service", "AKIDEXAMPLE",
                         "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", dt.datetime(2015, 8, 30, 12, 36, 0))
    assert h["authorization"] == ("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, "
                                  "SignedHeaders=host;x-amz-date, "
                                  "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31")


def test_tc183_aws_nacl_backend():
    entries = [{"ruleNumber": "1", "ruleAction": "deny", "egress": "false", "cidrBlock": "192.0.2.1/32"},
               {"ruleNumber": "100", "ruleAction": "allow", "egress": "false", "cidrBlock": "0.0.0.0/0"}]
    clock = lambda: dt.datetime(2026, 12, 20, 10, 0, 0, tzinfo=dt.timezone.utc)  # noqa: E731

    def handler(method, path, headers, body):
        p = dict(urllib.parse.parse_qsl(body.decode()))
        want = rs.sigv4_headers("POST", m.url + "/", {"content-type": headers["Content-Type"]}, body, "eu-west-1",
                                "ec2", "AKID", "SECRET", clock())
        if headers.get("Authorization") != want["authorization"]:
            return 403, b"<Response><Errors><Error><Code>SignatureDoesNotMatch</Code></Error></Errors></Response>", "text/xml"
        if p["Action"] == "DescribeNetworkAcls":
            assert p["NetworkAclId.1"] == "acl-1"
            items = "".join("<item>" + "".join(f"<{k}>{v}</{k}>" for k, v in e.items()) + "</item>" for e in entries)
            xml = ('<DescribeNetworkAclsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><networkAclSet><item>'
                   f"<networkAclId>acl-1</networkAclId><entrySet>{items}</entrySet></item></networkAclSet>"
                   "</DescribeNetworkAclsResponse>")
            return 200, xml.encode(), "text/xml"
        if p["Action"] == "CreateNetworkAclEntry":
            assert p["RuleAction"] == "deny" and p["Protocol"] == "-1"
            entries.append({"ruleNumber": p["RuleNumber"], "ruleAction": "deny", "egress": p["Egress"],
                            **({"cidrBlock": p["CidrBlock"]} if "CidrBlock" in p else {"ipv6CidrBlock": p["Ipv6CidrBlock"]})})
            return 200, b"<CreateNetworkAclEntryResponse><return>true</return></CreateNetworkAclEntryResponse>", "text/xml"
        if p["Action"] == "DeleteNetworkAclEntry":
            entries[:] = [e for e in entries if not (e["ruleNumber"] == p["RuleNumber"] and e["egress"] == p["Egress"])]
            return 200, b"<DeleteNetworkAclEntryResponse><return>true</return></DeleteNetworkAclEntryResponse>", "text/xml"
        return 400, b"<Response/>", "text/xml"
    m = Mock(handler)
    try:
        b = rs.AwsNaclBackend("eu-west-1", "acl-1", "AKID", "SECRET", endpoint=m.url, clock=clock)
        b.setup()
        assert b.list() == {"192.0.2.1": "1"}
        ref = b.add("198.51.100.7", 3600)
        assert ref == "2"                                              # 1 is taken: next free number
        assert {(e["egress"], e["ruleNumber"]) for e in entries if e.get("cidrBlock") == "198.51.100.7/32"} == \
            {("false", "2"), ("true", "2")}                            # inbound and outbound
        assert b.add("198.51.100.7", 3600) == "2"                      # a retry finds the existing entry
        assert b.add("2001:db8::1", 60) == "3"
        assert b.list() == {"192.0.2.1": "1", "198.51.100.7": "2", "2001:db8::1": "3"}
        b.remove("198.51.100.7", ref)
        assert "198.51.100.7" not in b.list() and not any(e.get("cidrBlock") == "198.51.100.7/32" for e in entries)
        with pytest.raises(rs.BackendError, match="403"):
            rs.AwsNaclBackend("eu-west-1", "acl-1", "AKID", "WRONG", endpoint=m.url, clock=clock).list()
        full = rs.AwsNaclBackend("eu-west-1", "acl-1", "AKID", "SECRET", endpoint=m.url, clock=clock, rule_range=(1, 1))
        with pytest.raises(rs.BackendError, match="no free"):
            full.add("203.0.113.1", 60)
    finally:
        m.close()
    with pytest.raises(rs.BackendError, match="unknown backend kind"):
        rs.from_env("iptables", {})
    assert isinstance(rs.from_env("nftables", {}), rs.NftBackend)


def test_tc183_wiring_roles_compose_and_console():
    import yaml
    sys.path.insert(0, str(ROOT / "api"))
    from app.security import PERMISSIONS
    assert "response:read" in PERMISSIONS["viewer"] and "response:request" not in PERMISSIONS["viewer"]
    assert "response:request" in PERMISSIONS["analyst"] and "response:approve" not in PERMISSIONS["analyst"]
    assert "response:approve" in PERMISSIONS["admin"]
    svc = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    r = svc["responder"]
    assert "network_mode" not in r and "cap_add" not in r and r["cap_drop"] == ["ALL"]   # no network in the target
    a = svc["nft-agent"]
    assert a["network_mode"] == "service:target" and a["cap_add"] == ["NET_ADMIN"] and a["cap_drop"] == ["ALL"]
    assert "user" not in r and "user" not in a and "ports" not in svc["target"]          # unprivileged; nothing exposed
    assert r["volumes"] == a["volumes"] == ["responder-state:/state"]
    for name in ("correlator", "api"):
        env = svc[name]["environment"]
        assert env["NIDS_SOAR_PLAYBOOKS"] == "/srv/soar/playbooks.json" and env["NIDS_SOAR_BACKENDS"] == "nft-lab-01"
    assert "USER responder" in (ROOT / "services/responder/Dockerfile").read_text(encoding="utf-8")
    app = (ROOT / "web-ui/src/App.tsx").read_text(encoding="utf-8")
    assert 'can(session, "response:read")' in app and "<ResponsePage" in app
    assert "incident-propose-block" in (ROOT / "web-ui/src/components/IncidentsPage.tsx").read_text(encoding="utf-8")


def test_tc183_correlator_runs_playbooks_inside_its_transaction():
    sys.path.insert(0, str(ROOT / "services" / "correlator"))
    import correlator

    class Cases:
        def on_incidents(self, c, ids, risk):
            return 1

    class Response:
        def on_incidents(self, c, ids):
            return len(ids)
    svc = correlator.Correlator(correlator.Config(), store=object(), cases=Cases(), response=Response())
    assert svc.running is True and svc.consumer is None                  # __init__ is complete
    assert svc._touched(None, ["a", "b"]) == 1 and svc._proposed == 2   # cases opened, proposals counted


def test_tc181_agent_backend_applies_the_desired_list(tmp_path):
    import time
    fake = FakeNft(table_exists=True)
    nft = rs.NftBackend("nft", fake)
    stop, counters = threading.Event(), {"added": 0, "removed": 0, "passes": 0}

    def agent():
        while not stop.is_set():
            rs.agent_pass(str(tmp_path), nft, time.time(), counters)
            time.sleep(0.05)
    b = rs.AgentBackend(str(tmp_path), timeout=5)
    with pytest.raises(rs.BackendError, match="not reporting"):
        b.list()                                                       # no agent yet: down, said plainly
    t = threading.Thread(target=agent, daemon=True)
    t.start()
    try:
        deadline = time.time() + 5
        while time.time() < deadline and not (tmp_path / "actual.json").exists():
            time.sleep(0.05)
        b.setup()
        b.add("198.51.100.7", 3600)
        b.add("2001:db8::1", 60)
        assert b.list() == {"198.51.100.7": "", "2001:db8::1": ""} and set(fake.elems["block4"]) == {"198.51.100.7"}
        b.remove("198.51.100.7")
        assert b.list() == {"2001:db8::1": ""}
        fake.elems["block4"].append("203.0.113.66")                    # a stray kernel entry: the agent removes it
        deadline = time.time() + 5
        while time.time() < deadline and "203.0.113.66" in fake.elems["block4"]:
            time.sleep(0.05)
        assert "203.0.113.66" not in fake.elems["block4"] and b.agent_stats()["removed"] >= 2
        desired = json.loads((tmp_path / "desired.json").read_text())
        desired["blocks"]["192.0.2.9"] = time.time() - 1                # expired: never applied
        (tmp_path / "desired.json").write_text(json.dumps(desired))
        time.sleep(0.3)
        assert "192.0.2.9" not in fake.elems["block4"]
    finally:
        stop.set()
        t.join(2)
    stale = rs.AgentBackend(str(tmp_path), stale_after=10, clock=lambda: time.time() + 60)
    with pytest.raises(rs.BackendError, match="not reporting"):
        stale.list()                                                   # agent stopped reporting: backend down
