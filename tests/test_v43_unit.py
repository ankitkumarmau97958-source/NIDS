"""v4.3 unit tests: signed rule bundles, Vault transit signing, agent + engine refusal, mTLS wiring (TC-206 .. TC-210)."""
import base64
import hashlib
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "sensor"))

from nids_core import rulesig as rs  # noqa: E402
from nids_core.signing import SigningError, VaultTransitSigner  # noqa: E402

RULE = 'alert http any any -> $HOME_NET any (msg:"NIDS CUSTOM signed"; content:"x-signed"; sid:2100001; rev:1;)\n'


class Key:
    def __init__(self):
        self.k = Ed25519PrivateKey.generate()
        self.pub = self.k.public_key().public_bytes_raw()

    def bundle(self, rules: str, version: int, **over) -> dict:
        body = rules.encode()
        sha, n = hashlib.sha256(body).hexdigest(), rs.count_rules(body)
        meta = {"format": rs.FORMAT, "version": version, "sha256": sha, "count": n,
                "signature": base64.b64encode(self.k.sign(rs.message(version, sha, n))).decode()}
        meta.update(over)
        return meta


# TC-206 Ed25519 (RFC 8032) and bundle verification ---------------------------------------------------------------
RFC = [("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
       ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
       ("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")]


@pytest.mark.parametrize("pub,msg,sig", RFC)
def test_tc206_pure_python_ed25519_matches_rfc8032(pub, msg, sig):
    pub, msg, sig = bytes.fromhex(pub), bytes.fromhex(msg), bytes.fromhex(sig)
    assert rs.ed25519_verify(pub, msg, sig)
    assert not rs.ed25519_verify(pub, msg + b"\0", sig)
    bad = bytearray(sig)
    bad[5] ^= 1
    assert not rs.ed25519_verify(pub, msg, bytes(bad))
    assert not rs.ed25519_verify(pub[:31], msg, sig) and not rs.ed25519_verify(pub, msg, sig[:63])


def test_tc206_agrees_with_cryptography_on_random_keys():
    for i in range(20):
        k = Key()
        m = bytes([i]) * (i * 7)
        assert rs.ed25519_verify(k.pub, m, k.k.sign(m))
        assert not rs.ed25519_verify(Key().pub, m, k.k.sign(m))


def test_tc206_bundles_accept_exactly_what_was_signed():
    k = Key()
    meta = k.bundle(RULE, 7)
    info = rs.verify_bundle(RULE.encode(), meta, k.pub, min_version=7)
    assert info["version"] == 7 and info["count"] == 1 and info["key"] == rs.fingerprint(k.pub)
    assert rs.verify_bundle(b"", k.bundle("", 8), k.pub)["count"] == 0          # an empty set is signed too
    cases = {
        "unsigned": (RULE, None),
        "bad signature": (RULE, {**meta, "signature": base64.b64encode(b"\1" * 64).decode()}),
        "not signed by the pinned": (RULE, Key().bundle(RULE, 7)),                # someone else's key
        "tampered": (RULE.replace("x-signed", "x-evil"), meta),                   # rules changed after signing
        "bad signature (": (RULE, {**meta, "version": 8}),                        # header changed after signing
        "rule count": (RULE + "# comment\n" + RULE.replace("2100001", "2100002"), {**meta, "sha256": hashlib.sha256((RULE + "# comment\n" + RULE.replace("2100001", "2100002")).encode()).hexdigest()}),
        "unknown bundle format": (RULE, {**meta, "format": "v0"}),
        "malformed": (RULE, {**meta, "signature": "***"}),
    }
    for why, (rules, m) in cases.items():
        with pytest.raises(rs.RuleSigError, match="rejected"):
            rs.verify_bundle(rules.encode(), m, k.pub)
    with pytest.raises(rs.RuleSigError, match="rollback"):
        rs.verify_bundle(RULE.encode(), meta, k.pub, min_version=8)
    with pytest.raises(rs.RuleSigError, match="32-byte"):
        rs.load_public_key(base64.b64encode(b"short").decode())
    assert rs.load_public_key(base64.b64encode(k.pub).decode() + "\n") == k.pub


def test_tc206_cli_used_by_live_sh(tmp_path):
    k = Key()
    (tmp_path / "r").write_bytes(RULE.encode())
    (tmp_path / "s").write_text(json.dumps(k.bundle(RULE, 1)))
    (tmp_path / "k").write_text(base64.b64encode(k.pub).decode())
    args = ["rulesig", "verify", str(tmp_path / "r"), str(tmp_path / "s"), str(tmp_path / "k")]
    assert rs.main(args) == 0
    (tmp_path / "r").write_bytes((RULE + RULE.replace("2100001", "2100009")).encode())
    assert rs.main(args) == 1
    (tmp_path / "s").unlink()
    assert rs.main(args) == 1                                                     # no signature file: refused
    assert rs.main(["rulesig"]) == 2


# TC-207 Vault transit signer against a mock -------------------------------------------------------------------------
def test_tc207_vault_transit_signer(tmp_path):
    k = Key()
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append((self.path, self.headers["X-Vault-Token"]))
            if self.headers["X-Vault-Token"] != "signer-token":
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b'{"errors":["permission denied"]}')
                return
            sig = base64.b64encode(k.k.sign(base64.b64decode(body["input"]))).decode()
            out = json.dumps({"data": {"signature": f"vault:v3:{sig}"}}).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(out)

        def do_GET(self):  # noqa: N802
            out = json.dumps({"data": {"keys": {"1": {"public_key": "old"},
                                                "3": {"public_key": base64.b64encode(k.pub).decode()}}}}).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        (tmp_path / "tok").write_text("signer-token\n")
        s = VaultTransitSigner(url, str(tmp_path / "tok"))
        msg = rs.message(4, "ab" * 32, 2)
        sig, ver = s.sign(msg)
        assert ver == 3 and rs.ed25519_verify(k.pub, msg, base64.b64decode(sig))
        assert seen[-1] == ("/v1/transit/sign/nids-rules", "signer-token")
        assert rs.load_public_key(s.public_key()) == k.pub                       # newest key version
        (tmp_path / "tok").write_text("wrong")
        with pytest.raises(SigningError, match="403"):
            s.sign(msg)
        with pytest.raises(SigningError, match="no signing token"):
            VaultTransitSigner(url, str(tmp_path / "missing")).sign(msg)
    finally:
        srv.shutdown()
    with pytest.raises(SigningError, match="unreachable"):
        VaultTransitSigner("http://127.0.0.1:9", str(tmp_path / "tok"), timeout=1).sign(b"x")


# TC-208 the agent refuses what is not signed, and never rolls back --------------------------------------------------
class FakeFleet:
    def __init__(self, ruleset):
        self.ruleset = ruleset
        self.heartbeats = []

    def GetRuleset(self, req, metadata=None, timeout=None):  # noqa: N802
        return self.ruleset

    def Heartbeat(self, req, metadata=None, timeout=None):  # noqa: N802
        from nids_core.fleetpb import fleet_pb2
        self.heartbeats.append(req)
        return fleet_pb2.HeartbeatReply(desired_ruleset_sha=self.ruleset.sha256, heartbeat_seconds=3)


def ruleset(rules: str, meta: dict | None):
    from nids_core.fleetpb import fleet_pb2
    m = meta or {}
    return fleet_pb2.Ruleset(sha256=hashlib.sha256(rules.encode()).hexdigest(), rules=rules, count=rs.count_rules(rules.encode()),
                             format=m.get("format", ""), version=int(m.get("version", 0)),
                             signature=m.get("signature", ""), key_version=1)


def test_tc208_agent_installs_signed_and_refuses_the_rest(tmp_path, monkeypatch):
    import agent as ag
    k = Key()
    (tmp_path / "key").write_text(base64.b64encode(k.pub).decode())
    monkeypatch.setenv("NIDS_CUSTOM_DIR", str(tmp_path / "custom"))
    monkeypatch.setenv("NIDS_RULES_PUBKEY", str(tmp_path / "key"))
    monkeypatch.setattr(ag, "engine_stats", lambda sock: {"engine_up": True})
    cfg = ag.Config()
    fleet = FakeFleet(ruleset(RULE, k.bundle(RULE, 5)))
    a = ag.Agent(cfg, stub=fleet)
    assert a.sync_rules(fleet.ruleset.sha256) is True                              # signed: installed
    custom = tmp_path / "custom"
    assert (custom / "custom.rules").read_bytes() == RULE.encode()
    assert json.loads((custom / "custom.rules.sig").read_text())["version"] == 5 and a.min_version == 5
    two = RULE + RULE.replace("2100001", "2100002")
    refusals = {"unsigned": ruleset(two, None), "pinned": ruleset(two, Key().bundle(two, 6)),
                "rollback": ruleset(two, k.bundle(two, 4))}
    for why, bad in refusals.items():
        fleet.ruleset = bad
        a.rejected = None
        assert a.sync_rules(bad.sha256) is False, why
        assert (custom / "custom.rules").read_bytes() == RULE.encode(), why                    # untouched
        assert why in a.rejected[1]
        a.heartbeat()                                                              # the fleet hears why
        hb = fleet.heartbeats[-1]
        assert hb.applied_ruleset_sha == bad.sha256 and not hb.applied_ok and "rejected" in hb.applied_error
    assert a.sync_rules(fleet.ruleset.sha256) is False                             # no refetch storm
    fleet.ruleset = ruleset(two, k.bundle(two, 6))                                 # newer and signed: accepted
    a.rejected = None
    assert a.sync_rules(fleet.ruleset.sha256) is True and a.min_version == 6
    a2 = ag.Agent(cfg, stub=fleet)                                                 # restart keeps the floor
    assert a2.min_version == 6


def test_tc208_agent_without_pinned_key_refuses_everything(tmp_path, monkeypatch):
    import agent as ag
    k = Key()
    monkeypatch.setenv("NIDS_CUSTOM_DIR", str(tmp_path / "custom"))
    monkeypatch.setenv("NIDS_RULES_PUBKEY", str(tmp_path / "missing.pub"))
    fleet = FakeFleet(ruleset(RULE, k.bundle(RULE, 1)))
    a = ag.Agent(ag.Config(), stub=fleet)
    assert a.key is None and a.sync_rules(fleet.ruleset.sha256) is False
    assert "no pinned rules key" in a.rejected[1] and not (tmp_path / "custom" / "custom.rules").exists()


# TC-209 the engine side checks again (rules dropped on the shared volume are refused) -------------------------------
def test_tc209_engine_verifies_before_loading(tmp_path, monkeypatch):
    import types
    monkeypatch.setenv("NIDS_LIB", str(ROOT / "nids_core"))
    sys.modules.setdefault("rulesig", rs)
    import rule_sync
    k = Key()
    (tmp_path / "key").write_text(base64.b64encode(k.pub).decode())
    custom = tmp_path / "custom"
    custom.mkdir()
    monkeypatch.setattr(rule_sync, "DESIRED", custom / "custom.rules")
    monkeypatch.setattr(rule_sync, "SIG", custom / "custom.rules.sig")
    monkeypatch.setattr(rule_sync, "PUBKEY", tmp_path / "key")
    assert rule_sync.verify_custom({}) == (b"", None)                              # nothing custom: fine
    (custom / "custom.rules").write_bytes(RULE.encode())
    with pytest.raises(rs.RuleSigError, match="unsigned"):
        rule_sync.verify_custom({})                                                # dropped there without a signature
    (custom / "custom.rules.sig").write_text(json.dumps(k.bundle(RULE, 3)))
    rules, info = rule_sync.verify_custom({})
    assert rules == RULE.encode() and info["version"] == 3
    with pytest.raises(rs.RuleSigError, match="rollback"):
        rule_sync.verify_custom({rs.fingerprint(k.pub): 4})
    (custom / "custom.rules").write_bytes((RULE + RULE.replace("2100001", "2100003")).encode())
    with pytest.raises(rs.RuleSigError, match="tampered"):
        rule_sync.verify_custom({})
    monkeypatch.setattr(rule_sync, "PUBKEY", tmp_path / "nope")
    with pytest.raises(rs.RuleSigError, match="no pinned"):
        rule_sync.verify_custom({})


def test_tc209_live_sh_and_rule_sync_only_load_verified_bytes():
    sh = (ROOT / "sensor/live.sh").read_text(encoding="utf-8")
    assert "rulesig.py verify /custom/custom.rules /custom/custom.rules.sig" in sh
    assert "[ -f /custom/custom.rules ] && cat" not in sh
    src = (ROOT / "sensor/rule_sync.py").read_text(encoding="utf-8")
    assert "def build_combined(custom: bytes)" in src and "build_combined(rules)" in src
    assert "parts.append(DESIRED.read_text())" not in src                          # never re-read after verifying


# TC-210 wiring: proto, compose, Vault bootstrap ---------------------------------------------------------------------
def test_tc210_proto_compose_and_vault_wiring():
    import yaml
    from nids_core.fleetpb import fleet_pb2
    assert {"format", "version", "signature", "key_version"} <= set(fleet_pb2.Ruleset.DESCRIPTOR.fields_by_name)
    svc = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    assert svc["vault"]["command"] == ["server", "-dev"]
    init = svc["vault-init"]
    assert init["depends_on"]["vault"]["condition"] == "service_healthy"
    fe = svc["fleet"]["environment"]
    assert fe["NIDS_FLEET_TLS_DIR"] == "/pki" and fe["NIDS_VAULT_ADDR"].startswith("http://vault")
    assert "pki-fleet:/pki:ro" in svc["fleet"]["volumes"] and "fleet-secrets:/run/secrets:ro" in svc["fleet"]["volumes"]
    for agent, sid in (("sensor-agent", "sensor-lab-01"), ("sensor-2-agent", "sensor-lab-02")):
        assert f"pki-{sid}:/pki:ro" in svc[agent]["volumes"] and "trust:/trust:ro" in svc[agent]["volumes"]
    for eng in ("sensor-live", "sensor-2"):
        assert "trust:/trust:ro" in svc[eng]["volumes"]
        assert "./nids_core/rulesig.py:/opt/nids/rulesig.py:ro" in svc[eng]["volumes"]
        assert svc[eng]["depends_on"]["vault-init"]["condition"] == "service_completed_successfully"
    # each secret goes only where it is needed
    owners = {name: [v for v in s.get("volumes", []) if isinstance(v, str) and v.split(":")[0] in
                     ("fleet-secrets", "pki-fleet")] for name, s in svc.items()}
    assert {n for n, v in owners.items() if v} == {"fleet", "vault-init"}
    init_py = (ROOT / "ops/vault/init.py").read_text(encoding="utf-8")
    assert '"type": "ed25519"' in init_py and 'path "transit/sign/nids-rules" { capabilities = ["update"] }' in init_py
    assert "require_client_auth=True" in (ROOT / "services/fleet/fleet_mgr.py").read_text(encoding="utf-8")


def test_tc210_sso_role_mapping_and_console_wiring():
    sys.path.insert(0, str(ROOT / "api"))
    from app.oidc import role_from_claims, username_from_claims
    assert role_from_claims({"realm_access": {"roles": ["viewer", "admin", "offline_access"]}}) == "admin"
    assert role_from_claims({"realm_access": {"roles": ["analyst", "viewer"]}}) == "analyst"
    assert role_from_claims({"realm_access": {"roles": ["offline_access"]}}) is None
    assert role_from_claims({}) is None
    assert username_from_claims({"preferred_username": "ana", "sub": "x"}) == "sso:ana"
    realm = json.loads((ROOT / "ops/keycloak/import/nids-realm.json").read_text(encoding="utf-8"))
    clients = {c["clientId"]: c for c in realm["clients"]}
    con = clients["nids-console"]
    assert con["publicClient"] and con["attributes"]["pkce.code.challenge.method"] == "S256"
    assert not con["directAccessGrantsEnabled"] and not con["implicitFlowEnabled"]
    for c in clients.values():                                       # tokens are for the NIDS API only
        assert any(m["config"].get("included.custom.audience") == "nids-api" for m in c["protocolMappers"])
    assert all(any(cr["type"] == "otp" for cr in u["credentials"]) for u in realm["users"])
    assert realm["bruteForceProtected"]
    app = (ROOT / "web-ui/src/App.tsx").read_text(encoding="utf-8")
    assert 'code_challenge_method: "S256"' in app and "q.get(\"state\") !== saved.state" in app
    assert "connect-src 'self'" in (ROOT / "web-ui/nginx.conf").read_text(encoding="utf-8")   # no IdP calls from JS


def test_tc209_signed_empty_set_still_raises_the_floor(tmp_path, monkeypatch):
    sys.modules.setdefault("rulesig", rs)
    import rule_sync
    k = Key()
    (tmp_path / "key").write_text(base64.b64encode(k.pub).decode())
    custom = tmp_path / "custom"
    custom.mkdir()
    monkeypatch.setattr(rule_sync, "DESIRED", custom / "custom.rules")
    monkeypatch.setattr(rule_sync, "SIG", custom / "custom.rules.sig")
    monkeypatch.setattr(rule_sync, "PUBKEY", tmp_path / "key")
    (custom / "custom.rules").write_bytes(b"")
    (custom / "custom.rules.sig").write_text(json.dumps(k.bundle("", 9)))    # rules all deleted: signed empty set
    rules, info = rule_sync.verify_custom({})
    assert rules == b"" and info["version"] == 9                                 # its version is recorded
    (custom / "custom.rules").write_bytes(RULE.encode())                          # replay an older bundle over it
    (custom / "custom.rules.sig").write_text(json.dumps(k.bundle(RULE, 8)))
    with pytest.raises(rs.RuleSigError, match="rollback"):
        rule_sync.verify_custom({info["key"]: 9})
    (custom / "custom.rules").write_bytes(b"")                                    # empty file with no signature
    (custom / "custom.rules.sig").unlink()
    assert rule_sync.verify_custom({}) == (b"", None)


def test_tc210_fixed_lab_hosts_cannot_be_taken_by_dynamic_addresses():
    import ipaddress
    import yaml
    doc = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    cfg = doc["networks"]["lab"]["ipam"]["config"][0]
    dynamic = ipaddress.ip_network(cfg["ip_range"])
    nets = [s["networks"] for s in doc["services"].values() if isinstance(s.get("networks"), dict)]
    fixed = [ipaddress.ip_address(n["ipv4_address"]) for ns in nets for n in ns.values()
             if isinstance(n, dict) and str(n.get("ipv4_address", "")).startswith("172.28.")]
    assert fixed and not any(ip in dynamic for ip in fixed), fixed
