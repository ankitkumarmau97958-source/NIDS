"""v4.3 integration tests: signed rule bundles, mTLS with Vault PKI, tamper-evident audit (TC-211 .. TC-213).

Gate (TC-211): "Unsigned rules rejected". A rule uploaded the normal way is signed by Vault and runs on both
sensors. Rules written straight onto a sensor's shared volume are refused by the engine: unsigned, tampered
after signing, or an older genuinely signed bundle replayed. So is a forged bundle planted in the fleet's own
database (what a compromised fleet would serve), which both sensors refuse. In every case the engine keeps
its last good rules, the refusal reason reaches the fleet status, and the refused rule never fires.
"""
import base64
import contextlib
import json
import random
import time
import uuid

import grpc
import httpx
import pytest

import lab
from nids_core.fleetpb import fleet_pb2, fleet_pb2_grpc

S1, S2 = "sensor-lab-01", "sensor-lab-02"
T1, T2 = "172.28.0.10", "172.29.0.10"
MARK = uuid.uuid4().hex[:8]
FORGED_SIG = base64.b64encode(b"x" * 64).decode()


def login(username, password):
    c = httpx.Client(base_url=lab.API_URL, timeout=400)
    r = c.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    c.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
    c.username = username
    return c


@pytest.fixture(scope="module")
def admin(lab_ch):
    with contextlib.closing(login(lab.ADMIN_USER, lab.ADMIN_PASSWORD)) as c:
        yield c


def wait_for(fn, timeout, every=1.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        v = fn()
        if v:
            return v
        time.sleep(every)
    return fn()


def rule(tag: str, sid: int) -> str:
    return (f'alert http any any -> $HOME_NET any (msg:"NIDS SIGNED probe {tag}"; flow:established,to_server; '
            f'http.uri; content:"/sig-{tag}"; classtype:web-application-attack; sid:{sid}; rev:1;)')


def fires(ch, sid: int, sensor: str, timeout: float) -> bool:
    return bool(wait_for(lambda: int(ch.scalar("SELECT count() AS n FROM nids.alerts WHERE sid = {s:UInt32} "
                                               "AND sensor_id = {x:String}", {"s": sid, "x": sensor})) > 0, timeout, 2))


def sensor(admin, sid: str) -> dict:
    return {s["sensor_id"]: s for s in admin.get("/api/v1/sensors").json()["items"]}[sid]


def sh(service: str, cmd: str) -> str:
    r = lab.exec_in(service, cmd, timeout=120)
    assert r.returncode == 0, (cmd, r.stdout, r.stderr)
    return r.stdout


def write_custom(service: str, rules: str, sig: dict | None):
    """What an attacker with write access to the sensor's shared /custom volume could do."""
    b64 = base64.b64encode(rules.encode()).decode()
    cmd = f"echo {b64} | base64 -d > /custom/custom.rules.x && "
    if sig is None:
        cmd += "rm -f /custom/custom.rules.sig && "
    else:
        cmd += f"echo {base64.b64encode(json.dumps(sig).encode()).decode()} | base64 -d > /custom/custom.rules.sig && "
    cmd += "mv /custom/custom.rules.x /custom/custom.rules"
    sh(service, cmd)


def applied(service: str) -> dict:
    return json.loads(sh(service, "cat /custom/applied.json"))


def sql(statement: str) -> tuple[int, str]:
    """Run SQL as the database owner (base64 through the shell: no quoting surprises)."""
    b64 = base64.b64encode(statement.encode()).decode()
    r = lab.exec_in("postgres", f"echo {b64} | base64 -d | psql -U nids -d nids -v ON_ERROR_STOP=1 -tA -q", timeout=60)
    return r.returncode, (r.stdout + r.stderr).strip()


# TC-211 (release gate) unsigned rules rejected ------------------------------------------------------------------
def test_tc211_gate_unsigned_rules_rejected(lab_ch, admin):
    fs = lab.fleet_stats()
    assert fs["mtls"] is True and not fs.get("sign_error"), fs
    base = 1_190_000 + random.randint(0, 2_400) * 4             # API range 1100000-1199999; v1.5 tests use < 1190000
    good, evil, forged = base, base + 1, base + 2
    # 1. the normal path: uploaded -> signed by Vault transit -> verified and loaded on both sensors
    r = admin.post("/api/v1/rules", json={"rule": rule(f"good-{MARK}", good)})
    assert r.status_code == 201 and r.json()["applied"] is True, r.text
    sig_a = json.loads(sh("sensor-live", "cat /custom/custom.rules.sig"))
    rules_a = sh("sensor-live", "cat /custom/custom.rules")
    assert sig_a["format"] == "nids-rules-v1" and sig_a["version"] >= 1 and sig_a["signature"]
    assert f"sid:{good};" in rules_a and applied("sensor-live")["ok"]
    lab.exec_in("attacker", f"curl -s -o /dev/null http://{T1}/sig-good-{MARK}")
    lab.exec_in("attacker2", f"curl -s -o /dev/null http://{T2}/sig-good-{MARK}")
    assert fires(lab_ch, good, S1, 60) and fires(lab_ch, good, S2, 60), "signed rule must run on both sensors"

    try:
        # 2. rules dropped onto the shared volume: refused by the engine, whatever the signature file says.
        #    The agent is paused meanwhile (it would otherwise repair the volume within seconds).
        evil_rules = rules_a + rule(f"evil-{MARK}", evil) + "\n"
        lab.compose("pause", "sensor-agent")
        try:
            for case, sig, reason in (("tampered", sig_a, "tampered"), ("unsigned", None, "unsigned")):
                write_custom("sensor-live", evil_rules, sig)
                got = wait_for(lambda: (a := applied("sensor-live"))["ok"] is False and reason in a["error"] and a, 20, 0.5)
                assert got, (case, applied("sensor-live"))
            lab.exec_in("attacker", f"curl -s -o /dev/null http://{T1}/sig-evil-{MARK}")
            lab.exec_in("attacker", f"curl -s -o /dev/null http://{T1}/sig-good-{MARK}?again")
            time.sleep(15)
            assert not fires(lab_ch, evil, S1, 1), "an unsigned rule ran"
            n_good = int(lab_ch.scalar("SELECT count() AS n FROM nids.alerts WHERE sid = {s:UInt32} "
                                       "AND sensor_id = {x:String}", {"s": good, "x": S1}))
            assert n_good >= 2, "the engine must keep its last good (signed) rules"
        finally:
            lab.compose("unpause", "sensor-agent")
        # back, the agent first reports the refusal to the fleet, then puts the genuine bundle back
        st = wait_for(lambda: (x := sensor(admin, S1))["applied_ok"] is False and "unsigned" in x["applied_error"] and x, 30, 0.5)
        assert st, sensor(admin, S1)
        assert wait_for(lambda: sensor(admin, S1)["rules_in_sync"], 60), sensor(admin, S1)
        assert sh("sensor-live", "cat /custom/custom.rules") == rules_a

        # 3. a forged bundle in the fleet's own database (compromised fleet): both sensors refuse it
        forged_rule = rule(f"forged-{MARK}", forged).replace("'", "''")
        code, out = sql(
            f"INSERT INTO custom_rules (sid, msg, rule, created_by) VALUES ({forged}, 'forged', '{forged_rule}', 'intruder');\n"
            # the desired ruleset exactly as the fleet renders it, with a junk signature, as the newest version
            "INSERT INTO rule_bundles (version, sha256, count, body, signature, key_version) "
            "SELECT (SELECT coalesce(max(version), 0) + 1000 FROM rule_bundles), "
            f"encode(sha256(convert_to(b, 'UTF8')), 'hex'), n, b, '{FORGED_SIG}', 1 FROM "
            "(SELECT string_agg(btrim(rule) || chr(10), '' ORDER BY sid) AS b, count(*) AS n "
            "FROM custom_rules WHERE enabled) q RETURNING sha256;")
        assert code == 0, out
        desired = out.split()[-1]
        assert len(desired) == 64, out
        for sid_ in (S1, S2):
            st = wait_for(lambda s=sid_: (x := sensor(admin, s))["applied_sha"] == desired and not x["applied_ok"]
                          and "bad signature" in x["applied_error"] and x, 60)
            assert st, (sid_, sensor(admin, sid_))
        lab.exec_in("attacker", f"curl -s -o /dev/null http://{T1}/sig-forged-{MARK}")
        lab.exec_in("attacker2", f"curl -s -o /dev/null http://{T2}/sig-forged-{MARK}")
        time.sleep(15)
        assert not fires(lab_ch, forged, S1, 1) and not fires(lab_ch, forged, S2, 1), "a forged bundle ran"
    finally:
        sql(f"DELETE FROM rule_bundles WHERE signature = '{FORGED_SIG}'")
        sql(f"DELETE FROM custom_rules WHERE sid = {forged}")
        d = admin.delete(f"/api/v1/rules/{good}")
        assert d.status_code == 200 and d.json()["applied"] is True, d.text

    # 4. replaying the older, genuinely signed bundle A after B replaced it: refused as a rollback
    sig_b = json.loads(sh("sensor-live", "cat /custom/custom.rules.sig"))
    assert sig_b["version"] > sig_a["version"]
    lab.compose("pause", "sensor-agent")
    try:
        write_custom("sensor-live", rules_a, sig_a)
        got = wait_for(lambda: (a := applied("sensor-live"))["ok"] is False and "rollback" in a["error"] and a, 20, 0.5)
        assert got, applied("sensor-live")
    finally:
        lab.compose("unpause", "sensor-agent")
    assert wait_for(lambda: sensor(admin, S1)["rules_in_sync"], 60), sensor(admin, S1)     # agent restores B


# TC-212 mutual TLS: the certificate is the sensor's identity ---------------------------------------------------
def test_tc212_fleet_requires_mtls_and_binds_identity(lab_ch):
    md = (("x-nids-token", lab.FLEET_TOKEN),)
    hb = fleet_pb2.HeartbeatRequest(sensor_id=S1)
    # plaintext and TLS without a client certificate: no handshake
    for ch in (grpc.insecure_channel(lab.FLEET_GRPC),
               grpc.secure_channel(lab.FLEET_GRPC, grpc.ssl_channel_credentials(
                   root_certificates=lab.issue_cert("sensor-x1")["issuing_ca"].encode()),
                   options=[("grpc.ssl_target_name_override", "fleet")])):
        with pytest.raises(grpc.RpcError) as e:
            fleet_pb2_grpc.FleetStub(ch).Heartbeat(hb, metadata=md, timeout=5)
        assert e.value.code() == grpc.StatusCode.UNAVAILABLE
    # a certificate from a CA the fleet does not trust
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import datetime
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, S1)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(hours=1)).sign(key, hashes.SHA256()))
    real = lab.issue_cert(S1)
    rogue = {"issuing_ca": real["issuing_ca"], "certificate": cert.public_bytes(serialization.Encoding.PEM).decode(),
             "private_key": key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()).decode()}
    with pytest.raises(grpc.RpcError) as e:
        fleet_pb2_grpc.FleetStub(lab.fleet_channel(S1, rogue)).Heartbeat(hb, metadata=md, timeout=5)
    assert e.value.code() == grpc.StatusCode.UNAVAILABLE
    # a genuine certificate for another sensor cannot act for this one
    before = lab.fleet_stats()["identity_mismatches"]
    with pytest.raises(grpc.RpcError) as e:
        fleet_pb2_grpc.FleetStub(lab.fleet_channel(S2)).Heartbeat(hb, metadata=md, timeout=5)
    assert e.value.code() == grpc.StatusCode.PERMISSION_DENIED and S2 in e.value.details()
    assert lab.fleet_stats()["identity_mismatches"] == before + 1
    # its own certificate works (and the enrollment token is still required on top)
    s1 = fleet_pb2_grpc.FleetStub(lab.fleet_channel(S1, real))
    rs = s1.GetRuleset(fleet_pb2.RulesetRequest(sensor_id=S1), metadata=md, timeout=10)
    assert rs.format == "nids-rules-v1" and rs.version >= 1 and rs.signature
    with pytest.raises(grpc.RpcError) as e:
        s1.Heartbeat(hb, metadata=(("x-nids-token", "wrong"),), timeout=5)
    assert e.value.code() == grpc.StatusCode.UNAUTHENTICATED
    # the sensor role cannot mint a certificate for the fleet's name
    with pytest.raises(Exception):
        lab.issue_cert("fleet")


# TC-213 tamper-evident, append-only audit log ------------------------------------------------------------------
def test_tc213_audit_log_is_append_only_and_tamper_evident(admin):
    admin.post("/api/v1/auth/login", json={"username": "nobody", "password": "x"})   # something to audit
    v = admin.get("/api/v1/audit/verify").json()
    assert v["ok"] and v["entries"] >= 2 and len(v["head"]) == 64, v
    seq = int(sql("SELECT max(seq) - 1 FROM audit_log")[1])
    for stmt in (f"UPDATE audit_log SET action = 'x' WHERE seq = {seq}", f"DELETE FROM audit_log WHERE seq = {seq}",
                 "TRUNCATE audit_log"):
        code, out = sql(stmt)
        assert code != 0 and "append-only" in out, (stmt, out)
    # a database superuser switches the guard off and edits one entry: verification points at it
    original = sql(f"SELECT detail::text FROM audit_log WHERE seq = {seq}")[1]
    tamper = ("ALTER TABLE audit_log DISABLE TRIGGER audit_append_only; "
              f"UPDATE audit_log SET detail = '{{\"forged\": true}}' WHERE seq = {seq}; "
              "ALTER TABLE audit_log ENABLE TRIGGER audit_append_only;")
    code, out = sql(tamper)
    assert code == 0, out
    try:
        v = admin.get("/api/v1/audit/verify").json()
        assert v["ok"] is False and v["broken_at"] == seq and "modified" in v["problem"], v
    finally:
        quoted = original.replace("'", "''")
        restore = ("ALTER TABLE audit_log DISABLE TRIGGER audit_append_only; "
                   f"UPDATE audit_log SET detail = '{quoted}'::jsonb WHERE seq = {seq}; "
                   "ALTER TABLE audit_log ENABLE TRIGGER audit_append_only;")
        code, out = sql(restore)
        assert code == 0, out
    assert admin.get("/api/v1/audit/verify").json()["ok"] is True
    entries = admin.get("/api/v1/audit", params={"limit": 5}).json()
    entries = entries["items"] if isinstance(entries, dict) else entries
    assert all(e["seq"] and len(e["hash"]) == 64 for e in entries)


# TC-214 SSO through Keycloak: MFA enforced, roles mapped, tokens verified -----------------------------------------
_used: dict = {}


def totp(secret: str) -> str:
    """RFC 6238 code for `secret`; waits for a fresh 30 s step if this secret already used the current one
    (Keycloak refuses a code twice, as it should)."""
    import hashlib as _h
    import hmac
    import struct
    step = int(time.time() // 30)
    if _used.get(secret) == step:
        time.sleep(30 - time.time() % 30 + 0.5)
        step = int(time.time() // 30)
    _used[secret] = step
    h = hmac.new(secret.encode(), struct.pack(">Q", step), _h.sha1).digest()
    o = h[-1] & 15
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 10 ** 6:06d}"


SSO = {"sso-analyst": ("SsoAnalyst-Pass-2026!", "NIDSLABTOTPANALYST01"),
       "sso-admin": ("SsoAdmin-Pass-2026!", "NIDSLABTOTPADMIN0001"),
       "sso-norole": ("SsoNorole-Pass-2026!", "NIDSLABTOTPNOROLE001")}


def kc_token(user: str, otp: str | None = "auto") -> httpx.Response:
    pw, secret = SSO[user]
    data = {"grant_type": "password", "client_id": "nids-cli", "username": user, "password": pw}
    if otp == "auto":
        data["otp"] = totp(secret)
    elif otp:
        data["otp"] = otp
    return httpx.post(f"{lab.KEYCLOAK_URL}/realms/nids/protocol/openid-connect/token", data=data, timeout=20)


def test_tc214_sso_requires_mfa_and_maps_roles(admin):
    cfg = httpx.get(f"{lab.API_URL}/api/v1/auth/sso", timeout=10).json()
    assert cfg["enabled"] and cfg["client_id"] == "nids-console"
    assert cfg["authorization_endpoint"] == f"{lab.KEYCLOAK_URL}/realms/nids/protocol/openid-connect/auth"
    # a password alone is not enough, nor a wrong code
    assert kc_token("sso-analyst", otp=None).status_code == 401
    assert kc_token("sso-analyst", otp="000000").status_code == 401
    # every user must enrol a second factor (kc-init made it a default required action)
    kc_admin = httpx.post(f"{lab.KEYCLOAK_URL}/realms/master/protocol/openid-connect/token",
                          data={"grant_type": "password", "client_id": "admin-cli", "username": "admin",
                                "password": "dev-only-keycloak-admin"}, timeout=20).json()["access_token"]
    ra = httpx.get(f"{lab.KEYCLOAK_URL}/admin/realms/nids/authentication/required-actions/CONFIGURE_TOTP",
                   headers={"Authorization": f"Bearer {kc_admin}"}, timeout=10).json()
    assert ra["enabled"] and ra["defaultAction"], ra
    # password + one-time code: a token the API accepts, with the role from the realm
    t = kc_token("sso-analyst")
    assert t.status_code == 200, t.text
    kc = {"Authorization": f"Bearer {t.json()['access_token']}"}
    me = httpx.get(f"{lab.API_URL}/api/v1/auth/me", headers=kc, timeout=10).json()
    assert me["username"] == "sso:sso-analyst" and me["role"] == "analyst" and "cases:write" in me["permissions"]
    assert httpx.get(f"{lab.API_URL}/api/v1/users", headers=kc, timeout=10).status_code == 403
    assert httpx.get(f"{lab.API_URL}/api/v1/alerts", headers=kc, params={"limit": 1}, timeout=30).status_code == 200
    ta = kc_token("sso-admin")
    assert httpx.get(f"{lab.API_URL}/api/v1/users", headers={"Authorization": f"Bearer {ta.json()['access_token']}"},
                     timeout=10).status_code == 200
    # an identity without a NIDS role gets nothing; a tampered token is not a token
    tn = kc_token("sso-norole")
    assert tn.status_code == 200
    assert httpx.get(f"{lab.API_URL}/api/v1/auth/me", headers={"Authorization": f"Bearer {tn.json()['access_token']}"},
                     timeout=10).status_code == 403
    forged = t.json()["access_token"][:-6] + "AAAAAA"
    assert httpx.get(f"{lab.API_URL}/api/v1/auth/me", headers={"Authorization": f"Bearer {forged}"}, timeout=10).status_code == 401
    # a code that Keycloak never issued cannot be exchanged for a session
    bad = httpx.post(f"{lab.API_URL}/api/v1/auth/sso/exchange", timeout=20,
                     json={"code": "not-a-real-authorization-code", "code_verifier": "v" * 43,
                           "redirect_uri": f"{lab.UI_URL}/"})
    assert bad.status_code == 401
    log = admin.get("/api/v1/audit", params={"action": "sso_failed", "limit": 5}).json()
    assert log, "failed SSO must be audited"
    assert admin.get("/api/v1/auth/me").json()["username"] == lab.ADMIN_USER          # local accounts still work


# TC-215 console sign-in through Keycloak with a one-time code --------------------------------------------------
@pytest.fixture(scope="module")
def browser(lab_ch):
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    b = p.chromium.launch(channel="msedge", headless=True)
    yield b
    b.close()
    p.stop()


def test_tc215_console_sso_with_otp(browser, admin):
    page = browser.new_page(viewport={"width": 1400, "height": 1000})
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(lab.UI_URL)
    page.click("[data-testid=sso-login]")
    page.wait_for_url(f"{lab.KEYCLOAK_URL}/realms/nids/**", timeout=30000)
    page.fill("#username", "sso-admin")
    page.fill("#password", SSO["sso-admin"][0])
    page.click("#kc-login")
    page.wait_for_selector("#otp", timeout=30000)                   # second factor, always
    page.fill("#otp", totp(SSO["sso-admin"][1]))
    page.click("#kc-login")
    page.wait_for_url(f"{lab.UI_URL}/**", timeout=30000)
    page.wait_for_selector("[data-testid=alert-table]", timeout=30000)
    assert "code=" not in page.url                                  # the code does not linger in the address bar
    assert page.get_by_role("tab", name="Response").count() == 1    # admin permissions in the console
    log = admin.get("/api/v1/audit", params={"action": "sso_login", "limit": 20}).json()
    assert any(e["username"] == "sso:sso-admin" and e["detail"].get("role") == "admin" for e in log), log
    page.screenshot(path=str(lab.ROOT / "data" / "output" / "ui-sso.png"))
    assert not errors, errors
    page.close()
