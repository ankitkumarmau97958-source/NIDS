"""v1.4 unit tests (no Docker): dedup keys, suppression matching, RBAC permission matrix, group notifications."""
import copy
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in ("api", "services/alerter", "tools"):
    sys.path.insert(0, str(ROOT / p))

import alerter  # noqa: E402
from app.notifier import format_message  # noqa: E402
from app.security import ALL_PERMISSIONS, PERMISSIONS, ROLES, has_perm  # noqa: E402
from nids_core.alerting import (dedup_key, group_fields, is_finding, matching_suppression,  # noqa: E402
                                rule_uid, validate_suppression)

GOLD = ROOT / "tests" / "contracts" / "expected"
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def gold(name):
    return json.loads((GOLD / f"{name}.json").read_text())


def ti_finding(ioc_type="domain", value="badcorp.test"):
    ev = copy.deepcopy(gold("eve_sqli_internal"))
    ev["finding_info"]["analytic"] = {"uid": "3000002", "name": "TI match"}
    ev["threat_intel"] = {"ioc": {"type": ioc_type, "value": value}}
    return ev


def sup(**kw):
    base = {"id": 1, "rule_uid": None, "src_cidr": None, "dst_cidr": None, "expires_at": NOW + timedelta(days=1)}
    return {**base, **kw}


# TC-80 dedup identity ------------------------------------------------------------------------------
def test_tc80_finding_detection():
    assert is_finding(gold("eve_sqli_internal")) and is_finding(gold("zeek_notice"))
    assert not is_finding(gold("zeek_conn")) and not is_finding({"class_uid": 2004}) and not is_finding([])


def test_tc80_rule_uid_suricata_zeek_ti():
    ev = gold("eve_sqli_internal")
    assert rule_uid(ev) == str(ev["finding_info"]["analytic"]["uid"])
    assert rule_uid(gold("zeek_notice")) == str(gold("zeek_notice")["finding_info"]["analytic"]["uid"])
    assert rule_uid(ti_finding()) == "3000002|domain:badcorp.test"


def test_tc80_dedup_key_stable_and_discriminating():
    a = gold("eve_sqli_internal")
    b = copy.deepcopy(a)
    b["time"] += 5000
    b["metadata"]["uid"] = "other"
    b["src_endpoint"]["port"] = 55555                # source port churn must not split a storm
    assert dedup_key(a) == dedup_key(b) and len(dedup_key(a)) == 32
    for mutate in (lambda e: e["src_endpoint"].__setitem__("ip", "10.9.9.9"),
                   lambda e: e["dst_endpoint"].__setitem__("ip", "10.9.9.8"),
                   lambda e: e["finding_info"]["analytic"].__setitem__("uid", "42")):
        c = copy.deepcopy(a)
        mutate(c)
        assert dedup_key(c) != dedup_key(a)
    assert dedup_key(ti_finding("domain", "a.test")) != dedup_key(ti_finding("domain", "b.test"))


def test_tc80_group_fields():
    ev = gold("eve_sqli_internal")
    g = group_fields(ev)
    assert g["sid"] == int(ev["finding_info"]["analytic"]["uid"]) and g["engine"] == ev["metadata"]["log_name"]
    assert g["severity"] in (1, 2, 3, 4) and g["ts"].tzinfo is timezone.utc
    assert g["ts"] == datetime.fromtimestamp(ev["time"] / 1000, tz=timezone.utc)
    assert group_fields(gold("zeek_notice"))["sid"] is None            # non-numeric analytic uid
    assert group_fields(ti_finding())["sid"] == 3000002


# TC-81 suppression matching ------------------------------------------------------------------------
def test_tc81_suppression_rule_and_cidr():
    g = {"rule_uid": "1000003", "src_ip": "172.28.0.50", "dst_ip": "172.28.0.10"}
    assert matching_suppression(g, [sup(rule_uid="1000003")], NOW)["id"] == 1
    assert matching_suppression(g, [sup(rule_uid="1000004")], NOW) is None
    assert matching_suppression(g, [sup(src_cidr="172.28.0.0/24")], NOW)
    assert matching_suppression(g, [sup(src_cidr="10.0.0.0/8")], NOW) is None
    assert matching_suppression(g, [sup(rule_uid="1000003", dst_cidr="172.28.0.11/32")], NOW) is None
    assert matching_suppression(g, [sup(src_cidr="fc00::/7")], NOW) is None        # family mismatch
    assert matching_suppression(g, [sup(id=1, rule_uid="x"), sup(id=2, dst_cidr="172.28.0.10")], NOW)["id"] == 2


def test_tc81_suppression_expiry_and_ti_base_rule():
    g = {"rule_uid": "3000002|domain:badcorp.test", "src_ip": "172.28.0.50", "dst_ip": "8.8.8.8"}
    assert matching_suppression(g, [sup(rule_uid="3000002")], NOW)                     # whole TI rule
    assert matching_suppression(g, [sup(rule_uid="3000002|domain:badcorp.test")], NOW)
    assert matching_suppression(g, [sup(rule_uid="3000002|domain:other.test")], NOW) is None
    assert matching_suppression(g, [sup(rule_uid="3000002", expires_at=NOW)], NOW) is None


def test_tc81_validate_suppression():
    assert validate_suppression(" 1000003 ", "", None) == ("1000003", None, None)
    assert validate_suppression(None, "172.28.0.5", None) == (None, "172.28.0.5/32", None)
    assert validate_suppression(None, None, "10.1.2.3/8") == (None, None, "10.0.0.0/8")
    for bad in ((None, None, None), ("", " ", None), (None, "not-an-ip", None), ("a\nb", None, None),
                ("x" * 301, None, None)):
        with pytest.raises(ValueError):
            validate_suppression(*bad)


# TC-82 alerter extraction ---------------------------------------------------------------------------
def test_tc82_extract():
    ev = gold("eve_sqli_internal")
    g, doc = alerter.extract(json.dumps(ev, separators=(",", ":")).encode())
    assert g["dedup_key"] == dedup_key(ev) and doc == ev
    assert alerter.extract(json.dumps(gold("zeek_conn"), separators=(",", ":")).encode()) is None
    assert alerter.extract(b'{"class_uid":2004, broken') is None
    assert alerter.extract(b'{"class_uid":2004,"finding_info":{}}') is None           # missing fields


# TC-83 RBAC permission matrix -----------------------------------------------------------------------
def test_tc83_roles_are_nested():
    assert set(PERMISSIONS) == set(ROLES)
    assert PERMISSIONS["viewer"] < PERMISSIONS["analyst"] < PERMISSIONS["admin"] == ALL_PERMISSIONS
    assert all(p.endswith(":read") for p in PERMISSIONS["viewer"])
    assert not any(p.endswith(":delete") for p in PERMISSIONS["analyst"])
    assert has_perm("analyst", "groups:triage") and not has_perm("viewer", "groups:triage")
    assert not has_perm("nobody", "alerts:read")
    with pytest.raises(ValueError):
        has_perm("admin", "alerts:raed")


def test_tc83_every_endpoint_names_a_known_permission():
    src = (ROOT / "api" / "app" / "main.py").read_text()
    routes = re.findall(r'@app\.(get|post|put|patch|delete)\("([^"]+)"[^\n]*\)\ndef \w+\((.*?)\):\n', src, re.S)
    assert len(routes) >= 30
    public = {"/health", "/api/v1/auth/login", "/api/v1/auth/token",
              "/api/v1/auth/sso", "/api/v1/auth/sso/exchange"}         # v4.3: how to sign in / finish signing in
    for method, path, sig in routes:
        if path in public:
            continue
        perms = re.findall(r'perm\("([^"]+)"\)', sig)
        if path == "/api/v1/auth/me":
            assert "Depends(READ)" in sig
            continue
        assert len(perms) == 1, f"{method.upper()} {path} must declare exactly one permission"
        assert perms[0] in ALL_PERMISSIONS, f"{path}: unknown permission {perms[0]}"
        if method != "get":
            assert not perms[0].endswith(":read"), f"{method.upper()} {path} is a write behind a read permission"


# TC-84 group notifications --------------------------------------------------------------------------
def test_tc84_format_message_for_groups():
    grp = {"severity": 1, "signature": "SQLi attempt", "sid": 1000003, "rule_uid": "1000003", "src_ip": "172.28.0.50",
           "dst_ip": "172.28.0.10", "dst_port": 80, "first_seen": NOW, "count": 312}
    subject, text = format_message([grp], 10, "http://ui")
    assert subject == "[NIDS] 1 high-severity alert"
    assert "[HIGH]" in text and "(sid 1000003)" in text and "×312" in text and "172.28.0.50" in text
    assert "172.28.0.10:80" in text
    _, one = format_message([{**grp, "count": 1}], 10, "http://ui")
    assert "×" not in one
    _, ti = format_message([{**grp, "sid": None, "rule_uid": "Scan::Port_Scan"}], 10, "http://ui")
    assert "(sid Scan::Port_Scan)" in ti
