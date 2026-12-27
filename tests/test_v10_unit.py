"""v1.0 unit tests (no Docker): custom-rule linting, notification formatting."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))

from app.notifier import format_message  # noqa: E402
from app.rules import RuleError, lint  # noqa: E402

GOOD = ('alert http any any -> $HOME_NET any (msg:"CUSTOM test"; flow:established,to_server; '
        'http.uri; content:"/probe"; classtype:web-application-attack; sid:1100001; rev:1;)')


# TC-39 rule lint ------------------------------------------------------------------------
def test_tc39_lint_accepts_valid_rule():
    p = lint("  " + GOOD + "  ")
    assert p == {"rule": GOOD, "sid": 1100001, "msg": "CUSTOM test"}


@pytest.mark.parametrize("rule,err", [
    (GOOD.replace("sid:1100001", "sid:1000003"), "sid must be in"),          # collides with shipped rules
    (GOOD.replace("sid:1100001", "sid:2008538"), "sid must be in"),          # ET range
    (GOOD.replace('msg:"CUSTOM test"; ', ""), "msg"),
    (GOOD.replace(" rev:1;", ""), "rev"),
    (GOOD.replace(" classtype:web-application-attack;", ""), "classtype"),
    (GOOD + "\n" + GOOD, "single line"),
    (GOOD.replace('content:"/probe";', 'lua:evil.lua;'), "lua"),
    (GOOD.replace('content:"/probe";', 'dataset:set,ips,type string,load /etc/passwd;'), "dataset"),
    ("hello world", "not a valid rule"),
    ("alert http any any -> any any msg:x", "not a valid rule"),
])
def test_tc39_lint_rejects(rule, err):
    with pytest.raises(RuleError, match=err):
        lint(rule)


# TC-40 notification formatting ------------------------------------------------------------
def _alert(i, sev=1):
    return {"severity": sev, "signature": f"SIG {i}", "sid": 1000000 + i, "src_ip": "203.0.113.9",
            "src_port": 40000 + i, "dest_ip": "172.28.0.10", "dest_port": 80, "ts": "2026-12-16 06:00:00"}


def test_tc40_message_groups_and_truncates():
    subject, text = format_message([_alert(i) for i in range(15)], 10, "http://ui")
    assert subject == "[NIDS] 15 high-severity alerts"
    assert text.count("• [HIGH]") == 10 and "… and 5 more" in text
    assert "203.0.113.9:40000 -> 172.28.0.10:80" in text and "http://ui" in text
    subject1, _ = format_message([_alert(1)], 10, "http://ui")
    assert subject1 == "[NIDS] 1 high-severity alert"
