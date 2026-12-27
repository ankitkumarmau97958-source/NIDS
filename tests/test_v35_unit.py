"""v3.5 unit tests: inline IPS guard (fail-open), engine config, rules, wiring (TC-199 .. TC-201)."""
import json
import socket
import sys
import tempfile
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nids_core import ipsguard as g  # noqa: E402


# TC-199 guard state machine and rulesets ------------------------------------------------------------------------
def test_tc199_starts_degraded_and_recovers_only_after_consecutive_good_checks():
    gd = g.Guard("open", fail_after=2, recover_after=3)
    assert gd.mode == "open"                                   # never queue to an engine that has not answered yet
    assert [gd.step(x) for x in (True, True, False, True, True)] == [None] * 5
    assert gd.step(True) == "inline" and gd.mode == "inline"
    assert gd.step(False) is None                              # one missed check is not an outage
    assert gd.step(True) is None and gd.step(False) is None
    assert gd.step(False) == "open"                            # two in a row: fail open
    assert gd.step(False) is None and gd.mode == "open"


def test_tc199_fail_closed_is_an_explicit_choice():
    gd = g.Guard("closed", fail_after=1, recover_after=1)
    assert gd.mode == "closed"
    assert gd.step(True) == "inline" and gd.step(False) == "closed"
    with pytest.raises(ValueError):
        g.Guard("maybe")


def test_tc199_rulesets_and_atomic_apply():
    inline = g.ruleset("inline", 3)
    assert "type filter hook forward priority 0; policy accept;" in inline
    assert "counter queue flags bypass to 3" in inline          # kernel accepts if no engine is bound
    assert "counter accept" in g.ruleset("open") and "counter drop" in g.ruleset("closed")
    for mode in ("inline", "open", "closed"):
        assert g.ruleset(mode).startswith(f"table inet {g.TABLE} {{") and "hook forward" in g.ruleset(mode)
    with pytest.raises(KeyError):
        g.ruleset("sideways")
    sent = []
    g.apply("open", 0, sent.append)
    assert len(sent) == 1                                       # one nft transaction
    assert sent[0].startswith(f"add table inet {g.TABLE}\ndelete table inet {g.TABLE}\ntable inet {g.TABLE} {{")


def test_tc199_service_switches_modes_and_counts():
    applied, health = [], iter([True, True, True, False, False, True, True, True])
    svc = g.Service({"NIDS_IPS_FAIL_AFTER": "2", "NIDS_IPS_RECOVER_AFTER": "3", "NIDS_IPS_QUEUE": "0"},
                    runner=applied.append, probe=lambda: next(health))
    svc.set_mode(svc.guard.mode)
    for _ in range(8):
        svc.tick()
    modes = [s.split('comment "nids-ips ')[1].split('"')[0] for s in applied]
    assert modes == ["open", "inline", "open", "inline"]
    st = svc.stats.snapshot()
    assert st["inline"] == 1 and st["mode"] == "inline" and st["engine_up"] == 1
    assert st["bypass_events"] == 2 and st["transitions"] == 4 and st["failed_checks"] == 2 and st["checks"] == 8


# TC-200 engine health probe over the unix-command protocol ------------------------------------------------------
def test_tc200_probe_speaks_the_suricata_socket_protocol():
    def engine(c, replies):
        for want, reply in replies:
            raw = c.recv(4096)
            assert raw.endswith(b"\n"), raw                          # Suricata 8 needs newline-terminated messages
            got = json.loads(raw)
            assert got == want, got
            c.sendall(reply[:5])                                      # split replies: the probe must reassemble
            c.sendall(reply[5:])
        c.close()
    for replies, ok in (([({"version": "0.2"}, b'{"return": "OK"}'),
                          ({"command": "uptime"}, b'{"return": "OK", "message": 42}')], True),
                        ([({"version": "0.2"}, b'{"return": "NOK", "message": "busy"}')], False),
                        ([({"version": "0.2"}, b'{"return": "OK"}'),
                          ({"command": "uptime"}, b'{"return": "NOK"}')], False)):
        a, b = socket.socketpair()
        a.settimeout(2)
        t = threading.Thread(target=engine, args=(b, replies), daemon=True)
        t.start()
        assert g.handshake(a) is ok
        a.close()
        t.join(2)
    a, b = socket.socketpair()                                        # engine closes mid-answer: not alive
    a.settimeout(2)
    b.close()
    with pytest.raises((ConnectionError, OSError)):
        g.handshake(a)


def test_tc200_probe_fails_closed_on_errors():
    assert g.engine_alive(str(ROOT / "no-such.sock"), timeout=0.2) is False


# TC-201 engine config, rules, wiring ----------------------------------------------------------------------------
def test_tc201_engine_script_rules_and_compose():
    import yaml
    sh = (ROOT / "sensor/ips.sh").read_text(encoding="utf-8")
    assert 'exec suricata -c "$CONF" -q' in sh and "fail-open: yes" in sh and "mode: accept" in sh
    rules = [r for r in (ROOT / "rules/ips.rules").read_text(encoding="utf-8").splitlines() if r and not r.startswith("#")]
    sids = [int(r.split("sid:")[1].split(";")[0]) for r in rules]
    assert len(sids) == len(set(sids)) and all(1100000 < s < 1200000 for s in sids)
    assert sum(r.startswith("drop ") for r in rules) >= 2
    local = (ROOT / "rules/local.rules").read_text(encoding="utf-8")
    assert not set(sids) & {int(x.split(";")[0]) for x in local.split("sid:")[1:]}
    svc = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    assert svc["ips-engine"]["network_mode"] == svc["ips-guard"]["network_mode"] == "service:ipsgw"
    assert svc["ips-guard"]["cap_drop"] == ["ALL"] and svc["ips-guard"]["cap_add"] == ["NET_ADMIN"]
    assert svc["ipsgw"]["sysctls"]["net.ipv4.ip_forward"] == "1"
    assert svc["vector-ips"]["environment"]["NIDS_SENSOR_ID"] == "sensor-ips-01"
    assert "ip route replace 172.31.0.0/24 via 172.30.0.2" in svc["attacker3"]["command"][2]
    assert "ip route replace 172.30.0.0/24 via 172.31.0.2" in svc["ips-web"]["command"][2]


def test_tc201_api_keep_alive_outlasts_pollers():
    # uvicorn's default 5 s keep-alive races clients that poll every ~5 s ("server disconnected without a response")
    cmd = (ROOT / "api/Dockerfile").read_text(encoding="utf-8").split('CMD ["uvicorn"')[1]
    t = cmd.split('"--timeout-keep-alive", "')[1].split('"')[0]
    assert int(t) >= 60
