"""v3.1 unit tests: case management - workflow, priority, SLA (TC-161 .. TC-163).

The store (assignment, comments, timeline, SLA sweeper, auto-open by the correlator) runs against PostgreSQL in
test_v31_live.py.
"""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nids_core import cases  # noqa: E402

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


# TC-161 workflow -------------------------------------------------------------------------------------
def test_tc161_every_allowed_transition_and_no_other():
    allowed = {(a, b) for a, bs in cases.TRANSITIONS.items() for b in bs}
    for a in cases.STATUSES:
        for b in cases.STATUSES:
            res = "true_positive" if b == "resolved" else None
            if (a, b) in allowed:
                cases.check_transition(a, b, res)
            else:
                with pytest.raises(cases.CaseError):
                    cases.check_transition(a, b, res)
    assert set(cases.TRANSITIONS) == set(cases.STATUSES)
    # every status can reach closed, and a closed case can be reopened
    for s in cases.STATUSES:
        seen, todo = {s}, [s]
        while todo:
            for n in cases.TRANSITIONS[todo.pop()]:
                if n not in seen:
                    seen.add(n)
                    todo.append(n)
        assert "closed" in seen or s == "closed"
    assert "in_progress" in cases.TRANSITIONS["closed"]


def test_tc161_resolution_required_and_errors_carry_http_status():
    with pytest.raises(cases.CaseError) as e:
        cases.check_transition("in_progress", "resolved", None)
    assert e.value.status == 422
    with pytest.raises(cases.CaseError):
        cases.check_transition("in_progress", "resolved", "maybe")
    with pytest.raises(cases.Conflict) as e:
        cases.check_transition("new", "closed", None)
    assert e.value.status == 409
    with pytest.raises(cases.Conflict):
        cases.check_transition("new", "new", None)
    with pytest.raises(cases.CaseError):
        cases.check_transition("new", "deleted", None)
    assert cases.NotFound.status == 404
    for r in cases.RESOLUTIONS:
        cases.check_transition("on_hold", "resolved", r)


# TC-162 priority and SLA configuration ------------------------------------------------------------------
def test_tc162_priority_follows_risk():
    assert [cases.priority_for(r) for r in (100, 85, 84, 70, 69, 40, 39, 0)] == \
        ["P1", "P1", "P2", "P2", "P3", "P3", "P4", "P4"]
    assert sorted(cases.PRIORITIES) == list(cases.PRIORITIES)          # string order = urgency order


def test_tc162_sla_parsing():
    assert cases.parse_sla(None) == cases.DEFAULT_SLA
    s = cases.parse_sla(" p1=60/600 , P4=10/20")
    assert s["P1"] == (60, 600) and s["P4"] == (10, 20) and s["P2"] == cases.DEFAULT_SLA["P2"]
    for bad in ("P9=1/2", "P1=60", "P1=a/b", "P1=600/60", "P1=0/10", "nonsense"):
        with pytest.raises(ValueError):
            cases.parse_sla(bad)
    ack, res = zip(*cases.DEFAULT_SLA.values())
    assert list(ack) == sorted(ack) and list(res) == sorted(res)   # more urgent = shorter


# TC-163 SLA clocks --------------------------------------------------------------------------------------
def case(**kw):
    c = {"acknowledged_at": None, "resolved_at": None, "hold_since": None,
         "ack_due": T0 + timedelta(minutes=15), "resolve_due": T0 + timedelta(hours=4)}
    c.update(kw)
    return c


def test_tc163_pending_met_and_breached():
    s = cases.sla_state(case(), T0 + timedelta(minutes=5))
    assert s["ack"]["state"] == "pending" and s["ack"]["remaining"] == 600
    assert s["resolve"]["state"] == "pending"
    s = cases.sla_state(case(), T0 + timedelta(minutes=20))
    assert s["ack"]["state"] == "breached" and s["ack"]["remaining"] == -300
    s = cases.sla_state(case(acknowledged_at=T0 + timedelta(minutes=10)), T0 + timedelta(hours=9))
    assert s["ack"]["state"] == "met" and s["resolve"]["state"] == "breached"
    s = cases.sla_state(case(acknowledged_at=T0 + timedelta(minutes=20), resolved_at=T0 + timedelta(hours=1)),
                        T0 + timedelta(days=9))
    assert s["ack"]["state"] == "breached" and s["resolve"]["state"] == "met"     # late ack stays breached


def test_tc163_hold_pauses_the_resolution_clock():
    held = case(acknowledged_at=T0, hold_since=T0 + timedelta(hours=1))
    s = cases.sla_state(held, T0 + timedelta(hours=10))
    assert s["resolve"]["state"] == "pending" and s["resolve"]["paused"]
    assert s["resolve"]["remaining"] == 3 * 3600                                 # 3 h were left when it went on hold
    assert s["resolve"]["due"] == T0 + timedelta(hours=13)
    assert cases.sla_state({}, T0)["ack"]["state"] == "none"


# TC-163 wiring -----------------------------------------------------------------------------------------
def test_tc163_wiring_permissions_routes_compose_and_correlator():
    import yaml
    sys.path.insert(0, str(ROOT / "api"))
    sys.path.insert(0, str(ROOT / "services" / "correlator"))
    from app.security import PERMISSIONS
    import correlator
    assert "cases:read" in PERMISSIONS["viewer"] and "cases:write" not in PERMISSIONS["viewer"]
    assert "cases:write" in PERMISSIONS["analyst"]
    src = (ROOT / "api" / "app" / "main.py").read_text(encoding="utf-8")
    for route in ('"/api/v1/cases"', '"/api/v1/cases/{cid}"', '"/api/v1/cases/{cid}/assign"', '"/api/v1/cases/{cid}/status"',
                  '"/api/v1/cases/{cid}/comments"', '"/api/v1/cases/{cid}/incidents"', '"/api/v1/cases/assignees"'):
        assert route in src, route
    assert src.index('"/api/v1/cases/assignees"') < src.index('"/api/v1/cases/{cid}"')
    env = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]["correlator"]["environment"]
    assert "NIDS_CASE_AUTO_RISK" in env and "NIDS_CASE_SLA" in env
    cfg = correlator.Config()
    assert cfg.case_auto_risk == 70 and cfg.case_sla == cases.DEFAULT_SLA
    svc = correlator.Correlator(cfg)
    assert svc.store.on_merge == svc.cases.on_merge and svc.store.on_touched is not None
    rules = yaml.safe_load((ROOT / "ops/prometheus/alerts.yml").read_text(encoding="utf-8"))
    names = {r["alert"]: r for g in rules["groups"] for r in g["rules"]}
    assert "nids_correlator_cases_sla_breached" in names["CaseSlaBreached"]["expr"]
