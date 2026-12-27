"""v3.4 unit tests: report schedules, MTTD/MTTA/MTTR statistics, ATT&CK heatmap, PDF (TC-189 .. TC-193)."""
import io
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from nids_core import reports as R  # noqa: E402
from nids_core.correlation import TACTICS  # noqa: E402

UTC = timezone.utc


# TC-189 schedules ---------------------------------------------------------------------------------------------
def test_tc189_parse_schedules():
    s = R.parse_schedules("lab=every:60, daily=daily@06:30,weekly=weekly@MON/07:05")
    assert [(x.name, x.spec) for x in s] == [("lab", "every:60"), ("daily", "daily@06:30"), ("weekly", "weekly@mon/07:05")]
    assert R.parse_schedules("") == [] and R.parse_schedules(None) == []
    for bad in ("x=every:30", "x=every:abc", "x=daily@24:00", "x=daily@6:00", "x=weekly@funday/06:00",
                "x=hourly", "Bad Name=every:60", "a=every:60,a=every:120", "=every:60"):
        with pytest.raises(ValueError):
            R.parse_schedules(bad)


@pytest.mark.parametrize("spec,now,slot", [
    ("every:60", "2026-12-20T10:00:59", "2026-12-20T10:00:00"),
    ("every:60", "2026-12-20T10:01:00", "2026-12-20T10:01:00"),
    ("every:3600", "2026-12-20T10:59:59", "2026-12-20T10:00:00"),
    ("daily@06:00", "2026-12-20T05:59:59", "2026-12-19T06:00:00"),
    ("daily@06:00", "2026-12-20T06:00:00", "2026-12-20T06:00:00"),
    ("daily@06:00", "2026-12-20T23:00:00", "2026-12-20T06:00:00"),
    ("weekly@mon/06:00", "2026-12-21T06:00:00", "2026-12-21T06:00:00"),      # a Monday, on the dot
    ("weekly@mon/06:00", "2026-12-21T05:00:00", "2026-12-14T06:00:00"),      # Monday before 06:00: last week's
    ("weekly@mon/06:00", "2026-12-20T12:00:00", "2026-12-14T06:00:00"),      # Sunday
    ("weekly@sun/00:00", "2026-12-20T12:00:00", "2026-12-20T00:00:00"),
])
def test_tc189_latest_slot_and_period(spec, now, slot):
    s = R.parse_schedules(f"x={spec}")[0]
    got = s.latest_slot(datetime.fromisoformat(now).replace(tzinfo=UTC))
    assert got == datetime.fromisoformat(slot).replace(tzinfo=UTC)
    start, end = s.period(got)
    assert end == got and end - start == s.length
    later = got + s.length - timedelta(seconds=1)
    assert s.latest_slot(later) == got and s.latest_slot(got + s.length) == got + s.length   # one slot per length


# TC-190 statistics --------------------------------------------------------------------------------------------
def test_tc190_summary_and_human():
    assert R.summary([]) == {"n": 0, "mean": None, "median": None, "p90": None}
    assert R.summary([None]) == {"n": 0, "mean": None, "median": None, "p90": None}
    assert R.summary([-0.4, 2]) == {"n": 2, "mean": 1.0, "median": 1.0, "p90": 2}       # clock skew counts as 0
    s = R.summary([1, 2, 3, 4, 5, 6, 7, 8, 9, 100])
    assert s == {"n": 10, "mean": 14.5, "median": 5.5, "p90": 9}
    assert R.summary([7])["p90"] == 7 and R.summary([1, 2])["p90"] == 2
    assert [R.human(x) for x in (None, 4.04, 90, 5400, 2 * 86400)] == ["–", "4.0 s", "1.5 min", "1.5 h", "2.0 d"]


# TC-191 heatmap -----------------------------------------------------------------------------------------------
def test_tc191_heatmap_shape_order_and_shading():
    hm = R.heatmap([{"tactic": "Initial Access", "technique": "T1190", "technique_name": "Exploit", "findings": 40, "incidents": 2},
                    {"tactic": None, "technique": "T1071", "technique_name": None, "findings": 3, "incidents": 1},
                    {"tactic": "Initial Access", "technique": "T1189", "technique_name": "Drive-by", "findings": 40, "incidents": 1},
                    {"tactic": "Not A Tactic", "technique": "T9999", "findings": 5}])
    assert [t["name"] for t in hm["tactics"]] == list(TACTICS)                     # every tactic, kill-chain order
    ia = next(t for t in hm["tactics"] if t["name"] == "Initial Access")
    assert [x["technique"] for x in ia["techniques"]] == ["T1189", "T1190"] and ia["findings"] == 80 and ia["id"] == "TA0001"
    c2 = next(t for t in hm["tactics"] if t["name"] == "Command and Control")
    assert c2["techniques"][0]["name"] == "Application Layer Protocol"            # filled from the mapping
    assert hm["max"] == 40
    assert R.heatmap([])["max"] == 0
    fills = [R.shade(n, 100)[0] for n in (1, 10, 30, 60, 100)]
    assert fills == sorted(fills, key=R.RAMP.index) and fills[-1] == R.RAMP[-1]   # more is never lighter
    assert R.shade(1, 100)[0] != R.shade(0, 100)[0]                                # one finding still shows
    assert R.shade(0, 0) == ("#f4f4f4", "#6b6b6b")
    assert R.shade(100, 100)[1] == "#ffffff" and R.shade(1, 100)[1] == "#111111"


# TC-192 PDF ---------------------------------------------------------------------------------------------------
def sample(title="Exploit <script> & C2"):
    end = datetime(2026, 12, 20, 6, tzinfo=UTC)
    start = end - timedelta(days=1)
    return {"period": {"start": start.isoformat(), "end": end.isoformat()},
            "incidents": {"total": 3, "high_risk": 1, "top": [{"id": "x", "title": title, "risk": 88, "status": "open",
                                                               "tactics": ["Initial Access"], "alerts": 12,
                                                               "first_seen": start.isoformat()}]},
            "mttd": R.summary([2.5, 4, 10]), "mtta": R.summary([]), "mttr": R.summary([3600]),
            "heatmap": R.heatmap([{"tactic": "Initial Access", "technique": "T1190", "technique_name": "Exploit Public-Facing Application",
                                   "findings": 40, "incidents": 2}]),
            "unmapped_findings": 5, "cases": {"opened": {"P1": 1}, "resolved": 1, "sla_breaches": 0},
            "response": {"proposed": 2, "by_status": {}, "applied": 1},
            "alerts": {"available": True, "total": 50, "by_severity": {"1": 50},
                       "top_rules": [{"sid": 1000003, "signature": "SQLi & <x>", "n": 50}],
                       "top_sources": [{"ip": "172.28.0.66", "n": 50, "rules": 1}]}}, end


def text_of(pdf: bytes):
    import pypdf
    r = pypdf.PdfReader(io.BytesIO(pdf))
    return r, "\n".join(p.extract_text() for p in r.pages)


def test_tc192_pdf_has_the_numbers_the_heatmap_and_safe_text():
    d, end = sample()
    pdf, pages = R.render_pdf(d, "lab (every:60)", end)
    assert pdf.startswith(b"%PDF-") and pages == 2
    r, text = text_of(pdf)
    assert len(r.pages) == 2
    assert r.pages[0].mediabox.height > r.pages[0].mediabox.width                  # summary: portrait
    assert r.pages[1].mediabox.width > r.pages[1].mediabox.height                  # heatmap: landscape
    for want in ("NIDS security report: lab (every:60)", "2026-12-19 06:00", "MTTD", "5.5 s", "10.0 s", "MTTR", "1.0 h",
                 "Exploit <script> & C2", "SQLi & <x>", "172.28.0.66", "MITRE ATT&CK heatmap", "T1190", "40 (2)",
                 "Reconnaissance", "Impact", "page 2"):
        assert want in text, want
    assert "ATT&CK;" not in text
    assert r.metadata.title == "NIDS report: lab (every:60)"


def test_tc192_pdf_without_data_or_event_store():
    d, end = sample()
    d.update(incidents={"total": 0, "high_risk": 0, "top": []}, heatmap=R.heatmap([]), alerts={"available": False},
             mttd=R.summary([]), mttr=R.summary([]))
    _, text = text_of(R.render_pdf(d, "empty", end)[0])
    assert "No incidents in this period." in text and "Alert statistics unavailable" in text
    assert "No findings mapped to ATT&CK in this period." in text


def test_tc192_alert_section_degrades_when_clickhouse_fails():
    class Broken:
        def query(self, *a, **k):
            raise RuntimeError("connection refused")
    out = R.alerts_section(Broken(), datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 2, tzinfo=UTC))
    assert out["available"] is False and "refused" in out["error"]
    assert R.alerts_section(None, datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 2, tzinfo=UTC)) == {"available": False}


# TC-193 reporter wiring ---------------------------------------------------------------------------------------
def test_tc193_reporter_config_metrics_and_schema():
    sys.path.insert(0, str(ROOT / "services" / "reporter"))
    import reporter
    from nids_core import metrics
    cfg = reporter.Config({"NIDS_REPORT_SCHEDULES": "lab=every:60,daily=daily@06:00"})
    assert [s.name for s in cfg.schedules] == ["lab", "daily"] and cfg.ch_user == "hunter"
    svc = reporter.Reporter(cfg, store=object(), ch=object())
    text = metrics.render("nids_reporter", svc.stats.snapshot())
    assert 'nids_reporter_slot_lag_seconds{key="lab"} 0' in text and "nids_reporter_generated 0" in text
    with pytest.raises(ValueError):
        reporter.Config({"NIDS_REPORT_SCHEDULES": "lab=every:5"})
    assert "CREATE UNIQUE INDEX IF NOT EXISTS reports_slot_idx ON reports (schedule, period_end) WHERE schedule IS NOT NULL" in R.SCHEMA


def test_tc193_wiring_roles_compose_and_console():
    import yaml
    sys.path.insert(0, str(ROOT / "api"))
    from app.security import PERMISSIONS
    assert "reports:read" in PERMISSIONS["viewer"] and "reports:write" not in PERMISSIONS["viewer"]
    assert "reports:write" in PERMISSIONS["analyst"]
    svc = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    env = svc["reporter"]["environment"]
    assert env["NIDS_CH_USER"] == "hunter" and "lab=every:60" in env["NIDS_REPORT_SCHEDULES"]
    assert "USER reporter" in (ROOT / "services/reporter/Dockerfile").read_text(encoding="utf-8")
    app = (ROOT / "web-ui/src/App.tsx").read_text(encoding="utf-8")
    assert 'can(session, "reports:read")' in app and "<ReportsPage" in app
    css = (ROOT / "web-ui/src/styles.css").read_text(encoding="utf-8")
    assert css.count("--heat-5:") == 2                                  # light and dark scales
