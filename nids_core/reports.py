"""SOC reports (v3.4): MTTD / MTTA / MTTR, ATT&CK heatmap, PDF, on a schedule.

Definitions (all from PostgreSQL, so they agree with the console):
* MTTD - mean time to detect: from an incident's first finding (event time) to the moment the platform opened
         the incident. Covers capture, pipeline and correlation latency.
* MTTA - mean time to acknowledge: from a case's creation to its first move out of `new`.
* MTTR - mean time to resolve: from a case's creation to its resolution (time on hold included).
Each is reported as mean, median and 90th percentile, with the sample size, so a mean over three cases is not
mistaken for a trend.

ATT&CK heatmap: findings per technique in the period, under the technique's tactic, from the correlator's
incident_alerts. Findings without a technique (ML, anomaly, drift) are counted separately, as "unmapped".

Schedules (`NIDS_REPORT_SCHEDULES`, comma-separated name=spec):
    every:<seconds>          period = the last <seconds>, slots aligned to the epoch (lab: every:60)
    daily@HH:MM              period = the 24 h before HH:MM UTC
    weekly@<mon..sun>/HH:MM  period = the 7 days before that weekday's HH:MM UTC
A slot's report is created once: (schedule, period_end) is unique in PostgreSQL. A restart or a second replica
cannot produce it twice. After an outage only the latest missed slot is generated.
"""
from __future__ import annotations

import hashlib
import io
import math
import re
import statistics
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .correlation import TACTIC_IDS, TACTICS, TECHNIQUES

DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


# ------------------------------------------------------------------ schedules (pure, unit-tested)
@dataclass(frozen=True)
class Schedule:
    name: str
    kind: str                 # every | daily | weekly
    seconds: int = 0          # every
    hour: int = 0
    minute: int = 0
    weekday: int = 0          # weekly: 0 = Monday

    @property
    def spec(self) -> str:
        if self.kind == "every":
            return f"every:{self.seconds}"
        hm = f"{self.hour:02d}:{self.minute:02d}"
        return f"daily@{hm}" if self.kind == "daily" else f"weekly@{DAYS[self.weekday]}/{hm}"

    @property
    def length(self) -> timedelta:
        return timedelta(seconds=self.seconds) if self.kind == "every" else \
            timedelta(days=1) if self.kind == "daily" else timedelta(days=7)

    def latest_slot(self, now: datetime) -> datetime:
        """The most recent slot boundary at or before `now` (a report covers the period that ends there)."""
        now = now.astimezone(timezone.utc)
        if self.kind == "every":
            n = int((now - EPOCH).total_seconds()) // self.seconds
            return EPOCH + timedelta(seconds=n * self.seconds)
        slot = now.replace(hour=self.hour, minute=self.minute, second=0, microsecond=0)
        if self.kind == "daily":
            return slot if slot <= now else slot - timedelta(days=1)
        slot -= timedelta(days=(slot.weekday() - self.weekday) % 7)
        return slot if slot <= now else slot - timedelta(days=7)

    def period(self, slot: datetime) -> tuple[datetime, datetime]:
        return slot - self.length, slot


SPEC_RE = re.compile(r"^(?:every:(\d+)|daily@(\d\d):(\d\d)|weekly@(mon|tue|wed|thu|fri|sat|sun)/(\d\d):(\d\d))$")


def parse_schedules(text: str | None) -> list[Schedule]:
    out, names = [], set()
    for part in (text or "").split(","):
        part = part.strip()
        if not part:
            continue
        name, _, spec = part.partition("=")
        name, spec = name.strip(), spec.strip().lower()
        if not re.match(r"^[a-z0-9][a-z0-9-]{0,40}$", name) or name in names:
            raise ValueError(f"bad or duplicate report schedule name {name!r}")
        m = SPEC_RE.match(spec)
        if not m:
            raise ValueError(f"bad schedule {spec!r}: want every:<seconds>, daily@HH:MM or weekly@mon/HH:MM")
        if m.group(1):
            s = int(m.group(1))
            if not 60 <= s <= 31 * 86400:
                raise ValueError(f"{name}: every: wants 60 s .. 31 days")
            sch = Schedule(name, "every", seconds=s)
        else:
            day, hh, mm = (None, m.group(2), m.group(3)) if m.group(2) else (m.group(4), m.group(5), m.group(6))
            if int(hh) > 23 or int(mm) > 59:
                raise ValueError(f"{name}: bad time {hh}:{mm}")
            sch = Schedule(name, "daily" if day is None else "weekly", hour=int(hh), minute=int(mm),
                           weekday=DAYS.index(day) if day else 0)
        names.add(name)
        out.append(sch)
    return out


# ------------------------------------------------------------------ metrics (pure, unit-tested)
def summary(values: list[float]) -> dict:
    # a negative interval means clocks disagree (sensor vs backend): detection cannot precede the event, so it
    # counts as 0, not as missing data
    v = sorted(max(0.0, x) for x in values if x is not None)
    if not v:
        return {"n": 0, "mean": None, "median": None, "p90": None}
    p90 = v[max(0, math.ceil(0.9 * len(v)) - 1)]                      # nearest rank
    return {"n": len(v), "mean": round(statistics.fmean(v), 3), "median": round(statistics.median(v), 3),
            "p90": round(p90, 3)}


def human(seconds: float | None) -> str:
    if seconds is None:
        return "–"
    s = float(seconds)
    if s < 60:
        return f"{s:.1f} s"
    if s < 3600:
        return f"{s / 60:.1f} min"
    if s < 86400:
        return f"{s / 3600:.1f} h"
    return f"{s / 86400:.1f} d"


def heatmap(rows: list[dict]) -> dict:
    """rows: [{tactic, technique, technique_name, findings, incidents}] -> ATT&CK-shaped matrix (all tactics, in
    kill-chain order; techniques by findings, descending) plus the maximum for colour scaling."""
    cols = {t: [] for t in TACTICS}
    for r in rows:
        t = r.get("tactic") or (TECHNIQUES.get(r["technique"], ("", ""))[1])
        if t in cols:
            cols[t].append({"technique": r["technique"], "name": r.get("technique_name") or
                            TECHNIQUES.get(r["technique"], ("", ""))[0], "findings": int(r["findings"]),
                            "incidents": int(r.get("incidents") or 0)})
    for t in cols:
        cols[t].sort(key=lambda x: (-x["findings"], x["technique"]))
    return {"tactics": [{"name": t, "id": TACTIC_IDS[t], "techniques": cols[t],
                         "findings": sum(x["findings"] for x in cols[t])} for t in TACTICS],
            "max": max((x["findings"] for c in cols.values() for x in c), default=0)}


# sequential, one hue (blue), light -> dark; text flips to white on the two darkest steps
RAMP = ("#e8f0fb", "#c3d7f3", "#8fb5e8", "#5b8fd6", "#2f66b8", "#18428a")


def shade(count: int, top: int) -> tuple[str, str]:
    """(fill, text colour) for a heatmap cell."""
    if count <= 0 or top <= 0:
        return "#f4f4f4", "#6b6b6b"
    step = min(len(RAMP) - 1, int((count / top) ** 0.5 * (len(RAMP) - 1) + 0.5))   # sqrt: small counts stay visible
    step = max(step, 0)
    return RAMP[step], ("#ffffff" if step >= 4 else "#111111")


# ------------------------------------------------------------------ data
def _has(c, table: str) -> bool:
    return c.execute("SELECT to_regclass(%s) IS NOT NULL AS ok", (table,)).fetchone()["ok"]


def collect(c, ch, start: datetime, end: datetime) -> dict:
    """Everything a report shows, for [start, end). c: a psycopg connection (dict rows); ch: ClickHouse or None."""
    p = {"s": start, "e": end}
    d: dict = {"period": {"start": start.isoformat(), "end": end.isoformat()}}
    if _has(c, "incidents"):
        inc = c.execute("SELECT id::text AS id, title, risk, status, tactics, alert_count, first_seen, created_at, "
                        "extract(epoch FROM created_at - first_seen)::float8 AS ttd FROM incidents "
                        "WHERE first_seen >= %(s)s AND first_seen < %(e)s AND merged_into IS NULL "
                        "ORDER BY risk DESC, first_seen", p).fetchall()
        d["incidents"] = {"total": len(inc), "high_risk": sum(1 for i in inc if i["risk"] >= 70),
                          "top": [{"id": i["id"], "title": i["title"], "risk": i["risk"], "status": i["status"],
                                   "tactics": list(i["tactics"] or []), "alerts": i["alert_count"],
                                   "first_seen": i["first_seen"].isoformat()} for i in inc[:10]]}
        d["mttd"] = summary([i["ttd"] for i in inc])
        rows = c.execute("SELECT tactic, technique, max(technique_name) AS technique_name, count(*) AS findings, "
                         "count(DISTINCT incident_id) AS incidents FROM incident_alerts "
                         "WHERE ts >= %(s)s AND ts < %(e)s AND technique IS NOT NULL GROUP BY tactic, technique", p).fetchall()
        d["heatmap"] = heatmap(rows)
        d["unmapped_findings"] = c.execute("SELECT count(*) AS n FROM incident_alerts WHERE ts >= %(s)s AND ts < %(e)s "
                                           "AND technique IS NULL", p).fetchone()["n"]
    else:
        d["incidents"], d["mttd"], d["heatmap"], d["unmapped_findings"] = \
            {"total": 0, "high_risk": 0, "top": []}, summary([]), heatmap([]), 0
    if _has(c, "cases"):
        opened = c.execute("SELECT priority, count(*) AS n FROM cases WHERE created_at >= %(s)s AND created_at < %(e)s "
                           "GROUP BY priority ORDER BY priority", p).fetchall()
        tta = c.execute("SELECT extract(epoch FROM acknowledged_at - created_at)::float8 AS v FROM cases "
                        "WHERE acknowledged_at >= %(s)s AND acknowledged_at < %(e)s", p).fetchall()
        ttr = c.execute("SELECT extract(epoch FROM resolved_at - created_at)::float8 AS v FROM cases "
                        "WHERE resolved_at >= %(s)s AND resolved_at < %(e)s", p).fetchall()
        breaches = c.execute("SELECT count(*) AS n FROM case_events WHERE kind = 'sla_breach' AND ts >= %(s)s "
                             "AND ts < %(e)s", p).fetchone()["n"]
        d["cases"] = {"opened": {r["priority"]: r["n"] for r in opened}, "resolved": len(ttr), "sla_breaches": breaches}
        d["mtta"], d["mttr"] = summary([r["v"] for r in tta]), summary([r["v"] for r in ttr])
    else:
        d["cases"], d["mtta"], d["mttr"] = {"opened": {}, "resolved": 0, "sla_breaches": 0}, summary([]), summary([])
    if _has(c, "response_actions"):
        rows = c.execute("SELECT status, count(*) AS n FROM response_actions WHERE requested_at >= %(s)s "
                         "AND requested_at < %(e)s GROUP BY status", p).fetchall()
        applied = c.execute("SELECT count(*) AS n FROM response_actions WHERE applied_at >= %(s)s AND applied_at < %(e)s",
                            p).fetchone()["n"]
        d["response"] = {"proposed": sum(r["n"] for r in rows), "by_status": {r["status"]: r["n"] for r in rows},
                         "applied": applied}
    else:
        d["response"] = {"proposed": 0, "by_status": {}, "applied": 0}
    d["alerts"] = alerts_section(ch, start, end)
    return d


def alerts_section(ch, start: datetime, end: datetime) -> dict:
    if ch is None:
        return {"available": False}
    q = {"s": start.strftime("%Y-%m-%d %H:%M:%S"), "e": end.strftime("%Y-%m-%d %H:%M:%S")}
    w = "ts >= toDateTime64({s:String}, 6, 'UTC') AND ts < toDateTime64({e:String}, 6, 'UTC')"
    try:
        sev = ch.query(f"SELECT severity, count() AS n FROM nids.alerts WHERE {w} GROUP BY severity ORDER BY severity", q)
        rules = ch.query(f"SELECT sid, any(signature) AS signature, count() AS n FROM nids.alerts WHERE {w} "
                         "GROUP BY sid ORDER BY n DESC, sid LIMIT 10", q)
        srcs = ch.query(f"SELECT src_ip, count() AS n, uniqExact(sid) AS rules FROM nids.alerts WHERE {w} "
                        "GROUP BY src_ip ORDER BY n DESC, src_ip LIMIT 10", q)
    except Exception as ex:  # noqa: BLE001 - a report without the alert section beats no report
        return {"available": False, "error": str(ex)[:200]}
    return {"available": True, "total": sum(int(r["n"]) for r in sev),
            "by_severity": {str(r["severity"]): int(r["n"]) for r in sev},
            "top_rules": [{"sid": int(r["sid"]), "signature": r["signature"], "n": int(r["n"])} for r in rules],
            "top_sources": [{"ip": r["src_ip"], "n": int(r["n"]), "rules": int(r["rules"])} for r in srcs]}


# ------------------------------------------------------------------ PDF
def render_pdf(d: dict, title: str, generated: datetime) -> tuple[bytes, int]:
    """The report as PDF bytes, and its page count. Portrait summary pages plus a landscape heatmap page."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (BaseDocTemplate, Frame, NextPageTemplate, PageBreak, PageTemplate, Paragraph,
                                    Spacer, Table, TableStyle)
    from xml.sax.saxutils import escape

    ss = getSampleStyleSheet()
    h1, h2, body = ss["Title"], ss["Heading2"], ss["BodyText"]
    small = ParagraphStyle("small", parent=body, fontSize=7.5, leading=9)
    cell = ParagraphStyle("cell", parent=body, fontSize=6.3, leading=7.4)
    start, end = d["period"]["start"][:16].replace("T", " "), d["period"]["end"][:16].replace("T", " ")
    grid = TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c8c8c8")),
                       ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eeeeee")),
                       ("FONTSIZE", (0, 0), (-1, -1), 8), ("VALIGN", (0, 0), (-1, -1), "TOP")])

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#555555"))
        canvas.drawString(15 * mm, 8 * mm, f"NIDS · {title} · {start} – {end} UTC")
        canvas.drawRightString(canvas._pagesize[0] - 15 * mm, 8 * mm, f"page {doc.page}")
        canvas.restoreState()

    buf = io.BytesIO()
    doc = BaseDocTemplate(buf, pagesize=A4, title=f"NIDS report: {title}", author="NIDS reporter",
                          subject=f"{start} – {end} UTC", leftMargin=15 * mm, rightMargin=15 * mm)
    pw, ph = A4
    doc.addPageTemplates([
        PageTemplate("portrait", [Frame(15 * mm, 15 * mm, pw - 30 * mm, ph - 30 * mm)], onPage=footer, pagesize=A4),
        PageTemplate("landscape", [Frame(10 * mm, 14 * mm, ph - 20 * mm, pw - 26 * mm)], onPage=footer,
                     pagesize=landscape(A4))])
    s = []
    s.append(Paragraph(f"NIDS security report: {escape(title)}", h1))
    s.append(Paragraph(f"Period {start} – {end} UTC · generated {generated.strftime('%Y-%m-%d %H:%M:%S')} UTC", body))
    s.append(Spacer(1, 6))

    def tm(k):
        m = d[k]
        return [human(m["mean"]), human(m["median"]), human(m["p90"]), str(m["n"])]
    s.append(Paragraph("Response times", h2))
    s.append(Table([["", "mean", "median", "90th pct", "n"],
                    ["MTTD (first finding → incident)", *tm("mttd")],
                    ["MTTA (case opened → acknowledged)", *tm("mtta")],
                    ["MTTR (case opened → resolved)", *tm("mttr")]], style=grid, hAlign="LEFT",
                   colWidths=[70 * mm, 24 * mm, 24 * mm, 24 * mm, 14 * mm]))
    s.append(Paragraph("Activity", h2))
    a = d["alerts"]
    opened = d["cases"]["opened"]
    rs = d["response"]
    s.append(Table([["Measure", "Count"],
                    ["Alerts (Suricata)", str(a.get("total", "unavailable"))],
                    ["Incidents", str(d["incidents"]["total"])],
                    ["High-risk incidents (risk ≥ 70)", str(d["incidents"]["high_risk"])],
                    ["Cases opened", f"{sum(opened.values())} ({', '.join(f'{k} {v}' for k, v in opened.items()) or 'none'})"],
                    ["Cases resolved", str(d["cases"]["resolved"])],
                    ["SLA breaches", str(d["cases"]["sla_breaches"])],
                    ["Blocks proposed / applied", f"{rs['proposed']} / {rs['applied']}"],
                    ["Findings without an ATT&CK technique", str(d["unmapped_findings"])]],
                   style=grid, hAlign="LEFT", colWidths=[70 * mm, 86 * mm]))
    s.append(Paragraph("Top incidents", h2))
    top = d["incidents"]["top"]
    if top:
        s.append(Table([["Risk", "Incident", "Tactics", "Alerts", "Status"]] +
                       [[str(i["risk"]), Paragraph(escape(i["title"]), small), Paragraph(escape(", ".join(i["tactics"])), small),
                         str(i["alerts"]), i["status"]] for i in top],
                       style=grid, hAlign="LEFT", colWidths=[12 * mm, 70 * mm, 60 * mm, 14 * mm, 22 * mm], repeatRows=1))
    else:
        s.append(Paragraph("No incidents in this period.", body))
    if a.get("available"):
        s.append(Paragraph("Top alert rules", h2))
        s.append(Table([["SID", "Signature", "Alerts"]] +
                       [[str(r["sid"]), Paragraph(escape(r["signature"]), small), str(r["n"])] for r in a["top_rules"]],
                       style=grid, hAlign="LEFT", colWidths=[22 * mm, 134 * mm, 20 * mm], repeatRows=1))
        s.append(Paragraph("Top alert sources", h2))
        s.append(Table([["Source", "Alerts", "Distinct rules"]] +
                       [[r["ip"], str(r["n"]), str(r["rules"])] for r in a["top_sources"]],
                       style=grid, hAlign="LEFT", colWidths=[60 * mm, 30 * mm, 30 * mm], repeatRows=1))
    else:
        s.append(Paragraph("Alert statistics unavailable (event store not reachable).", body))
    # heatmap page
    s.append(NextPageTemplate("landscape"))
    s.append(PageBreak())
    hm = d["heatmap"]
    s.append(Paragraph("MITRE ATT&amp;CK heatmap: findings per technique", h2))
    s.append(Paragraph("Columns are tactics in kill-chain order; each cell is a technique with its number of findings "
                       "(incidents in brackets). Darker means more findings.", small))
    s.append(Spacer(1, 4))
    cols = hm["tactics"]
    depth = max([len(t["techniques"]) for t in cols] + [1])
    head = [Paragraph(f"<b>{escape(t['name'])}</b><br/>{t['id']} · {t['findings']}", cell) for t in cols]
    rows, styles = [head], [("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d0d0d0")),
                            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eeeeee")),
                            ("VALIGN", (0, 0), (-1, -1), "TOP"),
                            ("LEFTPADDING", (0, 0), (-1, -1), 2.5), ("RIGHTPADDING", (0, 0), (-1, -1), 2.5)]
    for r in range(depth):
        row = []
        for ci, t in enumerate(cols):
            if r < len(t["techniques"]):
                x = t["techniques"][r]
                fill, ink = shade(x["findings"], hm["max"])
                row.append(Paragraph(f'<font color="{ink}"><b>{x["technique"]}</b> {escape(x["name"])}<br/>'
                                     f'{x["findings"]} ({x["incidents"]})</font>', cell))
                styles.append(("BACKGROUND", (ci, r + 1), (ci, r + 1), colors.HexColor(fill)))
            else:
                row.append("")
        rows.append(row)
    width = (landscape(A4)[0] - 20 * mm) / len(cols)
    s.append(Table(rows, colWidths=[width] * len(cols), style=TableStyle(styles), repeatRows=1))
    if not hm["max"]:
        s.append(Spacer(1, 4))
        s.append(Paragraph("No findings mapped to ATT&amp;CK in this period.", body))
    doc.build(s)
    return buf.getvalue(), doc.page


# ------------------------------------------------------------------ store
SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    id            BIGSERIAL PRIMARY KEY,
    title         TEXT NOT NULL,
    schedule      TEXT,
    schedule_spec TEXT,
    period_start  TIMESTAMPTZ NOT NULL,
    period_end    TIMESTAMPTZ NOT NULL CHECK (period_end > period_start),
    status        TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'done', 'failed')),
    requested_by  TEXT NOT NULL,
    requested_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    generated_at  TIMESTAMPTZ,
    attempts      INTEGER NOT NULL DEFAULT 0,
    error         TEXT NOT NULL DEFAULT '',
    pages         INTEGER,
    size          INTEGER,
    sha256        TEXT,
    summary       JSONB,
    pdf           BYTEA
);
CREATE UNIQUE INDEX IF NOT EXISTS reports_slot_idx ON reports (schedule, period_end) WHERE schedule IS NOT NULL;
CREATE INDEX IF NOT EXISTS reports_recent_idx ON reports (requested_at DESC);
"""
COLS = ("id, title, schedule, schedule_spec, period_start, period_end, status, requested_by, requested_at, "
        "generated_at, attempts, error, pages, size, sha256")


class ReportStore:
    def __init__(self, dsn: str):
        self.dsn = dsn

    def conn(self):
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5)

    def init(self) -> None:
        with self.conn() as c:
            c.execute("SELECT pg_advisory_xact_lock(4242034)")
            c.execute(SCHEMA)

    def schedule_slot(self, sch: Schedule, now: datetime) -> int | None:
        """Queue the latest slot of `sch` once. Returns the new report id, or None if that slot already has one."""
        slot = sch.latest_slot(now)
        start, end = sch.period(slot)
        with self.conn() as c:
            row = c.execute("INSERT INTO reports (title, schedule, schedule_spec, period_start, period_end, requested_by) "
                            "VALUES (%s, %s, %s, %s, %s, 'scheduler') "
                            "ON CONFLICT (schedule, period_end) WHERE schedule IS NOT NULL DO NOTHING RETURNING id",
                            (f"{sch.name} ({sch.spec})", sch.name, sch.spec, start, end)).fetchone()
            return row["id"] if row else None

    def request(self, start: datetime, end: datetime, actor: str, title: str = "") -> dict:
        if end <= start:
            raise ValueError("the period must end after it starts")
        if end - start > timedelta(days=92):
            raise ValueError("a report covers at most 92 days")
        with self.conn() as c:
            return c.execute(f"INSERT INTO reports (title, period_start, period_end, requested_by) VALUES (%s, %s, %s, %s) "
                             f"RETURNING {COLS}", (title or f"on demand by {actor}", start, end, actor)).fetchone()

    def generate_next(self, ch, now_fn=lambda: datetime.now(timezone.utc), max_attempts: int = 3) -> dict | None:
        """Generate the oldest pending report (row-locked: replicas share the queue). Returns it, or None."""
        with self.conn() as c:
            r = c.execute(f"SELECT {COLS} FROM reports WHERE status = 'pending' ORDER BY id LIMIT 1 "
                          "FOR UPDATE SKIP LOCKED").fetchone()
            if not r:
                return None
            try:
                with c.transaction():
                    data = collect(c, ch, r["period_start"], r["period_end"])
                    gen = now_fn()
                    pdf, pages = render_pdf(data, r["title"], gen)
                    c.execute("UPDATE reports SET status = 'done', generated_at = %s, pages = %s, size = %s, sha256 = %s, "
                              "summary = %s, pdf = %s, attempts = attempts + 1, error = '' WHERE id = %s",
                              (gen, pages, len(pdf), hashlib.sha256(pdf).hexdigest(), Jsonb(data), pdf, r["id"]))
            except Exception as ex:  # noqa: BLE001 - recorded on the row; retried up to max_attempts
                c.execute("UPDATE reports SET attempts = attempts + 1, error = %s, "
                          "status = CASE WHEN attempts + 1 >= %s THEN 'failed' ELSE status END WHERE id = %s",
                          (f"{type(ex).__name__}: {ex}"[:500], max_attempts, r["id"]))
            return c.execute(f"SELECT {COLS} FROM reports WHERE id = %s", (r["id"],)).fetchone()

    def list(self, limit: int = 50, offset: int = 0, schedule: str | None = None) -> dict:
        w, args = ("WHERE schedule = %s", [schedule]) if schedule else ("", [])
        with self.conn() as c:
            total = c.execute(f"SELECT count(*) AS n FROM reports {w}", args).fetchone()["n"]
            items = c.execute(f"SELECT {COLS} FROM reports {w} ORDER BY id DESC LIMIT %s OFFSET %s",
                              [*args, limit, offset]).fetchall()
        return {"total": total, "items": items}

    def get(self, rid: int, with_pdf: bool = False) -> dict | None:
        with self.conn() as c:
            return c.execute(f"SELECT {COLS}, summary{', pdf' if with_pdf else ''} FROM reports WHERE id = %s",
                             (rid,)).fetchone()

    def latest_done(self) -> dict:
        """{schedule: (period_end, generated_at)} of the newest finished report per schedule."""
        with self.conn() as c:
            rows = c.execute("SELECT DISTINCT ON (schedule) schedule, period_end, generated_at FROM reports "
                             "WHERE schedule IS NOT NULL AND status = 'done' ORDER BY schedule, period_end DESC").fetchall()
        return {r["schedule"]: (r["period_end"], r["generated_at"]) for r in rows}

    def live(self, ch, hours: int) -> dict:
        """The report's numbers for the last `hours`, without a PDF (the console's SOC metrics view)."""
        end = datetime.now(timezone.utc)
        with self.conn() as c:
            return collect(c, ch, end - timedelta(hours=hours), end)
