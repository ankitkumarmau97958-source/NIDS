"""Build the two NIDS documents in docs/:

  NIDS_Project_Report.pdf   formal project report
  NIDS_Learning_Guide.pdf   colour-coded learning guide

Both use Arial and a clickable table of contents (also PDF bookmarks).
Run:  python docs/build_reports.py
"""
import os
import sys
from datetime import date

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (BaseDocTemplate, CondPageBreak, Frame, KeepTogether, NextPageTemplate,
                                PageBreak, PageTemplate, Paragraph, Preformatted, Spacer, Table,
                                TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VERSION = open(os.path.join(ROOT, "VERSION")).read().strip()
REPO = "https://github.com/ankitkumarmau97958-source/NIDS"
AUTHOR = "Ankit Maurya"
TODAY = date.today().strftime("%d %B %Y")

# ---------------------------------------------------------------- fonts
FONT_DIRS = [os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts"),
             "/usr/share/fonts/truetype/msttcorefonts", "/Library/Fonts"]


def _font(name):
    for d in FONT_DIRS:
        for cand in (name, name.capitalize(), name.upper()):
            p = os.path.join(d, cand)
            if os.path.exists(p):
                return p
    sys.exit(f"Arial font file {name} not found; install Arial (msttcorefonts on Linux).")


pdfmetrics.registerFont(TTFont("Arial", _font("arial.ttf")))
pdfmetrics.registerFont(TTFont("Arial-Bold", _font("arialbd.ttf")))
pdfmetrics.registerFont(TTFont("Arial-Italic", _font("ariali.ttf")))
pdfmetrics.registerFont(TTFont("Arial-BoldItalic", _font("arialbi.ttf")))
pdfmetrics.registerFontFamily("Arial", normal="Arial", bold="Arial-Bold", italic="Arial-Italic",
                              boldItalic="Arial-BoldItalic")
_face = pdfmetrics.getFont("Arial").face
ARROW = "\u2192" if 0x2192 in _face.charToGlyph else "->"
BULLET = "\u2022"

# ---------------------------------------------------------------- palette
INK = colors.HexColor("#1F2328")       # body text
MUTED = colors.HexColor("#57606A")
RULE = colors.HexColor("#D0D7DE")
NAVY = colors.HexColor("#1B3A5C")      # formal report accent
ZEBRA = colors.HexColor("#F3F6F9")

# callout kinds for the learning guide: (border, tint, label)
CALLOUT = {
    "key": (colors.HexColor("#1F6FEB"), colors.HexColor("#EAF2FE"), "KEY IDEA"),
    "important": (colors.HexColor("#C62828"), colors.HexColor("#FDECEC"), "IMPORTANT"),
    "tip": (colors.HexColor("#1A7F37"), colors.HexColor("#E9F6EC"), "TIP"),
    "try": (colors.HexColor("#7B3FC4"), colors.HexColor("#F3ECFC"), "TRY IT"),
    "remember": (colors.HexColor("#B26A00"), colors.HexColor("#FFF4E0"), "REMEMBER"),
}
# one colour per learning-guide part, cycled through the chapters
PART_COLOURS = ["#1F6FEB", "#0E7C86", "#1A7F37", "#7B3FC4", "#B4441B", "#AD1457", "#1B3A5C"]

HI = "#FFF0A8"      # inline highlight (marker pen)
RED = "#C62828"     # important words


def hl(text):
    """Yellow marker highlight."""
    return f'<span backColor="{HI}">{text}</span>'


def imp(text):
    """Important words: bold red."""
    return f'<font color="{RED}"><b>{text}</b></font>'


def esc(t):
    return t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# ---------------------------------------------------------------- styles
def make_styles(accent):
    s = {}
    s["body"] = ParagraphStyle("body", fontName="Arial", fontSize=10.5, leading=15.5, textColor=INK,
                               spaceAfter=7)
    s["lead"] = ParagraphStyle("lead", parent=s["body"], fontSize=11.5, leading=17, textColor=INK)
    s["small"] = ParagraphStyle("small", parent=s["body"], fontSize=8.5, leading=11.5, textColor=MUTED,
                                spaceAfter=4)
    s["cell"] = ParagraphStyle("cell", parent=s["body"], fontSize=9, leading=12, spaceAfter=0)
    s["cellb"] = ParagraphStyle("cellb", parent=s["cell"], fontName="Arial-Bold")
    s["head"] = ParagraphStyle("head", parent=s["cell"], fontName="Arial-Bold", textColor=colors.white)
    s["bullet"] = ParagraphStyle("bullet", parent=s["body"], leftIndent=16, bulletIndent=4, spaceAfter=3)
    s["h1"] = ParagraphStyle("h1", fontName="Arial-Bold", fontSize=18, leading=23, textColor=accent,
                             spaceBefore=4, spaceAfter=10)
    s["h2"] = ParagraphStyle("h2", fontName="Arial-Bold", fontSize=13, leading=17, textColor=accent,
                             spaceBefore=10, spaceAfter=5)
    s["code"] = ParagraphStyle("code", fontName="Courier", fontSize=8.6, leading=11.5, textColor=INK,
                               spaceBefore=0, spaceAfter=0)
    s["toctitle"] = ParagraphStyle("toctitle", parent=s["h1"])
    s["toc0"] = ParagraphStyle("toc0", fontName="Arial-Bold", fontSize=11, leading=17, textColor=INK,
                               leftIndent=0, firstLineIndent=0)
    s["toc1"] = ParagraphStyle("toc1", fontName="Arial", fontSize=9.8, leading=14, textColor=MUTED,
                               leftIndent=18, firstLineIndent=0)
    return s


class Heading(Paragraph):
    """A paragraph that goes into the table of contents and the PDF outline."""

    def __init__(self, text, style, level):
        super().__init__(text, style)
        self.toc_level = level
        self.toc_text = text


class Doc(BaseDocTemplate):
    def __init__(self, path, title, footer, **kw):
        super().__init__(path, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=2.1 * cm,
                         bottomMargin=2 * cm, title=title, author=AUTHOR, subject=title, **kw)
        self.footer = footer
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="f")
        self.addPageTemplates([PageTemplate("cover", [frame], onPage=lambda c, d: None),
                               PageTemplate("body", [frame], onPage=self._decorate)])
        self._n = 0

    def _decorate(self, canv, doc):
        canv.saveState()
        canv.setStrokeColor(RULE)
        canv.setLineWidth(0.5)
        canv.line(doc.leftMargin, A4[1] - 1.45 * cm, A4[0] - doc.rightMargin, A4[1] - 1.45 * cm)
        canv.setFont("Arial", 8)
        canv.setFillColor(MUTED)
        canv.drawString(doc.leftMargin, A4[1] - 1.3 * cm, self.footer)
        canv.drawRightString(A4[0] - doc.rightMargin, A4[1] - 1.3 * cm, f"v{VERSION}")
        canv.drawCentredString(A4[0] / 2, 1.1 * cm, f"Page {doc.page}")
        canv.restoreState()

    def afterFlowable(self, f):
        if isinstance(f, Heading):
            self._n += 1
            key = f"h{self._n}"
            self.canv.bookmarkPage(key)
            plain = f.getPlainText()
            self.canv.addOutlineEntry(plain, key, level=f.toc_level, closed=f.toc_level > 0)
            self.notify("TOCEntry", (f.toc_level, esc(plain), self.page, key))

    def beforeDocument(self):
        self._n = 0


def toc_block(s):
    toc = TableOfContents(dotsMinLevel=0)
    toc.levelStyles = [s["toc0"], s["toc1"]]
    return toc


# ---------------------------------------------------------------- building blocks
def bullets(items, s):
    return [Paragraph(t, s["bullet"], bulletText=BULLET) for t in items]


def table(rows, s, widths, head_bg=NAVY, zebra=True, bold_first=False):
    data = []
    for i, r in enumerate(rows):
        if i == 0:
            data.append([Paragraph(c, s["head"]) for c in r])
        else:
            data.append([Paragraph(c, s["cellb"] if (bold_first and j == 0) else s["cell"])
                         for j, c in enumerate(r)])
    t = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
    st = [("BACKGROUND", (0, 0), (-1, 0), head_bg),
          ("VALIGN", (0, 0), (-1, -1), "TOP"),
          ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
          ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
          ("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE)]
    if zebra:
        for i in range(2, len(data), 2):
            st.append(("BACKGROUND", (0, i), (-1, i), ZEBRA))
    t.setStyle(TableStyle(st))
    return t


def callout(kind, body, s, title=None):
    border, tint, label = CALLOUT[kind]
    lab = ParagraphStyle("lab", parent=s["cell"], fontName="Arial-Bold", fontSize=8.5, textColor=border,
                         spaceAfter=3)
    txt = ParagraphStyle("ct", parent=s["body"], spaceAfter=2)
    inner = [Paragraph(label + (f"  {BULLET}  {title}" if title else ""), lab)]
    for b in (body if isinstance(body, list) else [body]):
        if isinstance(b, str):
            inner.append(Paragraph(b, txt))
        else:
            inner.append(b)
    t = Table([[inner]], colWidths=["100%"])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), tint),
                           ("LINEBEFORE", (0, 0), (0, -1), 4, border),
                           ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                           ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]))
    return KeepTogether([t, Spacer(1, 9)])


def code(text, s):
    t = Table([[Preformatted(text, s["code"])]], colWidths=["100%"], hAlign="LEFT", spaceBefore=2,
              spaceAfter=9)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F6F8FA")),
                           ("BOX", (0, 0), (-1, -1), 0.6, RULE),
                           ("LEFTPADDING", (0, 0), (-1, -1), 9), ("RIGHTPADDING", (0, 0), (-1, -1), 9),
                           ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7)]))
    return t


def pipeline_diagram(width):
    """Simplified data path: two snake rows plus storage and access."""
    bw, gap, bh = 100, (width - 400) / 3, 44
    h = 3 * bh + 2 * 34 + 20
    d = Drawing(width, h)
    rows = [
        [("Sensors", "Suricata + Zeek"), ("Vector", "log shipper"), ("Redpanda", "event bus (Kafka)"),
         ("Enricher", "OCSF, assets, geo")],
        [("Cases + response", "SLA, playbooks"), ("Correlator", "incidents, ATT&CK"), ("Alerter", "dedupe, suppress"),
         ("Detectors", "TI, behaviour, ML")],
        [("Storage", "ClickHouse, Postgres"), ("REST API", "FastAPI + RBAC"), ("SOC console", "React web UI"),
         ("Reports", "PDF, Grafana")],
    ]
    fills = ["#EAF2FE", "#FFF4E0", "#E9F6EC"]
    strokes = ["#1F6FEB", "#B26A00", "#1A7F37"]

    def box_xy(r, c):
        x = c * (bw + gap)
        y = h - 10 - bh - r * (bh + 34)
        return x, y

    def arrow(x1, y1, x2, y2, col):
        d.add(Line(x1, y1, x2, y2, strokeColor=col, strokeWidth=1.4))
        import math
        a = math.atan2(y2 - y1, x2 - x1)
        L, W = 7, 3.6
        p1 = (x2 - L * math.cos(a) + W * math.sin(a), y2 - L * math.sin(a) - W * math.cos(a))
        p2 = (x2 - L * math.cos(a) - W * math.sin(a), y2 - L * math.sin(a) + W * math.cos(a))
        d.add(Polygon([x2, y2, p1[0], p1[1], p2[0], p2[1]], fillColor=col, strokeColor=col))

    for r, row in enumerate(rows):
        for c, (t1, t2) in enumerate(row):
            x, y = box_xy(r, c)
            d.add(Rect(x, y, bw, bh, rx=5, ry=5, fillColor=colors.HexColor(fills[r]),
                       strokeColor=colors.HexColor(strokes[r]), strokeWidth=1.1))
            d.add(String(x + bw / 2, y + bh - 17, t1, fontName="Arial-Bold", fontSize=9.5,
                         textAnchor="middle", fillColor=INK))
            d.add(String(x + bw / 2, y + 10, t2, fontName="Arial", fontSize=7.6, textAnchor="middle",
                         fillColor=MUTED))
    g = colors.HexColor("#57606A")
    for c in range(3):                     # row 0: left to right
        x, y = box_xy(0, c)
        arrow(x + bw, y + bh / 2, x + bw + gap - 1, y + bh / 2, g)
    x, y = box_xy(0, 3)                    # down to row 1
    arrow(x + bw / 2, y, x + bw / 2, y - 33, g)
    for c in (3, 2, 1):                    # row 1: right to left
        x, y = box_xy(1, c)
        arrow(x, y + bh / 2, x - gap + 1, y + bh / 2, g)
    x, y = box_xy(1, 0)                    # down to storage
    arrow(x + bw / 2, y, x + bw / 2, y - 33, g)
    for c in range(3):                     # row 2: left to right
        x, y = box_xy(2, c)
        arrow(x + bw, y + bh / 2, x + bw + gap - 1, y + bh / 2, g)
    return d


# ---------------------------------------------------------------- shared facts
VERSIONS = [
    ("v0.1", "1", "Foundation: offline PCAP replay through Suricata, project layout"),
    ("v0.5", "1", "Live capture lab and storage in ClickHouse"),
    ("v0.8", "1", "REST API (FastAPI)"),
    ("v1.0", "2", "Signature NIDS MVP: dashboard, notifications, custom rules"),
    ("v1.1", "2", "Event bus: Redpanda (Kafka API), schema registry, dead-letter queue"),
    ("v1.2", "2", "Normaliser to OCSF and enricher: assets, GeoIP, ASN"),
    ("v1.3", "2", "Threat-intelligence service: abuse.ch, OTX, MISP; IOC matching"),
    ("v1.4", "2", "Alert deduplication, suppression rules, triage, role-based access"),
    ("v1.5", "2", "Multi-sensor fleet, fleet manager (gRPC), Prometheus and Grafana"),
    ("v2.0", "3", "Behaviour engine (6 detectors) and flow features"),
    ("v2.1", "3", "ML flow classifier: XGBoost exported to ONNX"),
    ("v2.2", "3", "Host baselines: Isolation Forest and autoencoder"),
    ("v2.3", "3", "Explanations: SHAP values for every ML alert"),
    ("v2.4", "3", "Analyst feedback: labels flow back into the training set"),
    ("v2.5", "3", "MLOps: model registry, shadow and canary rollout, drift, retraining"),
    ("v3.0", "4", "Correlation: incidents, MITRE ATT&amp;CK mapping, risk scoring"),
    ("v3.1", "4", "Case management: assign, comment, SLA, timeline"),
    ("v3.2", "4", "Investigation: packets per alert, entity graph, hunting"),
    ("v3.3", "4", "Response: playbooks and human-approved blocks"),
    ("v3.4", "4", "Reports: scheduled PDF, ATT&amp;CK heatmap, MTTD / MTTR"),
    ("v3.5", "4", "Optional inline IPS, fail-open"),
    ("v4.3", "5", "Hardening: signed rule bundles, mTLS with Vault PKI, SSO + MFA, tamper-evident audit"),
    ("v4.4", "5", "Data lifecycle: hot/cold storage, retro-hunting, PII masking"),
]

URLS = [
    ("http://127.0.0.1:18080", "SOC web console", "admin / ChangeMe-Admin-2026, or single sign-on"),
    ("http://127.0.0.1:18000/docs", "REST API (Swagger)", "Bearer token from /api/v1/auth/login"),
    ("http://127.0.0.1:13000", "Grafana dashboards", "admin / ChangeMe-Grafana-2026"),
    ("http://127.0.0.1:19090", "Prometheus", "none"),
    ("http://127.0.0.1:18123/play", "ClickHouse SQL", "nids / nids"),
    ("http://localhost:18180", "Keycloak (SSO)", "realm nids; users in ops/keycloak/import"),
    ("http://127.0.0.1:18200", "Vault (dev mode)", "dev-only token, lab only"),
]

DETECTORS = [
    ("scan", ">= 20 failed ports on one host, or >= 20 hosts, from one source in 60 s", "T1046"),
    ("bruteforce", ">= 10 short answered connections (or SSH auth failures) to one auth port in 60 s", "T1110"),
    ("dns_tunnel", ">= 5 queries with long, high-entropy labels under one domain in 300 s", "T1071.004"),
    ("beacon", ">= 6 connections to one external service, interval CV < 0.15, within 1 h", "T1071"),
    ("exfil", "internal to external >= 5 MB out with out/in >= 10, in 15 min", "T1048"),
    ("lateral", "one internal host reaching >= 5 internal hosts on admin ports in 10 min", "T1021"),
]


# ================================================================ FORMAL REPORT
def build_report(path):
    s = make_styles(NAVY)
    W = A4[0] - 4 * cm
    doc = Doc(path, "NIDS - Project Report", "Network Intrusion Detection System  |  Project report")
    st = []

    # cover
    cover_t = ParagraphStyle("ct", fontName="Arial-Bold", fontSize=28, leading=34, textColor=NAVY)
    cover_s = ParagraphStyle("cs", fontName="Arial", fontSize=14, leading=19, textColor=MUTED)
    st += [Spacer(1, 4.5 * cm), Paragraph("Network Intrusion Detection System", cover_t), Spacer(1, 6),
           Paragraph("Project report", cover_s), Spacer(1, 18)]
    bar = Table([[""]], colWidths=[W], rowHeights=[4])
    bar.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), NAVY), ("FONTNAME", (0, 0), (-1, -1), "Arial")]))
    st += [bar, Spacer(1, 22)]
    meta = [["Item", "Detail"],
            ["Author", AUTHOR],
            ["Release", f"v{VERSION}"],
            ["Date", TODAY],
            ["Repository", f'<link href="{REPO}" color="#1F6FEB">{REPO.replace("https://", "")}</link>'],
            ["Scope", "Phases 1 to 4 complete; Phase 5 versions v4.3 and v4.4"],
            ["Status", "All delivered versions passed their release gates"]]
    st.append(table(meta, s, [3.2 * cm, W - 3.2 * cm], bold_first=True))
    st += [NextPageTemplate("body"), PageBreak()]

    # contents
    st += [Paragraph("Contents", s["toctitle"]), toc_block(s), PageBreak()]

    def H1(t):
        st.append(CondPageBreak(5 * cm))
        st.append(Heading(t, s["h1"], 0))

    def H2(t):
        st.append(CondPageBreak(3 * cm))
        st.append(Heading(t, s["h2"], 1))

    def P(t):
        st.append(Paragraph(t, s["body"]))

    H1("1. Executive summary")
    P("This report describes the design, delivery and verification of a network intrusion detection system "
      "(NIDS) built entirely in software. The system watches network traffic, detects attacks with three "
      "independent methods (signatures, behaviour rules and machine learning), groups the results into "
      "incidents, and supports analysts from triage through investigation, response and reporting.")
    P(f"The work was delivered as {len(VERSIONS)} incremental versions across five phases. "
      "Every version shipped only after its <b>release gate</b> passed: a full rebuild of the lab followed by "
      "every automated test, with no failures and no skipped tests. The final gate (v4.4.0) ran "
      "<b>730 tests</b> in 1 h 57 min and passed.")
    st.append(table([
        ["Measure", "Result"],
        ["Versions delivered", f"{len(VERSIONS)} (v0.1 to v4.4)"],
        ["Docker services in the lab", "51 (sensors, pipeline, detectors, storage, UI, identity, test hosts)"],
        ["Automated tests at final gate", "730 passed, 0 failed, 0 skipped"],
        ["Documented test cases", "TC-1 to TC-223 across 53 test files"],
        ["Detection methods", "Signatures (Suricata), 6 behaviour detectors, 2 ML models, threat intelligence"],
    ], s, [6 * cm, W - 6 * cm], bold_first=True))
    st.append(Spacer(1, 8))

    H1("2. Objectives and scope")
    H2("2.1 Objectives")
    st += bullets([
        "Detect known attacks quickly and reliably with signature rules.",
        "Detect unknown or slow attacks through behaviour analysis and machine learning.",
        "Reduce analyst workload: deduplicate alerts, correlate them into incidents and rank by risk.",
        "Give analysts the evidence they need: packets, flows, entity graph, explanations.",
        "Keep humans in control of any blocking action.",
        "Protect the system itself: signed rules, mutual TLS, single sign-on with MFA, tamper-evident audit.",
        "Manage data over its lifetime: tiered storage, retro-hunting and privacy masking.",
    ], s)
    H2("2.2 Scope")
    P("Phases 1 to 4 were delivered in full. In Phase 5, only <b>v4.3</b> (hardening) and <b>v4.4</b> "
      "(data lifecycle) were in scope. v4.0, v4.1, v4.2 and v4.5 were left out by decision because they need "
      "Kubernetes, 10 Gbps capture hardware or a multi-node cluster that a single workstation lab cannot provide.")

    H1("3. System architecture")
    P("The system is a pipeline of small services connected by an event bus. Each stage does one job and "
      "hands its result to the next stage as an event, so stages can be scaled, restarted or replaced "
      "independently.")
    st.append(pipeline_diagram(W))
    st.append(Paragraph("Figure 1. Simplified data path from sensor to analyst.", s["small"]))
    H2("3.1 Components")
    st.append(table([
        ["Layer", "Components", "Role"],
        ["Capture", "Suricata, Zeek, pcap rings", "Inspect packets, write alerts and flow logs, keep recent packets"],
        ["Transport", "Vector, Redpanda", "Ship logs reliably, buffer on disk, publish to topics"],
        ["Enrichment", "Normaliser, enricher, TI service", "OCSF schema, asset and geo context, IOC matches"],
        ["Detection", "Behaviour engine, ML scorer, host anomaly", "Find attacks that have no signature"],
        ["Triage", "Alerter, correlator", "Deduplicate, suppress, build incidents, score risk"],
        ["Analyst", "API, web console, cases, reporter", "Investigate, respond, report"],
        ["Fleet", "Fleet manager, sensor agents", "Register sensors, heartbeat, distribute signed rules"],
        ["Security", "Vault, Keycloak, audit log", "Keys and certificates, SSO + MFA, tamper-evident records"],
        ["Storage", "ClickHouse, PostgreSQL", "Events and alerts (hot/cold), cases and configuration"],
        ["Monitoring", "Prometheus, Grafana", "Health metrics, alert rules, dashboards"],
    ], s, [2.6 * cm, 5.2 * cm, W - 7.8 * cm], bold_first=True))
    H2("3.2 Technology choices")
    st.append(table([
        ["Choice", "Reason"],
        ["Suricata + Zeek", "Mature open-source engines: signatures (Suricata) and rich protocol logs (Zeek)."],
        ["Redpanda (Kafka API)", "Durable event bus; consumers can replay; single binary, light for a lab."],
        ["ClickHouse", "Columnar store; fast aggregation over millions of events; TTL-based tiering."],
        ["OCSF", "Open schema so every source looks the same to detectors and analysts."],
        ["XGBoost to ONNX", "Accurate tabular model; ONNX runtime gives fast, dependency-light scoring."],
        ["FastAPI + React", "Typed REST API with OpenAPI docs; responsive single-page console."],
        ["Vault + Keycloak", "Standard secret, PKI and identity services instead of home-grown crypto or login."],
    ], s, [4.2 * cm, W - 4.2 * cm], bold_first=True))

    H1("4. Detection")
    H2("4.1 Signature detection")
    P("Suricata runs the ET Open rule set plus local rules and analyst-uploaded custom rules. For example, the "
      "local rule below detects a SQL injection that uses UNION SELECT in the URL:")
    st.append(code('alert http any any -> $HOME_NET any (msg:"NIDS LOCAL SQL injection UNION SELECT in URI";\n'
                   '  flow:established,to_server; http.uri; content:"union"; nocase;\n'
                   '  content:"select"; nocase; distance:0; classtype:web-application-attack;\n'
                   '  sid:1000003; rev:1;)', s))
    H2("4.2 Behaviour detection")
    P("Six stateful detectors keep a time window per entity and raise a finding with evidence and an "
      "ATT&amp;CK technique. Thresholds are configurable.")
    st.append(table([["Detector", "Fires when (defaults)", "ATT&amp;CK"]] + [list(d) for d in DETECTORS],
                    s, [2.6 * cm, W - 5.0 * cm, 2.4 * cm], bold_first=True))
    H2("4.3 Machine learning")
    st += bullets([
        "<b>Flow classifier</b>: XGBoost trained on flow features, exported to ONNX and scored in real time.",
        "<b>Host anomaly</b>: Isolation Forest and an autoencoder learn each host's normal behaviour.",
        "<b>Explanations</b>: every ML alert carries SHAP values showing which features drove the score.",
        "<b>MLOps</b>: MLflow registry with champion / challenger aliases, shadow and canary rollout, drift "
        "monitoring, and retraining that uses analyst labels.",
    ], s)
    H2("4.4 Threat intelligence")
    P("The TI service loads indicators (IPs, domains, URLs, hashes) from abuse.ch, AlienVault OTX and MISP and "
      "matches them against enriched events. Since v4.4, a <b>retro-hunt</b> service also searches past traffic "
      "whenever a new indicator arrives, so an attack seen before the indicator was published is still found.")

    H1("5. Triage, investigation and response")
    st.append(table([
        ["Stage", "What the system does"],
        ["Deduplicate and suppress", "Repeated alerts are grouped; suppression rules silence known-benign noise."],
        ["Correlate", "Findings that share entities and time become one incident, mapped to ATT&amp;CK tactics."],
        ["Score risk", "Incidents get a risk score; risk >= 70 opens a case automatically (P1 >= 85, P2 >= 70)."],
        ["Case management", "Assignment, comments, SLA timers and a full timeline per case."],
        ["Investigate", "Packets for each alert from the pcap ring, entity graph, free-text and field hunting."],
        ["Respond", "Playbooks propose actions; blocks run only after a human approves them."],
        ["Inline IPS (optional)", "Suricata in NFQUEUE mode drops attacks; fails open so traffic never stops."],
        ["Report", "Scheduled PDF reports, ATT&amp;CK heatmap, MTTD / MTTA / MTTR metrics."],
    ], s, [4.2 * cm, W - 4.2 * cm], bold_first=True))

    H1("6. Security hardening (v4.3)")
    st.append(table([
        ["Control", "Implementation", "Threat addressed"],
        ["Signed rule bundles", "Ed25519 signatures from a Vault transit key; sensors pin the public key; "
         "version numbers only move forward", "Tampered or rolled-back rules"],
        ["Mutual TLS", "Vault PKI issues server and sensor certificates; a sensor's certificate name must "
         "match its sensor ID", "Rogue sensors, eavesdropping"],
        ["SSO + MFA", "Keycloak with TOTP; the API accepts Keycloak tokens for its audience and maps realm roles",
         "Stolen passwords"],
        ["Tamper-evident audit", "Each audit row stores the hash of the previous row; database triggers block "
         "updates and deletes; /audit/verify checks the chain", "Covering tracks"],
    ], s, [3.4 * cm, W - 7.4 * cm, 4.0 * cm], bold_first=True))

    H1("7. Data lifecycle and privacy (v4.4)")
    st += bullets([
        "<b>Hot/cold storage</b>: data is partitioned by day; after 7 days it moves to a cheaper cold volume "
        "and it is deleted after 400 days.",
        "<b>Retro-hunting</b>: new indicators are searched day by day through stored events; matches are "
        "raised with their original time.",
        "<b>PII masking</b>: emails, URL parameters, sensitive headers and card numbers are masked unless the "
        "user's role has the <i>pii:read</i> permission; every clear-text view is audited.",
    ], s)

    H1("8. Verification and quality")
    P("Each version adds unit tests (no Docker needed) and live tests that run against a real lab with "
      "attacker, client and target hosts. The release gate rebuilds the whole lab from nothing and runs "
      "every test from every earlier version, so old features are re-checked each time.")
    st.append(table([
        ["Gate", "Tests", "Result"],
        ["v4.3.0", "712", "Passed"],
        ["v4.4.0 (final)", "730", "Passed in 1 h 57 min, 0 skipped"],
    ], s, [5 * cm, 3 * cm, W - 8 * cm], bold_first=True))
    st.append(Spacer(1, 8))
    H2("8.1 Live demonstration")
    P("After the final release the lab was started and test attacks were sent from the attacker host "
      "(172.28.0.66) to the target (172.28.0.10). Within one minute the system recorded:")
    st.append(table([
        ["Attack", "Detected by", "Alerts"],
        ["SQL injection (3 requests)", "Suricata signature sid 1000003", "3"],
        ["TCP port scan (300 ports)", "Host anomaly model", "30"],
        ["Both attacks", "ML flow classifier (scores 0.82 to 0.99)", "about 60"],
    ], s, [5 * cm, W - 7 * cm, 2 * cm], bold_first=True))
    H2("8.2 Notable defects found and fixed")
    st.append(table([
        ["Defect", "Fix"],
        ["Empty signed rule bundle skipped verification (rollback gap)", "Signed empty sets are now verified"],
        ["API p95 latency above target on a cold start", "Warm-up requests and a 5 s user cache"],
        ["Clock skew produced negative report durations", "Durations clamped to zero"],
        ["Fixed lab IPs collided with dynamic addresses", "Dynamic range moved to 172.28.0.128/25"],
        ["Entity graph showed lowest ports, not busiest", "Query changed to top-K by count"],
    ], s, [W * 0.55, W * 0.45]))

    H1("9. Limitations and future work")
    st += bullets([
        "Single-host lab: throughput is far below a production 10 Gbps link (v4.1 not built).",
        "No Kubernetes or high-availability deployment (v4.0, v4.2 not built).",
        "No multi-tenant isolation (v4.5 not built).",
        "Vault and Keycloak run in development mode with known credentials; production needs real secrets, "
        "TLS on every endpoint and persistent identity storage.",
        "The ML models are trained on lab and public data and should be retrained on the target network.",
    ], s)

    H1("10. How to run")
    st.append(code("cd nids\n"
                   "python -m venv .venv && .venv/Scripts/pip install -r requirements-dev.txt\n"
                   ".venv/Scripts/python tools/lab.py up       # build and start the lab\n"
                   ".venv/Scripts/python tools/lab.py          # status\n"
                   ".venv/Scripts/python tools/lab.py down     # stop\n"
                   ".venv/Scripts/python tools/release_gate.py # full release gate", s))
    st.append(table([["Address", "Service", "Sign-in"]] + [list(u) for u in URLS],
                    s, [5.2 * cm, 3.8 * cm, W - 9 * cm]))

    H1("Appendix A. Version history")
    st.append(table([["Version", "Phase", "Delivered"]] + [list(v) for v in VERSIONS],
                    s, [1.8 * cm, 1.4 * cm, W - 3.2 * cm], bold_first=True))
    doc.multiBuild(st)


# ================================================================ LEARNING GUIDE
def build_guide(path):
    s = make_styles(colors.HexColor("#1F6FEB"))
    W = A4[0] - 4 * cm
    doc = Doc(path, "NIDS - Learning Guide", "NIDS learning guide")
    st = []
    chap = [0]

    def H1(t):
        col = colors.HexColor(PART_COLOURS[chap[0] % len(PART_COLOURS)])
        chap[0] += 1
        sty = ParagraphStyle(f"g{chap[0]}", fontName="Arial-Bold", fontSize=17, leading=22,
                             textColor=colors.white, backColor=col, borderPadding=(8, 10, 8, 10),
                             spaceBefore=4, spaceAfter=16)
        s["h2"] = ParagraphStyle(f"h2c{chap[0]}", parent=s["h2"], textColor=col)
        st.append(PageBreak())
        st.append(Heading(t, sty, 0))

    def H2(t):
        st.append(CondPageBreak(3 * cm))
        st.append(Heading(t, s["h2"], 1))

    def P(t):
        st.append(Paragraph(t, s["body"]))

    def B(items):
        st.extend(bullets(items, s))

    def C(kind, body, title=None):
        st.append(callout(kind, body, s, title))

    # cover
    title = ParagraphStyle("t", fontName="Arial-Bold", fontSize=30, leading=36, textColor=colors.HexColor("#1F6FEB"))
    sub = ParagraphStyle("sb", fontName="Arial", fontSize=14, leading=20, textColor=MUTED)
    st += [Spacer(1, 3.5 * cm), Paragraph("Learn the NIDS", title), Spacer(1, 6),
           Paragraph("A colour-coded guide to how this network intrusion detection system works, "
                     "from a single packet to a finished incident report", sub), Spacer(1, 24)]
    stripe = Table([[""] * len(PART_COLOURS)], colWidths=[W / len(PART_COLOURS)] * len(PART_COLOURS),
                   rowHeights=[8])
    stripe.setStyle(TableStyle([("BACKGROUND", (i, 0), (i, 0), colors.HexColor(c))
                                for i, c in enumerate(PART_COLOURS)] + [("FONTNAME", (0, 0), (-1, -1), "Arial")]))
    st += [stripe, Spacer(1, 24),
           Paragraph(f"By {AUTHOR}", ParagraphStyle("au", parent=sub, fontName="Arial-Bold", textColor=INK)), Spacer(1, 6),
           Paragraph(f"Version v{VERSION}  {BULLET}  {TODAY}", sub), Spacer(1, 4),
           Paragraph(f'<link href="{REPO}" color="#1F6FEB">{REPO}</link>', s["body"]),
           NextPageTemplate("body"), PageBreak(),
           Paragraph("Contents", s["toctitle"]),
           Paragraph("Click any line to jump to it. The same entries are in the PDF bookmarks panel.",
                     s["small"]), toc_block(s)]

    # 0. how to read
    H1("How to read this guide")
    P("Each chapter explains one part of the system in plain words, then shows where it lives in the project "
      "and how to see it working. Colours tell you what kind of text you are reading:")
    for k, txt in [("key", "The one idea to take away from a section."),
                   ("important", "Something that breaks things, costs data or weakens security if you get it wrong."),
                   ("tip", "A shortcut or good habit."),
                   ("try", "A hands-on step to run in the lab."),
                   ("remember", "A fact worth memorising, often asked in interviews and exams.")]:
        C(k, txt)
    P(f"Inside the text, {hl('yellow highlight')} marks a term you should know, and "
      f"{imp('red bold')} marks a warning word.")

    # 1
    H1("1. What is a NIDS?")
    P(f"A {hl('Network Intrusion Detection System')} watches traffic on a network and raises an "
      f"{hl('alert')} when it sees something that looks like an attack. It is like a security camera for "
      "network traffic: it records and warns, while a firewall is the locked door.")
    st.append(table([
        ["Term", "Meaning"],
        ["IDS", "Detects and alerts. Does not stop traffic."],
        ["IPS", "Sits inline and can drop malicious packets."],
        ["NIDS", "Watches network traffic (packets, flows)."],
        ["HIDS", "Watches one computer (files, processes, logs)."],
        ["Signature detection", "Matches known attack patterns. Precise, but blind to new attacks."],
        ["Anomaly detection", "Learns what is normal and flags what is different. Finds new attacks, more noise."],
    ], s, [4 * cm, W - 4 * cm], head_bg=colors.HexColor("#1F6FEB"), bold_first=True))
    st.append(Spacer(1, 8))
    C("key", "Good NIDS combine methods. This project uses four: signatures, behaviour rules, "
             "machine learning and threat intelligence. Each covers the others' blind spots.")
    C("remember", f"{hl('False positive')} = an alert on harmless traffic.  {hl('False negative')} = an attack "
                  "with no alert. Tuning a NIDS is the balance between the two.")

    # 2
    H1("2. The big picture")
    P("Data moves through the system like an assembly line. Every box below is a separate service in its own "
      "Docker container, and the arrows are mostly messages on the event bus.")
    st.append(pipeline_diagram(W))
    st.append(Paragraph("The simplified data path. Blue: collect. Orange: detect and triage. Green: store and use.",
                        s["small"]))
    H2("The journey of one attack")
    for i, t in enumerate([
        "The attacker (172.28.0.66) sends <i>GET /?id=1 UNION SELECT 1,2--</i> to the web target (172.28.0.10).",
        "Suricata sees the packets, matches rule sid 1000003 and writes an alert to its EVE JSON log. Zeek "
        "writes a connection and HTTP log for the same traffic.",
        "Vector ships both logs to Redpanda topics <i>sensor.eve</i> and <i>sensor.zeek</i>.",
        "The enricher converts them to the OCSF schema and adds asset owner, country and ASN.",
        "Detectors read the enriched events: TI checks indicators, the behaviour engine and ML model score the flow.",
        "The alerter groups duplicates; the correlator joins related findings into one incident with a risk score.",
        "The analyst sees it in the console, opens the packets, and approves a block if needed.",
    ], 1):
        st.append(Paragraph(f'<font color="#1F6FEB"><b>Step {i}.</b></font>  {t}', s["bullet"]))
    C("key", "Each stage only talks to the bus, not to the next service directly. That is why one stage can "
             "crash and restart without losing data: the messages wait in Redpanda.")

    # 3
    H1("3. Capturing traffic: Suricata and Zeek")
    P(f"{hl('Suricata')} is a signature engine. It reassembles TCP streams, decodes protocols such as HTTP, DNS "
      f"and TLS, and checks them against {hl('rules')}. {hl('Zeek')} does not use rules to alert; it writes "
      "detailed logs of every connection, DNS query, HTTP request and SSH login. These logs feed the behaviour "
      "and ML detectors.")
    H2("Anatomy of a rule")
    st.append(code('alert http any any -> $HOME_NET any (\n'
                   '    msg:"NIDS LOCAL SQL injection UNION SELECT in URI";\n'
                   '    flow:established,to_server;  http.uri;\n'
                   '    content:"union"; nocase;  content:"select"; nocase; distance:0;\n'
                   '    classtype:web-application-attack;  sid:1000003; rev:1; )', s))
    st.append(table([
        ["Part", "Meaning"],
        ["alert", "Action. In IPS mode this can be <b>drop</b>."],
        ["http any any -> $HOME_NET any", "Protocol, source, direction, destination."],
        ["msg", "Text shown to the analyst."],
        ["flow / http.uri", "Only client-to-server traffic, look in the URL."],
        ["content ... nocase", "The bytes to find, case-insensitive. <i>distance:0</i> = SELECT after UNION."],
        ["sid / rev", "Unique rule ID and its revision."],
    ], s, [5 * cm, W - 5 * cm], head_bg=colors.HexColor("#0E7C86"), bold_first=True))
    st.append(Spacer(1, 8))
    C("important", f"Every rule needs a {imp('unique sid')}. In this project local rules use 1000000+, IPS rules "
                   "1100000+, behaviour detectors 4000001-4000006 and retro-hunt 3100001-3100004. A duplicate "
                   "sid means Suricata loads only one of the two rules.")
    C("tip", "Custom rules uploaded in the console are signed and pushed to every sensor by the fleet manager, "
             "so you never copy rule files by hand.")
    C("try", ["Send the attack and look for the alert:",
              code('docker compose -p nids exec attacker curl -s \\\n'
                   '  "http://172.28.0.10/?id=1%20UNION%20SELECT%201,2--"', s)])

    # 4
    H1("4. Moving data: Vector and Redpanda")
    P(f"{hl('Vector')} tails the sensor logs and ships them. If the network to the central site is down it "
      f"{hl('buffers on disk')} and replays later. {hl('Redpanda')} is a Kafka-compatible "
      f"{hl('event bus')}: producers write messages to named {hl('topics')}, and each consumer reads at its "
      "own pace and remembers its position (offset).")
    st.append(table([
        ["Topic", "Contains"],
        ["sensor.eve", "Raw Suricata alerts and protocol events"],
        ["sensor.zeek", "Raw Zeek logs"],
        ["events.enriched", "OCSF events with asset, geo and ASN context"],
        ["detections", "Findings from TI, behaviour, ML, anomaly and retro-hunt"],
        ["dead-letter queue", "Messages that failed validation, kept for inspection"],
    ], s, [4.2 * cm, W - 4.2 * cm], head_bg=colors.HexColor("#0E7C86"), bold_first=True))
    st.append(Spacer(1, 8))
    C("key", "A bus decouples producers from consumers. Adding a new detector means adding a new consumer; "
             "nothing else changes.")
    C("remember", f"A {hl('dead-letter queue (DLQ)')} catches bad messages so one broken event cannot block the "
                  "whole pipeline.")

    # 5
    H1("5. Making data useful: OCSF and enrichment")
    P(f"Suricata and Zeek describe the same connection in different formats. The normaliser maps both to "
      f"{hl('OCSF')} (Open Cybersecurity Schema Framework), so every later stage reads one format. The "
      "enricher then adds context:")
    B(["<b>Asset</b>: which server or laptop an IP belongs to, its owner and how critical it is.",
       "<b>GeoIP</b>: country and city of public addresses.",
       "<b>ASN</b>: the network operator (for example a cloud provider or ISP)."])
    C("key", "Context turns '10.0.0.5 talked to 203.0.113.9' into 'the payroll server talked to a host in "
             "another country owned by a hosting provider'. Analysts decide faster with context.")

    # 6
    H1("6. Threat intelligence and retro-hunting")
    P(f"An {hl('IOC')} (indicator of compromise) is a known-bad IP, domain, URL or file hash. The TI service "
      "downloads IOCs from abuse.ch, AlienVault OTX and MISP and checks every enriched event against them.")
    P(f"Indicators often arrive {imp('days after')} the attack happened. The {hl('retro-hunt')} service (v4.4) "
      "fixes this: whenever a new IOC arrives it searches stored events day by day and raises a finding with "
      "the original time of the traffic.")
    C("remember", "Retro-hunting answers 'were we already hit by this?' A live matcher only answers 'is it happening now?'")

    # 7
    H1("7. Behaviour detection")
    P("Some attacks have no signature: a port scan is just many normal-looking connections. The behaviour "
      f"engine keeps a {hl('sliding time window')} per entity (an IP, a host pair) and fires when a pattern "
      "crosses a threshold.")
    st.append(table([["Detector", "Fires when (defaults)", "ATT&amp;CK"]] + [list(d) for d in DETECTORS],
                    s, [2.6 * cm, W - 5 * cm, 2.4 * cm], head_bg=colors.HexColor("#1A7F37"), bold_first=True))
    st.append(Spacer(1, 8))
    C("tip", "Thresholds are environment variables (NIDS_BEHAVIOR_&lt;PARAM&gt;). Lower them to catch slower "
             "attacks; raise them if a busy network produces false positives.")
    C("important", f"Behaviour detectors depend on {imp('correct timestamps')}. They use event time, not "
                   "arrival time, so a delayed log still lands in the right window.")

    # 8
    H1("8. Machine learning")
    H2("Flow classifier (supervised)")
    P(f"Each Zeek flow becomes a fixed {hl('feature vector')} (bytes, packets, duration, flags, ports...). An "
      f"{hl('XGBoost')} model trained on labelled benign and attack flows gives a score from 0 to 1. The model "
      f"is exported to {hl('ONNX')} so the scorer runs fast without the training libraries.")
    H2("Host anomaly (unsupervised)")
    P(f"{hl('Isolation Forest')} and an {hl('autoencoder')} learn what each host normally does. A host that "
      "suddenly behaves differently (like the attacker during a port scan) gets a high anomaly score.")
    H2("Explanations and MLOps")
    B([f"{hl('SHAP')} values show which features pushed a score up, so analysts can trust or reject an ML alert.",
       "Analyst labels (true / false positive) go back into the training set.",
       f"New models start in {hl('shadow')} mode (scored, not alerted), then {hl('canary')} (a share of traffic), "
       "then become champion in the MLflow registry.",
       f"{hl('Drift')} monitoring warns when live traffic stops looking like the training data."])
    C("key", "Supervised ML finds attacks like ones it has seen. Unsupervised ML finds anything unusual. "
             "Using both gives coverage and precision.")
    C("important", f"A model trained on the lab is {imp('not ready')} for a real network. Retrain it on that "
                   "network's traffic before trusting its scores.")

    # 9
    H1("9. From alerts to incidents")
    P(f"One scan can create hundreds of alerts. The {hl('alerter')} groups identical alerts "
      f"({hl('deduplication')}) and drops known noise ({hl('suppression rules')}). The {hl('correlator')} "
      "joins findings that share hosts and time into one incident and maps them to MITRE ATT&amp;CK.")
    H2("MITRE ATT&amp;CK in one minute")
    P(f"ATT&amp;CK is a public catalogue of attacker behaviour. {hl('Tactics')} are the goal (Discovery, Credential "
      f"Access, Exfiltration); {hl('techniques')} are the method (T1046 Network Service Discovery = port scan).")
    H2("Risk score and automatic cases")
    st.append(table([
        ["Risk", "Priority", "What happens"],
        [">= 85", "P1", "Case opened automatically, shortest SLA"],
        [">= 70", "P2", "Case opened automatically"],
        [">= 40", "P3", "Incident listed for review"],
        ["< 40", "P4", "Low priority"],
    ], s, [3 * cm, 2.5 * cm, W - 5.5 * cm], head_bg=colors.HexColor("#7B3FC4"), bold_first=True))
    st.append(Spacer(1, 8))
    C("remember", "More ATT&amp;CK tactics in one incident means a more advanced attack, so the risk score goes up.")

    # 10
    H1("10. Investigation, cases and response")
    B(["<b>Cases</b>: assign to an analyst, comment, track SLA, see a full timeline.",
       f"<b>Packets per alert</b>: {hl('pcapd')} keeps a rolling ring of recent packets per sensor, so you can "
       "download exactly the packets behind an alert.",
       "<b>Entity graph</b>: who talked to whom, on which ports.",
       "<b>Hunting</b>: search events by IP, field or free text."])
    H2("Response")
    P("Playbooks suggest actions such as blocking an IP. A block runs only after a human approves it, and it "
      "is applied by a separate nft-agent that changes firewall rules.")
    C("important", f"Automatic blocking can take down a business service on a false positive. This project "
                   f"{imp('always requires human approval')} for blocks.")
    H2("Inline IPS")
    P(f"Optionally Suricata can sit inline (NFQUEUE) and drop attacks itself. It is built to "
      f"{hl('fail open')}: if the engine is overloaded or down, traffic passes instead of the network stopping.")
    C("remember", "Fail-open favours availability; fail-closed favours security. Most networks choose fail-open "
                  "for an IPS.")
    C("try", ["Propose and approve a block on the attacker from the Response page, then retry the attack:",
              code('docker compose -p nids exec attacker curl -s -m 5 http://172.28.0.10/', s)])

    # 11
    H1("11. Securing the NIDS itself (v4.3)")
    P("A NIDS is a high-value target: an attacker who controls it can hide. Four controls protect it.")
    st.append(table([
        ["Control", "How it works", "Stops"],
        ["Signed rules", f"Ed25519 signature on each rule bundle; sensors pin the public key and refuse "
                         f"older versions ({hl('rollback protection')})", "Fake or downgraded rules"],
        ["mTLS", "Both sides show certificates from Vault PKI; the sensor certificate name must equal its ID",
         "Rogue sensors"],
        ["SSO + MFA", "Keycloak login with a one-time code (TOTP) from an authenticator app", "Stolen passwords"],
        ["Hash-chained audit", "Each row includes the previous row's hash; triggers block edits and deletes",
         "Hidden changes"],
    ], s, [3 * cm, W - 6.4 * cm, 3.4 * cm], head_bg=colors.HexColor("#B4441B"), bold_first=True))
    st.append(Spacer(1, 8))
    C("key", "Signing proves who made the rules; the version number proves they are the newest. You need both.")
    C("important", f"The lab Vault and Keycloak run in {imp('dev mode with known passwords')}. Never expose "
                   "them outside your machine.")

    # 12
    H1("12. Data lifecycle and privacy (v4.4)")
    B([f"{hl('Hot/cold tiering')}: ClickHouse keeps the last 7 days on the fast disk, moves older day-partitions "
       "to a cold volume, and deletes them after 400 days (TTL rules).",
       f"{hl('PII masking')}: emails, URL parameters, cookies and auth headers, and card numbers (checked with "
       "the Luhn algorithm) are masked for users without the pii:read permission.",
       "Viewing unmasked data writes a pii_access record to the audit log."])
    C("remember", "Partitioning by day makes moving and deleting old data cheap: whole partitions move instead "
                  "of single rows.")

    # 13
    H1("13. Monitoring and testing")
    H2("Monitoring")
    P(f"Every service exposes metrics. {hl('Prometheus')} scrapes them and runs alert rules such as "
      f"SensorOffline or RetroHuntFailing; {hl('Grafana')} draws the dashboards.")
    H2("Release gates")
    P(f"A version is finished only when its {hl('release gate')} passes: the lab is rebuilt from nothing and "
      "every unit and live test from every version runs. The final v4.4 gate ran 730 tests in about 2 hours.")
    C("important", f"A {imp('skipped test counts as a failure')} in the gate. Otherwise a broken dependency "
                   "could hide behind a skip.")
    C("tip", "Use NIDS_KEEP_LAB=1 and NIDS_REUSE_LAB=1 to run one test file against a running lab instead of "
             "rebuilding it every time.")

    # 14
    H1("14. Hands-on exercises")
    P("Start the lab first, then work through these in order. Each one shows a different detector.")
    exercises = [
        ("Start and check", ".venv/Scripts/python tools/lab.py up\n.venv/Scripts/python tools/lab.py",
         "All services show running. Open http://127.0.0.1:18080 and sign in."),
        ("SQL injection", 'docker compose -p nids exec attacker curl -s \\\n'
                          '  "http://172.28.0.10/?id=1%20UNION%20SELECT%201,2--"',
         "Alert 'NIDS LOCAL SQL injection UNION SELECT in URI' in Alerts."),
        ("Port scan", "docker compose -p nids exec attacker nmap -sS -p 1-300 172.28.0.10",
         "Anomaly and ML alerts for 172.28.0.66, then an incident."),
        ("Investigate", "(console) Alerts -> open the SQLi alert -> Packets / Graph",
         "Download the PCAP; see the attacker in the entity graph."),
        ("Query the data", 'curl -s "http://127.0.0.1:18123/?user=nids&password=nids" \\\n'
                           '  --data "SELECT signature, count() FROM nids.alerts GROUP BY signature"',
         "Alert counts per signature."),
        ("Verify the audit log", "(API) GET /api/v1/audit/verify",
         "ok: true, the hash chain is intact."),
        ("Stop", ".venv/Scripts/python tools/lab.py down", "Containers removed, memory freed."),
    ]
    for i, (name, cmd, expect) in enumerate(exercises, 1):
        C("try", [code(cmd, s), f"<b>Expected:</b> {expect}"], title=f"Exercise {i}: {name}")

    # 15
    H1("15. Glossary")
    st.append(table([["Term", "Meaning"]] + [list(r) for r in [
        ["Alert", "A single detection raised by a rule or model."],
        ["ASN", "Autonomous System Number: identifies the network operator of an IP."],
        ["ATT&amp;CK", "MITRE's catalogue of attacker tactics and techniques."],
        ["Canary", "Sending a small share of traffic to a new model before full rollout."],
        ["ClickHouse", "Columnar database used for events and alerts."],
        ["DLQ", "Dead-letter queue: where invalid messages are parked."],
        ["Drift", "Live data no longer resembling the training data."],
        ["Ed25519", "Modern digital-signature algorithm used to sign rule bundles."],
        ["EVE JSON", "Suricata's JSON output format."],
        ["Fail-open", "On failure, let traffic pass rather than block it."],
        ["Incident", "Related findings grouped and scored as one attack."],
        ["IOC", "Indicator of compromise: a known-bad IP, domain, URL or hash."],
        ["mTLS", "Mutual TLS: both client and server prove identity with certificates."],
        ["MTTD / MTTR", "Mean time to detect / to respond."],
        ["OCSF", "Open Cybersecurity Schema Framework: common event format."],
        ["ONNX", "Portable format for running trained ML models."],
        ["PCAP", "Packet capture file."],
        ["RBAC", "Role-based access control."],
        ["SHAP", "Method that explains each ML prediction by feature contribution."],
        ["sid", "Suricata rule ID."],
        ["TOTP", "Time-based one-time password (authenticator app codes)."],
        ["TTL", "Time to live: when data moves or is deleted automatically."],
    ]], s, [3.2 * cm, W - 3.2 * cm], head_bg=colors.HexColor("#1B3A5C"), bold_first=True))

    # 16
    H1("16. Check yourself")
    qa = [
        ("Why does the project use Zeek as well as Suricata?",
         "Suricata alerts on known patterns; Zeek logs every connection so behaviour and ML detectors can find "
         "attacks with no signature."),
        ("A new IOC arrives today for an IP seen last week. What finds it?",
         "The retro-hunt service, which searches stored events and reports the original time."),
        ("What stops an attacker from pushing an old, weaker rule set to sensors?",
         "Rollback protection: sensors keep the highest signed version and reject lower ones."),
        ("Why does a block need human approval?",
         "A false positive could block a legitimate service; a human checks first."),
        ("What does fail-open mean for the inline IPS?",
         "If the engine fails or overloads, traffic passes instead of the network stopping."),
        ("Which risk score opens a case automatically?", "70 or higher (P2); 85 or higher is P1."),
        ("Why is data partitioned by day?",
         "Whole partitions can move to cold storage or be deleted cheaply."),
    ]
    for i, (q, a) in enumerate(qa, 1):
        st.append(KeepTogether([
            Paragraph(f'<font color="#1F6FEB"><b>Q{i}.</b></font> <b>{q}</b>', s["body"]),
            Paragraph(f'<font color="#1A7F37"><b>Answer:</b></font> {a}', s["bullet"]),
            Spacer(1, 4)]))
    doc.multiBuild(st)


if __name__ == "__main__":
    out = HERE
    build_report(os.path.join(out, "NIDS_Project_Report.pdf"))
    build_guide(os.path.join(out, "NIDS_Learning_Guide.pdf"))
    print("wrote", os.path.join(out, "NIDS_Project_Report.pdf"))
    print("wrote", os.path.join(out, "NIDS_Learning_Guide.pdf"))
