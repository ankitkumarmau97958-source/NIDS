"""Build docs/NIDS_Architecture_Phases_Versions.pdf

Run:  python docs/build_pdf.py
"""
from pathlib import Path

from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, Preformatted,
                                SimpleDocTemplate, Spacer, Table, TableStyle)

OUT = Path(__file__).with_name("NIDS_Architecture_Phases_Versions.pdf")

INK = colors.HexColor("#1F2937")
MUTED = colors.HexColor("#6B7280")
ACCENT = colors.HexColor("#1D4ED8")
LINE = colors.HexColor("#D1D5DB")
HEAD_BG = colors.HexColor("#E5EDFB")
ZEBRA = colors.HexColor("#F7F8FA")

LAYER_COLORS = [
    "#E0F2FE", "#DBEAFE", "#EDE9FE", "#FCE7F3", "#FEF3C7",
    "#DCFCE7", "#FFEDD5", "#F1F5F9", "#E0E7FF", "#F5F5F4",
]

ss = getSampleStyleSheet()
H1 = ParagraphStyle("H1", parent=ss["Heading1"], fontSize=17, textColor=INK,
                    spaceBefore=6, spaceAfter=8)
H2 = ParagraphStyle("H2", parent=ss["Heading2"], fontSize=12.5, textColor=ACCENT,
                    spaceBefore=10, spaceAfter=5)
BODY = ParagraphStyle("BODY", parent=ss["BodyText"], fontSize=9.5, leading=13.5,
                      textColor=INK, spaceAfter=5)
SMALL = ParagraphStyle("SMALL", parent=BODY, fontSize=8.3, leading=11)
CELL = ParagraphStyle("CELL", parent=BODY, fontSize=8.3, leading=10.8, spaceAfter=0)
CELLB = ParagraphStyle("CELLB", parent=CELL, fontName="Helvetica-Bold")
BULLET = ParagraphStyle("BULLET", parent=BODY, leftIndent=12, bulletIndent=2, spaceAfter=2)
CODE = ParagraphStyle("CODE", parent=ss["Code"], fontSize=7.6, leading=9.6,
                      backColor=ZEBRA, borderPadding=6, textColor=INK)
TITLE = ParagraphStyle("TITLE", parent=ss["Title"], fontSize=26, leading=32, textColor=INK)
SUB = ParagraphStyle("SUB", parent=BODY, fontSize=12, leading=16, alignment=TA_CENTER,
                     textColor=MUTED)


def p(text, style=BODY):
    return Paragraph(text, style)


def bullets(items):
    return [Paragraph(i, BULLET, bulletText="•") for i in items]


def table(rows, widths, header=True):
    data = [[c if not isinstance(c, str) else Paragraph(c, CELLB if (header and r == 0) else CELL)
             for c in row] for r, row in enumerate(rows)]
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("GRID", (0, 0), (-1, -1), 0.4, LINE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 3.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), HEAD_BG))
    for r in range(1 if header else 0, len(rows)):
        if r % 2 == 0:
            style.append(("BACKGROUND", (0, r), (-1, r), ZEBRA))
    t.setStyle(TableStyle(style))
    return t


# --------------------------------------------------------------------------- diagrams
def arrow_down(d, x, y_top, y_bot):
    d.add(Line(x, y_top, x, y_bot + 4, strokeColor=MUTED, strokeWidth=1))
    d.add(Polygon([x - 3, y_bot + 5, x + 3, y_bot + 5, x, y_bot], fillColor=MUTED,
                  strokeColor=MUTED))


def architecture_diagram():
    W, H = 175 * mm, 215 * mm
    d = Drawing(W, H)
    layers = [
        ("L0  Traffic sources", "Live NIC (libpcap / AF_PACKET / AF_XDP) | SPAN | Cloud VPC mirror | eBPF (K8s) | PCAP replay"),
        ("L1  Sensor service", "Capture mgr -> Suricata (signatures) | Zeek (protocol logs, JA3/JA4) | Flow features | PCAP ring | Vector agent"),
        ("L2  Message bus", "Kafka / Redpanda: sensor.alerts | sensor.zeek | sensor.flows | events.enriched | detections | incidents | dlq"),
        ("L3  Normalize + enrich", "OCSF schema | GeoIP / ASN | asset + identity | threat-intel lookup (Redis cache)"),
        ("L4  Detection services", "TI matcher | behaviour engine (Flink): scan, brute force, beacon, DNS tunnel, exfil, lateral"),
        ("L5  ML platform", "feature-svc | ml-scorer (ONNX) | trainer | MLflow registry | drift monitor | feedback labels"),
        ("L6  Correlation", "dedup -> entity grouping -> MITRE ATT&CK mapping -> risk score 0-100 -> incident"),
        ("L7  Storage", "ClickHouse (hot) | S3 / MinIO Parquet (cold) | PCAP store | PostgreSQL | Redis"),
        ("L8  API + application", "API gateway (REST/WS, OIDC, RBAC) | SOC web UI | notifier | SOAR (human-approved block)"),
        ("L9  Control plane + ops", "rule mgmt (Git) | fleet mgr (gRPC) | Prometheus/Grafana | Loki | Vault | CI/CD + ArgoCD"),
    ]
    box_h = 15 * mm
    gap = (H - len(layers) * box_h) / (len(layers) - 1)
    for i, (name, desc) in enumerate(layers):
        y = H - (i + 1) * box_h - i * gap
        d.add(Rect(0, y, W, box_h, rx=4, ry=4, fillColor=colors.HexColor(LAYER_COLORS[i]),
                   strokeColor=colors.HexColor("#94A3B8"), strokeWidth=0.6))
        d.add(String(6, y + box_h - 15, name, fontName="Helvetica-Bold", fontSize=10,
                     fillColor=INK))
        d.add(String(6, y + 7, desc, fontName="Helvetica", fontSize=7.1, fillColor=INK))
        if i < len(layers) - 1:
            arrow_down(d, W / 2, y, y - gap)
    return d


def roadmap_diagram():
    W, H = 175 * mm, 34 * mm
    d = Drawing(W, H)
    stages = [("v0.1", "Setup", "~2w"), ("v1.0", "Signature\nNIDS + UI", "~6w"),
              ("v1.5", "Kafka, enrich,\nTI, fleet", "~6w"), ("v2.5", "Behaviour +\nML + MLOps", "~8w"),
              ("v3.5", "Correlation,\ncases, SOAR", "~6w"), ("v4.5", "K8s, cloud,\n10G, mTLS", "~8w"),
              ("v5.x", "Advanced AI", "ongoing")]
    n = len(stages)
    y_line = H - 8 * mm
    x0, x1 = 8 * mm, W - 8 * mm
    d.add(Line(x0, y_line, x1, y_line, strokeColor=ACCENT, strokeWidth=2))
    step = (x1 - x0) / (n - 1)
    for i, (ver, label, dur) in enumerate(stages):
        x = x0 + i * step
        d.add(Rect(x - 4, y_line - 4, 8, 8, fillColor=ACCENT, strokeColor=ACCENT))
        d.add(String(x, y_line + 9, ver, fontName="Helvetica-Bold", fontSize=10,
                     textAnchor="middle", fillColor=INK))
        for j, line in enumerate(label.split("\n")):
            d.add(String(x, y_line - 16 - j * 10, line, fontName="Helvetica", fontSize=7.8,
                         textAnchor="middle", fillColor=INK))
        d.add(String(x, y_line - 42, dur, fontName="Helvetica-Oblique", fontSize=7.5,
                     textAnchor="middle", fillColor=MUTED))
    return d


def sensor_diagram():
    W, H = 175 * mm, 40 * mm
    d = Drawing(W, H)
    boxes = [("PCAP / NIC", 0), ("Suricata\n(EVE JSON)", 1), ("eve.json\n(output volume)", 2),
             ("Python validator\n+ pytest", 3), ("PASS / FAIL\nreport", 4)]
    bw, bh = 30 * mm, 20 * mm
    step = (W - bw) / 4
    y = (H - bh) / 2
    for label, i in boxes:
        x = i * step
        d.add(Rect(x, y, bw, bh, rx=4, ry=4, fillColor=colors.HexColor(LAYER_COLORS[i]),
                   strokeColor=colors.HexColor("#94A3B8")))
        lines = label.split("\n")
        for j, line in enumerate(lines):
            d.add(String(x + bw / 2, y + bh / 2 + 3 - j * 10 + (len(lines) - 1) * 4, line,
                         fontName="Helvetica-Bold" if j == 0 else "Helvetica", fontSize=8,
                         textAnchor="middle", fillColor=INK))
        if i < 4:
            ax = x + bw
            d.add(Line(ax + 2, y + bh / 2, ax + step - bw - 4, y + bh / 2, strokeColor=MUTED))
            tx = ax + step - bw - 2
            d.add(Polygon([tx - 5, y + bh / 2 + 3, tx - 5, y + bh / 2 - 3, tx, y + bh / 2],
                          fillColor=MUTED, strokeColor=MUTED))
    return d


# --------------------------------------------------------------------------- page chrome
def on_page(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(18 * mm, 10 * mm, "NIDS - Architecture, Phases & Versions")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.setStrokeColor(LINE)
    canvas.line(18 * mm, 13 * mm, A4[0] - 18 * mm, 13 * mm)
    canvas.restoreState()


def on_first(canvas, doc):
    pass


# --------------------------------------------------------------------------- content
def build():
    s = []
    FW = 174 * mm  # frame width

    # Cover
    s += [Spacer(1, 55 * mm), p("Network Intrusion Detection System", TITLE),
          Spacer(1, 4 * mm), p("End-to-End Architecture, Phases &amp; Version Roadmap", SUB),
          Spacer(1, 2 * mm), p("Fully software-based design", SUB),
          Spacer(1, 60 * mm),
          p("Document version 1.0 &nbsp;|&nbsp; December 2026", SUB), PageBreak()]

    # 1 Overview
    s.append(p("1. Overview", H1))
    s.append(p("This document describes a Network Intrusion Detection System (NIDS) that passively "
               "inspects network traffic, detects malicious activity with signatures, threat "
               "intelligence, behavioural rules and machine learning, and presents prioritised "
               "incidents to analysts. The system is built in versioned increments; each version "
               "must pass its test suite before the next one starts."))
    s.append(p("1.1 Is it fully software?", H2))
    s.append(p("Yes. Every component can run as software on ordinary Linux machines, VMs, "
               "containers or cloud. Dedicated hardware (network TAPs, packet brokers, SmartNICs) "
               "is an optional optimisation for lossless capture above roughly 10 Gbps."))
    s.append(table([
        ["Part", "Software-only option", "Hardware needed only when"],
        ["Traffic capture", "libpcap / AF_PACKET / AF_XDP on a normal NIC, SPAN port, cloud traffic "
         "mirroring, eBPF in Kubernetes, PCAP file replay", "Lossless capture above ~10 Gbps"],
        ["Detection engines", "Suricata, Zeek, custom Python / Go / Rust", "Never"],
        ["Streaming, storage, ML, UI", "Kafka, Flink, ClickHouse, PyTorch, React", "Never"],
        ["Deployment", "Docker, Kubernetes, any Linux VM", "Never"],
    ], [35 * mm, 95 * mm, 44 * mm]))
    s.append(p("1.2 Requirements", H2))
    s.append(table([
        ["Concern", "Target"],
        ["Throughput", "1 Gbps single node (v1.0); 10 Gbps per sensor (v4.2); scale out horizontally"],
        ["Packet drop", "&lt; 0.1 % under sustained load"],
        ["Detection latency", "Signature &lt; 1 s, ML &lt; 30 s, correlation &lt; 2 min"],
        ["Availability", "Sensors fail-open; central platform 99.9 %"],
        ["Retention", "Hot metadata 30 d, cold 1 y+, PCAP 3-7 d rolling"],
        ["Security", "mTLS everywhere, RBAC, SSO + MFA, tamper-evident audit log"],
    ], [40 * mm, 134 * mm]))
    s.append(PageBreak())

    # 2 Architecture
    s.append(p("2. Layered architecture", H1))
    s.append(p("Data flows top to bottom. Each layer is a set of independently deployable "
               "services connected through the message bus."))
    s.append(architecture_diagram())
    s.append(PageBreak())

    s.append(p("2.1 Detection layers", H2))
    s.append(table([
        ["Layer", "Technique", "Catches", "Weakness"],
        ["Signature", "Suricata + ET rules, YARA on extracted files", "Known exploits, malware C2, policy violations", "Zero-days, encrypted payloads"],
        ["Threat intel", "IOC match: IP, domain, JA3/JA4, file hash", "Known bad infrastructure", "Stale feeds, false positives"],
        ["Behavioural", "Stateful windows (Flink)", "Scans, brute force, lateral SMB/RDP, DNS tunnelling, beaconing", "Needs per-environment tuning"],
        ["ML anomaly", "Isolation Forest, autoencoder, host baselines", "Unusual volumes, new peers, exfiltration", "Higher FP rate, explainability"],
        ["ML classifier", "XGBoost / LightGBM on flow features", "DoS, DDoS, botnet, recon", "Concept drift"],
        ["Encrypted traffic", "Sequence models on size + timing", "Malware inside TLS", "Needs good labels"],
    ], [24 * mm, 46 * mm, 58 * mm, 46 * mm]))

    s.append(p("2.2 Microservices", H2))
    s.append(table([
        ["#", "Service", "Technology", "Responsibility"],
        ["1", "sensor", "Suricata + Zeek + Go wrapper", "Capture, signature detection, protocol logs"],
        ["2", "flow-extractor", "Go / Rust (Python for MVP)", "~80 flow features per connection"],
        ["3", "sensor-agent", "Vector", "Buffer, ship, health"],
        ["4", "normalizer-svc", "Python / Go", "Convert to OCSF / ECS schema"],
        ["5", "enricher-svc", "Python / Go", "GeoIP, ASN, asset, user, TI context"],
        ["6", "ti-svc", "Python", "Pull MISP / OTX / abuse.ch feeds; Bloom-filter match"],
        ["7", "behavior-engine", "Flink or Python Faust", "Stateful, time-window detections"],
        ["8", "ml-scorer-svc", "FastAPI + ONNX Runtime", "Real-time anomaly / class scores"],
        ["9", "trainer", "scikit-learn, XGBoost, PyTorch", "Offline training and evaluation"],
        ["10", "correlator-svc", "Go / Python", "Dedup, incidents, risk score"],
        ["11", "api-gateway", "FastAPI / Go", "REST + WebSocket, auth, RBAC"],
        ["12", "web-ui", "React + TypeScript", "SOC console"],
        ["13", "notifier-svc", "Python", "Email, Slack, webhook"],
        ["14", "soar-svc", "Python", "Playbooks; firewall / security-group block"],
        ["15", "fleet-mgr", "Go (gRPC)", "Sensor registration, rule / model push, health"],
        ["16", "rule-mgmt", "Git + CI", "Rule versioning, testing, signing"],
    ], [8 * mm, 30 * mm, 50 * mm, 86 * mm]))
    s.append(PageBreak())

    s.append(p("2.3 Storage", H2))
    s.append(table([
        ["Data", "Store", "Why"],
        ["Alerts, Zeek logs, flows (hot)", "ClickHouse / OpenSearch", "Fast aggregation and hunting"],
        ["Long-term logs", "S3 / MinIO + Parquet / Iceberg", "Cheap; retro-hunt new IOCs"],
        ["PCAP", "Ring buffer + object store", "Forensics; pivot alert to packets"],
        ["Cases, rules, RBAC, config", "PostgreSQL", "Transactional"],
        ["Cache, counters", "Redis", "TI lookups, dedup windows"],
    ], [52 * mm, 55 * mm, 67 * mm]))

    s.append(p("2.4 Common event schema (OCSF style)", H2))
    s.append(Preformatted("""{
  "event_id": "uuid",            "time": "2026-12-14T10:22:31.123Z",
  "sensor_id": "sensor-dc1-01",  "type": "alert | flow | dns | http | tls | anomaly",
  "community_id": "1:hO+sN4H+MG5MY/8hIrXPqc4ZQz0=",
  "src": {"ip": "10.0.5.23", "port": 51544, "asset": "hr-laptop-12", "user": "a.kumar"},
  "dst": {"ip": "185.x.x.x", "port": 443, "asn": 9009, "geo": "NL", "domain": "x.example"},
  "proto": "tcp", "app_proto": "tls",
  "detection": {"engine": "suricata|ti|behavior|ml", "rule_id": "2034567",
                "severity": 1, "confidence": 0.92, "attack": ["T1071.001"]},
  "risk_score": 87, "incident_id": "inc-000123"
}""", CODE))

    s.append(p("2.5 Repository layout", H2))
    s.append(Preformatted("""nids/
  sensor/          Dockerfile, suricata.yaml, zeek scripts, capture wrapper
  flow-extractor/
  services/        normalizer, enricher, ti, correlator, notifier, soar, fleet-mgr
  stream/          Flink jobs (behavioural detections)
  ml/              features, training, models, scorer, notebooks
  api/             gateway, auth, OpenAPI spec
  web-ui/          React app
  rules/           custom Suricata rules + tests (pcap -> expected alert)
  deploy/          docker-compose, helm, terraform
  tests/           unit, integration, pcap replay, load
  tools/           pcap generators, validators
  docs/""", CODE))

    s.append(p("2.6 End-to-end flow of one attack", H2))
    s += bullets([
        "Exploit traffic reaches a DMZ server; the sensor's Suricata engine raises an ET alert, Zeek logs the HTTP session, PCAP is retained.",
        "Sensor agent ships events to Kafka (~200 ms). Enricher tags the server as a critical asset and the source IP with TI score 85.",
        "Ten minutes later the server beacons to a new domain; the behaviour engine fires and the ML anomaly score is 0.93.",
        "Correlator joins both on the host into incident \"Exploit -&gt; C2\" (T1190 -&gt; T1071), risk 94; on-call analyst is paged.",
        "Analyst reviews PCAP, approves the SOAR block, and the verdict is stored as a training label.",
    ])
    s.append(PageBreak())

    # 3 Phases & versions
    s.append(p("3. Phases and versions", H1))
    s.append(p("Every version is releasable and demonstrable. <b>Release gate:</b> a version ships only "
               "when all of its test cases pass; work on the next version starts after that. "
               "Durations assume a team of 1-3 people."))
    s.append(roadmap_diagram())
    s.append(Spacer(1, 3 * mm))

    phases = [
        ("Phase 0 - Foundation (1-2 weeks)", "Working development environment and detection pipeline skeleton.", [
            ["v0.1", "Monorepo, Docker Compose, Python test harness; synthetic attack PCAP generator; "
                     "Suricata container reads a PCAP and writes eve.json; validator + pytest suite.",
             "PCAP replay produces the expected alerts; benign PCAP produces none; all tests green."],
        ]),
        ("Phase 1 - Signature NIDS MVP (4-6 weeks)", "Usable signature-based NIDS with a dashboard.", [
            ["v0.5", "Live capture (AF_PACKET), Suricata + ET Open, Zeek logs, Vector -&gt; ClickHouse", "Live traffic alerts stored and queryable"],
            ["v0.8", "FastAPI backend: alert list, filters, search; JWT login", "API tests; auth enforced"],
            ["v1.0", "React dashboard, email / Slack alerts, custom rule upload", "nmap / SQLi / malware PCAP visible in UI within 5 s"],
        ]),
        ("Phase 2 - Scalable pipeline + enrichment (4-6 weeks)", "Production-grade data flow.", [
            ["v1.1", "Kafka / Redpanda bus, DLQ, schema registry", "No loss across broker restart"],
            ["v1.2", "Normalizer (OCSF), enricher (GeoIP, ASN, assets)", "Schema contract tests"],
            ["v1.3", "TI service: abuse.ch, OTX, MISP; IOC matching", "Known IOC PCAP produces TI alert"],
            ["v1.4", "Alert dedup, suppression rules, RBAC", "Duplicate storm collapses to 1 alert"],
            ["v1.5", "Multi-sensor, fleet manager, Prometheus + Grafana", "Sensor offline then replays buffered data"],
        ]),
        ("Phase 3 - Behavioural + ML detection (6-8 weeks)", "Detect unknown attacks.", [
            ["v2.0", "Flow feature extractor; behaviour engine: scan, brute force, DNS tunnel, beacon, exfil, lateral", "Each detector fires on its PCAP, silent on benign"],
            ["v2.1", "XGBoost multi-class classifier (CIC-IDS2017 + UNSW-NB15), ONNX scorer", "F1 &gt;= 0.95 held-out; cross-dataset report"],
            ["v2.2", "Isolation Forest + autoencoder with host baselines", "FP rate &lt;= 1 % on benign baseline"],
            ["v2.3", "SHAP explanations in UI", "Top features shown for every ML alert"],
            ["v2.4", "Analyst TP / FP feedback -&gt; label topic", "Labels land in training set"],
            ["v2.5", "MLflow registry, shadow / canary, drift (PSI), retraining", "Drifted data triggers alert"],
        ]),
        ("Phase 4 - Correlation, response, investigation (5-6 weeks)", "Real SOC workflow.", [
            ["v3.0", "Correlator: incidents, ATT&amp;CK mapping, risk 0-100", "Multi-stage PCAP becomes 1 incident"],
            ["v3.1", "Case management: assign, comment, SLA, timeline", "Workflow e2e tests"],
            ["v3.2", "Entity graph, PCAP download per alert, hunt (SQL)", "Pivot alert -&gt; packets works"],
            ["v3.3", "SOAR playbooks; human-approved block (nftables, OPNsense, cloud SG)", "Block applied only after approval"],
            ["v3.4", "PDF reports, ATT&amp;CK heatmap, MTTD / MTTR", "Report generated on schedule"],
            ["v3.5", "Optional inline IPS (Suricata NFQUEUE), fail-open", "Traffic passes when engine stops"],
        ]),
        ("Phase 5 - Enterprise, cloud, hardening (6-8 weeks)", "Deploy at scale, securely.", [
            ["v4.0", "Helm charts, HPA / KEDA autoscaling, ArgoCD", "Scale-out under lag"],
            ["v4.1", "Cloud traffic-mirror sensors, eBPF sensor for K8s", "Pod-to-pod attack detected"],
            ["v4.2", "AF_XDP / DPDK, CPU pinning, 10 Gbps / sensor", "&lt; 0.1 % drop at 10 Gbps replay"],
            ["v4.3", "mTLS (Vault PKI), Keycloak SSO + MFA, audit log, signed bundles", "Unsigned rules rejected"],
            ["v4.4", "Hot -&gt; cold lifecycle, retro-hunt, PII masking", "New IOC finds 90-day-old event"],
            ["v4.5", "Multi-site / multi-tenant, replication, full HA", "Survive node and WAN loss"],
        ]),
        ("Phase 6 - Advanced (ongoing)", "Research-grade capabilities.", [
            ["v5.x", "Encrypted-traffic deep models, JA4+ intel, GNN lateral-movement, LLM-assisted triage, federated learning, adversarial robustness", "Per-feature evaluation reports"],
        ]),
    ]
    for title, goal, rows in phases:
        block = [p(title, H2), p("<b>Goal:</b> " + goal, SMALL),
                 table([["Version", "Features", "Release gate (tests)"]] + rows,
                       [16 * mm, 100 * mm, 58 * mm])]
        s.append(KeepTogether(block))

    s.append(PageBreak())

    # 4 Testing
    s.append(p("4. Testing strategy", H1))
    s += bullets([
        "<b>Unit tests</b> for every service.",
        "<b>Rule tests:</b> each custom rule ships with a PCAP that must trigger it and a benign PCAP that must not.",
        "<b>Integration tests:</b> replay a PCAP into the full stack and assert the expected alert / incident in storage and API.",
        "<b>Load tests:</b> tcpreplay / synthetic flows at 1.5x target; fail above 0.1 % drop.",
        "<b>Attack simulation</b> in an isolated lab: nmap, hydra, sqlmap, Atomic Red Team, Caldera.",
        "<b>ML evaluation:</b> per-class precision / recall / F1, cross-dataset test, FP rate on 7 days of benign traffic.",
    ])

    s.append(p("4.1 Version 0.1 test plan", H2))
    s.append(sensor_diagram())
    s.append(Spacer(1, 2 * mm))
    s.append(table([
        ["ID", "Test case", "Input", "Expected result"],
        ["TC-01", "Project structure", "Repository", "Required folders and files exist"],
        ["TC-02", "PCAP generator", "tools/gen_pcaps.py", "All scenario PCAPs created, non-empty, valid"],
        ["TC-03", "Rule file", "rules/local.rules", "Every rule has unique SID, msg, classtype"],
        ["TC-04", "EVE parser", "Sample eve.json lines", "Alerts parsed; malformed lines skipped safely"],
        ["TC-05", "Benign traffic", "benign.pcap", "Zero alerts"],
        ["TC-06", "TCP SYN port scan", "portscan.pcap", "Alert SID 1000001"],
        ["TC-07", "SSH brute force", "ssh_bruteforce.pcap", "Alert SID 1000002"],
        ["TC-08", "SQL injection over HTTP", "sqli.pcap", "Alert SID 1000003"],
        ["TC-09", "ICMP flood", "icmp_flood.pcap", "Alert SID 1000004"],
        ["TC-10", "Suspicious DNS (long / tunnel-like)", "dns_tunnel.pcap", "Alert SID 1000005"],
        ["TC-11", "Directory traversal", "path_traversal.pcap", "Alert SID 1000006"],
        ["TC-12", "Docker pipeline end-to-end", "All PCAPs", "Suricata exits 0; eve.json per PCAP; expected SIDs only"],
    ], [14 * mm, 50 * mm, 40 * mm, 70 * mm]))

    s.append(p("5. Minimum resources by stage", H1))
    s.append(table([
        ["Stage", "Environment"],
        ["v0.1 - v1.0 (dev)", "One laptop / VM: Linux, WSL2 or Docker Desktop, 8 cores, 16 GB RAM, 200 GB SSD"],
        ["v1.5 - v3.5 (lab)", "3 VMs: sensor 8c / 16 GB, backend 8c / 32 GB, storage 4c / 16 GB + 1 TB"],
        ["v4.x (production)", "Kubernetes cluster + dedicated sensor nodes (~24-32 cores per 10 Gbps)"],
    ], [40 * mm, 134 * mm]))

    s.append(p("6. Reference technology stack", H1))
    s.append(table([
        ["Layer", "Open source", "Commercial alternative"],
        ["Capture", "AF_XDP, DPDK, PF_RING", "Gigamon, Keysight"],
        ["Engines", "Suricata, Zeek, Arkime", "Corelight, ExtraHop, Vectra"],
        ["Shipping", "Vector, Fluent Bit", "Cribl"],
        ["Bus / stream", "Kafka / Redpanda, Apache Flink", "Confluent Cloud"],
        ["ML", "scikit-learn, PyTorch, Feast, MLflow", "SageMaker, Vertex AI"],
        ["Storage", "ClickHouse, OpenSearch, MinIO, Iceberg", "Splunk, Elastic Cloud"],
        ["Threat intel", "MISP, OpenCTI", "Recorded Future"],
        ["SOAR / UI", "Shuffle, TheHive, Grafana", "Splunk SOAR, Sentinel"],
        ["Infrastructure", "Kubernetes, Terraform, ArgoCD, Prometheus", "-"],
    ], [34 * mm, 80 * mm, 60 * mm]))

    doc = SimpleDocTemplate(str(OUT), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=18 * mm,
                            title="NIDS - Architecture, Phases & Versions", author="NIDS project")
    doc.build(s, onFirstPage=on_first, onLaterPages=on_page)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    build()
