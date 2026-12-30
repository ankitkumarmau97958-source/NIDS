# NIDS: Network Intrusion Detection System

**Author:** Ankit Maurya

Fully software NIDS, built in versions. Each version ships only when its release gate passes.
Architecture, phases and roadmap: [docs/NIDS_Architecture_Phases_Versions.pdf](docs/NIDS_Architecture_Phases_Versions.pdf)

## Documents

| Document | For |
|---|---|
| [Project report (PDF)](docs/NIDS_Project_Report.pdf) | Formal report: objectives, architecture, detection, security, testing, results |
| [Learning guide (PDF)](docs/NIDS_Learning_Guide.pdf) | Colour-coded guide to how the system works, with hands-on exercises and a quiz |
| [Architecture and roadmap (PDF)](docs/NIDS_Architecture_Phases_Versions.pdf) | Phases and versions plan |

Rebuild the first two with `python docs/build_reports.py` (needs `reportlab` and the Arial font).

## Quick start

```bash
python -m venv .venv
.venv/Scripts/pip install -r requirements-dev.txt     # Linux/macOS: .venv/bin/pip
.venv/Scripts/python tools/lab.py up                  # build and start the lab (Docker Desktop, ~8 GB RAM)
.venv/Scripts/python tools/lab.py                     # status
.venv/Scripts/python tools/lab.py down                # stop
```
Then open http://127.0.0.1:18080. All passwords in this repository are lab defaults: change them before any real use.

## Deploy on your own machine (keeps data, watches your real network)

```bash
.venv/Scripts/python tools/deploy.py start      # lab + home sensor, data kept between restarts
.venv/Scripts/python tools/deploy.py status
.venv/Scripts/python tools/deploy.py stop
.venv/Scripts/python tools/deploy.py autostart  # optional: start at Windows sign-in
```
The home sensor (`sensor-home`) analyses this computer's own traffic, captured with Npcap (Wireshark installer).
Full guide: [docs/DEPLOY.md](docs/DEPLOY.md).

## Current version: v4.4 (Data lifecycle: hot -> cold, retro-hunting, PII masking)

| URL | What |
|---|---|
| http://127.0.0.1:18080 | SOC web console (login `admin` / `ChangeMe-Admin-2026`, dev only) |
| http://127.0.0.1:18000/docs | REST API (Swagger) |
| http://127.0.0.1:18123/play | ClickHouse SQL (`nids` / `nids`) |
| http://127.0.0.1:18001 | Ingestor stats (consumed / inserted / dead-lettered) |
| http://127.0.0.1:18002 | Enricher stats (transactions, assets loaded, geo sources, contract) |
| http://127.0.0.1:18003 | TI service stats (feeds, indicators, matches) |
| http://127.0.0.1:18004 | Alerter stats (findings, new groups, deduplicated, suppressed) |
| http://127.0.0.1:18011 | pcapd: packet rings per sensor (files, bytes, how far back) |
| http://127.0.0.1:18010 | Correlator stats (findings, new / linked / merged incidents, open and high-risk incidents) |
| http://127.0.0.1:18007 | Flow classifier stats (scored, flagged, score distribution, shadow / canary counters; `/model` metadata, `/drift` drift monitor) |
| http://127.0.0.1:15000 | MLflow model registry (versions, aliases `champion` / `challenger`, run metrics) |
| http://127.0.0.1:18008 | Host-anomaly stats (windows, anomalous, hosts baselined; `/model` metrics, `/hosts` baselines) |
| http://127.0.0.1:18006 | Behaviour engine stats (findings and tracked entities per detector; `/params` thresholds) |
| http://127.0.0.1:18005 | Fleet manager status (sensors, heartbeats, desired ruleset); gRPC on 127.0.0.1:15051 |
| http://127.0.0.1:19090 | Prometheus (targets, alert rules such as SensorOffline) |
| http://127.0.0.1:13000 | Grafana "NIDS overview" dashboard (anonymous read-only; admin `admin` / `ChangeMe-Grafana-2026`) |
| 127.0.0.1:19092, http://127.0.0.1:18081 | Redpanda (Kafka API) and schema registry |

Data path:
```
sensor (Suricata/Zeek) -> Vector -> Redpanda sensor.eve / sensor.zeek -> ingestor -> ClickHouse alerts, zeek
                                                   \-> enricher (OCSF + assets + geo/ASN, transactional)
                                                        -> events.enriched -> ingestor -> ClickHouse events
                                                                          \-> TI matcher (IOCs) -> detections -> ingestor -> ClickHouse alerts
                                                                          \-> behaviour engine (6 detectors) -> detections
                                                                          \-> ML flow classifier (ONNX) -> detections
                                                     events.enriched + detections -> alerter -> PostgreSQL alert_groups -> notifier
```
Sensors: each site runs Suricata, a **sensor agent** sidecar and a **Vector shipper**. The lab has two sites:
`sensor-lab-01` (HQ, 172.28.0.0/24, ET Open + local + custom rules, plus Zeek) and `sensor-lab-02` (branch,
172.29.0.0/24, local + custom rules). Agents register with the **fleet manager** over gRPC, send a heartbeat every 3 s
with engine counters, and pull the custom ruleset when it changes, so uploaded rules reach every sensor without
shared disks. A sensor without a heartbeat for 15 s is offline. Its shipper keeps detecting and buffering on disk,
and replays everything when the site reconnects. `GET /api/v1/sensors` and the console's **Sensors** tab show the fleet.

Behaviour engine (v2.0): stateful detectors over the enriched Zeek flow, DNS and SSH events. Each one keeps an
event-time window per entity and raises a Detection Finding with its evidence and ATT&CK technique:

| sid | Detector | Fires when (defaults, `NIDS_BEHAVIOR_<PARAM>` to tune) | ATT&CK |
|---|---|---|---|
| 4000001 | scan | >= 20 failed ports on one host, or >= 20 hosts, from one source in 60 s | T1046 |
| 4000002 | bruteforce | >= 10 short, answered connections (or SSH auth failures) to one auth port in 60 s | T1110 |
| 4000003 | dns_tunnel | >= 5 queries with long, high-entropy labels under one domain in 300 s | T1071.004 |
| 4000004 | beacon | >= 6 connections to one external service with interval CV < 0.15 (interval >= 1 s), within 1 h | T1071 |
| 4000005 | exfil | internal -> external >= 5 MB out with out/in >= 10, in 15 min | T1048 |
| 4000006 | lateral | one internal host reaching >= 5 internal hosts on admin ports (SMB, RDP, SSH, WinRM, ...) in 10 min | T1021 |

One finding per detector and entity per 10 minutes. The flow events carry contract v1.2 fields (`traffic`, `duration`,
`status_code`, `connection_info.flag_history`). `nids_core/flowfeatures.py` turns each flow into a fixed feature
vector (the input of the v2.1 classifier). Offline check over PCAPs: `python tools/run_zeek.py data/pcaps/behavior`.

Flow classifier (v2.1): an XGBoost model, exported to ONNX and scored with ONNX Runtime (`services/mlscore/`),
rates every Zeek connection. A score >= 0.7 raises "NIDS ML malicious flow" (sid 4100001) with the score and the
flow's key volumes. The model (`models/flow-xgb/`, 41 features) uses only what both its training data and the live
sensor provide: volumes, packets, duration, protocol, connection state, and UNSW-style counts over the last 100
connections. It does not use IPs, ports or the detected service, because in UNSW-NB15 the service almost decides the label.

| Evaluation (threshold 0.7) | F1 | Precision | Recall | FPR |
|---|---|---|---|---|
| UNSW-NB15, stratified 20 % hold-out (51,535 flows) | 0.956 | 0.987 | 0.927 | 2.2 % |
| Lab traffic through Zeek, unseen seed (3,708 flows) | 0.997 | 0.995 | 0.999 | 0.24 % |
| UNSW-NB15 official train/test partition (informational) | see `models/flow-xgb/metadata.json` | | | |

Retrain: put the UNSW-NB15 partition CSVs (`UNSW_NB15_training-set.csv`, `UNSW_NB15_testing-set.csv`, checked by
SHA-256) in `data/datasets/unsw-nb15/`, then run `python tools/train_flow_model.py` (needs Docker for Zeek).
The mlscore image installs ONNX Runtime from `build/wheels/`. Fill it with
`pip download --only-binary=:all: --platform manylinux_2_28_x86_64 --python-version 312 -d build/wheels onnxruntime==1.32.0 "numpy>=2,<3"`.

Host anomaly (v2.2, `services/anomaly/`): every host's connections are cut into windows of 10, and each window is
compared with that host's own baseline. The baseline records the destinations and ports the host has used and
running averages of its window statistics, and is saved to a volume so it survives restarts. An Isolation Forest and
an autoencoder (`models/host-anomaly/`, trained on benign office traffic only, no attack labels) score each window.
When both agree it is abnormal, the service raises "NIDS anomalous host behaviour" (sid 4200001). The finding shows
the window, both scores and the strongest deviations: never-seen destinations and ports, and z-scores against the
baseline. A host's first 3 windows are "cold": with no baseline yet, they are judged on the window alone.

| Evaluation (office traffic through Zeek, `tools/gen_office.py`) | Benign FP rate | Attack windows found | Attacking hosts found |
|---|---|---|---|
| Unseen benign corpus (seed 25) plus benign hosts of the test corpus (912 windows) | 0.77 % | | |
| Test corpus (seed 23: 6 compromised hosts, 3 external attackers) | 0.70 % | 95.5 % | 8 / 9 |

The misses are internal SSH brute force against one server, and half of the DNS-tunnel windows. The behaviour engine's
brute-force and DNS-tunnel detectors (v2.0) cover both. Retrain: `python tools/train_anomaly_model.py`
(generates the corpora, needs Docker for Zeek).

Explanations (v2.3): every ML alert shows why it fired. Flow-classifier alerts list the 6 features that pushed the
score most, as exact TreeSHAP values in log-odds (`nids_core/treeshap.py`; base + shown + others = the score's
log-odds). Host-anomaly alerts list the features carrying most of the evidence: the Isolation Forest's TreeSHAP
contribution and the feature's share of the autoencoder's reconstruction error. The alert drawer draws them as a
diverging bar list.

Analyst feedback (v2.4): analysts mark any alert true positive or false positive, with an optional note, in the alert
drawer or with `POST /api/v1/alerts/{id}/feedback` (permission `alerts:label`, held by analysts and admins). Each
verdict is a new revision in the Postgres outbox `alert_feedback`. The `labeler` service (stats on
http://127.0.0.1:18009) publishes revisions to the compacted Kafka topic `labels`, keyed by alert id. The ingestor
stores them in ClickHouse `nids.labels`. ML labels carry the exact model input that was scored.
`python tools/build_training_set.py` writes the latest verdict per alert to `data/datasets/feedback/<model>.jsonl`.
`train_flow_model.py` and `train_anomaly_model.py` pick these files up: flow labels are weighted 50x, and
false-positive anomaly windows join the benign training data.

MLOps (v2.5): the flow classifier is served from an MLflow registry (http://127.0.0.1:15000).
- **Aliases:** the `champion` alias alerts. A `challenger` runs in shadow, or decides a canary share of flows
  (`NIDS_MLSCORE_CANARY_PERCENT`).
- **Drift:** every scored row feeds a PSI drift monitor. A window of 300 flows that departs from the site's
  reference (PSI >= 0.25 on any feature) raises a drift alert (sid 4300001) and the Prometheus alert
  ModelInputDrift.
- **Retraining:** `python tools/retrain.py` retrains with the analysts' labels, compares the candidate with the
  champion and registers it as challenger. `--promote` makes it champion if it is at least as good.
- **Console:** the Models page shows all of this. Admins promote, roll back and start a new drift reference there,
  or through `/api/v1/models`.

Incidents (v3.0): the correlator joins findings that share a host within 2 hours into one *incident*, maps them to
MITRE ATT&CK tactics and techniques, and scores it 0-100 (severity, kill-chain stages, asset criticality, threat
intel, volume; the breakdown is stored). The console's Incidents page shows the kill chain and the timeline;
`GET /api/v1/incidents`. An open incident with risk >= 70 fires the Prometheus alert HighRiskIncident.

Cases (v3.1): incidents with risk >= 70 open a case automatically; analysts open others from the incident drawer.
A case has an owner, a priority (P1-P4 from risk), a workflow (new, in progress, on hold, resolved, closed),
comments and a timeline, and SLA clocks to acknowledge and to resolve (`NIDS_CASE_SLA`; hold time excluded).
Breaches are recorded on the timeline and raise the Prometheus alert CaseSlaBreached. API: `/api/v1/cases`.

Investigation (v3.2): every sensor keeps a ring of raw packets. An alert's drawer downloads the packets of its
flow (`GET /api/v1/alerts/{id}/pcap`); clicking an IP opens the host's entity graph (`/api/v1/entities/{ip}`);
the Hunt page runs read-only SQL over the event store (`POST /api/v1/hunt`, user `hunter`, 20 s / 10 000 rows).

Response (v3.3): playbooks (`ops/soar/playbooks.json`) propose blocking an incident's attackers. Analysts can
propose too, from the Response tab or the incident drawer. Nothing is blocked until an admin other than the
requester approves (PostgreSQL enforces this too). Then the responder applies the block (nftables in the lab;
OPNsense alias or AWS network ACL in production) for its duration, and an analyst can unblock it at any time.

Reports (v3.4): the Reports tab shows MTTD / MTTA / MTTR and an ATT&CK heatmap for the last day, week or month.
The reporter writes a PDF for every slot of `NIDS_REPORT_SCHEDULES` (default daily 06:00 and weekly Monday
06:00 UTC; the lab adds one a minute). Anyone can download reports; analysts can generate one on demand.

Inline IPS (v3.5, optional): Suricata on NFQUEUE behind a gateway drops what `drop` rules match. If the engine
stops, crashes or hangs, traffic keeps flowing uninspected (fail-open: kernel queue bypass plus the IPS guard)
and the InlineIPSBypassed alert fires; inspection resumes by itself. Guard status: http://127.0.0.1:18014.

Hardening (v4.3): sensors load custom rules only as bundles signed by the fleet's key in Vault (transit), and
refuse anything unsigned, tampered or older. Sensors and the fleet authenticate each other with Vault PKI
certificates. "Sign in with single sign-on" on the console uses Keycloak (http://localhost:18180, realm `nids`;
TOTP required). Lab users: `sso-analyst` and `sso-admin`, whose TOTP secrets are in
ops/keycloak/import/nids-realm.json. The audit log is hash-chained and append-only:
`GET /api/v1/audit/verify`. Vault and Keycloak run in dev mode in the lab, which is NOT for production.

Data lifecycle (v4.4): data is hot for 7 days, then cold, and deleted after 400 days. Every new indicator is
retro-hunted through that history: matches become alerts with the original event time (Hunt page,
`/api/v1/retrohunts`). Personal data in events and alerts is masked for everyone without `pii:read` (admins
see it, and that access is audited).

Alerts are deduplicated: findings with the same rule, source IP and destination IP within 15 minutes
(`NIDS_DEDUP_WINDOW_SECONDS`) fold into one *alert group* with a count. Only a new group notifies. Analysts acknowledge,
close or reopen groups. A closed group never reopens: the next occurrence starts a new alert. Suppression rules
(rule and/or source/destination CIDR, 1-90 days) keep counting matching findings but never notify them.

| Role | Can |
|---|---|
| viewer | read alerts, alert groups, incidents, cases, events, rules, assets, IOCs, suppressions, sensors, models |
| analyst | viewer + download packets, hunt, work cases (assign, comment, resolve), triage alert groups, upload rules, edit assets and IOCs, create suppressions |
| admin | analyst + delete rules, assets, IOCs and suppressions, manage users and sensors, read notifications and the audit log |
```
Asset inventory: `GET/POST /api/v1/assets`. Seed it from `enrichment/assets.seed.json`.
GeoIP/ASN: put DB-IP Lite or GeoLite2 `.mmdb` files in `enrichment/mmdb/`; `enrichment/geo-lab.json` holds lab overrides.
Threat intel: the lab uses mock feeds (`ti/feeds.lab.json`). For real feeds, set `NIDS_TI_FEEDS_FILE=/srv/ti/feeds.json`,
enable the feeds you want there, and set `NIDS_OTX_API_KEY` and `NIDS_MISP_API_KEY` (and the MISP URL) as needed.
TI hits appear as alerts (sid 3000001-3000004). Manual IOCs: `POST /api/v1/iocs`.

Start: `python tools/lab.py up` (needs Docker Desktop and Node.js). Generate attacks from the lab attacker:
```
docker compose -p nids --profile live exec attacker curl "http://172.28.0.10/x?id=1%20UNION%20SELECT%201"
docker compose -p nids --profile live exec attacker nmap -sS -p 1-200 172.28.0.10
```
To send real notifications, set `NIDS_NOTIFY_WEBHOOK_URL` (Slack incoming webhook) and/or `NIDS_SMTP_HOST`,
`NIDS_NOTIFY_EMAIL_TO` before `lab.py up`. Change `NIDS_JWT_SECRET` and `NIDS_ADMIN_PASSWORD` for any non-lab use.

## Earlier versions: v0.5 (live capture + storage), v0.1 (Foundation)

The sensor runs Suricata in Docker and reads synthetic attack PCAPs. Its alerts are checked against the expected rule IDs.

```
tools/gen_pcaps.py  ->  data/pcaps/*.pcap  ->  Suricata (Docker)  ->  data/output/<pcap>/eve.json  ->  pytest
```

### Setup (Windows / Linux / macOS)
Needs Python 3.10+ and Docker (Docker Desktop on Windows).

```
python -m venv .venv
.venv\Scripts\activate          # Linux/macOS: source .venv/bin/activate
pip install -r requirements-dev.txt
```

### Run the release gate
```
python tools/release_gate.py
```
The gate passes only when every test passes and none are skipped.

### Test cases
| ID | Test | Expected |
|---|---|---|
| TC-01 | Project structure | Required files present |
| TC-02 | PCAP generator | All scenarios generated, deterministic |
| TC-03 | Rule file lint | Unique SIDs in local range, msg/classtype/rev present |
| TC-04 | EVE parser | Alerts extracted, malformed lines skipped |
| TC-05 | benign.pcap | No alerts |
| TC-06 | portscan.pcap | SID 1000001 |
| TC-07 | ssh_bruteforce.pcap | SID 1000002 |
| TC-08 | sqli.pcap | SID 1000003 |
| TC-09 | icmp_flood.pcap | SID 1000004 |
| TC-10 | dns_tunnel.pcap | SID 1000005 |
| TC-11 | path_traversal.pcap | SID 1000006 |
| TC-12 | End-to-end Docker pipeline | Suricata exits 0, rules valid, only expected SIDs |

## v0.5: Live capture lab

```
attacker / client ──► target (nginx) ◄── Suricata (AF_PACKET, ET Open + local) ─┐
                                     ◄── Zeek (JSON protocol logs) ─────────────┤
                                                Vector ──► ClickHouse (nids.alerts, nids.zeek)
```

```
python tools/lab.py up        # first start downloads ET Open (~1-2 min)
python tools/lab.py status
python tools/lab.py down
```
Query alerts: `http://127.0.0.1:18123/play` (user `nids` / password `nids`), e.g.
`SELECT signature, count() FROM nids.alerts GROUP BY signature ORDER BY 2 DESC`.

| ID | Test | Expected |
|---|---|---|
| TC-13 | Stack health | 7 services running, tables exist |
| TC-14 | Rules loaded | ≥10k rules (ET Open) and all 6 local SIDs |
| TC-15 | Benign client traffic | Seen by Zeek, no local alerts |
| TC-16 | Live SQLi | SID 1000003 in ClickHouse in under 10 s |
| TC-17..20 | Live traversal / nmap / ICMP flood / DNS tunnel | SIDs 1000006 / 1000001 / 1000004 / 1000005 |
| TC-21 | ET Open fires | sqlmap UA → ET SID 2008538; HOME_NET restricted |
| TC-22 | Zeek logs stored | http, dns, conn records for attacker traffic |
| TC-23 | Alert schema | sensor_id, community_id, raw JSON, valid timestamps |

The release gate (`python tools/release_gate.py`) runs v0.1 and v0.5 tests together, and it tears down the lab at the end. Set `NIDS_KEEP_LAB=1` to keep it running.

### Layout
```
docs/        architecture PDF + generator
rules/       local Suricata rules
sensor/      sensor entry script (runs in container)
tools/       PCAP generator, sensor runner, release gate
nids_core/   shared Python library (EVE parser)
tests/       pytest suites + scenarios.json (expected SIDs per PCAP)
data/        generated PCAPs and sensor output (git-ignored)
```
