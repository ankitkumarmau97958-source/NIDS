# Changelog

## v4.4.0 (Data lifecycle: hot -> cold storage, retro-hunting, PII masking)
- **Hot -> cold lifecycle** (ClickHouse storage policy `hot_cold`, storage/clickhouse-config/storage.xml):
  - Events, alerts and Zeek logs are partitioned by day. A day's data lives on the hot disk for 7 days, moves to
    the cold disk, and is deleted after 400 days (it was deleted after 30 days before).
  - In the lab, "cold" is a second volume. In production it is an S3 / MinIO disk or cheaper block storage.
  - Upgrading an existing store needs the tables re-created with the new partitioning; a fresh install is
    created that way.
- **Retro-hunting** (`nids_core/retrohunt.py`, service `retrohunt`):
  - Every new indicator, from a feed or added by hand, is searched for in stored history, up to 365 days by
    default and 400 at most, hot and cold. The search runs one day at a time as the read-only ClickHouse
    user, with the same exact matching as live threat intelligence.
  - Matches become Detection Findings on the `detections` topic (alerts, incidents, cases, notifications) with
    the ORIGINAL event time and `threat_intel.retrohunt` (hunt, age in days).
  - Findings are deterministic and recorded once Kafka confirms them: a re-run sends nothing twice, and a
    failed send is retried, not lost.
  - API: `/api/v1/retrohunts` (list, detail with the matched events, POST to re-run an indicator, analysts).
    Hunt page: Retro-hunts table.
- **PII masking** (`nids_core/pii.py`): API responses with events, alerts, Zeek logs and hunt results mask
  personal data for anyone without the new `pii:read` permission (admins):
  - e-mail addresses;
  - credential and identity parameters in URLs;
  - auth and cookie headers;
  - user fields and asset owners;
  - card numbers (Luhn-checked).
  It also applies inside JSON held in strings (the raw event of an alert), so a hunt query cannot bypass it.
  IP addresses and hostnames stay visible. Each clear-text response that contained personal data is audited
  (`pii_access`).
- Ops: Prometheus job `retrohunt`; alerts RetroHuntFailing, RetroHuntBacklog.
- Fixes: the entity graph lists an edge's most used ports, not the lowest numbered ones, so after a
  port scan real services are still shown. The API caches a user's role for 5 s, so a request does not
  open a database connection just to re-read it. Detection-time statistics count clock skew as zero
  instead of dropping the incident. The lab network keeps dynamic addresses away from the fixed lab hosts.
- Release gate: TC-216 .. TC-223. TC-220:
  - An event from 90 days ago sits on the cold disk, and nothing flags it.
  - An analyst adds an indicator that it contains.
  - The retro-hunter finds the event and raises an alert with its original time.
  - A second, longer hunt sends nothing twice.

## v4.3.0 (Hardening: signed rule bundles, mTLS with Vault PKI, SSO + MFA, tamper-evident audit)
Phase 5. v4.0 to v4.2 and v4.5 need Kubernetes, 10 Gbps hardware or a multi-node cluster, which this lab does not
have; v4.3 and v4.4 are built and gated here.
- **Signed rule bundles** (`nids_core/rulesig.py`):
  - The fleet manager signs each custom ruleset it distributes with an Ed25519 key held in **Vault's transit
    engine**; the private key never leaves Vault. The fleet's token may only sign.
  - A bundle carries a version that only grows. Every new ruleset is signed once, under a lock, and kept in
    `rule_bundles`.
  - Sensors pin the public key at provisioning (`/trust/rules-ed25519.pub`, not from the fleet). They refuse a
    bundle that is unsigned, tampered after signing, signed by another key, or older than the last one applied
    (rollback).
  - It is checked twice: by the agent before it writes, and by the engine side (`rule_sync.py`, and `live.sh`
    at start). So rules dropped straight onto the shared volume are refused too.
  - A refused bundle leaves the engine on its last good rules. The reason ("rejected: tampered", "unsigned",
    "bad signature", "rollback") shows in the fleet status.
  - Verification is pure Python (RFC 8032), so the engine container needs no new packages.
- **Mutual TLS** on the fleet's gRPC port with certificates from **Vault PKI**:
  - Lab CA; role `fleet-server`; role `sensor` (CN `sensor-*`, client certificates only).
  - A sensor's certificate must name the sensor_id it sends; another sensor's certificate gets PERMISSION_DENIED.
  - Plaintext connections, connections without a client certificate, and certificates from a foreign CA fail
    the handshake. The enrollment token is still required on top.
- **SSO with MFA (Keycloak)**:
  - Realm `nids` with OTP (TOTP) as a default required action, so nobody signs in with a password alone. Brute
    force protection is on.
  - The console signs in with authorization code + PKCE. The API redeems the code over the internal network
    (the console's CSP allows no other origin) and opens a NIDS session.
  - API and CLI clients can send Keycloak access tokens directly. These must be RS256, from the realm's JWKS,
    with the right issuer and audience `nids-api`.
  - Roles come from the realm roles admin / analyst / viewer; no role means no access. SSO users appear as
    `sso:<name>`.
  - Local accounts stay, as a fallback.
- **Tamper-evident audit log**:
  - Every entry is hash-chained by a PostgreSQL trigger, with a strictly ordered `seq` taken under a lock.
  - UPDATE, DELETE and TRUNCATE are refused.
  - `GET /api/v1/audit/verify` recomputes the chain and names the first modified, removed or reordered entry.
    Keep the `head` hash it returns elsewhere: it shows later whether a superuser rewrote the chain.
  - Single sign-on, failed SSO and verifications are audited.
- Lab: `vault` (dev mode: in memory, known root token, LAB ONLY) and the one-shot `vault-init` (transit key,
  CA, certificates, the fleet's signing token). Each secret goes to the volume of the component that needs
  it. `keycloak` (start-dev, LAB ONLY) and the one-shot `kc-init`.
- Release gate: TC-206 .. TC-215. TC-211:
  - A rule uploaded normally is signed and runs on both sensors.
  - Rules written onto a sensor's volume (tampered or unsigned) are refused, and the engine keeps its signed rules.
  - A forged bundle planted in the fleet's database is refused by both sensors.
  - Replaying an older signed bundle is refused as a rollback.

## v3.5.0 (Optional inline IPS, fail-open)
- **Inline IPS**: Suricata in NFQUEUE mode on a gateway (`sensor/ips.sh`, `rules/ips.rules`). `drop` rules
  block in line; the rest only alert. Its alerts are shipped as sensor `sensor-ips-01` with action `blocked`, so
  they appear in the console like any other.
- **Fail-open, in three layers**:
  1. The queue rule carries the kernel `bypass` flag: when no engine is bound (stopped, crashed, restarting),
     the kernel forwards packets itself.
  2. Suricata's NFQ `fail-open: yes`: when its queue overflows, the kernel accepts instead of dropping.
  3. The **IPS guard** (`nids_core/ipsguard.py`) asks the engine over its unix socket twice a second. After two
     failed checks (a hung engine still holds the queue) it atomically swaps the queue rule for accept; after
     three good checks it restores inspection. It starts in bypass until the engine has answered.
  `NIDS_IPS_FAILURE_MODE=closed` makes it drop instead, for sites that prefer an outage to uninspected traffic.
- Lab: `attacker3` (172.30.0.66) -> `ipsgw` (routes; NFQUEUE) -> `ips-web` (172.31.0.10). `ips-engine` and
  `ips-guard` share the gateway's network namespace; the guard holds only CAP_NET_ADMIN and owns only
  `inet nids_ips`.
- Ops: Prometheus job `ipsguard` (`inline`, `engine_up`, `bypass_events`, `seconds_degraded`); alert
  InlineIPSBypassed (critical); "Inline IPS" dashboard row.
- Fix: the API keeps idle connections for 75 s (uvicorn `--timeout-keep-alive`). At the 5 s default, a client
  polling every ~5 s raced the server closing the connection and got "server disconnected without a response".
- Release gate: TC-199 .. TC-205. TC-202: an exploit is dropped while the engine runs. When the engine stops in
  the middle of steady traffic, requests keep succeeding (at most a few lost at the switch) and the exploit
  passes uninspected. Inspection and blocking resume on restart. TC-203 does the same for a SIGKILLed and a
  SIGSTOPped (hung) engine.

## v3.4.0 (Reports: PDF on a schedule, ATT&CK heatmap, MTTD / MTTR)
- **SOC metrics** (`nids_core/reports.py`), each as mean, median, 90th percentile and sample size:
  - MTTD: an incident's first finding to the incident.
  - MTTA: a case opened to acknowledged.
  - MTTR: a case opened to resolved.
  Alongside them: alerts by severity, top rules and sources, incidents (top 10 by risk), cases and SLA breaches,
  and blocks proposed and applied.
- **ATT&CK heatmap**: findings per technique under each tactic, in kill-chain order, shaded on a single-hue
  scale (sqrt, so one finding still shows). Findings without a technique (ML, anomaly) are counted apart.
- **PDF reports** (reportlab): a portrait summary page with the response times, activity, top incidents, rules and
  sources, and a landscape page with the ATT&CK heatmap. Stored in PostgreSQL with page count, size and SHA-256.
- **Reporter** (`services/reporter`): schedules `NIDS_REPORT_SCHEDULES`.
  - Formats: `every:<seconds>`, `daily@HH:MM`, `weekly@mon/HH:MM` (UTC). The lab adds `lab=every:60`.
  - Each slot gets exactly one report: (schedule, period end) is unique in PostgreSQL, so restarts and replicas
    cannot duplicate one. After an outage, only the latest missed slot is generated.
  - It reads the event store as the read-only ClickHouse user `hunter`.
  - It also generates on-demand reports. Old reports are pruned after `NIDS_REPORT_RETENTION_DAYS` (90).
- API: `GET /api/v1/soc-metrics?hours=` (live numbers and heatmap), `/api/v1/reports` (list; POST queues one for
  `hours` or start / end, analysts), `/api/v1/reports/{id}`, `/api/v1/reports/{id}/pdf` (audited, `X-SHA256`).
- Console: Reports tab with MTTD / MTTA / MTTR tiles (median, p90, n), the ATT&CK heatmap (light and dark scales),
  the report list with PDF download and "Generate PDF for this period".
- Ops: Prometheus job `reporter` (`slot_lag_seconds` per schedule); alerts ReportOverdue, ReporterDown;
  "Reports" dashboard row.
- Release gate: TC-189 .. TC-198. TC-194 checks that the `every:60` schedule produces one report per slot, each
  within 30 s of its slot and contiguous with the previous one, and that each report contains that minute's
  incident technique and MTTD.

## v3.3.0 (Response: playbooks and human-approved blocks)
- **Playbooks** (`ops/soar/playbooks.json`, `NIDS_SOAR_PLAYBOOKS`; `nids_core/soar.py`): conditions on an incident
  (minimum risk, number of ATT&CK tactics, any of some tactics) and steps. The correlator runs them in the same
  transaction as the incident update, once per incident, and again only for new targets.
  - `block_ip` *proposes* blocking the incident's sources or destinations (optionally only external ones). It
    never blocks anything itself.
  - `case_comment` writes on the incident's case what the playbook did.
  The API and the correlator refuse to start with an invalid playbook file.
- **Approval**: a proposal (from a playbook, or by hand from the Response page or the incident drawer,
  `response:request`) becomes a block only when a person with `response:approve` (admins) who is not the requester
  approves it (four-eyes). PostgreSQL enforces the same rule with CHECK constraints: no row can be approved, applied
  or failed without a human approver other than the requester, and nothing is applied before it was approved. A
  hand-written UPDATE cannot skip it.
  - Protected networks (`NIDS_SOAR_PROTECT`), loopback, link-local, multicast and broadcast can never be proposed.
  - There is at most one active action per address and backend, and a cap on active blocks.
  - Undecided proposals expire (`NIDS_SOAR_PROPOSAL_TTL`, 24 h).
- **Responder** (`services/responder`): applies approved blocks for one backend and removes them when their
  duration ends or an analyst reverts them. It reconciles the backend with the database every 10 s: blocks lost
  in a reboot come back, stray ones go. Several replicas are safe (row locks, SKIP LOCKED).
  - **nftables**: a table `inet nids_block` drops both directions. Elements carry a kernel timeout, so a block ends
    on time even if the responder is down. On a protected host the responder writes the blocklist to a shared
    volume, and `nft-agent` applies it from inside the host's network namespace without any network I/O. The
    responder's database and metrics traffic therefore never crosses the monitored interface, where it would
    show up as findings (a port scan) and skew ML drift. Both run as an unprivileged user; only the `nft` binary
    holds CAP_NET_ADMIN.
  - **OPNsense**: adds addresses to a firewall alias through the API. The alias and its block rule are the
    firewall admin's.
  - **AWS** (`aws-nacl`): network ACL deny entries both ways, SigV4-signed with the standard library. Security
    groups are allow-only and cannot deny.
  The OPNsense and AWS backends are tested against mock servers and the AWS SigV4 test suite, not real accounts.
- API: `/api/v1/response/actions` (list, propose, approve, reject, revert; every decision audited) and
  `/api/v1/playbooks`. Roles: viewers read, analysts propose and revert, admins approve.
- Console: Response tab (awaiting approval / active blocks / history, approve or reject with a note, unblock,
  propose; the loaded playbooks); "Block…" on each entity in the incident drawer.
- Ops: Prometheus job `responder`; alerts ResponseAwaitingApproval, ResponseActionFailed, ResponderDown;
  "Response" dashboard row.
- Release gate: TC-179 .. TC-188. TC-184: a playbook proposes blocking the lab attacker. The attacker keeps
  reaching the target until an admin approves, then is cut off within seconds while other hosts are not, and
  the block lifts on revert.

## v3.2.0 (Investigation: packets per alert, entity graph, hunting)
- **Packet capture ring** (`nids_core/pcapring.py`): a `pcap-capture` sidecar in each sensor's network namespace
  records every frame the sensor sees into a ring of pcap files (8 x 32 MB per sensor; `NIDS_PCAP_FILES`,
  `NIDS_PCAP_FILE_MB`). Standard library only (AF_PACKET), so it adds no dependency to the sensor.
- **pcapd** (http://127.0.0.1:18011): extracts one flow's packets (both directions, IPv4 / IPv6, VLAN tags) from a
  sensor's ring for a time window, read-only. Stats and `nids_pcapd_ring_seconds` (how far back each ring reaches).
- **Pivot alert -> packets**: `GET /api/v1/alerts/{id}/pcap` (`pcap:read`, analysts and admins; audited) returns the
  alert's flow from 5 minutes before to 1 minute after the alert (`before`, `after`) from the ring of the sensor
  that raised it. 404 with a reason when the ring no longer holds it or the sensor does not capture.
  The alert drawer has "Download packets (PCAP)".
- **Entity graph**: `GET /api/v1/entities/{ip}?hours=` (`events:read`): a host's peers in the event store (events,
  findings, ports, bytes each way), its alerts and incidents. Console: click an IP in an alert or an incident to open
  the host's neighbourhood (radial graph plus a peer table); click a peer to pivot, Back to return.
- **Hunting**: `POST /api/v1/hunt` (`hunt:run`, analysts and admins; audited, refusals too) runs one read-only SQL
  query over the event store as the ClickHouse user `hunter` (`08_hunter.sql`): SELECT on `nids.*` only,
  readonly, 20 s, 10 000 rows. The API also refuses other statements, FORMAT / SETTINGS / INTO OUTFILE, system
  tables and table functions with a clear message. Saved hunts (`/api/v1/hunts`) and built-in examples; the Hunt
  page runs them, shows the results and exports CSV.
- Ops: "Packet capture" dashboard row; Prometheus job `pcapd`.
- Release gate: TC-169 .. TC-178; TC-174 pivots a real SQL-injection alert to its packets on both sensors.

## v3.1.0 (Case management: assign, comment, SLA, timeline)
- **Cases** (`nids_core/cases.py`, PostgreSQL): a case groups one or more incidents (an incident is in at most
  one case), has an owner, a priority, a status and a timeline.
  - Workflow: new -> in progress -> on hold <-> in progress -> resolved -> closed; resolved or closed cases can be
    reopened. Resolving needs a resolution (true positive, false positive, benign, duplicate). Invalid moves are
    refused (409), so the history always makes sense.
  - Priority from the incident's risk: P1 >= 85, P2 >= 70, P3 >= 40, P4 below.
- **Automatic cases**: the correlator opens a case for every incident that reaches risk 70
  (`NIDS_CASE_AUTO_RISK`), in the same transaction as the incident update: never none, never two, also across
  restarts. A linked incident whose risk grows raises the case's priority (never lowers it). When incidents
  merge, the case follows the surviving incident.
- **SLA** per priority: time to acknowledge (leave `new`) and time to resolve, from creation. Defaults P1 15 min /
  4 h, P2 1 h / 24 h, P3 4 h / 72 h, P4 24 h / 7 d; override with `NIDS_CASE_SLA` (`P1=900/14400,...`). Time on
  hold does not count towards resolution. The correlator's sweeper records each breach once on the timeline;
  `nids_correlator_cases_sla_breached` and the alert CaseSlaBreached report open cases past their SLA.
- **Timeline**: every change is a case event with its actor (created, incident linked / merged, assigned, comment,
  status with note and resolution, priority raised, SLA breach), merged with the findings of the case's
  incidents in time order.
- **API**: `GET /api/v1/cases` (status, assignee incl. `me` and unassigned, priority, breached, q),
  `GET /api/v1/cases/{id}`, `GET /api/v1/cases/assignees` (`cases:read`, every role);
  `POST /api/v1/cases` (from an incident or by hand), `POST .../{id}/assign`, `.../{id}/status`, `.../{id}/comments`,
  `.../{id}/incidents` (`cases:write`, analysts and admins). Every change is audited.
- **Console**: Cases page (views open / mine / unassigned / SLA breached / done) with priority, status, owner and
  SLA clocks; the case drawer assigns, moves, resolves, comments and shows the timeline. The incident drawer opens
  a case or jumps to its case.
- Ops: "Cases" dashboard row (open, unassigned, past SLA); alert CaseSlaBreached.
- Release gate: TC-161 .. TC-168; TC-164 runs the analyst workflow end to end through the API.

## v3.0.0 (Correlation: incidents, MITRE ATT&CK, risk scoring)
- **Correlator** (`correlator` service, stats on http://127.0.0.1:18010): consumes every finding from
  `events.enriched` and `detections` and builds *incidents* in PostgreSQL.
  - Exactly-once, like the alerter: the Kafka offsets are stored in the same transaction as the incidents.
  - Linking: a finding joins every open incident that shares a host with it (source or destination IP) and was
    active within the correlation window (2 h, `NIDS_CORRELATION_WINDOW_SECONDS`). None: a new incident.
    Several: they merge into the oldest; the others become `merged` and point to it.
  - Findings without a host (model drift) are not correlated. Unspecified, multicast and loopback addresses never
    link.
- **ATT&CK mapping** (`nids_core/correlation.py`): behaviour detectors carry their technique; Suricata findings map
  by classtype (with per-sid overrides); TI matches are C2 (or ingress tool transfer for file hashes). ML findings
  raise severity but map to no tactic.
- **Risk 0-100**, with its breakdown stored on the incident:
  - base = highest severity (low 15, medium 30, high 50, critical 60);
  - +10 per extra ATT&CK tactic (at most +30);
  - +5/10/15 for a medium/high/critical internal asset;
  - +10 when threat intelligence confirmed part of it;
  - +5 for 10+ findings, +10 for 50+.
- **API** (`incidents:read`, every role): `GET /api/v1/incidents` (status, min_risk, q = text, IP, incident id or
  technique), `GET /api/v1/incidents/{id}` (timeline, entities, risk breakdown), `GET /api/v1/attack` (the mapping).
- **Console**: Incidents page with risk, kill chain and primary host, and a drawer with the ATT&CK kill chain
  (tactics hit and their techniques), risk breakdown, entities and the finding timeline.
- **Test data**: `tools/gen_pcaps.multistage()` - scan, SQL injection, C2 beaconing, lateral SMB/RDP,
  6 MB exfiltration from one victim.
- Ops: alerts HighRiskIncident (open incident with risk >= 70) and CorrelatorDown; "Incidents" dashboard row.
- Release gate: TC-151 .. TC-160; TC-157 replays the multi-stage PCAP and requires exactly one incident spanning
  reconnaissance, initial access, C2, lateral movement and exfiltration.

## v2.5.0 (MLOps: model registry, shadow / canary, drift, retraining)
- **Model registry**: MLflow 3.8 (`mlflow` service, http://127.0.0.1:15000; SQLite metadata, proxied artifact store).
  - Each version is an MLflow run: the model directory as artifacts, the evaluation metrics, the parameters.
  - The aliases `champion` and `challenger` say what runs.
  - `nids_core/modelregistry.py` is a standard-library REST client, so the service images need no mlflow package.
- **Registry-backed serving** (flow classifier):
  - mlscore runs the registry's `champion`. On first start it registers its baked model as version 1.
  - It polls aliases every 5 s and swaps models between two Kafka transactions, so a batch never mixes models.
  - Findings name the version: `flow-xgb:1+r2`.
  - Downloads are still verified against the metadata digests; a tampered version is refused and the current
    model keeps serving. No registry: the baked model serves.
- **Shadow and canary**: a `challenger` scores every flow next to the champion (agreement counters, no alerts).
  - With `NIDS_MLSCORE_CANARY_PERCENT` > 0 it decides that share of flows instead.
  - The canary share is deterministic by event uid. Findings carry `ml.route` (`champion` / `canary`).
- **Input drift (PSI)**: every scored row feeds `nids_core/drift.py`.
  - The reference is the first 600 rows after a new champion or an operator reset (this site's traffic, not the
    public training data). Rows scored while a sensor's 100-connection context is still filling are left out.
  - Tumbling windows of 300 rows are compared with the reference. Bins are the reference deciles, deduplicated, so
    flags and small counts get one bin per value; a value the reference never had counts.
  - A window with any feature at PSI >= 0.25 is a drift finding (sid 4300001): the top features and their PSI.
  - The Prometheus alert ModelInputDrift fires too. State is persisted (`mlscore-state` volume) and rolled back
    with aborted batches.
- **Retraining**: `python tools/retrain.py [--promote]`.
  - Builds the feedback training set (v2.4) and trains a candidate as version champion + 1.
  - Compares it with the champion: F1 and FPR on the UNSW hold-out and on the lab hold-out, at most 0.005 worse each.
  - Registers it with the decision as tags and makes it `challenger`. With `--promote`, a passing candidate
    becomes champion.
- **API**: `GET /api/v1/models` (`models:read`). Admin-only (`models:manage`):
  - `POST /api/v1/models/{name}/aliases` (promote, roll back, choose the challenger);
  - `DELETE .../aliases/challenger`;
  - `POST .../drift/reset`.
  Every change is audited.
- **Console**: Models page with champion / challenger, agreement, drift state and PSI bars, versions with metrics,
  and promote / challenger / new-reference actions. Drift alerts show their PSI bars in the alert drawer.
- **Contract v1.7** (additive; v1.6 frozen in `tests/contracts/published/v1.6`): `ml.route`, `drift`.
- Ops:
  - alerts ModelInputDrift, ModelRegistryUnreachable and ChallengerDisagrees;
  - "Model operations" dashboard row;
  - a fresh lab starts with a fresh registry.
- Rule pushes wait up to 300 s for every online sensor (`NIDS_RULE_APPLY_TIMEOUT`). A sensor on the full ET Open
  ruleset needs 2-3 minutes to hot-reload on a busy host.
- Tests TC-142..TC-150. Gate (TC-147), drifted data triggers an alert:
  - benign lab traffic becomes the reference;
  - a second benign corpus stays below the threshold;
  - benign traffic with a shifted mix (uploads, media relay, health checks) raises the drift finding and the
    Prometheus alert.

## v2.4.0 (Analyst feedback: labels land in the training set)
- **Verdicts on alerts**: `POST /api/v1/alerts/{id}/feedback` takes `true_positive` or `false_positive` plus an optional
  note (permission `alerts:label`: analysts and admins, not viewers). Every call is a new revision. The alert's latest
  verdict is returned with the alert, and `GET /api/v1/labels` lists the history. Each verdict is audited as `alert_labelled`.
- **Transactional outbox**: verdicts are written to the Postgres table `alert_feedback`. The `labeler` service
  (`python -m app.labeler`, stats on http://127.0.0.1:18009) publishes them to the compacted topic `labels`, keyed by
  alert id, and validates them against `storage/schemas/nids-label.json` (registered as `labels-value`). A row is marked
  published only after Kafka confirms delivery, so a labeler restart neither loses nor duplicates labels.
- **ClickHouse `nids.labels`** (ReplacingMergeTree on alert id and revision) is filled by the ingestor.
- **Contract v1.6** (additive; v1.5 frozen in `tests/contracts/published/v1.5`): `ml.input` and `anomaly.input` hold the
  exact feature vector that was scored, so a label can be trained on without recomputing features.
- **Training set**: `tools/build_training_set.py` writes the latest verdict per alert to
  `data/datasets/feedback/<model>.jsonl` and a manifest. The flow trainer adds those rows with weight 50; the anomaly
  trainer adds false-positive windows to its benign training data.
- **Console**: "Analyst verdict" section in the alert drawer, with true-positive / false-positive buttons and a note.
- Ops: Prometheus job and down-alert for the labeler; "Analyst feedback" dashboard row.
- Tests TC-136..TC-141. Gate (TC-140): labels on lab alerts reach Kafka and ClickHouse, the training-set builder
  exports them, the trainers load them, and a label's stored input reproduces the alert's score.

## v2.3.0 (Explanations: SHAP for every ML alert)
- **Every ML alert says why.**
  - Flow-classifier findings carry `ml.explanation`: exact TreeSHAP attributions in log-odds, with the top 6
    features (value and contribution), the base value and the sum of the others. base + top + others = logit(score).
  - Host-anomaly findings carry `anomaly.explanation`. For each feature: the Isolation Forest's TreeSHAP contribution
    to the mean isolation path (positive = towards anomalous), and its share of the autoencoder's reconstruction
    error (exact, shares sum to 1). Features are ranked by the mean of their two shares of the evidence.
- **`nids_core/treeshap.py`**: exact path-dependent TreeSHAP (Lundberg et al., Algorithm 2), vectorised over leaves
  in numpy, so the images need no xgboost or shap. About 50 ms per flagged flow on the 400-tree classifier.
  - Leaves are grouped by path length. Padding uses null players (zero = one = 1), which leave every other
    player's Shapley value unchanged.
  - Checked against brute-force Shapley enumeration, XGBoost's own `pred_contribs` (max difference 3e-6 on the
    shipped model) and Isolation Forest local accuracy.
- **Explainer artifacts** (`models/flow-xgb/explainer.npz`, `models/host-anomaly/iforest_explainer.npz`): per-leaf paths
  with training covers, exported at training time, digests in the model metadata, verified on load like the models.
  - Both models were retrained to export their trees. Same seeds, identical metrics.
  - The ONNX bytes differ (the converters are not byte-stable), so the digests changed.
- **Contract v1.5** (additive; v1.4 outputs frozen in `tests/contracts/published/v1.4`): `ml.explanation`,
  `anomaly.explanation`.
- **Console**: a "Why" bar list in the ML and host-anomaly sections of the alert drawer. Bars diverge from a neutral
  midline: red towards the alert, blue away from it. The signed value is always printed, so direction never relies
  on colour.
- The flow classifier now reads at most 50 events per batch (was 500). A batch made only of flagged flows then
  explains well inside the stall watchdog.
- Tests TC-131..TC-135.
  - Gate (TC-134): every flow-classifier and host-anomaly alert raised by fresh lab traffic carries an explanation
    with at least 3 features, and the flow attributions add up to the alert's score.
  - TC-135: the console shows the top features for both kinds of alert.

## v2.2.0 (Host baselines: Isolation Forest + autoencoder)
- **Host-anomaly service** (`services/anomaly/`, stats on http://127.0.0.1:18008):
  - Each host's originated connections are cut into windows of 10. Windows count connections, not seconds, so offline
    corpora, replayed PCAPs and live traffic give the same windows.
  - Each window gets 25 features. 16 describe what the host did: fan-out to destinations and ports, failures,
    protocol mix, volumes, durations. 9 describe how that differs from the host's own baseline: share of never-seen
    destinations and ports, and z-scores against an EWMA mean and variance of its window statistics.
  - A host's first 3 windows are "cold". The baseline is bounded per host (512 destinations, 256 ports), and the
    longest-idle hosts are forgotten beyond 50,000.
  - When both models call a window anomalous, the service emits "NIDS anomalous host behaviour" (sid 4200001).
  - Exactly-once through the transactional loop: the hosts a batch touched are restored when it aborts.
  - Baselines are saved to a volume after commits (every 10 s in the lab) and on shutdown, so a restart keeps them.
- **Models** `models/host-anomaly/`: Isolation Forest (200 trees) and an autoencoder (MLP 25-16-6-16-25) in ONNX, run
  by ONNX Runtime on standardised features, with a digest check like the v2.1 scorer.
  - Trained on benign traffic only. Thresholds come from a separate benign corpus: autoencoder at the 99.5th
    percentile, Isolation Forest confirming at the 90th. The finding's score is min(score / threshold) over both
    models (1.0 = alert line).
  - New training data: `tools/gen_office.py` generates office corpora with stable hosts (workstation, developer and
    server personas, each with favourite destinations). Its test and live corpora add hosts compromised after a clean
    warm-up (scan, lateral movement, exfiltration, beaconing, brute force, DNS tunnel) and external attackers.
  - **Results:** 0.77 % false positives on 912 unseen benign windows; on the test corpus, 95.5 % of attack windows
    and 8 of 9 attacking hosts found.
- **Contract v1.4** (additive; v1.3 outputs frozen in `tests/contracts/published/v1.3`): `anomaly` on findings
  (model, entity, score and threshold, per-model scores and thresholds, window statistics, deviations, evidence uids).
- **Console**: a "Host anomaly" section in the alert drawer. **Grafana**: a host-anomaly row (windows vs anomalous,
  hosts baselined and warm). Prometheus scrapes `anomaly`, and PipelineServiceDown covers it.
- Tests TC-123..TC-130.
  - Offline gate (TC-126): the shipped models keep benign false positives <= 1 % on Zeek-processed office traffic
    they never saw, and find >= 80 % of attack windows and >= 7 of 9 attacking hosts.
  - Live (TC-128): the office corpus replayed through the whole pipeline flags at most one benign window and at
    least 7 of 9 attacking hosts. A restart keeps the baselines and emits no duplicate findings (TC-130).

## v2.1.0 (ML flow classifier: XGBoost -> ONNX)
- **Flow classifier service** (`services/mlscore/`, stats on http://127.0.0.1:18007): scores every Zeek connection
  in `events.enriched` with an XGBoost model exported to ONNX and run by ONNX Runtime. A score >= 0.7 becomes a
  Detection Finding "NIDS ML malicious flow" (sid 4100001, High at >= 0.9) carrying an `ml` object (model, score,
  threshold, source flow, key volumes). Exactly-once through the transactional loop. The per-sensor context rings
  roll back with an aborted batch, and finding ids are deterministic.
- **Model** `models/flow-xgb/` (model.onnx, metadata.json with features, threshold, digest, training-data hashes
  and metrics). The scorer refuses a model whose digest or feature list does not match.
  - **Training data:** UNSW-NB15 (official partition CSVs) plus labelled lab traffic from `tools/gen_lab_flows.py`,
    run through real Zeek and weighted x20. The lab traffic anchors normal modern web use: in UNSW-NB15, flows
    shaped like an ordinary HTTPS download are 95 % "Exploits".
  - **Features:** 41, so that training and serving see the same inputs: IP-level volumes, packets, duration,
    protocol, connection state and UNSW-style `ct_*` counts over the last 100 connections (`FlowContext`, the same
    code online). No IPs, ports, zones or service: in UNSW-NB15 the service is nearly a label proxy (every ssl
    flow is an attack, 99 % of ssh flows benign).
  - **Results at threshold 0.7:**
    - UNSW-NB15 stratified hold-out F1 0.956 (precision 0.987, FPR 2.2 %).
    - Unseen lab seed F1 0.997 (FPR 0.24 %).
    - The official UNSW-NB15 train/test partition (F1 about 0.89, a known distribution shift between the two files)
      is reported in the metadata for reference.
- **Contract v1.3** (additive; v1.2 outputs frozen): `traffic.ip_bytes_out` / `ip_bytes_in` (Zeek
  `orig_ip_bytes` / `resp_ip_bytes`), and `ml` on findings. The flow feature extractor grew to 83 features
  (IP-level volumes, log duration, service one-hot, other protocols).
- **Console**: a "Machine learning" section in the alert drawer (model, score against the threshold, key volumes).
  **Grafana**: a flow-classifier row (scored vs flagged, score distribution).
- **ONNX Runtime telemetry is disabled** (`ORT_DISABLE_TELEMETRY=1`). The image installs ONNX Runtime from
  wheels fetched on the host (`build/wheels/`).
- The release gate keeps Windows from idle-sleeping while it runs: a sleeping host stalled Docker and failed timing tests.
- Tests TC-115..TC-122. Gate: the shipped ONNX model reaches F1 >= 0.95 on the UNSW-NB15 hold-out and on unseen lab
  traffic (TC-118). Live, fresh lab traffic replayed through the whole pipeline reaches F1 >= 0.95 with
  benign FPR <= 2 % (TC-120).


## v2.0.0 (Behaviour engine, flow features; Phase 3 starts)
- **Contract v1.2** (additive, BACKWARD compatible; v1.1 outputs frozen in `tests/contracts/published/v1.1`): Zeek conn
  events carry `traffic` (bytes and packets in each direction), `duration` (ms), `status_code` (Zeek conn_state) and
  `connection_info.flag_history`; SSH events carry the auth outcome in `status_id` / `status`. Findings from the
  behaviour engine carry a `behavior` object (detector, entity, window, evidence count, ATT&CK technique, features,
  evidence uids).
- **Flow feature extractor** (`nids_core/flowfeatures.py`): about 60 numeric features per connection (volumes,
  ratios, rates, port classes, zone direction, conn_state and TCP flag history one-hot). It is the single definition of
  a flow feature for the detectors and the v2.1 classifier.
- **Behaviour engine** (`services/behavior/`, stats on http://127.0.0.1:18006): reads `events.enriched` and writes
  Detection Findings to `detections` through the exactly-once transactional loop. Six detectors: scan (4000001),
  brute force (4000002), DNS tunnelling (4000003), beaconing (4000004), exfiltration (4000005), lateral movement
  (4000006). They use event-time windows per entity, deduplicated by flow uid, so replays never double count. Window
  state and cooldowns are transactional: an aborted batch is rolled back and re-read, and gives bit-identical findings.
  Thresholds are set with `NIDS_BEHAVIOR_*`.
- The transactional loop gained `on_commit` / `on_abort` hooks for stateful services.
- Findings appear as alerts, alert groups and notifications like any other engine. The console's alert drawer has a
  **Behaviour** section showing the detector, entity, ATT&CK link and features. Prometheus scrapes the engine, and the
  Grafana dashboard has a behaviour row.
- Tools: behaviour PCAPs in `tools/gen_pcaps.py` (one per detector plus a benign office mix). `tools/run_zeek.py`
  runs Zeek offline over PCAPs and feeds the engine. The replay tool now keeps one raw socket, which makes it much faster.
- Tests TC-104..TC-114. Gate: every detector fires exactly once on its PCAP and nothing fires on the benign PCAP,
  both offline (real Zeek on the PCAP timestamps, TC-109) and live through the whole pipeline (TC-111).
- Known limitation: detector windows are in memory. After a restart they start empty, so an attack spanning the
  restart may be detected late. A restart never duplicates findings.


## v1.5.0 (Multi-sensor fleet, fleet manager, Prometheus + Grafana)
- **Second sensor site** (`sensor-lab-02`, branch network 172.29.0.0/24, with its own target and attacker). It runs
  local + custom rules and has its own shipper (`vector-2`). Alerts and events carry their sensor;
  `GET /api/v1/alerts?sensor_id=` and the stats endpoint filter by sensor.
- **Fleet manager** (`services/fleet/`, gRPC contract `proto/fleet.proto`, `nids.fleet.v1`):
  - **Register, Heartbeat, GetRuleset**: sensors are authenticated by an enrollment token (per-sensor mTLS is planned for v4.5).
  - **State**: kept in PostgreSQL `sensors` (last heartbeat, engine counters, applied ruleset). Offline means no heartbeat for 15 s.
  - **Language**: written in Python rather than the Go planned in the architecture, to avoid the Go toolchain download in this environment. The gRPC contract is the same.
- **Sensor agent** (`sensor/agent.py`, one sidecar per sensor): it reads Suricata counters over the command socket,
  sends a heartbeat, and installs the desired custom ruleset when its sha differs. The digest is checked and the file is
  swapped atomically, then the engine hot-reloads.
  - **Custom rules now reach every sensor through the fleet** instead of a shared volume.
  - **`POST /api/v1/rules`** reports `applied` once every *online* sensor runs the rule, with a per-sensor `sensors` list.
    An offline sensor catches up when it reconnects.
- **Offline buffering**: shippers keep a disk buffer, and librdkafka now retries forever (`message.timeout.ms=0`),
  so a site can be offline for any length of time, and its shipper can restart, without losing or duplicating events.
- **Monitoring**:
  - `/metrics` (Prometheus text) on the ingestor, enricher, TI, alerter and fleet manager; Vector internal metrics on each shipper.
  - **Prometheus** with alert rules: SensorOffline, SensorRulesOutOfSync, SensorPacketDrops, ShipperUnreachable,
    PipelineServiceDown, DeadLetters, IngestStalled.
  - **Grafana** with a provisioned "NIDS overview" dashboard (`tools/gen_dashboard.py`) covering the fleet, shippers and pipeline.
- API: `GET /api/v1/sensors` (viewer) and `DELETE /api/v1/sensors/{id}` (admin). Console: **Sensors** tab.
- Tests TC-92..TC-103. Gate TC-100: site 2 goes offline, its attacks are detected and buffered locally, its shipper is
  restarted, and on reconnect every buffered alert arrives exactly once. A rule deployed meanwhile is applied when the site returns.


## v1.4.0 (Alert deduplication, suppression rules, triage, RBAC)
- **Alerter** (`services/alerter/`, stats at http://127.0.0.1:18004): reads Detection Findings from `events.enriched` and
  `detections` and folds them into **alert groups** in PostgreSQL. The key is (rule, source IP, destination IP); TI findings
  also key on the indicator. A finding within the dedup window (default 15 min) of the group's last occurrence increments
  the count; otherwise it starts a new group. A closed group never reopens.
  - **Exactly-once**: the consumer offsets are stored in `stream_offsets` in the same transaction as the group updates. On
    assignment the alerter seeks to them, so a crash, restart or rebalance never double-counts.
- **Suppression rules** (`/api/v1/suppressions`): rule uid and/or source/destination CIDR, always with an expiry (1-90 days).
  Matching findings are still counted, in a separate `suppressed` group, and the rule's `hits` grows. They are never
  notified and are hidden from the default view. Raw alerts in ClickHouse are untouched.
- **Triage** (`/api/v1/alert-groups`, `/{id}`, `POST /{id}/status`): open, acknowledged, closed, with note and assignee.
  It is audited; `GET /api/v1/audit` (admin) reads the audit log.
- **Notifications are per alert group**: a storm sends one message (with a ×count), and a repeat of an open or acknowledged
  alert sends none.
- **RBAC**: every endpoint names one permission, and roles are nested permission sets (viewer < analyst < admin).
  `/auth/me` returns the caller's permissions and the console shows only the controls they allow.
- Console: **Alert groups** tab (views Active, Open, Closed, Suppressed; search; drawer with occurrences and triage;
  "suppress this rule from this source") and a **Suppressions** tab.
- Fix: the console's nginx resolved the API once at start, so a recreated API container gave 502 until the UI restarted.
  It now re-resolves through Docker DNS.
- Fix: after a broker restart, ingestion could stall silently for about 10 minutes, because the consumer-group rebalance waited
  for `max.poll.interval.ms` (600 s). It is now 60 s in the ingestor, the stream services and the alerter.
- Tests TC-80..TC-91. Gate TC-85: a storm of 300 real SQL-injection requests gives one alert with the exact count and one notification.


## v1.3.0 (Threat-intelligence service: abuse.ch, OTX, MISP; IOC matching)
- **TI service** (`services/ti/`, stats at http://127.0.0.1:18003, `GET /refresh` forces a fetch):
  - **Feed collector**: abuse.ch Feodo Tracker (IPs), URLhaus (URLs, CSV) and ThreatFox (domains, IP:port, hashes; export and API
    shapes), AlienVault OTX (subscribed pulses with pagination, API key) and MISP (`attributes/restSearch` POST, API key,
    honours `to_ids`). Each feed has its own interval and TTL (days after last seen), and a broken feed never stops the others.
    Health is tracked in `ti_feeds`. Real endpoints are in `ti/feeds.json` and are opt-in: set `NIDS_TI_FEEDS_FILE=/srv/ti/feeds.json` and the API keys.
  - **Matcher**: `events.enriched` -> IOC lookup -> `detections`, exactly-once on the shared transactional loop.
    It matches IPs (source and destination), domains (DNS query, TLS SNI, HTTP host, including parent domains), URLs and file hashes (SHA-256, MD5).
    It emits one finding per IOC per event, with all sources listed. Severity follows IOC confidence (75 or more is High, 50 or more is Medium).
- **IOC store** in PostgreSQL (`iocs`), with normalisation (IDNA and case for domains, IP:port, URL default ports, hash case).
  API: `GET /api/v1/iocs` (search), `POST` (manual IOC; analyst and admin; audited), `DELETE` (admin), `GET /api/v1/ti/feeds`.
- **TI alerts behave like any other alert**: the ingestor writes `detections` into `nids.alerts` (sid 3000001 IP, 3000002 domain,
  3000003 URL, 3000004 hash; category "Threat Intelligence"). The console, stats and notifications pick them up without changes.
  The alert panel has a **Threat intelligence** section (indicator, observed value and field, sources, confidence, tags, reference).
- **Common event contract v1.1** (additive, accepted by the registry under BACKWARD compatibility): `query`, `http_request`, `tls`, `file`,
  `threat_intel`. The v1.0 golden outputs are frozen in `tests/contracts/published/v1.0/` and must keep validating.
- Shared `nids_core/txloop.py`: the transactional consume-transform-produce loop, contract registration and stall watchdog,
  now used by both the enricher and the TI matcher.
- The exactly-once watermark is tracked per (topic, partition) (`06_kafka_topic.sql`), because `nids.alerts` now has two source topics.
- Postgres schema creation is serialised with advisory locks. This fixes a catalog race between services starting at the same time.
- Fix: the alert detail for a TI alert showed the context of an unrelated event. It now uses the finding's own endpoints.
  The drawer also no longer overflows on long indicators.
- Lab: a `feeds` mock (nginx) serves each provider's format, and `tools/replay/replay.py` replays PCAPs onto the lab network.
  `tools/gen_pcaps.py` builds `ti_iocs.pcap`, the gate PCAP: DNS, TLS SNI and HTTP flows to known IOCs plus a benign control flow.
- Tests TC-68..TC-79 (gate TC-75: the known-IOC PCAP produces a TI alert for every indicator and none for the control flow).

## v1.2.0 (Normaliser (OCSF) + enricher: assets, GeoIP, ASN)
- **NIDS common event v1** (OCSF-aligned): `storage/schemas/nids-event.json`. Detection Finding (2004), Network (4001),
  HTTP (4002), DNS (4003) and SSH (4007) activity classes, OCSF severity ids, deterministic event ids, and a link back to the source
  topic, partition and offset.
- **Enricher service** (`services/enricher/`, stats at http://127.0.0.1:18002): `sensor.eve` and `sensor.zeek` go through the normaliser and enrichment,
  then to `events.enriched`. **Exactly-once**: each batch is one Kafka transaction (output events, DLQ messages and consumer offsets), so a
  hard crash in the middle of a stream produces no duplicates and no gaps. Bad input goes to `dlq` with `stage=enricher`. The enricher never
  publishes an event that fails its own output contract.
- **Enrichment**: network zone (internal or external), asset inventory (longest-prefix match), country and ASN. Geo data comes from
  `enrichment/geo-lab.json` CIDR overrides and any MaxMind-format `.mmdb` file in `enrichment/mmdb/`, such as DB-IP Lite or GeoLite2, both free.
  All lookups are local.
- **Contract enforcement**: the enricher registers `events.enriched-value` with BACKWARD compatibility. The registry refuses a breaking
  schema, and the enricher then refuses to publish. Golden fixtures (`tests/contracts/`) pin the exact output for every input type.
- **Asset inventory API**: `GET/POST /api/v1/assets` (POST is restricted to analyst and admin, upserts by CIDR and is audited) and `DELETE` (admin only). Changes reach the enricher within about 3 s.
  The lab seed is `enrichment/assets.seed.json`.
- `GET /api/v1/events` (filters: class, IP, zone, country, hostname) and `/api/v1/events/{id}`. Alert detail now includes `enrichment`.
- ClickHouse `nids.events` table (`05_events.sql`). The ingestor validates each topic against its own registry contract and reads only committed transactions.
- UI: the alert detail panel has a **Context** section showing source and destination asset, owner, criticality, zone, country and ASN.
- Ingestor DLQ messages now carry `stage=ingestor`.
- **Enricher stall watchdog**: after a broker restart, librdkafka could hang inside `send_offsets_to_transaction`
  and ignore its timeout. The enricher then stopped silently. Now a batch stuck for more than `NIDS_ENRICH_STALL_SECONDS` (lab: 45 s) makes
  the process exit and the supervisor restart it. The open transaction is fenced off, so exactly-once still holds (regression test TC-66).
- Tests TC-57..TC-67: golden contract tests, schema violation tests, OCSF mapping, enrichment (including a generated mmdb), registry
  compatibility enforcement, live enrichment, geo/ASN, asset RBAC with hot reload, an enricher crash with exactly-once checks, and the UI context section.

## v1.1.0 (Event bus: Redpanda/Kafka, schema registry, DLQ)
- **Redpanda bus** (Kafka API): topics `sensor.eve` and `sensor.zeek` (3 partitions, 7-day retention) and `dlq`.
  Vector now publishes to the bus instead of writing to ClickHouse. It uses a disk buffer, end-to-end acknowledgements and an idempotent producer with `acks=all`.
- **Versioned envelope** `{"v":1, "sensor_id", "type", "log_type", "event"}`. The JSON schema is in `storage/schemas/sensor-event.json`
  and is registered in the schema registry (`sensor.eve-value`, `sensor.zeek-value`).
- **Ingestor service** (`services/ingestor/`, health and stats at http://127.0.0.1:18001): consumes the bus, validates each event against the
  registry schema and inserts into ClickHouse. Invalid events go to `dlq` with error and source headers, and the pipeline keeps running.
- **Exactly-once into ClickHouse**: each row stores its Kafka partition and offset (`04_kafka_coords.sql`). Offsets are committed only after the
  insert succeeds. Inserts carry dedup tokens, and on restart the ingestor skips offsets that are already stored. A full replay from offset 0 creates no duplicates.
- ClickHouse outages are retried with backoff and lose no events.
- Tests TC-47..TC-56: envelope and schema unit tests, broker outage, ingestor outage and ClickHouse outage with no loss and no duplicates, DLQ, and full replay.

## v1.0.0 (Signature NIDS MVP: dashboard, notifications, custom rules)
- **SOC web console** (React + TypeScript, http://127.0.0.1:18080): login, KPI tiles, alerts-over-time chart,
  top signatures and sources, live alert table (2 s refresh, snapshot paging), alert detail panel with the raw EVE JSON,
  Rules page. Served by nginx with CSP and other security headers, and it proxies `/api`.
- **Notifier service**: high-severity alerts go to a Slack-compatible webhook and to e-mail (SMTP). Alerts in one poll are grouped
  into a single message. Each channel has its own checkpoint, so a failing channel is retried without losing or
  duplicating alerts on the other. Delivery log at `/api/v1/notifications`.
- **Custom rule upload** (`POST /api/v1/rules`, SID 1100000-1199999): lint (blocks lua/dataset/file keywords),
  validation by the sensor's own Suricata engine, then a **live hot reload** with no restart. Delete supported.
- Sensor config is generated as a real file (`/etc/suricata/nids.yaml`). Fixes a silent failure where a live reload
  re-read the YAML and dropped the command-line overrides (local rules and HOME_NET), which stopped detection.
- Stats endpoint accepts the same filters as the alert list, so dashboard tiles match the table.
- Lab-only `sink` service captures webhooks and e-mail for tests.
- Tests TC-39..TC-46, including a browser end-to-end test (Playwright and Edge) that measures how long a live attack takes to appear in the UI.

## v0.8.0 (REST API)
- FastAPI service (`api/`, container `nids-api:dev`, http://127.0.0.1:18000/docs) and PostgreSQL user store.
- JWT login (`/api/v1/auth/login`, OAuth2 `/auth/token`), PBKDF2-SHA256 password hashing, roles admin/analyst/viewer (role read from DB), audit log.
- Login lockout after 5 failures (HTTP 429 + Retry-After); same error for unknown user and wrong password.
- `/api/v1/alerts` (filters: time, sid, src/dest IP, severity, category, full-text `q`; sort; pagination), `/alerts/{id}`, `/stats/summary`, `/zeek`, `/users`.
- Snapshot pagination: responses carry `snapshot`. Pass it back so pages and counts stay consistent while alerts keep arriving.
- All ClickHouse queries use server-side bound parameters; IPs validated; sort whitelisted.
- `alert_id` column via idempotent migration (`storage/clickhouse-init/02_alert_id.sql`, `nids_core/migrate.py`).
- Tests TC-24..TC-38 (security unit tests, auth/RBAC/lockout, filters, search, injection, p95 latency under 500 ms).

## v0.5.0 (Live capture + storage)
- Live lab stack (`docker compose --profile live`): nginx target, attacker, client, Suricata on AF_PACKET, Zeek, Vector, ClickHouse.
- ET Open ruleset (about 53.7k rules) downloaded by suricata-update, plus the local rules.
- HOME_NET restricted to the protected server subnet so ET `$EXTERNAL_NET -> $HOME_NET` rules can fire.
- Vector ships Suricata alerts and Zeek conn/dns/http/ssl/... logs to ClickHouse (`nids.alerts`, `nids.zeek`, 30-day TTL).
- `tools/lab.py` (up/down/status) and `nids_core/clickhouse.py` client.
- Tests TC-13..TC-23: live SQLi, traversal, nmap, ICMP flood, DNS tunnel, ET rule firing, Zeek logs, schema, and SQLi alert in storage within 10 s.

## v0.1.0 (Foundation)
- Project skeleton, Docker Compose offline sensor (Suricata).
- Deterministic synthetic PCAP generator: benign, port scan, SSH brute force, SQLi, ICMP flood, DNS tunnelling, directory traversal.
- Six local detection rules (SID 1000001-1000006).
- EVE JSON parser library.
- Test suite TC-01..TC-12 and release gate.
