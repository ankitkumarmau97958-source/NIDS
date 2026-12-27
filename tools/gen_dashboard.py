"""Generate the provisioned Grafana dashboard (ops/grafana/dashboards/nids-overview.json).

    python tools/gen_dashboard.py

Panel queries are plain PromQL over the metrics the services export; tests/test_v15_unit.py checks that
every metric a panel uses is actually exported by some component.
"""
from __future__ import annotations

import json
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "ops" / "grafana" / "dashboards" / "nids-overview.json"
DS = {"type": "prometheus", "uid": "nids-prom"}

PANELS: list[dict] = []
_y = [0]


def _pos(w, h, x):
    return {"h": h, "w": w, "x": x, "y": _y[0]}


def row(title):
    PANELS.append({"type": "row", "title": title, "collapsed": False, "gridPos": {"h": 1, "w": 24, "x": 0, "y": _y[0]},
                   "panels": []})
    _y[0] += 1


def stat(title, expr, x, w=6, unit="short", desc=""):
    PANELS.append({"type": "stat", "title": title, "description": desc, "datasource": DS, "gridPos": _pos(w, 4, x),
                   "targets": [{"refId": "A", "expr": expr, "instant": True, "datasource": DS}],
                   "options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "colorMode": "none", "graphMode": "none",
                               "textMode": "value"},
                   "fieldConfig": {"defaults": {"unit": unit, "decimals": 0}, "overrides": []}})


def series(title, expr, legend, x, w=12, unit="short", desc="", h=8):
    PANELS.append({"type": "timeseries", "title": title, "description": desc, "datasource": DS, "gridPos": _pos(w, h, x),
                   "targets": [{"refId": "A", "expr": expr, "legendFormat": legend, "datasource": DS}],
                   "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                               "tooltip": {"mode": "multi", "sort": "desc"}},
                   "fieldConfig": {"defaults": {"unit": unit, "custom": {"lineWidth": 2, "fillOpacity": 0,
                                                                         "showPoints": "never"}},
                                   "overrides": []}})


def status_timeline(title, expr, legend, x, w=24):
    PANELS.append({"type": "state-timeline", "title": title, "datasource": DS, "gridPos": _pos(w, 5, x),
                   "targets": [{"refId": "A", "expr": expr, "legendFormat": legend, "datasource": DS}],
                   "options": {"showValue": "auto", "mergeValues": True, "rowHeight": 0.8},
                   "fieldConfig": {"defaults": {
                       "mappings": [{"type": "value", "options": {
                           "1": {"text": "online", "color": "green", "index": 0},
                           "0": {"text": "OFFLINE", "color": "red", "index": 1}}}],
                       "thresholds": {"mode": "absolute", "steps": [{"color": "red", "value": None},
                                                                    {"color": "green", "value": 1}]}},
                       "overrides": []}})


def build() -> dict:
    PANELS.clear()
    _y[0] = 0
    row("Fleet")
    stat("Sensors online", "sum(nids_fleet_sensors_online)", 0)
    stat("Sensors registered", "sum(nids_fleet_sensors)", 6)
    stat("Sensors with rules out of sync", "count(nids_sensor_up == 1 and nids_sensor_rules_in_sync == 0) or vector(0)", 12)
    stat("Events buffered at sensors", "sum(vector_buffer_size_events) or vector(0)", 18,
         desc="Events waiting in the shippers' disk buffers (grows while a site is offline)")
    _y[0] += 4
    status_timeline("Sensor status", "max by (sensor_id) (nids_sensor_up)", "{{sensor_id}}", 0)
    _y[0] += 5
    series("Packets captured per second", "sum by (sensor_id) (rate(nids_sensor_packets[1m]))", "{{sensor_id}}", 0,
           unit="pps")
    series("Alerts per second (engine)", "sum by (sensor_id) (rate(nids_sensor_alerts[1m]))", "{{sensor_id}}", 12)
    _y[0] += 8
    series("Kernel drops per second", "sum by (sensor_id) (rate(nids_sensor_drops[1m]))", "{{sensor_id}}", 0, unit="pps")
    series("Heartbeat age", "max by (sensor_id) (nids_sensor_heartbeat_age_seconds)", "{{sensor_id}}", 12, unit="s")
    _y[0] += 8
    row("Shippers")
    series("Shipper buffer (events)", "sum by (sensor_id) (vector_buffer_size_events)", "{{sensor_id}}", 0,
           desc="Disk buffer in front of the Kafka sinks")
    series("Shipped to the bus per second",
           "sum by (sensor_id) (rate(vector_component_sent_events_total{component_kind=\"sink\"}[1m]))",
           "{{sensor_id}}", 12)
    _y[0] += 8
    row("Pipeline")
    series("Rows ingested per second", "sum by (key) (rate(nids_ingestor_inserted[1m]))", "{{key}}", 0)
    series("Stream transactions per second",
           "sum(rate(nids_enricher_transactions[1m])) or vector(0)", "enricher", 12)
    PANELS[-1]["targets"].append({"refId": "B", "expr": "sum(rate(nids_ti_transactions[1m])) or vector(0)",
                                  "legendFormat": "ti", "datasource": DS})
    PANELS[-1]["targets"].append({"refId": "C", "expr": "sum(rate(nids_behavior_transactions[1m])) or vector(0)",
                                  "legendFormat": "behavior", "datasource": DS})
    _y[0] += 8
    series("Findings vs new alerts per second", "sum(rate(nids_alerter_findings[1m]))", "findings", 0,
           desc="The gap is what deduplication saves the analysts")
    PANELS[-1]["targets"].append({"refId": "B", "expr": "sum(rate(nids_alerter_new_groups[1m]))",
                                  "legendFormat": "new alert groups", "datasource": DS})
    series("Dead-lettered events (last hour)", "sum(increase(nids_ingestor_dead_lettered[1h]))", "ingestor", 12)
    PANELS[-1]["targets"].append({"refId": "B", "expr": "sum(increase(nids_enricher_dead_lettered[1h]))",
                                  "legendFormat": "enricher", "datasource": DS})
    _y[0] += 8
    row("Behaviour engine")
    series("Behaviour findings (last hour) by detector", "sum by (key) (increase(nids_behavior_findings[1h]))",
           "{{key}}", 0, desc="scan, brute force, DNS tunnel, beacon, exfiltration, lateral movement")
    series("Entities tracked by detector", "sum by (key) (nids_behavior_keys)", "{{key}}", 12,
           desc="Keys with an open event-time window (memory use of the engine)")
    _y[0] += 8
    row("Flow classifier")
    series("Flows scored vs flagged per second", "sum(rate(nids_mlscore_scored[1m])) or vector(0)", "scored", 0)
    PANELS[-1]["targets"].append({"refId": "B", "expr": "sum(rate(nids_mlscore_flagged[1m])) or vector(0)",
                                  "legendFormat": "flagged", "datasource": DS})
    series("Score distribution (flows since start)", "sum by (key) (nids_mlscore_score_buckets)", "{{key}}", 12,
           desc="Count of scored flows per 0.1 score bucket; a shift is a first sign of drift")
    _y[0] += 8
    row("Host anomaly")
    series("Host windows scored vs anomalous per second", "sum(rate(nids_anomaly_windows[1m])) or vector(0)",
           "windows", 0, desc="A window is 10 connections of one host, scored against that host's own baseline")
    PANELS[-1]["targets"].append({"refId": "B", "expr": "sum(rate(nids_anomaly_flagged[1m])) or vector(0)",
                                  "legendFormat": "anomalous", "datasource": DS})
    series("Hosts baselined", "sum(nids_anomaly_hosts) or vector(0)", "hosts", 12,
           desc="Hosts with a profile; warm = at least 3 windows learned")
    PANELS[-1]["targets"].append({"refId": "B", "expr": "sum(nids_anomaly_warm_hosts) or vector(0)",
                                  "legendFormat": "warm", "datasource": DS})
    _y[0] += 8
    row("Analyst feedback")
    series("Labels published (last hour)", "sum(increase(nids_labeler_published[1h])) or vector(0)", "published", 0,
           desc="Analyst verdicts relayed to the labels topic (training data)")
    series("Labels waiting for the bus", "sum(nids_labeler_pending) or vector(0)", "pending", 12,
           desc="Verdicts recorded but not yet published; should drain within seconds")
    _y[0] += 8
    row("Model operations")
    series("Input drift (max PSI, last window)", "max(nids_mlscore_drift_psi_max) or vector(0)", "PSI", 0,
           desc="Population Stability Index of the flow classifier's inputs vs the reference; >= 0.25 alerts")
    PANELS[-1]["targets"].append({"refId": "B", "expr": "max(nids_mlscore_drift_threshold) or vector(0.25)",
                                  "legendFormat": "threshold", "datasource": DS})
    series("Champion vs challenger (flows / min)",
           "sum(rate(nids_mlscore_shadow_agree[1m])) * 60 or vector(0)", "agree", 12,
           desc="Flows scored by both models; disagreement is a reason not to promote the challenger")
    PANELS[-1]["targets"].append({"refId": "B", "expr": "sum(rate(nids_mlscore_shadow_disagree[1m])) * 60 or vector(0)",
                                  "legendFormat": "disagree", "datasource": DS})
    _y[0] += 8
    row("Incidents")
    series("Open incidents", "max(nids_correlator_open_incidents) or vector(0)", "open", 0,
           desc="Findings correlated into incidents by shared hosts within the correlation window")
    PANELS[-1]["targets"].append({"refId": "B", "expr": "max(nids_correlator_high_risk_incidents) or vector(0)",
                                  "legendFormat": "risk >= 70", "datasource": DS})
    series("Findings correlated per second", "sum(rate(nids_correlator_findings[1m])) or vector(0)", "findings", 12,
           desc="Each finding either opens an incident or links to one; merges join two incidents")
    PANELS[-1]["targets"].append({"refId": "B", "expr": "sum(rate(nids_correlator_new_incidents[1m])) or vector(0)",
                                  "legendFormat": "new incidents", "datasource": DS})
    _y[0] += 8
    row("Cases")
    series("Open cases", "max(nids_correlator_cases_open) or vector(0)", "open", 0,
           desc="New, in progress and on hold; unassigned cases need an owner")
    PANELS[-1]["targets"].append({"refId": "B", "expr": "max(nids_correlator_cases_unassigned) or vector(0)",
                                  "legendFormat": "unassigned", "datasource": DS})
    series("Open cases past their SLA", "max(nids_correlator_cases_sla_breached) or vector(0)", "breached", 12,
           desc="Not acknowledged or not resolved within the priority's SLA (time on hold excluded)")
    _y[0] += 8
    row("Packet capture")
    series("Packets kept (minutes of traffic)", "max by (key) (nids_pcapd_ring_seconds) / 60", "{{key}}", 0,
           desc="How far back 'download packets' reaches on each sensor (ring of pcap files)")
    series("Packet extractions per minute", "sum(rate(nids_pcapd_extractions[5m])) * 60 or vector(0)", "extractions", 12,
           desc="Alert -> packets pivots served by pcapd")
    _y[0] += 8
    row("Inline IPS")
    series("Inline IPS inspecting", "max(nids_ipsguard_inline) or vector(0)", "inspecting (1) / bypassed (0)", 0,
           desc="0 = fail-open: the engine is down or hung and traffic passes uninspected (InlineIPSBypassed)")
    PANELS[-1]["targets"].append({"refId": "B", "expr": "max(nids_ipsguard_engine_up) or vector(0)",
                                  "legendFormat": "engine answering", "datasource": DS})
    series("Seconds bypassed", "max(nids_ipsguard_seconds_degraded) or vector(0)", "seconds", 12,
           desc="Total time traffic passed without inspection")
    _y[0] += 8
    row("Reports")
    series("Scheduled report delay", "max by (key) (nids_reporter_slot_lag_seconds) or vector(0)", "{{key}}", 0,
           desc="0 while each schedule's latest slot has its report; seconds overdue otherwise (ReportOverdue)")
    series("Reports generated per hour", "sum(rate(nids_reporter_generated[1h])) * 3600 or vector(0)", "generated", 12,
           desc="Scheduled and on-demand PDF reports")
    PANELS[-1]["targets"].append({"refId": "B", "expr": "sum(rate(nids_reporter_failed[1h])) * 3600 or vector(0)",
                                  "legendFormat": "failed", "datasource": DS})
    _y[0] += 8
    row("Response")
    series("Blocks", "max(nids_responder_active_blocks) or vector(0)", "active blocks", 0,
           desc="Approved blocks in force on the enforcement backend")
    PANELS[-1]["targets"].append({"refId": "B", "expr": "max(nids_responder_pending_approvals) or vector(0)",
                                  "legendFormat": "awaiting approval", "datasource": DS})
    series("Block changes per minute", "sum(rate(nids_responder_applied[5m])) * 60 or vector(0)", "applied", 12,
           desc="Blocks applied and removed; failures are alerted (ResponseActionFailed)")
    PANELS[-1]["targets"].append({"refId": "B", "expr": "sum(rate(nids_responder_reverted[5m])) * 60 or vector(0)",
                                  "legendFormat": "removed", "datasource": DS})
    _y[0] += 8
    for i, p in enumerate(PANELS, 1):
        p["id"] = i
    return {"uid": "nids-overview", "title": "NIDS overview", "tags": ["nids"], "timezone": "utc",
            "schemaVersion": 39, "version": 1, "refresh": "5s", "time": {"from": "now-30m", "to": "now"},
            "editable": False, "graphTooltip": 1, "panels": PANELS, "templating": {"list": []}, "annotations": {"list": []}}


def exprs(dash: dict) -> list[str]:
    return [t["expr"] for p in dash["panels"] for t in p.get("targets", [])]


if __name__ == "__main__":
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(build(), indent=2) + "\n")
    print(f"wrote {OUT} ({len(PANELS)} panels)")
