"""v1.5 unit tests (no Docker): Prometheus exposition, fleet ruleset/state logic, fleet gRPC service + sensor
agent end to end (in-process), monitoring config consistency, compose topology (TC-92 .. TC-96)."""
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import grpc
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
for p in ("services/fleet", "services/alerter", "services/ingestor", "sensor", "tools"):
    sys.path.insert(0, str(ROOT / p))

import agent  # noqa: E402
import fleet_mgr  # noqa: E402
import gen_dashboard  # noqa: E402
from nids_core import metrics  # noqa: E402
from nids_core.fleet import EMPTY_SHA, render_ruleset, sensor_view, valid_sensor_id  # noqa: E402
from nids_core.fleetpb import fleet_pb2, fleet_pb2_grpc  # noqa: E402
from nids_core.stats import Stats  # noqa: E402

TOKEN = "unit-test-enrollment-token-xyz"
SAMPLE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{([a-zA-Z_][a-zA-Z0-9_]*="(\\.|[^"\\])*",?)*\})? (-?[0-9.e+]+|[+-]Inf|NaN)$')


# TC-92 Prometheus exposition -------------------------------------------------------------------------
def test_tc92_exposition_is_valid_and_grouped():
    text = metrics.render("nids_ingestor", {
        "consumed": 10, "inserted": {"alerts": 3, "zeek": 4}, "last_error": "boom", "ok": True, "ratio": 0.25,
        "nested": {"deep": {"x": 1}}, "big": 2**60}, extra=[("nids_ingestor_consumed", {"k": 'a"b\\c\nd'}, 1)])
    lines = text.strip().splitlines()
    names = []
    for ln in lines:
        if ln.startswith("# TYPE "):
            names.append(ln.split()[2])
            continue
        assert SAMPLE.match(ln), ln
    assert len(names) == len(set(names)), "one TYPE line per family"
    fam_order = [ln.split("{")[0].split()[0] for ln in lines if not ln.startswith("#")]
    assert fam_order == sorted(fam_order), "samples of a family must be contiguous"
    assert 'nids_ingestor_inserted{key="alerts"} 3' in lines and "nids_ingestor_ok 1" in lines
    assert "nids_ingestor_ratio 0.25" in lines and not any("last_error" in ln or "deep" in ln for ln in lines)
    assert 'nids_ingestor_consumed{k="a\\"b\\\\c\\nd"} 1' in lines
    assert metrics.metric_name("nids", "9lives", "a-b.c") == "nids_9lives_a_b_c"


# TC-93 fleet state + rulesets ----------------------------------------------------------------------
def test_tc93_ruleset_render_and_agent_install_agree(tmp_path):
    assert render_ruleset([]) == ("", EMPTY_SHA)
    body, sha = render_ruleset(["alert tcp any any -> any any (sid:1100001;)  ", "", "  alert x (sid:1100002;)"])
    assert body == "alert tcp any any -> any any (sid:1100001;)\nalert x (sid:1100002;)\n"
    agent.install_ruleset(tmp_path, body, sha)
    assert agent.local_ruleset_sha(tmp_path) == sha and (tmp_path / "custom.rules").read_text() == body
    with pytest.raises(ValueError):
        agent.install_ruleset(tmp_path, body + "tampered", sha)
    assert agent.local_ruleset_sha(tmp_path) == sha, "a rejected ruleset must not replace the installed one"
    assert agent.local_ruleset_sha(tmp_path / "missing") == EMPTY_SHA


def test_tc93_sensor_ids_and_online_window():
    assert all(valid_sensor_id(x) for x in ("sensor-lab-01", "abc", "s1-x"))
    assert not any(valid_sensor_id(x) for x in ("", "ab", "Sensor-1", "-abc", "a" * 64, "x/y", "a b"))
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    row = {"sensor_id": "s-1", "site": "hq", "last_seen": now - timedelta(seconds=15), "applied_sha": "abc",
           "applied_ok": True, "stats": {}}
    v = sensor_view(row, "abc", 15, now)
    assert v["online"] and v["status"] == "online" and v["rules_in_sync"] and v["heartbeat_age_seconds"] == 15
    assert not sensor_view(row, "abc", 14.9, now)["online"]
    assert not sensor_view(row, "def", 15, now)["rules_in_sync"]
    assert not sensor_view({**row, "applied_ok": False}, "abc", 15, now)["rules_in_sync"]


def test_tc93_agent_parses_engine_replies():
    assert agent.parse_counters({"return": "OK", "message": {"uptime": 7, "capture": {"kernel_packets": 9,
                                 "kernel_drops": 1}, "detect": {"alert": 2}}}) == \
        {"packets": 9, "drops": 1, "alerts": 2, "uptime_seconds": 7.0}
    assert agent.parse_counters(None) == {} and agent.parse_counters({"message": "oops"}) == {}
    assert agent.parse_ruleset_stats({"message": [{"id": 0, "rules_loaded": 51000, "rules_failed": 3}]}) == \
        {"rules_loaded": 51000, "rules_failed": 3}
    assert agent.parse_ruleset_stats({"message": []}) == {}
    assert agent.engine_stats(str(ROOT / "no-such-socket"))["engine_up"] is False


# TC-94 fleet gRPC service + agent, in process ----------------------------------------------------------
class FakeStore:
    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.sensors, self.rules = {}, []
        self.key = Ed25519PrivateKey.generate()          # v4.3: the fleet's signing key (Vault transit in the lab)
        self.bundles = []
        self.last_sign_error = ""

    def desired_ruleset(self):
        body, sha = render_ruleset(self.rules)
        return body, sha, len(self.rules)

    def signed_bundle(self, signer):
        import base64 as b64
        from nids_core import rulesig
        body, sha, n = self.desired_ruleset()
        if not self.bundles or self.bundles[-1]["sha256"] != sha:
            v = len(self.bundles) + 1
            sig = b64.b64encode(self.key.sign(rulesig.message(v, sha, n))).decode()
            self.bundles.append({"version": v, "sha256": sha, "count": n, "body": body, "signature": sig,
                                 "key_version": 1, "format": rulesig.FORMAT})
        return self.bundles[-1]

    def register(self, sensor_id, hostname, site, version, engine, interfaces):
        self.sensors[sensor_id] = {"site": site, "engine": engine, "hb": 0}

    def heartbeat(self, sensor_id, stats, applied_sha, applied_ok, applied_error):
        if sensor_id not in self.sensors:
            return False
        self.sensors[sensor_id].update(hb=self.sensors[sensor_id]["hb"] + 1, stats=stats, applied=applied_sha,
                                       ok=applied_ok)
        return True


@pytest.fixture()
def fleet():
    from concurrent import futures

    class Cfg:
        heartbeat, offline_after, token = 1, 15, TOKEN
    store, stats = FakeStore(), Stats(registrations=0, heartbeats=0, ruleset_fetches=0, auth_failures=0)
    server = grpc.server(futures.ThreadPoolExecutor(4), interceptors=[fleet_mgr.TokenInterceptor(TOKEN, stats)])
    fleet_pb2_grpc.add_FleetServicer_to_server(fleet_mgr.FleetServicer(store, Cfg, stats), server)
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()
    chan = grpc.insecure_channel(f"127.0.0.1:{port}")
    yield store, stats, fleet_pb2_grpc.FleetStub(chan)
    chan.close()
    server.stop(0)


def test_tc94_token_and_argument_checks(fleet):
    store, stats, stub = fleet
    for md in ((), (("x-nids-token", "wrong"),)):
        with pytest.raises(grpc.RpcError) as e:
            stub.Register(fleet_pb2.RegisterRequest(sensor_id="sensor-x"), metadata=md, timeout=5)
        assert e.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert stats.snapshot()["auth_failures"] == 2 and store.sensors == {}
    md = (("x-nids-token", TOKEN),)
    with pytest.raises(grpc.RpcError) as e:
        stub.Register(fleet_pb2.RegisterRequest(sensor_id="Bad ID"), metadata=md, timeout=5)
    assert e.value.code() == grpc.StatusCode.INVALID_ARGUMENT
    with pytest.raises(grpc.RpcError) as e:
        stub.Heartbeat(fleet_pb2.HeartbeatRequest(sensor_id="never-registered"), metadata=md, timeout=5)
    assert e.value.code() == grpc.StatusCode.NOT_FOUND


def test_tc94_agent_registers_heartbeats_and_syncs_rules(fleet, tmp_path, monkeypatch):
    store, stats, stub = fleet
    store.rules = ["alert http any any -> any any (msg:\"x\"; sid:1100001; rev:1;)"]
    cfg = agent.Config()
    cfg.sensor_id, cfg.site, cfg.token, cfg.custom = "sensor-unit-01", "lab", TOKEN, tmp_path
    cfg.socket = str(tmp_path / "no-socket")
    import base64 as b64
    (tmp_path / "rules.pub").write_text(b64.b64encode(store.key.public_key().public_bytes_raw()).decode())
    cfg.pubkey = str(tmp_path / "rules.pub")                  # v4.3: the agent pins the fleet's key
    a = agent.Agent(cfg, stub)
    applied = []

    def fake_engine_reload(sha, timeout=120):       # what rule_sync.py does next to the engine
        (tmp_path / "applied.json").write_text(json.dumps({"sha256": sha, "ok": True}))
        applied.append(sha)
    monkeypatch.setattr(a, "wait_applied", fake_engine_reload)
    a.step()
    _, sha, _ = store.desired_ruleset()
    s = store.sensors["sensor-unit-01"]
    assert a.registered and s["site"] == "lab" and applied == [sha]
    assert agent.local_ruleset_sha(tmp_path) == sha and s["applied"] == sha and s["ok"] and s["hb"] == 2
    assert s["stats"]["engine_up"] is False                    # no engine socket in the unit test
    a.step()                                                   # nothing changed: no new fetch
    assert stats.snapshot()["ruleset_fetches"] == 1 and s["hb"] == 3
    store.rules = []                                           # rule deleted centrally
    a.step()
    assert agent.local_ruleset_sha(tmp_path) == EMPTY_SHA and stats.snapshot()["ruleset_fetches"] == 2
    store.sensors.clear()                                      # fleet forgot the sensor: agent re-registers
    with pytest.raises(grpc.RpcError):
        a.step()
    assert not a.registered
    a.step()
    assert "sensor-unit-01" in store.sensors


def test_tc94_fleet_metrics_samples():
    now = datetime.now(timezone.utc)
    rows = [sensor_view({"sensor_id": "a-1", "site": "hq", "last_seen": now, "applied_sha": "x", "applied_ok": True,
                         "stats": {"packets": 5, "drops": 1, "alerts": 2, "rules_loaded": 9, "engine_up": True}},
                        "x", 15, now),
            sensor_view({"sensor_id": "b-2", "site": "br", "last_seen": now - timedelta(minutes=5), "applied_sha": "",
                         "applied_ok": False, "stats": {}}, "x", 15, now)]
    text = metrics.render("nids_fleet", {"heartbeats": 3}, extra=fleet_mgr.fleet_samples(rows, "x"))
    assert 'nids_sensor_up{sensor_id="a-1",site="hq"} 1' in text
    assert 'nids_sensor_up{sensor_id="b-2",site="br"} 0' in text
    assert "nids_fleet_sensors_online 1" in text and 'nids_sensor_packets{sensor_id="a-1",site="hq"} 5' in text
    assert 'nids_sensor_engine_up{sensor_id="b-2",site="br"} 0' in text


# TC-95 monitoring configuration consistency ----------------------------------------------------------
PROMQL_WORDS = {"sum", "rate", "increase", "max", "min", "count", "avg", "by", "on", "or", "and", "unless", "vector",
                "without", "ignoring", "group_left", "offset", "bool", "abs", "irate", "delta"}


def metric_names(expr: str) -> set[str]:
    expr = re.sub(r'"[^"]*"', '""', expr)                   # drop label values
    expr = re.sub(r"\{[^}]*\}", "", expr)                   # drop selectors
    expr = re.sub(r"\[[^\]]*\]", "", expr)                  # drop ranges
    expr = re.sub(r"\b(by|without|on|ignoring)\s*\([^)]*\)", "", expr)
    return {w for w in re.findall(r"[a-zA-Z_:][a-zA-Z0-9_:]*", expr) if w not in PROMQL_WORDS}


def exported_metrics() -> set[str]:
    import alerter
    import ingestor
    names = {n for n, _, _ in metrics.samples("nids_ingestor", ingestor.Stats().data)}
    names |= {"nids_ingestor_uptime_seconds", "nids_ingestor_seconds_since_commit"}
    for svc in ("enricher", "ti"):
        names |= {n for n, _, _ in metrics.samples(f"nids_{svc}", Stats().data)}
    names |= {n for n, _, _ in metrics.samples("nids_alerter", alerter.Alerter(alerter.Config(), store=object()).stats.data)}
    sys.path.insert(0, str(ROOT / "services" / "correlator"))
    import correlator                                     # v3.0
    names |= {n for n, _, _ in metrics.samples("nids_correlator",
                                                correlator.Correlator(correlator.Config(), store=object()).stats.data)}
    sys.path.insert(0, str(ROOT / "services" / "pcapd"))
    import pcapd                                          # v3.2: stats plus the per-sensor ring gauges
    names |= {n for n, _, _ in metrics.samples("nids_pcapd", {"extractions": 0, "packets_served": 0,
                                                             "ring_bytes": {"s": 1}, "ring_seconds": {"s": 1}})}
    assert pcapd.Config({}).port == 8011
    sys.path.insert(0, str(ROOT / "services" / "responder"))
    import responder                                      # v3.3
    sys.path.insert(0, str(ROOT / "services" / "reporter"))
    import reporter                                       # v3.4
    sys.path.insert(0, str(ROOT / "services" / "retrohunt"))
    import retrohunt                                      # v4.4
    names |= {n for n, _, _ in metrics.samples("nids_retrohunt", retrohunt.RetroHunter(
        retrohunt.Config({}), store=object(), ch=object(), delivery=object()).stats.data)}
    from nids_core import ipsguard                        # v3.5
    names |= {n for n, _, _ in metrics.samples("nids_ipsguard", ipsguard.Service({}, runner=lambda s: None,
                                                                                probe=lambda: True).stats.data)}
    names |= {n for n, _, _ in metrics.samples("nids_reporter", reporter.Reporter(
        reporter.Config({"NIDS_REPORT_SCHEDULES": "lab=every:60"}), store=object(), ch=object()).stats.data)}
    names |= {n for n, _, _ in metrics.samples("nids_responder",
                                                responder.Responder(responder.Config({}), backend=object()).stats.data)}
    sys.path.insert(0, str(ROOT / "services" / "behavior"))
    import behavior_service
    cfg = behavior_service.Config({"NIDS_EVENT_SCHEMA_FILE": str(ROOT / "storage/schemas/nids-event.json")})
    names |= {n for n, _, _ in metrics.samples("nids_behavior", behavior_service.BehaviorService(cfg).stats.data)}
    sys.path.insert(0, str(ROOT / "services" / "mlscore"))
    import mlscore_service
    mcfg = mlscore_service.Config({"NIDS_EVENT_SCHEMA_FILE": str(ROOT / "storage/schemas/nids-event.json"),
                                   "NIDS_MODEL_DIR": str(ROOT / "models/flow-xgb")})
    msvc = mlscore_service.MLScoreService(mcfg)
    msvc.on_commit()
    names |= {n for n, _, _ in metrics.samples("nids_mlscore", msvc.stats.snapshot())}
    sys.path.insert(0, str(ROOT / "services" / "anomaly"))
    import anomaly_service
    acfg = anomaly_service.Config({"NIDS_EVENT_SCHEMA_FILE": str(ROOT / "storage/schemas/nids-event.json"),
                                   "NIDS_ANOMALY_MODEL_DIR": str(ROOT / "models/host-anomaly")})
    names |= {n for n, _, _ in metrics.samples("nids_anomaly", anomaly_service.AnomalyService(acfg).stats.snapshot())}
    sys.path.insert(0, str(ROOT / "api"))
    from app import labeler
    names |= {n for n, _, _ in metrics.samples("nids_labeler", labeler.Labeler(labeler.Config(), store=object(),
                                                                                 producer=object()).stats.snapshot())}
    now = datetime.now(timezone.utc)
    row = sensor_view({"sensor_id": "a-1", "site": "s", "last_seen": now, "applied_sha": "", "applied_ok": False,
                       "stats": {}}, "", 15, now)
    names |= {n for n, _, _ in fleet_mgr.fleet_samples([row], "")}
    names |= {"up", "vector_buffer_size_events", "vector_component_sent_events_total"}     # Prometheus + Vector
    return names


def test_tc95_every_alert_and_panel_metric_is_exported():
    known = exported_metrics()
    rules = yaml.safe_load((ROOT / "ops/prometheus/alerts.yml").read_text(encoding="utf-8"))
    exprs = [r["expr"] for g in rules["groups"] for r in g["rules"]] + gen_dashboard.exprs(gen_dashboard.build())
    missing = {(e, m) for e in exprs for m in metric_names(e) if m not in known}
    assert not missing, missing
    names = {r["alert"]: r for g in rules["groups"] for r in g["rules"]}
    assert "nids_sensor_up == 0" in names["SensorOffline"]["expr"]
    for r in names.values():
        assert r["labels"]["severity"] in ("critical", "warning") and r["annotations"]["summary"]


def test_tc95_scrape_targets_cover_every_service_and_site():
    prom = yaml.safe_load((ROOT / "ops/prometheus/prometheus.yml").read_text(encoding="utf-8"))
    jobs = {j["job_name"]: j for j in prom["scrape_configs"]}
    assert {"ingestor", "enricher", "ti", "alerter", "fleet", "shipper"} <= set(jobs)
    shippers = {sc["labels"]["sensor_id"]: sc["targets"][0] for sc in jobs["shipper"]["static_configs"]}
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    for sid, target in shippers.items():
        svc = target.split(":")[0]
        assert compose[svc]["environment"]["NIDS_SENSOR_ID"] == sid
    ports = {"ingestor": 8001, "enricher": 8002, "ti": 8003, "alerter": 8004, "fleet": 8005, "behavior": 8006, "mlscore": 8007,
             "anomaly": 8008, "labeler": 8009}
    for job, port in ports.items():
        assert jobs[job]["static_configs"][0]["targets"] == [f"{job}:{port}"]


def test_tc95_dashboard_is_generated_and_well_formed():
    dash = gen_dashboard.build()
    on_disk = json.loads((ROOT / "ops/grafana/dashboards/nids-overview.json").read_text(encoding="utf-8"))
    assert on_disk == json.loads(json.dumps(dash)), "dashboard JSON is stale: run tools/gen_dashboard.py"
    ds = yaml.safe_load((ROOT / "ops/grafana/provisioning/datasources/prometheus.yml").read_text(encoding="utf-8"))["datasources"][0]
    panels = [p for p in dash["panels"] if p["type"] != "row"]
    assert len({p["id"] for p in dash["panels"]}) == len(dash["panels"])
    assert all(p["datasource"]["uid"] == ds["uid"] for p in panels)
    cells = set()
    for p in dash["panels"]:
        g = p["gridPos"]
        assert g["x"] + g["w"] <= 24
        mine = {(x, y) for x in range(g["x"], g["x"] + g["w"]) for y in range(g["y"], g["y"] + g["h"])}
        assert not mine & cells, f"panel {p['title']} overlaps another"
        cells |= mine


# TC-96 compose topology -----------------------------------------------------------------------------
def test_tc96_each_site_has_sensor_agent_and_shipper():
    c = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    token = c["fleet"]["environment"]["NIDS_FLEET_TOKEN"]
    sites = {}
    for name, svc in c.items():
        env = svc.get("environment") or {}
        if name.startswith("sensor") and "agent" in name:
            sites.setdefault(env["NIDS_SENSOR_ID"], set()).add("agent")
            assert env["NIDS_FLEET_TOKEN"] == token and env["NIDS_FLEET_ADDR"] == "fleet:50051"
            assert any(v.endswith(":/custom") for v in svc["volumes"])
        if svc.get("image", "").startswith("timberio/vector"):
            sites.setdefault(env["NIDS_SENSOR_ID"], set()).add("shipper")
    # v3.5: the inline IPS sensor ships its alerts but runs a fixed drop ruleset, so no fleet agent pushes rules to it.
    # Deployment ("home" profile): the home sensor analyses capture files; it loads signed custom rules at start only.
    assert sites == {"sensor-lab-01": {"agent", "shipper"}, "sensor-lab-02": {"agent", "shipper"},
                     "sensor-ips-01": {"shipper"}, "sensor-home": {"shipper"}}
    # agent and engine of a site share the custom-rules and command-socket volumes
    for eng, ag in (("sensor-live", "sensor-agent"), ("sensor-2", "sensor-2-agent")):
        shared = {v.split(":")[0] for v in c[eng]["volumes"]} & {v.split(":")[0] for v in c[ag]["volumes"]}
        assert len(shared - {"trust"}) == 2, (eng, shared)          # v4.3: plus the pinned rules key (read-only)
    vec = (ROOT / "pipeline/vector.yaml").read_text()
    assert vec.count('"message.timeout.ms": "0"') == 2 and vec.count("type: disk") == 2


def test_tc96_fleet_and_agent_need_no_kafka_client():
    """Regression: fleet_mgr imported Stats from txloop, which needs confluent_kafka (not in the fleet image)."""
    import subprocess
    code = ("import sys; sys.modules['confluent_kafka'] = None; "
            f"sys.path[:0] = [{str(ROOT)!r}, {str(ROOT / 'services/fleet')!r}, {str(ROOT / 'sensor')!r}]; "
            "import fleet_mgr, agent; print('ok')")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert r.stdout.strip() == "ok", r.stderr[-800:]
