"""Fleet manager: sensor registration, health (heartbeats) and custom-rule distribution over gRPC.

Sensors never share a disk with the backend: each sensor agent registers, heartbeats with its engine
counters and applied ruleset, and pulls the desired custom ruleset whenever its sha differs. A sensor
whose heartbeat is older than NIDS_FLEET_OFFLINE_SECONDS is offline (nids_sensor_up 0 in /metrics).

Auth: every RPC carries the enrollment token (metadata x-nids-token). From v4.3 the gRPC port is mutual TLS
(NIDS_FLEET_TLS_DIR: ca.crt, tls.crt, tls.key from Vault PKI): a sensor must present a client certificate from
the lab CA whose common name is the sensor_id it acts for, so one sensor cannot speak for another. Custom
rulesets go out as signed bundles (Vault transit, nids_core/rulesig.py); without a signature nothing is sent.
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import signal
import sys
import threading
import time
from concurrent import futures
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import grpc

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from nids_core import metrics  # noqa: E402
from nids_core.fleet import FleetStore, valid_sensor_id  # noqa: E402
from nids_core.fleetpb import fleet_pb2, fleet_pb2_grpc  # noqa: E402
from nids_core.signing import VaultTransitSigner  # noqa: E402
from nids_core.stats import Stats  # noqa: E402

log = logging.getLogger("nids.fleet")
TOKEN_HEADER = "x-nids-token"


class Config:
    def __init__(self):
        e = os.environ.get
        self.token = e("NIDS_FLEET_TOKEN", "")
        self.pg_dsn = e("NIDS_PG_DSN", "postgresql://nids:nids@127.0.0.1:15432/nids")
        self.grpc_port = int(e("NIDS_FLEET_GRPC_PORT", "50051"))
        self.http_port = int(e("NIDS_FLEET_HTTP_PORT", "8005"))
        self.heartbeat = int(e("NIDS_FLEET_HEARTBEAT_SECONDS", "3"))
        self.offline_after = float(e("NIDS_FLEET_OFFLINE_SECONDS", "15"))
        self.tls_dir = e("NIDS_FLEET_TLS_DIR", "")                    # v4.3: mutual TLS when set
        self.vault_addr = e("NIDS_VAULT_ADDR", "")                    # v4.3: rule-bundle signing
        self.vault_token_file = e("NIDS_VAULT_TOKEN_FILE", "/run/secrets/vault-token")
        self.sign_key = e("NIDS_RULES_SIGNING_KEY", "nids-rules")
        if len(self.token) < 16:
            raise SystemExit("NIDS_FLEET_TOKEN must be set (at least 16 characters)")


class TokenInterceptor(grpc.ServerInterceptor):
    def __init__(self, token: str, stats: Stats):
        self.token = token.encode()
        self.stats = stats

        def deny(request, context):
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "missing or invalid enrollment token")
        self._deny = grpc.unary_unary_rpc_method_handler(deny)

    def intercept_service(self, continuation, details):
        md = dict(details.invocation_metadata or ())
        if hmac.compare_digest(md.get(TOKEN_HEADER, "").encode(), self.token):
            return continuation(details)
        self.stats.bump("auth_failures")
        return self._deny


class FleetServicer(fleet_pb2_grpc.FleetServicer):
    def __init__(self, store: FleetStore, cfg: Config, stats: Stats):
        self.store, self.cfg, self.stats = store, cfg, stats
        vault = getattr(cfg, "vault_addr", "")              # optional settings: absent = feature off
        self.signer = VaultTransitSigner(vault, cfg.vault_token_file, cfg.sign_key) if vault else None
        self.mtls = bool(getattr(cfg, "tls_dir", ""))

    def _check(self, sensor_id, context):
        if not valid_sensor_id(sensor_id):
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "sensor_id must match [a-z0-9][a-z0-9-]{2,62}")
        if self.mtls:                                                  # identity = the client certificate
            cn = [x.decode() for x in (context.auth_context() or {}).get("x509_common_name", [])]
            if cn != [sensor_id]:
                self.stats.bump("identity_mismatches")
                context.abort(grpc.StatusCode.PERMISSION_DENIED,
                              f"client certificate {cn[0] if cn else '(none)'} may not act for {sensor_id}")

    def _bundle(self):
        b = self.store.signed_bundle(self.signer)
        self.stats.set("sign_error", self.store.last_sign_error)
        if b:
            self.stats.set("bundle_version", b["version"])
        return b

    def Register(self, req, context):  # noqa: N802
        self._check(req.sensor_id, context)
        self.store.register(req.sensor_id, req.hostname, req.site, req.version, req.engine, list(req.interfaces))
        self.stats.bump("registrations")
        log.warning("sensor registered: %s site=%s engine=%s", req.sensor_id, req.site, req.engine)
        b = self._bundle()
        return fleet_pb2.RegisterReply(heartbeat_seconds=self.cfg.heartbeat, desired_ruleset_sha=b["sha256"] if b else "")

    def Heartbeat(self, req, context):  # noqa: N802
        self._check(req.sensor_id, context)
        s = req.stats
        stats = {"packets": s.packets, "drops": s.drops, "alerts": s.alerts, "rules_loaded": s.rules_loaded,
                 "rules_failed": s.rules_failed, "uptime_seconds": s.uptime_seconds, "engine_up": s.engine_up}
        if not self.store.heartbeat(req.sensor_id, stats, req.applied_ruleset_sha, req.applied_ok,
                                    req.applied_error):
            context.abort(grpc.StatusCode.NOT_FOUND, "unknown sensor: register first")
        self.stats.bump("heartbeats")
        b = self._bundle()                    # desired = the newest SIGNED ruleset: nothing unsigned is announced
        return fleet_pb2.HeartbeatReply(desired_ruleset_sha=b["sha256"] if b else "", heartbeat_seconds=self.cfg.heartbeat)

    def GetRuleset(self, req, context):  # noqa: N802
        self._check(req.sensor_id, context)
        b = self._bundle()
        self.stats.bump("ruleset_fetches")
        if not b:
            context.abort(grpc.StatusCode.UNAVAILABLE, "no signed ruleset yet: " + (self.store.last_sign_error or "signing not configured"))
        log.warning("ruleset v%s %s (%d rules) -> %s", b["version"], b["sha256"][:12], b["count"], req.sensor_id)
        return fleet_pb2.Ruleset(sha256=b["sha256"], rules=b["body"], count=b["count"], format=b["format"],
                                 version=b["version"], signature=b["signature"], key_version=b["key_version"])


def fleet_samples(sensors: list[dict], desired: str) -> list[tuple[str, dict, float]]:
    out = [("nids_fleet_sensors", {}, float(len(sensors))),
           ("nids_fleet_sensors_online", {}, float(sum(s["online"] for s in sensors)))]
    for s in sensors:
        lab = {"sensor_id": s["sensor_id"], "site": s["site"]}
        st = s["stats"] or {}
        out += [("nids_sensor_up", lab, float(s["online"])),
                ("nids_sensor_heartbeat_age_seconds", lab, float(s["heartbeat_age_seconds"])),
                ("nids_sensor_rules_in_sync", lab, float(s["rules_in_sync"])),
                ("nids_sensor_engine_up", lab, float(bool(st.get("engine_up")) and s["online"]))]
        for k in ("packets", "drops", "alerts", "rules_loaded", "rules_failed"):
            out.append((f"nids_sensor_{k}", lab, float(st.get(k, 0))))
    return out


def serve_http(store: FleetStore, cfg: Config, stats: Stats) -> None:
    class H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            try:
                sensors, desired = store.sensors(cfg.offline_after)
                if self.path.split("?")[0] == "/metrics":
                    snap = stats.snapshot()
                    snap["uptime_seconds"] = time.time() - snap["started"]
                    body = metrics.render("nids_fleet", snap, extra=fleet_samples(sensors, desired)).encode()
                    ctype = metrics.CONTENT_TYPE
                else:
                    body = json.dumps({**stats.snapshot(), "desired_ruleset_sha": desired,
                                       "sensors": sensors}, default=str).encode()
                    ctype = "application/json"
                code = 200
            except Exception as ex:  # noqa: BLE001 - database down: report, never crash the server
                body, ctype, code = json.dumps({"error": str(ex)[:300]}).encode(), "application/json", 503
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    threading.Thread(target=ThreadingHTTPServer(("0.0.0.0", cfg.http_port), H).serve_forever, daemon=True).start()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    cfg = Config()
    store = FleetStore(cfg.pg_dsn)
    stats = Stats(registrations=0, heartbeats=0, ruleset_fetches=0, auth_failures=0, identity_mismatches=0,
                  bundle_version=0, sign_error="", mtls=bool(cfg.tls_dir))
    while True:
        try:
            store.init()
            break
        except Exception as ex:  # noqa: BLE001
            log.warning("waiting for PostgreSQL: %s", ex)
            time.sleep(2)
    stats.set("contract", "grpc:nids.fleet.v1")
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=16), interceptors=[TokenInterceptor(cfg.token, stats)],
                         options=[("grpc.keepalive_permit_without_calls", 1),     # agents probe idle links
                                  ("grpc.http2.min_recv_ping_interval_without_data_ms", 5_000),
                                  ("grpc.http2.max_ping_strikes", 0)])
    fleet_pb2_grpc.add_FleetServicer_to_server(FleetServicer(store, cfg, stats), server)
    if cfg.tls_dir:
        read = lambda n: open(os.path.join(cfg.tls_dir, n), "rb").read()  # noqa: E731
        creds = grpc.ssl_server_credentials([(read("tls.key"), read("tls.crt"))], root_certificates=read("ca.crt"),
                                            require_client_auth=True)
        server.add_secure_port(f"0.0.0.0:{cfg.grpc_port}", creds)
    else:
        log.warning("NIDS_FLEET_TLS_DIR not set: gRPC WITHOUT TLS (development only)")
        server.add_insecure_port(f"0.0.0.0:{cfg.grpc_port}")
    server.start()
    serve_http(store, cfg, stats)
    log.warning("fleet manager listening: grpc :%d http :%d heartbeat=%ss offline_after=%ss",
                cfg.grpc_port, cfg.http_port, cfg.heartbeat, cfg.offline_after)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    stop.wait()
    server.stop(5)


if __name__ == "__main__":
    main()
