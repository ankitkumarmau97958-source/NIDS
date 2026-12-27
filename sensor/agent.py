"""Sensor agent (v1.5): registers the sensor with the fleet manager, heartbeats engine health, and keeps the
sensor's custom ruleset equal to the fleet's desired ruleset.

Runs as a sidecar next to Suricata and shares two volumes with it:
  /custom              custom.rules (written here, hot-reloaded by rule_sync.py) and applied.json (its result)
  /var/run/suricata    the engine's unix command socket (counters, ruleset stats, version)
Only outbound gRPC to the fleet manager is needed, so a sensor can sit at a remote site.

v4.3: the channel is mutual TLS (client certificate from Vault PKI, CN = sensor id; NIDS_FLEET_TLS_DIR), and a
ruleset is written only if it is a bundle signed by the pinned fleet key (NIDS_RULES_PUBKEY) at a version not
older than the last one applied. A refused bundle is reported to the fleet; the engine keeps its rules.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import sys
import time
from pathlib import Path

import grpc

sys.path.insert(0, os.environ.get("NIDS_SRC", "/srv"))
from nids_core import rulesig  # noqa: E402
from nids_core.fleetpb import fleet_pb2, fleet_pb2_grpc  # noqa: E402

log = logging.getLogger("nids.agent")


class Config:
    def __init__(self):
        e = os.environ.get
        self.sensor_id = e("NIDS_SENSOR_ID", "sensor-lab-01")
        self.site = e("NIDS_SENSOR_SITE", "lab")
        self.fleet = e("NIDS_FLEET_ADDR", "fleet:50051")
        self.token = e("NIDS_FLEET_TOKEN", "")
        self.custom = Path(e("NIDS_CUSTOM_DIR", "/custom"))
        self.socket = e("NIDS_SURICATA_SOCKET", "/var/run/suricata/suricata-command.socket")
        self.version = e("NIDS_VERSION", "") or _version()
        self.tls_dir = e("NIDS_FLEET_TLS_DIR", "")
        self.pubkey = e("NIDS_RULES_PUBKEY", "/trust/rules-ed25519.pub")


def _version() -> str:
    try:
        return (Path(os.environ.get("NIDS_SRC", "/srv")) / "VERSION").read_text().strip()
    except OSError:
        return "unknown"


def sha_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ------------------------------------------------------------------ engine (Suricata unix socket)
def suricata_command(path: str, command: str, timeout: float = 5.0) -> dict | None:
    """One command over Suricata's unix socket protocol (JSON, version handshake). None if unreachable."""
    family = getattr(socket, "AF_UNIX", None)
    if family is None:                      # not a POSIX host (unit tests on Windows)
        return None
    try:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(path)

            def call(obj):
                s.sendall(json.dumps(obj).encode() + b"\n")       # Suricata 8 frames messages by newline
                buf = b""
                while True:
                    chunk = s.recv(65536)
                    if not chunk:
                        raise ConnectionError("socket closed")
                    buf += chunk
                    try:
                        return json.loads(buf)
                    except ValueError:
                        continue
            if call({"version": "0.2"}).get("return") != "OK":
                return None
            return call({"command": command})
    except (OSError, ValueError, ConnectionError):
        return None


def parse_counters(reply: dict | None) -> dict:
    msg = (reply or {}).get("message")
    if not msg or not isinstance(msg, dict):
        return {}
    cap, det = msg.get("capture") or {}, msg.get("detect") or {}
    return {"packets": int(cap.get("kernel_packets", 0)), "drops": int(cap.get("kernel_drops", 0)),
            "alerts": int(det.get("alert", 0)), "uptime_seconds": float(msg.get("uptime", 0))}


def parse_ruleset_stats(reply: dict | None) -> dict:
    msg = (reply or {}).get("message")
    if isinstance(msg, list) and msg and isinstance(msg[0], dict):
        return {"rules_loaded": int(msg[0].get("rules_loaded", 0)), "rules_failed": int(msg[0].get("rules_failed", 0))}
    return {}


def engine_stats(sock: str) -> dict:
    counters = suricata_command(sock, "dump-counters")
    out = {"engine_up": counters is not None and counters.get("return") == "OK", **parse_counters(counters)}
    out.update(parse_ruleset_stats(suricata_command(sock, "ruleset-stats")))
    return out


def engine_info(sock: str) -> tuple[str, list[str]]:
    v = (suricata_command(sock, "version") or {}).get("message")
    ifaces = ((suricata_command(sock, "iface-list") or {}).get("message") or {})
    return (f"suricata {v}" if v else "suricata"), list(ifaces.get("ifaces", []) if isinstance(ifaces, dict) else [])


# ------------------------------------------------------------------ ruleset files
def read_applied(custom: Path) -> dict:
    try:
        a = json.loads((custom / "applied.json").read_text())
        return {"sha": a.get("sha256") or "", "ok": bool(a.get("ok")), "error": a.get("error") or ""}
    except (OSError, ValueError):
        return {"sha": "", "ok": False, "error": "engine has not reported a ruleset yet"}


def local_ruleset_sha(custom: Path) -> str:
    p = custom / "custom.rules"
    return sha_bytes(p.read_bytes() if p.exists() else b"")


def install_ruleset(custom: Path, rules: str, expected_sha: str, meta: dict | None = None) -> None:
    body = rules.encode()
    if sha_bytes(body) != expected_sha:
        raise ValueError("ruleset digest mismatch")
    custom.mkdir(parents=True, exist_ok=True)
    if meta is not None:                          # signature first: the engine verifies rules against it
        stmp = custom / "custom.rules.sig.agent-tmp"
        stmp.write_text(json.dumps(meta))
        os.chmod(stmp, 0o644)
        stmp.replace(custom / "custom.rules.sig")
    tmp = custom / "custom.rules.agent-tmp"
    tmp.write_bytes(body)
    os.chmod(tmp, 0o644)
    tmp.replace(custom / "custom.rules")          # atomic: rule_sync sees old or new, never half


def bundle_meta(rs) -> dict | None:
    if not rs.signature:
        return None
    return {"format": rs.format, "version": rs.version, "sha256": rs.sha256, "count": rs.count,
            "signature": rs.signature, "key_version": rs.key_version}


def load_pinned_key(path: str) -> bytes | None:
    try:
        return rulesig.load_public_key(Path(path).read_text())
    except (OSError, rulesig.RuleSigError) as ex:
        log.error("no usable pinned rules key at %s (%s): every ruleset will be refused", path, ex)
        return None


# ------------------------------------------------------------------ agent
# A WAN link can drop silently: probe the connection with HTTP/2 keepalives and retry quickly, so the
# agent is back within seconds of the network returning (not after a TCP timeout or gRPC's 2 min backoff).
CHANNEL_OPTIONS = [("grpc.keepalive_time_ms", 10_000), ("grpc.keepalive_timeout_ms", 5_000),
                   ("grpc.keepalive_permit_without_calls", 1), ("grpc.http2.max_pings_without_data", 0),
                   ("grpc.initial_reconnect_backoff_ms", 1_000), ("grpc.min_reconnect_backoff_ms", 1_000),
                   ("grpc.max_reconnect_backoff_ms", 5_000)]


def new_stub(addr: str, tls_dir: str = ""):
    if tls_dir:
        read = lambda n: (Path(tls_dir) / n).read_bytes()  # noqa: E731
        creds = grpc.ssl_channel_credentials(root_certificates=read("ca.crt"), private_key=read("tls.key"),
                                             certificate_chain=read("tls.crt"))
        ch = grpc.secure_channel(addr, creds, options=CHANNEL_OPTIONS)
    else:
        ch = grpc.insecure_channel(addr, options=CHANNEL_OPTIONS)
    return fleet_pb2_grpc.FleetStub(ch), ch


class Agent:
    def __init__(self, cfg: Config, stub=None):
        self.cfg = cfg
        self.md = (("x-nids-token", cfg.token),)
        self.channel = None
        if stub is None:
            stub, self.channel = new_stub(cfg.fleet, cfg.tls_dir)
        self.stub = stub
        self.key = load_pinned_key(cfg.pubkey)
        self.rejected: tuple[str, str, float] | None = None   # (sha, reason, when) of the last refused bundle
        self.min_version = self._current_version()
        self.interval = 3
        self.registered = False
        self.engine_known = False       # registered while the engine was still starting (no version/ifaces)
        self.last_engine_up = False

    def _current_version(self) -> int:
        """Version of the bundle installed now, if it verifies: the floor for rollback protection."""
        p = self.cfg.custom / "custom.rules"
        if self.key is None or not p.exists():
            return 0
        try:
            return rulesig.verify_bundle(p.read_bytes(), rulesig.read_meta(self.cfg.custom / "custom.rules.sig"),
                                         self.key)["version"]
        except rulesig.RuleSigError:
            return 0

    def register(self) -> None:
        engine, ifaces = engine_info(self.cfg.socket)
        self.engine_known = engine != "suricata" or bool(ifaces)
        r = self.stub.Register(fleet_pb2.RegisterRequest(
            sensor_id=self.cfg.sensor_id, hostname=socket.gethostname(), site=self.cfg.site,
            version=self.cfg.version, engine=engine, interfaces=ifaces), metadata=self.md, timeout=5)
        self.interval = max(1, r.heartbeat_seconds or 3)
        self.registered = True
        log.warning("registered as %s (site %s, %s); heartbeat %ss", self.cfg.sensor_id, self.cfg.site, engine,
                    self.interval)

    def heartbeat(self) -> str:
        st = engine_stats(self.cfg.socket)
        self.last_engine_up = bool(st.get("engine_up"))
        a = read_applied(self.cfg.custom)
        if self.rejected:                                    # we refused the fleet's bundle: say so
            a = {"sha": self.rejected[0], "ok": False, "error": self.rejected[1]}
        r = self.stub.Heartbeat(fleet_pb2.HeartbeatRequest(
            sensor_id=self.cfg.sensor_id, stats=fleet_pb2.SensorStats(**{
                k: st.get(k, 0) for k in ("packets", "drops", "alerts", "rules_loaded", "rules_failed",
                                          "uptime_seconds")}, engine_up=st.get("engine_up", False)),
            applied_ruleset_sha=a["sha"], applied_ok=a["ok"], applied_error=a["error"]), metadata=self.md, timeout=5)
        self.interval = max(1, r.heartbeat_seconds or self.interval)
        return r.desired_ruleset_sha

    def sync_rules(self, desired: str) -> bool:
        """Install the desired ruleset if ours differs. True when a new ruleset was written."""
        if not desired or desired == local_ruleset_sha(self.cfg.custom):
            self.rejected = None if desired == local_ruleset_sha(self.cfg.custom) else self.rejected
            return False
        if self.rejected and self.rejected[0] == desired and time.time() - self.rejected[2] < 30:
            return False                                     # refused it moments ago: do not hammer the fleet
        rs = self.stub.GetRuleset(fleet_pb2.RulesetRequest(sensor_id=self.cfg.sensor_id), metadata=self.md, timeout=10)
        meta = bundle_meta(rs)
        try:
            if self.key is None:
                raise rulesig.RuleSigError("rejected: no pinned rules key on this sensor")
            info = rulesig.verify_bundle(rs.rules.encode(), meta, self.key, self.min_version)
        except rulesig.RuleSigError as ex:
            self.rejected = (rs.sha256, str(ex), time.time())
            log.error("REFUSED ruleset %s: %s", rs.sha256[:12], ex)
            return False
        install_ruleset(self.cfg.custom, rs.rules, rs.sha256, meta)
        self.rejected = None
        self.min_version = info["version"]
        log.warning("installed signed ruleset v%s %s (%d custom rules, key %s)", info["version"], rs.sha256[:12],
                    rs.count, info["key"])
        return True

    def wait_applied(self, sha: str, timeout: float = 120) -> None:
        """Wait for the engine to load the new ruleset, heartbeating meanwhile: a reload of a large ruleset
        takes longer than the offline threshold, and a reloading sensor is not an offline one."""
        deadline, next_hb = time.time() + timeout, time.time() + self.interval
        while time.time() < deadline and read_applied(self.cfg.custom)["sha"] != sha:
            if time.time() >= next_hb:
                try:
                    self.heartbeat()
                except grpc.RpcError as ex:
                    log.warning("heartbeat during reload failed: %s", ex.code().name)
                next_hb = time.time() + self.interval
            time.sleep(0.3)

    def step(self) -> None:
        if not self.registered:
            self.register()
        try:
            desired = self.heartbeat()
        except grpc.RpcError as ex:
            if ex.code() == grpc.StatusCode.NOT_FOUND:      # fleet forgot us (e.g. sensor deleted): re-register
                self.registered = False
            raise
        if self.last_engine_up and not self.engine_known:
            self.register()                                    # engine came up after we registered: describe it
        if self.sync_rules(desired):
            self.wait_applied(local_ruleset_sha(self.cfg.custom))
            self.heartbeat()                                   # report the applied ruleset right away

    def reset_channel(self) -> None:
        if self.channel is not None:
            self.channel.close()
            self.stub, self.channel = new_stub(self.cfg.fleet, self.cfg.tls_dir)
            log.warning("recreated the fleet channel")

    def run(self) -> None:
        backoff, failures = 1.0, 0
        while True:
            try:
                self.step()
                backoff, failures = 1.0, 0
                time.sleep(self.interval)
            except grpc.RpcError as ex:
                log.warning("fleet unreachable (%s): %s", ex.code().name, ex.details())
                failures += 1
                if failures % 3 == 0 and ex.code() in (grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.DEADLINE_EXCEEDED):
                    self.reset_channel()
                time.sleep(backoff)
                backoff = min(backoff * 2, 10)
            except Exception as ex:  # noqa: BLE001
                log.error("agent step failed: %s", ex)
                time.sleep(backoff)
                backoff = min(backoff * 2, 10)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    c = Config()
    if not c.token:
        raise SystemExit("NIDS_FLEET_TOKEN is required")
    Agent(c).run()
