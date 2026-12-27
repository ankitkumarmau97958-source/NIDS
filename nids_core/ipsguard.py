"""Inline IPS guard (v3.5): keeps traffic flowing when the inline engine cannot inspect it (fail-open).

The gateway's forwarded traffic goes to the engine (Suricata, NFQUEUE 0) through an nftables rule with the
`bypass` flag. If no engine is bound to the queue (stopped, crashed, restarting), the kernel itself accepts
the packets. That covers a clean stop with no help from this process. The guard covers the rest. Twice a
second it asks the engine over its unix socket whether it is alive. After `fail_after` failed checks (a hung or
overloaded engine still holds the queue, so packets would wait) it replaces the queue rule with a plain accept:
bypass mode. It restores the queue after `recover_after` good checks in a row. `NIDS_IPS_FAILURE_MODE=closed`
drops instead, for sites that prefer an outage to uninspected traffic.

The guard owns only the table `inet nids_ips`. It exports engine_up, inline (1 = inspecting, 0 = bypass or
fail-closed), the transitions and the time spent bypassed on :8014.

    python -m nids_core.ipsguard
"""
from __future__ import annotations

import json
import logging
import os
import signal
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import metrics
from .stats import Stats

log = logging.getLogger("nids.ipsguard")
TABLE = "nids_ips"


def ruleset(mode: str, queue: int = 0) -> str:
    """The whole table for a mode: inline (queue, kernel bypass if no engine), open (accept), closed (drop)."""
    verdict = {"inline": f"queue flags bypass to {queue}", "open": "accept", "closed": "drop"}[mode]
    return (f"table inet {TABLE} {{\n"
            f"  chain forward {{\n    type filter hook forward priority 0; policy accept;\n"
            f"    counter {verdict} comment \"nids-ips {mode}\"\n  }}\n}}\n")


def apply(mode: str, queue: int = 0, runner=None) -> None:
    """Atomically replace the table: one nft transaction (delete + add), so no packet sees a half state."""
    run = runner or (lambda script: subprocess.run(["nft", "-f", "-"], input=script, text=True, capture_output=True,
                                                   timeout=10, check=True))
    script = f"add table inet {TABLE}\ndelete table inet {TABLE}\n" + ruleset(mode, queue)
    run(script)


def handshake(s) -> bool:
    """Suricata unix-command protocol on a connected socket: version handshake, then `uptime`."""
    def call(obj):
        s.sendall(json.dumps(obj).encode() + b"\n")              # Suricata 8 reads newline-terminated messages
        buf = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                raise ConnectionError("closed")
            buf += chunk
            try:
                return json.loads(buf)
            except ValueError:
                continue
    if call({"version": "0.2"}).get("return") != "OK":
        return False
    return call({"command": "uptime"}).get("return") == "OK"


def engine_alive(sock_path: str, timeout: float = 1.0) -> bool:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(sock_path)
            return handshake(s)
    except (OSError, ValueError, ConnectionError, AttributeError):   # AttributeError: no AF_UNIX (not Linux)
        return False


class Guard:
    """Pure state machine: feed it health checks, it says which mode the gateway should be in."""

    def __init__(self, failure_mode: str = "open", fail_after: int = 2, recover_after: int = 3):
        if failure_mode not in ("open", "closed"):
            raise ValueError("failure mode must be open or closed")
        self.failure_mode, self.fail_after, self.recover_after = failure_mode, fail_after, recover_after
        self.mode = failure_mode            # until the engine has proven itself, never wait on an empty queue
        self.bad = 0
        self.good = 0

    def step(self, healthy: bool) -> str | None:
        """Returns the new mode when it changes, else None."""
        if healthy:
            self.good, self.bad = self.good + 1, 0
            if self.mode != "inline" and self.good >= self.recover_after:
                self.mode = "inline"
                return self.mode
        else:
            self.bad, self.good = self.bad + 1, 0
            if self.mode == "inline" and self.bad >= self.fail_after:
                self.mode = self.failure_mode
                return self.mode
        return None


class Service:
    def __init__(self, env=os.environ, runner=None, probe=None):
        e = env.get
        self.sock = e("NIDS_IPS_SOCKET", "/var/run/suricata/suricata-command.socket")
        self.queue = int(e("NIDS_IPS_QUEUE", "0"))
        self.interval = float(e("NIDS_IPS_CHECK_SECONDS", "0.5"))
        self.guard = Guard(e("NIDS_IPS_FAILURE_MODE", "open"), int(e("NIDS_IPS_FAIL_AFTER", "2")),
                           int(e("NIDS_IPS_RECOVER_AFTER", "3")))
        self.port = int(e("NIDS_IPS_GUARD_PORT", "8014"))
        self.runner = runner
        self.probe = probe or (lambda: engine_alive(self.sock))
        self.stats = Stats(engine_up=0, inline=0, failure_mode=self.guard.failure_mode, mode=self.guard.mode,
                           transitions=0, bypass_events=0, seconds_degraded=0.0, checks=0, failed_checks=0,
                           last_transition=0.0)
        self.running = True
        self._degraded_since = time.time()

    def set_mode(self, mode: str) -> None:
        apply(mode, self.queue, self.runner)
        now = time.time()
        if mode == "inline":
            self.stats.bump("seconds_degraded", round(now - self._degraded_since, 3))
        else:
            self._degraded_since = now
            self.stats.bump("bypass_events")
        self.stats.set("mode", mode)
        self.stats.set("inline", 1 if mode == "inline" else 0)
        self.stats.set("last_transition", now)
        self.stats.bump("transitions")
        log.warning("gateway now %s", mode)

    def tick(self) -> None:
        ok = self.probe()
        self.stats.bump("checks")
        if not ok:
            self.stats.bump("failed_checks")
        self.stats.set("engine_up", 1 if ok else 0)
        new = self.guard.step(ok)
        if new:
            self.set_mode(new)

    def run(self) -> None:
        self.set_mode(self.guard.mode)          # start degraded (open/closed) until the engine answers
        self.stats.set("contract", "nft:nids_ips")
        while self.running:
            try:
                self.tick()
            except Exception as ex:  # noqa: BLE001 - keep guarding; the kernel bypass still protects availability
                self.stats.set("last_error", str(ex)[:300])
                log.error("guard pass failed: %s", ex)
            time.sleep(self.interval)


def serve(svc: Service) -> None:
    class H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path.split("?")[0] == "/metrics":
                body, ctype = metrics.render("nids_ipsguard", svc.stats.snapshot()).encode(), metrics.CONTENT_TYPE
            else:
                body, ctype = json.dumps(svc.stats.snapshot(), default=str).encode(), "application/json"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    threading.Thread(target=ThreadingHTTPServer(("0.0.0.0", svc.port), H).serve_forever, daemon=True).start()


def main() -> None:
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    svc = Service()
    serve(svc)

    def stop(*_):
        svc.running = False
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    svc.run()


if __name__ == "__main__":
    main()
