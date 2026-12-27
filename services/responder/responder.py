"""Responder (v3.3): applies approved blocks on one enforcement backend and takes them away again.

It only acts on rows that PostgreSQL itself vouches were approved by a person (see nids_core.soar). Each loop:
  * apply   approved actions for this backend (row-locked, SKIP LOCKED: more than one replica is safe)
  * revert  actions an analyst reverted and blocks whose time is up
  * expire  proposals nobody decided in time
  * reconcile (every NIDS_RESPONDER_RECONCILE_SECONDS) the backend against the database: re-add what should be
    there (after a reboot) and remove what should not (a block left behind by a crash between apply and commit)

GET / -> stats JSON, GET /metrics -> Prometheus, GET /blocks -> what the backend holds now.
"""
from __future__ import annotations

import json
import logging
import os
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psycopg
from psycopg.rows import dict_row

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from nids_core import metrics  # noqa: E402
from nids_core.responders import BackendError, from_env  # noqa: E402
from nids_core.soar import ResponseStore  # noqa: E402
from nids_core.stats import Stats  # noqa: E402

log = logging.getLogger("nids.responder")


class SharedConnection:
    """One long-lived PostgreSQL connection, used as `with shared() as c:` (one transaction per block).

    The responder can live in a protected host's network namespace, where the sensor watches every packet.
    A connection per query would be a burst of SYNs to port 5432 every second, which looks like (and alerts as)
    a port scan. On a connection error the connection is dropped and the next block reconnects."""

    def __init__(self, dsn: str):
        self.dsn = dsn
        self.c = None
        self._tx = None
        self.connects = 0

    def __call__(self):
        return self

    def __enter__(self):
        if self.c is None or self.c.closed or self.c.broken:
            self.c = psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5, autocommit=True)
            self.connects += 1
        self._tx = self.c.transaction()
        self._tx.__enter__()
        return self.c

    def __exit__(self, et, ev, tb):
        try:
            return self._tx.__exit__(et, ev, tb)
        except psycopg.Error:
            self.close()
            raise
        finally:
            if et is not None and issubclass(et, psycopg.OperationalError):
                self.close()

    def close(self):
        if self.c is not None:
            try:
                self.c.close()
            except psycopg.Error:
                pass
        self.c = None


class Config:
    def __init__(self, env=os.environ):
        e = env.get
        self.pg_dsn = e("NIDS_PG_DSN", "postgresql://nids:nids@127.0.0.1:15432/nids")
        self.backend = e("NIDS_RESPONDER_BACKEND", "nft-lab-01")
        self.kind = e("NIDS_RESPONDER_KIND", "nftables")
        self.poll = float(e("NIDS_RESPONDER_POLL_SECONDS", "1"))
        self.reconcile = float(e("NIDS_RESPONDER_RECONCILE_SECONDS", "30"))
        self.max_attempts = int(e("NIDS_RESPONDER_MAX_ATTEMPTS", "3"))
        self.proposal_ttl = int(e("NIDS_SOAR_PROPOSAL_TTL", "86400"))
        self.http_port = int(e("NIDS_RESPONDER_HTTP_PORT", "8012"))


class Responder:
    def __init__(self, cfg: Config, backend=None):
        self.cfg = cfg
        self.backend = backend or from_env(cfg.kind)
        self.store = ResponseStore(cfg.pg_dsn, backends=(cfg.backend,), proposal_ttl=cfg.proposal_ttl)
        self.shared = SharedConnection(cfg.pg_dsn)
        self.store.conn = self.shared                     # the store's queries reuse it too
        self.stats = Stats(backend=cfg.backend, kind=cfg.kind, applied=0, reverted=0, failed=0, retries=0,
                           expired=0, reconcile_added=0, reconcile_removed=0, reconciles=0, active_blocks=0,
                           pending_approvals=0, oldest_pending_seconds=0, queued=0, backend_up=0, pg_connects=0, agent_added=0, agent_removed=0)
        self.running = True
        self._last_reconcile = 0.0

    def conn(self):
        return self.shared()

    @staticmethod
    def _event(c, action_id, kind, detail):
        ResponseStore._event(c, action_id, "responder", kind, detail)

    # -------------------------------------------------- one pass
    def apply_approved(self) -> int:
        n = 0
        with self.conn() as c:
            rows = c.execute(
                "SELECT id, host(target) AS target, duration_seconds, attempts FROM response_actions "
                "WHERE status = 'approved' AND decision = 'approve' AND decided_by IS NOT NULL AND backend = %s "
                "ORDER BY id LIMIT 20 FOR UPDATE SKIP LOCKED", (self.cfg.backend,)).fetchall()
            for r in rows:
                try:
                    with c.transaction():
                        ref = self.backend.add(r["target"], r["duration_seconds"])
                        c.execute("UPDATE response_actions SET status = 'applied', applied_at = now(), "
                                  "expires_at = now() + make_interval(secs => duration_seconds), backend_ref = %s, "
                                  "attempts = attempts + 1, error = '' WHERE id = %s", (ref or "", r["id"]))
                        self._event(c, r["id"], "applied", {"backend": self.cfg.backend, "ref": ref or ""})
                    self.stats.bump("applied")
                    n += 1
                    log.warning("applied block #%s %s on %s", r["id"], r["target"], self.cfg.backend)
                except BackendError as ex:
                    final = r["attempts"] + 1 >= self.cfg.max_attempts
                    c.execute("UPDATE response_actions SET attempts = attempts + 1, error = %s, "
                              "status = CASE WHEN %s THEN 'failed' ELSE status END WHERE id = %s",
                              (str(ex)[:500], final, r["id"]))
                    self._event(c, r["id"], "failed" if final else "retry", {"error": str(ex)[:500]})
                    self.stats.bump("failed" if final else "retries")
                    self.stats.set("last_error", str(ex)[:300])
                    log.error("block #%s %s failed: %s", r["id"], r["target"], ex)
        return n

    def revert_due(self) -> int:
        n = 0
        with self.conn() as c:
            rows = c.execute(
                "SELECT id, host(target) AS target, backend_ref, status, reverted_by FROM response_actions "
                "WHERE backend = %s AND (status = 'reverting' OR (status = 'applied' AND expires_at <= now())) "
                "ORDER BY id LIMIT 50 FOR UPDATE SKIP LOCKED", (self.cfg.backend,)).fetchall()
            for r in rows:
                try:
                    self.backend.remove(r["target"], r["backend_ref"])
                except BackendError as ex:
                    self.stats.set("last_error", str(ex)[:300])
                    log.error("unblock #%s %s failed: %s", r["id"], r["target"], ex)
                    continue
                by = r["reverted_by"] if r["status"] == "reverting" and r["reverted_by"] else "ttl"
                c.execute("UPDATE response_actions SET status = 'reverted', reverted_at = now(), reverted_by = %s "
                          "WHERE id = %s", (by, r["id"]))
                self._event(c, r["id"], "reverted", {"by": by})
                self.stats.bump("reverted")
                n += 1
                log.warning("removed block #%s %s (%s)", r["id"], r["target"], by)
        return n

    def reconcile(self) -> tuple[int, int]:
        with self.conn() as c:
            want = {r["target"]: r for r in c.execute(
                "SELECT host(target) AS target, backend_ref, greatest(1, extract(epoch FROM expires_at - now()))::int AS ttl "
                "FROM response_actions WHERE backend = %s AND status IN ('applied', 'reverting')",
                (self.cfg.backend,)).fetchall()}
            inflight = {r["target"] for r in c.execute(
                "SELECT host(target) AS target FROM response_actions WHERE backend = %s AND status = 'approved'",
                (self.cfg.backend,)).fetchall()}
        have = self.backend.list()
        added = removed = 0
        for ip, r in want.items():
            if ip not in have:
                self.backend.add(ip, r["ttl"])
                added += 1
                log.warning("reconcile: re-added %s", ip)
        for ip, ref in have.items():
            if ip not in want and ip not in inflight:
                self.backend.remove(ip, ref)
                removed += 1
                log.warning("reconcile: removed unexpected block %s", ip)
        self.stats.bump("reconcile_added", added)
        self.stats.bump("reconcile_removed", removed)
        self.stats.bump("reconciles")
        return added, removed

    def refresh_counts(self) -> None:
        k = self.store.counts()
        self.stats.set("pending_approvals", k["pending"])
        self.stats.set("oldest_pending_seconds", k["oldest_pending_seconds"])
        self.stats.set("queued", k["queued"])
        self.stats.set("pg_connects", self.shared.connects)
        if hasattr(self.backend, "agent_stats"):              # nftables-agent: repairs done by the agent itself
            a = self.backend.agent_stats()
            self.stats.set("agent_added", a["added"])
            self.stats.set("agent_removed", a["removed"])
        with self.conn() as c:
            self.stats.set("active_blocks", c.execute(
                "SELECT count(*) AS n FROM response_actions WHERE backend = %s AND status = 'applied'",
                (self.cfg.backend,)).fetchone()["n"])

    def once(self) -> None:
        self.apply_approved()
        self.revert_due()
        self.stats.bump("expired", self.store.expire_proposals())
        if time.time() - self._last_reconcile >= self.cfg.reconcile:
            self.reconcile()
            self._last_reconcile = time.time()
        self.refresh_counts()

    def run(self) -> None:
        while self.running:
            try:
                self.store.init()
                self.backend.setup()
                break
            except Exception as ex:  # noqa: BLE001
                log.warning("waiting for dependencies: %s", ex)
                self.stats.set("last_error", str(ex)[:300])
                time.sleep(3)
        self.stats.set("backend_up", 1)
        self.stats.set("contract", "postgres:response_actions")
        log.warning("responder started: backend %s (%s)", self.cfg.backend, self.cfg.kind)
        while self.running:
            try:
                self.once()
                self.stats.set("backend_up", 1)
            except BackendError as ex:
                self.stats.set("backend_up", 0)
                self.stats.set("last_error", str(ex)[:300])
                log.error("backend: %s", ex)
            except Exception as ex:  # noqa: BLE001
                self.stats.set("last_error", str(ex)[:300])
                log.error("pass failed: %s", ex)
            time.sleep(self.cfg.poll)


def serve(svc: Responder, port: int) -> None:
    class H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            path = self.path.split("?")[0]
            try:
                if path == "/metrics":
                    snap = svc.stats.snapshot()
                    snap["uptime_seconds"] = time.time() - snap.get("started", time.time())
                    body, ctype = metrics.render("nids_responder", snap).encode(), metrics.CONTENT_TYPE
                elif path == "/blocks":
                    body, ctype = json.dumps(sorted(svc.backend.list())).encode(), "application/json"
                else:
                    body, ctype = json.dumps(svc.stats.snapshot(), default=str).encode(), "application/json"
                code = 200
            except BackendError as ex:
                body, ctype, code = json.dumps({"error": str(ex)}).encode(), "application/json", 503
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    threading.Thread(target=ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever, daemon=True).start()


def main() -> None:
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    svc = Responder(Config())
    serve(svc, svc.cfg.http_port)

    def stop(*_):
        svc.running = False
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    svc.run()


if __name__ == "__main__":
    main()
