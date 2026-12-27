"""Lab-only notification sink: captures webhook POSTs (HTTP :8080) and e-mail (SMTP :1025).

GET    /messages   -> captured messages (JSON list)
DELETE /messages   -> clear
POST   /webhook    -> capture a webhook body
POST   /fail?n=N   -> make the next N webhook deliveries fail with HTTP 500 (outage simulation)
"""
from __future__ import annotations

import json
import threading
import time
from email import message_from_bytes
from email.policy import default
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from aiosmtpd.controller import Controller

MESSAGES: list[dict] = []
LOCK = threading.Lock()
FAIL = {"n": 0}


def add(kind: str, **data) -> None:
    with LOCK:
        MESSAGES.append({"kind": kind, "received": time.time(), **data})


class Http(BaseHTTPRequestHandler):
    def _json(self, code: int, body) -> None:
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        if self.path.startswith("/messages"):
            with LOCK:
                return self._json(200, MESSAGES)
        self._json(404, {})

    def do_DELETE(self):  # noqa: N802
        with LOCK:
            MESSAGES.clear()
        self._json(200, {"cleared": True})

    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        url = urlparse(self.path)
        if url.path == "/fail":
            FAIL["n"] = int(parse_qs(url.query).get("n", ["1"])[0])
            return self._json(200, FAIL)
        if url.path == "/webhook":
            if FAIL["n"] > 0:
                FAIL["n"] -= 1
                add("webhook_failed", body=body.decode(errors="replace"))
                return self._json(500, {"error": "simulated outage"})
            try:
                payload = json.loads(body)
            except ValueError:
                payload = {"raw": body.decode(errors="replace")}
            add("webhook", payload=payload)
            return self._json(200, {"ok": True})
        self._json(404, {})

    def log_message(self, *a):
        pass


class Smtp:
    async def handle_DATA(self, server, session, envelope):  # noqa: N802
        msg = message_from_bytes(envelope.content, policy=default)
        add("email", mail_from=envelope.mail_from, rcpt_tos=envelope.rcpt_tos,
            subject=msg["Subject"], body=msg.get_body(("plain",)).get_content())
        return "250 OK"


if __name__ == "__main__":
    Controller(Smtp(), hostname="0.0.0.0", port=1025).start()
    ThreadingHTTPServer(("0.0.0.0", 8080), Http).serve_forever()
