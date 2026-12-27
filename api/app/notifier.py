"""Notifier service: pushes new high-severity alert groups to a Slack-compatible webhook and/or e-mail.

Run:  python -m app.notifier   (same image as the API)

* v1.4: notifies on new *alert groups* (deduplicated by the alerter), not raw alerts, so an alert storm
  produces one notification; suppressed groups are never notified.
* Each channel keeps its own checkpoint (last notified group id) in Postgres -> at-least-once delivery per
  channel; a failing channel retries without blocking or duplicating the other.
* Groups created within one poll are sent as a single message.
"""
from __future__ import annotations

import json
import logging
import os
import smtplib
import time
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage

import psycopg
from psycopg.rows import dict_row

from nids_core.alerting import AlertStore

log = logging.getLogger("nids.notifier")

SCHEMA = """
CREATE TABLE IF NOT EXISTS notifier_state (
    channel     TEXT PRIMARY KEY,
    checkpoint  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications_log (
    id        BIGSERIAL PRIMARY KEY,
    ts        TIMESTAMPTZ NOT NULL DEFAULT now(),
    channel   TEXT NOT NULL,
    alerts    INTEGER NOT NULL,
    ok        BOOLEAN NOT NULL,
    error     TEXT
);
"""

SEV_LABEL = {1: "HIGH", 2: "MEDIUM", 3: "LOW", 4: "INFO"}


class Config:
    def __init__(self):
        e = os.environ.get
        self.pg_dsn = e("NIDS_PG_DSN", "postgresql://nids:nids@127.0.0.1:15432/nids")
        self.ch_url = e("NIDS_CH_URL", "http://127.0.0.1:18123")
        self.max_severity = int(e("NIDS_NOTIFY_MAX_SEVERITY", "1"))
        self.poll = float(e("NIDS_NOTIFY_POLL_SECONDS", "2"))
        self.max_lines = int(e("NIDS_NOTIFY_MAX_LINES", "10"))
        self.webhook_url = e("NIDS_NOTIFY_WEBHOOK_URL", "")
        self.smtp_host = e("NIDS_SMTP_HOST", "")
        self.smtp_port = int(e("NIDS_SMTP_PORT", "25"))
        self.smtp_user = e("NIDS_SMTP_USER", "")
        self.smtp_password = e("NIDS_SMTP_PASSWORD", "")
        self.smtp_starttls = e("NIDS_SMTP_STARTTLS", "0") == "1"
        self.mail_from = e("NIDS_NOTIFY_EMAIL_FROM", "nids@localhost")
        self.mail_to = [a for a in e("NIDS_NOTIFY_EMAIL_TO", "").split(",") if a]
        self.ui_url = e("NIDS_UI_URL", "http://127.0.0.1:18080")

    def channels(self) -> list[str]:
        ch = []
        if self.webhook_url:
            ch.append("webhook")
        if self.smtp_host and self.mail_to:
            ch.append("email")
        return ch


def _ts(v) -> str:
    return v.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if isinstance(v, datetime) else str(v)


def format_message(alerts: list[dict], max_lines: int, ui_url: str) -> tuple[str, str]:
    """alerts: raw alert rows or alert groups (dst_ip / first_seen / count)."""
    n = len(alerts)
    subject = f"[NIDS] {n} high-severity alert{'s' if n != 1 else ''}"
    lines = [f"*{subject}*"]
    for a in alerts[:max_lines]:
        sev = SEV_LABEL.get(int(a["severity"]), str(a["severity"]))
        src = f"{a['src_ip']}:{a['src_port']}" if a.get("src_port") else a["src_ip"]
        dst_ip, dst_port = a.get("dest_ip", a.get("dst_ip")), a.get("dest_port", a.get("dst_port"))
        rule = a.get("sid") or a.get("rule_uid")
        count = int(a.get("count", 1))
        more = f" ×{count}" if count > 1 else ""
        lines.append(f"• [{sev}] {a['signature']} (sid {rule}){more} "
                     f"{src} -> {dst_ip}:{dst_port} at {_ts(a.get('ts') or a.get('first_seen'))}Z")
    if n > max_lines:
        lines.append(f"… and {n - max_lines} more")
    lines.append(f"Open dashboard: {ui_url}")
    return subject, "\n".join(lines)


def send_webhook(url: str, text: str) -> None:
    req = urllib.request.Request(url, data=json.dumps({"text": text}).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as r:
        if r.status >= 300:
            raise RuntimeError(f"webhook HTTP {r.status}")


def send_email(cfg: Config, subject: str, text: str) -> None:
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, cfg.mail_from, ", ".join(cfg.mail_to)
    msg.set_content(text.replace("*", ""))
    with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=10) as s:
        if cfg.smtp_starttls:
            s.starttls()
        if cfg.smtp_user:
            s.login(cfg.smtp_user, cfg.smtp_password)
        s.send_message(msg)


class Notifier:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.groups = AlertStore(cfg.pg_dsn)

    def _pg(self):
        return psycopg.connect(self.cfg.pg_dsn, row_factory=dict_row, connect_timeout=5)

    def init(self) -> None:
        with self._pg() as c:
            c.execute("SELECT pg_advisory_xact_lock(4242004)")
            c.execute(SCHEMA)
        self.groups.init()
        now = str(self.groups.max_group_id())
        with self._pg() as c:
            for channel in self.cfg.channels():  # start from "now": never replay history
                c.execute("INSERT INTO notifier_state (channel, checkpoint) VALUES (%s, %s) "
                          "ON CONFLICT (channel) DO NOTHING", (channel, now))
                # pre-v1.4 checkpoints were ClickHouse timestamps: restart from "now"
                c.execute("UPDATE notifier_state SET checkpoint = %s WHERE channel = %s AND checkpoint !~ '^[0-9]+$'",
                          (now, channel))

    def checkpoint(self, channel: str) -> str:
        with self._pg() as c:
            return c.execute("SELECT checkpoint FROM notifier_state WHERE channel = %s",
                             (channel,)).fetchone()["checkpoint"]

    def new_alerts(self, since: str) -> list[dict]:
        """New open alert groups (not suppressed) at or above the severity threshold, after the checkpoint."""
        return self.groups.new_groups_since(int(since), self.cfg.max_severity)

    def deliver(self, channel: str, alerts: list[dict]) -> None:
        subject, text = format_message(alerts, self.cfg.max_lines, self.cfg.ui_url)
        if channel == "webhook":
            send_webhook(self.cfg.webhook_url, text)
        else:
            send_email(self.cfg, subject, text)

    def tick(self) -> None:
        for channel in self.cfg.channels():
            since = self.checkpoint(channel)
            alerts = self.new_alerts(since)
            if not alerts:
                continue
            try:
                self.deliver(channel, alerts)
                ok, err = True, None
            except Exception as e:  # noqa: BLE001 - keep checkpoint, retry next tick
                ok, err = False, str(e)[:500]
                log.warning("%s delivery failed: %s", channel, err)
            with self._pg() as c:
                c.execute("INSERT INTO notifications_log (channel, alerts, ok, error) VALUES (%s, %s, %s, %s)",
                          (channel, len(alerts), ok, err))
                if ok:
                    c.execute("UPDATE notifier_state SET checkpoint = %s WHERE channel = %s",
                              (str(alerts[-1]["id"]), channel))

    def run(self) -> None:
        while True:
            try:
                self.init()
                break
            except Exception as e:  # noqa: BLE001
                log.warning("waiting for dependencies: %s", e)
                time.sleep(3)
        log.warning("notifier started: channels=%s max_severity=%s", self.cfg.channels(), self.cfg.max_severity)
        while True:
            try:
                self.tick()
            except Exception as e:  # noqa: BLE001
                log.error("tick failed: %s", e)
            time.sleep(self.cfg.poll)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    Notifier(Config()).run()
