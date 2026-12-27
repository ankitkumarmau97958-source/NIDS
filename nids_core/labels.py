"""Analyst feedback (v2.4): verdicts on alerts -> PostgreSQL outbox -> topic `labels` -> ClickHouse -> training sets.

The API records a verdict in `alert_feedback` (one row per revision; the newest revision of an alert is its
verdict) in the same statement that makes it visible, so a verdict is never lost. The labeler relays rows that
are not yet published to the `labels` topic (key = alert_id, idempotent producer) and only then marks them
published. A crash between the two re-publishes the same label_uid, which the ClickHouse table collapses.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

LABEL_NS = uuid.UUID("6f1d3c2a-9b8e-4f7a-a5c4-3e2d1b0a9f8e")
VERDICTS = {"true_positive": 1, "false_positive": 0}
TOPIC = "labels"
SUBJECT = "labels-value"

SCHEMA = """
CREATE TABLE IF NOT EXISTS alert_feedback (
    id            BIGSERIAL PRIMARY KEY,
    alert_id      UUID NOT NULL,
    revision      INTEGER NOT NULL,
    verdict       TEXT NOT NULL CHECK (verdict IN ('true_positive', 'false_positive')),
    analyst       TEXT NOT NULL,
    note          TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    label         JSONB NOT NULL,
    published_at  TIMESTAMPTZ,
    UNIQUE (alert_id, revision)
);
CREATE INDEX IF NOT EXISTS alert_feedback_unpublished ON alert_feedback (id) WHERE published_at IS NULL;
"""


def label_uid(alert_id: str, revision: int) -> str:
    return str(uuid.uuid5(LABEL_NS, f"{alert_id}|{revision}"))


def _iso(ts) -> str:
    if isinstance(ts, datetime):
        ts = ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
        return ts.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    s = str(ts).replace(" ", "T")
    return s if s.endswith("Z") or "+" in s[10:] else s + "Z"


def build_label(alert: dict, revision: int, verdict: str, analyst: str, note: str | None,
                labelled_at: datetime | None = None) -> dict:
    """alert: the API's alert detail (raw = the finding for engine alerts, or the sensor event)."""
    if verdict not in VERDICTS:
        raise ValueError(f"unknown verdict {verdict!r}")
    raw = alert.get("raw") if isinstance(alert.get("raw"), dict) else {}
    lab = {"v": 1, "label_uid": label_uid(alert["id"], revision), "revision": revision, "alert_id": alert["id"],
           "finding_uid": str(((raw.get("metadata") or {}).get("uid")) or "") if raw.get("class_uid") == 2004 else "",
           "sid": int(alert.get("sid", 0)), "signature": str(alert.get("signature", ""))[:300],
           "sensor_id": str(alert.get("sensor_id", ""))[:128], "src_ip": str(alert.get("src_ip", "")),
           "dest_ip": str(alert.get("dest_ip", "")), "alert_time": _iso(alert["ts"]),
           "verdict": verdict, "label": VERDICTS[verdict], "analyst": analyst[:64],
           "labelled_at": _iso(labelled_at or datetime.now(timezone.utc))}
    if note:
        lab["note"] = note[:2000]
    for key in ("ml", "anomaly"):                # ML alerts: the model and its exact input row
        ev = raw.get(key)
        if isinstance(ev, dict) and isinstance(ev.get("input"), list):
            lab["model"], lab["input"] = str(ev.get("model", ""))[:128], [float(x) for x in ev["input"]]
            break
    return lab


class FeedbackStore:
    def __init__(self, dsn: str):
        self.dsn = dsn

    def _conn(self):
        import psycopg
        from psycopg.rows import dict_row
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5)

    def init(self) -> None:
        with self._conn() as c:
            c.execute(SCHEMA)

    def record(self, alert: dict, verdict: str, analyst: str, note: str | None) -> dict:
        """Append the next revision of this alert's verdict (serialised per alert by the UNIQUE constraint:
        a concurrent writer that picked the same revision retries)."""
        import psycopg
        for _ in range(5):
            try:
                with self._conn() as c:
                    rev = c.execute("SELECT coalesce(max(revision), 0) + 1 AS r FROM alert_feedback WHERE alert_id = %s",
                                    (alert["id"],)).fetchone()["r"]
                    lab = build_label(alert, rev, verdict, analyst, note)
                    row = c.execute(
                        "INSERT INTO alert_feedback (alert_id, revision, verdict, analyst, note, label) "
                        "VALUES (%s, %s, %s, %s, %s, %s) RETURNING id, created_at",
                        (alert["id"], rev, verdict, analyst, note, json.dumps(lab))).fetchone()
                    return {**self._public(lab), "published": False, "id": row["id"]}
            except psycopg.errors.UniqueViolation:
                continue
        raise RuntimeError("could not record feedback (concurrent updates)")

    @staticmethod
    def _public(lab: dict) -> dict:
        return {k: lab[k] for k in ("label_uid", "revision", "alert_id", "verdict", "label", "analyst",
                                    "labelled_at") if k in lab} | ({"note": lab["note"]} if "note" in lab else {}) \
            | ({"model": lab["model"]} if "model" in lab else {})

    def latest(self, alert_id: str) -> dict | None:
        with self._conn() as c:
            r = c.execute("SELECT label, published_at FROM alert_feedback WHERE alert_id = %s "
                          "ORDER BY revision DESC LIMIT 1", (alert_id,)).fetchone()
        return {**self._public(r["label"]), "published": r["published_at"] is not None} if r else None

    def history(self, limit: int = 100) -> list[dict]:
        with self._conn() as c:
            rows = c.execute("SELECT label, published_at FROM alert_feedback ORDER BY id DESC LIMIT %s",
                             (limit,)).fetchall()
        return [{**self._public(r["label"]), "published": r["published_at"] is not None} for r in rows]

    # ---------------------------------------------------------------- outbox (labeler)
    def pending(self, limit: int = 200) -> list[dict]:
        with self._conn() as c:
            return c.execute("SELECT id, label FROM alert_feedback WHERE published_at IS NULL ORDER BY id LIMIT %s",
                             (limit,)).fetchall()

    def mark_published(self, ids: list[int]) -> None:
        if ids:
            with self._conn() as c:
                c.execute("UPDATE alert_feedback SET published_at = now() WHERE id = ANY(%s)", (ids,))

    def counts(self) -> dict:
        with self._conn() as c:
            r = c.execute("SELECT count(*) AS total, count(*) FILTER (WHERE published_at IS NULL) AS pending "
                          "FROM alert_feedback").fetchone()
        return {"total": int(r["total"]), "pending": int(r["pending"])}


def label_row(doc: dict) -> dict:
    """A label as a nids.labels row (ClickHouse)."""
    return {"label_uid": doc["label_uid"], "revision": int(doc["revision"]), "alert_id": doc["alert_id"],
            "finding_uid": doc.get("finding_uid", ""), "sid": int(doc["sid"]), "signature": doc.get("signature", ""),
            "sensor_id": doc.get("sensor_id", ""), "src_ip": doc.get("src_ip", ""), "dest_ip": doc.get("dest_ip", ""),
            "alert_time": doc.get("alert_time", doc["labelled_at"]).replace("T", " ").rstrip("Z"),
            "verdict": doc["verdict"], "label": int(doc["label"]), "analyst": doc["analyst"],
            "note": doc.get("note", ""), "labelled_at": doc["labelled_at"].replace("T", " ").rstrip("Z"),
            "model": doc.get("model", ""), "input": [float(x) for x in doc.get("input", [])]}
