"""Retro-hunting (v4.4): every new indicator is searched for in the stored history, not only in new traffic.

When an IOC appears (a feed brings it, or an analyst adds it), the TI service starts matching it against live
events, but the event store already holds months of earlier traffic. That history is hot for 7 days and cold
for up to 400 days (storage lifecycle, storage/clickhouse-init). The retro-hunter queues one hunt per new
(type, value). It searches `nids.events` back `lookback_days` (365 by default), one day at a time, newest
first. Every event that really matches goes out as a Detection Finding on the `detections` topic, so it becomes
an alert, joins incidents and cases, and notifies like any other finding.

A retro finding keeps the ORIGINAL event time. Its id is deterministic (event x indicator). Findings already
recorded in PostgreSQL are skipped; new ones are sent, the producer is flushed (Kafka confirmed them), and only
then recorded. A failed send is therefore retried, never lost. Re-running a hunt sends nothing twice, except
after a crash between the flush and the record, which repeats that one day's findings. ClickHouse is read as the
read-only `hunter` user, one day per query, with a row cap per day (a day that hits the cap is marked
truncated).
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone

import psycopg
from psycopg.rows import dict_row

from . import ti

RETRO_NS = uuid.UUID("5d1f2c8e-3b7a-4e41-9a0c-7c4e2f9b1a63")
RETRO_SID = {"ip": 3100001, "domain": 3100002, "url": 3100003, "sha256": 3100004, "md5": 3100004}
TYPES = tuple(RETRO_SID)
MAX_LOOKBACK_DAYS = 400


# ------------------------------------------------------------------ pure helpers (unit-tested)
def prefilter(ioc_type: str) -> str:
    """ClickHouse condition that finds CANDIDATE events cheaply ({v:String} = the normalised value). Every
    candidate is then matched exactly with ti.match on its full document."""
    if ioc_type == "ip":
        return "(src_ip = {v:String} OR dst_ip = {v:String})"
    if ioc_type in ("domain", "sha256", "md5"):
        return "positionCaseInsensitive(doc, {v:String}) > 0"
    if ioc_type == "url":
        return "position(doc, {v:String}) > 0"
    raise ValueError(f"unknown IOC type {ioc_type!r}")


def days_back(now: datetime, lookback_days: int):
    """[start, end) day windows from now back to now - lookback_days, newest first."""
    end = now
    stop = now - timedelta(days=lookback_days)
    while end > stop:
        start = max(stop, end - timedelta(days=1))
        yield start, end
        end = start


def retro_finding(ev: dict, hit: dict, ref: tuple, hunt_id: int, found_at: datetime) -> dict:
    """ti.finding for an old event, marked as a retro-hunt result (title, analytic, uid, log name)."""
    det = ti.finding(ev, hit, ref)
    ioc: ti.IOC = hit["ioc"]
    det["metadata"]["uid"] = str(uuid.uuid5(RETRO_NS, f"{ev['metadata']['uid']}|{ioc.type}|{ioc.value}"))
    det["metadata"]["log_name"] = "ti.retrohunt"
    fi = det["finding_info"]
    fi["uid"] = f"retro:{ioc.type}:{ioc.value}"
    fi["title"] = f"NIDS RETRO-HUNT {ioc.type} match: {ioc.value} ({ioc.threat or 'listed'}; {ioc.source})"[:250]
    fi["types"] = ["Threat Intelligence"]
    fi["analytic"] = {"uid": str(RETRO_SID[ioc.type]), "name": f"NIDS retro-hunt {ioc.type} match",
                      "type": "Threat Intelligence", "version": "1"}
    event_dt = datetime.fromtimestamp(int(ev["time"]) / 1000, timezone.utc)
    det["threat_intel"]["retrohunt"] = {"hunt_id": hunt_id, "found_at": found_at.isoformat(),
                                        "event_age_days": round((found_at - event_dt).total_seconds() / 86400, 2)}
    return det


# ------------------------------------------------------------------ store
SCHEMA = """
CREATE TABLE IF NOT EXISTS retro_hunts (
    id             BIGSERIAL PRIMARY KEY,
    ioc_type       TEXT NOT NULL CHECK (ioc_type IN ('ip', 'domain', 'url', 'sha256', 'md5')),
    ioc_value      TEXT NOT NULL,
    ioc_source     TEXT NOT NULL DEFAULT '',
    confidence     SMALLINT NOT NULL DEFAULT 75,
    threat         TEXT NOT NULL DEFAULT '',
    lookback_days  INTEGER NOT NULL CHECK (lookback_days BETWEEN 1 AND 400),
    status         TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed')),
    requested_by   TEXT NOT NULL,
    requested_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at     TIMESTAMPTZ,
    finished_at    TIMESTAMPTZ,
    days_searched  INTEGER NOT NULL DEFAULT 0,
    events_scanned BIGINT NOT NULL DEFAULT 0,
    matches        INTEGER NOT NULL DEFAULT 0,
    oldest_match   TIMESTAMPTZ,
    truncated_days INTEGER NOT NULL DEFAULT 0,
    attempts       INTEGER NOT NULL DEFAULT 0,
    error          TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS retro_hunts_active_idx ON retro_hunts (ioc_type, ioc_value)
    WHERE status IN ('queued', 'running');
CREATE TABLE IF NOT EXISTS retro_hunt_matches (
    finding_uid TEXT PRIMARY KEY,
    hunt_id     BIGINT NOT NULL REFERENCES retro_hunts(id),
    event_uid   TEXT NOT NULL,
    event_ts    TIMESTAMPTZ NOT NULL,
    field       TEXT NOT NULL,
    sent_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS retro_hunt_matches_hunt_idx ON retro_hunt_matches (hunt_id, event_ts DESC);
CREATE TABLE IF NOT EXISTS retro_state (
    name  TEXT PRIMARY KEY,
    value BIGINT NOT NULL
);
"""
COLS = ("id, ioc_type, ioc_value, ioc_source, confidence, threat, lookback_days, status, requested_by, requested_at, "
        "started_at, finished_at, days_searched, events_scanned, matches, oldest_match, truncated_days, attempts, error")


class RetroError(ValueError):
    status = 422


class RetroStore:
    def __init__(self, dsn: str, lookback_days: int = 365):
        self.dsn, self.lookback_days = dsn, lookback_days

    def conn(self):
        return psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5)

    def init(self) -> None:
        with self.conn() as c:
            c.execute("SELECT pg_advisory_xact_lock(4242044)")
            c.execute(SCHEMA)

    def enqueue_new_iocs(self) -> int:
        """Queue a hunt for each (type, value) added to `iocs` since the last call (manual or feed)."""
        with self.conn() as c:
            c.execute("SELECT pg_advisory_xact_lock(4242045)")
            if c.execute("SELECT to_regclass('iocs') IS NULL AS missing").fetchone()["missing"]:
                return 0
            mark = c.execute("SELECT value FROM retro_state WHERE name = 'iocs_id'").fetchone()
            if mark is None:
                # first start: hunt only what arrives from now on, not the whole existing feed history
                top = c.execute("SELECT coalesce(max(id), 0) AS m FROM iocs").fetchone()["m"]
                c.execute("INSERT INTO retro_state (name, value) VALUES ('iocs_id', %s)", (top,))
                return 0
            rows = c.execute("SELECT DISTINCT ON (type, value) id, type, value, source, confidence, threat, created_by "
                             "FROM iocs WHERE id > %s AND (expires_at IS NULL OR expires_at > now()) "
                             "ORDER BY type, value, confidence DESC, id", (mark["value"],)).fetchall()
            top = c.execute("SELECT coalesce(max(id), %s) AS m FROM iocs", (mark["value"],)).fetchone()["m"]
            n = 0
            for r in rows:
                n += self._queue(c, r["type"], r["value"], r["source"], r["confidence"], r["threat"],
                                 r["created_by"] if r["created_by"] != "feed" else f"feed:{r['source']}",
                                 self.lookback_days) is not None
            c.execute("UPDATE retro_state SET value = %s WHERE name = 'iocs_id'", (top,))
            return n

    @staticmethod
    def _queue(c, ioc_type, value, source, confidence, threat, who, lookback) -> int | None:
        row = c.execute(f"INSERT INTO retro_hunts (ioc_type, ioc_value, ioc_source, confidence, threat, lookback_days, "
                        f"requested_by) VALUES (%s, %s, %s, %s, %s, %s, %s) "
                        f"ON CONFLICT (ioc_type, ioc_value) WHERE status IN ('queued', 'running') DO NOTHING RETURNING id",
                        (ioc_type, value, source, confidence, threat, lookback, who)).fetchone()
        return row["id"] if row else None

    def request(self, ioc_type: str, value: str, who: str, lookback_days: int | None = None) -> dict:
        """A manual hunt (an analyst re-runs one indicator)."""
        try:
            value = ti.normalize(ioc_type, value)
        except ti.BadIOC as ex:
            raise RetroError(str(ex)) from None
        lb = int(lookback_days or self.lookback_days)
        if not 1 <= lb <= MAX_LOOKBACK_DAYS:
            raise RetroError(f"lookback must be 1..{MAX_LOOKBACK_DAYS} days")
        with self.conn() as c:
            hid = self._queue(c, ioc_type, value, "manual", 75, "", who, lb)
            if hid is None:
                raise RetroError(f"a hunt for {value} is already queued or running")
            return c.execute(f"SELECT {COLS} FROM retro_hunts WHERE id = %s", (hid,)).fetchone()

    def claim(self) -> dict | None:
        with self.conn() as c:
            row = c.execute(f"SELECT {COLS} FROM retro_hunts WHERE status = 'queued' OR (status = 'running' "
                            "AND started_at < now() - interval '15 minutes') ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED").fetchone()
            if not row:
                return None
            c.execute("UPDATE retro_hunts SET status = 'running', started_at = now(), attempts = attempts + 1 "
                      "WHERE id = %s", (row["id"],))
            return row

    def seen(self, finding_uids: list[str]) -> set:
        with self.conn() as c:
            return {r["finding_uid"] for r in c.execute(
                "SELECT finding_uid FROM retro_hunt_matches WHERE finding_uid = ANY(%s)", (finding_uids,)).fetchall()}

    def record(self, hunt_id: int, found: list[tuple]) -> None:
        """found: [(finding_uid, event_uid, event_ts, field)] that Kafka has confirmed."""
        with self.conn() as c:
            for uid, ev_uid, ts, field in found:
                c.execute("INSERT INTO retro_hunt_matches (finding_uid, hunt_id, event_uid, event_ts, field) "
                          "VALUES (%s, %s, %s, %s, %s) ON CONFLICT DO NOTHING", (uid, hunt_id, ev_uid, ts, field))

    def progress(self, hunt_id: int, days: int, scanned: int, matches: int, truncated: int) -> None:
        with self.conn() as c:
            c.execute("UPDATE retro_hunts SET days_searched = %s, events_scanned = %s, matches = %s, truncated_days = %s, "
                      "oldest_match = (SELECT min(event_ts) FROM retro_hunt_matches WHERE hunt_id = %s) WHERE id = %s",
                      (days, scanned, matches, truncated, hunt_id, hunt_id))

    def finish(self, hunt_id: int, ok: bool, error: str = "") -> None:
        with self.conn() as c:
            c.execute("UPDATE retro_hunts SET status = %s, finished_at = now(), error = %s, "
                      "matches = (SELECT count(*) FROM retro_hunt_matches WHERE hunt_id = %s), "
                      "oldest_match = (SELECT min(event_ts) FROM retro_hunt_matches WHERE hunt_id = %s) WHERE id = %s",
                      ("done" if ok else "failed", error[:500], hunt_id, hunt_id, hunt_id))

    def list(self, limit: int = 50, offset: int = 0, value: str | None = None) -> dict:
        w, args = ("WHERE ioc_value = %s", [value]) if value else ("", [])
        with self.conn() as c:
            total = c.execute(f"SELECT count(*) AS n FROM retro_hunts {w}", args).fetchone()["n"]
            items = c.execute(f"SELECT {COLS} FROM retro_hunts {w} ORDER BY id DESC LIMIT %s OFFSET %s",
                              [*args, limit, offset]).fetchall()
        return {"total": total, "items": items}

    def get(self, hunt_id: int) -> dict | None:
        with self.conn() as c:
            row = c.execute(f"SELECT {COLS} FROM retro_hunts WHERE id = %s", (hunt_id,)).fetchone()
            if row:
                row["found"] = c.execute("SELECT finding_uid, event_uid, event_ts, field FROM retro_hunt_matches "
                                         "WHERE hunt_id = %s ORDER BY event_ts DESC LIMIT 200", (hunt_id,)).fetchall()
            return row

    def counts(self) -> dict:
        with self.conn() as c:
            return dict(c.execute("SELECT count(*) FILTER (WHERE status = 'queued') AS queued, "
                                  "count(*) FILTER (WHERE status = 'running') AS running, "
                                  "count(*) FILTER (WHERE status = 'failed') AS failed FROM retro_hunts").fetchone())


# ------------------------------------------------------------------ the search
def hunt(job: dict, ch, store: RetroStore, send, flush=lambda: None, now: datetime | None = None,
         day_cap: int = 10000) -> dict:
    """Search history for one indicator. send(finding) publishes; flush() must raise unless every finding sent
    so far was confirmed. Returns the totals."""
    now = now or datetime.now(timezone.utc)
    ioc = ti.make_ioc(job["ioc_type"], job["ioc_value"], job["ioc_source"] or "manual",
                      confidence=int(job["confidence"]), threat=job["threat"])
    index = ti.IocIndex([ioc])
    where = prefilter(ioc.type)
    days = scanned = sent = truncated = 0
    for start, end in days_back(now, int(job["lookback_days"])):
        rows = ch.query(
            "SELECT doc, kafka_partition, kafka_offset FROM nids.events WHERE ts >= {s:DateTime64(3)} "
            f"AND ts < {{e:DateTime64(3)}} AND class_uid != 2004 AND {where} LIMIT {int(day_cap) + 1}",
            {"s": start.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], "e": end.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
             "v": ioc.value})
        days += 1
        if len(rows) > day_cap:
            truncated += 1
            rows = rows[:day_cap]
        scanned += len(rows)
        batch = []
        for r in rows:
            try:
                ev = json.loads(r["doc"])
            except ValueError:
                continue
            for hit in ti.match(ev, index):
                det = retro_finding(ev, hit, ("events.enriched", int(r["kafka_partition"]), int(r["kafka_offset"])),
                                    job["id"], now)
                batch.append((det, ev["metadata"]["uid"], datetime.fromtimestamp(int(ev["time"]) / 1000, timezone.utc),
                              hit["field"]))
        if batch:
            known = store.seen([d["metadata"]["uid"] for d, *_ in batch])
            new = [b for b in batch if b[0]["metadata"]["uid"] not in known]
            for det, *_ in new:
                send(det)
            flush()
            store.record(job["id"], [(d["metadata"]["uid"], u, t, f) for d, u, t, f in new])
            sent += len(new)
        if days % 7 == 0:
            store.progress(job["id"], days, scanned, sent, truncated)
    store.progress(job["id"], days, scanned, sent, truncated)
    return {"days": days, "scanned": scanned, "sent": sent, "truncated": truncated}
