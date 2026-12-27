"""SQL builders for alert / Zeek queries. Every user value goes through a bound parameter."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timezone

ALERT_COLUMNS = ("toString(alert_id) AS id, ts, sensor_id, src_ip, src_port, dest_ip, dest_port, "
                 "proto, app_proto, gid, sid, rev, signature, category, severity, action, community_id")

SORTS = {
    "ts_desc": "ts DESC, alert_id",
    "ts_asc": "ts ASC, alert_id",
    "severity": "severity ASC, ts DESC, alert_id",
}
ZEEK_LOG_TYPES = ("conn", "dns", "http", "ssl", "ssh", "notice", "weird", "files")


def valid_ip(value: str) -> str:
    return str(ipaddress.ip_address(value))  # raises ValueError


def ch_time(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")


def iso(ch_ts: str) -> str:
    """ClickHouse '2026-12-16 06:30:29.848999' -> '2026-12-16T06:30:29.848999Z'."""
    return ch_ts.replace(" ", "T") + "Z" if ch_ts and "T" not in ch_ts else ch_ts


@dataclass
class AlertFilter:
    start: datetime | None = None
    end: datetime | None = None
    sid: int | None = None
    src_ip: str | None = None
    dest_ip: str | None = None
    severity: int | None = None
    category: str | None = None
    q: str | None = None
    snapshot: str | None = None  # ClickHouse time string; only rows ingested at/before it
    sensor_id: str | None = None  # v1.5 multi-sensor

    def where(self) -> tuple[str, dict]:
        clauses, p = [], {}
        if self.snapshot:
            clauses.append("ingest_ts <= parseDateTime64BestEffort({snapshot:String}, 3, 'UTC')")
            p["snapshot"] = self.snapshot
        if self.start:
            clauses.append("ts >= parseDateTime64BestEffort({start:String}, 6, 'UTC')")
            p["start"] = ch_time(self.start)
        if self.end:
            clauses.append("ts < parseDateTime64BestEffort({end:String}, 6, 'UTC')")
            p["end"] = ch_time(self.end)
        if self.sensor_id:
            clauses.append("sensor_id = {sensor_id:String}")
            p["sensor_id"] = self.sensor_id
        if self.sid is not None:
            clauses.append("sid = {sid:UInt32}")
            p["sid"] = self.sid
        if self.src_ip:
            clauses.append("src_ip = {src_ip:String}")
            p["src_ip"] = valid_ip(self.src_ip)
        if self.dest_ip:
            clauses.append("dest_ip = {dest_ip:String}")
            p["dest_ip"] = valid_ip(self.dest_ip)
        if self.severity is not None:
            clauses.append("severity = {severity:UInt8}")
            p["severity"] = self.severity
        if self.category:
            clauses.append("category = {category:String}")
            p["category"] = self.category
        if self.q:
            clauses.append("(positionCaseInsensitive(signature, {q:String}) > 0 OR "
                           "positionCaseInsensitive(category, {q:String}) > 0 OR "
                           "src_ip = {q:String} OR dest_ip = {q:String} OR toString(sid) = {q:String})")
            p["q"] = self.q
        return (" WHERE " + " AND ".join(clauses)) if clauses else "", p


def alerts_list(f: AlertFilter, limit: int, offset: int, sort: str) -> tuple[str, str, dict]:
    where, p = f.where()
    p.update(limit=limit, offset=offset)
    count_sql = f"SELECT count() AS total FROM nids.alerts{where}"
    list_sql = (f"SELECT {ALERT_COLUMNS} FROM nids.alerts{where} ORDER BY {SORTS[sort]} "
                "LIMIT {limit:UInt32} OFFSET {offset:UInt32}")
    return count_sql, list_sql, p


def alert_detail() -> str:
    return f"SELECT {ALERT_COLUMNS}, raw FROM nids.alerts WHERE alert_id = toUUID({{id:String}}) LIMIT 1"


def stats(f: AlertFilter, top: int) -> dict[str, tuple[str, dict]]:
    where, p = f.where()
    p = {**p, "top": top}
    return {
        "total": (f"SELECT count() AS n FROM nids.alerts{where}", p),
        "by_severity": (f"SELECT severity, count() AS n FROM nids.alerts{where} "
                        "GROUP BY severity ORDER BY severity", p),
        # alias must not shadow the `signature` column: the WHERE clause (search) filters on it
        "top_signatures": (f"SELECT sid, any(signature) AS sig_name, count() AS n FROM nids.alerts{where} "
                           "GROUP BY sid ORDER BY n DESC, sid LIMIT {top:UInt32}", p),
        "top_sources": (f"SELECT src_ip, count() AS n FROM nids.alerts{where} "
                        "GROUP BY src_ip ORDER BY n DESC, src_ip LIMIT {top:UInt32}", p),
        "top_destinations": (f"SELECT dest_ip, count() AS n FROM nids.alerts{where} "
                             "GROUP BY dest_ip ORDER BY n DESC, dest_ip LIMIT {top:UInt32}", p),
        "timeline": (f"SELECT toStartOfMinute(ts) AS minute, count() AS n FROM nids.alerts{where} "
                     "GROUP BY minute ORDER BY minute", p),
    }


def zeek_list(log_type: str | None, src_ip: str | None, q: str | None,
              limit: int, offset: int) -> tuple[str, dict]:
    clauses, p = [], {"limit": limit, "offset": offset}
    if log_type:
        clauses.append("log_type = {log_type:String}")
        p["log_type"] = log_type
    if src_ip:
        clauses.append("src_ip = {src_ip:String}")
        p["src_ip"] = valid_ip(src_ip)
    if q:
        clauses.append("positionCaseInsensitive(raw, {q:String}) > 0")
        p["q"] = q
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    return (f"SELECT ts, log_type, uid, src_ip, src_port, dest_ip, dest_port, raw FROM nids.zeek{where} "
            "ORDER BY ts DESC LIMIT {limit:UInt32} OFFSET {offset:UInt32}", p)


# ------------------------------------------------------------------ v1.2 common events
EVENT_COLUMNS = ("toString(event_id) AS eid, ts, sensor_id, log_name, class_uid, class_name, severity_id, "
                 "community_id, flow_uid, proto, app_proto, "
                 "src_ip, src_port, src_zone, src_hostname, src_owner, src_criticality, src_country, src_asn, src_as_org, "
                 "dst_ip, dst_port, dst_zone, dst_hostname, dst_owner, dst_criticality, dst_country, dst_asn, dst_as_org, "
                 "rule_uid, rule_name")
EVENT_CLASSES = (2004, 4001, 4002, 4003, 4007)
EVENT_INTS = ("class_uid", "severity_id", "src_port", "dst_port", "src_asn", "dst_asn")


def events_list(start: datetime | None, end: datetime | None, class_uid: int | None, ip: str | None,
                zone: str | None, country: str | None, hostname: str | None, limit: int, offset: int
                ) -> tuple[str, dict]:
    clauses, p = [], {"limit": limit, "offset": offset}
    if start:
        clauses.append("ts >= parseDateTime64BestEffort({start:String}, 3, 'UTC')")
        p["start"] = ch_time(start)
    if end:
        clauses.append("ts < parseDateTime64BestEffort({end:String}, 3, 'UTC')")
        p["end"] = ch_time(end)
    if class_uid is not None:
        clauses.append("class_uid = {class_uid:UInt16}")
        p["class_uid"] = class_uid
    if ip:
        clauses.append("(src_ip = {ip:String} OR dst_ip = {ip:String})")
        p["ip"] = valid_ip(ip)
    if zone:
        clauses.append("(src_zone = {zone:String} OR dst_zone = {zone:String})")
        p["zone"] = zone
    if country:
        clauses.append("(src_country = {country:String} OR dst_country = {country:String})")
        p["country"] = country.upper()
    if hostname:
        clauses.append("(src_hostname = {hostname:String} OR dst_hostname = {hostname:String})")
        p["hostname"] = hostname
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    return (f"SELECT {EVENT_COLUMNS} FROM nids.events {where} ORDER BY ts DESC, event_id "
            "LIMIT {limit:UInt32} OFFSET {offset:UInt32}", p)


def event_for_source() -> str:
    return (f"SELECT {EVENT_COLUMNS}, doc FROM nids.events WHERE orig_topic = {{topic:String}} "
            "AND orig_partition = {part:Int32} AND orig_offset = {off:Int64} LIMIT 1")


def event_detail() -> str:
    return f"SELECT {EVENT_COLUMNS}, doc FROM nids.events WHERE event_id = toUUID({{id:String}}) LIMIT 1"


def alert_coords() -> str:
    return ("SELECT kafka_topic, kafka_partition, kafka_offset FROM nids.alerts "
            "WHERE alert_id = toUUID({id:String}) LIMIT 1")
