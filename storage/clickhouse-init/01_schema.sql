-- NIDS ClickHouse schema. v4.4 lifecycle: hot disk for 7 days, then the cold disk, deleted after 400 days
-- (storage policy hot_cold, storage/clickhouse-config/storage.xml).
CREATE DATABASE IF NOT EXISTS nids;

CREATE TABLE IF NOT EXISTS nids.alerts
(
    ts            DateTime64(6, 'UTC'),
    ingest_ts     DateTime64(3, 'UTC') DEFAULT now64(3),
    sensor_id     LowCardinality(String),
    flow_id       UInt64,
    community_id  String,
    src_ip        String,
    src_port      UInt16,
    dest_ip       String,
    dest_port     UInt16,
    proto         LowCardinality(String),
    app_proto     LowCardinality(String),
    gid           UInt32,
    sid           UInt32,
    rev           UInt32,
    signature     String,
    category      LowCardinality(String),
    severity      UInt8,
    action        LowCardinality(String),
    raw           String
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)                 -- v4.4: per day, so a day's data ages (moves, expires) as a unit
ORDER BY (ts, sid)
TTL toDateTime(ts) + INTERVAL 7 DAY TO VOLUME 'cold', toDateTime(ts) + INTERVAL 400 DAY
SETTINGS storage_policy = 'hot_cold';

CREATE TABLE IF NOT EXISTS nids.zeek
(
    ts            DateTime64(6, 'UTC'),
    ingest_ts     DateTime64(3, 'UTC') DEFAULT now64(3),
    sensor_id     LowCardinality(String),
    log_type      LowCardinality(String),
    uid           String,
    src_ip        String,
    src_port      UInt16,
    dest_ip       String,
    dest_port     UInt16,
    raw           String
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)                 -- v4.4: per day, so a day's data ages (moves, expires) as a unit
ORDER BY (log_type, ts)
TTL toDateTime(ts) + INTERVAL 7 DAY TO VOLUME 'cold', toDateTime(ts) + INTERVAL 400 DAY
SETTINGS storage_policy = 'hot_cold';
