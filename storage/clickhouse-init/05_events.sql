-- v1.2: normalised + enriched common events (NIDS common event v1, OCSF-aligned)
CREATE TABLE IF NOT EXISTS nids.events
(
    ts               DateTime64(3, 'UTC'),
    ingest_ts        DateTime64(3, 'UTC') DEFAULT now64(3),
    event_id         UUID,
    sensor_id        LowCardinality(String),
    log_name         LowCardinality(String),
    class_uid        UInt16,
    class_name       LowCardinality(String),
    type_uid         UInt32,
    severity_id      UInt8,
    community_id     String,
    flow_uid         String,
    proto            LowCardinality(String),
    app_proto        LowCardinality(String),
    src_ip           String,
    src_port         UInt16,
    src_zone         LowCardinality(String),
    src_hostname     String,
    src_owner        String,
    src_criticality  LowCardinality(String),
    src_country      LowCardinality(String),
    src_asn          UInt32,
    src_as_org       String,
    dst_ip           String,
    dst_port         UInt16,
    dst_zone         LowCardinality(String),
    dst_hostname     String,
    dst_owner        String,
    dst_criticality  LowCardinality(String),
    dst_country      LowCardinality(String),
    dst_asn          UInt32,
    dst_as_org       String,
    rule_uid         String,
    rule_name        String,
    orig_topic       LowCardinality(String),
    orig_partition   Int32,
    orig_offset      Int64,
    doc              String,
    kafka_partition  Int32 DEFAULT -1,
    kafka_offset     Int64 DEFAULT -1
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)                 -- v4.4: per day, so a day's data ages (moves, expires) as a unit
ORDER BY (ts, class_uid)
TTL toDateTime(ts) + INTERVAL 7 DAY TO VOLUME 'cold', toDateTime(ts) + INTERVAL 400 DAY
SETTINGS non_replicated_deduplication_window = 10000, storage_policy = 'hot_cold';
