-- v2.4: analyst labels (topic `labels`). One row per (alert, revision); FINAL / argMax(revision) gives each
-- alert's current verdict. ReplacingMergeTree also collapses a label re-published after a relay crash.
CREATE TABLE IF NOT EXISTS nids.labels
(
    label_uid        UUID,
    revision         UInt32,
    alert_id         UUID,
    finding_uid      String,
    sid              UInt32,
    signature        String,
    sensor_id        LowCardinality(String),
    src_ip           String,
    dest_ip          String,
    alert_time       DateTime64(3, 'UTC'),
    verdict          LowCardinality(String),
    label            UInt8,
    analyst          String,
    note             String,
    labelled_at      DateTime64(3, 'UTC'),
    model            LowCardinality(String),
    input            Array(Float64),
    ingest_ts        DateTime64(3, 'UTC') DEFAULT now64(3),
    kafka_topic      LowCardinality(String) DEFAULT '',
    kafka_partition  Int32 DEFAULT -1,
    kafka_offset     Int64 DEFAULT -1
)
ENGINE = ReplacingMergeTree
ORDER BY (alert_id, revision)
SETTINGS non_replicated_deduplication_window = 10000;
