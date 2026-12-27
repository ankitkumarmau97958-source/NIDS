-- v1.1: Kafka coordinates stored with each row = exactly-once sink. On (re)start the ingestor reads
-- max(kafka_offset) per partition and skips anything already stored, whatever the batch boundaries.
ALTER TABLE nids.alerts ADD COLUMN IF NOT EXISTS kafka_partition Int32 DEFAULT -1;
ALTER TABLE nids.alerts ADD COLUMN IF NOT EXISTS kafka_offset Int64 DEFAULT -1;
ALTER TABLE nids.zeek ADD COLUMN IF NOT EXISTS kafka_partition Int32 DEFAULT -1;
ALTER TABLE nids.zeek ADD COLUMN IF NOT EXISTS kafka_offset Int64 DEFAULT -1;
