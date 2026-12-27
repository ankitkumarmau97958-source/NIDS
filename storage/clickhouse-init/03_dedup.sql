-- v1.1: idempotent inserts from the Kafka ingestor. A replayed batch (same insert_deduplication_token,
-- derived from topic/partition/offset range) is dropped instead of duplicated.
ALTER TABLE nids.alerts MODIFY SETTING non_replicated_deduplication_window = 10000;
ALTER TABLE nids.zeek MODIFY SETTING non_replicated_deduplication_window = 10000;
