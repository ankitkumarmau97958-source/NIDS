-- v1.3: the alerts table is fed by two topics (sensor.eve and detections), so the exactly-once watermark
-- is tracked per (topic, partition). Existing rows keep their only possible source topic.
ALTER TABLE nids.alerts ADD COLUMN IF NOT EXISTS kafka_topic LowCardinality(String) DEFAULT 'sensor.eve';
ALTER TABLE nids.zeek ADD COLUMN IF NOT EXISTS kafka_topic LowCardinality(String) DEFAULT 'sensor.zeek';
ALTER TABLE nids.events ADD COLUMN IF NOT EXISTS kafka_topic LowCardinality(String) DEFAULT 'events.enriched';
