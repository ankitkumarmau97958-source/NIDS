-- v0.8: stable per-alert identifier for the API (idempotent migration)
ALTER TABLE nids.alerts ADD COLUMN IF NOT EXISTS alert_id UUID DEFAULT generateUUIDv4() AFTER ts;
ALTER TABLE nids.alerts MATERIALIZE COLUMN alert_id;
