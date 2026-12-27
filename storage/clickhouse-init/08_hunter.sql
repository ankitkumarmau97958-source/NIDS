-- v3.2: read-only hunting user. Hunts (POST /api/v1/hunt) run as this user: SELECT on nids.* only, no setting
-- changes (readonly = 1), bounded time, rows and memory. Change the password for any non-lab use
-- (NIDS_CH_HUNTER_PASSWORD in the API must match).
CREATE SETTINGS PROFILE IF NOT EXISTS hunter_profile SETTINGS
    readonly = 1, max_execution_time = 20, max_result_rows = 10000, result_overflow_mode = 'break',
    max_rows_to_read = 500000000, max_memory_usage = 2000000000;
CREATE USER IF NOT EXISTS hunter IDENTIFIED WITH sha256_password BY 'hunter-lab-only' SETTINGS PROFILE 'hunter_profile';
GRANT SELECT ON nids.* TO hunter;
