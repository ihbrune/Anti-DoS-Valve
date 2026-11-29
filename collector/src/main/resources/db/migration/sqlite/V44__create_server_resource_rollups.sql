-- ============================================================================
-- Anti-DoS Collector Schema (SQLite)
-- Version 44: Create server_resource_rollups table for host/JVM resource time-series
-- ============================================================================

CREATE TABLE IF NOT EXISTS server_resource_rollups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bucket_start TIMESTAMP NOT NULL,
    bucket_minutes INTEGER NOT NULL DEFAULT 5,
    server_id VARCHAR(64) NOT NULL,
    sample_count INTEGER NOT NULL DEFAULT 0,
    cpu_samples INTEGER NOT NULL DEFAULT 0,
    min_process_cpu_pct REAL,
    sum_process_cpu_pct REAL NOT NULL DEFAULT 0.0,
    max_process_cpu_pct REAL,
    sys_cpu_samples INTEGER NOT NULL DEFAULT 0,
    min_system_cpu_pct REAL,
    sum_system_cpu_pct REAL NOT NULL DEFAULT 0.0,
    max_system_cpu_pct REAL,
    load_samples INTEGER NOT NULL DEFAULT 0,
    min_system_load_avg REAL,
    sum_system_load_avg REAL NOT NULL DEFAULT 0.0,
    max_system_load_avg REAL,
    heap_samples INTEGER NOT NULL DEFAULT 0,
    min_heap_used_pct REAL,
    sum_heap_used_pct REAL NOT NULL DEFAULT 0.0,
    max_heap_used_pct REAL,
    min_heap_used_bytes BIGINT,
    max_heap_used_bytes BIGINT,
    last_heap_max_bytes BIGINT,
    thread_samples INTEGER NOT NULL DEFAULT 0,
    min_busy_threads INTEGER,
    sum_busy_threads BIGINT NOT NULL DEFAULT 0,
    max_busy_threads INTEGER,
    last_max_threads INTEGER,
    gc_count_delta BIGINT NOT NULL DEFAULT 0,
    gc_time_delta_ms BIGINT NOT NULL DEFAULT 0,
    gc_elapsed_ms BIGINT NOT NULL DEFAULT 0,
    latency_samples INTEGER NOT NULL DEFAULT 0,
    min_response_time_ms BIGINT,
    sum_response_time_ms BIGINT NOT NULL DEFAULT 0,
    max_response_time_ms BIGINT,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_server_resource_rollup UNIQUE (bucket_start, server_id)
);

CREATE INDEX IF NOT EXISTS idx_server_resource_rollups_bucket ON server_resource_rollups (bucket_start);
CREATE INDEX IF NOT EXISTS idx_server_resource_rollups_server_bucket ON server_resource_rollups (server_id, bucket_start);
