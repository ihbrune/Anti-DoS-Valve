-- ============================================================================
-- Anti-DoS Collector Schema (SQLite)
-- Version 46: Multi-target webhook notification rules, state & delivery log
-- ============================================================================

CREATE TABLE IF NOT EXISTS notification_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name VARCHAR(128) NOT NULL UNIQUE,
    webhook_url TEXT NOT NULL,
    format VARCHAR(32) NOT NULL DEFAULT 'SLACK',
    enabled INTEGER NOT NULL DEFAULT 1,
    description TEXT,
    created_by VARCHAR(128),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS notification_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL,
    name VARCHAR(128) NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    event_types TEXT NOT NULL,
    server_filter_mode VARCHAR(16) NOT NULL DEFAULT 'ALL',
    servers TEXT,
    delivery_mode VARCHAR(16) NOT NULL DEFAULT 'IMMEDIATE',
    cooldown_minutes INTEGER NOT NULL DEFAULT 15,
    digest_interval_minutes INTEGER NOT NULL DEFAULT 60,
    heartbeat_interval_minutes INTEGER NOT NULL DEFAULT 0,
    down_failure_threshold INTEGER NOT NULL DEFAULT 3,
    down_realert_minutes INTEGER NOT NULL DEFAULT 60,
    quiet_hours_start VARCHAR(8),
    quiet_hours_end VARCHAR(8),
    muted_until TIMESTAMP,
    created_by VARCHAR(128),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (target_id) REFERENCES notification_targets (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_notification_rules_target ON notification_rules (target_id);
CREATE INDEX IF NOT EXISTS idx_notification_rules_enabled ON notification_rules (enabled);

CREATE TABLE IF NOT EXISTS notification_state (
    state_key VARCHAR(255) PRIMARY KEY,
    rule_id INTEGER,
    last_sent_at TIMESTAMP,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    is_down INTEGER NOT NULL DEFAULT 0,
    down_alerted_at TIMESTAMP,
    pending_payload TEXT,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_notification_state_rule ON notification_state (rule_id);

CREATE TABLE IF NOT EXISTS notification_delivery_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER,
    rule_id INTEGER,
    event_type VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL,
    http_status INTEGER,
    target_label VARCHAR(255),
    summary TEXT,
    error_message TEXT,
    requested_by VARCHAR(128),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    processed_at TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_notification_delivery_log_created ON notification_delivery_log (created_at);
CREATE INDEX IF NOT EXISTS idx_notification_delivery_log_status ON notification_delivery_log (status);
