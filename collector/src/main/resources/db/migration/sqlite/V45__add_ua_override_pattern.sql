-- ============================================================================
-- Anti-DoS Collector Schema (SQLite)
-- Version 45: Add override_pattern to dim_user_agent for version-agnostic overrides
-- ============================================================================

ALTER TABLE dim_user_agent ADD COLUMN override_pattern VARCHAR(512);
