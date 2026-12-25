-- Add per-Valve dynamic mitigation enforcement toggles (CIDR vs. User-Agent)
ALTER TABLE monitored_valves ADD COLUMN IF NOT EXISTS mitigation_cidr_enabled BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE monitored_valves ADD COLUMN IF NOT EXISTS mitigation_ua_enabled BOOLEAN NOT NULL DEFAULT TRUE;
