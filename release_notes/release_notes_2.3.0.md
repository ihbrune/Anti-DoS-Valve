# Release Notes – Version 2.3.0

Version 2.3.0 builds directly on real-world operational experience defending against a **highly distributed, multi-wave application-layer attack**. During the peak hour, traffic surged from a baseline of fewer than **2,000 requests/hour** to roughly **50,000 requests/hour**, spread across nearly **5,000 distinct network ranges**. A single wave originated from **500+ subnets across ~130 network operators worldwide**, peaking at **90+ requests/second**, with browser-like requests crafted so that individual sources stayed below standard per-client thresholds. After tuning thresholds and mitigation rules, a follow-up wave of **44,000+ requests within 15 minutes** was largely rejected immediately with normal millisecond response times and minimal server load.

Drawing from those high-load lessons, this release significantly strengthens the Collector's autonomous mitigation engine, introduces a **multi-target webhook notification & alerting subsystem**, adds a first-class **SQLite-to-PostgreSQL migration CLI**, eliminates double-counting across cascaded Valve pipelines with **pipeline-aware traffic accounting**, ships a self-contained **Interactive 3D Architecture Explorer**, and brings deeper visibility into **global counter-scope headroom**, **version-agnostic User-Agent overrides**, and **enhanced MCP forensic tooling**.

---

## Highlights

### 🔔 Multi-Target Webhook Notification & Alerting System *(Collector)*
Version 2.3.0 replaces basic single-webhook alerting with a full **multi-target notification platform** managed via the new `/notifications` dashboard (Flyway migration **V46**):

- **Multiple Independent Targets & Event Routing:**
  - Configure any number of webhook destinations (e.g., Slack, generic JSON webhooks) with per-target event subscriptions across 10 event types: `AUTO_BLOCK`, `AUTO_DRY_RUN`, `CIRCUIT_BREAKER`, `EMERGENCY_FLUSH`, `SERVER_DOWN`, `SERVER_RECOVERED`, `TRAFFIC_SURGE`, `DAILY_REPORT_READY`, `HEARTBEAT`, and `TEST`.
  - Includes a dedicated **SlackPayloadFormatter** for rich, structured Block Kit alerts alongside generic JSON payloads.
- **Anti-Fatigue & Operational Controls:**
  - Built-in cooldown periods, quiet-hours scheduling (automatically bypassed by critical events such as `SERVER_DOWN`, `EMERGENCY_FLUSH`, `CIRCUIT_BREAKER`, and `TEST`), and delivery audit history.
- **Heartbeat & Health Monitoring:**
  - Periodic concise status summaries (`HEARTBEAT`) for selected servers and Valves, plus consecutive-failure tracking for `SERVER_DOWN` / `SERVER_RECOVERED` alerts.
- **Reduced Browser Noise:**
  - Retired transient client-side toast popups in favor of reliable, auditable webhook alerts.

---

### 🛡️ Hardened Autonomous Mitigation Engine *(Collector)*
Several major defensive upgrades were added to `AutoMitigationService` and `MitigationService` based on sustained high-load scraping and subnet-rotation patterns:

- **Blacklisted ASNs (`blockedAsns` / `collector.mitigation.auto.blocked-asns`):**
  - Operators can list persistent scraper or hosting ASNs (e.g., `64512,64513`) to immediately auto-block all known and newly observed unauthenticated subnets across the past 30 days, bypassing `carpetMinRequests` and `carpetMinSubnets` using the strictest configured Valve `mitigationMaxTtlSeconds`.
  - All core safety invariants remain strictly enforced: `protectedAsns` always takes precedence over `blockedAsns`, subnets with `authenticated_requests > 0` are excluded, supernetting guardrails apply, and rule counts never exceed `min(maxActiveRules, mitigationMaxActiveBlocks)`.
- **Repeat-Offender Exponential TTL Backoff:**
  - If the same CIDR subnet is re-blocked by `AUTO_CARPET` within 24 hours of expiration or revocation (persisted across restarts via `mitigation_rules` history), its initial TTL escalates exponentially (`1×`, `2×`, `4×`, `8×`, … of `defaultTtlMinutes`), strictly capped at the lowest `mitigationMaxTtlSeconds` across active mitigation-capable Valves.
- **Guardrail-Aware Supernetting (`mitigationMinPrefixV4`):**
  - When a single `AUTO_CARPET` wave triggers at least `6` IPv4 `/24` subnets sharing the same supernet (with returning-visitor ratio `≤ 5.0%`), the engine consolidates them into a broader CIDR rule bounded by `max(16, strictest mitigationMinPrefixV4)`.
  - Before consolidating, the engine inspects the past 24 hours of `client_subnet_rollups` across the entire candidate supernet and retains targeted `/24` rules if *any* subnet inside it carries authenticated traffic (`authenticated_requests > 0`) or belongs to a protected ASN (`protectedAsns`).
- **2× Spread Fast-Track for Autonomous User-Agent Defense:**
  - Pillar 1 autonomous UA mitigation now accelerates blocking when abusive User-Agent spread reaches double the configured threshold.
- **Accurate Deterrence Tracking Across Retention Purges:**
  - Deterrence hit counters now accumulate accurately across `client_events` retention purges with improved thread safety.
- **Mitigation Preflight & Guardrail Transparency:**
  - Added `referenceTime` support to mitigation preflight checks (enabling accurate evaluation on offline snapshots) and surfaced dynamic mitigation guardrails directly in the Server Details and Mitigation UI.

---

### 🐘 SQLite-to-PostgreSQL Migration CLI *(Collector)*
To support operators scaling from zero-ops single-file SQLite deployments to production PostgreSQL databases under heavy ingestion load, Version 2.3.0 adds a built-in migration command (`SqliteToPostgresMigrator`):

- **One-Command Transfer (`migrate-db`):**
  ```bash
  java -jar anti-dos-collector-2.3.0.jar migrate-db \
    --source=/path/to/antidos-collector.db \
    --target-url=jdbc:postgresql://db-host:5432/antidos \
    --target-user=antidos --target-password=...
  ```
- **Progress Reporting & Integrity:**
  - Streams progress updates via a dedicated migration progress listener and includes a native access manifest to reliably migrate historical telemetry, rollups, annotations, and mitigation rules.

---

### 📊 Pipeline-Aware Traffic Accounting & Global Valve Headroom *(Collector)*
- **Deduplicated "Net Incoming" Request Counting (`PipelineTrafficAccounting`):**
  - Automatically classifies each active Valve in a server's pipeline as `PRE_BLOCK`, `NET_ENTRY`, or `DOWNSTREAM` so cascaded Valves no longer multiply request totals in dashboards and Daily Reports.
  - Fleet rate calculations in `DailyReportService` now use net incoming requests as the denominator when available.
- **Global Valve Headroom Tab (`/events?tab=global`):**
  - Appears automatically whenever at least one active Valve uses `counterScope = GLOBAL`.
  - Reads directly from `slot_snapshots` to display the 24h peak, the highest peak across all currently retained history (capped at 7 days, with the exact retained span shown), and blocked slot counts—even when `activeSampleThreshold = 0`.
  - Features a peak-preserving Chart.js utilization curve (`MAX(total_requests)` per auto-sized bucket) with a dashed slot-limit reference line and red markers highlighting buckets that contain blocked slots (`SlotSnapshotRepository.queryGlobalValveCoverage()` / `queryPeakHistorySeries()`).
- **Valve-Dimension Traffic Timeline Grouping:**
  - Traffic timelines can now be grouped by Valve dimension for clearer comparison across multi-layer protection pipelines.

---

### 🧠 User-Agent Intelligence & Version-Agnostic Override Patterns *(Collector)*
- **Version-Agnostic UA Override Inheritance (Flyway V45):**
  - Added `UserAgentPatternUtil` to normalize version tokens in User-Agent strings into `*`-wildcard patterns (e.g., replacing dotted versions and `/number` suffixes) so manual operator overrides remain effective across minor/patch client updates.
  - Persisted via `V45__add_ua_override_pattern.sql` and exposed in the User-Agent Drilldown modal.
- **Malformed User-Agent Detection & Client-Type Filtering:**
  - Enhanced analytics services with client-type filtering and malformed User-Agent detection.
- **Browser Version Baseline Drift Buffer:**
  - Added a configurable drift buffer for browser version assessments and refreshed baseline version data (including Safari).

---

### 🤖 MCP & Forensic Analytics Enhancements *(Collector)*
- **Offset Pagination for MCP Knowledge Resources:**
  - Large MCP resources (such as the full forensics runbook) now support offset pagination and compute dynamic size hints to avoid blowing up agent context windows.
- **Per-Client Response Character Limits:**
  - Added configurable per-client MCP response character limit overrides (`McpRequestContext`) for tuning output budgets across different AI clients.
- **Server Node Summary Aggregation & Time-Zone Awareness:**
  - Added `ServerResourceNodeSummary` aggregation for multi-node resource correlation, and included server time zone and UTC offset metadata in dataset horizon responses and reports.
- **Anchor-Bounded Advisor Queries:**
  - Advisor evaluation queries now respect snapshot anchor time bounds and prioritize active resource-pressure findings.

---

### 🧊 Interactive 3D Architecture Explorer & Traffic Simulator *(Standalone Tool)*
Version 2.3.0 introduces `anti-dos-3d-explorer.html`, a completely self-contained, zero-dependency browser visualization (open directly in any browser—no server or external CDN required):
- **Two Interactive Visualization Modes:**
  - **Single Server & Valve:** Visualizes live sliding time-slots, per-IP/subnet counter mechanics, and request blocking directly inside Apache Tomcat.
  - **Fleet & Collector:** Demonstrates multi-server Tomcat topologies streaming telemetry to the Collector and pushing dynamic mitigation rules back down to the edge.
- **Built-In Traffic Scenarios & Controls:**
  - Switch between `Normal`, `Bot Flood`, and `Burst Spike` traffic scenarios, pause/resume the simulation, reset the camera view, adjust parameters from the controls drawer, and trigger dynamic mitigation rule pushes live.
- **Four Visual Themes:** Supports `light`, `dark`, `cyber`, and `blueprint` themes with persistent `localStorage` preference.

---

### ⚙️ Build & Maintenance
- **Reproducible Collector Builds:** Added `project.build.outputTimestamp` property to `collector/pom.xml`.
- **Analytics Query Reliability:** Simplified boolean predicates in analytics SQL queries and improved rollup fallback logic.

---

## Configuration & Schema Reference

### New Collector Configuration Properties

| Property | Default | Description |
|---|---|---|
| `collector.mitigation.auto.blocked-asns` | `""` | Comma-separated blacklisted ASNs whose known unauthenticated subnets are always auto-blocked (e.g. `"64512,64513"`). `protectedAsns` always takes precedence. |
| `collector.notifications.*` | *(see example config)* | Multi-target webhook configuration, cooldowns, quiet hours, and heartbeat scheduling. |

### Database Schema Migrations
Flyway migrations execute automatically on startup for both SQLite and PostgreSQL:
- `V45__add_ua_override_pattern.sql` – Stores version-agnostic wildcard override patterns for User-Agent intelligence memory.
- `V46__create_notification_webhooks.sql` – Creates tables for multi-target webhook destinations, event subscriptions, and delivery logs.

---

## Migration & Upgrading

### Upgrading the Valve
1. Replace `anti-dos-valve-2.2.0.jar` with `anti-dos-valve-2.3.0.jar` in `$CATALINA_BASE/lib/` (or `anti-dos-valve-2.3.0-tomcat9.jar` for Tomcat 9).
2. Existing `server.xml` configurations remain fully compatible.

### Upgrading the Collector
1. Replace `anti-dos-collector-2.2.0.jar` with `anti-dos-collector-2.3.0.jar`.
2. Flyway migrations **V45** and **V46** run automatically on startup.
3. *Optional:* Migrate an existing SQLite database to PostgreSQL using the new `migrate-db` CLI command documented in `collector/SETUP_GUIDE.md`.
4. *Optional:* Configure multi-target webhooks and event routing in the new `/notifications` dashboard.
