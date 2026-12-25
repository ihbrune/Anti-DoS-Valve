# Release Notes – Version 2.4.0

Version 2.4.0 introduces **per-Valve dynamic mitigation enforcement toggles** (`mitigationCidrEnabled` and `mitigationUaEnabled`), **first-class High-Availability (HA) server group awareness** across health monitoring, notifications, Daily Reports, and MCP forensic tools, a **tiered Daily Operational Report fleet status model**, a **shared outbound HTTP proxy** for the Collector, and **enhanced notification management**.

---

## Highlights

### 🛡️ Per-Valve Dynamic Mitigation Enforcement Toggles *(Valve & Collector)*
Previously, any Valve with `dynamicMitigationEnabled="true"` enforced both synchronized CIDR subnet rules and dynamic User-Agent rules indiscriminately. Version 2.4.0 adds granular, per-Valve enforcement controls (Flyway migration **V47**):

- **`mitigationCidrEnabled` (Valve, default: `true`):**
  - Controls whether synchronized dynamic CIDR block rules are enforced on incoming requests. When `false`, CIDR rules are still accepted and stored during Collector synchronization, but not enforced in the request pipeline.
- **`mitigationUaEnabled` (Valve, default: `true`):**
  - Controls whether synchronized dynamic User-Agent block rules are enforced on incoming requests. When `false`, UA rules are still accepted and stored, but not enforced—ideal for **IdP / login servers**, allowing legitimate users to authenticate and obtain a bypass cookie without risking a chicken-and-egg lockout.
- **Collector Visibility & Guardrails:**
  - The Collector automatically discovers both flags (`V47__add_mitigation_cidr_ua_flags.sql`) and displays `CIDR OFF` / `UA OFF` status badges on `/mitigation` and `/server/{id}`.
  - The HTML configurator (`anti-dos-valve-config-helper.html`), `AntiDoSStatusRenderer`, and `docker/server.xml` have been updated accordingly.
  - The Daily Report's **Unprotected Blacklist Exposure Alert** now specifically checks for an active `dynamicMitigationEnabled` + `mitigationCidrEnabled` Valve.
- **Extended Valve Overview Telemetry (`ValveOverviewDto`):**
  - Exposes `activeAuthSessions` and `mitigationAllowedIPs` for improved operational visibility in the Collector.

---

### 🧩 High-Availability (HA) Server Groups *(Collector)*
Operators can now assign matching `group` names to redundant server pairs in `collector.endpoints[].group` (e.g., `public-web`, `idp`, `internal`). Ungrouped servers default to their own 1-node group:

- **Maintenance-Safe Outage Detection & UI Health Badges:**
  - Taking a single node offline for maintenance while its peer remains healthy triggers only `DEGRADED` (*Reduced redundancy*); `CRITICAL` (*Full group outage*) fires only when **all** nodes in a group are simultaneously unreachable for at least `min-group-outage-minutes`.
  - Group health status badges are now rendered across Fleet Overview, Poll Log, Stats Overview, Server Details, Notifications, and System views.
- **Notification Dispatcher Group Aggregation:**
  - Webhook notifications (`NotificationDispatcherService`) now aggregate server group status so alerts clearly distinguish single-node degradation from full group outages.
- **MCP & Forensic Tools Group Filtering:**
  - Added server group filtering support to `CollectorForensicTools` and `CollectorKnowledgeProvider`, letting AI agents scope investigations directly to logical HA groups.
- **Demo Mode Support:**
  - Demo endpoint configurations now include assigned groups out of the box.

---

### 📊 Tiered Daily Report Fleet Status & Enhanced Block-Rate Analytics *(Collector)*
- **Five-Level Fleet Status Classification:**
  - Daily Reports now assign one of five actionable levels—`CRITICAL`, `DEGRADED`, `ATTACK_MITIGATED`, `ELEVATED`, or `NORMAL`—with a concise one-line `Status Reason` summary.
- **Per-Group External Net Block Rate:**
  - Evaluates each group's deduplicated **external** net block rate independently (requiring ≥ 100 net incoming requests), excluding `INTERNAL_NETWORK` and `PRIVATE_NETWORK` blocks from status escalation so noisy internal scanners do not cause false `CRITICAL` days.
  - Executive Summaries now display `Blocked Requests` (total), `Blocked Requests (External)`, and `Blocked Requests (Internal / Private)` side by side.
- **Sustained Resource Pressure (Consecutive Streaks):**
  - Thread-pool and GC-overhead thresholds only escalate when sustained as a **consecutive streak** of at least `sustained-resource-minutes` across `server_resource_rollups`, ignoring isolated post-restart spikes.
- **Unprotected Blacklist Exposure Alert:**
  - Actionable Insights flag any server lacking an active `dynamicMitigationEnabled` + `mitigationCidrEnabled` Valve that receives significant traffic (≥ `unprotected-blacklist-min-requests`, default `500`/day) from ASNs listed in `mitigation.auto.blocked_asns`.
- **Detailed Dynamic Block Hit Breakdown:**
  - Differentiates actual daily blocks deflected on pure dynamic-mitigation Valves (`Dynamically Blocked Requests`, including older extended rules and optional `ua_mitigation_rollups` split) from cumulative lifetime hits on rules created today.
- **Refined Advisor Block-Rate Calculations:**
  - Improved block-rate calculations in `AdvisorService` to align with net external traffic accounting.
- **Configurable Thresholds (`collector.daily-report.*`):**
  - All block-rate, poll-error-rate, busy-threads, GC-overhead, `sustained-resource-minutes`, `min-group-outage-minutes`, and `unprotected-blacklist-min-requests` thresholds can be overridden via YAML or environment variables.

---

### 🌐 Shared Outbound HTTP Proxy *(Collector)*
- **Centralized `collector.proxy.*` Configuration (`OutboundHttpClientFactory`):**
  - Generalized the notification-only proxy into a shared outbound HTTP proxy used by **all** external Collector clients: Slack/JSON webhooks, crawler IP feed synchronization (`CrawlerSyncService`), and browser version API synchronization (`BrowserVersionSyncService`).
  - Internal Tomcat Valve polling (`collector.endpoints`) **always connects directly** and never routes through this proxy.
  - Supports Basic auth (`username`/`password`) and `non-proxy-hosts` wildcards. The legacy `collector.notification.proxy` block remains honored as a fallback when `collector.proxy` is disabled.

---

### 🔔 Notification Rules Management & Contextual Help *(Collector)*
- **Edit Support & Schedule Tracking:**
  - Operators can now edit existing notification rules directly in `/notifications` and inspect schedule tracking information.
- **Contextual Help Drawer:**
  - Added contextual help buttons and an inline documentation drawer to the `/notifications` view for faster configuration and troubleshooting.

---

### 🧹 Fixes & Maintenance
- Removed a duplicate malformed HTML snippet in the `mitigation-content` template.
- Improved test isolation for `deleteOlderThan` and cleaned up template whitespace.

---

## Configuration & Schema Reference

### New Valve Configuration Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `mitigationCidrEnabled` | `boolean` | `true` | Enforces synchronized dynamic CIDR block rules on incoming requests when `true`; stores without enforcing when `false`. |
| `mitigationUaEnabled` | `boolean` | `true` | Enforces synchronized dynamic User-Agent block rules on incoming requests when `true`; stores without enforcing when `false`. |

### New Collector Configuration Properties

| Property | Default | Description |
|---|---|---|
| `collector.endpoints[].group` | *(server ID)* | Optional HA/reporting group name shared by redundant nodes. |
| `collector.proxy.enabled` | `false` | Enables the shared outbound HTTP proxy for webhooks, crawler feeds, and browser version sync. |
| `collector.proxy.host` / `port` | *(empty)* / `8080` | Proxy hostname/IP and TCP port. |
| `collector.proxy.username` / `password` | *(empty)* | Optional proxy Basic authentication credentials. |
| `collector.proxy.non-proxy-hosts` | `localhost,127.0.0.1` | Comma-separated hostnames/wildcards bypassing the proxy. |
| `collector.daily-report.*` | *(see `SETUP_GUIDE.md`)* | Overrides for tiered status thresholds, `sustained-resource-minutes` (`15`), `min-group-outage-minutes` (`5`), and `unprotected-blacklist-min-requests` (`500`). |

### Database Schema Migrations
Flyway migration executes automatically on startup for both SQLite and PostgreSQL:
- `V47__add_mitigation_cidr_ua_flags.sql` – Adds `mitigation_cidr_enabled` and `mitigation_ua_enabled` columns (default `1` / `true`) to `monitored_valves`.

---

## Migration & Upgrading

### Upgrading the Valve
1. Replace `anti-dos-valve-2.3.0.jar` with `anti-dos-valve-2.4.0.jar` in `$CATALINA_BASE/lib/` (or `anti-dos-valve-2.4.0-tomcat9.jar` for Tomcat 9).
2. Existing `server.xml` configurations are fully backwards-compatible (both new flags default to `true`).
3. *Optional:* Set `mitigationUaEnabled="false"` on IdP/login Valves to prevent chicken-and-egg lockouts during dynamic User-Agent campaigns.

### Upgrading the Collector
1. Replace `anti-dos-collector-2.3.0.jar` with `anti-dos-collector-2.4.0.jar`.
2. Flyway migration **V47** runs automatically on startup.
3. *Optional:* Assign `collector.endpoints[].group` names to redundant server pairs for HA-aware Daily Reports, notifications, and MCP filtering.
4. *Optional:* Migrate existing `collector.notification.proxy` settings to the shared `collector.proxy` block so crawler and browser version sync also route through your corporate proxy.
