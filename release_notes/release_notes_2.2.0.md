# Release Notes – Version 2.2.0

Version 2.2.0 represents a landmark release for the Anti-DoS-Valve ecosystem, introducing a native, enterprise-grade **Model Context Protocol (MCP) Forensic Interface (`/mcp`)** that turns the Collector into a first-class investigative environment for AI coding agents and autonomous SOC toolchains. In addition to AI-driven incident analysis, Version 2.2.0 delivers **Tomcat Container Object Graph Resource Sampling**, **5-Minute Server Load & Resource Correlation Rollups**, **Empty & Missing User-Agent Defense Guardrails**, **Global Counter Scope Pipeline Synchronization**, **User-Agent Mitigation Analytics in Daily Reports**, and comprehensive **Security Hardening** across HTTP headers, SQL sandboxing, and telemetry rendering.

---

## Highlights

### 🤖 Model Context Protocol (MCP) Forensic Interface & AI Tool Suite *(Collector)*
Version 2.2.0 embeds a native, zero-dependency **Model Context Protocol (MCP)** Streamable HTTP server directly into the Collector at `/mcp`. AI assistants (such as Google Antigravity, Claude Code, Cursor, and custom LLM forensic pipelines) can now inspect live fleet telemetry, execute expert diagnostic rules, analyze network baselines, and query historical SQLite or PostgreSQL forensic snapshots without requiring manual CLI queries or brittle screen-scraping:

- **State-of-the-Art Protocol Compliance (`2026-07-28` Core):**
  - Implements the latest **`2026-07-28`** MCP specification supporting stateless JSON-RPC 2.0 streaming envelopes, endpoint discovery (`server/discover`), CORS preflight negotiation, protocol version negotiation via `MCP-Protocol-Version`, and structured payload validation (`structuredContent`, `ttlMs`, `cacheScope`).
  - Maintains full backwards compatibility with legacy session-based revisions (`2025-11-25`, `2025-06-18`, `2025-03-26`, and `2024-11-05`), dynamically issuing and managing session identifiers (`Mcp-Session-Id`) when requested by older clients.
- **12 Curated High-Level Forensic Tools (`tools/list`, `tools/call`):**
  Rather than requiring LLMs to construct fragile SQL queries from scratch, the Collector provides a rich suite of purpose-built, schema-aware forensic tools:
  1. `get_collector_overview`: Discovers Collector mode, database dialect, snapshot timestamp horizon (auto-anchoring historical snapshot queries), fleet heartbeat summary, and active mitigation counts.
  2. `run_advisor_diagnostics`: Evaluates telemetry against 8 expert security rules to detect false positives, crawler collateral damage, internal RFC 1918 blocks, NAT vs. scraper spikes, and stealth carpet attacks.
  3. `diagnose_block`: Performs an interactive 6-stage block diagnosis for any IPv4/IPv6 address, CIDR range, User-Agent, or URL path, explaining exactly which regex, dynamic rule, sliding-window slot, or subnet rollup caused a block or bypass.
  4. `compare_traffic_windows`: Compares a recent incident window (e.g. 1 hour) against an immediately preceding baseline (e.g. 24 hours), calculating normalized hourly deltas (`req/h`, `blocked/h`) and highlighting emerging ASNs, subnets, and targeted endpoints.
  5. `query_subnet_rollups`: Queries aggregated `/24` and `/64` hourly rollups with request, block, authenticated session, and returning visitor metrics, filterable by ASN, client classification (`RESIDENTIAL`, `DATACENTER`, `MOBILE`, `VPN_TOR`), and search terms.
  6. `query_subnet_profiles`: Identifies subnets surging above their 30-day baseline or breaking out of long-term dormancy.
  7. `analyze_endpoints`: Pinpoints top targeted application routes and mutating actions (`POST`, `PUT`, `DELETE`), with full drilldown into top originating subnets and User-Agents hitting a specific URL.
  8. `analyze_user_agents`: Evaluates User-Agent signatures for browser family, version lag, forged build triples, and distributed botnet wave dispersion.
  9. `query_server_resources`: Correlates JVM CPU load, heap floor/peak, Tomcat connector worker threads, GC pause overhead, and poll latency with incoming request volume and attack spikes.
  10. `list_network_notes_and_reports`: Searches operator annotations, historical analyst verdicts, and daily operational report summaries.
  11. `preflight_mitigation_check`: Performs a safe, read-only dry-run evaluation before deploying candidate CIDR or User-Agent mitigations, testing against authenticated user history, verified search crawlers, and private networks.
  12. `get_forensic_reference`: Dynamically serves database schema definitions, runtime environment metadata, runbook table of contents and chapters, and generates exact copyable integer/hex IP and timestamp SQL `WHERE` clauses for any CIDR range.
- **Automatic Historical Snapshot Time-Anchoring:**
  When an AI agent investigates an offline database snapshot (`antidos-collector.db`) whose latest event is older than 2 hours, all time-windowed MCP tools automatically anchor their lookback window to the snapshot's timestamp horizon rather than wall-clock `now`. Agents never receive empty result sets due to expired time ranges.
- **Dual Tool Profiles (`collector.mcp.tool-profile`):**
  - `full` (default): Advertises the full suite of 12 curated tools and detailed input schemas.
  - `compact`: Advertises an optimized subset of 7 high-impact tools with concise descriptions, specifically tuned for local LLMs with small context windows.
- **Knowledge Resources & Runbook Templates (`resources/*`):**
  - `antidos://runtime/environment`: Operational runtime state, SQL dialect, horizon timestamps, and retention policies.
  - `antidos://schema/catalog`: Complete relational schema reference, column semantics, and live table row counts.
  - `antidos://docs/forensics/full`, `.../toc`, and `.../{section}`: Dynamically slices raw Markdown sections from `DB_FORENSICS_GUIDE.md` for zero-overhead in-context reference.
  - `antidos://knowledge/annotations`: Persisted operator ASN/subnet threat intelligence.
- **Guided AI Investigation Prompts (`prompts/*`):**
  Pre-packaged prompt templates for common operational incident workflows: `overview_triage`, `investigate_false_positives`, `hunt_stealth_botnets`, and `diagnose_client_issue`.
- **Guarded Read-Only SQL Sandbox (`execute_forensic_sql`):**
  For open-ended investigation, the Collector includes a hardened SQL execution tool:
  - **Syntax Validation:** Enforces single `SELECT`, `WITH`, or `EXPLAIN SELECT` statements via an AST/token parser; strictly forbids semicolon chaining, dollar-quoting, bracketed identifiers, and mutating DDL/DML keywords (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `ATTACH`, `PRAGMA`, etc.).
  - **Recursion & Info-Disclosure Guards:** Forbids `WITH RECURSIVE` to eliminate unbounded CPU loops. Blocks SQLite `pragma_*` table-valued functions to prevent database file path disclosure, and blocks PostgreSQL server configuration catalogs (`pg_settings`, `pg_shadow`, `pg_authid`, `current_setting`).
  - **Internal Table Restrictions:** Explicitly forbids querying `system_settings` (preventing token and webhook secret leakage) and `flyway_schema_history`.
  - **Active Watchdog Cancellation:** Statement execution is guarded by a dedicated watchdog virtual thread that invokes `Statement.cancel()` if the query exceeds `collector.mcp.sql-query-timeout-seconds` (default: 10s).
  - **Result Budgets:** Automatically applies hard row limits (`collector.mcp.sql-max-rows`, default: 200), cell truncation (`collector.mcp.sql-max-cell-chars`, default: 500 chars), and byte budgets (`collector.mcp.sql-max-result-bytes`, default: 1 MB).
  - **Role-Based Restrictions (`collector.mcp.sql-allowed-roles`):** Administrators can selectively restrict `execute_forensic_sql` to specific token roles (e.g. `[ADMIN, OPERATOR]`), hiding the tool entirely from restricted agents.
- **Isolated Database Connection Pool (`collector.mcp.datasource.*`):**
  MCP SQL queries execute through a dedicated, isolated HikariCP pool (`SQLite OPEN_READONLY` or PostgreSQL `READ ONLY` transaction) with a small connection footprint (default: 2 connections). Expensive ad-hoc AI queries cannot starve operational pollers or dashboard ingestion threads.
- **Live System Telemetry Card & Structured Audit Logging:**
  - The System Dashboard (`/system`) features a dedicated live **MCP & AI Forensics** telemetry card displaying active client identities, call counts, average/max latency, byte transfer volumes, SQL fallback rates, and the last 50 RPC invocations with real-time 5-second HTMX polling.
  - Emits single-line structured audit logs via the `MCP_AUDIT` logger detailing actor, client name, tool method, execution duration, and response status.

---

### 📈 Server Load & Host Resource Correlation Telemetry *(Valve & Collector)*
Version 2.2.0 bridges edge security with infrastructure capacity planning by correlating application request rates directly with host and JVM resource consumption:

- **Container Object Graph Connector Sampler (`AntiDoSSystemSampler` in Valve):**
  - Replaces JMX MBeanServer queries with direct, lock-free traversal of Tomcat's in-memory container hierarchy:
    $$\text{StandardService} \longrightarrow \text{Connectors} \longrightarrow \text{ProtocolHandlers} \longrightarrow \text{Executors / ThreadPools}$$
  - Accurately captures `tomcatBusyThreads` and `tomcatMaxThreads` with zero heap allocation and zero JMX reflection overhead, eliminating security manager and permission issues in locked-down production environments.
- **5-Minute Server Resource Rollups (`ServerResourceService`, Flyway V44):**
  - Persists rolling 5-minute statistical summaries in `server_resource_rollups` across all monitored nodes:
    - **CPU:** Process CPU %, System CPU %, System Load Average (min, max, average).
    - **JVM Memory:** Heap used MB, Heap max MB, Heap utilization % (min, max, average).
    - **Garbage Collection:** Incremental GC pause duration (`gc_time_delta_ms`) and invocation counts (`gc_count_delta`).
    - **Tomcat Threads:** Busy worker threads vs. configured pool ceiling.
    - **Telemetry Health:** Collector poll latency and network response time.
- **Capacity & Incident Correlation:**
  - Correlates attack traffic and rate-limiting enforcement directly against thread pool saturation and GC pressure, proving whether a DoS event degraded backend service performance.

---

### 🚫 Empty & Missing User-Agent Blocking Guardrail *(Valve & Collector)*
Primitive automated attack tools, vulnerability scanners, and high-rate scrapers frequently emit requests completely devoid of a `User-Agent` header or with an empty string:

- **Valve Zero-Allocation Matching:**
  - `AntiDoSDynamicBlockRegistry` maps missing (`null`) or empty (`""`) User-Agent strings to hash `0`, represented symbolically as `<EMPTY>`.
  - Enables immediate, zero-allocation blocking of empty User-Agent headers before request routing occurs, preserving normal bypass rules for authenticated sessions or returning visitors.
- **Collector Integration & Preflight Checks:**
  - Operators can deploy fleet-wide `<EMPTY>` User-Agent blocks directly from the Mitigation Cockpit.
  - The `preflight_mitigation_check` tool and Block Diagnosis engine evaluate `<EMPTY>` rules, calculating historical impact and verifying that legitimate traffic remains unaffected.

---

### 🌐 Global Counter Scope & Multi-Valve Synchronization *(Valve & Collector)*
For complex Tomcat deployments hosting multiple cascaded Valves or virtual hosts within the same container:

- **`counterScope` Parameter (`CLIENT` vs. `GLOBAL`, Flyway V43):**
  - `CLIENT` (default): Maintains independent rate-limiting counters per Valve pipeline.
  - `GLOBAL`: Synchronizes counter states across multiple Valve instances, ensuring that aggregate client request rates across different application contexts or host pipelines contribute to a unified rate-limiting ceiling.
- **Collector Awareness:**
  - The Collector poller auto-discovers each Valve's configured `counterScope`, storing it in `monitored_valves` and reflecting it across Fleet Overview, Server Details, and OpenAPI specifications.

---

### 📊 User-Agent Mitigation Analytics & Daily Reports *(Collector)*
- **User-Agent Mitigation Rollups (`ua_mitigation_rollups`, Flyway V42):**
  - Aggregates hourly request and block counts attributable to dynamic User-Agent rules, tracking rule effectiveness and attack decay over time.
- **Deterrence State Lifecycle:**
  - Tracks rule maturity through automated deterrence states (`OBSERVING`, `ACTIVE`, `DECAYING`) in `mitigation_ua_rules`.
- **Daily Operational Report Integration:**
  - The Daily Report generator (`DailyReportService`) now includes a dedicated **User-Agent Mitigations** section summarizing active UA signatures, blocked volume, and operator modifications alongside traditional CIDR subnet actions.

---

### 🔒 Enterprise Security Hardening *(Collector & Valve)*
- **Browser Security Headers Filter (`SecurityHeadersFilter`):**
  - Enforces strict security headers across all Collector web endpoints:
    - `Content-Security-Policy`: Restricts scripts, styles, fonts, and images while securing HTMX and dashboard theme operations.
    - `X-Frame-Options: DENY`: Prevents UI redressing and clickjacking.
    - `X-Content-Type-Options: nosniff`: Prevents MIME-type confusion attacks.
    - `Referrer-Policy: strict-origin-when-cross-origin`: Restricts referrer leakage.
    - `Permissions-Policy: camera=(), microphone=(), geolocation=()`: Disables unused browser hardware capabilities.
- **Strict Markdown Sanitization:**
  - Upgraded Markdown rendering for operator notes, incident annotations, and daily reports to strictly escape raw HTML (except safe `<br>`) and enforce URI protocol whitelisting (`http:`, `https:`, `mailto:`), preventing stored XSS from malicious User-Agent or URL payloads.
- **Untrusted Telemetry Protection:**
  - All sampled URIs and User-Agent headers ingested from internet clients are normalized to printable ASCII with length caps and treated strictly as untrusted forensic evidence.

---

## Configuration & Schema Reference

### New Valve Configuration Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `counterScope` | `String` | `CLIENT` | Scope of rate-limiting counters: `CLIENT` (pipeline-isolated) or `GLOBAL` (synchronized across cascaded valve pipelines). |

### New Collector Configuration Parameters (`collector.mcp.*`)

| Property | Default | Description |
|---|---|---|
| `collector.mcp.enabled` | `true` | Enables the `/mcp` Streamable HTTP endpoint. |
| `collector.mcp.tool-profile` | `full` | Tool advertisement profile: `full` (all 12 tools) or `compact` (7 tools for local LLMs). |
| `collector.mcp.audit-log-enabled` | `true` | Structured audit logging via `MCP_AUDIT` logger. |
| `collector.mcp.sql-tool-enabled` | `true` | Enables the guarded `execute_forensic_sql` tool. |
| `collector.mcp.sql-allowed-roles` | *(all)* | Token roles permitted to use free-form SQL (e.g. `[ADMIN, OPERATOR]`). |
| `collector.mcp.sql-query-timeout-seconds` | `10` | Hard query timeout enforced by statement timeout and cancellation watchdog. |
| `collector.mcp.sql-max-rows` | `200` | Maximum rows returned per query (`1..1000`). |
| `collector.mcp.sql-max-result-bytes` | `1048576` | Hard result payload byte limit (1 MB). |
| `collector.mcp.datasource.isolated-pool-enabled` | `true` | Uses a dedicated read-only HikariCP connection pool for MCP SQL queries. |
| `collector.mcp.datasource.max-pool-size` | `2` | Maximum connections for the isolated MCP pool. |

---

## Migration & Upgrading

### Upgrading the Valve
1. Replace `anti-dos-valve-2.1.0.jar` with `anti-dos-valve-2.2.0.jar` in `$CATALINA_BASE/lib/` (or `anti-dos-valve-2.2.0-tomcat9.jar` for Tomcat 9).
2. Existing `server.xml` configurations are fully compatible.
3. *Optional:* Set `counterScope="GLOBAL"` if sharing counter state across cascaded valve pipelines is desired.

### Upgrading the Collector
1. Replace `anti-dos-collector-2.1.0.jar` with `anti-dos-collector-2.2.0.jar`.
2. Flyway database migrations execute automatically on startup for both SQLite and PostgreSQL:
   - `V42__add_ua_mitigation_rollups_and_deterrence.sql`
   - `V43__add_counter_scope_to_monitored_valves.sql`
   - `V44__create_server_resource_rollups.sql`
3. *Optional MCP Setup:*
   - For local offline snapshot analysis (`VIEWER` mode), launch with `java -jar anti-dos-collector-2.2.0.jar viewer /path/to/snapshot.db`. The `/mcp` endpoint is accessible on `http://localhost:8090/mcp` without credentials via loopback.
   - For multi-user or production deployments, configure `Authorization: Bearer <token>` credentials under `collector.security.tokens` and optionally restrict SQL access with `collector.mcp.sql-allowed-roles`.
