# Anti-DoS-Collector: Agent & Developer Guide

This document serves as the architectural reference and development guide for human developers and agentic AI coding assistants working on the **Anti-DoS-Collector** module.

---

## 1. Module Overview & Architecture

**Anti-DoS-Collector** is an automated aggregation, monitoring, and analytics service designed to poll, persist, and visualize security telemetry from a fleet of **Anti-DoS-Valve** instances across multiple servers.

### Core Architectural Layers:
* **`config/`:** Configuration management for endpoints, database connection, retention policies, operational mode (`CollectorMode`: `FULL`, `HEADLESS`, `OPERATOR`, `VIEWER`, `CollectorModeEnvironmentListener`), and application settings.
* **`poller/`:** Scheduled polling engine utilizing Java 21 `HttpClient` and Virtual Threads. Handles endpoint polling, intermediate in-progress slot updates, and recovery of missed slots via `slotKey`.
* **`enrichment/`:** Asynchronous IP metadata enrichment engine. Includes `MmdbEnrichmentProvider` (DB-IP / MaxMind MMDB), `AsnClassifierService` (layered defaults + custom overlay), `CrawlerSyncService` (dynamic JSON feed synchronizer with orphan cleanup), and `BackgroundEnrichmentWorker`.
* **`aggregation/`:** Long-term time-window rollup engine (`RollupAggregationService`) computing persistent subnet bucket aggregates (`client_subnet_rollups`, `dim_user_agent`, `rollup_signatures`) with configurable window duration (`rollup-window-minutes`), automatic startup catch-up, and botnet/proxy cluster heuristics.
* **`annotation/`:** Persistent operator knowledge archive and forensic memory (`NetworkAnnotationService`, `AnnotationMarkdownService`, `NetworkAnnotationRepository`). Stores Markdown notes with categorization verdicts (`LEGITIMATE`, `INTERNAL`, `SUSPICIOUS`, `MALICIOUS`, `INFO`) for ASNs and Subnets, entirely immune to data retention cleanups.
* **`report/`:** Permanent daily operational summary engine (`DailyReportService`, `DailyReportRepository`). Gathers daily metrics, normalizes peak request/block rates across varying valve slot lengths, compiles GFM Markdown summaries, and archives them permanently at 01:00 AM before nightly retention cleanups.
* **`ai/`:** Protocol-agnostic forensic AI tool/knowledge layer (`CollectorForensicTools`, `CollectorKnowledgeProvider`, `ForensicSqlExecutor`) and zero-dependency Model Context Protocol (MCP) Streamable HTTP controller (`McpServerController` at `/mcp`), exposing curated diagnostics, `DB_FORENSICS_GUIDE.md` resources/prompts, and guarded read-only SQL queries.
* **`storage/`:** Data access layer backed by Spring Data / `JdbcTemplate` with Flyway migrations supporting both **SQLite** (default zero-ops) and **PostgreSQL** (production fleet scale).
* **`web/`:** Web dashboard driven by Spring MVC, Thymeleaf, and **HTMX** for real-time reactivity without client-side JavaScript build tooling.
* **`cli/`:** Command-line utilities (e.g. `test-endpoint`, `add-endpoint`) for operators to verify connectivity and generate configuration blocks.
* **`demo/`:** Built-in exploration mode (`MockValveController`, `MockValveSimulator`, `DemoModeService`, `DemoDataSeeder`) simulating multi-node fleets and pre-populating 7 days of realistic attack and diurnal telemetry into an isolated database (`antidos-collector-demo.db`).

---

## 2. Core Constraints & Conventions

1. **Virtual Threads Enabled:**
   * All polling, enrichment workers, and web request execution run on Java 21 Virtual Threads (`spring.threads.virtual.enabled=true`).
2. **Flyway Migrations:**
   * Never modify an existing, committed Flyway migration script!
   * Always provide migrations for both dialects:
     * `src/main/resources/db/migration/sqlite/V<N>__<description>.sql`
     * `src/main/resources/db/migration/postgresql/V<N>__<description>.sql`
   * Schema tables must remain idempotent and compatible with batch upserts (`ON CONFLICT (...) DO UPDATE`).
3. **Frontend Aesthetics & Reactivity:**
   * Follow the rich aesthetics guidelines: modern dark/light mode palette, glassmorphism, responsive cards, crisp typography.
   * **CSS Custom Properties (Variables):** Never use hardcoded colors (e.g. `#0f172a`, `#fff`) in HTML/CSS templates or components. Rely strictly on CSS variables (`var(--bg-card)`, `var(--text-primary)`, etc.) to preserve seamless Dark/Light theme switching.
   * **Theme Switcher & Anti-FOUC:** All primary view templates must include `<script th:src="@{/js/theme.js}"></script>` in `<head>` (synchronous anti-FOUC) and provide the theme toggle button in the navbar (`.btn-theme-toggle`).
   * Use HTMX attributes (`hx-get`, `hx-post`, `hx-trigger`, `hx-swap`) for dynamic updates rather than heavy external JavaScript frameworks.
4. **IP Storage, Forensics & Enrichment Architecture:**
   * **Decoupled Ingestion:** Polling threads write events with `enrichment_status = 'PENDING'` immediately. `BackgroundEnrichmentWorker` resolves ASN, Geo, and Client Classification asynchronously to guarantee sub-millisecond polling cycles.
   * **IPv4 Range Storage:** Stored as 32-bit unsigned `BIGINT` (`ip_v4_start`, `ip_v4_end`).
   * **IPv6 Upper-64-Bit Prefix Storage:** Stored as 16-character lowercase hex strings (`ip_v6_start`, `ip_v6_end`). Intentionally limited to the upper 64-bit routing prefix because individual host bits (/65-/128) are ephemeral due to IPv6 Privacy Extensions (RFC 4941).
   * **Subnet & ASN Rollup:** Supports `/24` & `/64` Subnet Rollup and **ASN Rollup** (`groupBy=ASN`) to aggregate rotating residential proxy botnets across multiple networks.
   * **Search & Containment Queries:** Never use SQL `LIKE` for IP ranges! Always use the mathematical interval overlap condition (`ip_start <= :searchEnd AND ip_end >= :searchStart`) via `IpNetworkUtil.parseSearchQuery()`.
   * **Layered Configuration:** Default datacenter ASNs packaged in `classpath:asns/default-datacenter-asns.txt`. Operators customize via `custom-datacenter-asns.txt` (`+12345` to add, `-24940` to exclude) without Git checkout conflicts.
   * **Client Classifications:** Enriched into categories: `DATACENTER` (Cloud/VPS/Hoster), `RESIDENTIAL` (ISP/End-user), `SEARCH_ENGINE` (Verified Googlebot/Bingbot/Applebot/DuckDuckBot), `AI_CRAWLER` (Verified OpenAI/ChatGPT/ClaudeBot/PerplexityBot/DuckAssistBot), `PRIVACY_RELAY` (Verified Apple iCloud Private Relay egress nodes), `TOR_EXIT_NODE` (Official Tor bulk exit nodes), `MOBILE` (Cellular/CGNAT), and `PRIVATE_NETWORK` (RFC 1918, RFC 4193 ULA, loopback, link-local).
   * **Multi-Source Intelligence & Entity Normalization:** IP and subnet metadata is centralized in `network_entity`, referenced by events via `entity_id`. The high-throughput in-memory interval index (`IntelRegistry`) resolves multi-source classifications (`intel_source`, `intel_range`) with microsecond lookup performance.
   * **Crawler & Anonymizer Feed Management:** Verified search engine, AI crawler, and Tor exit node IP ranges periodically updated from remote feeds with automatic orphan cleanup upon configuration changes, manageable via `/crawlers`.
   * **View Separation:** The root dashboard (`/`) is an executive overview. Advanced filtering belongs in `/events` (Incident Explorer), `/offenders` (Top Offender Analytics), and `/crawlers` (Bot Feeds).
5. **Third-Party Open Source Compliance & Vendoring:**
   * Preserved copies of external JS libraries (`static/js/`) must retain/include their copyright and license header comments (`/*! ... */`).
   * Accompany every vendored script with its corresponding `.LICENSE.txt` file (e.g. `htmx.min.js.LICENSE.txt`, `chart.umd.min.js.LICENSE.txt`).
   * Keep the project-wide `NOTICE.md` updated whenever adding or updating vendored packages.
6. **English-Only User Interface & Documentation:**
   * All user interface copy (Thymeleaf templates, HTML attributes, badges, alert banners, tooltips, buttons, modals, table headers, status indicators, confirmation dialogs, and error messages) as well as user-facing markdown guides (`DASHBOARD_GUIDE.md`, `SETUP_GUIDE.md`, `README.md`) must strictly be written in **English**. Even when communicating with developers or operators in other languages (such as German), all UI text and documentation must remain consistently in English.

---

## 3. Build & Test Commands

| Command | Purpose |
|---|---|
| `mvn test -pl collector` | Runs all unit and database migration tests for the collector. |
| `mvn package -pl collector` | Builds the executable Spring Boot Fat-JAR in `collector/target/anti-dos-collector-2.1.0.jar`. |
| `mvn spring-boot:run -pl collector` | Starts the collector service locally. |
| `mvn spring-boot:run -pl collector -Dspring-boot.run.arguments="demo"` | Starts the collector in zero-configuration Demo Mode with isolated database. |
| `mvn spring-boot:run -pl collector -Dspring-boot.run.arguments="demo 4"` | Starts Demo Mode with fleet scaling (4 instances per type = 12 total servers A..D). |
| `mvn spring-boot:run -pl collector -Dspring-boot.run.arguments="headless"` | Starts the collector in `HEADLESS` mode (background workers only, no HTTP server). |
| `mvn spring-boot:run -pl collector -Dspring-boot.run.arguments="operator /path/to/collector.db"` | Starts the collector in `OPERATOR` mode (notes, daily reports, dynamic rules enabled; background workers and system maintenance disabled). |
| `mvn spring-boot:run -pl collector -Dspring-boot.run.arguments="viewer /path/to/snapshot.db"` | Starts the collector in strict read-only `VIEWER` mode to inspect an existing SQLite snapshot. |

---

## 4. Database Forensics, Sizing & SQL Playbooks

For in-depth analytical recipes, storage capacity guidelines, false-positive troubleshooting, and threat-hunting queries, refer to the dedicated runbook:
* **[DB_FORENSICS_GUIDE.md](DB_FORENSICS_GUIDE.md)**: Complete SQL cookbook for SREs and AI agents.

### Quick AI Forensic Query Rules:
1. **Never full-scan `client_events` without time bounds:** Always append `event_time >= datetime('now', '-24 hours')` (or PostgreSQL `NOW() - INTERVAL '24 hours'`).
2. **Use `client_subnet_rollups` for historical analytics:** Slicing traffic trends, crawler drops, and ASN offloads should query `client_subnet_rollups` rather than joining millions of raw client events.
3. **Inspect the 98.7% `ACTIVE` event phenomenon:** When diagnosing storage exhaustion, verify if `client_events` is bloated with `ACTIVE` events (which only need 24h retention) while `BLOCKED`/`MARKED` events are preserved.
4. **Detect internal subnet false-positives:** If RFC 1918 traffic (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) is blocked, compare against `monitored_valves.always_allowed_ips` and generate Tomcat regex snippets (`10\.77\.25\..*`).
5. **Analyze modern telemetry (Schema V14 & V22):**
   * High `distinct_user_agents` with low `distinct_clients` indicates randomized headless browser scraping.
   * `authenticated_requests > 0` with `blocked_requests > 0` indicates critical business impact on logged-in customers.
   * High unauthenticated traffic on auth endpoints indicates credential stuffing.
   * High `returning_requests` indicates legitimate human audience retention vs. throwaway rotating residential proxies.
