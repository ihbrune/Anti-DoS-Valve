# Release Notes – Version 2.5.0

Version 2.5.0 is a major platform and security release. It upgrades the **Collector** runtime to **Java 25** and **Spring Boot 4.2.1** (while keeping `valve/` and `benchmark/` strictly on **Java 21** for broad production Tomcat compatibility), advances the dashboard frontend with **HTMX 4** and **Chart.js 4.6.4**, introduces **single-subnet User-Agent rotation detection**, **ASN-based mitigation revocation**, and **User-Agent profile retention**, and incorporates a comprehensive **security hardening audit**.

---

## Highlights

### 🚀 Platform & Stack Modernization *(Collector & Ecosystem)*
- **Java 25 Target for Collector (`valve/` & `benchmark/` remain Java 21):**
  - The Collector now targets Java 25 (`<maven.compiler.release>25</maven.compiler.release>`) and adopts modern standard-library features such as `ScopedValue` (replacing `ThreadLocal` for MCP request context budgets), Stream Gatherers for repository batch chunking, and unnamed variables for cleaner code.
  - `anti-dos-valve` and `anti-dos-benchmark` remain strictly on **Java 21** to ensure seamless deployment in existing production Tomcat 9/10 environments.
- **Spring Boot 4.2.1 Upgrade:**
  - Upgraded the Collector framework stack from Spring Boot 3 to **Spring Boot 4.2.1**, alongside updated core dependencies (`jackson-bom 2.23.1`, `sqlite-jdbc 3.55.0.0`, `postgresql 42.7.15`, `commonmark 0.33.0`).
- **Frontend Modernization (HTMX 4 & Chart.js 4.6.4):**
  - Completed initial migration steps to **HTMX 4** with improved partial fragment updates and `pushUrl` navigation support across dashboards.
  - Updated vendored **Chart.js** to **v4.6.4**.
- **Testcontainers 2.0.5:**
  - Upgraded integration testing infrastructure to Testcontainers **2.0.5**.
- **Zero-Allocation Path Normalization & Benchmark:**
  - Introduced zero-allocation request path normalization backed by a dedicated JMH microbenchmark.

---

### 🔒 Comprehensive Security Hardening Audit *(Collector)*
Following a systematic security review, Version 2.5.0 applies defense-in-depth improvements across authentication, request handling, outbound networking, and forensic query execution:

- **Stricter Authentication & Session Lifecycle:**
  - Added server-side session revocation on logout, hardened session cookie attributes, optional HSTS header support, and stricter access-control boundaries for privileged administrative and notification actions.
- **Browser & Request Protection:**
  - Enabled **CSRF protection** with token and Fetch Metadata checks, switched the default Content Security Policy mode to **`ENFORCE`**, and added request path validation to reject malformed or non-canonical request URIs early.
- **Hardened Outbound Integrations & Data Handling:**
  - Strengthened outbound HTTP validation for webhooks and external feed synchronization (including bounded response reading and tighter target validation).
- **Tightened Forensic Sandbox & Input Validation:**
  - Expanded input validation, output sanitization, and query sandboxing safeguards across MCP forensic tools, prompts, and read-only SQL execution.
- **Safer Packaging & Configuration Handling:**
  - Removed classpath import fallback for external Collector configuration and excluded environment-specific config files from build artifacts.

---

### 🛡️ Autonomous Defense & Mitigation Management *(Collector)*
- **Single-Subnet User-Agent Rotation Detection (`AUTO_RULE`):**
  - Extends the Autonomous Defense Engine to detect external, unauthenticated subnets where a small number of client IPs (`distinct_clients ≤ 2`) rotate through many User-Agents (`distinct_user_agents ≥ 8`) with suspicious or globally rare, unauthenticated signatures.
  - Runs automatically inside the existing auto-mitigation cycle under the same `enabled`, `dryRun`, `protectedAsns`, `maxActiveRules`, and TTL guardrails, prioritized below blacklisted ASNs and `AUTO_CARPET` waves.
- **ASN-Based Mitigation Revocation & Summary Views:**
  - Operators can now revoke active dynamic mitigations grouped by ASN directly from the `/mitigation` dashboard, supported by consolidated summary views.
- **Improved Active Mitigations Filtering:**
  - Relocated CIDR prefix filter pills directly into the active mitigations table and streamlined the summary bar into compact status badges.
- **Verified Search Engine Exemption:**
  - Verified search engine crawlers are now exempted from forged-build anomaly flags, reducing false-positive noise in User-Agent analytics.

---

### 🧹 User-Agent Retention & Storage Hygiene *(Collector)*
- **Automated Pruning of Stale User-Agent Profiles (`user-agent-retention-days`):**
  - Inactive `dim_user_agent` records (and their `user_agent_hourly_rollups`) with `manual_override = 'AUTO'`, no `operator_note`, and no reference in `mitigation_ua_rules` are now purged automatically after `user-agent-retention-days` (default: **`60`** days; low-volume profiles earlier after `low-activity-rollup-retention-days`).

---

### 🤖 MCP & Intelligence Improvements *(Collector)*
- **Valve `counterScope` Exposed in Forensic Tools:**
  - `CollectorForensicTools` and `CollectorKnowledgeProvider` now expose each Valve's `counterScope` (`CLIENT` vs. `GLOBAL`) for clearer AI-assisted diagnostics.
- **PostgreSQL Guidance for AI Agents:**
  - Added PostgreSQL-specific SQL syntax and timestamp guidance to `CollectorKnowledgeProvider`.
- **Bundled Safari Version Matrix:**
  - The bundled Safari browser version matrix is now used as the default baseline with optional configuration override.

---

### 🗑️ Removals & Documentation
- **Legacy Single-Webhook Properties Removed:**
  - Removed deprecated single-webhook notification properties in favor of the multi-target notification platform introduced in Version 2.3.0.
- **Multi-Valve Documentation Updates:**
  - Refreshed setup and dashboard guides for multi-valve deployments and Collector synchronization.

---

## Configuration & Migration Notes

### New Collector Configuration Properties

| Property | Environment Variable | Default | Description |
|---|---|---|---|
| `collector.user-agent-retention-days` | `COLLECTOR_USER_AGENT_RETENTION_DAYS` | `60` | Retention period (days) for stale, unreferenced `AUTO` User-Agent profiles and their hourly rollups. |

### Upgrading to Version 2.5.0
1. **Runtime Requirement (Collector only):** Ensure the Collector runs on **Java 25** (required by the upgraded compiler target and Spring Boot 4.2.1). `anti-dos-valve` and `anti-dos-benchmark` remain compatible with **Java 21**.
2. **Valve:** Replace `anti-dos-valve-2.4.0.jar` with `anti-dos-valve-2.5.0.jar` in `$CATALINA_BASE/lib/` (or `anti-dos-valve-2.5.0-tomcat9.jar` for Tomcat 9).
3. **Collector:** Replace `anti-dos-collector-2.4.0.jar` with `anti-dos-collector-2.5.0.jar`.
4. **Configuration Cleanup:**
   - Remove any deprecated legacy single-webhook notification properties from `collector-config.yaml` and manage destinations via `/notifications`.
   - Ensure your external `collector-config.yaml` is passed explicitly via `--spring.config.location` / environment rather than relying on classpath loading.
   - Review custom browser integrations or reverse-proxy setups against the new enforced CSP default (`ENFORCE`), CSRF checks, and optional HSTS/cookie flags documented in `collector/SETUP_GUIDE.md`.
5. **Database Schema:** No new Flyway migrations are required beyond **V47** from Version 2.4.0.
