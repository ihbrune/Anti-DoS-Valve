# Anti-DoS Collector: Setup, Deployment & Operations Guide

This guide is designed for **DevOps Engineers, Site Reliability Engineers (SRE), and System Administrators** installing, deploying, configuring, and operating the **Anti-DoS Collector** in production environments.

For high-level system philosophy and fleet interaction, refer to the [🏗️ Fleet Architecture Guide](README.md).
For user interface navigation and incident forensics, refer to the [📖 Dashboard & Forensics User Guide](DASHBOARD_GUIDE.md).

---

## Architectural Principles

The Anti-DoS Collector is a lightweight, high-performance telemetry aggregator and analytics service built with **Spring Boot 4** and **Java 25**:
* **Decoupled Architecture:** Operates independently of the protected Tomcat servers. If the collector is taken offline or restarted, the `AntiDoSValve` instances continue rate-limiting and protecting applications with zero disruption.
* **Virtual Threads:** Fully leverages Java 25 Virtual Threads (`spring.threads.virtual.enabled=true`) for non-blocking HTTP polling across hundreds of distributed server endpoints.
* **Zero Runtime Overhead on Valves:** The Valve requires zero third-party dependencies. Status endpoints expose a compact JSON payload (`/antidos-status`), which the Collector pulls asynchronously.
* **Dual Database Support:**
  * **SQLite (Default):** Zero-configuration file database with WAL mode and busy timeouts, ideal for small-to-medium single-collector deployments.
  * **PostgreSQL:** Production-grade multi-server relational storage for enterprise fleets.
  * Versioned schema migrations are executed automatically via **Flyway**.

---

## Zero-Configuration Demo Mode

To test the collector without connecting live Tomcat instances:

```bash
# Using the Fat-JAR:
java -jar collector/target/anti-dos-collector-2.5.0.jar demo
# Or with a larger fleet (e.g. 3 instances per server type = 9 total servers A, B, C):
java -jar collector/target/anti-dos-collector-2.5.0.jar demo 3

# Or using Maven:
mvn spring-boot:run -pl collector -Dspring-boot.run.arguments="demo"
```

### What happens in Demo Mode?
* **Database Isolation:** Operates against `antidos-collector-demo.db`. Existing production databases remain untouched.
* **Simulated Multi-Node Fleet:** Boots virtual endpoints (`Demo-Edge-EU`, `Demo-API-Gateway`, `Demo-Staging-Node`).
* **Pre-Seeded 7-Day Telemetry:** Instantly pre-seeds realistic diurnal traffic curves, attack waves, and audit logs.
* Access the UI at **`http://localhost:8090`**.

---

## Quickstart

### 1. Build the Collector
Requires **JDK 25+** (while the `valve` module remains compiled for Java 21+):
```bash
mvn package -pl collector -am
```
Produces the executable Spring Boot JAR in `collector/target/anti-dos-collector-2.5.0.jar`.

### 2. Configure Monitored Endpoints
```bash
cp collector/src/main/resources/collector-config.example.yaml collector-config.yaml
```
Edit `collector-config.yaml`:
```yaml
collector:
  poll-interval-seconds: 15
  endpoints:
    - name: "Web-Node-1"
      url: "http://localhost:8080/antidos-status"
      token: "secretToken1"
      poll-intermediate-slots: false
```

### 3. Verify an Endpoint or Generate Access Tokens via CLI
```bash
# Test a remote Valve endpoint
java -jar collector/target/anti-dos-collector-2.5.0.jar test-endpoint \
  --url "http://localhost:8080/antidos-status" \
  --token "secretToken1" \
  --name "Web-Node-1"

# Generate a cryptographically random hex token (default 32 bytes = 64 hex chars)
java -jar collector/target/anti-dos-collector-2.5.0.jar generate-token \
  --name "soc-operator" \
  --role OPERATOR
```

### 4. Run the Collector
```bash
java -jar collector/target/anti-dos-collector-2.5.0.jar
```
Dashboard available at **`http://localhost:8090`**.

---

## Operational Modes (`FULL`, `HEADLESS`, `OPERATOR`, `VIEWER`)

The Collector supports four operational modes controlled via `collector.mode` (environment variable `COLLECTOR_MODE`) or CLI shortcuts:

| Mode | Embedded Web Server / UI | Background Workers | Database Writes Allowed | Intended Use Case |
|---|---|---|---|---|
| **`FULL`** (default) | Enabled (`http://localhost:8090`) | Enabled | Full Read/Write (`WAL`) | Standard single-host deployment combining polling, enrichment, mitigation, and UI. |
| **`HEADLESS`** | **Disabled** (`WebApplicationType.NONE`, `keep-alive=true`) | Enabled | Full Read/Write (`WAL`) | Runs on isolated backend servers with no exposed HTTP port; collects telemetry and synchronizes dynamic rules onto Valves. |
| **`OPERATOR`** | Enabled (analyst UI, notes, reports, dynamic rules) | **Disabled** | **Scoped Read/Write** (notes, daily reports, dynamic mitigation rules only) | Analyst and operator interface: view telemetry, edit network notes, comment/regenerate daily reports, and create/revoke dynamic CIDR blocks while leaving background polling, system maintenance (`VACUUM`, retention, valve deletion), and auto-mitigation configuration disabled. |
| **`VIEWER`** | Enabled (strict read-only UI & REST GET APIs) | **Disabled** | **Disabled** (zero DB writes) | Safe forensic inspection of a copied `.db` snapshot, read-only volume, or remote database without mutating data or polling endpoints. |

### Quick CLI Launch Examples
```bash
# Start without web UI/server on an isolated server (or set COLLECTOR_MODE=HEADLESS)
java -jar collector/target/anti-dos-collector-*.jar headless

# Open an existing database in OPERATOR mode (notes, daily reports, and dynamic blocks enabled)
java -jar collector/target/anti-dos-collector-*.jar operator /path/to/antidos-collector.db

# Open a copied SQLite snapshot in strict read-only VIEWER mode
java -jar collector/target/anti-dos-collector-*.jar viewer /path/to/copied-antidos-collector.db

# Or configure via property / environment variable:
COLLECTOR_MODE=VIEWER java -jar collector/target/anti-dos-collector-*.jar \
  --spring.datasource.url="jdbc:sqlite:/path/to/snapshot.db?busy_timeout=60000"
```

### Guardrails in `VIEWER` and `OPERATOR` Modes
* **Existing Database Verification & Flyway:** Both `VIEWER` and `OPERATOR` verify that a file-based SQLite database already exists (never creating missing directories or empty `.db` files) and disable Flyway startup migrations (`spring.flyway.enabled=false`) as well as startup event repair and autonomous mitigation (`collector.auto-mitigation.enabled=false`). Set `collector.viewer-migrate-on-startup=true` only if you intentionally need Flyway to run on startup.
* **Strict Read-Only Enforcement (`VIEWER`):** For SQLite, `VIEWER` initializes connections with `PRAGMA query_only=ON;` instead of `PRAGMA journal_mode=WAL;`; for PostgreSQL, HikariCP marks connections `readOnly=true`. All scheduled tasks, background workers, and mutating `POST`/`DELETE` endpoints reject writes with HTTP `403 Forbidden`.
* **Scoped Operator Access (`OPERATOR`):** Connects in normal read/write mode (`WAL` on SQLite) while keeping all background pollers, enrichment, rollup schedulers, and system/admin actions (`VACUUM`, retention cleanup, rollup catch-up, crawler sync, valve deletion, auto-mitigation settings, direct fleet sync) disabled (`HTTP 403 Forbidden`). Dynamic rules created or revoked in `OPERATOR` mode are persisted in `mitigation_rules` and pushed to edge Valves by the `HEADLESS` (or `FULL`) collector during its regular polling cycle.
* **Mutual Exclusivity:** `HEADLESS`, `OPERATOR`, and `VIEWER` cannot be combined with `demo` mode.

---

## Production Setup & Zero-Friction Update Guide

To run the Collector as a robust, 24/7 background service in production—and ensure that future updates via `git pull` from GitHub will **never** overwrite your configuration, delete your database, or cause git merge conflicts—follow this recommended deployment architecture.

### Decoupling Architecture: Code vs. Configuration vs. Data

| Component | Recommended Location | Purpose |
|---|---|---|
| **Source & Git Repo** | `/opt/anti-dos-valve` or `~/build/Anti-DoS-Valve` | Repository where `git pull` and `mvn package` are executed. Contains **no** runtime credentials or databases. |
| **Service Binary** | `/opt/antidos-collector/anti-dos-collector.jar` | Production Fat-JAR executed by systemd. |
| **Configuration** | `/etc/antidos/collector-config.yaml` | System configuration with server URLs, tokens, and thresholds. **Outside Git**, automatically imported on startup. |
| **Persistent Data** | `/var/lib/antidos/` | SQLite database (`antidos-collector.db`), GeoIP MMDB files, and custom ASN overlays. |

---

### Step-by-Step Production Deployment (Linux & systemd)

#### Step 1: Create Dedicated System User & Directories
```bash
# Create dedicated system user and group (-U)
sudo useradd -r -U -s /bin/false -d /var/lib/antidos -c "Anti-DoS Collector Service" antidos || true

# Create configuration, data, and binary directories
sudo mkdir -p /etc/antidos /var/lib/antidos /opt/antidos-collector
sudo chown -R antidos:antidos /var/lib/antidos /etc/antidos /opt/antidos-collector
```

#### Step 2: Initialize Configuration (`/etc/antidos/collector-config.yaml`)
```bash
sudo cp collector/src/main/resources/collector-config.example.yaml /etc/antidos/collector-config.yaml
sudo chown antidos:antidos /etc/antidos/collector-config.yaml
sudo chmod 600 /etc/antidos/collector-config.yaml
```

Configure endpoints, retention schedules, and offline database paths:
```yaml
server:
  port: 8090

spring:
  datasource:
    url: "jdbc:sqlite:/var/lib/antidos/antidos-collector.db?busy_timeout=60000"

collector:
  poll-interval-seconds: 15
  parallel-fleet-polling: true
  retention-days: 30
  active-event-retention-hours: 24
  poll-log-retention-days: 1
  entity-retention-days: 60
  user-agent-retention-days: 60
  rollup-window-minutes: 60
  rollup-retention-days: 30
  auto-vacuum-enabled: true
  vacuum-threshold-bytes: 52428800
  slow-poll-threshold-ms: 1000

  enrichment:
    enabled: true
    asn-database-path: "/var/lib/antidos/dbip-asn-lite.mmdb"
    country-database-path: "/var/lib/antidos/dbip-country-lite.mmdb"
    custom-datacenter-asns-file: "/etc/antidos/custom-datacenter-asns.txt"

  browser-reference:
    enabled: true
    # Optional override; omit to use the bundled browser-versions-baseline.json matrix automatically:
    # safari-versions:
    #   - "27.3.1"
    #   - "27.2"
    #   - "26.6.1"
    #   - "18.6"
    #   - "17.6"

  endpoints:
    - name: "Edge-Node-01"
      group: "public-web"     # Optional HA/reporting group (paired with Edge-Node-02)
      url: "http://10.0.1.10:8080/antidos-status"
      token: "productionSecretToken1"
    - name: "Edge-Node-02"
      group: "public-web"
      url: "http://10.0.1.11:8080/antidos-status"
      token: "productionSecretToken1"
    - name: "API-Gateway"
      group: "api"            # Omit 'group' to treat a node as its own single-node group
      url: "http://10.0.1.20:8080/antidos-status"
      token: "productionSecretToken2"
```

##### Optional: HA Server Groups & Tiered Daily Report Status (`collector.daily-report`)
Assigning the same `group` name to redundant nodes improves Daily Operational Report classification in two ways:
1. **Maintenance-safe outage detection:** Taking a single node offline (e.g. for OS patching while its peer remains online) is reported as `DEGRADED` (*Reduced redundancy*) instead of `CRITICAL`. `CRITICAL` (*Full group outage*) is triggered only when **all** nodes in a group are simultaneously unreachable for at least `min-group-outage-minutes`.
2. **Fair per-group block rates:** Each group's deduplicated net block rate is evaluated independently (requiring ≥ 100 net incoming requests), so low-traffic internal groups do not dilute active public-facing attack rates.

All status thresholds can be overridden in `collector-config.yaml` (or `application.yaml` / environment variables):
```yaml
collector:
  daily-report:
    elevated-block-rate-pct: 2.0
    attack-mitigated-block-rate-pct: 10.0
    degraded-block-rate-pct: 25.0
    critical-block-rate-pct: 50.0
    degraded-error-poll-rate-pct: 0.5
    critical-error-poll-rate-pct: 2.0
    degraded-busy-threads-pct: 65.0
    critical-busy-threads-pct: 85.0
    degraded-gc-overhead-pct: 8.0
    critical-gc-overhead-pct: 15.0
    sustained-resource-minutes: 15   # Ignores brief post-restart spikes
    min-group-outage-minutes: 5
    unprotected-blacklist-min-requests: 500
```

#### Step 3: Install the Executable Binary
```bash
sudo cp collector/target/anti-dos-collector-2.1.0.jar /opt/antidos-collector/anti-dos-collector.jar
sudo chown antidos:antidos /opt/antidos-collector/anti-dos-collector.jar
sudo chmod 750 /opt/antidos-collector/anti-dos-collector.jar
```

#### Step 4: Install Systemd Service Unit (`/etc/systemd/system/antidos-collector.service`)
```ini
[Unit]
Description=Anti-DoS Fleet Collector & Forensics Dashboard
After=network.target

[Service]
Type=simple
User=antidos
Group=antidos
WorkingDirectory=/var/lib/antidos

ExecStart=/usr/bin/java \
    -XX:+UseZGC \
    -Xms128m -Xmx512m \
    -jar /opt/antidos-collector/anti-dos-collector.jar \
    --spring.config.additional-location=file:/etc/antidos/collector-config.yaml

Restart=always
RestartSec=10
LimitNOFILE=65536

# Security Sandboxing
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/antidos
ReadOnlyPaths=/etc/antidos /opt/antidos-collector
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

Enable and start the service:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now antidos-collector
sudo systemctl status antidos-collector
```

---

### Frictionless GitHub Updates (`git pull` Workflow)

Because code, configuration, and data are decoupled, updating the service takes seconds without touching active configs:

```bash
# 1. Pull latest source code from GitHub
cd /opt/anti-dos-valve
git pull origin master

# 2. Build the updated executable JAR
mvn package -pl collector -DskipTests

# 3. Replace the active binary
sudo cp collector/target/anti-dos-collector-*.jar /opt/antidos-collector/anti-dos-collector.jar

# 4. Restart the collector service
sudo systemctl restart antidos-collector
```
Upon restart, **Flyway** checks for schema migrations and upgrades tables automatically.

---

## Database Configuration

### SQLite (Default Zero-Ops)
Configured with Write-Ahead Logging (WAL) and busy timeout to ensure non-blocking concurrent reads:
```yaml
spring:
  datasource:
    url: "jdbc:sqlite:/var/lib/antidos/antidos-collector.db?busy_timeout=60000"
```

### PostgreSQL (Production Fleet)
For high-volume multi-node fleets, point Spring Data Source to PostgreSQL:
```yaml
spring:
  datasource:
    url: "jdbc:postgresql://db.internal:5432/antidos_collector"
    driver-class-name: "org.postgresql.Driver"
    username: "antidos"
    password: "securePassword"
    hikari:
      maximum-pool-size: 15
      minimum-idle: 3
```
Flyway automatically creates tables, indexes, and triggers from PostgreSQL migration scripts (`db/migration/postgresql`).

### Migrating from SQLite to PostgreSQL (`migrate-db`)
To move an existing local SQLite database (history, rollups, configuration, daily reports, annotations, and mitigation rules) to PostgreSQL without external tools:

1. **Stop the local Collector** (or create a consistent WAL snapshot first via `sqlite3 antidos-collector.db "VACUUM INTO 'collector-snapshot.db';"`).
2. **Run the built-in `migrate-db` CLI command** (initializes the PostgreSQL schema via Flyway, converts SQLite epoch timestamps and booleans, preserves foreign-key order, and resets `BIGSERIAL` sequences):
   ```bash
   java -jar anti-dos-collector-2.5.0.jar migrate-db \
     --source /path/to/antidos-collector.db \
     --target jdbc:postgresql://db.internal:5432/antidos_collector \
     --target-user antidos \
     --target-password securePassword
   ```
3. **Copy file-based configuration** (`collector-config.yaml`, `custom-datacenter-asns.txt`, and MMDB files) to the new server, update `spring.datasource` to PostgreSQL, and start the Collector.

**Optional Delta Sync (`--mode delta`):**
If you need to sync newly added or updated operator knowledge (`network_annotations`, `daily_reports`, `daily_report_notes`, `mitigation_rules`, `system_settings`, `monitored_valves`) from SQLite into an already-running PostgreSQL database without overwriting newer PostgreSQL edits:
```bash
java -jar anti-dos-collector-2.5.0.jar migrate-db \
  --source /path/to/antidos-collector.db \
  --target jdbc:postgresql://db.internal:5432/antidos_collector \
  --target-user antidos \
  --target-password securePassword \
  --mode delta \
  --scope knowledge
```
Use `--dry-run` to preview the migration plan and row counts before writing, or `--skip-events` to omit raw `client_events` and `poll_event_log` tables.

---

## IP Enrichment Setup: ASN & Geo-Location

To resolve Autonomous System Numbers, ISP organizations, and countries:

### 1. Download Free MMDB Databases
* **DB-IP Lite:**
  * [dbip-asn-lite.mmdb.gz](https://db-ip.com/db/download/ip-to-asn-lite)
  * [dbip-country-lite.mmdb.gz](https://db-ip.com/db/download/ip-to-country-lite)
  * Extract to `/var/lib/antidos/`
* **MaxMind GeoLite2:** Alternatively, use `geoipupdate` (typically `/usr/share/GeoIP/`).

### 2. Custom Datacenter ASN Overlay (`custom-datacenter-asns.txt`)
Create `/etc/antidos/custom-datacenter-asns.txt` to override categorization:
```
# Force ASN 12345 to be recognized as Datacenter
+12345

# Whitelist/remove ASN 24940 from Datacenter classification
-24940
```

---

## Data Retention & Storage Hygiene Strategy

Automated background schedules execute hourly and nightly at **03:00 AM** and **03:30 AM**:
1. **Differential Client Event Retention:**
   - **High-Volume Active Events (`active-event-retention-hours: 24`):** Prunes raw `status = 'ACTIVE'` events older than 24 hours via an hourly lightweight maintenance job (`0 15 * * * *`) and during nightly retention cleanup. Raw high-throughput telemetry is aggregated into persistent subnet rollups (`client_subnet_rollups`) before raw pruning.
   - **Security Incidents & Forensics (`retention-days: 30`):** Retains full forensic detail (IP, URI, User-Agent, cookie/auth counters) for `BLOCKED` and `MARKED` events for 30 days.
2. **Raw High-Water Snapshots (`retention-days: 30`):** Prunes completed `slot_snapshots` older than 30 days.
3. **Audit Diagnostics (`poll-log-retention-days: 1`):** Purges diagnostic polling event logs older than 24 hours.
4. **Orphan Entity Cleanup (`entity-retention-days: 60`):** Deletes inactive `network_entity` records with zero remaining associated events.
5. **User-Agent Profile Cleanup (`user-agent-retention-days: 60`):** Deletes stale `dim_user_agent` rows (and their `user_agent_hourly_rollups`) that have `manual_override = 'AUTO'`, no `operator_note`, and no reference in `mitigation_ua_rules`. Low-volume profiles (`<= low-activity-rollup-max-requests`) are pruned earlier after `low-activity-rollup-retention-days`.
5. **Tiered Subnet Rollup Compaction (`low-activity-rollup-retention-days: 7`, `low-activity-rollup-max-requests: 5`):**
   - **Tier 1 (Benign Long-Tail):** Rollups with zero security incidents (`blocked_requests = 0 AND marked_requests = 0`) and minimal request volume (`total_requests <= 5`) are purged after 7 days. This eliminates ~83% of storage bloat in `client_subnet_rollups`.
   - **Tier 2 (Security Incidents & Significant Traffic, `rollup-retention-days: 30`):** All rollups with blocked requests, marked requests, or significant volume are retained for the full 30 days (or 180 days in production) for rolling baselines and forensic investigation.
6. **SQLite Storage Compaction (`auto-vacuum-enabled: true`, `vacuum-threshold-bytes: 52428800`):** Automatically compacts SQLite standalone database files (`VACUUM`) during nightly retention cleanup if reclaimable freelist space exceeds 50 MB. Can also be triggered on demand via the System Status UI.

---

## Active Fleet Mitigation & Autonomous Defense Setup

The Anti-DoS ecosystem combines high-performance edge rate-limiting in Apache Tomcat (`AntiDoSValve`) with central telemetry aggregation, threat analysis, and automated fleet-wide mitigation (`AntiDoSCollector`).

This section explains the end-to-end architecture, configuration touchpoints, fail-safe security guardrails, and rollout procedures for system administrators and SRE teams.

---

### 1. Holistic Architecture & Component Interplay

The interaction between Tomcat Valves and the Collector is decoupled and asynchronous:

```
 +-------------------------------------------------------------------------------+
 |                               APACHE TOMCAT                                   |
 |                                                                               |
 |   Incoming HTTP Requests                                                      |
 |            |                                                                  |
 |            v                                                                  |
 |   +-----------------------------------------------------------------------+   |
 |   | AntiDoSValve (Catalina Pipeline)                                      |   |
 |   |                                                                       |   |
 |   |  Step 1: Check alwaysAllowedIPs (Whitelisted IPs bypass all blocks)   |   |
 |   |  Step 2: Check Dynamic CIDR Registry (HTTP 429 if match & not expired)|   |
 |   |  Step 3: Check Dynamic UA Registry (Bypass if Auth / Valid Returning)  |   |
 |   |  Step 4: Evaluate Sliding-Window Rate Limits (Local IP / Subnet)     |   |
 |   +-----------------------------------------------------------------------+   |
 |            |                                              ^                   |
 |            | Telemetry                                    | Dynamic Blocks    |
 |            | (GET /antidos-status)                        | (POST /antidos-   |
 |            | Pull: every 15s                              |        mitigate)  |
 +------------|----------------------------------------------|-------------------+
              |                                              |
              v                                              |
 +-----------------------------------------------------------|-------------------+
 | ANTI-DOS COLLECTOR                                        |                   |
 |                                                           |                   |
 |   +-------------------------------------------------------+---------------+   |
 |   | Mitigation Control Plane & AutoMitigationService                      |   |
 |   |                                                                       |   |
 |   |  * Scheduled Telemetry Evaluation (every 2m)                          |   |
 |   |  * Carpet Attack Detection (Multi-subnet ASN flood analysis)           |   |
 |   |  * 8 Deterministic Safety Guardrails (Zero auth, returning ratio, etc)|   |
 |   |  * In-Memory / Database Rule Management (system_settings dominance)   |   |
 |   |  * Multi-Target Webhook Notifications (/notifications, Slack & JSON)    |   |
 |   |  * Webhook & Slack Alert Notifications (Async Non-Blocking HTTP POST) |   |
 |   +-----------------------------------------------------------------------+   |
 |            |                                                                  |
 |            v                                                                  |
 |   +-------------------------+      +--------------------------------------+   |
 |   | Relational Database     |      | Web UI: /mitigation                  |   |
 |   | (mitigation_rules,      |      | (Rule Batches, Deterrence Monitor,   |   |
 |   |  mitigation_audit_log,  |      |  Live Settings Toggles, Auditing)    |   |
 |   |  system_settings)       |      +--------------------------------------+   |
 |   +-------------------------+                                                 |
 +-------------------------------------------------------------------------------+
```

#### Decoupled Resilience Principles:
1. **Zero Runtime Overhead on Request Ingress:** The Valve executes in Tomcat's fast path without querying any database or network service. Dynamic CIDR matching uses an optimized, thread-safe in-memory radix trie.
2. **Collector Outage Isolation:** If the Collector is stopped, restarted, or partitioned by network issues, the Valves continue rate-limiting and enforcing active dynamic blocks until each block's bounded time-to-live (`expiresAt`) expires. No traffic is dropped due to Collector downtime.
3. **Graceful Valve Restarts:** If a Tomcat instance restarts, its volatile in-memory dynamic blocks are cleared. On the next 15-second polling cycle, the Collector detects the revision mismatch (`dynamicRulesRevision`) and automatically reconciles the active rule set.
4. **Selective Enforcement:** Nodes without `mitigationPassword` configured (e.g., upstream simulation or pure monitoring valves) remain untouched, continuing to capture raw baseline telemetry without dropping packets.

---

### 2. Configuration: What Goes Where?

Configuration is split cleanly between the protected Tomcat server and the central Collector service.

#### A. Valve Configuration (`conf/server.xml`)

To enable dynamic mitigation on a Tomcat Valve, configure `mitigationPassword` (minimum 10 characters). If omitted, dynamic mitigation endpoints are disabled (`HTTP 403 Forbidden`).

```xml
<Valve className="org.henbru.antidos.AntiDoSValve"
       monitorName="STATUS-AND-MITIGATION"
       statusUri="/antidos-status"
       statusPassword="statusSecretToken1"
       mitigationUri="/antidos-mitigate"
       mitigationPassword="strongMitigationSecretToken123"
       mitigationMinPrefixV4="16"
       mitigationMinPrefixV6="32"
       mitigationMaxTtlSeconds="86400"
       mitigationMaxActiveBlocks="5000"
       alwaysAllowPrivateIPs="true"
       slotLength="60"
       allowedRequestsPerSlot="100" />
```

| Parameter (`server.xml`) | Default | Description |
|---|---|---|
| `mitigationPassword` | *null* (disabled) | Shared write secret required to authenticate dynamic block push, extend, and revoke commands via `POST` to `mitigationUri` (or `statusUri`). Must be at least 10 characters. |
| `mitigationUri` | *falls back to `statusUri`* | Optional dedicated URL path exposing the dynamic mitigation control endpoint (e.g. `/antidos-mitigate`). |
| `mitigationMinPrefixV4` | `16` | Minimum CIDR prefix length allowed for IPv4 dynamic blocks. Rejects overly broad blocks (e.g. `/8` or `/0`) with `HTTP 400 Bad Request`. |
| `mitigationMinPrefixV6` | `32` | Minimum CIDR prefix length allowed for IPv6 dynamic blocks. |
| `mitigationMaxTtlSeconds` | `86400` (24h) | Hard upper ceiling for block durations. Any requested TTL exceeding this value is clamped to prevent permanent lockouts. |
| `mitigationMaxActiveBlocks` | `5000` | Maximum number of concurrent dynamic blocks stored in RAM, protecting Tomcat against memory exhaustion. |

---

#### B. Collector Configuration (`collector-config.yaml`)

The Collector requires credentials to communicate with the Valve's mitigation endpoint and configuration for the autonomous defense engine:

```yaml
collector:
  # Global write token (matches 'mitigationPassword' on target Valves)
  mitigation-token: "strongMitigationSecretToken123"

  # Default duration for newly created dynamic blocks in minutes (default: 60)
  default-mitigation-ttl-minutes: 60

  # Autonomous Defense Engine (Auto-Mitigation)
  auto-mitigation:
    enabled: false                # Master switch (default: false for safe initial deployment)
    dry-run: true                 # Simulation mode (audits decisions without altering Valve rules)
    carpet-min-subnets: 8         # Minimum active subnets per ASN to detect carpet attacks
    carpet-min-requests: 5000     # Minimum aggregate requests across the ASN in the lookback window
    carpet-window-hours: 1        # Lookback evaluation window in hours (default: 1 hour)
    protected-asns: "8075,16509,14618,15169,13335" # Protected ASNs exempt from auto-mitigation (Microsoft, AWS, Google, Cloudflare)
    max-returning-ratio-pct: 5.0  # Max returning visitor ratio allowed for auto-blocking (collateral protection)
    max-active-rules: 100         # Circuit breaker cap across the fleet
    default-ttl-minutes: 60       # Default TTL for autonomous blocks
    auto-extend-persistent: true  # Automatically extend persistent attackers near expiration
    max-extension-hours: 12       # Maximum cumulative lifetime cap

  endpoints:
    - name: "Edge-Node-01"
      url: "http://10.0.1.10:8080/antidos-status"
      token: "statusSecretToken1"
      # Optional: per-server override if different from global mitigation-token
      # mitigation-token: "edgeSpecificSecretToken"
      # mitigation-url: "http://10.0.1.10:8080/antidos-mitigate"
```

##### Token Resolution Cascade:
When pushing mitigation commands to an endpoint, the Collector resolves credentials in this order:
1. `endpoints[].mitigation-token` (explicit per-server override)
2. `collector.mitigation-token` (global shared write token)
3. `endpoints[].token` (fallback to the server's status token)

---

#### C. Runtime Dominance & Database Settings (`system_settings`)

To allow operations teams to respond quickly to live attacks without modifying YAML files or restarting the Collector, settings follow a strict **Database-over-File** precedence hierarchy:

```
  Deployment Baseline                 Runtime Overrides                  Active Engine
+----------------------+           +--------------------+           +----------------------+
| collector-config.yaml| --------> | Database Table:    | --------> | AutoMitigationService|
| (or ENV variables)   | (Fallback)| system_settings    | (Dominates| (Evaluates DB first) |
+----------------------+           +--------------------+           +----------------------+
```

1. **Deployment Baseline:** Configuration files define startup defaults, ideal for GitOps and Infrastructure-as-Code pipelines.
2. **Runtime Overrides via UI:** Changes made in the `/mitigation` dashboard (e.g. Master Switch, Dry-Run toggle, threshold adjustments) are immediately saved to the `system_settings` relational table.
3. **Execution Dominance:** The `AutoMitigationService` reads from `system_settings` on every scheduled cycle. If a parameter exists in the database, it overrides the YAML configuration.
4. **Clean Reset:** Clicking **Reset to Defaults** in the UI removes database overrides, cleanly reverting all parameters back to the `collector-config.yaml` values.

---

#### D. Production Reference: Multi-Valve Defense-in-Depth Pipeline

In production environments paired with the Anti-DoS Collector, a single valve is rarely sufficient to balance fleet-wide dynamic defense, clean baseline telemetry, differentiated limits for anonymous vs. authenticated users, and last-resort DDoS shedding.

The reference pipeline below combines **five specialized `AntiDoSValve` instances** inside Tomcat's `<Host>` element. The Collector automatically classifies this cascade into `PRE_BLOCK` (Layer 1), `NET_ENTRY` (Layer 2), and `DOWNSTREAM` (Layers 3–5) for accurate, deduplicated traffic accounting:

| Order | Valve (`monitorName`) | Collector Pipeline Role | Mode & Scope | Primary Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **1** | `STATUS-AND-MITIGATION` | `PRE_BLOCK` | `BLOCKING` (Control Plane & Dynamic Blocks) | Serves `/antidos-status`, enforces Collector-pushed dynamic CIDR & User-Agent blocks, and validates returning-visitor cookies / authenticated sessions once at pipeline entry. |
| **2** | `SUBNET-MONITORING` | `NET_ENTRY` | `MARKING` (`simulationMode="true"`, `/24` & `/64`) | Observes 100% of post-mitigation traffic aggregated by subnet to feed the Collector with clean baselines, returning-visitor ratios, and residential-proxy cardinality. Never blocks. |
| **3** | `EXTERNAL-UNAUTH-LIMITER` | `DOWNSTREAM` | `BLOCKING` (`UNAUTHENTICATED_ONLY`, per IP) | Strict rate limit for external, anonymous traffic on dynamic routes (excludes static assets, private IPs, and trusted internal egress ranges). Higher retention factor penalizes persistent scrapers. |
| **4** | `PER-IP-SAFETY-LIMITER` | `DOWNSTREAM` | `BLOCKING` (`ALL`, per IP) | Generous universal per-IP ceiling across **all** traffic (including authenticated users and internal networks) to stop runaway scripts, misbehaving integrations, or compromised accounts. |
| **5** | `GLOBAL-SURGE-CAP` | `DOWNSTREAM` | `BLOCKING` (`GLOBAL`, `UNAUTHENTICATED_ONLY`) | Last-resort server-wide cap shedding excess anonymous traffic during massive distributed botnet waves while keeping Tomcat responsive for authenticated and internal users. |

> [!TIP]
> **Why Visitor Cookie & Auth Tracking Belong on Layer 1:**
> Tomcat processes valves strictly from top to bottom. While authentication session tracking (`authTrackingMode="COOKIE"`) uses a JVM-wide shared cache, returning-visitor cookie validation (`visitorCookieEnabled="true"`) propagates strictly **downstream** via request attributes. Placing both on Layer 1 ensures that verified returning visitors and authenticated users correctly bypass dynamic **User-Agent** blocks enforced at Layer 1, while Layers 2–5 automatically inherit both contexts with zero redundant cookie parsing or hashing.

##### Reference `conf/server.xml` Pipeline (inside `<Host>`)

```xml
<!-- =========================================================================
     Production Multi-Valve Reference Pipeline (Tomcat + Anti-DoS Collector)
     =========================================================================
     NOTE: All thresholds, slot timings, cache sizes, IP ranges, cookie names,
     and paths below are illustrative reference values. Always tune them to
     your application's actual traffic baseline and server capacity.
     ========================================================================= -->

<!-- LAYER 1: Control Plane, Dynamic Fleet Mitigation & Context Entry
     - Placed FIRST so Collector polls (/antidos-status) and mitigation syncs
       are intercepted immediately and never counted by downstream valves.
     - Enforces dynamic CIDR & User-Agent rules pushed by the Collector.
     - Validates returning-visitor cookies and tracks authenticated login
       sessions once at the entry point; downstream valves (Layers 2-5)
       automatically inherit both contexts with zero redundant overhead.
     - Own sliding-window rate limiter protects against brute-force attempts
       on failed status endpoint logins (no relevantPaths configured). -->
<Valve className="org.henbru.antidos.AntiDoSValve"
       monitorName="STATUS-AND-MITIGATION"
       description="Status API, dynamic fleet mitigation, and shared visitor/auth context"
       maxIPCacheSize="2000"
       slotLength="60"
       allowedRequestsPerSlot="20"
       numberOfSlots="6"
       shareOfRetainedFormerRequests="0"
       statusUri="/antidos-status"
       statusAllowedIPs="127\.0\.0\.1|::1|10\.20\.30\.\d+"
       statusPassword="changeMe-StatusReadToken-Min10Chars"
       mitigationAllowedIPs="127\.0\.0\.1|::1|10\.20\.30\.10"
       mitigationPassword="changeMe-MitigationWriteToken-Min10Chars"
       mitigationBypassPrivateIPs="true"
       mitigationBypassIPs="198\.51\.100\.\d+|203\.0\.113\.\d+"
       visitorCookieEnabled="true"
       visitorCookieName="_adv"
       visitorCookieSecret="changeMe-SharedFleetCookieSecret-Min16Chars"
       visitorCookieDomain="example.com"
       visitorCookieEnforceUserAgent="true"
       authTrackingMode="COOKIE"
       authCookieName="APP_SESSION_AUTH"
       authLoginPaths=".*/auth/callback$"
       maxAuthCacheSize="25000"
/>

<!-- LAYER 2: Non-Blocking Subnet Telemetry & Fleet Baseline
     - Observes all post-mitigation requests aggregated by /24 (IPv4) and /64 (IPv6).
     - Runs in non-blocking simulation/marking mode so it never impacts users.
     - Feeds the Collector with 5-minute subnet rollups, distinct-IP bitmasks
       (residential proxy detection), and returning/authenticated ratios
       inherited from Layer 1. -->
<Valve className="org.henbru.antidos.AntiDoSValve"
       monitorName="SUBNET-MONITORING"
       description="Non-blocking subnet telemetry and baseline aggregation for the Collector"
       relevantPaths=".*"
       maxIPCacheSize="20000"
       ipv4SubnetMask="/24"
       ipv6SubnetMask="/64"
       collectorIntegration="auto"
       activeSampleThreshold="5"
       slotLength="300"
       allowedRequestsPerSlot="10000"
       numberOfSlots="12"
       shareOfRetainedFormerRequests="0"
       monitorMode="MARKING"
       simulationMode="true"
/>

<!-- LAYER 3: Strict Per-IP Limiter for External Unauthenticated Traffic
     - Targets dynamic application endpoints (static assets excluded).
     - Skips authenticated sessions, private RFC 1918 networks, and trusted
       corporate/campus egress ranges.
     - Burst: 80 req / 20s (4.0 req/s). With retention factor 3 over 15 slots
       (5-minute memory), sustained scraping is throttled down to ~1.0 req/s. -->
<Valve className="org.henbru.antidos.AntiDoSValve"
       monitorName="EXTERNAL-UNAUTH-LIMITER"
       description="Stricter dynamic-route rate limit for external unauthenticated clients"
       alwaysAllowPrivateIPs="true"
       alwaysAllowedIPs="198\.51\.100\.\d+|203\.0\.113\.\d+"
       relevantPaths=".*"
       nonRelevantPaths=".*\.(css|js|png|jpe?g|gif|webp|svg|ico|woff2?)$"
       maxIPCacheSize="12000"
       numberOfSlots="15"
       slotLength="20"
       allowedRequestsPerSlot="80"
       shareOfRetainedFormerRequests="3"
       relevantAuthScope="UNAUTHENTICATED_ONLY"
/>

<!-- LAYER 4: Universal Per-IP Safety Ceiling (All Clients)
     - Applies to every IP address (including authenticated users and internal
       NAT gateways) on dynamic endpoints.
     - Burst: 180 req / 15s (12.0 req/s). With retention factor 1.5 over 16 slots
       (4-minute memory), allows ~4.8 req/s sustained per IP before blocking. -->
<Valve className="org.henbru.antidos.AntiDoSValve"
       monitorName="PER-IP-SAFETY-LIMITER"
       description="Universal per-IP upper ceiling protecting against runaway clients"
       relevantPaths=".*"
       nonRelevantPaths=".*\.(css|js|png|jpe?g|gif|webp|svg|ico|woff2?)$"
       maxIPCacheSize="12000"
       numberOfSlots="16"
       slotLength="15"
       allowedRequestsPerSlot="180"
       shareOfRetainedFormerRequests="1.5"
       simulationMode="false"
/>

<!-- LAYER 5: Global Last-Resort Surge Cap (Distributed DDoS Protection)
     - Aggregates all remaining external unauthenticated dynamic requests into
       a single server-wide counter (GLOBAL:ALL).
     - Caps anonymous server-wide surge load at 800 req / 10s (80 req/s) with
       zero retention so recovery is immediate once the wave subsides.
     - Authenticated users and internal networks remain unaffected. -->
<Valve className="org.henbru.antidos.AntiDoSValve"
       monitorName="GLOBAL-SURGE-CAP"
       description="Server-wide last-resort cap shedding distributed unauthenticated surges"
       alwaysAllowPrivateIPs="true"
       alwaysAllowedIPs="198\.51\.100\.\d+|203\.0\.113\.\d+"
       relevantPaths=".*"
       nonRelevantPaths=".*\.(css|js|png|jpe?g|gif|webp|svg|ico|woff2?)$"
       maxIPCacheSize="10"
       counterScope="GLOBAL"
       slotLength="10"
       allowedRequestsPerSlot="800"
       numberOfSlots="6"
       shareOfRetainedFormerRequests="0"
       relevantAuthScope="UNAUTHENTICATED_ONLY"
/>
```

##### Matching Collector Telemetry Rules (`collector-config.yaml`)

To avoid ingesting redundant active-client counters across all five layers, disable active collection globally and enable it **exclusively** on `SUBNET-MONITORING`. Security incidents (`BLOCKED` and `MARKED` events) are still collected from every valve in the pipeline:

```yaml
collector:
  default-valve-rules:
    collect-active: false      # Collect only BLOCKED/MARKED events from limiter & mitigation valves
    active-min-count: 10
    active-limit: 1000

  valve-rules:
    "SUBNET-MONITORING":
      collect-active: true     # Single clean source of subnet-level active telemetry
      active-min-count: 5      # Align with activeSampleThreshold="5"
      active-limit: 2000
```

---

### 3. Deterministic Safety Architecture

Automated blocking systems carry the risk of collateral damage if misconfigured. The Anti-DoS Autonomous Defense Engine is built around **8 deterministic safety guardrails** to ensure legitimate traffic is never disrupted:

```
+-----------------------------------------------------------------------------------+
|                        8 DETERMINISTIC SAFETY GUARDRAILS                          |
+-----------------------------------------------------------------------------------+
| 1. Whitelist Precedence    | alwaysAllowedIPs evaluated BEFORE dynamic blocks.     |
| 2. Zero Auth Sessions      | ANY authenticated request (authenticated > 0) exempts|
|                            | the subnet partition from autonomous mitigation.     |
| 3. Returning Visitor Ratio | Subnets with cookie returning ratio > max_ratio (5%) |
|                            | are protected against auto-blocking.                 |
| 4. Crawler & RFC1918 Bypas | Verified bots (Google, Bing) and private nets spared.|
| 5. Prefix Width Limits     | Hard limits (/16-/32 IPv4, /32-/128 IPv6).           |
| 6. Self-Expiring TTL       | In-memory leases with automatic eviction. No residue.|
| 7. Fleet Circuit Breaker   | Hard limit on active auto-rules (default: 100).      |
| 8. Fleet Emergency Flush   | One-click panic button immediately wipes all blocks. |
+-----------------------------------------------------------------------------------+
```

1. **`alwaysAllowedIPs` Ingress Precedence:**
   - Evaluated *before* dynamic CIDR checks in the Valve's Catalina request pipeline.
   - Internal load balancers, health checks, VPN exit nodes, payment provider callbacks, and corporate office ranges can **never** be locked out by dynamic rules.

2. **Zero Authenticated Sessions Safeguard:**
   - The Valve tracks user sessions via `authTrackingMode="COOKIE"` and login paths (`authLoginPaths`).
   - If even **a single authenticated request** (`authenticated_requests > 0`) is observed from a subnet in the telemetry window, that subnet is strictly disqualified from autonomous mitigation and flagged for operator review.

3. **Returning Visitor Ratio Firewall (`max_returning_ratio_pct`):**
   - Legitimate user pools (residential broadband providers, university campuses, mobile carrier CGNATs) accumulate returning cookies over time (`visitorCookieEnabled="true"`).
   - Distributed botnet carpet scrapers use disposable HTTP clients with near-zero cookie retention.
   - The engine computes:
     $$\text{Returning Ratio} = \frac{\text{Returning Requests}}{\text{Total Requests}} \times 100$$
   - If the ratio exceeds `max_returning_ratio_pct` (default: 5.0%), autonomous blocking is aborted to protect genuine human users.

4. **Crawler Feed & RFC 1918 Exclusions:**
   - IP ranges matching verified search engines (Googlebot, Bingbot) and private networks (RFC 1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and loopback) are automatically excluded.

5. **CIDR Prefix Boundaries:**
   - Enforced by both the Collector and the Valve's `mitigationMinPrefixV4` / `mitigationMinPrefixV6`.
   - Prevents catastrophic over-blocking (e.g. accidental submission of `/8`, `/0`, or carrier supernets).

6. **Bounded Self-Expiring In-Memory Leases:**
   - Every block carries a strict `expiresAt` timestamp and is capped by `mitigationMaxTtlSeconds` (default: 24 hours).
   - If the Collector crashes, loses network connectivity, or is decommissioned, all dynamic blocks automatically expire and vanish from the Valve's RAM. No permanent or stale firewall rules are left behind.

7. **Fleet-Wide Circuit Breaker Cap (`maxActiveRules`):**
   - Restricts the total number of simultaneous autonomous blocks across the fleet (default: 100).
   - Prevents cascading runaway blocking during massive, multi-vector DDoS events and alerts administrators to intervene manually.

8. **Fleet Emergency Flush (Instant Reversion Panic Button):**
   - If an unexpected block or operator configuration mistake occurs, the `/mitigation` dashboard provides an instant **🚨 Emergency Flush (Revoke All)** action.
   - When confirmed, all active rules are marked `REVOKED` in the database, audited as `EMERGENCY_FLUSH`, and an empty block set (`action=replace`, `blocks=""`) is pushed immediately to all Valves across the entire fleet—clearing every in-memory dynamic block in milliseconds and instantly reopening traffic.

---

### 4. Administrator Rollout Playbook: In 3 Steps

Deploying autonomous defense follows a structured verification path:

#### Step 1: Baseline Verification
1. Add `mitigationPassword` to Tomcat's `server.xml` and restart Tomcat.
2. Add `mitigation-token` to `collector-config.yaml` and restart the Collector.
3. Open **Mitigation (`/mitigation`)** in the Collector dashboard. Verify that the **Targeted Valves** counter reflects your mitigation-enabled instances.
4. Perform a manual single IP test block (e.g. 5-minute TTL on a test IP) and verify immediate HTTP 429 response. Revoke the test block.

#### Step 2: Simulation Mode (Dry-Run Auditing)
1. In `collector-config.yaml` (or via the UI drawer in `/mitigation`), set:
   * `enabled: true`
   * `dry-run: true`
2. Subscribe to **Browser Notifications** by clicking the bell icon (`🔔`) in the top navigation bar and granting browser notification permissions.
3. Allow the system to run through peak traffic and overnight hours.
4. Inspect the **Mitigation Audit Trail** (`/mitigation`). Review all entries marked `AUTO_WOULD_BLOCK` and `AUTO_WOULD_EXTEND` to verify that detected ASNs and subnets represent genuine attacks and that no legitimate user pools are targeted.

#### Step 3: Activation of Live Autonomous Defense
1. Once satisfied with the simulation results, open `/mitigation` and toggle **Dry-Run Mode** to **Off**.
2. The Autonomous Defense Engine will now push live dynamic blocks to the Valves whenever a qualifying attack occurs.
3. Active blocks appear under **Active Rule Batches** and **Deterrence Monitor**, where their deterrence state (`OBSERVING`, `PERSISTENT`, `DETERRED`) can be tracked in real-time.
4. In the event of an unintended block or emergency, click **🚨 Emergency Flush (Revoke All)** in the active mitigations card to immediately clear all dynamic blocks across the entire fleet in milliseconds.

---

### 5. Webhook Alerting (Slack & Generic Webhooks via `/notifications`)

The Collector includes a built-in asynchronous multi-target notification dispatcher (`NotificationDispatcherService`) managed via **`/notifications`**:

* **Zero Third-Party SDK Dependencies:** Built natively using Java 25 `HttpClient` and non-blocking asynchronous dispatch. Even if a remote webhook endpoint is slow or unreachable, Collector polling and mitigation pipelines remain completely non-blocking.
* **Targets & Rules:** Define unlimited named targets (`SLACK` formatted with attachments/`mrkdwn` or `GENERIC_JSON`) with optional `env:VAR_NAME` secret references, and attach granular rules covering mitigation, server health, traffic surges, daily reports, and heartbeats with cooldowns, digest batching, quiet hours, and server scope filters.
* **Sensitive Token Masking:** Target URLs with private tokens (such as Slack webhook secrets) are automatically masked in log files and UI summaries (e.g. `https://hooks.slack.com/services/T00000000/...`).
* **Live Testing & Delivery Log:** Verify webhook delivery directly from `/notifications` (**Send Test** in `FULL` mode, **Queue Test** in `OPERATOR` mode for `HEADLESS` execution) and inspect status codes in the persistent delivery log.

---

## Configuration Reference (`application.yaml` & `collector-config.yaml`)

All parameters can be configured via `collector-config.yaml` or overridden via environment variables:

### Core Polling, Mode & Retention Settings

| YAML Property (`collector.*`) | Environment Variable | Default | Description |
|---|---|---|---|
| `config-file` | `COLLECTOR_CONFIG_FILE` | `collector-config.yaml` | Name or path of the endpoint configuration file. |
| `mode` | `COLLECTOR_MODE` | `FULL` | Operational mode: `FULL` (UI + background workers), `HEADLESS` (background workers only, no HTTP server), `OPERATOR` (UI + scoped operational writes, no background workers), or `VIEWER` (strict read-only UI/API). |
| `viewer-migrate-on-startup` | `COLLECTOR_VIEWER_MIGRATE_ON_STARTUP` | `false` | Allows Flyway startup migrations when booting in `VIEWER` or `OPERATOR` mode (disabled by default to keep snapshots untouched). |
| `demo-mode` | `COLLECTOR_DEMO_MODE` | `false` | Boots the built-in simulated multi-node fleet against an isolated `antidos-collector-demo.db` database (mutually exclusive with `HEADLESS`, `OPERATOR`, and `VIEWER`). |
| `demo-instance-count` | `COLLECTOR_DEMO_INSTANCE_COUNT` | `1` | Number of simulated Tomcat instances spawned per server tier when `demo-mode: true`. |
| `poll-interval-seconds` | `COLLECTOR_POLL_INTERVAL_SECONDS` | `15` | Default polling interval in seconds across all monitored endpoints. |
| `parallel-fleet-polling` | `COLLECTOR_PARALLEL_FLEET_POLLING` | `true` | Concurrently poll fleet endpoints in parallel using Java 25 Virtual Threads. |
| `slow-poll-threshold-ms` | `COLLECTOR_SLOW_POLL_THRESHOLD_MS` | `1000` | Endpoint response time threshold in ms before triggering a `WARNING` poll log entry. |
| `max-catch-up-slots-per-poll` | `COLLECTOR_MAX_CATCH_UP_SLOTS_PER_POLL` | `2` | Maximum missed slots a valve is permitted to backfill per poll cycle to prevent request avalanches on lagging servers. |
| `max-catch-up-lag-slots` | `COLLECTOR_MAX_CATCH_UP_LAG_SLOTS` | `6` | Maximum backlog horizon before ancient missed slots are safely dropped during recovery. |
| `endpoint-poll-timeout-ms` | `COLLECTOR_ENDPOINT_POLL_TIMEOUT_MS` | `25000` | Hard deadline in ms for polling all valves on a single endpoint node before skipping remaining valves. |
| `host-concurrency-timeout-seconds` | `COLLECTOR_HOST_CONCURRENCY_TIMEOUT_SECONDS` | `15` | Maximum wait time in seconds for the host-level semaphore ensuring at most 1 active request per host. |
| `retention-days` | `COLLECTOR_RETENTION_DAYS` | `30` | Retention horizon (in days) for security incidents (`BLOCKED`/`MARKED` events) and completed slot snapshots. |
| `active-event-retention-hours` | `COLLECTOR_ACTIVE_EVENT_RETENTION_HOURS` | `24` | Short-term retention (in hours) for high-volume benign `ACTIVE` client events. |
| `active-event-cleanup-cron` | `COLLECTOR_ACTIVE_EVENT_CLEANUP_CRON` | `0 15 * * * *` | Cron schedule for the hourly purge of expired `ACTIVE` events. |
| `poll-log-retention-days` | `COLLECTOR_POLL_LOG_RETENTION_DAYS` | `1` | Retention period (in days) for the polling audit trail (`poll_event_log`). |
| `entity-retention-days` | `COLLECTOR_ENTITY_RETENTION_DAYS` | `60` | Retention period (in days) for unreferenced/orphan network entities. |
| `user-agent-retention-days` | `COLLECTOR_USER_AGENT_RETENTION_DAYS` | `60` | Retention period (in days) for inactive `dim_user_agent` profiles without manual overrides, operator notes, or `mitigation_ua_rules` references. Low-volume profiles (`<= low-activity-rollup-max-requests`) are pruned earlier after `low-activity-rollup-retention-days`. |

### Fleet Endpoints (`collector.endpoints[]`)

Each entry under `collector.endpoints` defines one monitored Tomcat node exposing an `AntiDoSValve` status endpoint:

| YAML Property (`collector.endpoints[].*`) | Default | Description |
|---|---|---|
| `name` | *(required)* | Unique server identifier displayed across dashboards, reports, and APIs (e.g. `Edge-Node-01`). |
| `group` | *(falls back to `name`)* | Optional logical HA / reporting group shared by redundant nodes (e.g. `public-web`). Used by Daily Reports and MCP `groups` filters for maintenance-safe outage detection and per-group block rates. |
| `url` | *(required)* | Full HTTP(S) URL of the Valve's `statusUri` endpoint (e.g. `http://10.0.1.10:8080/antidos-status`). |
| `token` | *(optional)* | Read token matching `statusPassword` on the Tomcat Valve (sent as `Authorization: Bearer <token>`). |
| `mitigation-url` | *(falls back to `url`)* | Optional per-server override when the Valve exposes dynamic mitigation on a separate `mitigationUri` path (e.g. `/antidos-mitigate`). |
| `mitigation-token` | *(falls back to `collector.mitigation-token`, then `token`)* | Optional per-server write token matching `mitigationPassword` on the target Valve. |
| `poll-intermediate-slots` | `false` | When `true`, also polls the currently active, in-progress time slot in addition to completed slots (`slot=previous`) for near-real-time visibility at slightly higher polling cost. |
| `enabled` | `true` | Enables or disables polling for this endpoint without removing it from `collector-config.yaml`. |
| `valves` | *(all valves)* | Optional allowlist of Valve names to poll on this node. Accepts plain strings (e.g. `"SUBNET-MONITORING"`) or objects with per-endpoint telemetry overrides (`name`, `collect-active`, `active-min-count`, `active-limit`). Omit or leave empty to poll every discovered Valve. |

### Telemetry & Active Tracking Rules (3-Tier Valve Rule Cascade)

Security incidents (`BLOCKED` and `MARKED` events) are **always** ingested from every polled Valve. Collection of benign `ACTIVE` client counters (used for baseline analytics, subnet rollups, and residential-proxy detection) is controlled through a **3-tier precedence cascade**:

1. **Endpoint-level override:** `collector.endpoints[].valves[]` (object entry with `name` + rule fields)
2. **Fleet-wide valve-name rule:** `collector.valve-rules.<valveName>` (applies across all servers to matching Valve names)
3. **Global fallback:** `collector.default-valve-rules` (fleet-wide default)

> [!NOTE]
> **Valve Name Matching & Implicit Activation:** Lookup in `collector.valve-rules` and `endpoints[].valves` is case-insensitive and uses relaxed matching (ignoring spaces, hyphens, and underscores) so Spring Boot's YAML key normalization never breaks names with spaces; wrap keys in brackets (e.g. `"[SUBNET MONITORING]":`) to preserve exact spaces in `/system`. Setting `active-min-count > 0` without explicitly specifying `collect-active` implicitly enables `collect-active: true`; setting `active-min-count <= 0` always disables active collection.

| YAML Property | Default | Description |
|---|---|---|
| `collect-active` | `false` | Enables ingestion of `ACTIVE` client/subnet counters for matching Valves. When `false`, the Collector sends `activeLimit=0` to minimize Valve CPU, payload size, and database growth while still fetching all `BLOCKED`/`MARKED` events. |
| `active-min-count` | `10` | Minimum request count in a slot required for an active client or subnet to be returned by the Valve (`?activeMinCount=...`) and persisted by the Collector. Filters out single-request background noise. Values `<= 0` disable active collection. |
| `active-limit` | `"1000"` | Maximum number of active client/subnet entries fetched per slot from the Valve (`?activeLimit=...`) when `collect-active: true`. Accepts a positive integer (e.g. `500`, `2000`) or `"all"` for uncapped retrieval. Acts as a safety cap protecting Valve response time, network transfer, and Collector memory during high-cardinality traffic spikes. Ignored (sent as `0`) when `collect-active: false`. |

### Internal & Campus Networks (`collector.internal-networks[]`)

Defines corporate, campus, VPN, or intranet IP ranges that should be classified as `INTERNAL_NETWORK` across all views, rollups, and heuristics—protecting them from autonomous mitigation, block recommendations, and User-Agent bot scoring:

| YAML Property (`collector.internal-networks[].*`) | Default | Description |
|---|---|---|
| `cidr` | *(required)* | IPv4/IPv6 CIDR range or wildcard notation (e.g. `198.51.100.0/24` or `198.51.100.*`). |
| `name` | *(optional)* | Human-readable label shown on network badges and reports (e.g. `Corporate Campus`). |
| `description` | *(optional)* | Optional notes describing the network segment (e.g. `HQ Office, Campus WLAN & VPN`). |

### Subnet & Resource Rollup Settings

| YAML Property (`collector.*`) | Environment Variable | Default | Description |
|---|---|---|---|
| `rollup-enabled` | `COLLECTOR_ROLLUP_ENABLED` | `true` | Enables scheduled aggregation of client events into subnet time buckets. |
| `rollup-window-minutes` | `COLLECTOR_ROLLUP_WINDOW_MINUTES` | `60` | Duration of each subnet rollup bucket in minutes (typically 15 or 60). |
| `resource-rollup-window-minutes` | `COLLECTOR_RESOURCE_ROLLUP_WINDOW_MINUTES` | `5` | Time-bucket resolution in minutes (`1..60`) for persistent server resource telemetry rollups (CPU, JVM Heap, Tomcat Threads, GC overhead). |
| `rollup.cron` | `COLLECTOR_ROLLUP_CRON` | `0 */15 * * * *` | Cron schedule triggering the rollup aggregation catch-up job. |
| `rollup.cleanup-cron` | `COLLECTOR_ROLLUP_CLEANUP_CRON` | `0 30 3 * * *` | Cron schedule triggering nightly retention cleanup and tiered rollup compaction. |
| `rollup-retention-days` | `COLLECTOR_ROLLUP_RETENTION_DAYS` | `30` | Full retention horizon (in days) for security incident rollups and substantial traffic. |
| `low-activity-rollup-retention-days` | `COLLECTOR_LOW_ACTIVITY_ROLLUP_RETENTION_DAYS` | `7` | Retention horizon (in days) for benign long-tail rollups with zero blocks and minimal requests. |
| `low-activity-rollup-max-requests` | `COLLECTOR_LOW_ACTIVITY_ROLLUP_MAX_REQUESTS` | `5` | Request count threshold (inclusive) below which incident-free rollups qualify for Tier 1 7-day compaction. |

### Baseline Surge & Anomaly Detection

| YAML Property (`collector.*`) | Environment Variable | Default | Description |
|---|---|---|---|
| `surge-min-requests` | `COLLECTOR_SURGE_MIN_REQUESTS` | `1000` | De minimis 24-hour volume threshold (requests) required before a subnet can trigger a High Surge alert. |
| `surge-multiplier-alert` | `COLLECTOR_SURGE_MULTIPLIER_ALERT` | `5.0` | Multiplier above 30-day historical baseline required to trigger High Surge categorization. |

### Active Fleet Mitigation & Autonomous Defense

| YAML Property (`collector.*`) | Environment Variable | Default | Description |
|---|---|---|---|
| `mitigation-token` | `COLLECTOR_MITIGATION_TOKEN` | `null` | Shared write secret matching `mitigationPassword` on the target Valve(s) for pushing dynamic CIDR blocks (`POST`). Can also be overridden per endpoint via `endpoints[].mitigation-token` and `endpoints[].mitigation-url`. |
| `default-mitigation-ttl-minutes` | `COLLECTOR_DEFAULT_MITIGATION_TTL_MINUTES` | `60` | Default TTL duration (in minutes) for newly created dynamic CIDR blocks before they automatically self-expire. |
| `auto-mitigation.enabled` | `COLLECTOR_AUTO_MITIGATION_ENABLED` | `false` | Master switch for the Autonomous Defense Engine. |
| `auto-mitigation.dry-run` | `COLLECTOR_AUTO_MITIGATION_DRY_RUN` | `true` | Simulation mode: audits decisions as `AUTO_WOULD_BLOCK` and `AUTO_WOULD_EXTEND` in the mitigation audit trail without altering live Valve rules. |
| `auto-mitigation.carpet-min-subnets` | `COLLECTOR_AUTO_MITIGATION_CARPET_MIN_SUBNETS` | `8` | Minimum active `/24` or `/64` subnets belonging to a single ASN required to qualify as a horizontal carpet attack. |
| `auto-mitigation.carpet-min-requests` | `COLLECTOR_AUTO_MITIGATION_CARPET_MIN_REQUESTS` | `5000` | Aggregate request volume threshold across the attacking ASN subnets within the lookback window. |
| `auto-mitigation.carpet-min-requests-per-subnet` | `COLLECTOR_AUTO_MITIGATION_CARPET_MIN_REQUESTS_PER_SUBNET` | `20` | Minimum requests a single subnet must have produced within the lookback window to be auto-blocked. Rotating residential proxy botnets send only a handful of requests per `/24` before moving on; blocking such subnets afterwards has no effect but consumes rule capacity. `0` disables the filter. |
| `auto-mitigation.carpet-window-hours` | `COLLECTOR_AUTO_MITIGATION_CARPET_WINDOW_HOURS` | `1` | Evaluation lookback window (in hours) across persistent subnet rollups for carpet attack detection. |
| `auto-mitigation.protected-asns` | `COLLECTOR_AUTO_MITIGATION_PROTECTED_ASNS` | `8075,16509,14618,15169,13335` | Comma-separated list of protected ASNs exempt from autonomous ASN-wide blocking. |
| `auto-mitigation.blocked-asns` | `COLLECTOR_AUTO_MITIGATION_BLOCKED_ASNS` | `""` | Comma-separated list of explicitly blacklisted ASNs (e.g. `64512,64513`) whose observed unauthenticated subnets are always eligible for autonomous blocking (still subject to zero-auth and returning-visitor safety guards). |
| `auto-mitigation.max-returning-ratio-pct` | `COLLECTOR_AUTO_MITIGATION_MAX_RETURNING_RATIO_PCT` | `5.0` | Maximum returning visitor cookie ratio (%) permitted for autonomous blocking. Protects legitimate residential ISP and mobile carrier CGNAT pools from collateral blocks. |
| `auto-mitigation.max-authenticated-requests` | `COLLECTOR_AUTO_MITIGATION_MAX_AUTHENTICATED_REQUESTS` | `0` | Fixed maximum count of authenticated requests permitted across an ASN within the lookback window to qualify as a carpet attack candidate. Subnets with authenticated requests are never blocked. |
| `auto-mitigation.max-active-rules` | `COLLECTOR_AUTO_MITIGATION_MAX_ACTIVE_RULES` | `100` | Circuit breaker cap limiting the maximum number of concurrent autonomous dynamic rules across the fleet. Capacity is allocated by priority (highest per-subnet request volume first). When the cap is reached, autonomous rules that have not blocked a single request since activation (10-minute observation phase elapsed) are released to make room for stronger candidates. |
| `auto-mitigation.default-ttl-minutes` | `COLLECTOR_AUTO_MITIGATION_DEFAULT_TTL_MINUTES` | `60` | Initial block lease duration (in minutes) assigned to autonomous dynamic CIDR blocks. |
| `auto-mitigation.auto-extend-persistent` | `COLLECTOR_AUTO_MITIGATION_AUTO_EXTEND_PERSISTENT` | `true` | Proactively extends persistent attackers (`PERSISTENT` deterrence state) near expiration. |
| `auto-mitigation.max-extension-hours` | `COLLECTOR_AUTO_MITIGATION_MAX_EXTENSION_HOURS` | `12` | Maximum cumulative lifetime cap (in hours) permitted for an autonomously extended rule. |

### Alerting & Webhook Notifications (`collector.notification.*`)

Webhook targets and alert rules are managed live via **`/notifications`**. Transport timeouts and delivery log retention can be tuned via `application.yaml` / `collector-config.yaml`:

| YAML Property (`collector.*`) | Environment Variable | Default | Description |
|---|---|---|---|
| `notification.delivery-log-retention-days` | `COLLECTOR_NOTIFICATION_LOG_RETENTION_DAYS` | `7` | Retention period (in days) for persisted webhook delivery log records (`notification_delivery_log`). |
| `notification.connect-timeout-seconds` | `COLLECTOR_NOTIFICATION_CONNECT_TIMEOUT_SECONDS` | `5` | TCP/TLS connect timeout (in seconds) for outbound webhook deliveries. |
| `notification.request-timeout-seconds` | `COLLECTOR_NOTIFICATION_REQUEST_TIMEOUT_SECONDS` | `8` | HTTP request timeout (in seconds) waiting for webhook endpoint responses. |
| `notification.allow-private-targets` | `COLLECTOR_NOTIFICATION_ALLOW_PRIVATE_TARGETS` | `false` | SSRF protection toggle. By default (`false`), webhook targets must use `https://` and resolve to public internet addresses (loopback, RFC 1918 private ranges, IPv6 ULA, and link-local/metadata addresses are blocked). Enable (`true`) only in local development or trusted internal setups where webhooks target a local/private service over `http://` or `https://` (link-local / cloud metadata addresses remain always blocked). |

### SQLite Storage Maintenance & Compaction

| YAML Property (`collector.*`) | Environment Variable | Default | Description |
|---|---|---|---|
| `auto-vacuum-enabled` | `COLLECTOR_AUTO_VACUUM_ENABLED` | `true` | Automatically executes SQLite `VACUUM` during nightly maintenance if threshold is exceeded. |
| `vacuum-threshold-bytes` | `COLLECTOR_VACUUM_THRESHOLD_BYTES` | `52428800` (50 MB) | Reclaimable freelist space threshold in bytes before automatic vacuum is performed. |

### Operational Reporting & Daily Status Thresholds (`collector.daily-report.*`)

| YAML Property (`collector.*`) | Environment Variable | Default | Description |
|---|---|---|---|
| `report-enabled` | `COLLECTOR_REPORT_ENABLED` | `true` | Enables automatic nightly aggregation of operational reports into `daily_reports`. |
| `report.cron` | `COLLECTOR_REPORT_CRON` | `0 0 1 * * *` | Cron schedule (daily at 01:00 AM) compiling the operational markdown report. |
| `daily-report.elevated-block-rate-pct` | `COLLECTOR_REPORT_ELEVATED_BLOCK_RATE_PCT` | `2.0` | Per-group net block rate (%) threshold classifying a day as `ELEVATED`. |
| `daily-report.attack-mitigated-block-rate-pct` | `COLLECTOR_REPORT_ATTACK_MITIGATED_BLOCK_RATE_PCT` | `10.0` | Per-group net block rate (%) threshold classifying a day as `ATTACK_MITIGATED` when resources stayed healthy. |
| `daily-report.degraded-block-rate-pct` | `COLLECTOR_REPORT_DEGRADED_BLOCK_RATE_PCT` | `25.0` | Per-group net block rate (%) threshold contributing to `DEGRADED` status. |
| `daily-report.critical-block-rate-pct` | `COLLECTOR_REPORT_CRITICAL_BLOCK_RATE_PCT` | `50.0` | Per-group net block rate (%) threshold classifying a day as `CRITICAL`. |
| `daily-report.degraded-error-poll-rate-pct` | `COLLECTOR_REPORT_DEGRADED_ERROR_POLL_RATE_PCT` | `0.5` | Collector error poll rate (%) triggering `DEGRADED` status. |
| `daily-report.critical-error-poll-rate-pct` | `COLLECTOR_REPORT_CRITICAL_ERROR_POLL_RATE_PCT` | `2.0` | Collector error poll rate (%) triggering `CRITICAL` status. |
| `daily-report.degraded-busy-threads-pct` | `COLLECTOR_REPORT_DEGRADED_BUSY_THREADS_PCT` | `65.0` | Sustained Tomcat busy-thread utilization (%) triggering `DEGRADED` status. |
| `daily-report.critical-busy-threads-pct` | `COLLECTOR_REPORT_CRITICAL_BUSY_THREADS_PCT` | `85.0` | Sustained Tomcat busy-thread utilization (%) triggering `CRITICAL` status. |
| `daily-report.degraded-gc-overhead-pct` | `COLLECTOR_REPORT_DEGRADED_GC_OVERHEAD_PCT` | `8.0` | Sustained JVM GC overhead (%) triggering `DEGRADED` status. |
| `daily-report.critical-gc-overhead-pct` | `COLLECTOR_REPORT_CRITICAL_GC_OVERHEAD_PCT` | `15.0` | Sustained JVM GC overhead (%) triggering `CRITICAL` status. |
| `daily-report.sustained-resource-minutes` | `COLLECTOR_REPORT_SUSTAINED_RESOURCE_MINUTES` | `15` | Minimum consecutive minutes of elevated resource load required before downgrading daily status (ignores brief restart spikes). |
| `daily-report.min-group-outage-minutes` | `COLLECTOR_REPORT_MIN_GROUP_OUTAGE_MINUTES` | `5` | Minimum simultaneous outage duration (minutes) across all nodes in an HA group before marking `CRITICAL` outage. |
| `daily-report.unprotected-blacklist-min-requests` | `COLLECTOR_REPORT_UNPROTECTED_BLACKLIST_MIN_REQUESTS` | `500` | Minimum 24h requests from a blacklisted ASN without active mitigation before flagging it in the Daily Report. |

### IP Enrichment & Threat Intelligence (`collector.enrichment.*`)

| YAML Property | Environment Variable | Default | Description |
|---|---|---|---|
| `enabled` | `COLLECTOR_ENRICHMENT_ENABLED` | `true` | Enables asynchronous IP metadata enrichment (GeoIP, ASN, threat classification). |
| `ttl-days` | `COLLECTOR_ENRICHMENT_TTL_DAYS` | `30` | Metadata validity TTL in days; expired records are queued for re-resolution. |
| `asn-database-path` | - | `null` | Path to offline MMDB binary database for ASN lookups (DB-IP Lite or MaxMind). |
| `country-database-path` | - | `null` | Path to offline MMDB binary database for country lookups. |
| `custom-datacenter-asns-file` | - | `custom-datacenter-asns.txt` | Path to custom ASN classification overlay file (`+12345` to add, `-64512` to exclude). |
| `custom-datacenter-asns` | - | `[]` | Optional inline YAML list of additional numeric ASNs to classify as `DATACENTER` (merged with `custom-datacenter-asns-file`). |
| `crawler-sync-enabled` | `COLLECTOR_CRAWLER_SYNC_ENABLED` | `true` | Enables automatic synchronization of official search engine and AI crawler IP ranges. |
| `crawler-sync-cron` | - | `0 0 4 * * *` | Daily sync cron schedule (04:00 AM). |
| `crawler-retry-cron` | - | `0 15 * * * *` | Hourly retry cron schedule for transient feed failures. |
| `crawler-sync-max-attempts` | - | `3` | Maximum consecutive HTTP retry attempts per feed during a sync run before marking the feed failed. |
| `crawler-sync-retry-backoff-ms` | - | `5000` | Backoff delay in milliseconds between transient HTTP retries when fetching a crawler feed. |
| `crawler-feeds.<key>` | - | *(built-in feeds)* | Map of feed definitions merged with defaults in `application.yaml`. Each entry accepts `name`, `category` (`SEARCH_ENGINE`, `AI_CRAWLER`, `PRIVACY_RELAY`, `TOR_EXIT_NODE`), `url`, and `enabled` (override `enabled: false` to disable a default feed). |

### Security, AI Guardrails & Collector Self-Protection (`collector.security.*`, `collector.self-protection.*`)

| YAML Property (`collector.*`) | Environment Variable | Default | Description |
|---|---|---|---|
| `security.require-auth-for-read` | `COLLECTOR_REQUIRE_AUTH_FOR_READ` | `true` | Enforces token or session authentication on `/api/v1/**` read endpoints (fail-closed outside loopback/demo). |
| `security.api-enabled` | `COLLECTOR_API_ENABLED` | `true` | Enables or disables `/api/v1/**` REST endpoints (Web UI sessions remain available). |
| `security.allow-query-token` | `COLLECTOR_ALLOW_QUERY_TOKEN` | `false` | Allows `?token=...` query parameter authentication on `/api/v1/**`. Disabled by default to prevent static tokens from leaking into access logs and `Referer` headers; prefer `Authorization: Bearer` or `X-AntiDoS-Token`. |
| `security.cookie-secure` | `COLLECTOR_COOKIE_SECURE` | `auto` | Controls the `Secure` attribute on `_adc_session` / `_adc_csrf` cookies (`auto` follows `request.isSecure()`, `true` forces `Secure` behind a TLS-terminating reverse proxy, `false` disables it). When running behind a reverse proxy, also configure `server.forward-headers-strategy: framework`. |
| `security.session-ttl-seconds` | `COLLECTOR_SESSION_TTL_SECONDS` | `28800` | Lifetime in seconds (`>= 60`) of signed `_adc_session` browser login cookies (default: 8 hours). |
| `security.max-auth-failures` | `COLLECTOR_MAX_AUTH_FAILURES` | `5` | Consecutive failed token or `/login` attempts from a single IP before triggering a temporary HTTP `429` lockout. |
| `security.auth-lockout-seconds` | `COLLECTOR_AUTH_LOCKOUT_SECONDS` | `300` | Duration in seconds (`>= 10`) of the auth brute-force lockout window. |
| `security.tokens[]` | - | `[]` | List of named authentication tokens (`name`, `role`: `ADMIN`/`OPERATOR`/`AI_AGENT`/`VIEWER`, `token`, `enabled`). |
| `security.ai-guardrails.max-ttl-minutes` | `COLLECTOR_AI_MAX_TTL_MINUTES` | `120` | Maximum TTL (in minutes) an `AI_AGENT` token may assign or extend on dynamic mitigation rules. |
| `security.ai-guardrails.max-blocks-per-hour` | `COLLECTOR_AI_MAX_BLOCKS_PER_HOUR` | `20` | Hourly rate limit on dynamic block creations/extensions executed by `AI_AGENT` tokens. |
| `security.ai-guardrails.min-reason-length` | `COLLECTOR_AI_MIN_REASON_LENGTH` | `15` | Minimum character length required for the `reason` justification supplied by `AI_AGENT` mutations. |
| `security.ai-guardrails.allow-asn-batch-block` | `COLLECTOR_AI_ALLOW_ASN_BATCH_BLOCK` | `false` | Controls whether `AI_AGENT` tokens may invoke `/api/v1/mitigation/asn-block`. |
| `security.ai-guardrails.min-ipv4-prefix` | `COLLECTOR_AI_MIN_IPV4_PREFIX` | `24` | Broadest IPv4 CIDR prefix (`16..32`) an `AI_AGENT` token is allowed to block. |
| `security.ai-guardrails.min-ipv6-prefix` | `COLLECTOR_AI_MIN_IPV6_PREFIX` | `48` | Broadest IPv6 CIDR prefix (`32..128`) an `AI_AGENT` token is allowed to block. |
| `security.headers.enabled` | - | `true` | Master switch for browser security response headers (`X-Frame-Options`, `X-Content-Type-Options`, CSP, etc.). |
| `security.headers.csp-mode` | `COLLECTOR_SECURITY_HEADERS_CSP_MODE` | `ENFORCE` | Content-Security-Policy enforcement mode: `ENFORCE`, `REPORT_ONLY`, or `OFF`. |
| `security.headers.hsts-enabled` | `COLLECTOR_SECURITY_HEADERS_HSTS_ENABLED` | `true` | Emits `Strict-Transport-Security` (HSTS) on HTTPS requests (`request.isSecure()`). |
| `security.headers.hsts-max-age-seconds` | `COLLECTOR_SECURITY_HEADERS_HSTS_MAX_AGE_SECONDS` | `31536000` | `max-age` directive (in seconds) for the HSTS header (default: 1 year). |
| `self-protection.enabled` | `COLLECTOR_SELF_PROTECTION_ENABLED` | `true` | Registers an embedded `AntiDoSValve` inside the Collector's own Tomcat HTTP server. |
| `self-protection.monitor-name` | `COLLECTOR_SELF_PROTECTION_MONITOR_NAME` | `Collector-Self-Protection` | Monitor name assigned to the embedded self-protection Valve. |
| `self-protection.slot-length` | `COLLECTOR_SELF_PROTECTION_SLOT_LENGTH` | `60` | Time slot duration in seconds for Collector self-protection rate limiting. |
| `self-protection.number-of-slots` | `COLLECTOR_SELF_PROTECTION_NUMBER_OF_SLOTS` | `5` | Number of historical slots retained by the embedded Valve. |
| `self-protection.allowed-requests-per-slot` | `COLLECTOR_SELF_PROTECTION_ALLOWED_REQUESTS_PER_SLOT` | `600` | Maximum dynamic requests allowed per IP/subnet per slot before returning HTTP `429`. |
| `self-protection.share-of-retained-former-requests` | `COLLECTOR_SELF_PROTECTION_RETAINED_SHARE` | `0.25` | Carry-over retention factor (`0.0..1.0`) from previous slots for the embedded Valve. |
| `self-protection.max-ip-cache-size` | `COLLECTOR_SELF_PROTECTION_MAX_IP_CACHE_SIZE` | `10000` | Maximum tracked client counters (`>= 100`) in the embedded Valve. |
| `self-protection.ipv4-subnet-mask` | `COLLECTOR_SELF_PROTECTION_IPV4_MASK` | `32` | IPv4 aggregation prefix length (`1..32`; default `32` = per IP). |
| `self-protection.ipv6-subnet-mask` | `COLLECTOR_SELF_PROTECTION_IPV6_MASK` | `64` | IPv6 aggregation prefix length (`1..128`; default `64` = per `/64` subnet). |
| `self-protection.non-relevant-paths` | `COLLECTOR_SELF_PROTECTION_NON_RELEVANT_PATHS` | `.*\.(css\|js\|png\|jpg\|jpeg\|gif\|ico\|woff\|woff2\|svg)$` | Regex for static Collector UI assets excluded from self-protection counting. |
| `self-protection.always-allow-private-ips` | `COLLECTOR_SELF_PROTECTION_ALWAYS_ALLOW_PRIVATE_IPS` | `false` | Exempts private/loopback RFC 1918/4193 IPs from Collector self-protection rate limits when `true`. |
| `self-protection.status-uri` | - | `null` *(disabled)* | Optional diagnostic status URI path (e.g. `/internal-self-status`) to expose the embedded Valve's own status dashboard. |

### Authoritative Browser Version Intelligence (`collector.browser-reference.*`)

| YAML Property | Environment Variable | Default | Description |
|---|---|---|---|
| `enabled` | `COLLECTOR_BROWSER_REFERENCE_ENABLED` | `true` | Enables authoritative browser release ground truth for User-Agent analytics. |
| `chrome-api-url` | `COLLECTOR_BROWSER_CHROME_API_URL` | `https://versionhistory.googleapis.com/...` | Google Version History API endpoint for Chromium/Edge channels. |
| `firefox-api-url` | `COLLECTOR_BROWSER_FIREFOX_API_URL` | `https://product-details.mozilla.org/...` | Mozilla Product Details API endpoint for Firefox channels. |
| `safari-versions` | `COLLECTOR_BROWSER_SAFARI_VERSIONS` | *empty* *(uses bundled baseline)* | Optional override list (up to 5 versions) for OS-bound Apple Safari releases. When omitted or empty, the bundled `browser-versions-baseline.json` matrix is used automatically and updated with each Collector release. Set this only if you need to override Safari versions between Collector upgrades (e.g. `27.3.1,27.2,26.6.1,18.6,17.6`). |
| `sync-interval-hours` | `COLLECTOR_BROWSER_SYNC_INTERVAL_HOURS` | `24` | Background synchronization interval (in hours) for upstream vendor feeds. |

### User-Agent 3-Pillar Heuristic & Memory (`collector.user-agent-heuristics.*`)

Thresholds defined here serve as baseline defaults and can be overridden live in the Web UI under `/analytics?tab=useragents` (persisted in `system_settings`; restricted to `FULL` mode):

| YAML Property | Default | Description |
|---|---|---|
| `internal-immunity-min-ratio-pct` | `5.0` | Minimum percentage of traffic from `PRIVATE_NETWORK` / `INTERNAL_NETWORK` to grant `IMMUNE_INTERNAL`. |
| `internal-immunity-min-requests` | `100` | Absolute internal request volume threshold granting `IMMUNE_INTERNAL` regardless of share. |
| `search-engine-immunity-min-ratio-pct` | `50.0` | Minimum share of verified `SEARCH_ENGINE` IP feed requests to grant `IMMUNE_SEARCH_ENGINE`. |
| `auth-immunity-min-sample-ratio-pct` | `1.0` | Minimum authenticated sample ratio (%) for Stage-0 `IMMUNE_AUTHENTICATED` exemption. |
| `auth-immunity-min-slot-ratio-pct` | `2.0` | Minimum slot-level `authenticated_count` share (%) for Stage-0 `IMMUNE_AUTHENTICATED` exemption. |
| `spread-min-requests` | `2500` | Pillar 1 minimum external unauthenticated request volume. |
| `spread-min-subnets` | `100` | Pillar 1 minimum distinct `/24` or `/64` subnets. |
| `spread-min-asns` | `20` | Pillar 1 minimum distinct Autonomous Systems. |
| `spread-max-avg-slot-requests` | `10.0` | Pillar 1 maximum average requests per slot identifying low-and-slow proxy distribution. |
| `spread-min-version-lag-majors` | `2` | Pillar 1 minimum browser major version lag (combined with ultra-spread scale). |
| `correlated-min-requests` | `2000` | Pillar 2 minimum external request volume for Guilt-by-Association evaluation. |
| `correlated-min-incident-ratio-pct` | `30.0` | Pillar 2 minimum rate-limiting incident event share (%). |
| `correlated-min-mitigated-asn-ratio-pct` | `40.0` | Pillar 2 minimum request share originating from ASNs with active or recent mitigations (%). |
| `correlated-min-ua-mismatch-ratio-pct` | `20.0` | Pillar 2 minimum request share with Visitor-Cookie User-Agent mismatches (%). |
| `datacenter-min-requests` | `1500` | Pillar 3 minimum external unauthenticated request volume. |
| `datacenter-min-ratio-pct` | `80.0` | Pillar 3 minimum request share from datacenter or Tor ASNs (%). |

### Endpoint Forensics & URL Hotspot Analysis (`collector.endpoint-analytics.*`)

| YAML Property (`collector.*`) | Environment Variable | Default | Description |
|---|---|---|---|
| `endpoint-analytics.default-exclude-automated` | `COLLECTOR_ENDPOINT_ANALYTICS_DEFAULT_EXCLUDE_AUTOMATED` | `true` | Default state of the 'Exclude Automated Background Services' toggle in dashboard & API. |
| `endpoint-analytics.default-exclude-internal` | `COLLECTOR_ENDPOINT_ANALYTICS_DEFAULT_EXCLUDE_INTERNAL` | `false` | Default state of the 'Exclude Internal Networks' toggle. |
| `endpoint-analytics.internal-threshold-percent` | `COLLECTOR_ENDPOINT_ANALYTICS_INTERNAL_THRESHOLD_PERCENT` | `90.0` | Traffic share (%) above which an endpoint is classified as internal. |
| `endpoint-analytics.excluded-prefixes` | - | `[/display, /api/room, /sync, /health, /healthz, /actuator, /ping, /status]` | Path prefixes excluded when automated service filtering is active (e.g. digital door displays, CMS sync, health probes). |

---

## Relational Database Schema & Data Model

The database separates real-time transient telemetry, persistent subnet aggregations, daily operational summaries, and normalized network intelligence:

```
 +------------------------+             +------------------------+
 |  endpoint_heartbeats   |             |     poll_event_log     |
 +------------------------+             +------------------------+
 | PK server_id           |<- - - - - - | PK id                  |
 |    url, is_online      |  (logical)  |    server_id, status   |
 +-----------+------------+             |    blocked/marked/     |
             | 1                        |    active_ingested     |
             | (logical)                +------------------------+
             +-------------------------+
             | N                       | N
 +-----------v------------+  +---------v--------------+
 |    monitored_valves    |  |     slot_snapshots     |
 +------------------------+  +------------------------+
 | PK id                  |  | PK id                  |
 | UQ (server, valve_name)|  | UQ (server, valve, key)|
 |    monitor_mode        |  |    total_requests      |
 |    simulation_mode     |  |    active_counters     |
 |    visitor/auth_track  |  |    blocked_counters    |
 +------------------------+  |    marked_counters     |
                             +-----------+------------+
                                         | 1
                                         | (logical)
                                         | N
 +---------------------------------------v-----------------------+
 |                         client_events                         |
 +---------------------------------------------------------------+
 | PK id                                                         |
 | UQ (server_id, valve_name, slot_key, client_key)              |
 |    request_count, retained_count, is_locked                   |
 |    status ('BLOCKED' | 'MARKED' | 'ACTIVE')                   |
 |    returning_count, authenticated_count                       |
 |    ip_version, cidr_prefix, ip_v4_start/end, ip_v6_start/end   |
 |    subnet_group, asn, as_org, country_code, client_type       |
 |    sample_method, sample_uri, sample_user_agent               |
 | FK entity_id -------------------------------------------+     |
 +-----------+---------------------------------------------|-----+
             |                                             |
             | aggregated into                             | N
             | (15/60 min windows)                         | 1
             v                                             v
 +-----------------------------------+     +---------------------+
 |       client_subnet_rollups       |     |   network_entity    |
 +-----------------------------------+     +---------------------+
 | PK id                             |     | PK id               |
 | UQ (bucket_start, server, valve,  |     | UQ client_key       |
 |     subnet_group)                 |     |    ip_v4_start/end  |
 |    total/active/blocked/          |     |    subnet_group     |
 |    marked_requests                |     |    asn, as_org      |
 |    returning/authenticated_reqs   |     |    client_type      |
 |    distinct/min/max_clients       |     +----------+----------+
 |    asn, as_org, client_type       |                | 1
 +-----------+-----------------------+                |
             | 1                                      |
             +-----------------------+                |
             |                       |                |
             | computed into (30d)   | N              | N
             v                       v                v
 +-----------------------+  +----------------+  +---------------------+
 |    subnet_profiles    |  | dim_user_agent |  | network_entity_match|
 +-----------------------+  +----------------+  +---------------------+
 | PK subnet_group       |  | PK id          |  | PK id               |
 |    first/last_seen_at |  | UQ ua_hash_256 |  | FK entity_id        |
 |    days_dormant       |  |    ua_hash_32  |  | FK range_id         |
 |    baseline_daily_avg |  |    auto_verdict|  +----------+----------+
 |    peak_daily_reqs    |  | manual_override|             | N
 |    total/last_24h_reqs|                                 |
 |    total/24h_blocked  |  +-----------------------+      | 1
 |    total/24h_marked   |  |     daily_reports     |  +---v-----------------+
 |    24h_returning/auth |  +-----------------------+  |     intel_range     |
 |    last_24h_surge     |  | PK report_date        |  +---------------------+
 |    asn, client_type   |  |    status, total_reqs |  | PK id               |
 +-----------------------+  |    total_blocked      |  | FK source_key       |
                            |    total_marked       |  |    cidr, category   |
 +-----------------------+  |    peak_req/blk/mrk_s |  +----------+----------+
 |  network_annotations  |  |    markdown_content   |             | N
 +-----------------------+  +-----------------------+             | 1
 | PK id                 |                             +----------v----------+
 | UQ (target_type, key) |  +-----------------------+  |    intel_source     |
 |    category, title    |  |       asn_info        |  +---------------------+
 |    markdown_notes     |  +-----------------------+  | PK source_key       |
 +-----------------------+  | PK asn                |  |    display_name     |
                            |    as_org, category   |  |    category, feed   |
 +------------------------+ +-----------------------+  +---------------------+
 |     crawler_feeds      |
 +------------------------+
 | PK id                  |
 |    feed_name, status   |
 |    etag, last_synced_at|
 +-----------+------------+
             | 1
             | N
 +-----------v------------+
 |     bot_ip_ranges      |
 +------------------------+
 | PK id, FK feed_id      |
 |    bot_name, cidr      |
 |    ip_v4/v6_start/end  |
 +------------------------+
```

### Key Tables Overview
1. **`endpoint_heartbeats`:** Real-time health, latency, online/offline status, and valve discovery per monitored server node.
2. **`monitored_valves`:** Persisted runtime configurations for each discovered Valve (`monitor_mode`, `simulation_mode`, rate-limit thresholds, slot duration, `visitor_cookie_enabled`, `auth_tracking_enabled`, and `relevant_auth_scope`).
3. **`slot_snapshots`:** Completed and active time slots per server and valve instance with total request counts, active counters, hard-blocked counters (`blocked_counters`, HTTP 429), and soft-marked/simulated counters (`marked_counters`).
4. **`client_events`:** Granular rate-limit events distinguishing hard blocks (`status = 'BLOCKED'`), soft-marking/simulation threshold hits (`status = 'MARKED'`), and tracked active clients (`status = 'ACTIVE'`). Stores numeric IPv4/IPv6 boundaries (`ip_v4_start`, `ip_v4_end`) for sub-millisecond range lookups, visitor cookie and authentication counters (`returning_count`, `authenticated_count`), and first-trigger request samples (`sample_method`, `sample_uri`, `sample_user_agent`).
5. **`client_subnet_rollups`:** Persistent time-bucket aggregations per `/24` (IPv4) or `/64` (IPv6) subnet partition tracking `total_requests`, `active_requests`, `blocked_requests`, `marked_requests`, returning visitor / authenticated ratios, distinct client counts, and botnet heuristic metrics.
6. **`subnet_profiles`:** Long-term frequency baselines (30-day lookback with dynamic 3-phase calibration), dormancy periods, 24-hour surge multipliers, lifetime and 24h blocked vs. marked request totals (`total_blocked_requests`, `last_24h_blocked_requests`, `total_marked_requests`, `last_24h_marked_requests`), and 24h visitor cookie / authentication ratios per subnet partition for rapid detection of dormant breakouts and residential proxy sweeps.
7. **`daily_reports`:** Permanent daily operational summaries (`report_date`, `status`, `total_requests`, `total_blocked`, `total_marked`, `peak_requests_per_sec`, `peak_blocked_per_sec`, `peak_marked_per_sec`, and rendered GFM `markdown_content`) archived prior to raw telemetry retention cleanup.
8. **`network_annotations`:** Persistent operator knowledge archive, threat notes, and verdict badges (`LEGITIMATE`, `INTERNAL`, `SUSPICIOUS`, `MALICIOUS`, `INFO`) assigned to specific Subnets or ASNs.
9. **`dim_user_agent` & `user_agent_hourly_rollups`:** Persistent User-Agent identity catalog (`user_agent_hash` SHA-256 + `ua_hash_32` 32-bit FNV-1a), lifetime and 24h telemetry counters, Stage-0/3-pillar `auto_verdict`, non-overwritable `manual_override` / `operator_note` overrides, and slim hourly evaluation snapshots retained for up to 30 days. Inactive `AUTO` profiles without notes or `mitigation_ua_rules` references are pruned after `user-agent-retention-days` (low-volume profiles earlier after `low-activity-rollup-retention-days`).
10. **`network_entity` & `network_entity_match`:** Normalized directory of enriched client IPs and subnets with ASN, geolocation, threat classification, and cross-references to matched threat intelligence ranges.
11. **`intel_source` & `intel_range`:** Threat intelligence directory containing verified CIDR blocks from search engine bots, commercial AI scrapers, and Tor exit relays.
12. **`asn_info`:** Autonomous System catalog caching organization names and datacenter / hosting provider classifications.
13. **`crawler_feeds` & `bot_ip_ranges`:** Automatic synchronization catalog for official bot feeds (Googlebot, Bingbot, OpenAI, Anthropic) with versioning and orphan pruning.
14. **`poll_event_log`:** Diagnostic audit trail tracking background ingestion cycles (`blocked_events_ingested`, `marked_events_ingested`, `events_ingested`), wire data transfer volume (`payload_bytes`), server-side JSON rendering time (`server_generation_ms`), communication latency, warnings, and recovery gap-fills.
15. **`mitigation_rules`, `mitigation_ua_rules` & `mitigation_audit_log`:** Persistent dynamic CIDR block rules (`mitigation_rules`), TTL-bounded 32-bit FNV-1a User-Agent block rules (`mitigation_ua_rules`), and the unified audit trail (`mitigation_audit_log` with `target_type` distinguishing `CIDR` vs. `USER_AGENT`) tracking manual, autonomous, simulation, and fleet synchronization events.

---

## REST & Forensics API

| Endpoint | Method | Role / Mode Requirement | Description |
|---|---|---|---|
| `/api/v1/fleet` | `GET` | Read auth (`require-auth-for-read`) | Fleet overview: online status, 24h request totals, active valves. |
| `/api/v1/valves` | `GET` | Read auth (`require-auth-for-read`) | Query live and persisted Valve runtime configurations across the fleet or filtered by node. |
| `/api/v1/valves/{valveName}` | `GET` | Read auth (`require-auth-for-read`) | Query detailed runtime configuration for a specific named Valve on a specific server node. |
| `/api/v1/rollups/subnets` | `GET` | Read auth (`require-auth-for-read`) | Retrieve persistent subnet rollups with botnet heuristics. |
| `/api/v1/rollups/subnets/aggregate` | `POST` | `ADMIN` + `FULL` mode | On-demand trigger to calculate completed rollup buckets. |
| `/api/v1/rollups/subnets/profiles/refresh` | `POST` | `ADMIN` + `FULL` mode | Refresh behavioral 30-day subnet baselines. |
| `/api/v1/reputation/blocked-ips` | `GET` | Read auth (`require-auth-for-read`) | Export blocked IP addresses as a plain text blocklist for firewall ingest or JSON. |
| `/api/v1/poll-log` | `GET` | Read auth (`require-auth-for-read`) | Paginated query of polling audit log entries. |
| `/api/v1/notes` | `GET` / `POST` | Read auth / Write (`ADMIN`, `OPERATOR`, `AI_AGENT`) | List or create/update ASN and subnet investigative annotations. |
| `/api/v1/notes/{id}` | `GET` / `DELETE` | Read auth / Human write (`ADMIN`, `OPERATOR`) | Retrieve or delete an annotation (deletion forbidden for `AI_AGENT`). |
| `/api/v1/reports` | `GET` | Read auth (`require-auth-for-read`) | List persisted operational daily reports (`?limit=30`). |
| `/api/v1/reports/{date}` | `GET` | Read auth (`require-auth-for-read`) | Retrieve daily report Markdown and operator note for `YYYY-MM-DD`. |
| `/api/v1/reports/{date}/note` | `POST` / `DELETE` | Write / Human write | Add or delete daily report notes (`AI_AGENT` always appends cleanly). |
| `/api/v1/reports/generate` | `POST` | Write (`ADMIN`, `OPERATOR`, `AI_AGENT`) | Generate a report when raw telemetry is available (`409` if telemetry expired). |
| `/api/v1/mitigation/rules` | `GET` | Read auth (`require-auth-for-read`) | List currently active dynamic CIDR mitigation rules and mitigation-capable valves. |
| `/api/v1/mitigation/alerts` | `GET` | Read auth (`require-auth-for-read`) | Fetch autonomous mitigation alerts since `sinceId`. |
| `/api/v1/mitigation/preflight` | `POST` | Read auth / Authenticated caller | Dry-run preflight collateral-damage check for candidate CIDRs. |
| `/api/v1/mitigation/block` | `POST` | Write (`ADMIN`, `OPERATOR`, `AI_AGENT`) | Create or extend a dynamic CIDR block (strictly guarded for `AI_AGENT`). |
| `/api/v1/mitigation/asn-block` | `POST` | Write (`ADMIN`, `OPERATOR`, optionally `AI_AGENT`) | Block candidate subnets of an ASN (disabled for `AI_AGENT` unless allowed). |
| `/api/v1/mitigation/{id}/extend` | `POST` | Write (`ADMIN`, `OPERATOR`, `AI_AGENT` owner) | Extend rule TTL (`AI_AGENT` restricted to `AI_AGENT`-sourced rules and TTL cap). |
| `/api/v1/mitigation/{id}/revoke` | `POST` | Write (`ADMIN`, `OPERATOR`, `AI_AGENT` owner) | Revoke rule (`AI_AGENT` restricted to `AI_AGENT`-sourced rules). |

---

## Authentication, Multi-Token RBAC, Self-Protection & AI Guardrails

### 1. Multi-Token Role Model & Mode Intersection
Configure named tokens under `collector.security.tokens` using tokens generated by `generate-token`:
```yaml
collector:
  security:
    require-auth-for-read: true
    api-enabled: true
    session-ttl-seconds: 28800
    max-auth-failures: 5
    auth-lockout-seconds: 300
    tokens:
      - name: "soc-lead"
        role: ADMIN
        token: "<hex-token>"
        enabled: true
      - name: "soc-operator"
        role: OPERATOR
        token: "<hex-token>"
        enabled: true
      - name: "triage-bot"
        role: AI_AGENT
        token: "<hex-token>"
        enabled: true
      - name: "dashboard-tv"
        role: VIEWER
        token: "<hex-token>"
        enabled: true
```
The effective authorization is always the **intersection** of `collector.mode` and the authenticated token's role:
- **`ADMIN`** + **`FULL`** mode: full system, poller/enrichment/maintenance, operational, and UI access.
- **`OPERATOR`** (or `OPERATOR` mode): operational notes, daily reports, and manual/API mitigation (`preflight`, `block`, `extend`, `revoke`), without system-admin settings.
- **`AI_AGENT`**: permitted only through the guarded `/api/v1/{notes,reports,mitigation}/**` endpoints; Web-UI form mutations are rejected (`403`), audit entries are tagged `AI_AGENT:<token-name>`, and safety limits apply automatically.
- **`VIEWER`** (or `VIEWER` mode): strictly read-only; no token role can bypass `collector.mode: VIEWER`.

### 2. Fail-Closed API Defaults & Web-UI Session Cookie
- **Read API (`require-auth-for-read: true` by default):** Once any enabled token exists in `collector.security.tokens`, all `/api/v1/**` read and write endpoints require `Authorization: Bearer <token>`, `X-AntiDoS-Token: <token>`, `?token=<token>`, or a valid browser session cookie. If no tokens are configured yet, non-loopback non-demo API read requests fail closed (`401`).
- **Operational Write APIs (`/api/v1/{notes,reports,mitigation}/**`):** Strictly fail-closed even on `localhost` — `POST`/`DELETE` operational endpoints reject requests (`401`) unless at least one token is configured and the caller is authenticated.
- **Browser Session Login (`/login`, `/logout`):** Unauthenticated Web-UI requests redirect to `/login` (`HX-Redirect` for HTMX requests) when tokens are configured. Valid tokens issue an HMAC-SHA256 signed `HttpOnly` `SameSite=Lax` cookie (`_adc_session`) re-validated against currently configured active tokens on every request.

### 3. Collector Self-Protection (`AntiDoSValve` + Auth Lockout)
- **Embedded Valve (`collector.self-protection`):** Registers `AntiDoSValve` inside Collector's own embedded Tomcat container (default `enabled: true`, `allowed-requests-per-slot: 600` per 60s slot, `max-ip-cache-size: 10000`, static assets excluded). Floods are rejected early at Tomcat with HTTP `429`.
- **Auth Brute-Force Lockout:** Repeated invalid token or `/login` failures from the same IP (`request.getRemoteAddr()`) trigger an automatic temporary HTTP `429` lockout (`max-auth-failures: 5`, `auth-lockout-seconds: 300`).

### 4. AI-Agent Safety Guardrails (`collector.security.ai-guardrails`)
When authenticated as `AI_AGENT`:
- **Bounded Scope & TTL:** Enforces minimum CIDR specificity (`min-ipv4-prefix: 24`, `min-ipv6-prefix: 48`), caps block & extension durations (`max-ttl-minutes: 120`), and requires descriptive justification (`min-reason-length: 15`).
- **Collateral-Damage Refusal:** Any preflight critical warning (`hasCriticalWarnings()`) causes `422 COLLATERAL_DAMAGE_RISK` and cannot be bypassed via `forceOverride=true`.
- **Hourly Rate Limit & ASN Guard:** Enforces `max-blocks-per-hour: 20` across AI actions and blocks ASN batch blocking by default (`allow-asn-batch-block: false`).
- **Ownership & Human-Work Preservation:** `AI_AGENT` may extend or revoke only `AI_AGENT`-sourced mitigation rules (`403 OWNERSHIP_VIOLATION` on manual/auto rules), cannot delete annotations or daily report notes (`403 AI_DELETE_FORBIDDEN`), and cannot overwrite existing human-authored annotations without `append=true` (`409 HUMAN_NOTE_PROTECTED`).

### 5. Browser Security Headers & Content-Security-Policy (`collector.security.headers`)
The Collector adds browser security headers to every response:

| Header | Value | Purpose |
|---|---|---|
| `X-Content-Type-Options` | `nosniff` | Stops browsers from guessing content types. |
| `X-Frame-Options` + CSP `frame-ancestors` | `DENY` / `'none'` | The dashboard cannot be embedded in another page, which prevents clickjacking of action buttons such as *Revoke* or *Emergency Flush*. |
| `Referrer-Policy` | `same-origin` | URLs (which can carry query parameters such as `?token=` on `/api/v1`) are not sent to other sites. |
| `Permissions-Policy` | camera, microphone, geolocation, payment disabled | Switches off browser features the dashboard never uses. |
| `Content-Security-Policy` | see below | Limits what a page may load or contact. |

**Dashboard CSP:** `default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`. JSON endpoints (`/mcp`, `/api/v1/**`) use `default-src 'none'; frame-ancestors 'none'`.

| YAML Property (`collector.*`) | Default | Description |
|---|---|---|
| `security.headers.enabled` | `true` | Master switch for all headers above. |
| `security.headers.csp-mode` | `ENFORCE` | `ENFORCE` (default) sends `Content-Security-Policy` and blocks violations. `REPORT_ONLY` sends `Content-Security-Policy-Report-Only` for console-only diagnostics without blocking. `OFF` sends no CSP (the other headers stay active). |

**Troubleshooting / staged testing:** if you introduce custom reverse-proxy injections or browser extensions that conflict with the enforced policy, temporarily switch to `csp-mode: REPORT_ONLY` to inspect violations in the browser developer console, or `OFF` to disable only the CSP header while keeping the other security headers active.

**What this protects against and what it does not:**
* It blocks loading scripts, styles or frames from other hosts, sending data to other hosts (fetch/XHR, images, form posts), plugin content, and `<base>` hijacking. An injected script therefore cannot easily send data out or pull in further code.
* It does **not** stop an injected *inline* script from running on the page, because the dashboard templates still use inline scripts, inline event handlers, and inline styles (`'unsafe-inline'`). Output escaping (HTML, Markdown, and JSON embedded in pages) remains the primary protection against script injection. Removing `'unsafe-inline'` would require a nonce-based policy and a refactoring of the templates.
* Embedding the dashboard in another page (for example an `<iframe>` on a status portal) is intentionally not possible.
* `Strict-Transport-Security` (HSTS) is not sent by the Collector. Configure it on the TLS-terminating reverse proxy.

---

## Model Context Protocol (MCP) Forensic Interface (`/mcp`)

The Collector exposes a built-in, zero-dependency **Model Context Protocol (MCP)** Streamable HTTP endpoint at `/mcp` supporting both the stateless **`2026-07-28`** protocol core (`server/discover`, `Mcp-Method`/`Mcp-Name` transport header verification, `structuredContent`) and legacy session-based revisions (`2025-11-25`, `2025-06-18`, `2025-03-26`, and `2024-11-05`) so external AI assistants, IDE agents, and local LLM toolchains can inspect fleet telemetry, run expert diagnostics, and query the embedded forensics runbook directly.

### 1. Local Offline Analysis (`VIEWER` Mode) vs. Networked Access
* **Local `VIEWER` Snapshot Analysis (Zero-Config Loopback):**
  ```bash
  java -jar collector/target/anti-dos-collector-2.5.0.jar viewer /path/to/snapshot.db
  ```
  When no `collector.security.tokens` are configured, loopback requests (`127.0.0.1` / `::1`) to `http://localhost:8090/mcp` are accepted automatically in strict read-only mode (`PRAGMA query_only=ON`). Non-loopback requests and unauthenticated cross-origin browser requests (`Origin` outside loopback) are rejected (`401`/`403`) to prevent DNS-rebinding attacks.
* **Networked / Multi-User Instances (`OPERATOR` or `FULL` Mode):**
  Once any enabled token is configured under `collector.security.tokens`, `/mcp` enforces `Authorization: Bearer <token>` or `X-AntiDoS-Token: <token>` authentication (`401 UNAUTHORIZED` JSON on missing/invalid tokens; `?token=` query parameters are disabled on `/mcp` to prevent token leakage in access logs) and respects `collector.mode` and token role boundaries (such as `VIEWER` or `AI_AGENT`).
  > [!WARNING]
  > **Reverse Proxy Deployments:** If the Collector sits behind a local reverse proxy (e.g., Nginx/Apache on `127.0.0.1`), `request.getRemoteAddr()` appears as loopback. Always configure `collector.security.tokens` on proxied or shared hosts so `/mcp` requires authentication.

### 2. Configuration (`collector.mcp.*`)

| YAML Property (`collector.*`) | Environment Variable | Default | Description |
|---|---|---|---|
| `mcp.enabled` | `COLLECTOR_MCP_ENABLED` | `true` | Enables or disables the `/mcp` Streamable HTTP endpoint (`403 Forbidden` when disabled). |
| `mcp.audit-log-enabled` | `COLLECTOR_MCP_AUDIT_LOG_ENABLED` | `true` | Emits structured single-line logs via the `MCP_AUDIT` logger for all MCP RPC calls, rejections, latencies, and response sizes. |
| `mcp.sql-tool-enabled` | `COLLECTOR_MCP_SQL_TOOL_ENABLED` | `true` | Enables or disables the guarded read-only `execute_forensic_sql` tool. |
| `mcp.sql-allowed-roles` | `COLLECTOR_MCP_SQL_ALLOWED_ROLES` | *(all roles)* | Token roles (`ADMIN`, `OPERATOR`, `AI_AGENT`, `VIEWER`) allowed to use `execute_forensic_sql`. Roles that are not listed do not see the tool and receive `FORBIDDEN` when calling it. Omitted or empty means all roles. Requests without a token (loopback access while no tokens are configured) are never role-restricted. See [Restricting Free-Form SQL by Role, and Residual Risks](#4-restricting-free-form-sql-by-role-and-residual-risks). |
| `mcp.sql-allowed-in-demo-mode` | `COLLECTOR_MCP_SQL_ALLOWED_IN_DEMO_MODE` | `false` | Keeps `execute_forensic_sql` disabled in `collector.demo-mode=true` unless explicitly opted in. |
| `mcp.sql-query-timeout-seconds` | `COLLECTOR_MCP_SQL_QUERY_TIMEOUT_SECONDS` | `10` | Hard JDBC statement + active cancellation watchdog timeout in seconds (`1..60`). |
| `mcp.sql-max-rows` | `COLLECTOR_MCP_SQL_MAX_ROWS` | `200` | Maximum number of rows returned per SQL query (`1..1000`). |
| `mcp.sql-max-cell-chars` | `COLLECTOR_MCP_SQL_MAX_CELL_CHARS` | `500` | Maximum character length per returned cell before truncation (`64..8000`). |
| `mcp.sql-max-result-bytes` | `COLLECTOR_MCP_SQL_MAX_RESULT_BYTES` | `1048576` | Result byte budget and SQLite `SQLITE_LIMIT_LENGTH` cap (`65536..16777216`). |
| `mcp.max-concurrent-requests` | `COLLECTOR_MCP_MAX_CONCURRENT_REQUESTS` | `2` | Maximum concurrent MCP tool/resource executions (`1..16`). |
| `mcp.max-response-chars` | `COLLECTOR_MCP_MAX_RESPONSE_CHARS` | `0` | Optional global character cap for MCP tool JSON responses (`0` disables the cap; positive values are clamped to `2000..500000`). Clients can override this per URL or header without changing server config. |
| `mcp.tool-profile` | `COLLECTOR_MCP_TOOL_PROFILE` | `full` | Tool advertisement profile (`full` or `compact` for small-context local LLMs). |
| `mcp.datasource.isolated-pool-enabled` | `COLLECTOR_MCP_DATASOURCE_ISOLATED_POOL_ENABLED` | `true` | Uses a dedicated read-only pool (`SQLite OPEN_READONLY` or PostgreSQL `READ ONLY` session) isolated from Collector ingestion. |
| `mcp.datasource.url` | `COLLECTOR_MCP_DATASOURCE_URL` | *(primary URL)* | Optional dedicated JDBC URL (for example a PostgreSQL read-replica) for MCP forensic SQL queries. |
| `mcp.datasource.username` | `COLLECTOR_MCP_DATASOURCE_USERNAME` | *(primary user)* | Optional dedicated read-only PostgreSQL role (e.g. `antidos_readonly` with `SELECT`-only grants on telemetry tables, excluding `system_settings` via `REVOKE SELECT ON system_settings FROM antidos_readonly`). |
| `mcp.datasource.password` | `COLLECTOR_MCP_DATASOURCE_PASSWORD` | *(primary pass)* | Password for the optional dedicated MCP read-only database user. |
| `mcp.datasource.max-pool-size` | `COLLECTOR_MCP_DATASOURCE_MAX_POOL_SIZE` | `2` | Maximum connections in the isolated MCP forensic SQL pool (`1..8`). |

#### Per-Client Response Size Override (Unsloth Studio & Small-Context MCP Clients)
Some MCP clients (such as Unsloth Studio with its 16,000-character tool-output cutoff) truncate raw tool JSON if a response exceeds their client limit, which breaks JSON parsing for the model. Instead of setting `collector.mcp.max-response-chars` globally for every client, each client can specify its own character budget directly when registering the MCP server:

* **URL Query Parameter (works in any MCP client UI):**
  ```text
  http://127.0.0.1:8090/mcp?maxResponseChars=15000
  ```
  (Alias `?maxChars=15000` is also supported. Pass `?maxResponseChars=0` to disable a server-wide global cap for a high-context client.)
* **HTTP Header (optional):**
  ```text
  X-MCP-Max-Response-Chars: 15000
  ```
* **Precedence:** Per-request query parameter / `X-MCP-Max-Response-Chars` header > session-level value captured on `initialize` (including `params.capabilities.experimental.maxResponseChars`) > global `collector.mcp.max-response-chars`. Authentication tokens must still be sent via `Authorization: Bearer <token>` or `X-AntiDoS-Token` (`?token=` remains disabled on `/mcp`).
* When a response would exceed the caller's effective `maxResponseChars`, the Collector compacts arrays or truncates rows gracefully into valid JSON with `"truncated": true` and a hint to narrow filters (`servers`, `date`, `hours`, `limit`), while never bypassing `mcp.sql-max-rows` or `mcp.sql-max-result-bytes`.

### 3. Exposed MCP Capabilities & Observability
* **Resources & Templates (`resources/list`, `resources/templates/list`, `resources/read`):**
  * `antidos://runtime/environment`: Active Collector mode, SQL dialect (`SQLITE` / `POSTGRESQL`), dialect-specific time-filter examples, dataset timestamp horizon (`recommendedReferenceTime` for offline snapshots), monitored Valve configurations, and retention settings.
  * `antidos://schema/catalog`: Relational table reference, IPv4 integer / IPv6 upper-64-bit hex storage rules, and live row counts per Collector table.
  * `antidos://docs/forensics/full`, `antidos://docs/forensics/toc`, and `antidos://docs/forensics/{section}`: Raw Markdown sections extracted dynamically from `DB_FORENSICS_GUIDE.md`.
  * `antidos://knowledge/annotations`: Persisted operator ASN/subnet verdicts and Markdown notes.
  * `antidos://reports/recent`, `antidos://reports/{date}`, and `antidos://reports/{date}/{section}`: Permanent daily reports (history beyond the rollup retention). `recent` lists key figures of the latest reports, `{date}` (YYYY-MM-DD) returns one report's key figures and section list (anchor, title, size), and `{date}/{section}` returns one section as Markdown. A full report can be tens of kilobytes, so sections are read one at a time: a read returns at most 6,000 characters (append `?offset=N` to continue), and over-long table cells (free text such as mitigation reasons) are shortened to 160 characters. The same data is available through the tool `get_forensic_reference` with `topic='report_toc'` and `topic='report_section'` (`date`, `section`, `offset`) for clients with weak resource support. Sections are derived from the report's `##` headings, so new or renamed report sections appear automatically.
* **Investigation Prompts (`prompts/list`, `prompts/get`):**
  * `overview_triage`, `investigate_false_positives`, `hunt_stealth_botnets`, and `diagnose_client_issue` (for example, diagnosing `203.0.113.42` on `/portal/course/catalog` or `/api/v1/search`).
* **Curated Read-Only Tools (`tools/list`, `tools/call`):**
  * `get_collector_overview`, `run_advisor_diagnostics`, `diagnose_block` (exposing the 6-stage `BlockDiagnosisService` for IP/CIDR `198.51.100.0/24` / `203.0.113.42`, User-Agent, and application paths), `compare_traffic_windows` (compares recent incident hourly rates against the preceding baseline window), `summarize_traffic_timeline` (ready-made per-hour or per-day request/block totals for the fleet or for one ASN, subnet, or client type over up to 30 days, with an optional Top-N breakdown by ASN, subnet, or client type; use it instead of SQL for time-series questions such as "activity of AS64512 over the last 6 days"; note that rollups of benign long-tail subnets are purged after `low-activity-rollup-retention-days`, so older periods are lower bounds), `query_subnet_rollups` (filterable by ASN e.g. `64512`; returns single rows, not sums), `query_subnet_profiles`, `analyze_endpoints`, `analyze_user_agents`, `list_network_notes_and_reports`, `preflight_mitigation_check`, and `get_forensic_reference` (supports `environment`, `schema`, `runbook_toc`, `runbook_section`, `annotations`, `report_toc`, `report_section`, and `sql_predicates` to generate copyable integer/hex IP and dialect-aware timestamp `WHERE` clauses for `cidr`).
  * **Snapshot Time-Anchoring:** When `referenceTime` is omitted on a copied historical snapshot whose latest telemetry is older than 2 hours, all time-windowed forensic tools automatically anchor their lookback window to the snapshot's latest timestamp instead of wall-clock `now`.
  * **Server Groups (`groups` Filter & `VIEWER` Snapshot Caveat):** When endpoints define an optional `group` in `collector-config.yaml`, `get_collector_overview` and `antidos://runtime/environment` expose `serverGroups` (with per-group `online`/`total` counts and `HEALTHY`/`DEGRADED`/`OUTAGE` status), `query_server_resources` includes `group` in `perServerSummary`, and all server-scoped tools accept `groups: [...]` alongside `servers: [...]`. Because server groups live in `collector-config.yaml` rather than the database, they are omitted in `VIEWER` snapshot mode unless the local `collector-config.yaml` matches the inspected snapshot's server names (pass `--spring.config.additional-location=file:/path/to/collector-config.yaml` if needed, or filter by `servers: [...]`).
* **System Status Telemetry (`/system`) & `MCP_AUDIT` Logging:**
  * Displays observed MCP client identities (`clientInfo` / `User-Agent` and authenticated actor), per-tool invocation counts, average/max payload byte sizes, truncation counts, average/max latencies, SQL fallback percentage (highlighting when agents rely heavily on ad-hoc SQL), isolated pool status, the last 50 unified MCP RPC calls (curated tools, resource reads, prompt fetches, and argument/protocol rejections), and the last 25 forensic SQL executions, with live 5-second HTMX polling and counter reset controls (`MCP_AUDIT` logger outputs structured single-line audit events).
* **Guarded Read-Only SQL Sandbox (`execute_forensic_sql`):**
  * Accepts only a single `SELECT`, `WITH`, or `EXPLAIN` (`SELECT`/`WITH`, without `ANALYZE`) statement, rejects semicolon chaining, dollar-quoting, escape-strings, bracketed identifiers, side-effect functions (`setval`, `pg_advisory_lock`, `set_config`, `zeroblob`, etc.), and mutating/administrative keywords (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `CREATE`, `ATTACH`, `VACUUM`, `PRAGMA`, `INTO`, etc.), and executes on a read-only database session (`PRAGMA query_only = ON` + `SQLITE_LIMIT_LENGTH` on SQLite, `setAutoCommit(false)` + `SET TRANSACTION READ ONLY` + `rollback()` on PostgreSQL) with active watchdog cancellation, byte budget, and row/cell bounds.
  * **Information-disclosure guards:** SQLite `pragma_*` table-valued functions (in any spelling: unquoted, quoted, with or without parentheses, schema-qualified) are rejected because `pragma_database_list` would reveal the database file path. PostgreSQL server-configuration catalogs (`pg_settings`, `pg_file_settings`, `pg_hba_file_rules`, `pg_shadow`, `pg_authid`, `pg_stat_activity`, etc.) and `current_setting()` are rejected as well. `WITH RECURSIVE` is rejected to rule out unbounded recursion; plain CTEs remain available. Schema discovery is available through `get_forensic_reference(topic="schema")` and `sqlite_master`.
  * **Self-correcting SQL errors:** When a query fails with an unknown column or table, the error text lists the real columns of the tables used (or similar table names) and suggests the snake_case name for camelCase identifiers copied from tool results (for example `subnetGroup` → `subnet_group`), so an AI client can fix the query in one retry.
* **Untrusted-Telemetry Handling:**
  * Sampled request methods, URIs and User-Agent strings originate from internet clients. The Collector normalizes them on ingestion to printable ASCII with length caps (identical to the Valve's own rule, so Valve data and User-Agent hashes are unchanged) and keeps characters such as `<`, `>`, `"` and `&` as forensic evidence. Safe rendering is enforced at every output: HTML escaping in templates, HTML-safe JSON for embedded chart data, and a Markdown renderer for notes and reports that escapes raw HTML (only `<br>` is allowed) and permits only `http`, `https`, and `mailto` link and image URLs.
  * The MCP server instructions tell AI clients to treat such fields as untrusted data (never as instructions) and to use only MCP tools to access Collector data instead of opening database files through filesystem or shell tools.

### 4. Restricting Free-Form SQL by Role, and Residual Risks
`execute_forensic_sql` gives an AI client far more freedom than the curated tools. By default it is open to every token role (and to any loopback caller while no tokens are configured), which is convenient for local analysis of copied snapshots. Once tokens are in use you can narrow it down:

```yaml
collector:
  mcp:
    # Only these roles see and may call execute_forensic_sql; everybody else uses the curated tools.
    sql-allowed-roles: [ADMIN, OPERATOR, VIEWER]
```
Environment variable form: `COLLECTOR_MCP_SQL_ALLOWED_ROLES=ADMIN,OPERATOR,VIEWER`. Roles that are not listed do not see the tool in `tools/list`, receive a `FORBIDDEN` error if they call it anyway (recorded in the **Recent MCP Activity** table and the `MCP_AUDIT` log), and `/system` shows the restriction as an `SQL Roles: ...` badge. `sql-tool-enabled: false` disables the tool for everyone.

**Suggested split:** give raw SQL to roles used for human-driven analysis (`ADMIN`, `OPERATOR`, `VIEWER`) and keep it away from the `AI_AGENT` role, which is the one intended to act (notes, mitigations) and therefore the most exposed to instructions hidden in attacker-controlled data such as User-Agent strings. An acting agent then works only through curated tools with fixed, bounded behavior.

**Risks that remain even with the hardening and the role restriction:**
* **The default is open.** Until `sql-allowed-roles` is set, any valid token (including `VIEWER` and `AI_AGENT`) and any loopback caller without tokens can run free-form read-only SQL. Behind a local reverse proxy every request appears as loopback, so always configure `collector.security.tokens` on shared or proxied hosts.
* **Read access is broad.** The sandbox guarantees read-only execution, a timeout, and row/byte limits, but it cannot restrict *which rows or columns* of the allowed tables are returned. Client IP addresses, User-Agents, sampled URIs, notes, and daily reports are all readable. `system_settings` and `flyway_schema_history` are blocked, but the database file itself still contains everything: **a copied snapshot contains the configured notification webhook URL** (a secret). Clear the webhook in the UI before copying a snapshot to another machine, and think twice before connecting a cloud-hosted model, because query results leave your infrastructure.
* **The SQL guard is a denylist.** Keyword, function, and catalog denylists are defense in depth on top of the read-only connection; they are not a formal proof. For PostgreSQL, use a dedicated read-only role (`collector.mcp.datasource.username`) with `SELECT` grants on the forensic tables only, so the database itself enforces the boundary.
* **Resource use.** A permitted token can still run expensive queries (for example large joins) until the timeout hits. The concurrency cap (`mcp.max-concurrent-requests`) and the isolated two-connection pool bound the impact on the Collector but do not prevent a noticeable load spike.
* **Prompt injection is mitigated, not solved.** Attacker-controlled text (User-Agent, URI) can contain instructions aimed at an AI client. The server instructions tell clients to treat such values as data, but a model may still be misled in its analysis. Roles limit what a misled client can do; keep human review in the loop before any mitigation is applied.
* **Role restriction is only as strong as token handling.** Tokens shared between several tools or people cannot be told apart in the audit trail (`MCP_AUDIT`, **Observed MCP Clients**).

---

## Outbound Webhook Notifications & HTTP Proxy (`HEADLESS` + `OPERATOR`)

Multi-target Slack and generic JSON webhook notifications are configured in the web UI at **`/notifications`** (editable in both **`FULL`** and **`OPERATOR`** modes, read-only in **`VIEWER`**). Outbound HTTP requests are dispatched **exclusively** by instances with background processing enabled (**`FULL`** and **`HEADLESS`**).

### 1. Shared Outbound HTTP Proxy Configuration
When running `HEADLESS` inside a restricted network zone that reaches external internet targets (Slack webhooks, crawler IP feeds, and browser version APIs) through a corporate HTTP proxy, configure the central **`collector.proxy`** block in `application.yaml` / `collector-config.yaml` or via environment variables. Internal Tomcat Valve polling (`collector.endpoints`) **always connects directly** and never uses this proxy.

```yaml
collector:
  proxy:
    enabled: ${COLLECTOR_PROXY_ENABLED:false}
    host: ${COLLECTOR_PROXY_HOST:}
    port: ${COLLECTOR_PROXY_PORT:8080}
    username: ${COLLECTOR_PROXY_USERNAME:}
    password: ${COLLECTOR_PROXY_PASSWORD:}
    non-proxy-hosts: ${COLLECTOR_PROXY_NON_PROXY_HOSTS:localhost,127.0.0.1}

  notification:
    delivery-log-retention-days: ${COLLECTOR_NOTIFICATION_LOG_RETENTION_DAYS:7}
    connect-timeout-seconds: ${COLLECTOR_NOTIFICATION_CONNECT_TIMEOUT_SECONDS:5}
    request-timeout-seconds: ${COLLECTOR_NOTIFICATION_REQUEST_TIMEOUT_SECONDS:8}
    # Opt-in for local dev / internal webhook relays (enables http://, localhost, and RFC 1918 targets)
    allow-private-targets: ${COLLECTOR_NOTIFICATION_ALLOW_PRIVATE_TARGETS:false}
```

| Property | Environment Variable | Default | Description |
|---|---|---|---|
| `collector.proxy.enabled` | `COLLECTOR_PROXY_ENABLED` | `false` | Enables the shared outbound HTTP proxy for webhooks, crawler feed sync, and browser version sync. |
| `collector.proxy.host` | `COLLECTOR_PROXY_HOST` | *(empty)* | Proxy hostname or IP address. |
| `collector.proxy.port` | `COLLECTOR_PROXY_PORT` | `8080` | Proxy TCP port (`1..65535`). |
| `collector.proxy.username` | `COLLECTOR_PROXY_USERNAME` | *(empty)* | Optional proxy Basic authentication username. |
| `collector.proxy.password` | `COLLECTOR_PROXY_PASSWORD` | *(empty)* | Optional proxy Basic authentication password. |
| `collector.proxy.non-proxy-hosts` | `COLLECTOR_PROXY_NON_PROXY_HOSTS` | `localhost,127.0.0.1` | Comma-separated hostnames or wildcard suffixes (e.g. `*.internal.example`) that bypass the proxy. |
| `collector.notification.delivery-log-retention-days` | `COLLECTOR_NOTIFICATION_LOG_RETENTION_DAYS` | `7` | Retention window for `notification_delivery_log` entries purged during nightly cleanup. |
| `collector.notification.connect-timeout-seconds` | `COLLECTOR_NOTIFICATION_CONNECT_TIMEOUT_SECONDS` | `5` | TCP/TLS connect timeout for outbound webhook requests. |
| `collector.notification.request-timeout-seconds` | `COLLECTOR_NOTIFICATION_REQUEST_TIMEOUT_SECONDS` | `8` | Total HTTP request timeout per webhook delivery. |
| `collector.notification.allow-private-targets` | `COLLECTOR_NOTIFICATION_ALLOW_PRIVATE_TARGETS` | `false` | Opt-in for local development / internal webhook relays. When `false` (default), only `https://` public targets are allowed and loopback/private/link-local addresses are blocked to prevent SSRF. When `true`, `http://`, `localhost`, and RFC 1918 / ULA targets are permitted (link-local / cloud metadata addresses remain always blocked). |

> **Backward Compatibility:** If `collector.proxy` is disabled, the legacy `collector.notification.proxy` block is still honored as a fallback.

### 2. Keeping Webhook URLs Out of the Database (`env:VAR_NAME`)
When creating a target in `/notifications`, you may enter either a direct `https://...` URL or an environment variable reference such as `env:SLACK_OPS_WEBHOOK_URL`. The `HEADLESS`/`FULL` instance resolves the variable from its process environment at delivery time, so copied database snapshots do not expose the secret URL.

> **Security Note:** All notification tables (`notification_targets`, `notification_rules`, `notification_state`, `notification_delivery_log`) are blocked in `ForensicSqlExecutor` and never exposed via `/mcp`. Outbound webhook delivery enforces SSRF protection by default (`collector.notification.allow-private-targets: false`), requiring `https://` and blocking loopback, RFC 1918 private networks, IPv6 ULA, and link-local/cloud-metadata addresses both when saving targets and at delivery time. Non-2xx webhook response bodies are logged server-side only and are not reflected into the UI or `notification_delivery_log`. For local development setups where a Collector forwards alerts to a local service (e.g., `http://localhost:9000/webhook`), set `collector.notification.allow-private-targets: true` (or `COLLECTOR_NOTIFICATION_ALLOW_PRIVATE_TARGETS=true`).

### 3. Shared-Database `OPERATOR` + `HEADLESS` Workflow
1. Operators open `/notifications` on their workstation running in **`OPERATOR`** mode against the shared database (PostgreSQL or shared SQLite).
2. They create or edit targets and rules (event types, server filters, cooldowns, digests, quiet hours, `SERVER_DOWN` hysteresis, and periodic `HEARTBEAT` status intervals).
3. Clicking **Queue Test** inserts a `QUEUED` entry into `notification_delivery_log`.
4. Within 15 seconds, the always-on **`HEADLESS`** instance picks up the queued test, sends it through the configured HTTP proxy to Slack, and updates the log entry with `SENT` or `FAILED` plus the HTTP status code.


