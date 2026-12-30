# Anti-DoS Collector & Fleet Architecture Guide

The **Anti-DoS Collector** is a high-throughput, standalone management, monitoring, and analytics service designed to aggregate security events, operational telemetry, and threat intelligence across a distributed fleet of **Anti-DoS-Valve** instances running inside Apache Tomcat servers.

**DISCLAIMER:** The collector is the result of a complete AI-driven development. Its complex architecture and advanced features are already in use in a medium sized production environment with very positive results. However, the collector is still in active development and new features are being added regularly. Bugs are likely, please report them. Feedback is always welcome.

---

## 📚 Documentation & Roles

The documentation suite is tailored for distinct operational roles:

* **[📖 Dashboard & Forensics User Guide (DASHBOARD_GUIDE.md)](DASHBOARD_GUIDE.md)**
  Comprehensive manual for **Security Analysts, Incident Responders, and Webmasters**.
  * Real-Time Fleet Overview, Monitored Server Detail Views & Configuration Drift
  * Visual Analytics Cockpit: Attack Timelines, Bot-Mix Composition & Traffic Breakdown
  * Forensic 2D Cluster Scatterplots (Residential Proxy Botnet Detection)
  * Subnet Profiling & Surge Detection (30-day moving baselines with dynamic fresh-system calibration, surge multipliers, dormancy breakouts)
  * Persistent Operator Knowledge Store (`/notes` & forensic verdict badges)
  * Incident Explorer with multi-server CIDR filtering and exact time horizons
  * Verified Search Engine & AI Crawler Feed Verification

* **[⚙️ Setup, Deployment & Operations Guide (SETUP_GUIDE.md)](SETUP_GUIDE.md)**
  Technical reference for **DevOps Engineers, SREs, and System Administrators**.
  * Zero-Configuration Demo Mode Setup
  * Operational Modes (`FULL`, `HEADLESS`, `OPERATOR`, `VIEWER`) & Split-Plane Deployment Topologies
  * Linux `systemd` Production Service Deployment
  * Frictionless GitHub Updates (`git pull` workflow with decoupled code, config, and data)
  * Active Fleet Mitigation & Autonomous Defense (Tomcat Valve interplay, token hierarchy, and 7 safety guardrails)
  * Database Engines (Embedded SQLite WAL mode vs. Enterprise PostgreSQL multi-server fleet)
  * Relational Database Schema, Data Models & Flyway Migrations
  * Offline IP Enrichment Setup (MaxMind / DB-IP MMDB & custom ASN threat overlays)
  * Automated Data Retention & Entity Hygiene Strategy
  * REST, Forensics & Model Context Protocol (MCP) Interface Reference

* **[🛡️ Tomcat Valve Core Documentation (Root README.md)](../README.md)**
  Low-level engineering reference for the Tomcat Valve engine (`AntiDoSValve`, `AntiDoSMonitor`, `AntiDoSCounter`).

---

## 🚀 Quickstart: Try the Fleet in 30 Seconds

Explore the complete multi-server fleet experience in **Demo Mode** with realistic traffic patterns, scraping waves, and residential proxy clusters without touching production systems:

```bash
# Package the collector uberjar
mvn package -pl collector -DskipTests

# Launch Demo Mode (pre-seeds 7 days of realistic attack waves and telemetry)
java -jar collector/target/anti-dos-collector-2.4.0.jar demo
```

Open **`http://localhost:8090`** in your browser.

---

# 1. High-Level Vision & Architecture: The Dual-Plane Ecosystem

Modern distributed web architectures face a fundamental conflict when defending against abusive traffic:

1. **Inline Edge Defense** must execute with **nanosecond-level latencies**, zero runtime dependencies, zero locks, and strictly bounded memory. A garbage collection pause, a blocking DNS lookup, or a database timeout inside a Tomcat request processing thread is catastrophic for legitimate users.
2. **Forensic Threat Intelligence & Anomaly Detection** requires **deep context, long-term history, external enrichment, and multi-node correlation**. Identifying a slow-and-low residential proxy botnet requires cross-server aggregation, GeoIP/ASN lookups, crawler validation, and 30-day moving averages.

The Anti-DoS ecosystem resolves this tension through a strict **Separation of Concerns: Data Plane vs. Intelligence Plane**.

```mermaid
flowchart TD
    subgraph IP["Central Intelligence Plane (Anti-DoS Collector)"]
        C1["Long-Term Timeseries & DB Storage - SQLite / PostgreSQL"]
        C2["Deep Offline Enrichment - GeoIP, ASN, Org, Overlays"]
        C3["Subnet Profiling & 30-Day Moving Baseline Surges"]
        C4["Forensic 2D Scatterplots & Verified Crawler Feed Sync"]
        C5["Persistent Operator Knowledge Store (/notes)"]
    end

    subgraph N1["Edge Data Plane - Tomcat Node 1 (Edge Valve)"]
        V1A["Zero Allocation Hot Path & Lock-Free 256-Bit Bitmask"]
        V1B["Hard Rate Limiting (HTTP 429) & Visitor Cookie HMAC (_adv)"]
    end

    subgraph N2["Edge Data Plane - Tomcat Node 2 (Edge Valve)"]
        V2A["Zero Allocation Hot Path & Lock-Free 256-Bit Bitmask"]
        V2B["Hard Rate Limiting (HTTP 429) & Visitor Cookie HMAC (_adv)"]
    end

    subgraph NN["Edge Data Plane - Tomcat Node N (Edge Valve)"]
        VNA["Zero Allocation Hot Path & Lock-Free 256-Bit Bitmask"]
        VNB["Hard Rate Limiting (HTTP 429) & Visitor Cookie HMAC (_adv)"]
    end

    IP -->|"Poll (?format=json&slot=previous) & 2-Min Lease"| N1
    IP -->|"Poll (?format=json&slot=previous) & Push (?cmd=mitigate)"| N2
    IP -->|"Poll (?format=json&slot=previous) & Push (?cmd=mitigate)"| NN
```

### The Edge Data Plane (Anti-DoS-Valve)
* **Mission:** Immediate, unyielding survival of the individual web application.
* **Operational Scope:** Knows only the immediate present (the active time slot and previous reference slot).
* **Guarantees:** Zero external dependencies, lock-free concurrency (`LongAdder`, atomic references), zero heap churn in the hot path. If an IP or subnet breaches thresholds, it is blocked instantly (`HTTP 429 Too Many Requests`).
* **Telemetry Role:** Acts as an ultra-efficient telemetry provider for the Collector, computing distinct IP bitmasks and visitor cookie ratios on the fly without storing historical state.

### The Central Intelligence Plane (Anti-DoS Collector)
* **Mission:** Long-term fleet visibility, multi-node correlation, trend analysis, and forensic intelligence.
* **Operational Scope:** Asynchronously polls many Tomcat nodes out-of-band via Java 21 Virtual Threads, capturing long-term time-series in a relational database.
* **Guarantees:** Completely decoupled from the servlet execution path. An outage, heavy analytical query, or database lock on the Collector has **zero impact** on Tomcat's ability to serve traffic and enforce edge rate limits.
* **Forensic Role:** Enriches raw IP events with ASN, Country, organization names, verified bot status, and baseline profiles to expose residential proxy botnets, AI scrapers, and stealthy crawling operations.

---

## 1.1 Collector Operational Modes & Deployment Topologies

Because **Data Plane** (Tomcat Valves) and **Intelligence Plane** (Collector) already operate asynchronously, the Collector itself can be split into specialized security and organizational roles via `collector.mode` (`COLLECTOR_MODE` environment variable, or CLI shortcuts). Instead of exposing full administrative privileges alongside outbound Valve control on a single HTTP port, operators can separate ingestion, analyst triage, and read-only inspection cleanly.

### Operational Mode Capability Matrix

| Capability | `FULL` *(default)* | `HEADLESS` | `OPERATOR` | `VIEWER` |
|---|---|---|---|---|
| **Embedded Web Server & UI / GET APIs** | Yes | No (`web-application-type=none`) | Yes (`OPERATOR MODE` banner) | Yes (`READ-ONLY VIEWER MODE` banner) |
| **Background Valve Polling, Enrichment & Rollups** | Yes | Yes | No | No |
| **Autonomous Defense Engine & Outbound Valve Push** | Yes | Yes | **DB write only** (outbound Valve HTTP push skipped; delegated to `HEADLESS`/`FULL`) | No (`403 Forbidden`) |
| **Analyst & Operator Mutations** (Network Notes, Daily Report Notes/Regen, Dynamic CIDR/ASN Blocks & Revocations) | Yes | N/A (no UI) | Yes | No (`403 Forbidden`) |
| **System Admin & Maintenance** (Retention Cleanup, Vacuum, Crawler Sync, Profile Refresh, Valve Delete, Auto-Mitigation Config, Manual Fleet Sync) | Yes | Automated via scheduler | No (`403 Forbidden`) | No (`403 Forbidden`) |
| **Database Access Mode** | Read/Write + Flyway migrations on startup | Read/Write + Flyway migrations on startup | Read/Write on **existing DB** (WAL; fail-fast if missing; Flyway off unless `collector.viewer-migrate-on-startup=true`) | **Strict Read-Only** (`PRAGMA query_only=ON`, Hikari `readOnly=true`; fail-fast if missing) |

---

### Topology 1: Classic All-in-One (`FULL`)

**Best for:** Small-to-medium setups, single-node deployments, lab/demo testing, or environments where the Collector UI is already isolated behind a corporate VPN or SSH bastion.

```mermaid
flowchart LR
    B["Browser / Admin"] -->|"HTTPS / VPN"| C["Collector (FULL)"]
    C -->|"HTTP + Valve Tokens"| V["Tomcat Valves"]
    C -->|"Read / Write (WAL)"| DB["SQLite (WAL) / PostgreSQL"]
```

* One process manages background polling, MMDB enrichment, daily report scheduling, autonomous defense, Valve mitigation pushes, and the full web interface.
* **Launch:** `java -jar anti-dos-collector-2.4.0.jar` (defaults to `collector.mode=FULL`).

---

### Topology 2: Hardened Split-Plane / DMZ Separation (`HEADLESS` + `OPERATOR`)

**Best for:** Production deployments enforcing **network segmentation and least privilege** — separating backend fleet control from analyst triage.

```mermaid
flowchart TD
    subgraph DMZ["DMZ / Edge Network"]
        V["Tomcat Nodes + Edge Valves"]
        VT["Validates statusToken & mitigationToken"]
    end

    subgraph BACKEND["Isolated Backend Zone"]
        H["Collector (HEADLESS) - No HTTP port exposed"]
        H2["Polls Valves, Enriches Telemetry, Runs Auto-Mitigation & Pushes Rules"]
    end

    subgraph SOC["Analyst / SOC Zone"]
        O["Collector (OPERATOR) - Web UI & GET APIs"]
        O2["Zero Valve Access/Tokens - Notes, Reports & Blocks OK - Admin 403"]
    end

    subgraph PERSIST["Shared Persistence"]
        DB["Shared DB: SQLite (WAL on same host) / PostgreSQL"]
    end

    BACKEND -->|"Outbound Polling & Mitigation Push (Valve Tokens)"| DMZ
    BACKEND -->|"Ingest Events & Poll Rule Revisions"| DB
    SOC -->|"Write Notes, Reports & Dynamic Rules (DB Only)"| DB
```

* **Zero Web Attack Surface on the Poller:** The `HEADLESS` collector listens on no TCP port and holds the sensitive Valve `auth-token` / `mitigation-token` secrets plus network routes to the Tomcat management endpoints.
* **Zero Direct Valve Access for Analysts:** The `OPERATOR` instance requires no Valve tokens and no network connectivity to Tomcat servers. Analysts investigate incidents, manage `/notes`, comment/regenerate `/reports`, and create/extend/revoke dynamic mitigation rules directly in the shared database (`OPERATOR` intentionally skips outbound Valve HTTP calls).
* **Asynchronous Enforcement Loop:** On its regular poll cycle, the co-located `HEADLESS` collector detects updated mitigation revisions in the database and automatically pushes active rules out to all mitigation-enabled Tomcat Valves.
* **Administrative Guardrails:** Maintenance actions (`vacuum`, retention cleanup), crawler/profile refreshes, Valve deletions, manual sync triggers, and auto-mitigation threshold changes are blocked with `HTTP 403 Forbidden`.
* **Launch (same host sharing SQLite WAL DB):**
  ```bash
  # Process 1 (Systemd backend worker — no HTTP port)
  java -jar anti-dos-collector-2.4.0.jar headless

  # Process 2 (SOC web cockpit on internal port)
  java -jar anti-dos-collector-2.4.0.jar --operator=/var/lib/antidos/antidos-collector.db --server.port=8091
  ```

---

### Topology 3: Air-Gapped Offline Forensics & Read-Only Wallboards (`HEADLESS` + `VIEWER`)

**Best for:** Post-incident forensics on copied database snapshots on an analyst workstation, or permanent read-only NOC status monitors on production data.

```mermaid
flowchart LR
    subgraph PROD["Production Host (HEADLESS)"]
        PDB["Live SQLite DB (prod.db)"]
    end

    subgraph LAPTOP["Analyst Laptop / NOC Monitor (VIEWER)"]
        VIEW["anti-dos-collector.jar viewer"]
        GUARD["PRAGMA query_only=ON - Zero WAL/SHM writes - All mutations HTTP 403"]
    end

    PDB -->|"scp / rsync snapshot"| LAPTOP
```

* Opening an archive or live SQLite file in `VIEWER` mode enforces database-level read-only guarantees (`PRAGMA query_only=ON`, Hikari `readOnly=true`), skips Flyway and startup repairs, and disables every mutating web/API endpoint (`HTTP 403 Forbidden`).
* **Launch:**
  ```bash
  java -jar anti-dos-collector-2.4.0.jar viewer /path/to/prod-snapshot.db
  ```

---

### Topology 4: Enterprise Multi-Role Fleet on PostgreSQL (`HEADLESS` + `OPERATOR` + `VIEWER`)

**Best for:** Multi-server fleets and larger security teams requiring concurrent access across separate network zones or hosts.

```mermaid
flowchart TD
    PG["Central PostgreSQL Database"]

    H["Collector (HEADLESS) - 1x Backend Poller & Valve Enforcer"]
    O["Collector (OPERATOR) - SOC Analysts & Incident Response"]
    V["Collector (VIEWER) - NOC Wallboard & Read-Only Stakeholders"]

    PG <-->|"Ingestion, Rules & Revisions"| H
    PG <-->|"Triage Notes, Reports & Blocks"| O
    PG -->|"Read-Only Queries"| V
```

* Because PostgreSQL removes single-host filesystem boundaries, `HEADLESS`, `OPERATOR`, and `VIEWER` instances can run on dedicated VMs or containers in distinct firewall zones (`COLLECTOR_MODE=HEADLESS|OPERATOR|VIEWER` with shared `SPRING_DATASOURCE_URL`).

---

# 2. Division of Responsibilities & Information Processing

The power of this architecture stems from precisely deciding **what information is collected where, how it is compressed, and how it is enriched**.

```mermaid
sequenceDiagram
    autonumber
    actor Client as Web Client / Attacker
    participant Valve as Tomcat Node (Valve)
    participant Collector as AntiDoS Collector
    participant DB as SQLite / PostgreSQL
    participant ThreatDB as Offline MMDB & Feeds

    Client->>Valve: HTTP Request (GET /catalog)
    Note over Valve: 1. Extract IP / Subnet<br/>2. Inspect HMAC Cookie (_adv)<br/>3. Increment LongAdder Counter<br/>4. Mark 256-Bit Subnet Bitmask<br/>5. Check Rate Limit Threshold
    alt Threshold Exceeded
        Valve-->>Client: HTTP 429 Too Many Requests
    else Allowed
        Valve->>Valve: Forward to Application (Catalina Pipeline)
    end

    loop Every Poll Interval (e.g. 15s - 60s)
        Collector->>Valve: GET /antidos-status?format=json&slot=previous
        Note over Valve: Extends 2-Minute Lease<br/>Serializes Immutable Slot<br/>(distinctIps, returningCount)
        Valve-->>Collector: Frozen Slot JSON Payload
        Note over Collector: 1. Verify Slot Continuity<br/>2. Audit Valve Config Drift
        Collector->>ThreatDB: Lookup ASN, GeoIP, Crawler Feeds
        ThreatDB-->>Collector: Enriched Network Metadata
        Collector->>DB: Ingest Slot, Offenders & Subnet Baselines
        Note over DB: Calculate 24h Surge Multiplier<br/>Update Moving Averages<br/>Link Persistent Operator Notes
    end
```

---

## 2.1 Information Collected at the Edge (Anti-DoS-Valve)

The Valve maintains strictly bounded, lock-free in-memory counters for the current and recent time slots:

### 1. Sliding Time-Slot Engine
* Divides time into deterministic, non-overlapping windows (e.g. 60 seconds).
* Instead of storing timestamps for individual requests (which would consume unbounded memory during a DoS attack), incoming requests increment atomic `LongAdder` counters in `AntiDoSCounter`.
* Carries over a configurable decay percentage (`shareOfRetainedFormerRequests`) from previous slots to smooth transitions.

### 2. Lock-Free 256-Bit Subnet Bitmask (`distinctClients`)
* When `ipv4SubnetMask` is set to `24` (the industry-standard demarcation for residential and commercial subnets), an attacker rotating across hundreds of IPs in the same `/24` would slip under traditional single-IP rate limits.
* To detect this without allocating heap objects or `HashSet<String>` sets in the request thread, the Valve maintains an atomic 256-bit bitmask (`long[4]`, exactly 32 bytes per subnet counter).
* As requests arrive, the last octet of the IPv4 address (`0..255`) atomically sets the corresponding bit:
  $$\text{Bit Position} = \text{octet}_4 \pmod{256}$$
* **Telemetry Output:** In the JSON telemetry endpoint, the Valve computes `Long.bitCount()` across the four `long` words to report the exact number of distinct client IPs visiting that `/24` subnet.

### 3. Subnet-Bound HMAC Visitor Cookies (`returningCount`)
* Differentiating legitimate human shoppers from scraping bots is critical during high traffic.
* When `visitorCookieEnabled="true"`, the Valve issues a compact, cryptographically signed HTTP cookie (default name: `_adv`, customizable via `visitorCookieName`).
* **Cryptographic Subnet Binding:** The token contains an HMAC-SHA256 signature calculated over:
  $$\text{HMAC}(\text{Secret}, \text{ClientSubnet} \parallel \text{IssuedTimestamp})$$
  * Even if an attacker captures or copies a cookie, it cannot be reused from another subnet or distributed across a residential proxy botnet.
* The Valve verifies the token lock-free in memory. Valid tokens increment a lightweight `returningCount` in `AntiDoSCounter`.
* **Telemetry Output & Fleet Auto-Discovery:** The Valve reports cookie state (`visitorCookieEnabled`, `visitorCookieName`, `visitorCookieDomain`) directly in its overview telemetry (`?format=json`). The Collector dynamically discovers custom cookie names without requiring default `_adv`, automatically displaying `COOKIE: ACTIVE (<name>)` and tracking returning visitor ratios per subnet.

### 3b. Zero-Allocation Authentication Session Tracking (`authenticatedCount`)
* When `authTrackingMode="COOKIE"` is configured alongside `authCookieName` (e.g., `"AUTH_COOKIE"`) and `authLoginPaths` (e.g., `"/trust"`), the Valve passively observes `Set-Cookie` headers on login responses and registers a salted 64-bit fast hash in a lock-free primitive open-addressing session cache (`AtomicLongArray`, 16 bytes/session).
* Subsequent requests carrying a valid, non-expired login cookie increment `authenticatedCount` in `AntiDoSCounter` and propagate across cascaded Valves in the same server.
* The Collector automatically ingests `authenticatedCount` per client/subnet event, rolls up `authenticated_requests` and `authenticated_tracked_requests` into hourly buckets and 24h subnet profiles, and displays `🔐 X% Auth` badges across Incident Explorer (`/events`), Top Offenders (`/offenders`), and Subnet Profiles (`/profiles`).
* **Cold-Start Awareness:** Because the Valve session cache resides strictly in memory for maximum speed and zero heap churn, an edge node restart clears its cache. Pre-existing browser sessions will show as unauthenticated until users hit an `authLoginPaths` endpoint; this is expected behavior immediately following server restarts.

### 4. Dormant Telemetry via Rolling Collector Lease (`collectorIntegration="auto"`)
* Extended telemetry tracking (such as bitmask updates and cookie verifications) has an extremely low, but non-zero CPU and memory footprint.
* The Valve implements a dynamic **Collector Lease**:
  * When set to `auto` (default), extended metrics are collected only while an active lease is valid.
  * Whenever an Anti-DoS Collector queries the status endpoint (`?format=json`), the Valve refreshes a rolling 2-minute lease.
  * If no Collector polls within 2 minutes (e.g., the Collector is stopped for maintenance), the Valve silently enters a **zero-overhead dormant mode**, disabling extended bitmask processing until the Collector returns.

### 5. Immutable Slot Finalization (`slot=previous`)
* Querying live, actively incrementing counters in the current slot introduces race conditions and inconsistent numbers.
* The Valve's status endpoint supports `slot=previous`, returning the completely frozen, finalized previous slot along with its globally unique `slotKey`.
* This guarantees that the Collector ingests **100% deterministic, immutable historical slices** that are immune to network lag or poll timing jitter.

---

## 2.2 Information Aggregated & Enriched in the Collector

The Collector acts as the long-term memory, brain, and investigative workbench for the fleet:

| Layer | Responsibility | Value Added to Edge Telemetry |
|---|---|---|
| **Virtual Thread Scheduler** | Pulls all Tomcat endpoints in parallel | Prevents slow or hung nodes from delaying fleet collection; sequential requests per host prevent server strain. |
| **Monitored Valve Tracker** | Audits `AntiDoSValve` configuration attributes | Detects configuration drift across the fleet (mismatched thresholds, disabled cookies, differing slot lengths). |
| **Offline IP & ASN Enrichment** | Resolves ASN, Organization, and Country via local MMDB files | Zero external HTTP lookups in the query path; subnets are instantly grouped by Autonomous System (e.g., Cloudflare, OVH, Comcast). |
| **Automated Crawler Feed Engine** | Periodically syncs official IP ranges for Google, Bing, OpenAI, etc. | Differentiates legitimate search engine indexers and official AI crawlers from spoofed `User-Agent` impostors. |
| **Subnet Profiling & Surge Detection** | Computes 30-day moving daily baselines and hourly curves per subnet | Detects stealthy scraping surges (e.g. 5x normal volume) and dormancy breakouts from previously silent subnets. |
| **Forensic 2D Cluster Analysis** | Scatters subnets by Total Requests vs. Distinct IPs | Exposes residential proxy botnets (hundreds of IPs per subnet each sending only 1–3 requests to evade edge limits). |
| **Persistent Operator Knowledge (`/notes`)** | Stores manual analyst notes and forensic verdict badges | Completely immune to data retention cleanups; preserves institutional knowledge permanently across the fleet. |
| **Permanent Operational Reports (`/reports`)** | Compiles daily executive summaries, server traffic & auth distribution, normalized peak rates & operator day notes | Runs automatically at 01:00 AM before nightly retention cleanups; preserves fleet statistics, dual incident metrics, and human notes in Markdown forever. |
| **MCP Forensic Server (`/mcp`)** | Zero-dependency Streamable HTTP endpoint for external AI assistants and local LLM toolchains | Exposes curated diagnostics, `DB_FORENSICS_GUIDE.md` resources & playbooks, snapshot time-anchoring, and a guarded read-only SQL sandbox. |

---

# 3. Configuration Harmonization & Best Practices

To achieve optimal synergy between Tomcat Valves and the Collector, their configurations must be aligned.

## 3.1 Recommended Valve Configuration (`server.xml`)

Add the Valve inside your Tomcat `<Host>` element. For optimal fleet telemetry, activate subnet aggregation, visitor cookie tracking, and the dynamic collector lease:

```xml
<Valve className="org.henbru.antidos.AntiDoSValve"
       monitorName="Production-Web-Valve"
       description="Main Tomcat edge protection"
       relevantPaths="/"
       nonRelevantPaths=".*\.(css|js|png|jpg|jpeg|gif|ico|woff|woff2|svg)$"
       
       <!-- 1. Slot Timing & Thresholds -->
       slotLength="60"
       numberOfSlots="10"
       allowedRequestsPerSlot="300"
       shareOfRetainedFormerRequests="0.25"
       
       <!-- 2. Subnet Aggregation & Telemetry -->
       ipv4SubnetMask="24"
       ipv6SubnetMask="64"
       collectorIntegration="auto"
       
       <!-- 3. Subnet-Bound Visitor Verification -->
       visitorCookieEnabled="true"
       visitorCookieName="_adv"
       visitorCookieTtlSeconds="900"
       visitorCookieRefreshRatio="0.5"
       visitorCookieSameSite="Lax"
       visitorCookieSecure="auto"
       
       <!-- 4. Status Endpoint Security -->
       statusUri="/antidos-status"
       statusAllowedIPs="127\.0\.0\.1|::1|10\..*|192\.168\..*"
/>
```

> [!TIP]
> **Looking for a Multi-Valve Production Setup?** The snippet above illustrates a single-valve baseline. For larger production servers combining dynamic fleet mitigation, non-blocking `/24` & `/64` subnet telemetry, separate limits for anonymous vs. authenticated traffic, and a global last-resort surge cap, see the full 5-valve **[Production Reference: Multi-Valve Defense-in-Depth Pipeline](SETUP_GUIDE.md#d-production-reference-multi-valve-defense-in-depth-pipeline)** in the Setup Guide.

---

## 3.2 Recommended Collector Configuration (`collector-config.yaml`)

Configure your Collector to poll the fleet at matching intervals:

```yaml
collector:
  # Optional operational mode: FULL (default), HEADLESS (no web server), OPERATOR (analyst UI + dynamic rules), VIEWER (strict read-only UI/API)
  mode: FULL

  # 1. Matching Poll Frequency (harmonized with Valve slotLength="60")
  poll-interval-seconds: 60
  parallel-fleet-polling: true
  slow-poll-threshold-ms: 1500

  # 2. Data Retention & Anomaly Hygiene
  retention-days: 30            # Retain high-resolution slot events for 30 days
  entity-retention-days: 60     # Keep network entity mappings for 60 days
  user-agent-retention-days: 60 # Prune inactive AUTO dim_user_agent profiles after 60 days
  poll-log-retention-days: 2    # Background collector audit trail
  surge-min-requests: 1000      # De minimis 24h volume threshold for High Surge alarms

  # 3. Telemetry Ingestion Rules
  default-valve-rules:
    collect-active: true        # Ingest active traffic counters for top offender analytics
    active-min-count: 5         # Discard sub-threshold noise below 5 requests
    active-limit: 1000          # Safety cap per slot to guard collector memory

  # 4. Fleet Endpoint Inventory
  endpoints:
    - name: "Tomcat-Prod-01"
      group: "public-web"
      url: "https://web1.internal.example.com:8443/antidos-status"
      token: "${VALVE_SECRET_TOKEN}"
      valves:
        - "Production-Web-Valve"

    - name: "Tomcat-Prod-02"
      group: "public-web"
      url: "https://web2.internal.example.com:8443/antidos-status"
      token: "${VALVE_SECRET_TOKEN}"
      valves:
        - "Production-Web-Valve"

  # 5. Authoritative Browser Release Intelligence
  # Chrome, Edge, and Firefox sync live via vendor APIs; Safari uses the bundled baseline automatically.
  browser-reference:
    enabled: true
    # Optional override only when needed between Collector releases (omit to use bundled baseline):
    # safari-versions:
    #   - "27.3.1"
    #   - "27.2"
    #   - "26.6.1"
    #   - "18.6"
    #   - "17.6"
```

---

## 3.3 Rule of Thumb for Parameter Alignment

| Parameter Concept | Valve Setting | Collector Setting | Rationale |
|---|---|---|---|
| **Time Horizon** | `slotLength="60"` | `poll-interval-seconds: 60` | Guarantees that every completed 60-second window is polled exactly once (`slot=previous`), eliminating gaps and duplicate counts. |
| **Subnet Aggregation** | `ipv4SubnetMask="24"` | Subnet Rollup (`/24`) | Aligns edge 256-bit bitmask cardinality tracking with the Collector's residential proxy cluster scatterplots. |
| **Telemetry Lease** | `collectorIntegration="auto"` | Continuous Polling | Keeps Valve telemetry active during operational monitoring, but automatically suspends Valve bitmask overhead if the Collector is taken down. |
| **Visitor Affirmation** | `visitorCookieEnabled="true"` | Analytics Bot-Mix View | Allows the Collector to break down traffic into verified returning visitors, legitimate crawlers, and unverified bot traffic. |
| **Storage Engine** | N/A (Stateless) | SQLite (WAL) vs. PostgreSQL | Use SQLite with WAL mode for small-to-medium clusters (1–10 nodes); use PostgreSQL for enterprise fleets (>10 nodes or high-concurrency analysts). |
| **Operational Mode** | Edge Enforcement | `FULL` / `HEADLESS` / `OPERATOR` / `VIEWER` | Run `HEADLESS` on isolated backend hosts (pollers only, no HTTP port), delegate analyst notes, daily report comments, and dynamic blocks to `OPERATOR`, or inspect databases safely in strict read-only `VIEWER` mode. |

---

# 4. Deep Forensic Workflows: From Telemetry to Action

When traffic spikes threaten availability, the synergy between Valve and Collector enables a structured, evidence-based triage workflow:

```mermaid
graph TD
    A[Traffic Surge Detected] --> B[1. Fleet Dashboard / Overview]
    B --> C{Is Attack Concentrated?}
    
    C -->|Single Host / Small IP Set| D[Top Offenders View]
    D --> E[Inspect Single IP Rate Limits in Valve]
    E --> F[Permanent IP Blacklist or Edge Firewall Drop]

    C -->|Distributed across Many IPs| G[2. Analytics 2D Scatterplot]
    G --> H[Check Bubble Coordinates]
    
    H -->|Low IPs, High Requests| I[High-Volume Scraper / Crawler]
    I --> J[Check Verified Crawler Feeds]
    J -->|Verified| K[Adjust Valve allowedRequestsPerSlot or Allowlist]
    J -->|Spoofed| L[Block Subnet in Valve / server.xml]

    H -->|High IPs, Low Requests/IP| M[Residential Proxy Cluster Botnet]
    M --> N[Inspect Subnet Profile & 30-Day Surge Multiplier]
    N --> O[Add Forensic Note & MALICIOUS Verdict in /notes]
    O --> P[Deploy /24 Subnet Block in Valve or Perimeter WAF]
```

1. **Detection:** The Collector dashboard or surge monitor flags an anomaly (e.g. 24h Surge Multiplier > 5.0x).
2. **Cluster Isolation:** The analyst opens the **Analytics 2D Scatterplot** (`/analytics`) to inspect the distribution of *Total Requests* versus *Distinct IPs*.
   * If a `/24` subnet appears high on the Y-axis (e.g. 180 distinct IPs) with low average requests per IP, it is positively identified as a rotating residential proxy cluster.
3. **Intelligence Verification:** The analyst checks the **Crawler Feed** tab to ensure the traffic is not an official search engine (e.g. Googlebot) or AI crawler (e.g. GPTBot).
4. **Knowledge Retention:** The analyst opens the **Note Modal**, documents the attack signature, and assigns a **`MALICIOUS`** or **`SUSPICIOUS`** verdict badge. This note immediately overlays all dashboards, scatterplots, and event tables across the entire fleet.
5. **Mitigation:** The operator adds the offending CIDR to the Valve's `blockedIPs` or pushes the rule to edge load balancers.

---

# 5. Closed-Loop Fleet Defense & Strategic Roadmap

The Anti-DoS ecosystem combines stateless nanosecond edge enforcement with centralized forensics and authenticated fleet-wide mitigation:

```mermaid
flowchart LR
    subgraph P1["Phase 1: Edge Defense (Implemented)"]
        P1A["Standalone Tomcat Valves"]
        P1B["Lock-Free Local Thresholds & Hard 429 Drops"]
        P1C["In-Memory Sliding Slots & Subnet Bitmasks"]
    end

    subgraph P2["Phase 2: Central Intelligence (Implemented)"]
        P2A["Asynchronous Polling & Offline GeoIP/ASN"]
        P2B["30-Day Subnet Surge Profiling"]
        P2C["Persistent Notes & Daily Reports"]
        P2D["Split Modes (HEADLESS, OPERATOR, VIEWER)"]
    end

    subgraph P3["Phase 3: Closed-Loop Defense & Guarded APIs"]
        P3A["Active: Fleet-Wide CIDR/ASN Rule Push"]
        P3B["Active: 7-Guardrail Autonomous Defense & Webhooks"]
        P3C["Active: Multi-Token RBAC, Self-Protection Valve & Guarded AI API"]
        P3D["Roadmap: Adaptive Dynamic Valve Limits & Cloud WAF Sync"]
    end

    P1 --> P2 --> P3
```

### Currently Active Closed-Loop Capabilities
* **Authenticated Dynamic Blocklist Push:** Operators (in `FULL` or `OPERATOR` mode) and automated rules write dynamic CIDR/ASN mitigation rules that are synchronized across mitigation-enabled Tomcat Valves via signed `mitigationToken` (`POST /antidos-status?cmd=mitigate`) — directly in `FULL` mode or asynchronously via the `HEADLESS` worker in split-plane topologies.
* **7-Guardrail Autonomous Defense:** Detects cross-subnet ASN carpet-bombing attacks with low returning-visitor ratios and enforces time-bounded mitigation automatically while honoring strict safety ceilings (protected ASNs, minimum subnet/request thresholds, dry-run evaluation).
* **Role-Separated Deployment Architecture:** Operational triage and emergency mitigation (`OPERATOR`) can run completely decoupled from Valve tokens and network routes (`HEADLESS`).
* **Multi-Token Auth, Self-Protection & Guarded AI API:** Named API/Web-UI tokens (`ADMIN`, `OPERATOR`, `AI_AGENT`, `VIEWER`) generated via `generate-token` CLI, HMAC-signed HTTP-only Web-UI session cookies (`/login`), fail-closed API defaults (`require-auth-for-read: true`, fail-closed write APIs), embedded `AntiDoSValve` + brute-force lockout protection on Collector itself, and strict safety guardrails (`ttl`, prefix specificity, collateral-damage veto, rate limit, ownership checks, and human-note preservation) for automated `AI_AGENT` triage callers.
* **Persistent Notes & Daily Reports:** Analyst verdicts (`LEGITIMATE`, `SUSPICIOUS`, `MALICIOUS`) and automated daily Markdown reports including per-node host resource summaries (`CPU`, `Post-GC Heap Floor`, `Tomcat Threads`, `GC Overhead`).
* **Host & JVM Resource Time-Series (`server_resource_rollups`):** Configurable 5-minute resource rollups (`collector.resource-rollup-window-minutes`) correlating request/block rates with JVM CPU, post-GC heap floor, worker thread saturation, and exact GC pause overhead.
* **Built-In MCP Forensic Interface (`/mcp`):** Zero-dependency Model Context Protocol (Streamable HTTP) server enabling external AI clients and local LLM setups to run read-only forensic investigations—including `AdvisorService`, 6-stage `BlockDiagnosisService`, subnet/endpoint/User-Agent analytics, server resource load correlation (`query_server_resources`), `DB_FORENSICS_GUIDE.md` resources and prompts, automatic timestamp anchoring on offline `VIEWER` snapshots, and a strict read-only SQL sandbox (`execute_forensic_sql`), protected by loopback/origin checks and Collector RBAC tokens.

### Future Roadmap Items
* **Adaptive Fleet Thresholds:** Coordinated dynamic threshold adjustments across Tomcat nodes during flash sales or planned traffic spikes to prevent false positives without weakening edge protection.
* **Centralized WAF & Edge Integration:** Automated export of validated malicious subnets and residential proxy clusters into cloud WAFs (Cloudflare, AWS WAF) or perimeter firewall chains (`iptables`/`nftables`).

---

## 🛠️ Technology Stack & Concurrency Model

* **Edge Valve:** Java 17 / 21, Apache Tomcat Catalina API, Zero 3rd-party dependencies, Shaded dual-build (Tomcat 10 `jakarta.servlet` & Tomcat 9 `javax.servlet`).
* **Collector Core:** Java 21, Spring Boot 3.3+, Project Loom Virtual Threads (`Executors.newVirtualThreadPerTaskExecutor()`).
* **Persistence & Schema:** SQLite with Write-Ahead Logging (`WAL`) mode or Enterprise PostgreSQL, automated schema versioning with Flyway.
* **Frontend Cockpit:** Server-rendered Thymeleaf 3, Reactive HTMX, Chart.js for canvas visualizations, 100% self-contained air-gapped styling with zero Node.js/npm runtime dependencies.
* **IP Intelligence:** MaxMind GeoLite2 / DB-IP offline database readers (`.mmdb`), asynchronous crawler IP feed synchronizers.

---

## 📄 License & Open Source Attribution

Anti-DoS-Valve and Anti-DoS-Collector are open-source software licensed under the **Apache License, Version 2.0**.
Third-party component licenses, vendored scripts, and copyright notices are documented in [NOTICE.md](../NOTICE.md).
