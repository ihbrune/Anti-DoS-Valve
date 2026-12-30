# Anti-DoS-Valve: Agent & Developer Guide

This document serves as an onboarding and development guide for human developers and agentic AI coding assistants (e.g., Antigravity, OpenCode, Codex, Claude Code).

---

## 1. Project Overview & Multi-Module Architecture

**Anti-DoS-Valve Project** is a Maven multi-module project consisting of:
1. **`valve/` (`anti-dos-valve`):** High-performance Apache Tomcat Valve protecting web applications against Denial-of-Service (DoS) and abusive request rates.
2. **`collector/` (`anti-dos-collector`):** Standalone Spring Boot 3 & HTMX monitoring aggregator, analytics service, and read-only Model Context Protocol (MCP) forensic interface (`/mcp`) collecting status from multiple Valve instances.
3. **`benchmark/` (`anti-dos-benchmark`):** Standalone JMH performance harness and deterministic traffic load simulator evaluating Valve monitor concurrency.
4. **`docker/`:** Standalone demo Tomcat environment and integration test assets.

### Core Architectural Components in `valve/`:
* **`AntiDoSValve`:** The central Catalina valve (`ValveBase`). Intercepts incoming HTTP requests in Tomcat's request processing pipeline, extracts client IP addresses (handling proxies / headers), checks thresholds, and either forwards or blocks requests (HTTP 429).
* **`AntiDoSMonitor`:** Manages the sliding time window of request slots and runs a dedicated background thread for automated counter maintenance and eviction of expired IP entries.
* **`AntiDoSSlot` & `AntiDoSCounter`:** High-concurrency data structures counting requests per IP or subnet partition.
* **`AntiDoSStatusRenderer`:** Generates the internal HTML monitoring dashboard (`/antidos-status`), secured via IP filtering and path rules.
* **`AntiDoSLogThrottler`:** Prevents log-flooding during severe DoS incidents by rate-limiting log emission.

### Core Architectural Components in `collector/` & `benchmark/`:
* For dedicated Collector guidelines, data models, SQL forensics, MCP security invariants, and commands, refer to [collector/AGENTS.md](collector/AGENTS.md), [collector/DB_FORENSICS_GUIDE.md](collector/DB_FORENSICS_GUIDE.md), and [collector/README.md](collector/README.md).
* For dedicated Benchmark guidelines, traffic profiles, and history tracking, refer to [benchmark/AGENTS.md](benchmark/AGENTS.md) and [benchmark/README.md](benchmark/README.md).

---

## 2. Core Development Constraints

### Constraints for `valve/` (Strict Minimal Runtime):
1. **Java 21 Target (Strict Compatibility):**
   * `valve/` (and `benchmark/`) must remain on **Java 21** (`<maven.compiler.release>21</maven.compiler.release>`) for broad production Tomcat compatibility.
   * Never introduce Java 22+ / Java 25+ language features or standard-library APIs into `valve/` or `benchmark/`, even when building the multi-module reactor with JDK 25+.
2. **Zero Runtime Dependencies:**
   * **No** additional runtime libraries may be introduced in `valve/pom.xml`.
   * The only compile/provided dependency is `org.apache.tomcat:tomcat-catalina` (`provided`).
3. **Tomcat 10 (Jakarta) & Tomcat 9 (Javax) Dual Compatibility:**
   * Source code is written against `jakarta.servlet.*` (Tomcat 10+).
   * Maven Shade Plugin produces a shaded secondary artifact (`*-tomcat9.jar`) during `package` by relocating `jakarta.servlet` packages to `javax.servlet`.
4. **Thread-Safety & Concurrency:**
   * Executes directly within the high-throughput request processing path of Tomcat.
   * Never use coarse-grained locks (`synchronized`) inside the request processing pipeline (`invoke()`).
   * Rely strictly on concurrency primitives such as `ConcurrentHashMap`, `LongAdder`, and atomic operations.
5. **Self-Contained Dashboard Styling & CSP:**
   * All HTML/CSS/JS in `AntiDoSStatusRenderer` must remain 100% self-contained string templates without external assets.
   * Maintain both Dark and Light mode palettes in `appendCommonHeadStyles()`.
   * The Content-Security-Policy header on HTML responses must permit `script-src 'unsafe-inline'` for the theme toggle button and anti-FOUC initialization.

### Constraints for `collector/` (Modern Spring Boot Ecosystem):
1. **Java 25 & Virtual Threads:**
   * Targets **Java 25** (`<maven.compiler.release>25</maven.compiler.release>`) while `valve/` and `benchmark/` remain on **Java 21** for broad Tomcat production compatibility.
   * Runs as an independent service with `spring.threads.virtual.enabled=true`.
2. **Database Support:**
   * SQLite (default zero-ops file db) and PostgreSQL (production multi-server).
   * All schema migrations managed via versioned Flyway SQL scripts.
3. **No Heavy Frontend Frameworks:**
   * Uses server-side Thymeleaf templates with HTMX for real-time reactivity without Node.js/npm dependencies.
4. **Third-Party Open Source Compliance & Vendoring:**
   * Whenever vendored frontend assets (e.g., Chart.js, HTMX) in `collector/src/main/resources/static/js/` are added or updated, ensure strict open-source license compliance:
     * Always preserve or prepend license and copyright comment banners (`/*! ... */`) at the top of minified files.
     * Place the full license text in a corresponding `.LICENSE.txt` file next to each vendored script (e.g. `htmx.min.js.LICENSE.txt`, `chart.umd.min.js.LICENSE.txt`).
     * Keep [NOTICE.md](NOTICE.md) in the project root synchronized with all component versions, copyrights, and license texts.
5. **English-Only User Interface & Documentation:**
   * All user interface text (Thymeleaf templates, HTML attributes, badges, alert banners, tooltips, buttons, modals, status labels, confirmation dialogs, and error messages) and all user-facing documentation (`DASHBOARD_GUIDE.md`, `README.md`, `SETUP_GUIDE.md`) must strictly be written in **English**, even when discussing tasks or communicating in other languages (such as German).
6. **Neutrality & Privacy of Examples (No Real ISPs, ASNs or Application Names):**
   * **Never name real-world internet service providers (ISPs), cloud hosters, or specific corporate ASNs** in code, comments, documentation, or unit test descriptions. Always refer to generic terms like "cloud/hosting providers", "residential proxies", or use private/reserved ASNs (RFC 6996: `64512`–`65534`).
   * **Always use purely hypothetical, neutral example URLs and hostnames** (e.g. `/portal/course/catalog`, `/catalog/details`, `/api/v1/search`, `example.com`, RFC 2606 / RFC 6761 domains). Never use real internal endpoints, institution names, or application-specific routes.

---

## 3. Build & Test Commands

| Command | Purpose |
|---|---|
| `mvn test` | Runs all unit and concurrency tests across all modules. |
| `mvn test -pl valve` | Runs only valve unit & concurrency tests (~1-2 seconds). |
| `mvn test -pl collector` | Runs only collector unit & integration tests. |
| `mvn test -pl benchmark` | Runs benchmark unit tests (TrafficSimulator verification). |
| `mvn package` | Compiles and packages `valve` (including tomcat9 jar), `collector` executable JAR, and `benchmark` uberjar. |
| `mvn package -pl benchmark -DskipTests` | Packages standalone JMH uberjar (`benchmark/target/benchmarks.jar`). |
| `mvn verify` | Runs all tests, packaging, and Docker integration tests (`AntiDoSValveDockerIT`). |
| `java -cp benchmark/target/benchmarks.jar org.henbru.antidos.benchmark.BenchmarkRunner` | Runs baseline + monitor benchmarks and appends normalized scores to `.benchmarks/history.jsonl`. |

---

## 4. End-to-End Tests & Docker

* **Testcontainers Integration Test (`AntiDoSValveDockerIT`):**
  * Automatically boots a real Tomcat container (`tomcat:10.1`), mounts the newly packaged Valve JAR and `docker/server.xml`.
  * Validates blocking behavior (HTTP 429), `nonRelevantPaths` exclusions, marking mode, and security restrictions using native Java 21 `HttpClient`.
  * Automatically executed during `mvn verify` (gracefully skipped if the Docker daemon is unreachable).
* **Manual Docker Demo:**
  * Refer to [docker/README.md](docker/README.md) and [docker/server.xml](docker/server.xml).

---

## 5. Checklist for New Configuration Parameters

### Valve (`valve/`)
Whenever a new configuration parameter is added to the Valve (or an existing default/behavior changes), the following areas must be kept in sync:
1. **Getters & Setters** in [AntiDoSValve.java](valve/src/main/java/org/henbru/antidos/AntiDoSValve.java).
2. **Defaults & Init Logic** in `initInternal()` / `reloadMonitor()`.
3. **Status Dashboard:** Display in [AntiDoSStatusRenderer.java](valve/src/main/java/org/henbru/antidos/AntiDoSStatusRenderer.java).
4. **HTML Configurator:** Form field in [anti-dos-valve-config-helper.html](anti-dos-valve-config-helper.html).
5. **Documentation:** Parameter reference table in [README.md](README.md) and demo configuration in [docker/server.xml](docker/server.xml).
6. **Unit Tests:** Parameter binding and behavioral tests in [AntiDoSValveTest.java](valve/src/test/java/org/henbru/antidos/AntiDoSValveTest.java).

### Collector (`collector/`)
Whenever a Collector configuration property is added, renamed, removed, or has its default changed, keep `CollectorProperties` / `config/*.java`, [application.yaml](collector/src/main/resources/application.yaml), [collector-config.example.yaml](collector/src/main/resources/collector-config.example.yaml), the `Configuration Reference` tables in [collector/SETUP_GUIDE.md](collector/SETUP_GUIDE.md), and example snippets in [collector/README.md](collector/README.md) in sync. See the full checklist in [collector/AGENTS.md](collector/AGENTS.md#5-checklist-for-new-or-changed-collector-configuration-parameters).

---

## 6. Checklist for New Features & Behavioral Changes

Whenever a new user-facing feature, mitigation heuristic, or operational behavior is added, keep the documentation in sync (strictly in **English**):
1. **Collector Features & Admin Workflows:** Document in [collector/DASHBOARD_GUIDE.md](collector/DASHBOARD_GUIDE.md) (and [collector/SETUP_GUIDE.md](collector/SETUP_GUIDE.md) if deployment/configuration steps are affected).
2. **Valve Features & Pipeline Behavior:** Document in [README.md](README.md).
3. **Forensic / Schema Changes:** Document new tables or diagnostic queries in [collector/DB_FORENSICS_GUIDE.md](collector/DB_FORENSICS_GUIDE.md) where relevant.
