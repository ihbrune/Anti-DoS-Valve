# Anti-DoS Collector: Dashboard & Forensics Guide

This guide is designed for **Security Analysts, Incident Responders, and Web Application Owners** monitoring web traffic and mitigating Denial-of-Service (DoS) and scraping incidents using the Anti-DoS Collector.
For the high-level system philosophy and fleet interaction, refer to the [🏗️ Fleet Architecture Guide](README.md). For deployment and server configuration, refer to the [⚙️ Setup & Operations Guide](SETUP_GUIDE.md).

---

## Architecture of the Dashboard & Navigation

The Collector interface is built around high-throughput, real-time observability without heavy frontend overhead.

### Key Global Controls:
* **Pulse Auto-Refresh Indicator:** The pulsing green dot indicates active background telemetry updates (every 10 seconds via HTMX).
* **Investigation History & Navigator (`🕒`):** Slide-over drawer recording recently investigated IP addresses, CIDR subnets, and ASNs client-side in browser `localStorage` (zero database overhead). Serves as a centralized cross-tool navigation hub to jump directly into Incidents, Top Offenders, Subnet Profiles, Analytics, and Notes without cluttered back-and-forth links. Includes real-time search, quick filter chips (`All`, `IPs`, `Subnets`, `ASNs`), manual target entry, and single-item or full history clearance.
* **Theme Switcher (`☀️ / 🌙`):** Instant switch between tailored Dark and Light modes with anti-FOUC persistence across sessions.
* **Synchronized Floating Table Scrollbar & Sticky Columns:** Wide forensic tables (e.g. User-Agents, Top Offenders, Incident Explorer) automatically anchor a synchronized horizontal scrollbar to the viewport bottom whenever the table is on screen and its native scrollbar is below the fold. Primary identifier columns remain sticky on the left during horizontal scrolling, accompanied by left/right scroll affordance indicators and keyboard navigation support (`tabindex="0"`).
* **Contextual Help Drawers (`[?] Guide`):** Every screen features an in-page slide-over drawer that explains the active view's filters, data models, and forensic interpretations without losing current search queries.
* **Top Navigation Bar:**
  * **Dashboard (`/`):** Real-time fleet overview, health cards, and top offenders.
  * **Analytics (`/analytics`):** Dedicated visual telemetry cockpit, attack timelines, bot-mix composition, and 2D residential proxy cluster scatterplots.
  * **Top Offenders (`/offenders`):** Multi-server aggregation ranking, Subnet Rollup (`/24` & `/64`), and ASN cluster detection.
  * **Mitigation (`/mitigation`):** Active fleet-wide dynamic CIDR blocking, ASN active subnet batch expansion, pre-flight collateral damage checks, and attacker deterrence tracking.
  * **Profiles (`/profiles`):** Dedicated baseline inventory, 30-day moving daily frequencies, 24h surge multipliers, dormancy breakouts, and residential proxy cluster triage.
  * **Incident Explorer (`/events`):** High-resolution log search with CIDR subnets, exact time horizons, and classification tags.
  * **Network Notes (`/notes`):** Persistent operator knowledge archive and forensic memory for ASNs and Subnets, completely immune to data retention cleanups.
  * **Operational Reports (`/reports`):** Permanent daily executive summaries & normalized peak performance metrics, generated at 01:00 AM before data retention cleanups.
  * **Event Log (`/poll-log`):** Background collection audit trail, latency tracking, and automatic recovery events.
  * **Crawlers & Bots (`/crawlers`):** Official search engine and AI scraper IP ranges with synchronization metrics.
  * **System & Config (`/system`):** Retention policies, database internals, polling cascades, live MCP & AI forensics telemetry, and manual maintenance triggers.
  * **Help & Guide (`/help`):** Full offline documentation repository.

---

## 🕒 Investigation History & Cross-View Navigator

The Investigation History is an operator-centric workflow accelerator accessible via the clock emoji (`🕒`) in the top navigation bar.

### Core Architecture & Privacy:
* **Client-Side Persistence:** History entries are stored exclusively in the browser's `localStorage` under `antidos_investigation_history`. Zero database tables, zero network overhead, and completely private to the operator's browser session.
* **Universal Auto-Capture:** As you navigate the Collector, IP addresses, CIDR subnets, and Autonomous System Numbers (ASNs) are automatically recorded:
  * **Search & Filters:** Entering or submitting an IP or Subnet in `clientQuery`, an ASN in `asn`, or a query in `q`.
  * **Interactive Table Clicks:** Clicking on IP links, monospace badges, subnet groups, ASN tags, or note triggers (`+📝`) anywhere in the application.
  * **Direct Query Parameters:** Loading bookmarked or shared URLs containing investigation parameters.
  * **Manual Quick Add:** Pasting or typing any IP, CIDR subnet (e.g. `198.51.100.0/24`), or ASN (e.g. `AS15169`) directly into the drawer's search bar.
* **Capacity & Deduplication:** Maintains up to the 50 most recent targets in reverse chronological order. Accessing an existing target moves it to the top with refreshed relative timestamps and merged contextual metadata (such as AS organization, country, and crawler labels).

### Rapid Cross-View Navigation Actions:
Each entry in the history drawer provides direct one-click links tailored to its entity type:
* **IP Addresses:**
  * `📋 Incidents`: Jumps to Incident Explorer (`/events?clientQuery=...`) with raw request timestamps and block reasons.
  * `⚠️ Offenders`: Filters Top Offenders (`/offenders?clientQuery=...`) for activity patterns and surge metrics.
  * `⚡ Subnet`: (If subnet group is detected) Jumps directly to Subnet Profile & Surge radar (`/profiles?clientQuery=...`).
  * `📝 Note`: Opens the in-place note modal to view or annotate the client's network.
* **CIDR Subnets:**
  * `⚡ Profiles`: Jumps to 30-Day moving baselines, surge multipliers, and bot-mix charts (`/profiles?clientQuery=...`).
  * `⚠️ Rollup`: Filters Top Offenders in Subnet Rollup mode (`/offenders?groupBy=SUBNET&clientQuery=...`).
  * `📋 Incidents`: Filters all events occurring within that subnet partition.
  * `📝 Note`: Opens the modal dialog to create or edit a persistent operator annotation.
* **ASNs:**
  * `⚡ Profiles`: Discovers all tracked subnets originating from this Autonomous System (`/profiles?asn=...`).
  * `⚠️ Offenders`: Displays top offending clients belonging to this ASN.
  * `📋 Incidents`: Displays all raw incidents originating from this ASN.
  * `📊 Analytics`: Switches to Visual Telemetry to observe fleet-wide bot composition.
  * `📝 Note`: Annotates the ASN with a verdict (`CLEAN`, `SUSPICIOUS`, `MALICIOUS`, `IGNORE`).

### History Management:
* **Filter Chips:** Quickly narrow down the list by clicking `All`, `🌐 IPs`, `⚡ Subnets`, or `🏢 ASNs`.
* **Instant Filter Input:** Typing in the search field filters matching values and enriched metadata in real-time.
* **Individual Removal:** Click the `&times;` icon on any card to delete it from history.
* **Clear Entire History:** Click `🗑️ Clear` in the drawer header to purge all entries after confirmation.

---

## Fleet Overview Dashboard

Accessible via `/`. The central command center summarizing telemetry across all connected Tomcat servers and Anti-DoS Valve instances.

### 1. Fleet KPI Summary Cards
* **Total Requests (24h):** Aggregate HTTP requests processed by all monitored valves within the last 24 hours.
* **Blocked Incidents (24h):** Total count of HTTP 429 rate-limit blocks enforced across the fleet.
* **Marked Requests (24h):** Highlighted in purple when valves running in marking mode (such as email harvester protection) or simulation mode are active. Quantifies requests evaluated above rate thresholds and tagged without issuing an HTTP 429 error.
* **Block Rate (%):** Proportion of requests blocked; sudden spikes above baseline indicate ongoing volumetric or distributed attacks.
* **Monitored Nodes:** Online server instances vs. total configured endpoints.

### 2. Monitored Server Nodes Grid
Each card represents a distinct Tomcat instance:
* **Health Badge (`ONLINE` / `OFFLINE`):** Node responsiveness detected via background polling.
* **Uptime & Latency:** Response time for the `/antidos-status` JSON handshake.
* **Host Resource Indicators:** Live CPU utilization, JVM heap memory percentage, and Tomcat worker thread count (`busy / max`).
* **Valve Breakdown:** Lists each active valve within that node, its current operating mode (`BLOCKING` or `MARKING`), slot length, and request throughput.
* **Direct Navigation:** Click any server card header to open the dedicated **Server Node Detail View** (`/server/{serverId}`).

### 3. Quick Visual Telemetry Summary
The fleet dashboard embeds a high-level visual summary of incoming traffic and rate-limiting blocks. For dedicated filter controls, interactive category focus pills, logarithmic zooming, and full residential cluster drilldowns, switch to the dedicated **[Visual Analytics & Cluster Forensics](/analytics)** view.

### 4. Quick Top Offending Clients (Fleet-wide)
A quick-look table showing top blocked IPs across all servers with one-click time horizon toggles (`1h`, `24h`, `7d`). For full forensic rollup analysis, use the dedicated Top Offenders view.

---

## Visual Analytics & Cluster Forensics (/analytics)

Accessible via `/analytics`. A dedicated visual observability cockpit designed for deep telemetry analysis, pattern recognition, and cluster forensics across long time horizons (`1h`, `6h`, `24h`, `7d`).

Powered by local, self-contained Chart.js (`chart.umd.min.js`), this view delivers high-throughput client-side rendering with logarithmic scaling, dynamic tooltips, and interactive click-to-filter drilldowns without external CDN or npm dependencies.

### 1. View Controls & Streamlined Scope Filter
To provide an uncluttered forensic workflow, controls are logically partitioned between the top **Scope Filter Form** and the **Chart Card Header**:

* **Top Scope Filter Form (Node & Valve Selection):**
  * **Target Servers:** Multi-select checkboxes to isolate specific Tomcat nodes or compare multi-region deployments.
  * **Valves:** Multi-select checkboxes to isolate specific rate-limiter instances (`Primary-Limiter`, `Subnet-Guard`) or evaluate all valves combined.
  * **One-Click Auto-Submit:** Toggling any server or valve immediately applies the filter via reactive HTMX (`#analytics-filter-form`), while preserving the currently selected time window and focus mode tab.
* **Chart Card Header (Focus Mode & Time Presets):**
  Positioned directly above the charts, these controls provide immediate context and switch views seamlessly without requiring a form submission:
  * **Focus Mode Tabs:**
    * `Timeline & Bot-Mix`: Dual view featuring the stacked Traffic & Attack Timeline alongside the Bot-Mix Donut.
    * `Server Load`: Dual-axis load correlation chart overlaying traffic bars with JVM CPU, post-GC heap floor, Tomcat worker threads, and exact GC pause overhead.
    * `Cluster Scatterplot`: 2D cluster forensic map identifying distributed residential proxy networks.
    * `Endpoints`: Canonical URL hotspot ranking and drilldown analysis isolating automated internal traffic.
    * `User-Agents`: Telemetry analysis of User-Agent distributions, semantic client families, authentication ratios, incident correlations, and origin ASNs / Subnets.
    * `Config Advisor`: Automated operational diagnostic engine detecting search engine crawler drops, blocked internal/RFC 1918 subnets, shared NAT risks, edge offload opportunities, and unmitigated server resource pressure.
  * **Time Horizon Selector (`1h`, `6h`, `24h`, `7d`):**
    * `1h`: High-resolution real-time monitoring of active incidents and sudden traffic surges.
    * `6h`: Shift-level analysis covering recent peak or off-peak business cycles.
    * `24h` (Default): Comprehensive daily baseline identifying diurnal cycles and recurring scraper waves.
    * `7d`: Long-term trend analysis, baseline traffic growth, and persistent botnet activity.
* **Unified State Synchronization:** Switching time horizons or tabs via the chart card header automatically updates the hidden state in the top filter form. Subsequent server/valve filter changes faithfully preserve the active time horizon and focus mode.
* **Reactive HTMX Integration:** Switching any filter triggers an asynchronous HTMX request (`hx-get="/fragments/analytics-overview"`) targeting `#analytics-container`. Chart.js instances are cleanly destroyed and re-instantiated with zero screen flicker and no full-page reloads.

---

### 2. Traffic & Attack Timeline (Stacked Bar / Area Chart)

Visualizes the temporal evolution of fleet traffic by stacking allowed requests against enforced rate-limiting blocks.

#### Chart Anatomy & Metrics:
* **X-Axis (Time):** Chronological bucket timestamps automatically adjusted to the selected horizon (minute intervals for `1h`, hourly intervals for `24h`/`7d`).
* **Y-Axis (Requests / Blocks):** Dynamic linear scale showing HTTP transaction volume per time slice.
* **Allowed Requests (Sky Blue / Cyan):** Total HTTP requests passed cleanly through the Valve to the upstream application.
* **Blocked Attacks (Vivid Danger Red):** HTTP 429 (`Too Many Requests`) blocks enforced by the Valve against abusive IPs or subnets.
* **Marked / Simulation (Vivid Purple):** Requests exceeding thresholds on valves operating in marking mode (e.g. email harvester protection) or valves running in simulation mode. Monitored and soft-tagged without blocking upstream traffic.

#### Forensic Interpretation & Signature Patterns:
* **Organic Traffic Baseline:** A healthy application exhibits smooth diurnal curves (rising during business hours, dipping at night) where the red block line remains near zero or represents a tiny, stable fraction (< 0.5%).
* **Volumetric Layer-7 Flood (DDoS):** Marked by an abrupt vertical spike in red blocks while the blue line remains capped at the application's capacity threshold. The Valve successfully absorbs the spike, protecting backend Tomcat threads and database connection pools from exhaustion.
* **Scheduled Scraper Cron Job:** Sharp, periodic block spikes appearing at exact clock intervals (e.g., every hour at :00, or daily at midnight UTC). Typically driven by automated price scrapers, competitor bots, or vulnerability scanners.
* **Low-and-Slow Attack Waves:** Steady, elevated block rates persisting across days without dramatic volume peaks. Indicates distributed crawlers attempting to harvest data just below aggressive throttling limits.

---

### 3. Traffic Composition & Bot-Mix (Donut Chart)

Provides an immediate forensic breakdown of who is consuming your application's resources and what proportion of each category is being rate-limited.

#### Intelligence Categories:
1. **`SEARCH_ENGINE` (Green):** Verified search engine crawlers (Googlebot, Bingbot, Yandex) authenticated against official published IP ranges. Crucial for SEO health monitoring; block rates here should ideally be 0%.
2. **`AI_CRAWLER` (Purple):** Commercial AI scrapers and dataset miners (OpenAI GPTBot/ChatGPT-User, Anthropic ClaudeBot, PerplexityBot, Common Crawl, Bytespider).
3. **`DATACENTER` (Amber / Orange):** Traffic originating from cloud hosting facilities and VPS providers (AWS, Hetzner, DigitalOcean, OVH, Azure). Rarely genuine human end-users; high rates here indicate automated crawlers, headless browser automation, or attack vectors.
4. **`RESIDENTIAL` (Blue):** Legitimate consumer broadband and fiber ISPs (Comcast, Deutsche Telekom, Orange, Vodafone). High block rates in this category demand scrutiny (see Scatterplot below).
5. **`PRIVACY_RELAY` (Teal):** Verified consumer privacy relay networks (such as Apple iCloud Private Relay operated via Cloudflare/Fastly/Akamai egress nodes). Represents genuine Apple Safari end-users rather than datacenter bots.
6. **`TOR_EXIT_NODE` (Deep Purple):** Relays from the public Tor anonymity network. Frequently abused for credential stuffing, automated registration, and vulnerability probes.
7. **`MOBILE` (Sky Blue):** Cellular 4G / 5G carrier gateways (CGNAT). Because hundreds of mobile handsets share a single carrier IPv4 address, moderate block rates may occur during peak mobile usage.
8. **`PRIVATE_NET` (Slate Gray):** Internal RFC 1918 traffic (`10.0.0.0/8`, `192.168.0.0/16`, `127.0.0.1`) from upstream load balancers, health checkers, or container meshes.
9. **`UNKNOWN` (Muted Gray):** Standard client traffic without specific intelligence tags or unclassified ASNs.

#### Interactive Forensic Capabilities:
* **Percentage Share:** Shows volume distribution at a glance.
* **Hover Tooltips:** Hovering over any segment displays total requests, blocked count, and the specific **Block Rate Percentage** for that category.
* **Click to Filter:** Clicking a donut segment automatically activates the corresponding category filter, narrowing down the timeline and cluster views.

---

### 4. Residential Proxy & Subnet Scatterplot (2D Cluster Visualizer)

The most advanced forensic instrument in the Anti-DoS Collector, engineered specifically to uncover distributed botnets and commercial proxy networks.

#### The "Residential Proxy" Evasion Dilemma:
Traditional rate-limiting relies on counting requests per IP address. Attackers bypass this by utilizing commercial residential proxy networks (e.g., Bright Data, Oxylabs, Smartproxy) consisting of millions of compromised consumer routers and IoT devices. An attacker distributes 100,000 scraping requests across 50,000 distinct IP addresses—each IP sends only 2 requests, easily staying below per-IP thresholds!

The Scatterplot solves this by mapping traffic aggregated across enclosing **Subnet Partitions** (`/24` for IPv4, `/64` for IPv6) over time.

#### Coordinate Space & Aesthetics:
* **X-Axis (Distinct Client IPs - Logarithmic):** Measures the width of the attack footprint within the subnet (from 1 IP up to 256 IPs for a `/24`).
* **Y-Axis (Average Requests per IP - Logarithmic):** Measures how aggressively each individual IP in that subnet acted.
* **Bubble Radius ($R$):** Dynamically and relatively scaled proportional to total request volume within the current view window:
  $$R = R_{\min} + (R_{\max} - R_{\min}) \cdot \sqrt{\frac{\text{Requests} - V_{\min}}{V_{\max} - V_{\min}}} \quad (6 \le R \le 26\,\text{px})$$
  Ensures that low-volume clusters remain clearly clickable ($R \ge 6\,\text{px}$) while high-volume campaign leaders stand out without obscuring neighboring bubbles ($R \le 26\,\text{px}$).
* **Block-Rate Arc Indicator (Outer Red Ring):**
  Each bubble features a dynamic circular perimeter arc indicating the percentage of blocked requests ($0\% \dots 100\%$):
  * **No Arc (0% Blocked):** Signals a successful **Rate-Limiting Bypass / Evasion** where requests slipped past per-IP limits unimpeded.
  * **Partial Arc ($1\%\dots99\%$):** Shows partial throttling enforcement across the subnet.
  * **Full Closed Ring (100% Blocked):** Indicates complete mitigation of the subnet's traffic by the Valve.
* **Logarithmic Scaling:** Employs logarithmic $X$ and $Y$ scales so that single rogue IPs ($X=1, Y=10{,}000$) and massive distributed clusters ($X=200, Y=3$) are visible simultaneously without clustering at the axes.

#### Cluster Quadrant Analysis:
```
           High Avg Reqs / IP
                   ▲
   [Traditional Brute-Force]   │   [Heavy Datacenter Scraper]
   Few IPs, huge volume each   │   Dense subnet, high throughput
   (Single-IP limiter catches) │   (Easy to block via /24 CIDR)
───────────────────────────────┼───────────────────────────────
   [Organic Consumer Noise]    │   🔴 [DISTRIBUTED RESIDENTIAL BOTNET]
   Few IPs, low volume         │   Massive number of distinct IPs,
   (Normal browsing)           │   each staying below per-IP limits!
                   ▼
           Low Avg Reqs / IP ────────► High Distinct IPs
```

* **Quadrant 1 (Top-Left - Traditional Single-Source Floods):** Low distinct IPs ($X \le 2$), very high requests per IP ($Y > 500$). Handled effectively by standard Anti-DoS Valve client IP limits.
* **Quadrant 4 (Bottom-Right - Distributed Botnets & Rotating Proxies):** High distinct IPs ($X \ge 10$), low requests per IP ($Y < 50$). **This is the smoking gun of residential proxy attacks.** Even though no single IP exceeded rate limits, the subnet as a whole executed a synchronized distributed campaign!

#### Forensic Controls Toolbar (Dimension, Traffic & Auth Triage):
Located directly above the 2D scatter canvas, the forensic toolbar enables surgical filtering and aggregation:
* **Aggregation Dimension (`Dimension`):**
  * `🌐 Subnets (/24)`: Standard CIDR subnet partitioning (`/24` for IPv4, `/64` for IPv6). Excellent for spotting localized proxy egress blocks.
  * `🏛️ ASN Rollup`: Aggregates all disjoint subnets across an entire Autonomous System into a single cluster point. Critical for diagnosing massive night-time attacks or distributed proxy swarms spanning thousands of residential IPs across consumer ISPs (e.g. AS12345, AS9009) where per-subnet metrics would otherwise be diluted.
* **Traffic Category Filtering (`Traffic`):**
  * `All`: Displays all clusters without traffic classification restrictions.
  * `🛡️ Exclude Bots`: Filters out verified search engines (Googlebot, Bingbot) and AI crawlers so legitimate web crawlers do not dominate the top cluster slots and obscure stealth residential proxy swarms.
  * `🏠 Residential Only`: Filters strictly for consumer broadband and fiber ISP subnets.
  * `🏢 Datacenter Only`: Filters for cloud hosting and VPS provider IP ranges.
* **Authentication & Login State Filtering (`Authentication`):**
  * `All`: Shows clusters regardless of user authentication status.
  * `🚨 No Logins (0 Auth)`: Filters for clusters where **zero authenticated requests** were observed (`authenticatedRequests == 0`). In applications with user authentication enabled (`authTrackingMode="COOKIE"`), distributed scraping swarms and botnets almost never possess legitimate login sessions.
  * `🔐 With Logins`: Isolates clusters containing authenticated user activity. Prevents collateral damage by verifying real human customer presence (e.g. corporate NATs, university networks, CGNAT pools).

#### Cluster Risk Ratings & Color Legend:
* 🔴 **Crimson Red (`CRITICAL` / `HIGH`):** Heuristically flagged **Residential Proxy Evasion**. High distinct IP count in consumer ISP subnets with low average requests per IP.
* 🟠 **Amber Orange (`MEDIUM`):** Datacenter / Cloud scraper cluster. Subnets originating from hosting ASNs.
* 🟣 **Purple (`ELEVATED`):** Tor exit nodes or commercial VPN gateways.
* 🟢 **Emerald Green (`BENIGN`):** Verified crawler subnets (e.g. Googlebot IP ranges).
* 🔵 **Sky Blue (`LOW`):** Standard unclassified or mobile CGNAT traffic.

#### Operator Forensic Notes & Verdict Recognition:
* **Visual Bubble Outlines:** Any cluster bubble whose Subnet or enclosing Autonomous System has an active operator note in the Forensic Memory is styled with a prominent, thickened border colored according to its verdict (e.g., 🔴 Malicious `#f43f5e`, 🟡 Suspicious `#f59e0b`, 🟢 Legitimate `#10b981`, 🔵 Internal `#38bdf8`, ⚪ Info `#94a3b8`).
* **Enhanced Hover Popup (Tooltips):** Hovering over any cluster circle displays full note forensics and diversity metrics directly in the Chart.js popup:
  * Title indicator displaying the effective verdict badge (e.g. `Subnet: 185.246.221.0/24 🟡 [Suspicious]`).
  * Subnet note line with verdict icon, categorization name, and excerpt (e.g. `📝 Subnet Note: 🟡 Suspicious - "Known residential proxy egress block"`).
  * ASN note line with verdict icon, categorization name, and excerpt (e.g. `📝 ASN Note (AS3320): 🟢 Legitimate - "Major German ISP"`).
  * **Distinct IPs in Subnet (X) & Ø Requests / IP (Y):** Exact coordinate metrics reflecting cluster footprint width and individual intensity.
  * **Distinct User-Agents:** Number of unique User-Agent signatures observed within the subnet (tracked via an allocation-free 64-bit probabilistic hash bitmask in the Valve). A wide client IP footprint with `Distinct User-Agents: 1` strongly corroborates a synchronized botnet monoculture.
  * Total request volume, blocked count, block rate percentage, and visitor cookie retention ratio.

#### Subnet Cluster Forensics Table & Quick Filters:
Positioned directly beneath the scatter canvas, this interactive breakdown table transforms visual patterns into actionable operational data:
* **Quick Filter Chips:**
  * `All`: Displays all analyzed subnet clusters.
  * `🚨 0 Logins`: Instantly filters for clusters with zero authenticated login requests—surfacing anonymous scraping campaigns and botnets.
  * `⚠️ 0% Blocked (Bypass)`: Instantly isolates clusters that completely evaded rate limiting—the prime indicator for distributed residential proxy campaigns.
  * `📝 With Notes`: Filters for clusters that have existing operator annotations or triage verdicts.
* **Click-to-Sort Columns:** Sort by Subnet/ASN, Provider & Country, Distinct IPs ($X$), Ø Reqs/IP ($Y$), Total Volume, Blocked Count, Block Rate %, or Authenticated Logins.
* **Bidirectional Hover & Click Synchronization:**
  * Hovering over any table row programmatically highlights and opens the tooltip for the corresponding bubble in the scatterplot.
  * Clicking any bubble in the scatterplot smoothly scrolls to and illuminates the corresponding record in the table.
* **Inline Note Triage:** Subnet and ASN notes can be viewed or assigned directly from the table using the `+📝` and verdict badges.
* **Deep-Dive Drilldown:** Each row provides an `Inspect →` link navigating directly to `/offenders` (grouped by `SUBNET` or `ASN`) to audit the underlying individual client IPs.

---

### 5. Configuration & False-Positive Advisor (`tab=advisor`)

The **Config Advisor** is an automated diagnostic engine evaluating historical telemetry against rate-limiting heuristics to safeguard legitimate business traffic, prevent SEO damage, and optimize Valve configurations across the fleet.

#### Diagnostic Rule Categories:
1. **Search Engine Collateral (CRITICAL):**
   * Detects verified crawlers (`Googlebot`, `Bingbot`, `Applebot`) receiving HTTP 429 rejections due to aggressive indexing bursts exceeding human-calibrated rate limits.
   * Recommends adding crawler IP subnets to the Valve's `alwaysAllowedIPs` attribute or adjusting crawl path exclusions in `nonRelevantPaths`.
2. **Internal & Private Infrastructure Blocked (CRITICAL / WARNING):**
   * Identifies internal RFC 1918 traffic (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) being throttled on public or internal-facing valves.
   * Distinguishes between trusted intranet subnets that need whitelisting in `alwaysAllowedIPs` and unforwarded reverse proxy/load balancer traffic requiring Tomcat's `RemoteIpValve`.
3. **Residential & NAT False-Positive Risk (WARNING):**
   * Evaluates residential subnets with high returning cookie ratios ($\ge 75\%$) and multiple clients sharing an external IP.
   * Recommends enabling visitor cookie tracking (`visitorCookieEnabled="true"`) to provide headroom for authenticated returning visitors without loosening the per-IP cap for new clients.
4. **Cloud & Datacenter Attack Offloading (INFO):**
   * Highlights massive cloud scraper waves (e.g. cloud/hosting ASNs) safely mitigated by AntiDoSValve.
   * Suggests edge firewall offloading (e.g., iptables / cloud WAF) to conserve Tomcat thread resources during sustained volumetric attacks.
5. **Unmitigated Resource Pressure (CRITICAL / WARNING):**
   * Cross-checks `server_resource_rollups` (`Peak CPU >= 80%`, `Busy Threads >= 80% of maxThreads`, or `GC Overhead >= 10%` across $\ge 2$ buckets) against Valve block ratios (`< 5%` blocked requests).
   * Alerts operators when expensive application endpoints (such as `/api/v1/search` or `/catalog/details`) or sub-threshold distributed scraping waves exhaust Tomcat resources without triggering existing rate limits.

#### Consolidated Directives & One-Click Snippets:
* The Advisor aggregates all detected internal and crawler subnets into a single, clean regular expression pattern and provides a copy-ready XML snippet for Tomcat's `server.xml`:
  ```xml
  <Valve className="org.henbru.antidos.AntiDoSValve"
         monitorName="PRIMARY-LIMITER"
         alwaysAllowedIPs="10\.77\.25\..*|40\.77\.167\..*|52\.167\.144\..*|66\.249\.79\..*" />
  ```
* Programmatic access is available via REST at `/api/v1/analytics/advisor`.

---

### 6. User-Agent Analysis & Bot Profiling (`tab=user-agents`)

The **User-Agents** focus tab cross-correlates request header samples captured by Anti-DoS Valves (`sampleUserAgent` and `sampleAuthenticated`) with Autonomous Systems and rate-limiting incidents across the fleet.

#### Sampling Telemetry & Confidence Detection:
* **Active Sampling (`activeSampleThreshold`):** Valves configured with `activeSampleThreshold > 0` (e.g. `2`–`5` on subnet valves, `10`–`20` on IP valves) track and expose high-fidelity request snapshots (HTTP method, URI, User-Agent, and authentication flag) once a non-blocked client or subnet counter reaches the threshold. Using **semantic priority scoring (Levels 0–3)** and pre-threshold candidate tracking, the Valve prioritizes mutating actions (`POST`/`PUT`, Level 3) and content routes (`.html`, `.jsp`, extensionless paths, documents, Level 2) over static frontend assets (`.js`, `.css`, Level 0), ensuring telemetry reflects the actual content endpoints targeted by bots and scrapers.
* **Incident Sampling:** Blocked and marked clients always capture a request sample upon exceeding rate limits.
* **Confidence Notice Banner:** If active sampling is disabled (`activeSampleThreshold="0"`) across connected valves or total sampled events are under 20 within the selected window, the dashboard prominently warns that telemetry is heavily biased toward blocked offenders and may underrepresent legitimate browser traffic.

#### Key Telemetry Metrics & Heuristics:
1. **Semantic Family Categorization:** User-Agent strings are classified into structured families without external dependencies:
   * **Browsers:** `CHROME`, `FIREFOX`, `SAFARI`, `EDGE`, `OPERA`, `MOBILE_BROWSER`.
   * **Automated Tools & Libraries:** `PYTHON_REQUESTS`, `CURL`, `GO_HTTP`, `JAVA_HTTP`, `NODE_FETCH`, `PHP_HTTP`, `SCRAPY`, `POSTMAN`, `AUTOMATED_TOOL`.
   * **Crawlers & Spiders:** `SEARCH_CRAWLER`, `AI_CRAWLER`.
   * **Anomalous / Missing:** `EMPTY_OR_BLANK`, `CUSTOM_OR_UNKNOWN`.
2. **Authenticated Client Share:** Tracks whether the User-Agent was observed in requests carrying valid authentication cookies or session credentials (`sampleAuthenticated=true`). Legitimate desktop and mobile browsers exhibit healthy authentication ratios, whereas scrapers and automated bots rarely possess authenticated sessions.
3. **Incident Rate Correlation:** Quantifies the proportion of samples associated with HTTP 429 rate blocks or simulation marks:
   $$\text{Incident Rate} = \frac{\text{Blocked Samples} + \text{Marked Samples}}{\text{Total Samples}} \times 100\%$$
4. **Origin ASNs & Subnet Footprints:** For suspicious or automated User-Agents, the dashboard lists the top Autonomous Systems (e.g. cloud/hosting providers or generic residential ASNs) and CIDR subnets from which the User-Agent originated, allowing operators to cross-check with ASN notes or inspect origin behavior.
5. **Stage-0 Immunity & 3-Pillar Heuristic Evaluation Engine (`dim_user_agent` & `user_agent_hourly_rollups`):**
   Each observed User-Agent is tracked in `dim_user_agent` alongside hourly evaluation snapshots in `user_agent_hourly_rollups` (retained up to 30 days) and assessed through a two-stage decision pipeline. Inactive `AUTO` profiles without an operator note or `mitigation_ua_rules` reference are automatically pruned after `collector.user-agent-retention-days` (default `60` days; low-volume profiles with `<= low-activity-rollup-max-requests` lifetime hits are pruned earlier after `low-activity-rollup-retention-days`, default `7` days):

   * **Stage 0 — Automatic Immunity Guards (Exempt from Negative Scoring):**
     Before any suspicion heuristic is evaluated, traffic matching any of these barriers receives an unconditional immune verdict:
     1. **Internal / Campus Network Immunity (`IMMUNE_INTERNAL`):** Protects internal devices, intranet scripts, and legacy unauthenticated kiosk/signage displays operating from `PRIVATE_NETWORK` or `INTERNAL_NETWORK` ranges whenever internal request share reaches the configured percentage threshold (default $\ge 5.0\%$) or absolute internal request floor ($\ge 100$ requests).
     2. **Verified Search Engine Immunity (`IMMUNE_SEARCH_ENGINE`):** Exempts verified `SEARCH_ENGINE` crawler IP feeds (default $\ge 50.0\%$ share).
     3. **Authenticated User / App Immunity (`IMMUNE_AUTHENTICATED`):** Exempts genuine desktop/mobile browsers and custom native apps (e.g. Flutter/Dart mobile clients) whenever authenticated sample ratio (default $\ge 1.0\%$, min 2 samples) or slot-level authenticated count ratio ($\ge 2.0\%$, min 10 auth requests) confirms active logins.

   * **Stage 1 — 3-Pillar Heuristic Classification (External Zero-Auth Traffic):**
     Non-immune User-Agents are evaluated against three complementary detection pillars (plus legacy signature/version checks):
     1. **Pillar 1 — Ultra-Spread Proxy Botnet (`SUSPICIOUS_ULTRA_SPREAD`):** Detects heavily distributed scrapers and sliced version-ladder campaigns rotating across many consumer broadband networks (default high external volume $\ge 2{,}500$ reqs across $\ge 100$ subnets and $\ge 20$ ASNs with low requests per slot $\le 10.0$ or significant browser version lag).
     2. **Pillar 2 — Guilt by Association (`SUSPICIOUS_CORRELATED`):** Detects User-Agents strongly correlated with rate-limiting incidents (default $\ge 30\%$ incident events), active or recent ASN mitigations ($\ge 40\%$ share), or Visitor-Cookie User-Agent spoofing mismatches ($\ge 20\%$ share).
     3. **Pillar 3 — Datacenter Zero-Auth Scraper (`SUSPICIOUS_DATACENTER`):** Flags high-volume unauthenticated User-Agents predominantly originating from cloud, hosting, or Tor exit infrastructure (default $\ge 1{,}500$ reqs, $\ge 80\%$ datacenter share, $0$ auth samples).
     4. **Signature & Version Anomalies (`SUSPICIOUS_SIGNATURE`):** Catches empty User-Agent strings, script/CLI libraries (`python-requests`, `curl`, `Scrapy`) without authentication, synthetic randomized build numbers violating Chromium's `.0.0.0` User-Agent Reduction (`FORGED_BUILD_ANOMALY`, e.g. *Chrome/150.0.6590.913*, `[🎲 Forged Build v...]`), obsolete frozen stacks (e.g. *Chrome 74* outside internal networks), or implausible future versions ($> \text{Stable} + 2$ and absent from Canary/Dev/Nightly feeds), while exempting authentic Beta/Dev/Canary/STP builds (`[🛠️ Preview v...]`) and native mobile `Cronet`/`CriOS`/WebView clients.

   * **Dual-Status Visibility & Non-Overwritable Manual Overrides:**
     Operators can click **`📈 History & Override`** on any row to open its forensic drilldown modal:
     * **Manual Overrides (`manual_override`):** Assign `Always Allowed (Protected)` (`ALWAYS_ALLOW`), `Manual Block Candidate` (`MANUAL_BLOCK`), `Observe Only (Watchlist)` (`OBSERVE_ONLY`), or `Automatic` (`AUTO`) alongside a persistent **Operator Note**. Manual overrides are permanently preserved in `dim_user_agent` and never overwritten by hourly rollups or background refreshes.
     * **Version-Agnostic Pattern Inheritance (*Apply to future versions*):** When saving a non-`AUTO` override in the drilldown modal, operators can check **Apply to future versions**. The Collector normalizes version tokens into a `*`-wildcard pattern (stored in `dim_user_agent.override_pattern`, e.g. `Mozilla/* [en] (X11, U; SecurityScanner *)` or `Mozilla/* (compatible; CustomBot/*; +https://example.com/bot)`). Any newly seen User-Agent matching that pattern automatically inherits the override, operator note, and actor upon first ingestion, and existing `AUTO` profiles matching the pattern are updated immediately without overwriting other explicit manual overrides. Note that `ALWAYS_ALLOW` protects the User-Agent from Stage-1 `AUTO_UA` blocking; downstream per-IP/subnet rate-limit Valves still require IP whitelisting (`alwaysAllowedIPs`) for high-rate authorized scanners.
     * **Simultaneous Automatic Verdict Display:** Even when a manual override is active, both the table row and the drilldown modal continue to display the live `auto_verdict` badge computed by the 3-pillar heuristic so admins can verify classification behavior safely before acting.
     * **Chronological Evaluation History Browser:** Inspect hourly `24h`, `7d`, or `30d` evaluation snapshots (`user_agent_hourly_rollups`) showing request counts, incident rates, subnet/ASN spread, auth/internal ratios, and the exact verdict reason for each hour.
     * **Live Configurable Thresholds & RBAC:** In `CollectorMode.FULL` (and strictly disabled in `OPERATOR`, `VIEWER`, and `AI_AGENT` contexts), administrators can tune all 16 Stage-0 and 3-Pillar thresholds live or reset them to YAML defaults via `/analytics?tab=useragents`. Manual status overrides and operator notes require `FULL` or `OPERATOR` mode (denied to `VIEWER` and `AI_AGENT`).

   * **Authoritative Browser Release Ground Truth (Top 5 Versions):**
     Directly embedded within the User-Agents tab, an authoritative version reference displays the **top 5 most recent versions** for Chrome, Edge, Firefox, and Safari:
     * **Google Chrome & Chromium Core:** Live automated sync via Google Version History API (Canary, Beta, Stable, Extended, Previous).
     * **Microsoft Edge:** Synchronized with Chromium release channels.
     * **Mozilla Firefox:** Live automated sync via Mozilla Product Details API (Nightly, Beta, Stable, Previous, ESR).
     * **Apple Safari (Bundled OS Matrix + Optional Override):** Uses the bundled OS-bound matrix in `browser-versions-baseline.json` by default (updated with each Collector release) and can optionally be overridden via `collector.browser-reference.safari-versions` without rebuilding Java code.

   * **Heuristic Risk Indicators & Signal Distribution Mini-Display:**
     Directly above the User-Agent forensics table, summary pills display live tallies for **Suspicious (3-Pillar / Auto)**, **Immune (Internal / Crawler / Auth)**, **Manual Overrides**, **Protected Legacy / Internal**, **Pillar 1 (Ultra-Spread)**, **Pillar 2 (Mitigation Correlated)**, **Pillar 3 (Datacenter)**, **Tool Signatures**, and **Verified Auth**.

#### Forensic Analysis: The Residential Proxy Scraper Blind Spot
When reviewing User-Agent telemetry during distributed scraping campaigns, operators can spot stealth proxy botnets early by looking for:
1. **Browser User-Agent Spoofing:** Modern scrapers configure standard desktop or mobile browser User-Agent strings, bypassing naive `family.isAutomated()` signature checks.
2. **Residential IP Rotation:** Routing traffic across generic residential broadband networks (e.g. `AS64520`, `AS64521`) keeps datacenter share low while expanding subnet and ASN entropy.
3. **Active Sampling Dilution + Pillar 1 & Stage-0 Immunity:** Even when per-IP rates stay below hard blocking thresholds, Stage-0 authentication/internal immunity isolates genuine users and displays, allowing Pillar 1 (`SUSPICIOUS_ULTRA_SPREAD`) and Pillar 2 (`SUSPICIOUS_CORRELATED`) to expose large unauthenticated scraping waves without collateral damage.

* Programmatic access is available via REST at `/api/v1/analytics/user-agents`.

---

### 7. Endpoint Forensics & URL Hotspot Analysis (`tab=endpoints`)

The **Endpoints** focus tab leverages the Valve's priority-based active and blocked URL sampling to aggregate, normalize, and rank the top targeted endpoints (routes) across the entire server fleet.

#### Why Endpoint Hotspot Analysis is Critical
During high-traffic periods and scraping incidents, operators need immediate clarity on which specific routes or API endpoints are being hammered or scanned. However, raw request metrics are often heavily distorted by internal applications — such as IoT room displays / digital door signs, internal CMS replication/sync jobs, or automated load-balancer health checks — which can easily generate hundreds of thousands of requests per day.

The Endpoint Forensics engine solves this by offering:
1. **Canonical URI Normalization:** Automatically strips matrix parameters (`;jsessionid=...`), query strings (`?...`), redundant slashes, and whitespace, grouping related variants (e.g. `/portal/course/catalog;jsessionid=123` and `/portal/course/catalog?dept=cs`) into their clean canonical route (`/portal/course/catalog`).
2. **Internal Traffic Exclusion:** Filter out RFC 1918 private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`) and configured campus network ranges with a single toggle.
3. **Automated Background Service Filtering:** Automatically isolates and flags known internal background tasks (e.g. `/display`, `/api/room`, `/sync`, `/health`, `/actuator`, `/ping`) as well as routes with $\ge 90\%$ internal traffic share (`🤖 Automated` badge), preventing internal systems from distorting security analytics.
4. **Interactive Deep-Dive Drilldown:** Clicking **Inspect** on any hotspot route opens the **Endpoint Forensic Drilldown Modal**, displaying:
   * **KPIs:** Total Sampled Volume, Blocked Attacks (count and attack ratio), Internal Volume, and Authenticated User Share.
   * **Top Client Subnets & ASNs:** The top Autonomous Systems and /24 subnets hitting this specific endpoint, along with their Client Types (`DATACENTER`, `RESIDENTIAL`, `INTERNAL`) and attack metrics.
   * **Top User-Agents:** The specific User-Agent strings targeting the endpoint, flagged with their Session Attributes (`Authenticated`, `Returning Visitor`, or `Cookieless`).

* Programmatic access is available via REST at `/api/v1/analytics/endpoints` and `/api/v1/analytics/endpoints/drilldown`.

---

### 8. Server Load & Resource Correlation (`tab=resources`)

Accessible fleet-wide or filtered by server/valve via `/analytics?tab=resources`, and individually per Tomcat node inside the **[Server Node Detail View](#server-node-detail-view)** (`/server/{serverId}`).

#### Why Traffic Volume Alone Is Not Enough
Incoming request counts measure traffic pressure at the perimeter, but they hide **asymmetric request cost**: 10,000 requests to static or cached routes leave Tomcat nearly idle, whereas 200 requests targeting an expensive database-backed search endpoint (e.g. `/api/v1/search` or `/catalog/details`) can saturate connector threads, spike CPU, and trigger heavy Garbage Collection—often while staying **below** coarse global rate-limit thresholds. Overlaying server resource curves directly onto request bars exposes both **unmitigated backend strain** and the **protective relief** achieved once the Valve starts deflecting abusive traffic with HTTP 429.

#### Summary KPI Strip & Drift Indicators
Positioned above the chart, the 5-tile KPI strip summarizes the active window:
* **Process CPU (Avg / Peak):** Sample-weighted JVM process CPU average alongside the hottest peak bucket (`0–100%`).
* **Heap (Post-GC Floor / Peak):** Displays the lowest post-GC heap envelope (`Min %`) next to the highest pre-GC peak (`Max %`). When the post-GC floor rises by $\ge 10.0\%$ between the first and final third of the window, a **`Heap Floor Drift +X%`** warning badge highlights potential `HttpSession` accumulation or memory leaks.
* **Busy Threads (Avg / Peak):** Tomcat connector worker thread utilization (`currentThreadsBusy / maxThreads`), often the earliest leading indicator of backend or database pool stalls.
* **GC Overhead (Avg / Peak):** Exact percentage of wall-clock time spent in Garbage Collection pauses (`gc_time_delta_ms / gc_elapsed_ms`).
* **Poll Latency (Avg / Peak):** End-to-end `/antidos-status` HTTP handshake duration (`ms`).

#### Dual-Axis Chart Anatomy & Adaptive Bucket Resolution
* **Left Y-Axis (`Requests / Bucket`):** Stacked traffic bars showing **Allowed Requests** (Sky Blue), **Blocked Attacks (429)** (Crimson Red), and **Marked / Simulation** (Purple).
* **Right Y-Axis (`Resource Utilization %` / `Latency ms`):** Overlaid time-series curves from `server_resource_rollups` (persisted at `collector.resource-rollup-window-minutes`, default `5` minutes). When connected to Valves with active `collectorIntegration`, the Collector automatically consumes 1-second ring-buffer summaries (`systemWindow` via incremental `since` cursors) so every micro-burst between 30-second polls is captured in `Min` / `Avg` / `Max` without extra network load, seamlessly falling back to single-point `system` metrics on older Valves.
* **Adaptive Resolution:** Time buckets automatically scale with the selected horizon—`5m` buckets for `1h`/`6h`, `15m` buckets for `24h`, and `60m` buckets for `7d` (multi-node selections aggregate fleet averages for `Avg`/`Floor` and hottest-node `MAX` for `Peak` lines).

#### Interactive Metric Focus Pills (4 Modes)
1. **`Overview`:** Executive correlation view combining `Process CPU Peak %`, `Busy Threads Peak %`, `Heap Post-GC Floor (Min %)`, `Heap Peak (Max %)`, and `GC Overhead %` on a unified `0–100%` scale.
2. **`CPU & Threads`:** Compares `Avg` (dashed) vs. `Peak` (solid) curves for both JVM CPU and Tomcat connector threads:
   * A wide gap between `Avg` and `Peak` reveals short, intense micro-bursts within a bucket.
   * High `Busy Threads %` paired with low `Process CPU %` points to thread blocking on slow database queries or downstream I/O rather than raw CPU computation.
3. **`Heap Floor vs Peak` *(Solving the JVM Sawtooth Problem)*:**
   * A healthy JVM under load exhibits a young-generation **sawtooth** (heap climbs rapidly, then GC reclaims short-lived objects). Single-point polling at 15–30 second intervals catches random peaks and valleys of that sawtooth.
   * Tracking **`Heap Post-GC Floor (Min %)`** isolates the lower envelope immediately following collections—approximating true retained **Old-Gen / `HttpSession` occupancy**—while **`Heap Peak (Max %)`** tracks allocation burst ceilings.
4. **`GC & Latency`:** Plots exact **`GC Pause Overhead %`** alongside **`Poll Latency Avg / Peak (ms)`**. Because the Collector computes deltas from the JVM's monotonic `gcCollectionTimeMs` counter between consecutive polls (with automatic reset guards on Tomcat restarts and $>10\text{m}$ offline gaps), GC overhead captures every millisecond of pause time occurring between polls without sampling blind spots.

#### Forensic Signature Patterns (Reading the Correlation)
* **Verified Mitigation Relief:** Tall red `Blocked (429)` bars accompanied by flat `CPU`, `Busy Threads`, and `GC Overhead` lines confirm that the Valve is rejecting abusive traffic early in the Catalina pipeline with near-zero allocation overhead.
* **Expensive Sub-Limit Scraping:** Moderate blue `Allowed` bars with near-zero blocks alongside climbing `Busy Threads %` or `CPU %` indicate heavy endpoints being scraped below current limits—pivot to `/analytics?tab=endpoints` and consider a dedicated path-scoped Valve.
* **Cookieless Bot Session Exhaustion:** A steadily climbing `Heap Post-GC Floor (Min %)` (`Heap Floor Drift` badge) during an unblocked traffic wave indicates scrapers ignoring session cookies and forcing the application to allocate fresh `HttpSession` objects per request.

#### Offline `VIEWER` Snapshots & Programmatic Access
* When inspecting historical database snapshots in `VIEWER` mode, the chart automatically anchors its lookback horizon to the snapshot's latest timestamp and seamlessly falls back to `poll_event_log` metrics on pre-V44 databases.
* Programmatic access is available via REST at `/api/v1/analytics/resources` and via the `query_server_resources` MCP forensic tool.

---

### 9. Practical Investigation Workflows

#### Workflow A: Unmasking a Stealth Residential Scraping Wave
1. Navigate to `/analytics` and select the **24 Hours** or **7 Days** time horizon.
2. Click the **Residential Proxies** focus pill.
3. Observe the **Residential Proxy Scatterplot**: Look for crimson bubbles positioned in the bottom-right quadrant ($X \ge 10\text{ IPs}$, $Y \le 30\text{ reqs/IP}$).
4. Hover over the bubble to view the tooltip: Subnet CIDR, Autonomous System (e.g., `AS64520 Residential Broadband A`), total request volume, and heuristic risk rating.
5. Click the bubble: The dashboard transfers you to `/offenders` filtered for that subnet.
6. Verify the incident timeline in `/events`. If abusive intent is confirmed, add the subnet prefix to your perimeter WAF or tune the Valve's `retainedSubnetSlots` threshold.

#### Workflow B: Verifying Zero Disruption to Search Engines (SEO Safeguard)
1. Navigate to `/analytics` and select **7 Days**.
2. Click the **Verified Crawlers** focus pill.
3. In the **Traffic & Attack Timeline**, inspect the red blocked bars. Blocked requests for verified crawlers should be zero or negligible.
4. If blocks appear, check the **Donut Chart** block rate for `SEARCH_ENGINE`.
5. Drill down into `/events?clientType=SEARCH_ENGINE` to verify whether legitimate Googlebot or Bingbot IPs are triggering rate limits, and adjust Valve `clientThreshold` or whitelist settings accordingly.

#### Workflow C: Diagnosing High Server Load Without Rate-Limit Blocks
1. Open the **Server Load** tab (`/analytics?tab=resources`) or the target node's **Load & Resource Correlation** card (`/server/{serverId}`).
2. Switch to **`CPU & Threads`** and **`Heap Floor vs Peak`** to identify whether the strain comes from worker-thread saturation, CPU spikes, or rising post-GC heap floor (`Heap Floor Drift`).
3. Cross-check the time window in the **`Endpoints`** tab (`/analytics?tab=endpoints`) and **`Config Advisor`** (`Unmitigated Resource Pressure` findings) to pinpoint which unblocked route is consuming backend capacity, then tighten path-specific Valve rate limits or `activeSampleThreshold`.

---

## Server Node Detail View

Accessible by clicking any server card header in the fleet dashboard or visiting `/server/{serverId}`. This view provides a deep-dive forensic inspection of an individual Tomcat node, its live Valve pipeline, discovered runtime rate-limiting configurations, slot timeline, and recent blocking incidents.

### 1. Node Telemetry & Environment Header
* **Connection Status:** Displays current node availability (`ONLINE` in green or `OFFLINE` in red with the last detected failure reason).
* **Target Endpoint URL:** Base URL queried by the Collector poller (e.g., `http://tomcat-node-01:8080/antidos-status`).
* **Runtime Platform:** Operating system name, architecture, Java runtime version, and detected Tomcat Catalina container version.
* **Polling Diagnostics:** Last successful synchronization timestamp and HTTP response latency.
* **Host & Runtime Resource Telemetry:** Real-time JVM Process CPU load, System CPU / OS load average, JVM heap memory usage (`used / max` and percentage), active Tomcat connector worker threads (`busy / max`), and cumulative Garbage Collection pause times.

### 2. Load & Resource Correlation
Located directly below the node header, this interactive dual-axis chart correlates this specific server's traffic bars (`Allowed`, `Blocked (429)`, `Marked`) with its historical JVM CPU, `Heap Post-GC Floor (Min %)` vs. `Heap Peak (Max %)`, `Tomcat Busy Threads`, `GC Overhead %`, and `Poll Latency`:
* **HTMX Timeframe Switcher (`1h`, `6h` default, `24h`, `7d`):** Dynamically reloads `/fragments/server-resources` without a full-page refresh.
* **Metric Focus Pills:** Switch client-side between `Overview`, `CPU & Threads`, `Heap Floor vs Peak`, and `GC & Latency` (see [Server Load & Resource Correlation](#8-server-load--resource-correlation-tabresources) for detailed metric semantics and forensic patterns).
* **Synchronized Valve Filtering:** Clicking **Filter Slots →** on a specific Valve narrows the traffic bars in this chart to that Valve (indicated by a `Traffic Filter: <ValveName>` badge) while keeping host-level JVM resource curves overlaid for comparison.

### 3. Monitored Valves & Active Tracking Configuration
Summarizes all Valve instances configured on the node and how the Collector ingests client-level telemetry:
* **Valve Name & Status Badges:** Displays the valve name alongside runtime enforcement indicators:
  * `BLOCKING (429)` (Red): Actively rejects abusive clients with the configured HTTP status code.
  * `MARKING` (Purple): Audit mode — flags offenders and records metrics without dropping connections.
  * `SIMULATION` (Orange): Simulates threshold evaluations for dry-run testing.
  * `COLLECTOR: AUTO / ALWAYS ON / DISABLED`: Indicates the Valve's `collectorIntegration` mode for administrative tracking and remote lifecycle control.
  * `COOKIE: ACTIVE (_adv) / OFF`: Indicates whether tamper-proof visitor cookie tracking is enabled on the Valve to distinguish returning visitors from first-contact requests.
  * `AUTH: COOKIE (AUTH_COOKIE) / OFF`: Indicates whether Authentication Session Tracking is enabled on the Valve to distinguish logged-in users from unauthenticated traffic.
  * **Configured Threshold:** Quick summary of allowed request volume (e.g., `50 req / 60s`).
* **Polling Scope (`INCLUDED` / `EXCLUDED`):** Shows whether the Valve is actively scraped or skipped via endpoint valve regex filters.
* **Active Tracking (`ENABLED` / `DISABLED`):** Indicates whether non-blocked active client counters are pulled.
* **Min-Count Threshold & Safety Limits:** Minimum request count required to retain client telemetry (`count >= X`) and maximum client entries ingested per poll (`activeLimit`).
* **Configuration Source:** Displays where polling rules were resolved (`Endpoint Override`, `Global Valve Rule`, `Global Default`, or `System Default`).
* **Filter Slots Action:** One-click filtering to isolate the timeline, incident tables, and discovered runtime configurations to a single Valve in multi-valve pipelines.

### 4. Discovered Valve Runtime Configurations
Automatically discovered and synchronized from the live Valve JSON API (`?format=json`) into the Collector database without requiring manual configuration. An in-memory hash check guarantees zero redundant database writes during steady-state polling.

* **Pipeline Order & Mode Badges:** Displays pipeline placement (`#1 IN PIPELINE`), operational mode (`BLOCKING` or `MARKING`), simulation flags, server-wide blocking flags, `COLLECTOR: AUTO / ALWAYS ON / DISABLED` mode badge, `COOKIE: ACTIVE (<name>) / OFF` reputation tracking badge, and `AUTH: COOKIE (<name>) / OFF` authentication session tracking badge (e.g., `AUTH: COOKIE (AUTH_COOKIE)`).
* **Valve Description:** Custom operational description configured directly in Tomcat's `server.xml`.
* **Rate Limit Threshold Card:**
  * **Allowed Volume:** Requests permitted per time slice (e.g., `100 req / 60s`).
  * **Sliding Window:** Total observation window and slot breakdown (e.g., `Window: 300s (5 x 60s)`).
  * **Decay Percentage:** Proportion of previous requests carried forward into subsequent slots (e.g., `Decay: 80%`).
* **Subnet Masking Partition Card:**
  * Grouping masks applied to client IP addresses before evaluating counters (e.g., `/32 (IPv4) • /64 (IPv6)`).
  * Informs security teams whether rate limits protect individual hosts or aggregate abusive `/24` or `/64` network blocks.
* **Cache Bounds (LRU Capacity) Card:**
  * Displays maximum capacity limits for active tracking and blocked IP caches (e.g., `10.000 active • 10.000 blocked`), ensuring Valve memory safety under volumetric SYN/HTTP floods.
* **Collector Integration Mode Card:**
  * Displays the configured collector integration mode (`auto`: dynamic 60s active lease upon collector poll, `true`: permanently active independent of pollers, or `false`: disabled, no collector events generated).
* **Visitor Tracking & Cookies Card:**
  * Displays whether encrypted visitor tracking is active (`ACTIVE` or `DISABLED`) and the dynamically discovered cookie name (e.g., `Cookie: _adv` or a custom name like `Cookie: my_app_cookie`), confirming that request streams carry returning visitor telemetry.
* **Auth Session Tracking Card:**
  * Displays whether Authentication Session Tracking is active (`ACTIVE (COOKIE)` or `DISABLED`), along with the monitored login cookie name (e.g., `Cookie: AUTH_COOKIE`) and login endpoint paths (e.g., `Login: /trust`).
* **Status Dashboard URI Card:**
  * Internal status path (e.g., `/antidos-status`) and allowed client IP ranges configured for administrative access.
* **Configured Path Filters & IP Lists (Collapsible):**
  * **Relevant Paths:** White-listed path patterns subject to rate limiting (e.g., `/api/*`, `/login`).
  * **Non-Relevant Paths:** Static assets or bypass routes exempt from counter tracking (e.g., `*.css`, `*.js`, `*.png`).
  * **Always Allowed IPs:** Whitelisted IP ranges immune to rate limiting (e.g., corporate proxies, monitoring probes).
  * **Always Forbidden IPs:** Permanently blacklisted IP addresses or malicious subnets dropped immediately.
* **Synchronized Filtering:** When a specific Valve is selected via the "Filter Slots" option in the Monitored Valves table, the runtime configuration section automatically synchronizes to display only that specific Valve's runtime details (with a clear header indicator like `(Filtered: VALVE-NAME)` and an option to reset back to all valves).
* **Direct JSON Export:** Click the `{ } JSON` badge in the section title to retrieve discovered runtime configurations directly via the REST API (`/api/v1/valves?serverId={id}`).

### 5. Slot History & Timeline
Historical sliding-window slot snapshots collected from this node. Displays slot sequence numbers, absolute time windows, total requests evaluated, active clients tracked, blocked clients detected, and finalization status.

### 6. Node-Specific Blocked Incidents
Chronological log of all rate-limiting incidents detected specifically on this server node. Features full threat intelligence enrichment (client classification badges, country flags, ASN names), request count breakdown (current slot vs. retained history), and one-click navigation to explore incidents across the fleet.

---

## Top Offender Analytics & Subnet Forensics

Accessible via `/offenders`. The premier forensic tool for identifying volumetric scrapers, brute-force bots, and distributed proxy clusters.

### 1. Key Metrics & Request Volume Accuracy
* **Blocked Requests (429) & Marked Requests:** Displays both hard HTTP 429 blocks enforced by the Valve and soft marking / simulation events.
  * Enforced HTTP 429 blocks are highlighted in a vivid danger badge (e.g. `<span class="badge badge-danger">1,250</span>`).
  * Soft marking / simulation mode events are highlighted in purple (e.g. `<span class="badge badge-purple">350 mrk</span>`).
  * If the client generated requests but stayed strictly within configured rate limits (0 blocks and 0 marks), a neutral, muted `0` badge is shown.
* **Total Requests (Raw Volume):** The accurate sum of all attempted requests (`SUM(request_count)`) during the window.
  * Decayed slot carry-overs (`retained_count`) are explicitly excluded from summation to prevent double- or triple-counting across sliding time windows.
  * When blocked requests are present alongside total traffic, an inline percentage indicator is displayed (e.g. `1,450 (85%)`) indicating the proportion of rejected malicious requests.

### 2. Ranking & Sort Priority
Operators can toggle how offending entities are prioritized and sorted:
* **🛑 Most Blocked Requests (429) (`sortBy=BLOCKED`):** (Default) Ranks clients, subnets, or ASNs strictly by the volume of enforced 429 blocks descending. Ideal for acute incident response and immediate attack mitigation triage.
* **🏷️ Most Marked / Simulated (`sortBy=MARKED`):** Ranks entities by volume of soft-marked requests or simulation incidents descending. Essential for auditing non-blocking valves (such as email harvester protection) or evaluating rate limits before turning on hard blocking.
* **📊 Highest Total Volume (`sortBy=REQUESTS`):** Ranks entities by total attempted request load (active + blocked) descending. Enables operators to immediately spot high-throughput crawlers, search engines, or hosting providers (e.g., Hetzner Cloud, Amazon AWS) that issue tens of thousands of requests while remaining just under the rate-limiting threshold.

### 3. Aggregation Modes
* **Individual IP Mode (`groupBy=CLIENT`):**
  Ranks single IP addresses by total block count or traffic volume. Ideal for catching aggressive single-source crawlers, vulnerability scanners, or script kiddies.
* **Subnet Rollup Mode (`groupBy=SUBNET`):**
  Aggregates incidents into enclosing network boundaries:
  * IPv4 addresses are grouped into standard **`/24` subnets** (256 addresses).
  * IPv6 addresses are grouped into **`/64` subscriber blocks**.
  * **Why Subnet Rollup is essential:** Modern botnets rotate between dozens or hundreds of sequential IP addresses within the same cloud or residential subnet. Individual IP counters stay below rate-limit thresholds, but Subnet Rollup instantly reveals the cluster.
  * **User-Agent Diversity Tracking (`X UAs`):** Displays the count of distinct User-Agent signatures observed within the subnet alongside the distinct client IP count. When $\ge 5$ distinct client IPs are active but only **1 distinct User-Agent signature** was recorded, a vivid red danger badge (`badge-danger`) highlights the cluster as a **Botnet Monoculture**, exposing distributed scraping or credential stuffing campaigns where an identical User-Agent header is shared across rotating residential IP addresses.
  * Displays real-time baseline badges (`⚡ Surge`, `💤 Dormancy Break`, `✨ New`) if historical profiles have been calculated.
* **Subnet Baselines & Surge Radar Mode (`groupBy=PROFILES`):**
  A high-performance state table evaluating long-term subnet behavior against recent traffic:
  * **30-Day Daily Baseline:** Calculates normal daily volume over prior weeks.
  * **24h Surge Factor:** Measures sudden multiplication of request rates (`⚡ 15.2x Surge`).
  * **First Seen & Dormancy Tracking:** Detects brand-new subnets (`✨ New`) and breakouts from prolonged periods of zero/minimal activity (`💤 28d Dormancy Break`).
  * **Pattern Filtering:** Rapid one-click triage by pattern (`⚡ High Surge (≥5x)`, `✨ New (<7d)`, `💤 Dormancy Break (≥14d)`, or `🔄 Residential IP Pool Rotation`).
* **ASN Rollup Mode (`groupBy=ASN`):**
  Groups all incidents by Autonomous System Number (e.g., `AS16509 Amazon.com`, `AS14061 DigitalOcean`, `AS8075 Microsoft`, `AS24940 Hetzner Online`).
  Unmasks whether an attack wave originates from bulletproof hosters, cheap cloud providers, or compromised consumer ISPs.

### 4. Rotating Proxy Cluster Detection
When analyzing subnets or ASNs, the system automatically runs heuristic cluster analysis:
* **Cluster Badge (`⚡ ROTATING PROXY CLUSTER`):** Highlighted in warning amber when a high ratio of distinct client IPs within a single `/24` or ASN generate synchronized bursts.
* **Attribution Badges:** Each offender row displays:
  * Autonomous System Number & Organization Name.
  * ISO Country Code & Flag.
  * Client Type classification tag (`DATACENTER`, `RESIDENTIAL`, `AI_CRAWLER`, etc.).

### 5. Forensic Drilldown & Operator Notes
* **Context-Sensitive Investigation Links:**
  * For entities with active rate-limiting blocks, a `View Incidents →` button links directly to `/events` pre-filtered for that target.
  * For entities with zero blocks (e.g. heavy crawlers), a `View Events →` button links directly to `/events` to audit logged unblocked traffic.
* **Inline Network Notes (`+📝` & Verdict Badges):**
  * Beside each identified Subnet and ASN, operators can click `+📝` to record investigative notes directly without leaving the table.
  * When a note already exists, a color-coded verdict badge (🟢 Legitimate, 🔵 Internal, 🟡 Suspicious, 🔴 Malicious, ⚪ Info) is displayed. Clicking it opens the note in a modal with full Markdown rendering, editing capabilities, and forensic quick-links.
  * All notes are **retention-immune** and permanently saved, even after transient traffic rollups are pruned.

---

## Subnet Profiles & Baseline Radar (/profiles)

Accessible via `/profiles`. While `/offenders` focuses on acute rate-limiting blocks and high-volume attacker IPs, **Profiles** serves as the persistent **behavioral census and traffic baseline inventory** for all observed subnets across the entire fleet.

It continuously evaluates 30-day moving daily frequencies against real-time 24-hour activity to unmask stealth attack patterns: sudden traffic surges, newly registered or previously silent subnets waking up, and distributed residential proxy swarms.

### 1. Real-Time KPI Summary Cards
At the top of the screen, six real-time metric cards provide an immediate high-level overview of network anomalies:
* **Total Subnets Tracked:** Aggregate inventory of all distinct `/24` and `/64` subnets recorded in the 30-day profile window.
* **Active in Last 24h:** Subnets that transmitted at least one request during the past 24 hours. Click to isolate active subnets.
* **⚡ High Surge (≥5× & ≥1k req):** Subnets whose 24-hour volume is at least 5 times higher than their 30-day moving daily baseline and satisfies the absolute de minimis volume threshold (default: 1,000 req/24h). Subnets below this threshold are exempted to eliminate low-traffic false alarms.
* **✨ New Subnets (<7d):** Subnets observed for the very first time within the last 7 days. Critical for catching fresh VPS/hosting pools spun up specifically for scraping or DDoS.
* **💤 Dormancy Breaks (≥14d):** Subnets that were completely inactive or silent for at least 14 days and abruptly resumed traffic today.
* **🔄 Proxy Pools:** Subnets exhibiting distributed client IP rotations (≥5 distinct IPs with $\le 20.0$ requests per IP).

*Clicking any metric card instantly filters the table below to the corresponding anomaly pattern.*

### 2. Anomaly Pattern Presets & Live Filter Controls
* **One-Click Pattern Presets:** Instantly toggle between `All Subnets`, `🛑 Blocked (24h)`, `🏷️ Marked / Simulation (24h)`, `⚡ High Surge (≥5x)`, `✨ New Subnets (<7d)`, `💤 Dormancy Break (≥14d)`, and `🔄 Residential IP Rotation`.
* **Live Subnet / Provider Search:** Real-time search field matching CIDR masks (e.g. `198.51.100.`), ASN numbers (e.g. `AS3320`), or organization names (e.g. `Telekom`, `Cloudflare`, `LeaseWeb`).
* **Sort Dimensions:**
  * **24h Surge Multiplier (Highest First):** Ranks most abnormal volume spikes at the top.
  * **24h Blocked Requests (Most Blocked First):** Surfaces subnets with the highest volume of hard HTTP 429 rate-limiting blocks.
  * **24h Marked Requests (Most Marked First):** Surfaces subnets with the highest volume of soft-marked or simulated rate-limiting events.
  * **24h Request Volume (Most Active First):** Ranks by raw traffic volume.
  * **Unique IPs in 24h (Most Distributed First):** Surfaces large distributed botnets and proxy farms.
  * **Inactivity Days before Return (Longest Dormancy):** Surfaces sleeper subnets.
  * **First Seen Date:** Surfaces the freshest subnets.
* **Classification Filtering:** Multi-select pills to restrict analysis by network category (`Datacenter`, `Residential`, `Search Engine`, `AI Bot`, `Mobile`, `Tor Exit Node`, `Unclassified`).

### 3. Transparent Metric Columns & Calculations
Every record in the table presents its metrics with full mathematical transparency:
* **Subnet & Provider:** Displays the CIDR group, country code, ASN badge, and interactive `+📝` / verdict badge to access or record operator notes.
  * **In-Page Subnet & ASN Filtering:** Clicking any **ASN badge** (e.g., `AS3320`) or **Subnet prefix badge** (e.g., `198.51.100.0/24`) instantly applies that filter to the Subnet Profiles table on the current page (`/profiles?asn=...` or `/profiles?clientQuery=...`), allowing operators to rapidly inspect adjacent subnets in the same autonomous system or network segment without losing their profile context.
* **Classification:** Color-coded client type tag.
* **First Seen & Dormancy History:** Exact discovery timestamp, `✨ New` indicator if $<7\text{ days}$, and `💤 Xd Dormancy Break` if the subnet had a silent gap $\ge 14\text{ days}$ prior to its recent activity.
* **30-Day Daily Baseline:** Moving daily average calculated across the prior history up to 29 days:
  $$\text{Baseline} = \frac{\sum \text{Requests}_{\text{prior}}}{N_{\text{days}}}$$
  Where $N_{\text{days}} = \min(29.0, \max(1.0, \text{Available Prior Days}))$. On fresh installations or recently added subnets, $N_{\text{days}}$ scales dynamically with elapsed time rather than assuming a rigid 29-day lookback (see *Dynamic Baseline Calibration* below).
* **Last 24h Activity (Cutoff: HH:mm):** Total requests, hard rate-limiting blocks, and soft-marked requests during the current 24-hour window (calculated up to the latest completed rollup hour), supplemented by the sample-size-weighted 24h returning visitor cookie badge (`🍪 X%`) and authenticated badge (`🔐 Y%`) when visitor tracking is active.
* **24h Unique IPs & Spread:** Distinct client IP count and the average requests per IP ($\frac{\text{Requests}_{24\text{h}}}{\text{IPs}_{24\text{h}}}$), supplemented by the **User-Agent Diversity badge**:
  * **Diverse Mix (`X UAs`):** Displays a neutral grey badge (e.g. `14 UAs`) confirming healthy browser diversity across Chrome, Firefox, Safari, Edge, and mobile WebKit clients typical of authentic end-user subnets.
  * **Botnet Monoculture Warning (`1 UA` in Red):** Highlighted with a vivid red danger badge (`badge-danger`) when $\ge 5$ distinct client IPs are active but only **1 distinct User-Agent signature** was detected across all 24h traffic buckets. This is a critical indicator of synchronized residential proxy swarms where hundreds of hijacked devices execute scripted HTTP requests using a static User-Agent header.
* **Surge Multiplier & Threat Forensics:**
  * **Surge Badge:** $\text{Surge} = \frac{\text{Requests}_{24\text{h}}}{\text{Baseline}}$. Formatted with clear danger/warning colors (e.g., `⚡ 25.0x Surge` for extreme spikes $\ge 10\times$, `⚡ 6.2x Surge` for moderate surges $\ge 3\times$). Tooltips explicitly show the formula calculation: `24h volume (5000) is 25.0x above 30-day baseline average (200.0/day)`.
  * **De Minimis Threshold (Low Volume Surge):** When a subnet's relative traffic spikes $\ge 3\times$ but total 24-hour requests remain below the de minimis threshold (default: 1,000 req/24h, configurable via `collector.surge-min-requests`), a subdued grey badge (`8.5x (Low Vol)`) is displayed instead of a critical red alarm. This prevents low-traffic background noise (e.g., 5 requests today vs. 0.05 daily average = 100x surge) from overwhelming security dashboards.
  * **Initialization & Early Phase Indicators:**
    * `⏳ Initializing`: Displayed when a subnet is newly active in the last 24h with zero prior history ($N_{\text{days}} < 1.0$ or $\text{Requests}_{\text{prior}} = 0$). Surge multiplier defaults to `0.0x` (never triggering false alarms).
    * `⏳ Early Phase`: Displayed alongside the surge multiplier during the first 7 days of calibration to remind analysts that the baseline is still maturing.
  * **Residential IP Pool Rotation Badge (`⚠️ Residential IP Pool Rotation`):** Displayed when distributed multi-IP evasion heuristics trigger ($\ge 5$ distinct IPs, $\le 20.0$ req/IP) AND cookie retention is low ($<40\%$). Excludes human CGNAT gateways where users consistently return cookies.
  * **Automated Scraper Badge (`🤖 Cookie-less Bot`):** Displayed when a subnet produces consistent traffic with $0\%$ visitor cookie retention across multiple requests, indicative of headless scrapers or automated bot scripts ignoring Set-Cookie headers.
  * **Human NAT Gateway Badge (`👥 Human NAT ISP`):** Displayed when a residential/mobile subnet shows multi-IP spread but exhibits high visitor cookie retention ($\ge 40\%$), confirming legitimate human end-user traffic routed through a shared carrier-grade NAT gateway.
* **Forensics Action:** Direct `Events →` link opening `/events?clientQuery=...` pre-filtered for the subnet to drill down into raw request-by-request incident telemetry.

### 4. Dynamic Baseline Calibration & The 3-Phase Model (Fresh Deployments)

Calculating rolling statistical baselines in distributed environments presents a classic bootstrapping problem:
* In a mature deployment with $\ge 30\text{ days}$ of continuous metrics, dividing prior volume by $29.0$ provides smooth, dependable daily traffic baselines.
* However, on a **freshly installed Collector** (e.g., running for only 2 or 3 days), or when a **brand-new subnet** begins transmitting for the first time, hardcoding a fixed 29-day divisor causes severe distortions:
  1. **Artificially Depressed Baselines:** A subnet generating a legitimate, steady volume of 50 requests/day for 2 days would be assigned a distorted baseline of $\frac{100}{29.0} = 3.4\text{ req/day}$.
  2. **False Surge Alarms:** Normal daily traffic of 50 requests today would register as a terrifying $\frac{50}{3.4} \approx 14.7\times$ surge!
  3. **The First-Day Anomaly:** Subnets seen only on Day 1 (zero prior requests) would divide by zero or fall back to treating raw 24-hour volume as the multiplier, flagging virtually every active network as a catastrophic attack.

To solve this without blinding operators during the critical first month of operations, the Anti-DoS Collector employs an automated **3-Phase Calibration Lifecycle**:

| Phase | System / Subnet History | Baseline Divisor ($N$) | Surge Multiplier Behavior | UI Indicator & Badges |
|---|---|---|---|---|
| **Phase 1: Initialization** | $< 24\text{ hours}$ prior data | $0.0$ (Not yet established) | $\text{Surge} = 0.0\times$ (Exempt from alarms) | `⏳ Initializing` (Grey badge) |
| **Phase 2: Dynamic Calibration** | $1 \text{ to } 29\text{ days}$ prior data | $N = \min(29.0, \frac{\text{Prior Hours}}{24.0})$ | $\text{Surge} = \frac{\text{Requests}_{24\text{h}}}{\text{Baseline}}$ (Adaptive) | Calibration Banner on `/profiles` + `⏳ Early Phase` (Days 1–7) |
| **Phase 3: Mature Baseline** | $\ge 30\text{ days}$ history | $N = 29.0$ (Full 30-day window) | Full rolling statistical smoothing | Standard `⚡ X.Xx Surge` badge |

#### Detailed Phase Walkthrough:

1. **Phase 1: Initialization (< 24h Prior Data / Brand-New Subnets):**
   * *When it applies:* The Collector has been running for under 24 hours, OR a subnet has active traffic in the current 24-hour window but zero recorded traffic prior to that window ($\text{Requests}_{\text{prior}} = 0$).
   * *Forensic Behavior:* The baseline is set to `0.0` and the surge factor is set to `0.0x`.
   * *No False Alarms:* The subnet **does not trigger** the `⚡ High Surge (≥5×)` alert and is omitted from the `SURGE` filter. Instead, newly discovered subnets are surfaced cleanly under `✨ New Subnets (<7d)` and `Active in Last 24h`.
   * *Visual Badge:* A neutral badge `⏳ Initializing` is displayed with an informative tooltip (`No prior baseline established yet`).

2. **Phase 2: Dynamic Calibration (Days 1 to 29):**
   * *When it applies:* The database contains between 1 and 29 days of history prior to the current 24-hour window.
   * *Adaptive Divisor Formula:* Rather than dividing by 29, the system queries the earliest recorded rollup start timestamp (`MIN(bucket_start)`) and calculates the actual elapsed history:
     $$N = \min\left(29.0, \max\left(1.0, \frac{\text{Hours between } \text{MIN}(\text{bucket\_start}) \text{ and } \text{Cutoff}_{24\text{h}}}{24.0}\right)\right)$$
     $$\text{Baseline}_{\text{dynamic}} = \frac{\text{Requests}_{\text{prior}}}{N}$$
   * *Concrete Example:*
     * Suppose a Collector was deployed 3 days ago (yielding $N = 2.0$ days of completed history prior to the current 24h window).
     * Subnet `198.51.100.0/24` sent 100 requests during those first 2 days, and sends 50 requests today.
     * **Legacy calculation (flawed):** $\text{Baseline} = \frac{100}{29} = 3.4 \implies \text{Surge} = \frac{50}{3.4} = 14.7\times$ (False Critical Alarm!).
     * **Dynamic calibration:** $\text{Baseline} = \frac{100}{2.0} = 50.0\text{ req/day} \implies \text{Surge} = \frac{50}{50.0} = 1.0\times$ (Completely Normal traffic).
   * *Informational UI Banner:* A blue notice appears at the top of `/profiles`:
     > ℹ️ **Baseline Calibration Active:** Telemetry covers 3 days (10% of 30 days). Baseline calculation dynamically adapts to available history.
   * *Early Phase Tag:* For subnets whose baseline is calculated with under 7 days of prior history, a subtle tag `⏳ Early Phase` appears beside the multiplier to remind analysts that statistical variance is naturally higher than in a mature 30-day baseline.

3. **Phase 3: Fully Mature Baseline (≥ 30 Days):**
   * Once 30 full days of telemetry have accumulated, $N$ reaches its cap of $29.0$.
   * Daily baselines provide robust, long-term moving averages resilient against day-of-week seasonality.
   * The calibration banner on `/profiles` disappears automatically.

### 5. Data Freshness, Rollup Architecture & In-Flight Events
Subnet profiles operate on an intentional two-tier telemetry architecture balancing long-term statistical durability with real-time incident responsiveness:
* **Hourly Rollup Aggregation:** Subnet profile statistics (including the 24h activity counters and 30-day baseline averages) are calculated from hourly bucket aggregations (`client_subnet_rollups`, default 60-minute window). Rollup jobs evaluate strictly **completed** historical windows every 15 minutes.
* **Why Recent Blocks May Temporarily Show 0 in 24h Profile Stats:**
   * Raw client traffic from the ongoing, uncompleted hour is recorded in real-time in `client_events`.
   * However, this in-flight traffic is only committed to `client_subnet_rollups` and recalculated into `subnet_profiles` once the current 60-minute interval closes.
   * *Example Scenario:* If an IP or subnet launches an attack that generates thousands of HTTP 429 rate-limiting blocks 20 minutes ago, the raw blocked events are immediately visible in **Incident Explorer (`/events`)** and **Top Offenders (`/offenders`)**, but the Subnet Profiles table may temporarily show e.g. `5.872 reqs · 0 blocked` until the current hour finishes and the rollup job aggregates those blocks.
* **Data Freshness Badge (`Data Cutoff`):**
   * Displayed directly in the page header next to the title (e.g., `Data Cutoff: 2026-10-28 09:00 (18m lag)`).
   * Clearly informs operators of the exact cutoff timestamp for historical aggregation and the current delay in minutes.
* **Unaggregated Events Alert Banner:**
   * If the Collector detects incoming traffic or rate-limiting events in the current ongoing window that have not yet been aggregated into profile statistics, an amber informational banner is automatically displayed above the search filter.
   * The banner states the exact number of minutes of unaggregated traffic, explains the hourly rollup cutoff, and provides direct one-click links to `/events` and `/offenders` for unbuffered live forensics.
* **On-Demand Profile Refresh (`Refresh`):**
   * Operators can click the **Refresh** button located directly inside the header freshness badge.
   * This triggers an immediate manual catch-up aggregation for recently completed hourly buckets (`POST /profiles/refresh`), recalculates profile metrics across all active subnets, and reloads the table with the freshest possible baseline data.
* **Table Footer Status:**
   * The status bar at the bottom of the profiles table displays the exact `Rollup Data Cutoff: yyyy-MM-dd HH:mm` for auditing and compliance transparency.

---

## Incident Explorer & Forensic Log Search

* **Global Valve Headroom Tab (`/events?tab=global`):** Automatically appears whenever at least one active Valve uses `counterScope = GLOBAL`. Because `GLOBAL` Valves configured with `activeSampleThreshold = 0` only emit `client_events` rows once a block occurs, this dedicated tab reads directly from `slot_snapshots` to display the 24h peak, the highest peak across all currently available history (capped at 7 days, with the exact retained span shown), blocked slot counts, and a peak-preserving Chart.js utilization curve (`MAX(total_requests)` per auto-sized bucket) with a dashed slot-limit line and red markers for buckets containing blocked slots.

Accessible via `/events`. Provides deep-dive, granular search across every recorded rate-limiting event stored in the Collector database.

### 1. Multi-Dimensional Filter Controls
* **Server Nodes:** Checkboxes to isolate or combine specific Tomcat servers.
* **Valve Instances:** Select specific rate-limiter valves (e.g. `Primary-Limiter` vs. `Subnet-Guard`).
* **Time Horizon:**
  * Quick presets: `1 Hour`, `6 Hours`, `24 Hours`, `7 Days`.
  * **Custom Exact Range:** Native date-time pickers allowing exact historical incident forensics.
* **Client IP / CIDR Search:**
  * Matches individual IPv4/IPv6 addresses (e.g., `198.51.100.42`).
  * Matches CIDR prefix ranges (e.g., `198.51.100.0/24` or `2001:db8::/32`).
  * Partial substring search for quick lookup.
* **Client Type Filter:**
  * Multi-select pills to filter by threat categorization: `Datacenter`, `Residential`, `Search Engine`, `AI Crawler`, `Tor Exit Node`, `Mobile`, `Private Network`, `Unknown`.
* **Traffic Status Filter:**
  * `All`: Shows all recorded client events.
  * `⚠️ All Incidents`: Combines both hard HTTP 429 blocks and soft marking / simulation events.
  * `🛑 Blocked (429)`: Filters strictly to clients that received an HTTP 429 Too Many Requests response.
  * `🏷️ Marked / Simulation`: Filters to clients evaluated above thresholds on marking valves (e.g. email harvester protection) or valves running in simulation mode.
  * `🔵 Allowed (Unblocked)` (`ACTIVE` / `ALLOWED`): Filters strictly to allowed client traffic within rate limits (captured via active sampling telemetry). Essential for identifying stealth scrapers, unblocked crawler swarms, or traffic that stays just below blocking thresholds without triggering HTTP 429.
* **ASN Filter:** Filter directly by ASN number or provider name (e.g., `AS13335` or `Cloudflare`).
* **Interactive Network Notes:** Look for verdict badges (🟢/🔵/🟡/🔴/⚪) or click `+📝` on any ASN or Subnet to inspect previous findings or log new notes directly from the incident log.

### 2. High-Performance Server-Side Pagination
Events are streamed with configurable limits (`25`, `50`, `100`, `250`) and offset pagination. The URL dynamically reflects active filters via HTMX `hx-push-url="true"`, allowing links to specific forensic queries to be bookmarked or shared with team members.

### 3. Inline Network Notes & Investigation Intelligence
* **Instant In-Table Logging:** Responders can click `+📝` next to any Subnet or ASN to record intelligence (ticket IDs, partner agreements, or confirmed DDoS botnet clusters) without navigating away.
* **Visual Verdict Badges:** Subnets and ASNs with existing notes feature verdict badges (🟢 Legitimate, 🔵 Internal, 🟡 Suspicious, 🔴 Malicious, ⚪ Info). Clicking any badge opens the note in an overlay modal.
* **Direct Navigation:** From the central Notes repository (`/notes`) or note modals, clicking any ASN or Subnet target pill immediately jumps back into Incident Explorer with that target pre-filtered.

### 4. Visitor Cookie & Authentication Telemetry
* **Cookies & Auth Column (`🍪` & `🔐`):**
  * **Verified Returning Visitors (`🍪 85% (K)`):** Displays green/neutral ratio badges when requests present valid HMAC-signed visitor cookies.
  * **Zero Returning / First-Contact (`🍪 0% (0/N)`):** Highlighted with an amber warning badge when a burst of requests arrives with 0 valid visitor cookies (characteristic of rotating proxy farms, headless scrapers, and botnet probes).
  * **Authenticated Login Sessions (`🔐 68% (K)` / `🔐 0% (0/N)`):** Displays the percentage and count of requests carrying a valid authentication session cookie observed on a configured login endpoint (e.g., `AUTH_COOKIE` issued at `/trust`). Enables instant differentiation between legitimate logged-in users behind shared NAT gateways and unauthenticated scrapers.
  * **Untracked Valve (`—`):** Explicit dash displayed when the originating Valve has both visitor cookie and authentication tracking disabled (`visitorCookieEnabled="false"` and `authTrackingMode="OFF"`). Prevents misinterpreting unmonitored endpoints as 0% returning or authenticated traffic.
  * **Custom Cookie Names:** Telemetry collection and ratios operate identically whether using default cookie names or custom names (`visitorCookieName`, `authCookieName`); the Collector automatically identifies and binds the configured cookie names from overview telemetry.

> [!NOTE] Cold-Start Behavior & Pre-Existing Browser Sessions
> The Valve's internal session cache (`AntiDoSAuthSessionCache`) is held entirely in memory for high performance and zero disk I/O. When an Apache Tomcat instance or Valve restarts, its session cache begins completely empty.
> Consequently, existing browser clients holding valid cookies from before the restart are initially treated as unauthenticated (`🔐 0%`) until they perform a re-authentication, login, or transparent SSO token roundtrip hitting one of the configured `authLoginPaths` (e.g., `/trust`, `/login`, ..). On servers protected entirely behind authentication, observing unauthenticated requests immediately following a server cold start is expected behavior and will naturally transition to ~100% as active client sessions re-register.

### 5. First-Block Request Sample Snapshot (`🔍 METHOD /path`) & 1-Click Note Triage
When an abusive client IP address or subnet transitions into rate-limit blocking (`HTTP 429 Too Many Requests`), the Valve automatically captures an immutable, privacy-safe snapshot of that offending HTTP request:
* **Captured Fields:** HTTP Method (e.g. `POST`), Request URI Path (with query strings stripped for GDPR/privacy compliance, capped at 256 characters), and the `User-Agent` header (capped at 128 characters).
* **Incident Explorer & Recent Events Badge:** Displayed directly underneath the client IP/CIDR in `/events` and `/server/{serverId}` with a distinct rose badge (e.g. `🔍 POST /wp-login.php`). Hovering over the badge displays a tooltip with the complete URI path and User-Agent.
* **1-Click Forensic Note Triage:** Clicking the `+📝` button next to an incident possessing a captured sample automatically pre-fills the Operator Note modal with formatted Markdown:
  ```markdown
  ### Blocked Incident Sample
  - **Offending Request:** `POST /wp-login.php`
  - **User-Agent:** `vulnerability-scanner/2.1`
  - **Server / Valve:** `tomcat-prod-01` (`Primary-Valve`)
  - **Client IP:** `198.51.100.42`
  ```
  The note verdict is automatically initialized to 🔴 `MALICIOUS`, allowing operators to document verified attacks or vulnerability probes in the persistent, retention-immune Knowledge Store (`/notes`) with a single click.

* **Safe Handling of Attacker-Controlled Text:** The sampled URI and User-Agent come straight from internet clients. The Collector keeps them verbatim as evidence (normalized to printable ASCII on ingestion) but never trusts them when displaying: the note pre-fill wraps them in an inline code span that cannot be terminated by a backtick inside the value, and all rendered Markdown (notes and daily reports) shows raw HTML such as `<script>` or `<img onerror=...>` as plain text instead of executing it. Only the `<br>` line break is allowed, and links or images are limited to `http`, `https`, and `mailto` URLs. If you need to show an HTML-like value in a note, put it in a code span.

### Block Diagnosis (Support Lookup) (`/events?tab=diagnosis`)
- **Service Desk & Admin Self-Service Research:** Provides a strictly **read-only** forensic lookup inside Incidents for investigating why a specific user or automated client may have been blocked at a given time (works safely in both full operator mode and Read-Only `VIEWER` mode).
- **Flexible Lookup Inputs:** Search by any combination of **Client IP / CIDR** (IPv4 or IPv6), **User-Agent** (full header, reduced application-log summaries such as `Windows/10 (Chrome/149.0)` or `Mac OS X/10.15 (Safari/18.2)`, substring fragment, or explicit 32-bit hash like `0x98af6905` / `UA:98af6905`), **Target URL or Path** (automatic normalization to `getRequestURI()`, stripping query parameters), **Lookback Window** or **Exact Incident Timestamp +/- Tolerance**, optional **Server / Valve Scope**, and request context toggles (**Assume authenticated user**, **Assume valid returning visitor cookie**).
- **6-Pillar Analysis Pipeline:**
  1. **Client IP & Network Intel:** Resolves canonical `/24` or `/64` subnet, RFC private/local classification, GeoIP/ASN enrichment, verified crawler feeds, threat-intel labels, and saved Network Notes.
  2. **Static Valve Lists & Dynamic Mitigation Bypass:** Evaluates `alwaysForbiddenIPs`, `alwaysAllowPrivateIPs`, `alwaysAllowedIPs`, `mitigationBypassPrivateIPs`, and `mitigationBypassIPs` per active Valve instance.
  3. **Dynamic CIDR Rules & Audit Trail:** Matches overlapping active or historical CIDR block rules across the queried time window plus `MitigationAuditEntry` lifecycle events, showing which Valves enforce or bypass each rule.
  4. **Two-Stage Open User-Agent Resolution, Rules & UA Memory:** Parses reduced log summaries or fragments into semantic OS/browser/version clauses, resolves matching full `raw_user_agent` candidates across `dim_user_agent`, `mitigation_ua_rules`, `client_events`, and audit logs, and evaluates their real 32-bit `uaHash32` signatures (including context bypasses for authenticated users, valid returning visitors, or `mitigationBypass*` IP exemptions). Candidate-expanded hits are rated `POSSIBLE_BLOCK` with a 1-click **Diagnose Exact UA** action to confirm an exact full-header verdict.
  5. **Observed Telemetry & Historical Subnet Rollups:** Correlates matching `BLOCKED`, `MARKED`, and `HONEYPOT` events—including synthetic `UA:<hash32>` dynamic UA block events even when an IP address is also queried—distinguishes exact-IP matches from shared `/24` or `/64` collateral subnet blocks, and falls back to hourly `client_subnet_rollups` when slot-level details have aged out.
  6. **Valve URL & Auth Scope Pipeline:** Evaluates `nonRelevantPaths`, `relevantPaths`, `relevantAuthScope`, Honeypot mode, `serverWideBlocking`, and `simulationMode` per Valve.
- **Transparency Caveats:** When comparing observed slot events against a queried URL, remember that each Valve slot entry retains only a single prioritized sample URI (`sampleUri`), so a rate-limited IP/subnet may still receive HTTP 429 on other paths inside the same blocked slot window.

---

## Network Notes & Forensics Memory (/notes)

Accessible via `/notes`. A persistent operator knowledge repository that acts as the team's long-term memory for investigated autonomous systems and network subnets.

### 1. Retention Immunity & Operator Memory
During busy operations, incident responders frequently analyze abusive traffic, look up WHOIS/BGP records, and identify hosting clusters or partner APIs. Without persistent notes, this intelligence is lost when daily data retention jobs prune old events.
* **Completely Immune to Retention:** Network notes are stored independently in `network_annotations` and are never touched by daily database cleanups (`CollectorScheduler.runRetentionCleanup()`).
* **Automatic Re-Activation:** Even if a subnet or ASN has not produced traffic for months and its temporary events have been pruned, the Collector instantly remembers your previous analysis and displays your note the moment traffic reappears.

### 2. Status Verdicts & Color Coding
Every note includes a structured categorization verdict:
* **🟢 Legitimate (`LEGITIMATE`):** Verified business partners, customer API clusters, approved CDNs, or whitelisted crawlers.
* **🔵 Internal Network (`INTERNAL`):** Corporate VPN gateways, intranet subnets, or health-check probes.
* **🟡 Suspicious (`SUSPICIOUS`):** Under observation, frequent threshold crossings, or rotating proxy characteristics.
* **🔴 Malicious (`MALICIOUS`):** Confirmed DoS attack sources, aggressive scraping farms, or brute-force botnets.
* **⚪ Info (`INFO`):** Neutral documentation, ticket cross-references, or general network background.

### 3. Interactive Modals & Inline Table Integration
* **Central Directory (`/notes`):** Search, filter by verdict or target type (ASN vs. Subnet), sort by modification timestamp, and read notes rendered directly with Markdown (lists, code blocks, tables, links).
* **Forensic Table Badges:** In `/events` and `/offenders`, interactive note badges appear right beside ASNs and Subnets:
  * Click any existing badge to view the note and jump directly into filtered incident logs.
  * Click `+📝` to immediately record a new note with target and ASN pre-filled.

### 4. Backup & Restore: JSON Export and Import
To preserve valuable investigative notes across test database rebuilds or environment migrations:
* **Export (`📥 Export JSON`):** Downloads all stored ASN and subnet annotations as a clean, human-readable JSON file (`antidos-notes-YYYY-MM-DD.json`).
* **Import (`📤 Import JSON`):** Uploads a previously exported JSON file with configurable duplicate conflict handling:
  * **Append (smart diff, default):** Intelligently appends imported text to existing notes separated by a divider (`---`). If the text is already identical or already present in the existing note, it is skipped automatically.
  * **Overwrite:** Completely replaces existing verdict and Markdown notes with the imported content.
  * **Skip:** Keeps existing database notes untouched and only adds new targets.
* **Import Report & Cache Reload:** Shows processed counts (created, updated, skipped) and any validation warnings, and updates in-memory caches instantly.

---

## Operational Day Reports & Operator Notes (/reports)

Accessible via `/reports`. Generates permanent daily executive summaries, normalized multi-valve peak performance metrics, and persistent operator annotations.

### 1. Purpose & Retention Immunity
* **Automated Daily Aggregation:** Runs automatically every night at **01:00 AM** before raw telemetry (`slot_snapshots`, `client_events`) is pruned by nightly retention jobs.
* **Permanence:** Daily reports and operator notes are stored in dedicated tables (`daily_reports`, `daily_report_notes`) and are **completely immune** to data retention cleanups.
* **Normalized Peak Performance:** Compares Valves with varying slot configurations (e.g. 5s API protection vs. 60s page throttle) by normalizing peak rates to requests/sec and blocks/sec.
* **Dual Incident Metrics:** Evaluates both total blocked requests (and percentage of traffic) and the exact ratio of affected time slots (e.g. `48 of 8,640 (0.56%)`).
* **Fleet Server Traffic & Authentication Distribution:** Summarizes traffic distribution across all servers in the fleet, displaying each server's total request volume, fleet traffic share (%), and authenticated request ratio (`X of Y (Z%)`), complemented by individual Valve tables tracking authenticated proportions.
* **Per-Node Connectivity & Clustered Outage Windows:** Audits per-server availability, invocation success, and latency metrics alongside clustered connection failure windows. Instead of unreadable, bloated lists of individual poll retries during routine maintenance reboots or DDoS network spikes, consecutive failed polls within a 120-second threshold are automatically grouped into discrete outage intervals with start/end time windows, exact duration, failed poll count, and sampled error cause.
* **Actionable Insights & Automated Triage Engine:** Automatically synthesizes fleet telemetry, threat forensics, and infrastructure health into prioritized, executive-level action items directly below the Executive Summary: identifies persistent external offenders (>90% block rates) for upstream edge firewall or reverse proxy offloading, alerts on internal/campus network scraping hotspots, tracks autonomous defense deployments, confirms nominal valve tracking cache capacity, and recognizes synchronized fleet maintenance reboot windows.
* **Clean Private Network / RFC 1918 Isolation:** Isolates private and local intranet traffic (`10.*`, `192.168.*`, `172.16-31.*`, `127.*`, ULA) from unresolvable public IP ranges in ASN rollups, correctly labeling them as `Private / Local` with category `PRIVATE_NETWORK` and country `–` rather than merging them into public unknown ASNs.
* **Segregated External vs. Internal Threat Forensics:** Distinguishes external internet threats from internal or campus network traffic by dividing forensic client listings into two dedicated views: *Top 10 External Offending Clients & Subnets* (hard blocks / HTTP 429) and *Top Internal & Campus Network Hotspots* (rate-limited campus subnets or local crawlers), ensuring high-volume campus activity never masks external botnet attacks.
* **Autonomous System Disaggregation & Hyperscaler Accuracy:** Prevents verified crawler names (e.g. OpenAI SearchBot, Googlebot, Anthropic ClaudeBot) from overriding underlying cloud infrastructure operators (e.g. Microsoft Azure, Amazon AWS, Google Cloud) in macro ASN tables (*Top Autonomous Systems by Traffic Volume*), ensuring ASN volume summaries reflect real network carriers while classifying hyperscalers under their canonical `DATACENTER` category.
* **Dedicated Verified Search Engine & AI Crawler Intelligence:** Provides a specialized telemetry table (*Verified Search Engines & Commercial AI Crawlers*) aggregating legitimate commercial search engines and generative AI LLM crawlers identified via cryptographic reverse DNS and official IP range feeds. Reports crawler name, category (`SEARCH_ENGINE` vs. `AI_CRAWLER`), host network / ASN, distinct IP count, total request volume, fleet traffic share, and whether any indexing requests encountered rate-limiting blocks or simulation marks.

> [!NOTE] Cold-Start Impact on Auth Telemetry & Reports
> Because the Valve's session cache is volatile and memory-only, an edge node restarted during the day starts with an empty cache. Requests carrying pre-existing browser cookies will register as unauthenticated until clients hit an `authLoginPaths` endpoint. In daily reports or telemetry, a server that was recently restarted may temporarily exhibit a lower authenticated ratio than steady-state operations.

### 2. Operator Day Notes & Human Knowledge Preservation
* **Independent Lifecycle:** Operators can record notes for **Today (In Progress)**, past dates, or upcoming maintenance *before* the automated report is compiled.
* **Zero Risk of Overwrite:** Automated re-aggregations never overwrite human observations. Notes are safely stored in `daily_report_notes` and re-embedded into the Markdown report.
* **Live In-Progress Support:** Selecting Today allows reviewing ongoing telemetry and logging operational remarks immediately.
* **Archive Sidebar Indicators:** Dates with operator notes are tagged with a `📝` icon in the archive navigation.

---

## Verified Crawlers, AI Bots & Browser Intelligence Manager

Accessible via `/crawlers`. Maintains verified IP intelligence feeds for legitimate web indexing bots, commercial AI scrapers, and authoritative browser release version references.

### 1. Categories Managed
* **Search Engine Bots:** Googlebot, Bingbot / MSN. Essential for public SEO; false-positive blocks can harm search visibility.
* **AI Scrapers:** OpenAI (GPTBot, ChatGPT-User), Anthropic ClaudeBot, PerplexityBot, Common Crawl, Bytespider.
* **Tor Exit Nodes:** Real-time directory of active Tor network relays.
* **Browser Release Intelligence:** Authoritative release matrices for Chrome, Edge, Firefox, and Safari to detect frozen scraper stacks, obsolete tools, and synthetic future versions.

### 2. Operational Features
* **Feed Status & IP Range Counts:** Displays active status, total IPv4 and IPv6 CIDR blocks registered, and last sync timestamp.
* **Automatic Daily Synchronization:** Scheduled background tasks pull updated official JSON feeds every 24 hours.
* **Manual Synchronization Triggers:** Dedicated triggers allow operators to immediately refresh either all crawler IP feeds (*"Synchronize All Feeds Now"*) or browser release version feeds (*"Synchronize Browser Feeds Now"*).
* **Automatic Orphan Pruning:** Ensures decommissioned crawler IP ranges are automatically evicted from the database upon synchronization.

### 3. Browser Release Intelligence Feeds & Safari Configuration
The browser intelligence section surfaces live release versions directly from official browser vendor APIs:
* **Google Chrome & Chromium:** Automatically pulled from Google Version History API (`https://versionhistory.googleapis.com`), tracking Stable, Beta, Dev, and Canary channels.
* **Microsoft Edge:** Synchronized with Chromium release channels.
* **Mozilla Firefox:** Automatically pulled from Mozilla Product Details API (`https://product-details.mozilla.org`), tracking Stable, Beta, Nightly, and ESR.
* **Apple Safari (Bundled OS-Bound Matrix + Optional Override):** Because Safari releases are tied to Apple macOS/iOS generation upgrades, Safari uses the bundled baseline matrix (`browser-versions-baseline.json`) automatically out of the box—so keeping `safari-versions` unset ensures you receive updated Safari baselines with every Collector upgrade. A prominent badge (*"Configurable Matrix"*) indicates this non-API source. Only when you need to add a newly released Safari version ahead of a Collector release should you override it in `collector-config.yaml` (or via `COLLECTOR_BROWSER_SAFARI_VERSIONS`):
  ```yaml
  collector:
    browser-reference:
      # Optional override — omit this block to automatically use the bundled Collector baseline:
      safari-versions:
        - "27.3.1"
        - "27.2"
        - "26.6.1"
        - "18.6"
        - "17.6"
  ```

---

## Data Collection Event Log & Audit Diagnostics

Accessible via `/poll-log`. Provides full operational observability into the Collector's background ingestion pipeline.

### 1. Diagnostic Metrics
* **Total Polls (24h):** Number of polling cycles executed across all endpoints.
* **Success Rate (%):** Reliability index of telemetry communication.
* **Slow Poll Warnings:** Alerts when `/antidos-status` JSON response latency exceeds the warning threshold (default: 1,000 ms).
* **Recovery Catches:** Count of automatic gap-recovery operations executed.

### 2. Automatic Telemetry Recovery
If a monitored Tomcat instance is temporarily unreachable or restarted:
1. The Collector logs a `WARNING` or `ERROR` event in the audit log.
2. Upon restored connectivity, the Collector queries the missing slot keys (`slot=<key>`).
3. Telemetry gaps are seamlessly backfilled without data loss, logging a `RECOVERY` audit entry.

---

## System Status & Configuration

Accessible via `/system`. The administrative and telemetry health center of the Collector service.

### 1. Runtime & Database Telemetry
* **Uptime & JVM Memory:** Running instance duration and JVM heap allocation.
* **Database Engine & File Storage:** Active engine (SQLite or PostgreSQL), disk space consumption, WAL journal status, and sanitized JDBC connection string.
* **Flyway Migration Version:** Current schema version and applied migration scripts.
* **HikariCP Connection Pool:** Active, idle, and maximum database connections.
* **Table Record Counts:** Real-time row counts for all database tables:
  * `slot_snapshots`: Historical telemetry slot summaries per valve.
  * `client_events`: Recorded client incidents (both blocked rate-limit events and high-volume active clients).
  * `client_subnet_rollups`: Aggregated subnet-level time-bucket records (/24 for IPv4, /64 for IPv6). Generated periodically for completed time windows (default: 60 minutes).
  * `subnet_profiles`: Persistent rolling frequency baselines, dormancy indicators, and 24h surge multipliers per subnet partition.
  * `network_entity`: Normalized directory of enriched client IPs and subnets with ASN, geolocation, and threat classifications.
  * `network_annotations`: Persistent analyst notes and verdict badges on subnets, ASNs, and IPs.
  * `poll_event_log`: Background ingestion audit diagnostics.
  * `intel_range`: Verified CIDR intelligence ranges for legitimate crawlers, commercial AI scrapers, and Tor exit relays.
  * `crawler_feeds`: Registered crawler intelligence feeds and sync states.
  * `monitored_valves`: Active and historically discovered valve monitors across all nodes.

### 2. Polling Rules & Concurrency
* **Polling Interval:** Global frequency of status polling (default: 15s).
* **Virtual Threads Polling:** In Java 21, fleet polling executes across lightweight virtual threads, ensuring slow endpoints never bottleneck the fleet.
* **Config File Location:** Displays the loaded configuration path (e.g. `/etc/antidos/collector-config.yaml`).

### 3. Telemetry Cascade & Rollup Rules
* **Rollup Window Interval:** Bucketing granularity for background aggregation (default: 60 minutes). Scheduled background aggregation evaluates completed windows every 15 minutes; in-flight traffic for the current ongoing window is preserved in `client_events` and committed to `client_subnet_rollups` once the window closes.
* **Lookback Horizon:** Number of past hours evaluated during scheduled rollups (default: 6 hours catch-up window).
* **Retention Cleanup:** Daily cleanup at 03:30 AM purging rollups older than the configured retention horizon (default: 30 days).

### 4. Threat Intelligence & MMDB Status
* **ASN Lookup Engine:** GeoLite2 / MaxMind ASN database path and status.
* **Country Lookup Engine:** GeoLite2 Country database path and status.
* **Intel Registry:** Number of active CIDR rules cached in RAM.
* **Custom ASN Overlay:** Location and state of custom datacenter ASN definitions (`custom-datacenter-asns.txt`).

### 5. Operational Maintenance Triggers
Admins can trigger asynchronous maintenance actions directly from the web interface (disabled when running in **Read-Only Viewer Mode**):
* **Run Retention Cleanup Now:** Triggers an immediate retention cleanup purging aged snapshots, events (with differential retention for active vs. incident events), logs, and orphan entities.
* **Compact SQLite (VACUUM):** Runs a full database compaction (`VACUUM`) on SQLite standalone instances, immediately reclaiming unallocated freelist pages and shrinking the database file on disk.
* **Catch Up Subnet Rollups:** Manually recalculates persistent subnet aggregations across recent events.
* **Clear Resolver Cache:** Clears the in-memory ASN/crawler IP classification cache, forcing fresh lookups against persistent storage and MMDB.
* **Force Fleet Poll:** Triggers an immediate polling sweep across all monitored servers.
* **Reset Demo Data (Demo Mode Only):** Re-seeds the demo database with clean, realistic 7-day telemetry curves.

### 6. Model Context Protocol (MCP) & AI Forensics Telemetry
When MCP support is enabled (or configured), `/system` displays a full-width **Model Context Protocol (MCP) & AI Forensics Telemetry** card summarizing active protocol capabilities, read-only database isolation, observed AI clients, and live in-memory usage metrics for `/mcp`:
* **Header Status Badges & Interactive Live Controls:**
  * `MCP Enabled` / `MCP Disabled` (`collector.mcp.enabled`)
  * `Audit Log: ON` / `Audit Log: OFF` (`collector.mcp.audit-log-enabled`) — indicates whether structured single-line RPC events are emitted to the `MCP_AUDIT` logger.
  * `Protocol: 2026-07-28 (Stateless + Legacy)` — indicates support for the stateless `2026-07-28` revision (including `server/discover` and `resultType`/`cacheScope` envelopes) alongside legacy `2025-11-25` through `2024-11-05` MCP revisions.
  * `Profile: full` / `Profile: compact` (`collector.mcp.tool-profile`) — `compact` limits `tools/list` to a token-lean 8-tool core subset suited for local LLMs with smaller context windows.
  * `SQL Sandbox: Read-Only` / `SQL Sandbox: Disabled` — shows whether `execute_forensic_sql` is effectively active (automatically disabled in Demo Mode unless explicitly enabled).
  * `SQL Roles: all` / `SQL Roles: ADMIN, OPERATOR, ...` — shows which token roles may use `execute_forensic_sql` (`collector.mcp.sql-allowed-roles`, default: all). The amber variant means the tool is restricted; other roles neither see nor can call it. See the [Setup Guide](SETUP_GUIDE.md) for the residual risks.
  * **Live (5s): OFF / ON:** Toggles automatic 5-second HTMX partial polling (`GET /system/mcp-telemetry?autoRefresh=true`) of the MCP telemetry card without reloading `/system`.
  * **Refresh:** Fetches an immediate partial snapshot (`GET /system/mcp-telemetry`) of the telemetry card.
  * **Reset Counters (`POST /system/mcp-telemetry/reset`):** Clears volatile in-memory counters, observed client records, and activity ring-buffers (permitted in local zero-token `VIEWER` snapshot sessions; restricted to `ADMIN` / `OPERATOR` sessions when `collector.security.tokens` are configured).
* **KPI Summary Chips:**
  * **RPC Traffic:** Total JSON-RPC messages handled since startup (or last reset), broken down into `initialize`, `resources/read`, and `prompts/get` calls.
  * **Total Tool Calls:** Total `tools/call` invocations recorded since Collector startup, broken down into curated forensic tool calls vs. raw `execute_forensic_sql` calls.
  * **SQL Fallback Share:** Percentage of tool calls hitting `execute_forensic_sql`. Highlighted in amber with a **High SQL Fallback Ratio** advisory banner once at least 5 tool calls have been recorded and the SQL share reaches `>= 35%`, helping operators spot recurring ad-hoc queries that may warrant a new curated tool or filter.
  * **Errors / Timeouts / Truncated:** Cumulative counts of rejected or failed calls (argument validation errors, header mismatches, or read-only SQL guardrail blocks), watchdog statement timeouts, and truncated/paginated tool responses (`truncated: true` or `hasMore: true`), plus concurrency-cap (`busy`) rejections when slots are saturated.
  * **Forensic DB Pool:** Active isolation mode (`SQLITE_OPEN_READONLY`, `POSTGRES_DEDICATED_RO_ROLE`, `POSTGRES_READONLY_POOL`, or `PRIMARY_SHARED`) alongside current `active/max` connections.
* **Observed MCP Clients Strip:**
  * Displays active and recent MCP client identities extracted from `initialize` / `server/discover` `clientInfo` (`name/version`, falling back to HTTP `User-Agent`), authenticated actor (`loopback`, `AI_AGENT:<name>`, etc.), negotiated protocol revision, call count, and last-seen UTC timestamp.
* **Diagnostic Tables (In-Memory):**
  * **MCP Tool Invocation Statistics:** Per-tool call count, `Errors / Timeouts`, `Truncated` response count, formatted `Avg / Max Payload` byte sizes, `Avg / Max Latency` (ms), and `Last Used (UTC)`.
  * **Recent MCP Activity (Last 50 RPC Calls):** Chronological ring-buffer across all MCP methods (curated tools, custom SQL, resource reads, prompt fetches, handshakes, and transport/validation rejections) showing timestamp (UTC), `Client / Actor`, `Method & Target`, `Outcome` badge (`OK`, `INVALID_ARGS`, `HEADER_MISMATCH`, `TIMEOUT`, `BUSY`, `FORBIDDEN`, `REJECTED`, `ERROR`, plus `UNAUTHORIZED`, `LOCKED_OUT`, and `NOT_SUPPORTED` for requests that were refused before reaching the MCP handler, such as a missing or wrong token, a cross-origin request, a disabled `/mcp`, or a `GET /mcp` probe from a legacy SSE client; the `Arguments / Detail` column explains the cause), response `Payload` size (with a `TRUNC` badge when truncated), `Latency`, and sanitized `Arguments / Detail`.
  * **Recent Forensic SQL Executions (Last 25):** Displayed once at least one SQL query has been executed, showing timestamp (UTC), `Actor`, `Outcome` badge (`OK`, `TIMEOUT`, or `REJECTED`), returned `Rows`, `Latency`, and a sanitized single-line `SQL Preview`. All MCP telemetry is held strictly in memory with zero database write overhead.
* For `/mcp` endpoint configuration, bearer token authentication, tool profiles, and dedicated read-only PostgreSQL role settings, see the [Setup Guide](SETUP_GUIDE.md).

> [!NOTE]
> * **Read-Only Viewer Mode (`collector.mode=VIEWER`):** Every dashboard page displays a prominent `READ-ONLY VIEWER MODE` banner, all database-mutating maintenance actions, note editors, crawler sync buttons, report generation triggers, and active mitigation controls are hidden or disabled in the UI, and mutating endpoints reject requests with HTTP `403 Forbidden`. (Resetting volatile in-memory MCP telemetry counters on `/system` remains available during local zero-token snapshot analysis.)
> * **Operator Mode (`collector.mode=OPERATOR`):** Displays an `OPERATOR MODE` banner and enables network note management, daily report commenting/regeneration, and creating, extending, or revoking dynamic mitigation rules, while disabling background pollers and system/admin maintenance triggers (`VACUUM`, retention cleanup, rollup catch-up, crawler feed sync, valve deletion, auto-mitigation configuration, direct fleet sync) with HTTP `403 Forbidden`.
> * The **Configuration Summary** card on `/system` displays the active **Mode** (`FULL`, `OPERATOR`, or `VIEWER`).

---

## Active Fleet Mitigation & Deterrence Monitor (/mitigation)

Accessible via `/mitigation`. The active defense control plane organized into focused tabs for dynamic fleet protection:

* **`Fleet Overview` (`tab=overview`, Default Start Tab):** High-level operational KPIs (`Active Dynamic CIDR Blocks` with distinct ASN count and prefix-length distribution badges such as `/16`, `/24`, `/64`, `Active Dynamic UA Blocks`, `Mitigation-Enabled Valves`, `Persistent Attackers`, `Deterred Subnets`), the **Mitigation-Capable Fleet Valves** sync card (`CIDR Rev`, `UA Rev`, blocked & bypassed counts, `Sync Fleet & Refresh Deterrence`), the **Currently Blocked Autonomous Systems & Prefix Breakdown** summary table (top blocked ASNs with per-ASN prefix mix, deterrence counts, cumulative blocked hits, 1-click *Inspect Rules* drilldown, and *Revoke ASN*), and quick teasers for *Recently Expired & Revoked* rules and the *Mitigation Audit Trail*.
* **`CIDR & ASN Defense` (`tab=active`):** Creating, extending, revoking, and monitoring temporary dynamic IP/CIDR blocks, ASN subnet batch expansion, an **Active Blocks Summary by ASN & Prefix Size** card (showing overall prefix distribution and per-ASN *Filter Rules* / *Revoke ASN* controls), clickable prefix-length filter pills (`/16`, `/24`, `/32`, `/48`, `/64`, etc.) directly inside the *Active Dynamic CIDR Mitigations* table filter bar, auto-collapsed *Active Rule Batches* (when more than 8 batches are active), attacker deterrence states, and Autonomous CIDR/Carpet Defense.
* **`User-Agent Defense` (`tab=useragents`):** Managing temporary 32-bit FNV-1a User-Agent signature blocks across Valves with in-place pre-flight safety checks, authenticated & valid-returning-visitor bypass telemetry, and independent Autonomous User-Agent Defense settings.
* **`Carpet Attack Radar`, `Rule History`, and `Audit Log`:** Investigating emerging multi-subnet threats, historical rules, and the unified audit trail filterable by target type (`CIDR / ASN` vs. `User-Agent`).

### 1. Selective Valve Targeting & Auto-Discovery
Dynamic CIDR and User-Agent rules are pushed **exclusively** to Valve instances that have a `mitigationPassword` configured in Tomcat's `server.xml` (which reports `"mitigationEnabled": true` in `/antidos-status`). Upstream monitoring or simulation Valves in the same pipeline remain untouched so they can continue observing full incoming traffic baselines.
* **Expected Revisions & Dual Sync Status:** Active CIDR rules and active User-Agent rules each maintain deterministic revision hashes (`dynamicRulesRevision` and `dynamicUaRulesRevision`). During every 15-second poll cycle, the Collector compares both revisions reported by each Valve against the expected fleet revisions and automatically reconciles any newly restarted or out-of-sync Valve via `/antidos-status/mitigation`.
* **Server-Wide Enforcement:** Dynamic blocks act like `serverWideBlocking="true"`, immediately returning HTTP 429 on all paths regardless of `relevantPaths` or `nonRelevantPaths`.
* **Self-Expiring Fail-Safe:** Every CIDR and User-Agent rule carries an explicit `expiresAt` timestamp. If the Collector becomes unreachable, rules automatically expire in the Valve's lock-free memory registry once their TTL elapses.

### 2. Creating Single or Multi-Subnet Dynamic CIDR Blocks
* **Prefix Guardrails:** To prevent accidental broad-spectrum blackholing, dynamic rules enforce a maximum subnet width of `/16`–`/32` for IPv4 and `/32`–`/128` for IPv6.
* **🔍 Run Pre-Flight Check:** Evaluates the entered IP(s) or CIDR subnet(s) against the Collector's 24-hour telemetry and intelligence feeds before blocking:
  * **Authenticated Session Protection:** Warns if any requests with `authenticatedRequests > 0` were observed from the target range in the last 24 hours.
  * **Search Engine & Private Range Guardrail:** Warns if the range overlaps verified `SEARCH_ENGINE` crawlers or RFC 1918 / loopback addresses.
  * If a safety warning is triggered, activating the block requires explicitly checking **Override Pre-Flight Safety Warning**.

### 3. ASN Batch Mitigation (Expand Active Subnets)
During distributed multi-subnet carpet attacks from a single hosting or transit provider (e.g. `ASN 64496`), manually entering dozens of `/24` subnets is impractical, while blocking `/8` or `/12` supernets risks collateral damage:
* **🔎 Preview ASN Subnets:** Queries the Collector's recent telemetry (`6h`, `24h`, or `72h`) for all active `/24` (IPv4) and `/64` (IPv6) subnets belonging to the target ASN that have **0 authenticated requests**.
* **⚡ Block Unauthenticated ASN Subnets:** Pushes all eligible `/24` and `/64` subnets in a single atomic batch (`batchId = ASN-64496`), automatically skipping any subnet where legitimate authenticated users were observed.
* **Quick Batch Revocation:** Active batches appear in the **Active Rule Batches** bar and can be lifted across the entire fleet with one click (`Revoke Batch`).

### 4. Attacker Deterrence Tracking (`OBSERVING`, `PERSISTENT`, `DETERRED`)
Even while a subnet is dynamically blocked (HTTP 429), the Valve records lightweight counter telemetry in a synthetic `CIDR:<subnet>` slot (`status="Blocked"`). The Collector aggregates these hits to classify attacker behavior:
* **👁 OBSERVING:** Rule was created less than 10 minutes ago; gathering post-block telemetry.
* **🔥 PERSISTENT (Still Attacking):** Blocked hits were recorded within the last 10 minutes. The botnet is ignoring HTTP 429 responses; consider extending the TTL (`+1h` / `+6h`).
* **✅ DETERRED (Quiet ≥10m):** Zero blocked hits for at least 10 minutes (or since rule activation after the initial 10-minute observation window). The attacker has rotated away or ceased requests; the rule can safely expire.

### 5. Emergency Flush & Rule Revocation (Panic Button)
Whenever dynamic CIDR blocks are active, operators have multiple granular rollback levels:
* **Single Rule Revoke:** Click **Revoke** on any individual row in the active mitigations table to lift that specific CIDR block across all Valves.
* **ASN Revoke (`ASN_REVOKE`):** Click **Revoke ASN** in the *Active Blocks Summary by ASN & Prefix Size* card (or in *Fleet Overview*) to lift all active CIDR blocks belonging to a specific Autonomous System (e.g. `AS64496`) across all batches and prefix sizes in a single atomic operation.
* **Batch Revoke:** Click **Revoke Batch** in the *Active Rule Batches* summary bar to lift all subnets belonging to a specific incident or ASN campaign at once (when more than 8 batches are active, the batch bar collapses automatically into an expandable drawer so the ASN summary and rules table stay visible).
* **🚨 Emergency Flush (Revoke All):** Displayed prominently in the header of the *Active Dynamic CIDR Mitigations* card whenever active rules exist. Prompts with a browser confirmation dialog to prevent accidental clicks. When confirmed, it immediately revokes all active rules in the database, records an `EMERGENCY_FLUSH` audit entry, and synchronizes an empty rule set (`action=replace`, `blocks=""`) to all Valves across the entire fleet—clearing every in-memory block in milliseconds and restoring baseline traffic immediately.

### 5.1 Dynamic User-Agent Defense (`tab=useragents`)
Managed in its dedicated **`User-Agent Defense`** tab on `/mitigation`:
* **Auth & Valid-Returning Visitor Bypass (`dynamicUaBlocksBypassedRequests`):** Dynamically blocked User-Agent signatures still permit requests carrying an active authenticated session or a valid, mismatch-free returning visitor cookie (`_adv` matching both client subnet and User-Agent hash). This allows legitimate users with older browsers to authenticate through SSO `/trust` endpoints and use protected applications while stopping unauthenticated rotating scraper traffic. Every bypassed hit is counted in `dynamicUaBlocksBypassedRequests` and shown on the Fleet Valve cards.
* **Pre-Flight Collateral Damage Check & Immunity Override:** Before activating any User-Agent block, **Run Pre-Flight Check** verifies `dim_user_agent` memory for `ALWAYS_ALLOW` overrides, Stage-0 immunity (`IMMUNE_INTERNAL`, `IMMUNE_SEARCH_ENGINE`, `IMMUNE_AUTHENTICATED`), and observed authenticated requests/samples. Critical matches require explicit **Override Pre-Flight Safety Warning** confirmation.
* **Pipeline-Aware Deduplicated Request Counting (`Net Incoming Requests`):** Because Tomcat pipelines cascade multiple Valves in sequence (e.g. a Stage-1 dynamic mitigation Valve followed by a `MARKING` baseline Valve and downstream rate-limit Valves), summing raw `total_requests` across all Valves counts the same request multiple times. The Collector automatically classifies each active Valve per server (`PipelineTrafficAccounting`):
  * **`NET TOTAL: BASE` (`NET_ENTRY`):** First active `MARKING` Valve with `relevantAuthScope = ALL` (fallback: first active `ALL` Valve). Its `total_requests` establish the server's baseline.
  * **`NET TOTAL: +BLOCKED` (`PRE_BLOCK`):** Active `BLOCKING` Valves placed ahead of `NET_ENTRY` in `pipelineOrder`. Requests blocked here never reach `NET_ENTRY`, so their blocked counts are added to the net total.
  * **`NET TOTAL: EXCLUDED` (`DOWNSTREAM`):** Remaining downstream or inactive Valves, excluded from the net total to prevent double-counting.
  Daily Reports display **Net Incoming Requests (Deduplicated)** alongside raw **Total Requests**, and each Valve card on `/server/{id}` shows its assigned `NET TOTAL` role badge.
* **Tiered Daily Report Fleet Status & HA Server Groups:** Daily Reports classify each day into five actionable levels (`CRITICAL`, `DEGRADED`, `ATTACK_MITIGATED`, `ELEVATED`, `NORMAL`) with a one-line `Status Reason` summary:
  * **HA Server Groups (`collector.endpoints[].group`):** Assign matching `group` names to redundant server pairs (e.g. `public-web`, `idp`, `internal`). A single node taken offline for maintenance triggers only `DEGRADED` (*Reduced redundancy*); `CRITICAL` (*Full group outage*) is triggered only when **all** nodes in a group are simultaneously unreachable for at least `min-group-outage-minutes`. Ungrouped servers default to their own 1-node group.
  * **Per-Group External Net Block Rate:** Evaluates each group's deduplicated **external** net block rate independently (requiring ≥ 100 net incoming requests), excluding `INTERNAL_NETWORK` and `PRIVATE_NETWORK` blocks from status escalation so noisy internal scanners or feed pollers do not trigger false `CRITICAL` days. The Executive Summary reports `Blocked Requests` (total), `Blocked Requests (External)`, and `Blocked Requests (Internal / Private)` side by side.
  * **Sustained Resource Pressure (Consecutive Streaks):** Thread-pool and GC-overhead thresholds only escalate when sustained as a **consecutive streak** of at least `sustained-resource-minutes` across `server_resource_rollups`, ignoring isolated or scattered post-restart spikes.
  * **Unprotected Blacklist Exposure Alert:** Actionable Insights flag any server without an active `dynamicMitigationEnabled` + `mitigationCidrEnabled` Valve that receives significant traffic (≥ `unprotected-blacklist-min-requests`, default `500` requests/day) from ASNs listed in `mitigation.auto.blocked_asns`.
  * **Per-Valve CIDR / UA Enforcement Toggles (`mitigationCidrEnabled`, `mitigationUaEnabled`):** The Collector always pushes all synchronized CIDR and User-Agent rules to every mitigation-capable Valve so sync logic stays uniform. Individual Valves can disable enforcement of either rule type (`CIDR OFF` / `UA OFF` badges in `/mitigation` and `/server/{id}`)—for example, setting `mitigationUaEnabled="false"` on IdP/login servers so users can still authenticate to obtain a bypass cookie.
  * **Configurable Thresholds (`collector.daily-report.*`):** All block-rate (`elevated-block-rate-pct`, `attack-mitigated-block-rate-pct`, `degraded-block-rate-pct`, `critical-block-rate-pct`), error-poll-rate, busy-threads, GC-overhead, `sustained-resource-minutes`, and `min-group-outage-minutes` values can be overridden in `application.yaml` or via environment variables.
  * **Exact Daily Dynamic Block Counters:** `Dynamically Blocked Requests` reflects actual daily blocks deflected on pure dynamic-mitigation Valves (including older extended rules), optionally split by `ua_mitigation_rollups`, while cumulative lifetime hits on newly created rules appear separately as `Hits on Rules Created Today (Cumulative)`.
* **Independent Autonomous UA Defense:** Maintains independent toggles and `system_settings` guardrails (`enabled = false`, `dryRun = true` by default). Can selectively enforce `MANUAL_BLOCK` candidates as well as Pillars 1–3 (`SUSPICIOUS_ULTRA_SPREAD`, `SUSPICIOUS_CORRELATED`, `SUSPICIOUS_DATACENTER`) and optional signature anomalies while strictly skipping protected/immune/authenticated User-Agents. For `SUSPICIOUS_ULTRA_SPREAD` (`PILLAR_1`), a conservative **2× Spread Fast-Track** bypasses `minRequests24h` without requiring extra settings whenever `blockPillar1Spread` is enabled, zero authenticated requests and samples are observed, and spread reaches at least `2 × spreadMinSubnets` **and** `2 × spreadMinAsns` (protecting against highly distributed, low-per-IP botnets whose sampled request counts stay diluted).
* **Unified Audit Trail Filtering:** The `Audit Log` tab combines CIDR and User-Agent mitigation actions (`UA_BLOCK`, `UA_AUTO_BLOCK`, `UA_AUTO_WOULD_BLOCK`, `UA_EXTEND`, `UA_REVOKE`, `UA_FLUSH`) with a **Target Type** filter (`All Targets`, `CIDR / ASN`, `User-Agent`).

### 6. Autonomous Defense Engine (Auto-Mitigation)
Outside business hours or during high-rate overnight waves, the Autonomous Defense Engine continuously monitors telemetry (scheduled every 2 minutes) and can autonomously enforce, extend, and expire dynamic fleet mitigations without manual operator intervention:
* **Horizontal Carpet Attack Detection:** Identifies attacking ASNs distributing flood traffic across multiple `/24` or `/64` subnets (configurable threshold: `carpetMinSubnets`, default `3`) with heavy aggregate volume (`carpetMinRequests`, default `5,000` requests within the configurable `carpetWindowHours` lookback window, default `1` hour).
* **Single-Subnet UA-Rotation Detection (`AUTO_RULE`):** Automatically runs as part of the same Autonomous Defense Engine cycle (governed by the same `enabled`, `dryRun`, `defaultTtlMinutes`, `protectedAsns`, `maxActiveRules`, `autoExtendPersistent`, and unused-rule eviction settings—no separate UI toggle). Flags individual external, unauthenticated subnets (`authenticated_count = 0`, `returning_count = 0`, zero 24h authenticated traffic in `client_subnet_rollups`) when a very small number of client IPs (`distinct_clients ≤ 2`) rotate through many User-Agents (`distinct_user_agents ≥ 8`) and the sampled User-Agent is either already marked `SUSPICIOUS*` or globally rare with zero lifetime authenticated usage (`last_24h_requests ≤ 10` and `total_authenticated_requests = 0`). Blocked rules are tagged with `UA rotation churn on ...` for audit clarity and placed at lower priority than blacklisted ASNs and `AUTO_CARPET` waves.
* **Deterministic Safety Guardrails:**
  * **Protected ASNs Exemption (`protectedAsns`):** Major cloud hyper-scalers (e.g. Microsoft AS8075, AWS AS16509/14618, Google Cloud AS15169, Cloudflare AS13335) are protected by a configurable exemption list to prevent whole-cloud collateral blocks.
  * **Blacklisted ASNs (`blockedAsns`, `mitigation.auto.blocked_asns`):** Persistent hosting/scraper ASNs can be listed to immediately block all known and newly observed unauthenticated subnets across the past 30 days—bypassing `carpetMinRequests` and `carpetMinSubnets`—using the strictest Valve `mitigationMaxTtlSeconds`. Safety invariants always apply: `protectedAsns` takes precedence over `blockedAsns`, subnets with `authenticated_requests > 0` are excluded, supernetting guardrails are enforced, and rule counts never exceed `min(maxActiveRules, mitigationMaxActiveBlocks)` (reusing unused auto-rule eviction first). Note that because Valves perform no MMDB/ASN lookups themselves, brand-new never-before-seen subnets are blocked upon the next Collector sync cycle rather than on their very first HTTP request.
  * **Zero Authenticated Requests on Blocked Subnets & ASN Auth Tolerance (`maxAuthenticatedRequests`):** Any subnet with even a single authenticated session (`authenticatedRequests > 0`) is strictly excluded from blocking. At the ASN candidate evaluation level, `maxAuthenticatedRequests` (default `0`) specifies the fixed maximum number of aggregate authenticated requests tolerated within the lookback window—allowing large hosting or ISP ASNs to be mitigated across their unauthenticated subnets even if a few isolated authenticated requests exist in other subnets.
  * **Returning Visitor Ratio Firewall:** Protects legitimate residential and corporate clusters by enforcing a maximum returning visitor ratio (`maxReturningRatioPct`, default `5.0%`). Since distributed botnet carpet scrapers exhibit near-zero returning cookies/ratios, subnets with regular returning visitors are never auto-blocked.
  * **Crawler & RFC 1918 Exclusions:** Verified search engines, official commercial AI crawlers (`AI_CRAWLER`), and private networks are automatically bypassed.
* **Simulation (Dry-Run) Mode:** Can run in simulation mode (`dryRun = true`), logging would-be block decisions as `AUTO_WOULD_BLOCK` and `AUTO_WOULD_EXTEND` in the **Mitigation Audit Trail** for forensics without altering Valve rules.
* **Circuit Breaker Cap:** Limits the maximum number of active auto-rules simultaneously enforced across the fleet (`maxActiveRules`, default `50`) to prevent resource exhaustion or runaway blocking.
* **Minimum Requests per Subnet (`carpetMinRequestsPerSubnet`, default `20`):** A subnet is only auto-blocked if it produced at least this many requests itself within the lookback window. Distributed residential proxy botnets rotate through thousands of `/24` subnets with only a handful of requests each; blocking them after the fact never hits again but fills the rule capacity. In production data, rules below 20 requests in the window blocked traffic in only ~2% of cases, while rules at or above 20 requests did so in ~48% of cases.
* **Priority-Based Capacity Allocation:** All eligible subnets of all candidate ASNs compete for the available capacity. Subnets with the highest own request volume are blocked first, regardless of the aggregate size of their ASN. This prevents a wide, low-volume botnet from crowding out concentrated, high-volume attackers.
* **Releasing Unused Rules Under Capacity Pressure:** The TTL remains the only regular lifetime of a rule. Only when the cap is reached does the engine release autonomous rules that have not blocked a single request since activation and whose 10-minute observation phase has elapsed (oldest first, audited as `AUTO_RELEASE_UNUSED`). Rules that blocked traffic, manual rules, and ASN batch rules are never released early.
* **Coalesced Fleet Synchronization:** All blocks, releases, and extensions of one autonomous evaluation cycle are pushed to the Valves with a single `replace` synchronization. Valves receive compact labels (e.g. `AUTO_CARPET AS7922`) instead of the full rule reason, keeping both the sync payload and the status poll payload small. The full reason remains available in the Collector.
* **Auto-Extension for Persistent Attackers:** When enabled (`autoExtendPersistent = true`), rules whose attackers remain in `PERSISTENT` deterrence state near expiration are autonomously extended by +60 minutes up to a configurable maximum lifetime cap (`maxExtensionHours`, default `24h`).
* **Repeat-Offender TTL Backoff (Capped at Valve `mitigationMaxTtlSeconds`):** If the same CIDR subnet is re-blocked by `AUTO_CARPET` within 24 hours after expiration or revocation (including across Collector restarts via `mitigation_rules` history), its initial TTL escalates exponentially (`1×`, `2×`, `4×`, `8×`, … of `defaultTtlMinutes`), strictly capped at the lowest `mitigationMaxTtlSeconds` configured across all active mitigation-capable Valves so rules are never rejected or truncated unexpectedly during Valve sync.
* **Guardrail-Aware Supernetting (`mitigationMinPrefixV4`):** When a single `AUTO_CARPET` wave triggers at least `6` IPv4 `/24` subnets sharing the same supernet (with returning-visitor ratio `≤ 5.0%`), the engine consolidates those `/24`s into a single broader CIDR rule to curb `/24`-rotating hosting scrapers. The target prefix is computed as `max(16, strictest mitigationMinPrefixV4)` across all active mitigation-capable Valves (e.g. `/16` when all Valves allow `/16`, `/20` if a Valve enforces `/20`, or disabled when any Valve sets `mitigationMinPrefixV4 ≥ 24`), guaranteeing full Valve-sync compatibility. Before consolidating, the engine checks the past 24 hours of `client_subnet_rollups` across the entire candidate supernet and keeps targeted `/24` rules if any subnet inside it carries authenticated traffic (`authenticated_requests > 0`) or belongs to a protected ASN (`protectedAsns`).
* **Runtime Database Overrides (`system_settings`):** Thresholds and mode switches can be adjusted live in the `/mitigation` dashboard. Runtime overrides are stored in the `system_settings` database table, taking immediate precedence over `application.yaml` defaults, with a **Reset to Defaults** button to revert at any time.

### 6.1 ASN & Subnet Lifecycle: Deduplication, Deterrence & Granular Auto-Extension

Understanding how the Autonomous Defense Engine tracks ASNs across multiple scan cycles and manages individual subnet lifecycles is critical for operational confidence:

#### 1. Are already blocked subnets included when evaluating if an ASN is still anomalous?
**Yes.** The roll-up aggregation service persists both unblocked (`ACTIVE`) and blocked (`BLOCKED`) request telemetry into `client_subnet_rollups`. When `AutoMitigationService` runs its detection cycle (every 2 minutes), queries spanning the lookback window (`carpetWindowHours`, default 1 hour) calculate the full ASN volume and distinct subnets across all states. This ensures the engine retains full awareness of the horizontal carpet footprint even after individual subnets have been clamped down by HTTP 429 drops.

#### 2. How are existing vs. newly emerging subnets handled during subsequent cycles?
When an ASN triggers the carpet detection threshold:
* **Pre-Filter Existing Rules:** The engine compares the ASN's candidate subnets against currently active mitigation rules across the fleet (`activeRules`).
* **Zero Duplication / Zero Reset:** Subnets that already have an active rule are **strictly skipped**. Their timers, hit statistics, and original creation timestamps are never reset or overwritten by the new ASN evaluation cycle.
* **Incremental Blocking:** Only *new* subnets (e.g. if the botnet begins rotating or sprinkling into previously unseen `/24` or `/64` ranges within the same ASN) are issued as an incremental batch (`AUTO-ASN-<asn>-...`) with the configured default TTL.
* **No-Op when Fully Blocked:** If all qualifying subnets of the ASN are already actively blocked, the enforcement phase gracefully no-ops for that ASN.

#### 3. Are active blocks renewed as a blanket ASN-wide extension, or only for subnets that were not deterred?
**Extensions are strictly granular per-subnet; there is NEVER a blanket ASN-wide renewal.**
The engine relies on individual subnet **Deterrence States** refreshed continuously based on live traffic during the last 10 minutes (`DETERRENCE_WINDOW_SECONDS = 600s`):
* **`PERSISTENT` (Active Threat):** The subnet continued firing requests blocked by the Valve within the last 10 minutes (`last_hit > now - 10m`).
* **`DETERRED` (Attack Ceased / Deterred):** The rule has been active for over 10 minutes and recorded zero hits during the last 10 minutes (`last_hit <= now - 10m`). The attacker stopped attacking or gave up.
* **`OBSERVING` (Initial Window):** Fresh rules during their initial 10-minute observation period.

When `autoExtendPersistent` is active:
* **Granular Qualification:** Only subnets currently marked **`PERSISTENT`** AND possessing **$\le 15$ minutes of remaining TTL** qualify for extension.
* **Extension Increment:** Qualified rules are extended by +60 minutes (up to `maxExtensionHours`, default 24h).
* **Automatic Expiration for Deterred Subnets:** Subnets in **`DETERRED`** state are **never extended**. Their TTL is allowed to run out naturally. Once expired, the Valve evicts the rule from memory and traffic flow is restored immediately.

---

#### Real-World Operational Scenarios

```mermaid
flowchart TD
    A["Scheduled Scan (Every 2 min)"] --> B["Carpet Attack Detection (Lookback Window)"]
    B --> C{"ASN Exceeds Carpet Threshold?"}
    C -- No --> D["No Action"]
    C -- Yes --> E["Inspect Candidate Subnets"]
    E --> F{"Subnet Already Blocked?"}
    F -- "No (New Subnet)" --> G["Create New Auto-Block (TTL: 60m)"]
    F -- "Yes (Already Active)" --> H["Check Deterrence & TTL"]
    H --> I{"Status == PERSISTENT and TTL <= 15m?"}
    I -- Yes --> K["Auto-Extend (+60m, capped at maxExtensionHours)"]
    I -- No --> L["Do Nothing (If DETERRED, let TTL elapse naturally)"]
```

##### Scenario A: Persistent Attacker Hammering the Same Subnets
* **T = 0m:** ASN 12345 launches carpet attack across Subnets A, B, and C. Engine auto-blocks A, B, and C for 60m (expiry at T=60m). State: `OBSERVING`.
* **T = 15m:** Attacker continuously floods. Since requests are blocked within the last 10 minutes, states update to `PERSISTENT`.
* **T = 46m:** Remaining TTL reaches 14m ($\le 15$m). Because Subnets A, B, and C are `PERSISTENT`, the engine auto-extends each by +60m (new expiry: T=106m).
* **T = 70m:** Attacker disconnects and halts flood traffic.
* **T = 81m:** With no hits for 11 minutes, states transition to `DETERRED`.
* **T = 92m:** Remaining TTL is 14m ($\le 15$m). Because state is `DETERRED`, the engine **skips extension**.
* **T = 106m:** Rules expire naturally; all 3 subnets are unlocked cleanly.

##### Scenario B: Selective Deterrence (Partial Attacker Back-off)
* **T = 0m:** ASN 12345 attacks across Subnets A, B, and C (all blocked for 60m).
* **T = 25m:** Attacker abandons Subnet A, but doubles down on Subnets B and C.
* **T = 40m:** Subnet A becomes `DETERRED`. Subnets B and C remain `PERSISTENT`.
* **T = 46m:** Extension evaluation:
  * Subnet A: `DETERRED` $\rightarrow$ **Not extended**. Runs out at T=60m.
  * Subnets B & C: `PERSISTENT` $\rightarrow$ **Extended** to T=106m.
* **Result:** Benign or vacated IP space is released promptly, minimizing collateral surface, while active threat vectors remain neutralized.

##### Scenario C: Subnet Sprinkling / Hopping (Attacker Expands Range)
* **T = 0m:** ASN 12345 floods Subnets A and B $\rightarrow$ both blocked for 60m.
* **T = 20m:** Attacker notices drops and shifts traffic into new Subnets D and E of the same ASN.
* **T = 22m:** Scheduled evaluation analyzes ASN 12345:
  * Subnets A & B are recognized as already active $\rightarrow$ skipped.
  * Subnets D & E are recognized as new candidates $\rightarrow$ blocked under a new batch (`AUTO-ASN-12345-...`) with fresh 60m TTL.

### 7. Webhook & Slack Alerting
Operators can connect the Collector to any number of collaboration channels (Slack Incoming Webhooks or generic JSON receivers) via the dedicated **`/notifications`** page, without alert fatigue:

* **Two-Level Model (Targets & Rules):**
  * **Webhook Targets:** Define unlimited named destinations (`SLACK` formatted with attachments/`mrkdwn` and mention-injection protection, or `GENERIC_JSON`). To keep secrets out of the database, reference an environment variable using `env:VAR_NAME` (for example `env:SLACK_OPS_WEBHOOK_URL`).
  * **Notification Rules:** Attach one or more rules to each target to control **which events**, **which servers**, and **how often** notifications are dispatched.
* **Supported Event Types:**
  * *Mitigation:* `AUTO_BLOCK`, `AUTO_DRY_RUN`, `CIRCUIT_BREAKER`, `EMERGENCY_FLUSH`.
  * *Health (with Hysteresis):* `SERVER_DOWN` (only fires after `downFailureThreshold` consecutive failed polls, with optional `downRealertMinutes` reminders) and paired `SERVER_RECOVERED` (fires only if `SERVER_DOWN` was previously triggered).
  * *Traffic:* `TRAFFIC_SURGE` (triggered when a finalized slot reaches `collector.surge-min-requests` with blocked or marked counters).
  * *Reports:* `DAILY_REPORT_READY` (compact daily summary with date, status, request/block totals, peak RPS, server count, and incident count).
  * *Status:* `HEARTBEAT` (periodic quick-status summary of selected servers showing `UP`/`DOWN` counts and last errors, controlled via `heartbeatIntervalMinutes`).
* **Anti-Fatigue Controls:**
  * **Server Filtering:** Scope any rule to `ALL`, `INCLUDE`, or `EXCLUDE` specific server IDs (e.g., exclude staging nodes from critical Slack channels).
  * **Delivery Modes:** Choose `IMMEDIATE` (with per-rule, per-event, per-scope **cooldown** in minutes) or `DIGEST` (buffers matching events persistently in the database and sends one combined summary every `digestIntervalMinutes`).
  * **Quiet Hours:** Suppress non-critical events during a daily local-time window (supports overnight ranges such as `22:00`–`07:00`). `SERVER_DOWN`, `EMERGENCY_FLUSH`, `CIRCUIT_BREAKER`, and `TEST` automatically bypass quiet hours.
  * **Pause & Mute:** Pause any rule indefinitely or mute it for 2 hours during planned maintenance windows.
* **Operational Mode Behavior (`OPERATOR` vs. `HEADLESS` / `FULL` vs. `VIEWER`):**
  * **Configuration:** Editable in **`FULL`** and **`OPERATOR`** modes; strictly read-only in **`VIEWER`** mode.
  * **Dispatching:** Outbound webhook requests are executed **only** by instances running background processing (**`FULL`** and **`HEADLESS`**), honoring the configured outbound HTTP proxy.
  * **End-to-End Testing:** In **`FULL`** mode, **Send Test** dispatches immediately. In **`OPERATOR`** mode, **Queue Test** stores a `QUEUED` test request in the shared database so that the active **`HEADLESS`** (or `FULL`) instance picks it up and executes it through the real production proxy path. Check the **Recent Delivery & Test Log** table (`QUEUED`, `SENT`, `SUPPRESSED`, `FAILED`) for HTTP status codes and diagnostics.

---

## Threat Intelligence Badges & Classifications Reference

| Badge | Client Type | Forensic Meaning & Recommended Action |
|---|---|---|
| `DATACENTER` | Cloud / Hosting Provider | Traffic originating from AWS, Hetzner, DigitalOcean, OVH, etc. Rarely genuine human browsing. High risk of automated scraping or attacks. Safe to block or apply strict thresholds. |
| `RESIDENTIAL` | Consumer Broadband / Fiber | Real home internet connections (Comcast, Deutsche Telekom, Orange). If generating high block counts, suspect malware compromise or residential proxy botnets (check for Rotating Proxy Cluster badge). |
| `SEARCH_ENGINE` | Verified Search Bot | Verified Googlebot, Bingbot, or Yandex crawler. Ensure rate-limit rules do not unintentionally suppress indexing. |
| `AI_CRAWLER` | AI Model Scraper | Commercial AI scrapers (OpenAI GPTBot, ClaudeBot, Perplexity). Block or rate-limit if intellectual property protection or bandwidth preservation is desired. |
| `PRIVACY_RELAY` | Verified Privacy Relay | Consumer privacy relays (e.g., Apple iCloud Private Relay via Cloudflare/Fastly egress ranges). Represents legitimate end-user devices sharing egress IPs; enable visitor cookie tracking (`visitorCookieEnabled="true"`) to prevent false-positive NAT blocks. |
| `TOR_EXIT_NODE` | Tor Anonymizer | Traffic from public Tor exit relays. Often used to circumvent IP blocks or conceal threat actor origins. |
| `MOBILE` | Cellular 4G / 5G Carrier | Mobile network gateways (CGNAT). Multiple distinct cellular users share single public IPv4 addresses; exercise caution when applying permanent IP bans. |
| `PRIVATE_NET` | RFC 1918 / Local IP | Local internal traffic (`10.0.0.0/8`, `192.168.0.0/16`, `127.0.0.1`). Typically health checks, load balancers, or internal services. |
| `UNKNOWN` | Unclassified | IP address with no matching intelligence feeds or ASN data. |
