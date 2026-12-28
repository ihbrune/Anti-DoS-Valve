package org.henbru.antidos.collector.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.regex.Pattern;
import org.henbru.antidos.collector.advisor.AdvisorFinding;
import org.henbru.antidos.collector.advisor.AdvisorReport;
import org.henbru.antidos.collector.advisor.AdvisorService;
import org.henbru.antidos.collector.aggregation.AnalyticsService;
import org.henbru.antidos.collector.aggregation.EndpointAnalyticsService;
import org.henbru.antidos.collector.aggregation.SubnetProfileService;
import org.henbru.antidos.collector.ai.CollectorKnowledgeProvider.DatasetHorizon;
import org.henbru.antidos.collector.annotation.NetworkAnnotationService;
import org.henbru.antidos.collector.config.CollectorProperties;
import org.henbru.antidos.collector.diagnosis.BlockDiagnosisReport;
import org.henbru.antidos.collector.diagnosis.BlockDiagnosisRequest;
import org.henbru.antidos.collector.diagnosis.BlockDiagnosisService;
import org.henbru.antidos.collector.mitigation.MitigationService;
import org.henbru.antidos.collector.model.AnnotationTargetType;
import org.henbru.antidos.collector.model.AnnotationVerdict;
import org.henbru.antidos.collector.model.ClientSubnetRollup;
import org.henbru.antidos.collector.model.DailyReport;
import org.henbru.antidos.collector.model.DailyReportNote;
import org.henbru.antidos.collector.model.EndpointHeartbeat;
import org.henbru.antidos.collector.model.IpNetworkInfo;
import org.henbru.antidos.collector.model.MitigationRule;
import org.henbru.antidos.collector.model.MitigationUaRule;
import org.henbru.antidos.collector.model.MonitoredValve;
import org.henbru.antidos.collector.model.NetworkAnnotation;
import org.henbru.antidos.collector.model.ResourceCorrelationPoint;
import org.henbru.antidos.collector.model.ServerResourceNodeSummary;
import org.henbru.antidos.collector.model.SubnetProfile;
import org.henbru.antidos.collector.model.UserAgentAnalyticsDto;
import org.henbru.antidos.collector.model.UserAgentAutoVerdict;
import org.henbru.antidos.collector.model.BrowserVersionLagAssessment;
import org.henbru.antidos.collector.model.UserAgentItemSummary;
import org.henbru.antidos.collector.model.UserAgentManualOverride;
import org.henbru.antidos.collector.report.DailyReportService;
import org.henbru.antidos.collector.storage.HeartbeatRepository;
import org.henbru.antidos.collector.storage.MonitoredValveRepository;
import org.henbru.antidos.collector.storage.SubnetRollupRepository;
import org.henbru.antidos.collector.util.IpNetworkUtil;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Protocol-agnostic registry and execution facade of Collector AI forensic tools.
 * Exposes curated high-level domain diagnostics as well as the guarded read-only SQL tool,
 * automatically anchoring default lookback windows to the dataset's latest timestamp when
 * inspecting offline historical snapshots.
 */
@Service
public class CollectorForensicTools {

	private static final int MAX_DIAGNOSIS_EVENT_SAMPLES = 25;
	private static final int SUMMARY_DIAGNOSIS_EVENT_SAMPLES = 5;
	private static final DateTimeFormatter FALLBACK_UTC_FMT =
			DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
	private static final ObjectMapper JSON_PARSER = new ObjectMapper();

	private static final List<String> CLIENT_TYPES = List.of(
			"DATACENTER", "RESIDENTIAL", "MOBILE", "SEARCH_ENGINE",
			"AI_CRAWLER", "PRIVACY_RELAY", "TOR_EXIT_NODE", "PRIVATE_NETWORK",
			"INTERNAL_NETWORK", "UNKNOWN"
	);
	private static final List<String> ROLLUP_SORT_BY = List.of("REQUESTS", "BLOCKED", "RECENT");
	private static final List<String> DETAIL_LEVELS = List.of("summary", "full");
	private static final List<String> SUBNET_PATTERNS = List.of(
			"ALL", "HIGH_SURGE", "DORMANT_BREAKOUT", "RECENT_BLOCKS", "CONSISTENT"
	);
	private static final List<String> SUBNET_SORT_BY = List.of(
			"SURGE", "REQUESTS_24H", "BLOCKED_24H", "TOTAL_REQUESTS", "DORMANT"
	);
	private static final List<String> EVENT_STATUSES = List.of("ALL", "BLOCKED", "MARKED", "ACTIVE");
	private static final List<String> HTTP_METHODS = List.of("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH");
	private static final List<String> ANNOTATION_TARGET_TYPES = List.of("ASN", "SUBNET");
	private static final List<String> ANNOTATION_VERDICTS = List.of(
			"LEGITIMATE", "INTERNAL", "SUSPICIOUS", "MALICIOUS", "INFO"
	);
	private static final List<String> REFERENCE_TOPICS = List.of(
			"environment", "schema", "crawlers", "runbook_toc", "runbook_section", "annotations", "sql_predicates",
			"report_toc", "report_section"
	);
	private static final List<String> TIMELINE_INTERVALS = List.of("auto", "hour", "day");
	private static final List<String> TIMELINE_GROUPINGS = List.of("none", "asn", "subnet", "clientType", "valve");
	private static final int MAX_HOURLY_TIMELINE_HOURS = 72;
	private static final Set<String> COMPACT_TOOL_NAMES = Set.of(
			"get_collector_overview",
			"run_advisor_diagnostics",
			"diagnose_block",
			"compare_traffic_windows",
			"summarize_traffic_timeline",
			"query_server_resources",
			"query_subnet_rollups",
			"get_forensic_reference",
			"execute_forensic_sql"
	);

	public record ToolSpec(
			String name,
			String title,
			String description,
			Map<String, Object> inputSchema,
			boolean mutating,
			Function<Map<String, Object>, Object> handler
	) {}

	public record ResolvedWindow(
			Instant from,
			Instant to,
			int hours,
			boolean anchoredToSnapshotHorizon,
			String sqlSlotTimeFilter,
			String sqlBucketStartFilter
	) {}

	private final CollectorProperties properties;
	private final CollectorKnowledgeProvider knowledgeProvider;
	private final ForensicSqlExecutor sqlExecutor;
	private final JdbcTemplate jdbcTemplate;
	private final HeartbeatRepository heartbeatRepository;
	private final MonitoredValveRepository monitoredValveRepository;
	private final SubnetRollupRepository subnetRollupRepository;
	private final SubnetProfileService subnetProfileService;
	private final AdvisorService advisorService;
	private final BlockDiagnosisService blockDiagnosisService;
	private final EndpointAnalyticsService endpointAnalyticsService;
	private final AnalyticsService analyticsService;
	private final NetworkAnnotationService networkAnnotationService;
	private final DailyReportService dailyReportService;
	private final MitigationService mitigationService;
	private org.henbru.antidos.collector.aggregation.ServerResourceService serverResourceService;

	@Autowired(required = false)
	public void setServerResourceService(org.henbru.antidos.collector.aggregation.ServerResourceService serverResourceService) {
		this.serverResourceService = serverResourceService;
	}

	@Autowired
	public CollectorForensicTools(
			CollectorProperties properties,
			CollectorKnowledgeProvider knowledgeProvider,
			ForensicSqlExecutor sqlExecutor,
			JdbcTemplate jdbcTemplate,
			@Autowired(required = false) HeartbeatRepository heartbeatRepository,
			@Autowired(required = false) MonitoredValveRepository monitoredValveRepository,
			@Autowired(required = false) SubnetRollupRepository subnetRollupRepository,
			@Autowired(required = false) SubnetProfileService subnetProfileService,
			@Autowired(required = false) AdvisorService advisorService,
			@Autowired(required = false) BlockDiagnosisService blockDiagnosisService,
			@Autowired(required = false) EndpointAnalyticsService endpointAnalyticsService,
			@Autowired(required = false) AnalyticsService analyticsService,
			@Autowired(required = false) NetworkAnnotationService networkAnnotationService,
			@Autowired(required = false) DailyReportService dailyReportService,
			@Autowired(required = false) MitigationService mitigationService) {
		this.properties = properties;
		this.knowledgeProvider = knowledgeProvider;
		this.sqlExecutor = sqlExecutor;
		this.jdbcTemplate = jdbcTemplate;
		this.heartbeatRepository = heartbeatRepository;
		this.monitoredValveRepository = monitoredValveRepository;
		this.subnetRollupRepository = subnetRollupRepository;
		this.subnetProfileService = subnetProfileService;
		this.advisorService = advisorService;
		this.blockDiagnosisService = blockDiagnosisService;
		this.endpointAnalyticsService = endpointAnalyticsService;
		this.analyticsService = analyticsService;
		this.networkAnnotationService = networkAnnotationService;
		this.dailyReportService = dailyReportService;
		this.mitigationService = mitigationService;
	}

	public List<ToolSpec> listTools() {
		return listTools(true);
	}

	public List<ToolSpec> listTools(boolean respectProfile) {
		boolean compact = respectProfile && "compact".equalsIgnoreCase(properties.getMcp().getToolProfile());
		List<ToolSpec> tools = new ArrayList<>();

		tools.add(new ToolSpec(
				"get_collector_overview",
				"Collector & Fleet Overview",
				compact
						? "Returns mode, SQL dialect, snapshot timestamp horizon, window request/block totals, and Valve summary. Call first."
						: "What is the current traffic volume, mode, and fleet health? Returns Collector runtime mode, SQL dialect, dataset timestamp horizon (auto-anchoring historical snapshots), monitored server heartbeats, Valve configurations, window totals, and active mitigation counts. Use first before any investigation.",
				objectSchema(orderedProps(
						"hours", boundedIntProp(1, 720, 24, "Lookback window in hours (default: 24, max: 720)."),
						"date", dateWindowProp(),
						"referenceTime", strProp("Optional ISO-8601 window end timestamp (e.g. 2026-11-22T15:00:00Z). Defaults to latest dataset timestamp on historical snapshots or current UTC time on live instances."),
						"servers", strArrayProp("Optional filter list of server IDs."),
						"groups", strArrayProp("Optional HA/server group name(s) (see serverGroups in get_collector_overview); resolved to member server IDs."),
						"valves", strArrayProp("Optional filter list of Valve monitor names."),
						"detail", detailProp()
				), List.of()),
				false,
				this::executeOverview
		));

		tools.add(new ToolSpec(
				"run_advisor_diagnostics",
				"Expert Rate-Limit & Threat Advisor",
				compact
						? "Runs expert rules to detect false positives, blocked auth/crawlers, internal subnets, stealth botnet waves, and host CPU/thread/GC saturation."
						: "Are legitimate users, crawlers, or internal subnets being blocked, are stealth attacks happening, or are nodes hitting CPU/thread/GC saturation? Evaluates telemetry against expert rules (authenticated user lockouts, crawler collateral, RFC 1918 misses, NAT vs. scrapers, datacenter waves, stealth carpet attacks, missing sampling, resource saturation).",
				objectSchema(orderedProps(
						"hours", boundedIntProp(1, 720, 24, "Lookback window in hours (default: 24, max: 720)."),
						"date", dateWindowProp(),
						"referenceTime", strProp("Optional ISO-8601 window end timestamp."),
						"servers", strArrayProp("Optional filter list of server IDs."),
						"groups", strArrayProp("Optional HA/server group name(s) (see serverGroups in get_collector_overview); resolved to member server IDs."),
						"valves", strArrayProp("Optional filter list of Valve monitor names."),
						"detail", detailProp()
				), List.of()),
				false,
				this::executeAdvisor
		));

		tools.add(new ToolSpec(
				"diagnose_block",
				"6-Stage Client Block Diagnosis",
				compact
						? "Diagnoses why an IP/CIDR, User-Agent, or URL path was blocked or bypassed across all 6 Valve/mitigation stages."
						: "Why was a specific IPv4/IPv6 address, CIDR range, User-Agent, or URL path blocked, marked, or bypassed? Traces all 6 Valve regex, dynamic CIDR/UA, slot event, and subnet rollup stages.",
				objectSchema(orderedProps(
						"ipAddress", strProp("Client IPv4/IPv6 address or CIDR range (e.g. 203.0.113.42 or 198.51.100.0/24)."),
						"userAgent", strProp("Full User-Agent header or substring."),
						"urlOrPath", strProp("Target URL or request path (e.g. /api/v1/search)."),
						"hours", boundedIntProp(1, 720, 24, "Lookback window in hours (default: 24, max: 720)."),
						"date", dateWindowProp(),
						"referenceTime", strProp("Optional ISO-8601 window end timestamp."),
						"servers", strArrayProp("Optional filter list of server IDs."),
						"groups", strArrayProp("Optional HA/server group name(s) (see serverGroups in get_collector_overview); resolved to member server IDs."),
						"valves", strArrayProp("Optional filter list of Valve monitor names."),
						"assumeAuthenticated", boolProp("Simulate evaluation as an authenticated user session (default: false)."),
						"assumeReturningVisitor", boolProp("Simulate evaluation with a valid returning visitor cookie (default: false)."),
						"detail", detailProp()
				), List.of()),
				false,
				this::executeDiagnoseBlock
		));

		tools.add(new ToolSpec(
				"query_subnet_rollups",
				"Query Aggregated Subnet Rollups",
				compact
						? "Queries time-windowed /24 and /64 rollups with request/block/auth/returning counts, ASN, and clientType. Returns single rows, not sums: for per-hour/per-day totals use summarize_traffic_timeline."
						: "Which /24 or /64 subnets generated traffic, blocks, or authenticated hits in a time window? Use for time-windowed slicing, ASN/clientType filtering, and auth/returning ratios (not for 30-day baselines — use query_subnet_profiles). Returns individual rows (max 200 per page), not sums: for per-hour or per-day totals and Top-N breakdowns use summarize_traffic_timeline instead of paging through rows or writing SQL.",
				objectSchema(orderedProps(
						"hours", boundedIntProp(1, 720, 24, "Lookback window in hours (default: 24, max: 720)."),
						"date", dateWindowProp(),
						"referenceTime", strProp("Optional ISO-8601 window end timestamp."),
						"servers", strArrayProp("Optional filter list of server IDs."),
						"groups", strArrayProp("Optional HA/server group name(s) (see serverGroups in get_collector_overview); resolved to member server IDs."),
						"valves", strArrayProp("Optional filter list of Valve monitor names."),
						"subnetQuery", strProp("Optional subnet prefix or ASN organization substring."),
						"asn", boundedIntProp(0, Integer.MAX_VALUE, null, "Optional Autonomous System Number (e.g. 64512)."),
						"clientTypes", enumArrayProp(CLIENT_TYPES, "Optional client classification filter list."),
						"sortBy", enumProp(ROLLUP_SORT_BY, "REQUESTS", "Sort order across the window: 'REQUESTS' (highest volume first, default), 'BLOCKED' (most blocked first), or 'RECENT' (newest bucket first)."),
						"limit", boundedIntProp(1, 200, 50, "Maximum rows to return (default: 50, max: 200)."),
						"offset", boundedIntProp(0, 100_000, 0, "Pagination offset (default: 0).")
				), List.of()),
				false,
				this::executeQuerySubnetRollups
		));

		tools.add(new ToolSpec(
				"query_subnet_profiles",
				"Query 30-Day Subnet Surge Profiles",
				"Which subnets are surging above their 30-day baseline or breaking out of dormancy? Queries fleet-wide 30-day rolling profiles (no hours/servers/valves filter — use query_subnet_rollups for server- or window-scoped queries).",
				objectSchema(orderedProps(
						"pattern", enumProp(SUBNET_PATTERNS, "ALL", "Activity filter (default: ALL)."),
						"minRequests24h", boundedIntProp(0, 100_000_000, null, "Minimum 24h request count filter."),
						"subnetQuery", strProp("Optional subnet CIDR or organization search query."),
						"asn", boundedIntProp(0, Integer.MAX_VALUE, null, "Optional Autonomous System Number (e.g. 64512)."),
						"asOrg", strProp("Optional ASN organization substring."),
						"clientTypes", enumArrayProp(CLIENT_TYPES, "Optional client classification filter list."),
						"sortBy", enumProp(SUBNET_SORT_BY, "SURGE", "Sort order (default: SURGE)."),
						"limit", boundedIntProp(1, 200, 50, "Maximum profiles to return (default: 50, max: 200)."),
						"offset", boundedIntProp(0, 100_000, 0, "Pagination offset (default: 0).")
				), List.of()),
				false,
				this::executeQuerySubnetProfiles
		));

		tools.add(new ToolSpec(
				"analyze_endpoints",
				"Endpoint Hotspot & URI Drilldown",
				"Which application URI paths receive the most traffic or blocks (overall or from specific clientTypes such as TOR_EXIT_NODE or DATACENTER), and which subnets/User-Agents hit a specific path? Analyzes top normalized endpoints or drills down on a single endpointDrilldown path.",
				objectSchema(orderedProps(
						"hours", boundedIntProp(1, 720, 24, "Lookback window in hours (default: 24, max: 720)."),
						"date", dateWindowProp(),
						"referenceTime", strProp("Optional ISO-8601 window end timestamp."),
						"servers", strArrayProp("Optional filter list of server IDs."),
						"groups", strArrayProp("Optional HA/server group name(s) (see serverGroups in get_collector_overview); resolved to member server IDs."),
						"valves", strArrayProp("Optional filter list of Valve monitor names."),
						"clientTypes", enumArrayProp(CLIENT_TYPES, "Optional client classification filter list (e.g. ['TOR_EXIT_NODE', 'DATACENTER']). Queries sampled client_events directly."),
						"excludeInternal", boolProp("Exclude internal network traffic."),
						"excludeAutomated", boolProp("Exclude automated health/sync prefixes and endpoints with >=90% internal traffic (default: false in forensic MCP; each returned endpoint carries isAutomatedService=true/false)."),
						"status", enumProp(EVENT_STATUSES, "ALL", "Event status filter (default: ALL)."),
						"endpointDrilldown", strProp("Optional specific endpoint path (e.g. /portal/course/catalog) to inspect top originating subnets and User-Agents."),
						"method", enumProp(HTTP_METHODS, "GET", "HTTP method for endpointDrilldown (default: GET)."),
						"limit", boundedIntProp(1, 100, 30, "Maximum endpoints to return (default: 30, max: 100).")
				), List.of()),
				false,
				this::executeAnalyzeEndpoints
		));

		tools.add(new ToolSpec(
				"analyze_user_agents",
				"User-Agent Forensics & Botnet Heuristics",
				"Which User-Agents look automated, spoofed (forged builds or literal-quoted strings), outdated, or part of a botnet wave — overall or filtered by clientTypes (e.g. TOR_EXIT_NODE, DATACENTER)? Evaluates sampled User-Agents against the Collector's current browser release reference, Stage-0 immunity, and spread heuristics.",
				objectSchema(orderedProps(
						"hours", boundedIntProp(1, 720, 24, "Lookback window in hours (default: 24, max: 720)."),
						"date", dateWindowProp(),
						"referenceTime", strProp("Optional ISO-8601 window end timestamp."),
						"servers", strArrayProp("Optional filter list of server IDs."),
						"groups", strArrayProp("Optional HA/server group name(s) (see serverGroups in get_collector_overview); resolved to member server IDs."),
						"valves", strArrayProp("Optional filter list of Valve monitor names."),
						"clientTypes", enumArrayProp(CLIENT_TYPES, "Optional client classification filter list (queries sampled client_events directly)."),
						"suspiciousOnly", boolProp("Return only User-Agent items flagged as suspicious (default: false)."),
						"limit", boundedIntProp(1, 100, 30, "Maximum User-Agent items to return (default: 30, max: 100)."),
						"detail", detailProp()
				), List.of()),
				false,
				this::executeAnalyzeUserAgents
		));

		tools.add(new ToolSpec(
				"list_network_notes_and_reports",
				"Operator Annotations & Daily Operational Reports",
				"What did human operators already record about ASNs, subnets, or daily incidents? Retrieves persistent network annotations plus recent daily report key figures (up to 30 days, permanent history beyond the rollup retention). With reportDate (YYYY-MM-DD) it returns that day's key figures, operator note, and the report's section list; read single sections with get_forensic_reference(topic='report_section', date, section).",
				objectSchema(Map.of(
						"targetType", enumProp(ANNOTATION_TARGET_TYPES, null, "Optional annotation target filter."),
						"verdict", enumProp(ANNOTATION_VERDICTS, null, "Optional verdict filter."),
						"query", strProp("Optional search query across annotations."),
						"includeRecentReports", boundedIntProp(0, 30, 7, "Number of recent daily report summaries to include (default: 7, max: 30, 0 to skip)."),
						"reportDate", strProp("Optional specific date (YYYY-MM-DD): returns key figures, the operator note, and the section list of that daily report (not the full Markdown)."),
						"detail", detailProp()
				), List.of()),
				false,
				this::executeNotesAndReports
		));

		tools.add(new ToolSpec(
				"preflight_mitigation_check",
				"Read-Only Mitigation Preflight Check",
				"Is it safe to block candidate CIDRs or a User-Agent without locking out authenticated users, crawlers, or private networks? Performs a read-only dry-run safety check and lists active dynamic rules.",
				objectSchema(orderedProps(
						"cidrs", strArrayProp("Optional list of candidate IPv4/IPv6 addresses or CIDRs (e.g. [\"198.51.100.0/24\"]) to evaluate."),
						"userAgent", strProp("Optional raw User-Agent string (or '<EMPTY>') to evaluate for dynamic UA blocking."),
						"detail", detailProp()
				), List.of()),
				false,
				this::executePreflightCheck
		));

		tools.add(new ToolSpec(
				"compare_traffic_windows",
				"Compare Recent vs. Baseline Traffic Windows",
				compact
						? "Compares a recent incident window (or UTC calendar date YYYY-MM-DD) against the preceding baseline to surface surging ASNs, subnets, and endpoints. Pair with query_server_resources or run_advisor_diagnostics for CPU/thread/GC outages."
						: "What changed recently compared to the baseline? Compares a recent incident window (default: 1h, or 24h when date='YYYY-MM-DD' is passed) against the immediately preceding baseline window (default: 24h), normalized to hourly rates (req/h, blocked/h), highlighting new or surging ASNs, /24//64 subnets, and target endpoints. Shows traffic deltas only — pair with query_server_resources, run_advisor_diagnostics, or list_network_notes_and_reports(reportDate=...) to catch host thread-pool or GC saturation.",
				objectSchema(orderedProps(
						"recentHours", boundedIntProp(1, 168, 1, "Duration of the recent incident window in hours (default: 1, or 24 when 'date' is set; max: 168)."),
						"baselineHours", boundedIntProp(1, 720, 24, "Duration of the preceding baseline window in hours (default: 24, max: 720)."),
						"date", dateWindowProp(),
						"referenceTime", strProp("Optional ISO-8601 end timestamp of the recent window (defaults to snapshot horizon on offline snapshots or current UTC time)."),
						"servers", strArrayProp("Optional filter list of server IDs."),
						"groups", strArrayProp("Optional HA/server group name(s) (see serverGroups in get_collector_overview); resolved to member server IDs."),
						"valves", strArrayProp("Optional filter list of Valve monitor names."),
						"limit", boundedIntProp(1, 30, 10, "Maximum top surging items per category (default: 10, max: 30).")
				), List.of()),
				false,
				this::executeCompareWindows
		));

		tools.add(new ToolSpec(
				"summarize_traffic_timeline",
				"Summarize Traffic per Hour or Day",
				compact
						? "Per-hour or per-day request/block totals, optionally filtered by ASN, subnet, or client type, plus a Top-N breakdown. Accepts date='YYYY-MM-DD'. Shows traffic volume only — pair with query_server_resources or run_advisor_diagnostics for CPU/thread/GC outages."
						: "How much traffic, blocks, and active subnets did the whole fleet, one ASN, one subnet, or one client type produce per hour or per day, and who are the top contributors? Returns ready-made per-hour or per-day totals and an optional Top-N breakdown by ASN, subnet, or client type. Accepts date='YYYY-MM-DD' for a single calendar day. Prefer this over writing SQL for 'per day' or 'per hour' questions. Shows traffic volume only — pair with query_server_resources, run_advisor_diagnostics, or list_network_notes_and_reports(reportDate=...) to detect CPU, thread-pool, or GC outages on lower-volume servers.",
				objectSchema(orderedProps(
						"hours", boundedIntProp(1, 720, 24, "Lookback window in hours (default: 24, max: 720). Example: 144 = 6 days."),
						"date", dateWindowProp(),
						"referenceTime", strProp("Optional ISO-8601 window end timestamp (defaults to the snapshot horizon on offline snapshots or the current UTC time)."),
						"interval", enumProp(TIMELINE_INTERVALS, "auto", "Bucket size: 'hour', 'day' (UTC calendar days), or 'auto' (hour for windows up to 48h, day beyond)."),
						"groupBy", enumProp(TIMELINE_GROUPINGS, "none", "Optional Top-N breakdown of the whole window: 'asn', 'subnet', 'clientType', or 'valve' ('none' returns only the timeline)."),
						"servers", strArrayProp("Optional filter list of server IDs."),
						"groups", strArrayProp("Optional HA/server group name(s) (see serverGroups in get_collector_overview); resolved to member server IDs."),
						"valves", strArrayProp("Optional filter list of Valve monitor names."),
						"subnetQuery", strProp("Optional subnet prefix or ASN organization substring."),
						"asn", boundedIntProp(0, Integer.MAX_VALUE, null, "Optional Autonomous System Number (e.g. 64512)."),
						"clientTypes", enumArrayProp(CLIENT_TYPES, "Optional client classification filter list."),
						"limit", boundedIntProp(1, 50, 10, "Maximum number of groups when groupBy is set (default: 10, max: 50).")
				), List.of()),
				false,
				this::executeSummarizeTrafficTimeline
		));

		tools.add(new ToolSpec(
				"query_server_resources",
				"Query Server Resource & Load Correlation",
				compact
						? "Correlates JVM CPU, post-GC heap floor/peak, Tomcat busy threads, GC overhead, and poll latency with traffic across servers (includes perServerSummary; compacts >24 buckets into dailySummary + topPeakBuckets)."
						: "How did JVM CPU, post-GC heap floor/peak, Tomcat busy threads, GC pause overhead, and poll latency correlate with traffic volume? Queries time-bucketed server resource rollups alongside request and block counts, including perServerSummary and peakServerId to pinpoint single-node saturation. Windows >24 buckets default to dailySummary + topPeakBuckets; pass detail='full' for every bucket.",
				objectSchema(orderedProps(
						"hours", boundedIntProp(1, 720, 24, "Lookback window in hours (default: 24, max: 720)."),
						"date", dateWindowProp(),
						"referenceTime", strProp("Optional ISO-8601 window end timestamp."),
						"servers", strArrayProp("Optional filter list of server IDs."),
						"groups", strArrayProp("Optional HA/server group name(s) (see serverGroups in get_collector_overview); resolved to member server IDs."),
						"valves", strArrayProp("Optional filter list of Valve monitor names."),
						"detail", detailProp()
				), List.of()),
				false,
				this::executeQueryServerResources
		));

		tools.add(new ToolSpec(
				"get_forensic_reference",
				"Schema, Runtime Horizon & Forensics Runbook",
				compact
						? "Reads runtime environment, DB schema (or single table), verified crawler IP feeds (crawlers), SQL CIDR/time WHERE predicates, runbook TOC/sections, annotations, or daily report section lists/sections (report_toc, report_section with date)."
						: "Need DB table columns, verified search-engine/AI-crawler IP feeds, exact integer/hex IP or timestamp SQL WHERE clauses, dialect guidance, forensics runbook queries, or a permanent daily report? Retrieves runtime environment, table schema (single table or full catalog), synced crawler feeds & CIDRs (topic='crawlers', optional category/feedKey), copyable SQL predicates for a CIDR/time window, runbook TOC/sections, operator annotations, or a daily report: topic='report_toc' (date) lists a report's key figures and sections, topic='report_section' (date, section, optional offset) reads one section (max 6000 characters per read). Read only the report sections you need.",
				objectSchema(orderedProps(
						"topic", enumProp(REFERENCE_TOPICS, null, "Reference topic to retrieve."),
						"table", strProp("Optional table name when topic='schema' (e.g. client_subnet_rollups) for focused single-table column metadata."),
						"category", strProp("Optional crawler category filter when topic='crawlers' (SEARCH_ENGINE, AI_CRAWLER, PRIVACY_RELAY, TOR_EXIT_NODE)."),
						"feedKey", strProp("Optional crawler feedKey when topic='crawlers' (e.g. bingbot, googlebot, openai-searchbot) to list up to 100 stored CIDRs for that feed."),
						"section", strProp("Required section anchor when topic='runbook_section' (discover anchors via topic='runbook_toc') or topic='report_section' (discover anchors via topic='report_toc')."),
						"date", strProp("Date YYYY-MM-DD (required for topic='report_toc' and topic='report_section', and also supported for topic='sql_predicates')."),
						"offset", boundedIntProp(0, 10_000_000, 0, "Optional character offset to continue a long report section (use nextOffset from the previous read)."),
						"cidr", strProp("Optional IPv4/IPv6 address or CIDR (e.g. 203.0.113.42, 198.51.100.0/24, 2001:db8::/64) when topic='sql_predicates' to generate exact integer/hex SQL WHERE clauses."),
						"hours", boundedIntProp(1, 720, 24, "Optional lookback window in hours for topic='sql_predicates' (default: 24)."),
						"referenceTime", strProp("Optional ISO-8601 window end timestamp for topic='sql_predicates'.")
				), List.of("topic")),
				false,
				this::executeForensicReference
		));

		if (properties.isMcpSqlToolEffectivelyEnabled()) {
			String dialect = sqlExecutor.getDialect();
			DatasetHorizon horizon = knowledgeProvider.resolveDatasetHorizon();
			String dynamicHint = "Active SQL dialect: " + dialect + "."
					+ (horizon.historicalSnapshot()
							? " Historical snapshot ends at " + horizon.recommendedReferenceTime()
									+ " — anchor time filters to this timestamp instead of NOW()."
							: "");
			tools.add(new ToolSpec(
					"execute_forensic_sql",
					"Execute Read-Only Forensic SQL Query",
					(compact
							? "Runs a single read-only SELECT or WITH SQL query in a strict sandbox. SQL columns are snake_case (subnet_group, total_requests), unlike the camelCase tool results. "
							: "Need custom ad-hoc SQL beyond the curated tools? Executes a single read-only SELECT or WITH SQL query in a strict read-only sandbox with timeout, byte budget, and row limit. Try the curated tools first (summarize_traffic_timeline covers per-hour/per-day totals). SQL column names are snake_case (e.g. subnet_group, total_requests, bucket_start), unlike the camelCase field names in tool results (subnetGroup, totalRequests). Inspect schema via get_forensic_reference(topic='schema', table=...) or antidos://schema/catalog first; an error message lists the real columns. ")
							+ dynamicHint,
					objectSchema(Map.of(
							"sql", strProp("Single read-only SELECT or WITH SQL query. Semicolon chaining, dollar-quoting, PRAGMA, DDL, and DML keywords are forbidden."),
							"limit", boundedIntProp(1, properties.getMcp().getSqlMaxRows(), properties.getMcp().getSqlMaxRows(),
									"Maximum rows to return (default: " + properties.getMcp().getSqlMaxRows()
											+ ", max: " + properties.getMcp().getSqlMaxRows() + ").")
					), List.of("sql")),
					false,
					this::executeForensicSql
			));
		}

		if (compact) {
			return tools.stream()
					.filter(t -> COMPACT_TOOL_NAMES.contains(t.name()))
					.toList();
		}
		return tools;
	}

	public Optional<ToolSpec> findTool(String name) {
		if (name == null || name.isBlank()) {
			return Optional.empty();
		}
		String trimmed = name.trim();
		return listTools(false).stream().filter(t -> t.name().equals(trimmed)).findFirst();
	}

	@SuppressWarnings("unchecked")
	public void validateToolArguments(ToolSpec spec, Map<String, Object> args) {
		if (spec == null || args == null || args.isEmpty()) {
			return;
		}
		Object propsObj = spec.inputSchema().get("properties");
		if (!(propsObj instanceof Map<?, ?> propsMap)) {
			return;
		}
		for (String key : args.keySet()) {
			if (!propsMap.containsKey(key)) {
				String baseMsg = "Unknown argument '" + key + "' for tool '" + spec.name()
						+ "'. Supported arguments: " + String.join(", ", ((Map<String, ?>) propsMap).keySet());
				if ("query_subnet_profiles".equals(spec.name())
						&& Set.of("hours", "referenceTime", "servers", "valves").contains(key)) {
					baseMsg += ". Hint: 'query_subnet_profiles' operates on fleet-wide 30-day baselines; "
							+ "use 'query_subnet_rollups' to filter by hours, referenceTime, servers, or valves.";
				} else if ("compare_traffic_windows".equals(spec.name()) && "hours".equals(key)) {
					baseMsg += ". Hint: 'compare_traffic_windows' uses 'recentHours' and 'baselineHours' instead of 'hours'.";
				}
				throw new IllegalArgumentException(baseMsg);
			}
		}
	}

	public Object callTool(String name, Map<String, Object> arguments) {
		ToolSpec spec = findTool(name)
				.orElseThrow(() -> new IllegalArgumentException("Unknown forensic tool: " + name));
		Map<String, Object> safeArgs = arguments != null ? arguments : Map.of();
		validateToolArguments(spec, safeArgs);
		return spec.handler().apply(safeArgs);
	}

	public ResolvedWindow resolveWindow(Map<String, Object> args, int defaultHours) {
		String dateRaw = asString(args.get("date"));
		String refRaw = asString(args.get("referenceTime"));
		if (dateRaw != null && refRaw != null) {
			throw new IllegalArgumentException(
					"Specify either 'date' (YYYY-MM-DD for a full UTC calendar day) or 'referenceTime', not both.");
		}

		Instant to;
		int hours;
		boolean anchored;
		if (dateRaw != null) {
			LocalDate day = parseDateStrict(dateRaw);
			hours = args.get("hours") != null ? boundedInt(args.get("hours"), 24, 1, 720) : 24;
			to = day.plusDays(1).atStartOfDay(ZoneOffset.UTC).toInstant();
			anchored = false;
		} else {
			hours = boundedInt(args.get("hours"), defaultHours, 1, 720);
			DatasetHorizon horizon = knowledgeProvider.resolveDatasetHorizon();
			if (refRaw != null) {
				to = parseInstantFlexible(refRaw);
				anchored = false;
			} else {
				to = horizon.recommendedReferenceTime();
				anchored = horizon.historicalSnapshot();
			}
		}
		Instant from = to.minus(hours, ChronoUnit.HOURS);
		return new ResolvedWindow(
				from,
				to,
				hours,
				anchored,
				knowledgeProvider.formatSqlTimeWindowPredicate("slot_time", from, to),
				knowledgeProvider.formatSqlTimeWindowPredicate("bucket_start", from, to)
		);
	}

	private Object executeOverview(Map<String, Object> args) {
		String detail = resolveDetailMode(args);
		boolean full = "full".equals(detail);
		DatasetHorizon horizon = knowledgeProvider.resolveDatasetHorizon();
		ResolvedWindow win = resolveWindow(args, 24);
		List<String> explicitServers = asStringList(args.get("servers"));
		List<String> groups = asStringList(args.get("groups"));
		List<String> servers = knowledgeProvider.resolveServerAndGroupFilter(explicitServers, groups);
		List<String> valves = asStringList(args.get("valves"));
		Timestamp fromTs = Timestamp.from(win.from());
		Timestamp toTs = Timestamp.from(win.to());

		long totalRequests = queryWindowTotalRequests(fromTs, toTs, servers, valves);
		long blockedRequests = queryWindowStatusRequests("BLOCKED", "blocked_counters", fromTs, toTs, servers, valves);
		long markedRequests = queryWindowStatusRequests("MARKED", "marked_counters", fromTs, toTs, servers, valves);
		long distinctBlockedClients = queryWindowDistinctClients("BLOCKED", fromTs, toTs, servers, valves);
		long distinctMarkedClients = queryWindowDistinctClients("MARKED", fromTs, toTs, servers, valves);

		List<EndpointHeartbeat> allHeartbeats = heartbeatRepository != null
				? heartbeatRepository.findAll()
				: List.of();
		List<EndpointHeartbeat> heartbeats = allHeartbeats;
		if (servers != null) {
			heartbeats = allHeartbeats.stream()
					.filter(h -> servers.contains(h.serverId()))
					.toList();
		}
		List<MonitoredValve> monitoredValves = monitoredValveRepository != null
				? monitoredValveRepository.findAll()
				: List.of();
		if (servers != null || valves != null) {
			monitoredValves = monitoredValves.stream()
					.filter(v -> (servers == null || servers.contains(v.serverId()))
							&& (valves == null || valves.contains(v.valveName())))
					.toList();
		}
		String dateRaw = asString(args.get("date"));
		String refRaw = asString(args.get("referenceTime"));
		Instant mitigationAsOf = (dateRaw != null && refRaw == null)
				? win.to()
				: resolveMitigationReferenceTime(horizon, refRaw);
		List<MitigationRule> activeCidrRules = mitigationService != null
				? mitigationService.peekActiveRules(mitigationAsOf)
				: List.of();
		List<MitigationUaRule> activeUaRules = mitigationService != null
				? mitigationService.peekActiveUaRules(mitigationAsOf)
				: List.of();

		int onlineEndpoints = (int) heartbeats.stream().filter(EndpointHeartbeat::online).count();
		String dialect = sqlExecutor.getDialect();

		Map<String, Object> appliedScope = new LinkedHashMap<>();
		if (groups != null && !groups.isEmpty()) {
			appliedScope.put("groups", groups);
		}
		if (servers != null) {
			appliedScope.put("servers", servers);
		}
		if (valves != null) {
			appliedScope.put("valves", valves);
		}
		String scopeSuffix = "";
		if (!appliedScope.isEmpty()) {
			List<String> scopeParts = new ArrayList<>();
			if (groups != null && !groups.isEmpty()) {
				scopeParts.add("groups=" + groups);
			}
			if (servers != null) {
				scopeParts.add("servers=" + servers);
			}
			if (valves != null) {
				scopeParts.add("valves=" + valves);
			}
			scopeSuffix = " | Scope: " + String.join(", ", scopeParts);
		}

		String summaryText = String.format(
				"Mode: %s | Dialect: %s | Window: %dh%s | Requests: %d (blocked: %d, marked: %d) | Online endpoints: %d/%d | Valves: %d | Active dynamic rules: %d CIDR, %d UA%s.",
				properties.getEffectiveMode().name(),
				dialect,
				win.hours(),
				win.anchoredToSnapshotHorizon() ? " (historical snapshot anchored to " + win.to() + ")" : "",
				totalRequests,
				blockedRequests,
				markedRequests,
				onlineEndpoints,
				heartbeats.size(),
				monitoredValves.size(),
				activeCidrRules.size(),
				activeUaRules.size(),
				scopeSuffix
		);

		List<EndpointHeartbeat> displayedHeartbeats = full ? heartbeats : capList(heartbeats, 10);
		Map<String, Object> fleetMap = new LinkedHashMap<>();
		fleetMap.put("totalEndpoints", heartbeats.size());
		fleetMap.put("onlineEndpoints", onlineEndpoints);
		fleetMap.put("offlineEndpoints", heartbeats.size() - onlineEndpoints);
		fleetMap.put("metricsNote",
				"Latest poll instant: heapUsedPercent spikes pre-GC (use query_server_resources minHeapFloorPct for leaks); cumulativeGcSecondsSinceJvmStart is cumulative since JVM start.");
		Map<String, Object> groupsOverview = knowledgeProvider.buildServerGroupsOverview(allHeartbeats);
		if (groupsOverview != null) {
			fleetMap.putAll(groupsOverview);
		}
		fleetMap.put("endpoints", displayedHeartbeats.stream()
				.map(h -> formatHeartbeatForMcp(h, knowledgeProvider.resolveConfiguredServerGroup(h.serverId())))
				.toList());
		if (!full && heartbeats.size() > 10) {
			fleetMap.put("endpointsTruncated", true);
		}

		boolean compactLongValvePatterns = full && (servers == null || servers.isEmpty()) && monitoredValves.size() > 8;
		List<?> valveView = monitoredValves.stream()
				.map(full
						? (v -> fullValveSummary(v, compactLongValvePatterns))
						: CollectorForensicTools::compactValveSummary)
				.toList();

		Map<String, Object> out = new LinkedHashMap<>();
		out.put("summary", summaryText);
		out.put("detailMode", detail);
		if (!appliedScope.isEmpty()) {
			out.put("appliedScope", appliedScope);
		}
		out.put("configuredMode", properties.getMode().name());
		out.put("effectiveMode", properties.getEffectiveMode().name());
		out.put("databaseDialect", dialect);
		out.put("datasetHorizon", horizon);
		String browserBaselineHint = knowledgeProvider.buildBrowserBaselineOneLiner();
		if (browserBaselineHint != null) {
			out.put("browserBaselineHint", browserBaselineHint);
		}
		out.put("analysisWindow", win);
		Map<String, Object> windowMetrics = new LinkedHashMap<>();
		windowMetrics.put("totalRequests", totalRequests);
		windowMetrics.put("totalBlockedRequests", blockedRequests);
		windowMetrics.put("distinctBlockedClients", distinctBlockedClients);
		windowMetrics.put("totalMarkedRequests", markedRequests);
		windowMetrics.put("distinctMarkedClients", distinctMarkedClients);
		windowMetrics.put("countScope", "DEDUPLICATED_SLOT_SNAPSHOTS");
		windowMetrics.put("countScopeNote",
				"Per-server deduplicated across cascaded Valves (max regular Valve + pure-mitigation Valves) from slot_snapshots; lower than gross multi-Valve rollup sums.");
		out.put("windowMetrics", windowMetrics);
		out.put("fleetEndpoints", fleetMap);
		out.put("monitoredValvesCount", monitoredValves.size());
		if (full && !monitoredValves.isEmpty()) {
			out.put("monitoredValvesNote", compactLongValvePatterns
					? "Omitted defaults: active=true, simulationMode=false, status=429, scope=CLIENT, masks=32/128, auth=ALL, cookies/authTrack/dynMit=false, zero dynamic counters. Patterns >90 chars abbreviated; pass servers=['<serverId>'] for full regexes."
					: "Omitted defaults: active=true, simulationMode=false, status=429, scope=CLIENT, masks=32/128, auth=ALL, cookies/authTrack/dynMit=false, zero dynamic counters.");
		}
		out.put("monitoredValves", valveView);
		Map<String, Object> activeMitigationsSummary = new LinkedHashMap<>();
		activeMitigationsSummary.put("activeCidrRulesCount", activeCidrRules.size());
		activeMitigationsSummary.put("activeUaRulesCount", activeUaRules.size());
		if (horizon.historicalSnapshot() || refRaw != null || dateRaw != null) {
			activeMitigationsSummary.put("evaluatedAt", mitigationAsOf);
		}
		out.put("activeMitigationsSummary", activeMitigationsSummary);
		return out;
	}

	private static Instant resolveMitigationReferenceTime(DatasetHorizon horizon, String explicitRefRaw) {
		if (explicitRefRaw != null) {
			return parseInstantFlexible(explicitRefRaw);
		}
		if (horizon != null && horizon.historicalSnapshot()) {
			return horizon.latestEventSlotTime() != null
					? horizon.latestEventSlotTime()
					: horizon.recommendedReferenceTime();
		}
		return Instant.now();
	}

	private Object executeAdvisor(Map<String, Object> args) {
		if (advisorService == null) {
			throw new IllegalStateException("AdvisorService is not available.");
		}
		String detail = resolveDetailMode(args);
		boolean full = "full".equals(detail);
		ResolvedWindow win = resolveWindow(args, 24);
		List<String> servers = resolveServersArg(args);
		List<String> valves = asStringList(args.get("valves"));
		AdvisorReport report = advisorService.generateReport(win.hours(), win.to(), servers, valves);

		Map<String, Object> out = new LinkedHashMap<>();
		out.put("summary", String.format(
				"Advisor diagnostics (%dh): %d critical, %d warning, %d info findings.",
				win.hours(), report.criticalCount(), report.warningCount(), report.infoCount()));
		out.put("detailMode", detail);
		out.put("analysisWindow", win);
		out.put("criticalCount", report.criticalCount());
		out.put("warningCount", report.warningCount());
		out.put("infoCount", report.infoCount());
		out.put("recommendedAlwaysAllowedSubnets", report.recommendedAlwaysAllowedSubnets());
		out.put("consolidatedAlwaysAllowedRegex", report.consolidatedAlwaysAllowedRegex());
		out.put("consolidatedServerXmlSnippet", report.consolidatedServerXmlSnippet());
		if (full) {
			out.put("findings", report.findings());
		} else {
			if (report.findings() != null && !report.findings().isEmpty()) {
				out.put("note", "Summary mode keeps the top 15 findings concise and omits per-finding XML/regex snippets; see consolidatedServerXmlSnippet above or pass detail='full'.");
			}
			out.put("findings", capList(report.findings(), 15).stream()
					.map(CollectorForensicTools::compactAdvisorFinding)
					.toList());
		}
		return out;
	}

	private Object executeDiagnoseBlock(Map<String, Object> args) {
		if (blockDiagnosisService == null) {
			throw new IllegalStateException("BlockDiagnosisService is not available.");
		}
		String ip = asString(args.get("ipAddress"));
		String ua = asString(args.get("userAgent"));
		String url = asString(args.get("urlOrPath"));
		if ((ip == null || ip.isBlank()) && (ua == null || ua.isBlank()) && (url == null || url.isBlank())) {
			throw new IllegalArgumentException(
					"Provide at least one of 'ipAddress', 'userAgent', or 'urlOrPath' to run block diagnosis.");
		}

		String detail = resolveDetailMode(args);
		int sampleCap = "full".equals(detail) ? MAX_DIAGNOSIS_EVENT_SAMPLES : SUMMARY_DIAGNOSIS_EVENT_SAMPLES;
		ResolvedWindow win = resolveWindow(args, 24);
		List<String> servers = resolveServersArg(args);
		List<String> valves = asStringList(args.get("valves"));
		boolean assumeAuth = asBoolean(args.get("assumeAuthenticated"), false);
		boolean assumeReturning = asBoolean(args.get("assumeReturningVisitor"), false);

		BlockDiagnosisRequest req = new BlockDiagnosisRequest(
				ip,
				ua,
				url,
				win.from(),
				win.to(),
				win.to(),
				servers,
				valves,
				assumeAuth,
				assumeReturning
		);
		BlockDiagnosisReport report = blockDiagnosisService.diagnose(req);

		Map<String, Object> out = new LinkedHashMap<>();
		out.put("verdictLevel", report.verdictLevel());
		out.put("verdictHeadline", report.verdictHeadline());
		out.put("verdictSummary", report.verdictSummary());
		out.put("detailMode", detail);
		out.put("analysisWindow", win);
		out.put("normalizedIp", report.normalizedIp());
		out.put("normalizedUrlPath", report.normalizedUrlPath());
		out.put("userAgentQuery", report.userAgentQuery());
		out.put("computedUaHash32Hex", report.formattedHexUaHash32());
		out.put("subnetCollateralDetected", report.subnetCollateralDetected());
		out.put("networkContext", report.networkContext());
		out.put("findings", report.findings());
		out.put("recommendedSteps", report.recommendedSteps());
		out.put("transparencyNotes", report.transparencyNotes());
		out.put("valveEvaluations", report.valveEvaluations());
		out.put("dynamicCidrMatches", report.dynamicCidrMatches());
		out.put("dynamicUaMatches", report.dynamicUaMatches());
		out.put("matchedUaProfiles", report.matchedUaProfiles());
		out.put("blockedOrMarkedEventsTotal", report.blockedOrMarkedEvents() != null ? report.blockedOrMarkedEvents().size() : 0);
		out.put("blockedOrMarkedEventsSample", capList(report.blockedOrMarkedEvents(), sampleCap));
		out.put("activeEventsTotal", report.activeEvents() != null ? report.activeEvents().size() : 0);
		out.put("activeEventsSample", capList(report.activeEvents(), sampleCap));
		out.put("matchedRollups", capList(report.matchedRollups(), sampleCap));
		return out;
	}

	private Object executeQuerySubnetRollups(Map<String, Object> args) {
		if (subnetRollupRepository == null) {
			throw new IllegalStateException("SubnetRollupRepository is not available.");
		}
		ResolvedWindow win = resolveWindow(args, 24);
		List<String> servers = resolveServersArg(args);
		List<String> valves = asStringList(args.get("valves"));
		String subnetQuery = asString(args.get("subnetQuery"));
		Long asn = asLong(args.get("asn"));
		List<String> clientTypes = asEnumStringList(args.get("clientTypes"), CLIENT_TYPES, "clientTypes");
		String rawSortBy = asStringOrDefault(args.get("sortBy"), "REQUESTS");
		String sortBy = rawSortBy.toUpperCase(Locale.ROOT);
		if (!ROLLUP_SORT_BY.contains(sortBy)) {
			throw new IllegalArgumentException(
					"Invalid value '" + rawSortBy + "' for 'sortBy'. Allowed values: " + String.join(", ", ROLLUP_SORT_BY));
		}
		int limit = boundedInt(args.get("limit"), 50, 1, 200);
		int offset = boundedInt(args.get("offset"), 0, 0, 100_000);

		List<ClientSubnetRollup> rollups = subnetRollupRepository.findRollupsFiltered(
				servers, valves, win.from(), win.to(), subnetQuery, asn, clientTypes, sortBy, limit, offset);
		long totalCount = subnetRollupRepository.countRollupsFiltered(
				servers, valves, win.from(), win.to(), subnetQuery, asn, clientTypes);
		boolean hasMore = (long) offset + rollups.size() < totalCount;

		Map<String, Object> out = new LinkedHashMap<>();
		out.put("analysisWindow", win);
		out.put("sortBy", sortBy);
		out.put("totalCount", totalCount);
		out.put("returnedCount", rollups.size());
		out.put("limit", limit);
		out.put("offset", offset);
		out.put("hasMore", hasMore);
		out.put("nextOffset", hasMore ? offset + rollups.size() : null);
		out.put("rollups", rollups);
		return out;
	}

	private Object executeSummarizeTrafficTimeline(Map<String, Object> args) {
		if (subnetRollupRepository == null) {
			throw new IllegalStateException("SubnetRollupRepository is not available.");
		}
		ResolvedWindow win = resolveWindow(args, 24);
		List<String> servers = resolveServersArg(args);
		List<String> valves = asStringList(args.get("valves"));
		String subnetQuery = asString(args.get("subnetQuery"));
		Long asn = asLong(args.get("asn"));
		List<String> clientTypes = asStringList(args.get("clientTypes"));
		String intervalArg = asStringOrDefault(args.get("interval"), "auto").toLowerCase(Locale.ROOT);
		String groupByArg = asStringOrDefault(args.get("groupBy"), "none").toLowerCase(Locale.ROOT);
		int groupLimit = boundedInt(args.get("limit"), 10, 1, 50);

		List<String> notes = new ArrayList<>();
		boolean daily = switch (intervalArg) {
			case "day" -> true;
			case "hour" -> {
				boolean tooLong = win.hours() > MAX_HOURLY_TIMELINE_HOURS;
				if (tooLong) {
					notes.add("interval=hour is limited to windows of up to " + MAX_HOURLY_TIMELINE_HOURS
							+ " hours; per-day buckets were returned instead.");
				}
				yield tooLong;
			}
			default -> win.hours() > 48;
		};

		var buckets = subnetRollupRepository.findAggregatedBuckets(
				servers, valves, win.from(), win.to(), subnetQuery, asn, clientTypes);

		List<Map<String, Object>> timeline = new ArrayList<>();
		if (!daily) {
			for (var b : buckets) {
				timeline.add(timelineRow(
						b.bucketStart().toString(), b.totalRequests(), b.activeRequests(), b.blockedRequests(),
						b.markedRequests(), "distinctSubnets", b.distinctSubnets(), null));
			}
		} else {
			Map<LocalDate, long[]> perDay = new java.util.TreeMap<>();
			for (var b : buckets) {
				LocalDate day = b.bucketStart().atZone(ZoneOffset.UTC).toLocalDate();
				long[] acc = perDay.computeIfAbsent(day, d -> new long[6]);
				acc[0] += b.totalRequests();
				acc[1] += b.activeRequests();
				acc[2] += b.blockedRequests();
				acc[3] += b.markedRequests();
				acc[4] = Math.max(acc[4], b.distinctSubnets());
				acc[5] += 1;
			}
			for (Map.Entry<LocalDate, long[]> e : perDay.entrySet()) {
				long[] acc = e.getValue();
				timeline.add(timelineRow(
						e.getKey().toString(), acc[0], acc[1], acc[2], acc[3],
						"distinctSubnetsPeakHour", (int) acc[4], (int) acc[5]));
			}
			notes.add("Days are UTC calendar days; the first and last day can be partial because the window runs from "
					+ win.from() + " to " + win.to() + " (see hoursCovered).");
		}

		long total = 0;
		long active = 0;
		long blocked = 0;
		long marked = 0;
		String peakBucket = null;
		long peakTotal = -1;
		for (var b : buckets) {
			total += b.totalRequests();
			active += b.activeRequests();
			blocked += b.blockedRequests();
			marked += b.markedRequests();
		}
		for (Map<String, Object> row : timeline) {
			long rowTotal = ((Number) row.get("totalRequests")).longValue();
			if (rowTotal > peakTotal) {
				peakTotal = rowTotal;
				peakBucket = String.valueOf(row.get("bucketStartUtc"));
			}
		}
		long distinctSubnetsTotal = subnetRollupRepository.countDistinctSubnets(
				servers, valves, win.from(), win.to(), subnetQuery, asn, clientTypes);

		if (win.hours() > properties.getLowActivityRollupRetentionDays() * 24L) {
			notes.add("Rollups of benign long-tail subnets (at most " + properties.getLowActivityRollupMaxRequests()
					+ " requests per bucket and no blocks) are purged after "
					+ properties.getLowActivityRollupRetentionDays()
					+ " days, so totals for older periods are lower bounds that omit that long tail.");
		}
		if (buckets.isEmpty()) {
			notes.add("No rollup data matched the filters in this window. Check analysisWindow and the applied filters.");
			if (valves != null && !valves.isEmpty() && monitoredValveRepository != null) {
				try {
					boolean hasGlobal = false;
					boolean hasZeroThreshold = false;
					for (MonitoredValve v : monitoredValveRepository.findAll()) {
						boolean serverMatch = servers == null || servers.isEmpty()
								|| servers.stream().anyMatch(s -> s.equalsIgnoreCase(v.serverId()));
						boolean valveMatch = valves.stream().anyMatch(vn -> vn.equalsIgnoreCase(v.valveName()));
						if (serverMatch && valveMatch) {
							if ("GLOBAL".equalsIgnoreCase(v.counterScope())) {
								hasGlobal = true;
							}
							if (v.activeSampleThreshold() <= 0) {
								hasZeroThreshold = true;
							}
						}
					}
					if (hasGlobal) {
						notes.add("Matched valve(s) use counterScope=GLOBAL (single aggregate counter across all clients) and do not emit per-subnet client_subnet_rollups unless requests are blocked or marked; query slot_snapshots via execute_forensic_sql to inspect total valve load.");
					} else if (hasZeroThreshold) {
						notes.add("Matched valve(s) have activeSampleThreshold=0 and only write client_subnet_rollups when requests are blocked or marked; query slot_snapshots via execute_forensic_sql to inspect active traffic load.");
					}
				} catch (Exception ignored) {
				}
			}
		}

		Map<String, Object> filters = new LinkedHashMap<>();
		if (asn != null) {
			filters.put("asn", asn);
		}
		if (subnetQuery != null && !subnetQuery.isBlank()) {
			filters.put("subnetQuery", subnetQuery);
		}
		if (clientTypes != null && !clientTypes.isEmpty()) {
			filters.put("clientTypes", clientTypes);
		}
		if (servers != null && !servers.isEmpty()) {
			filters.put("servers", servers);
		}
		if (valves != null && !valves.isEmpty()) {
			filters.put("valves", valves);
		}

		Map<String, Object> out = new LinkedHashMap<>();
		out.put("summary", String.format(Locale.ROOT,
				"Traffic timeline (%dh, per %s%s): %d requests, %d blocked, %d marked across %d distinct subnets in %d %s buckets.",
				win.hours(), daily ? "day" : "hour",
				filters.isEmpty() ? "" : ", filtered",
				total, blocked, marked, distinctSubnetsTotal, timeline.size(), daily ? "day" : "hour"));
		out.put("analysisWindow", win);
		out.put("interval", daily ? "day" : "hour");
		if (!filters.isEmpty()) {
			out.put("appliedFilters", filters);
		}
		Map<String, Object> totals = new LinkedHashMap<>();
		totals.put("totalRequests", total);
		totals.put("activeRequests", active);
		totals.put("blockedRequests", blocked);
		totals.put("markedRequests", marked);
		totals.put("blockedPercent", percentOf(blocked, total));
		totals.put("distinctSubnets", distinctSubnetsTotal);
		totals.put("countScope", "GROSS_ALL_VALVES_ROLLUPS");
		totals.put("countScopeNote",
				"Sum of client_subnet_rollups across all matched Valves without pipeline deduplication. When multiple Valves cascade on a server, each request is counted once per Valve.");
		out.put("totals", totals);
		if (peakBucket != null) {
			out.put("peakBucketUtc", peakBucket);
		}
		out.put("timeline", timeline);

		String dimension = switch (groupByArg) {
			case "asn" -> "ASN";
			case "subnet" -> "SUBNET";
			case "clienttype" -> "CLIENT_TYPE";
			case "valve" -> "VALVE";
			default -> null;
		};
		if (dimension != null) {
			final long windowTotal = total;
			List<Map<String, Object>> groups = new ArrayList<>();
			for (var g : subnetRollupRepository.findTopGroups(
					dimension, servers, valves, win.from(), win.to(), subnetQuery, asn, clientTypes, groupLimit)) {
				Map<String, Object> row = new LinkedHashMap<>();
				row.put("key", "ASN".equals(dimension) && g.key() != null && g.key().chars().allMatch(Character::isDigit)
						? "AS" + g.key() : g.key());
				if ("ASN".equals(dimension) && g.label() != null && !g.label().isBlank()) {
					row.put("asOrg", g.label());
				}
				row.put("totalRequests", g.totalRequests());
				if ("VALVE".equals(dimension)) {
					row.put("activeRequests", Math.max(0L, g.totalRequests() - g.blockedRequests() - g.markedRequests()));
					row.put("blockedPercent", percentOf(g.blockedRequests(), g.totalRequests()));
				}
				row.put("blockedRequests", g.blockedRequests());
				row.put("markedRequests", g.markedRequests());
				row.put("sharePercent", percentOf(g.totalRequests(), windowTotal));
				row.put("distinctSubnets", g.distinctSubnets());
				groups.add(row);
			}
			out.put("groupBy", groupByArg);
			out.put("topGroupsLimit", groupLimit);
			out.put("topGroups", groups);
			if ("VALVE".equals(dimension)) {
				notes.add("Pipeline note: requests traverse valves in pipelineOrder on each server, so an upstream MARKING/monitoring valve (e.g. SUBNET-MONITORING) counts requests as active BEFORE a downstream BLOCKING valve rejects them. Net pass-through is the difference, not the sum.");
			}
		}
		out.put("notes", notes);
		return out;
	}

	private static Map<String, Object> timelineRow(
			String bucket, long total, long active, long blocked, long marked,
			String subnetsKey, int subnets, Integer hoursCovered) {
		Map<String, Object> row = new LinkedHashMap<>();
		row.put("bucketStartUtc", bucket);
		row.put("totalRequests", total);
		row.put("activeRequests", active);
		row.put("blockedRequests", blocked);
		row.put("markedRequests", marked);
		row.put("blockedPercent", percentOf(blocked, total));
		row.put(subnetsKey, subnets);
		if (hoursCovered != null) {
			row.put("hoursCovered", hoursCovered);
		}
		return row;
	}

	private static double percentOf(long part, long whole) {
		return whole > 0 ? Math.round((part * 1000.0) / whole) / 10.0 : 0.0;
	}

	private Object executeQuerySubnetProfiles(Map<String, Object> args) {
		if (subnetProfileService == null) {
			throw new IllegalStateException("SubnetProfileService is not available.");
		}
		String pattern = asStringOrDefault(args.get("pattern"), "ALL");
		Long minReq = asLong(args.get("minRequests24h"));
		String subnetQuery = asString(args.get("subnetQuery"));
		Long asn = asLong(args.get("asn"));
		String asOrg = asString(args.get("asOrg"));
		List<String> clientTypes = asEnumStringList(args.get("clientTypes"), CLIENT_TYPES, "clientTypes");
		String sortBy = asStringOrDefault(args.get("sortBy"), "SURGE");
		int limit = boundedInt(args.get("limit"), 50, 1, 200);
		int offset = boundedInt(args.get("offset"), 0, 0, 100_000);

		List<SubnetProfile> profiles = subnetProfileService.findProfilesFiltered(
				pattern, minReq, subnetQuery, asn, asOrg, clientTypes, sortBy, limit, offset);
		long total = subnetProfileService.countProfilesFiltered(
				pattern, minReq, subnetQuery, asn, asOrg, clientTypes);
		boolean hasMore = (long) offset + profiles.size() < total;

		Map<String, Object> out = new LinkedHashMap<>();
		out.put("freshness", subnetProfileService.getProfileFreshness());
		out.put("stats", subnetProfileService.getProfileStats());
		out.put("totalMatchingProfiles", total);
		out.put("returnedCount", profiles.size());
		out.put("limit", limit);
		out.put("offset", offset);
		out.put("hasMore", hasMore);
		out.put("nextOffset", hasMore ? offset + profiles.size() : null);
		out.put("profiles", profiles);
		return out;
	}

	private Object executeQueryServerResources(Map<String, Object> args) {
		if (serverResourceService == null) {
			throw new IllegalStateException("ServerResourceService is not available.");
		}
		String detail = resolveDetailMode(args);
		boolean full = "full".equals(detail);
		ResolvedWindow win = resolveWindow(args, 24);
		List<String> servers = resolveServersArg(args);
		List<String> valves = asStringList(args.get("valves"));
		org.henbru.antidos.collector.model.ServerResourceCorrelationDto dto =
				serverResourceService.getCorrelation(win.hours(), win.from(), win.to(), servers, valves, null);

		String topServerNote = "";
		if (dto.perServerSummary() != null && !dto.perServerSummary().isEmpty()) {
			ServerResourceNodeSummary top = dto.perServerSummary().getFirst();
			topServerNote = String.format(
					Locale.ROOT,
					" | Top stressed server: %s (threads peak %s/%s [%s%%], CPU peak %s%%, GC peak %s%% at %s)",
					top.serverId(),
					top.maxBusyThreads() != null ? top.maxBusyThreads() : "N/A",
					top.maxThreads() != null ? top.maxThreads() : "N/A",
					top.maxBusyThreadsPct() != null ? top.maxBusyThreadsPct() : "N/A",
					top.maxProcessCpuPct() != null ? top.maxProcessCpuPct() : "N/A",
					top.peakGcOverheadPct() != null ? top.peakGcOverheadPct() : "N/A",
					top.peakBucketStart() != null ? top.peakBucketStart() : "N/A"
			);
		}

		String summary = String.format(
				Locale.ROOT,
				"Server resource correlation (%dh, %dm buckets): %d samples | Requests: %d (blocked: %d, marked: %d) | CPU avg/peak: %s%% / %s%% | Heap floor/peak: %s%% / %s%% | Busy threads avg/peak: %s%% / %s%% | GC overhead avg/peak: %s%% / %s%%%s.",
				dto.hours(),
				dto.bucketMinutes(),
				dto.totalSamples(),
				dto.totalRequests(),
				dto.totalBlocked(),
				dto.totalMarked(),
				dto.avgProcessCpuPct() != null ? dto.avgProcessCpuPct() : "N/A",
				dto.peakProcessCpuPct() != null ? dto.peakProcessCpuPct() : "N/A",
				dto.minHeapFloorPct() != null ? dto.minHeapFloorPct() : "N/A",
				dto.maxHeapPeakPct() != null ? dto.maxHeapPeakPct() : "N/A",
				dto.avgBusyThreadsPct() != null ? dto.avgBusyThreadsPct() : "N/A",
				dto.peakBusyThreadsPct() != null ? dto.peakBusyThreadsPct() : "N/A",
				dto.avgGcOverheadPct() != null ? dto.avgGcOverheadPct() : "N/A",
				dto.peakGcOverheadPct() != null ? dto.peakGcOverheadPct() : "N/A",
				topServerNote
		);

		List<ResourceCorrelationPoint> pts = dto.points() != null ? dto.points() : List.of();
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("summary", summary);
		out.put("detailMode", detail);
		out.put("analysisWindow", win);
		if (dto.hasResourceTelemetry()) {
			out.put("heapInterpretationNote",
					"JVM heap naturally cycles up to 85-99% (maxHeapUsedPct) before garbage collection; check minHeapFloorPct and heapFloorDriftPct (post-GC baseline) rather than maxHeapUsedPct to assess memory leaks.");
		}
		if (dto.perServerSummary() != null && dto.perServerSummary().size() > 1) {
			out.put("aggregationNote",
					"Fleet-level peakBusyThreads/maxThreads sum thread pools across active nodes in the bucket; inspect perServerSummary and each bucket's peakServerId (peakServerBusyThreads/peakServerMaxThreads) for exact single-node saturation.");
		}
		if (dto.bucketMinutes() < 60 && dto.hasTrafficTelemetry()) {
			out.put("trafficBucketGranularityNote",
					"Traffic counts come primarily from sub-hourly slot_snapshots aligned to " + dto.bucketMinutes()
							+ "-minute buckets (deduplicated per server across cascaded Valves). Only older buckets lacking "
							+ "slot_snapshots coverage are backfilled from 60-minute buckets in client_subnet_rollups (:00:00Z).");
		}
		int maxChars = McpRequestContext.getMaxResponseChars();
		if (full || pts.size() <= 24) {
			Map<String, Object> fullCorr = fullCorrelationMap(dto, pts);
			out.put("correlation", fullCorr);
			if (full && maxChars > 0 && estimateJsonLength(out) > maxChars) {
				out.put("correlation", compactResourceCorrelation(
						dto,
						pts,
						"detail='full' exceeded maxResponseChars=" + maxChars
								+ "; compacted into perServerSummary, dailySummary, and topPeakBuckets. Filter by servers=['<serverId>'] or narrow hours for every bucket."));
			}
		} else {
			out.put("correlation", compactResourceCorrelation(dto, pts, null));
		}
		return out;
	}

	private static int estimateJsonLength(Object obj) {
		try {
			return JSON_PARSER.writeValueAsString(obj).length();
		} catch (Exception e) {
			return Integer.MAX_VALUE;
		}
	}

	private void putCorrelationHeader(
			Map<String, Object> target,
			org.henbru.antidos.collector.model.ServerResourceCorrelationDto dto) {
		target.put("windowFrom", dto.windowFrom());
		target.put("windowTo", dto.windowTo());
		target.put("hours", dto.hours());
		target.put("bucketMinutes", dto.bucketMinutes());
		target.put("totalSamples", dto.totalSamples());
		target.put("totalRequests", dto.totalRequests());
		target.put("totalBlocked", dto.totalBlocked());
		target.put("totalMarked", dto.totalMarked());
		target.put("countScope", "DEDUPLICATED_SLOT_AND_ROLLUP_BACKFILL");
		target.put("countScopeNote",
				"Per-server deduplicated across cascaded Valves (max regular Valve + pure-mitigation Valves) using slot_snapshots with hourly client_subnet_rollups backfill for uncovered buckets.");
		putIfNotNull(target, "avgProcessCpuPct", dto.avgProcessCpuPct());
		putIfNotNull(target, "peakProcessCpuPct", dto.peakProcessCpuPct());
		putIfNotNull(target, "minHeapFloorPct", dto.minHeapFloorPct());
		putIfNotNull(target, "avgHeapUsedPct", dto.avgHeapUsedPct());
		putIfNotNull(target, "maxHeapPeakPct", dto.maxHeapPeakPct());
		putIfNotNull(target, "heapFloorDriftPct", dto.heapFloorDriftPct());
		putIfNotNull(target, "avgBusyThreadsPct", dto.avgBusyThreadsPct());
		putIfNotNull(target, "peakBusyThreadsPct", dto.peakBusyThreadsPct());
		putIfNotNull(target, "peakBusyThreads", dto.peakBusyThreads());
		putIfNotNull(target, "maxThreads", dto.maxThreads());
		target.put("totalGcTimeMs", dto.totalGcTimeMs());
		target.put("totalGcCount", dto.totalGcCount());
		putIfNotNull(target, "avgGcOverheadPct", dto.avgGcOverheadPct());
		putIfNotNull(target, "peakGcOverheadPct", dto.peakGcOverheadPct());
		putIfNotNull(target, "avgResponseTimeMs", dto.avgResponseTimeMs());
		putIfNotNull(target, "peakResponseTimeMs", dto.peakResponseTimeMs());
		target.put("hasResourceTelemetry", dto.hasResourceTelemetry());
		target.put("hasTrafficTelemetry", dto.hasTrafficTelemetry());
		if (dto.perServerSummary() != null && !dto.perServerSummary().isEmpty()) {
			target.put("perServerSummary", formatPerServerSummary(dto.perServerSummary()));
		}
	}

	private Object formatPerServerSummary(List<ServerResourceNodeSummary> summary) {
		if (knowledgeProvider.getConfiguredServerGroups().isEmpty()) {
			return summary;
		}
		List<Map<String, Object>> out = new ArrayList<>(summary.size());
		for (ServerResourceNodeSummary s : summary) {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("serverId", s.serverId());
			String group = knowledgeProvider.resolveConfiguredServerGroup(s.serverId());
			if (group != null) {
				m.put("group", group);
			}
			m.put("sampleCount", s.sampleCount());
			putIfNotNull(m, "avgProcessCpuPct", s.avgProcessCpuPct());
			putIfNotNull(m, "maxProcessCpuPct", s.maxProcessCpuPct());
			putIfNotNull(m, "minHeapFloorPct", s.minHeapFloorPct());
			putIfNotNull(m, "maxHeapUsedPct", s.maxHeapUsedPct());
			putIfNotNull(m, "maxBusyThreads", s.maxBusyThreads());
			putIfNotNull(m, "maxThreads", s.maxThreads());
			putIfNotNull(m, "maxBusyThreadsPct", s.maxBusyThreadsPct());
			putIfNotNull(m, "peakGcOverheadPct", s.peakGcOverheadPct());
			putIfNotNull(m, "maxResponseTimeMs", s.maxResponseTimeMs());
			putIfNotNull(m, "maxSystemLoadAvg", s.maxSystemLoadAvg());
			putIfNotNull(m, "peakBucketStart", s.peakBucketStart());
			out.add(m);
		}
		return out;
	}

	private List<String> resolveServersArg(Map<String, Object> args) {
		return knowledgeProvider.resolveServerAndGroupFilter(
				asStringList(args.get("servers")),
				asStringList(args.get("groups")));
	}

	private Map<String, Object> fullCorrelationMap(
			org.henbru.antidos.collector.model.ServerResourceCorrelationDto dto,
			List<ResourceCorrelationPoint> pts) {
		Map<String, Object> m = new LinkedHashMap<>();
		putCorrelationHeader(m, dto);
		m.put("points", pts.stream().map(CollectorForensicTools::toNonNullPointMap).toList());
		return m;
	}

	private static Map<String, Object> toNonNullPointMap(ResourceCorrelationPoint p) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("bucketStart", p.bucketStart());
		m.put("totalRequests", p.totalRequests());
		m.put("allowedRequests", p.allowedRequests());
		m.put("blockedRequests", p.blockedRequests());
		if (p.markedRequests() > 0) {
			m.put("markedRequests", p.markedRequests());
		}
		m.put("sampleCount", p.sampleCount());
		putIfNotNull(m, "avgProcessCpuPct", p.avgProcessCpuPct());
		putIfNotNull(m, "maxProcessCpuPct", p.maxProcessCpuPct());
		putIfNotNull(m, "avgSystemCpuPct", p.avgSystemCpuPct());
		putIfNotNull(m, "maxSystemLoadAvg", p.maxSystemLoadAvg());
		putIfNotNull(m, "minHeapUsedPct", p.minHeapUsedPct());
		putIfNotNull(m, "avgHeapUsedPct", p.avgHeapUsedPct());
		putIfNotNull(m, "maxHeapUsedPct", p.maxHeapUsedPct());
		putIfNotNull(m, "avgBusyThreads", p.avgBusyThreads());
		putIfNotNull(m, "maxBusyThreads", p.maxBusyThreads());
		putIfNotNull(m, "maxThreads", p.maxThreads());
		putIfNotNull(m, "avgBusyThreadsPct", p.avgBusyThreadsPct());
		putIfNotNull(m, "maxBusyThreadsPct", p.maxBusyThreadsPct());
		putIfNotNull(m, "gcOverheadPct", p.gcOverheadPct());
		if (p.gcTimeDeltaMs() > 0) {
			m.put("gcTimeDeltaMs", p.gcTimeDeltaMs());
		}
		if (p.gcCountDelta() > 0) {
			m.put("gcCountDelta", p.gcCountDelta());
		}
		putIfNotNull(m, "avgResponseTimeMs", p.avgResponseTimeMs());
		putIfNotNull(m, "maxResponseTimeMs", p.maxResponseTimeMs());
		putIfNotNull(m, "peakServerId", p.peakServerId());
		putIfNotNull(m, "peakServerBusyThreads", p.peakServerBusyThreads());
		putIfNotNull(m, "peakServerMaxThreads", p.peakServerMaxThreads());
		return m;
	}

	private static void putIfNotNull(Map<String, Object> m, String key, Object val) {
		if (val != null) {
			m.put(key, val);
		}
	}

	private Map<String, Object> compactResourceCorrelation(
			org.henbru.antidos.collector.model.ServerResourceCorrelationDto dto,
			List<ResourceCorrelationPoint> pts,
			String customNote) {
		Map<LocalDate, List<ResourceCorrelationPoint>> byDay = new TreeMap<>();
		for (ResourceCorrelationPoint p : pts) {
			LocalDate day = p.bucketStart().atZone(ZoneOffset.UTC).toLocalDate();
			byDay.computeIfAbsent(day, d -> new ArrayList<>()).add(p);
		}

		List<Map<String, Object>> zeroSampleDays = new ArrayList<>();
		List<Map<String, Object>> telemetryDays = new ArrayList<>();
		long zeroSampleTotalReqs = 0L;
		long zeroSampleBlocked = 0L;
		String zeroFromDate = null;
		String zeroToDate = null;

		for (Map.Entry<LocalDate, List<ResourceCorrelationPoint>> entry : byDay.entrySet()) {
			List<ResourceCorrelationPoint> dayPts = entry.getValue();
			long reqs = 0L;
			long blk = 0L;
			long daySamples = 0L;
			double cpuSum = 0.0;
			int cpuN = 0;
			Double maxCpu = null;
			Double minHeapFloor = null;
			Double maxHeap = null;
			Integer maxBusyThreads = null;
			Integer maxThreads = null;
			Double maxBusyPct = null;
			Double peakGcPct = null;
			Long maxRespMs = null;
			Double maxLoad = null;

			for (ResourceCorrelationPoint p : dayPts) {
				reqs += p.totalRequests();
				blk += p.blockedRequests();
				daySamples += p.sampleCount();
				if (p.avgProcessCpuPct() != null) {
					int w = Math.max(1, p.sampleCount());
					cpuSum += p.avgProcessCpuPct() * w;
					cpuN += w;
				}
				maxCpu = maxDoubleVal(maxCpu, p.maxProcessCpuPct());
				minHeapFloor = minDoubleVal(minHeapFloor, p.minHeapUsedPct());
				maxHeap = maxDoubleVal(maxHeap, p.maxHeapUsedPct());
				maxBusyThreads = maxIntVal(maxBusyThreads, p.maxBusyThreads());
				maxThreads = maxIntVal(maxThreads, p.maxThreads());
				maxBusyPct = maxDoubleVal(maxBusyPct, p.maxBusyThreadsPct());
				peakGcPct = maxDoubleVal(peakGcPct, p.gcOverheadPct());
				maxRespMs = maxLongVal(maxRespMs, p.maxResponseTimeMs());
				maxLoad = maxDoubleVal(maxLoad, p.maxSystemLoadAvg());
			}

			String dateStr = entry.getKey().toString();
			Map<String, Object> dayRow = new LinkedHashMap<>();
			dayRow.put("dateUtc", dateStr);
			dayRow.put("buckets", dayPts.size());
			dayRow.put("samples", daySamples);
			dayRow.put("totalRequests", reqs);
			dayRow.put("blockedRequests", blk);
			if (daySamples == 0) {
				if (zeroFromDate == null) {
					zeroFromDate = dateStr;
				}
				zeroToDate = dateStr;
				zeroSampleTotalReqs += reqs;
				zeroSampleBlocked += blk;
				zeroSampleDays.add(dayRow);
			} else {
				if (cpuN > 0) {
					dayRow.put("avgProcessCpuPct", round1(cpuSum / cpuN));
				}
				putIfNotNull(dayRow, "maxProcessCpuPct", maxCpu);
				putIfNotNull(dayRow, "minHeapFloorPct", minHeapFloor);
				putIfNotNull(dayRow, "maxHeapUsedPct", maxHeap);
				putIfNotNull(dayRow, "maxBusyThreads", maxBusyThreads);
				putIfNotNull(dayRow, "maxThreads", maxThreads);
				putIfNotNull(dayRow, "maxBusyThreadsPct", maxBusyPct);
				putIfNotNull(dayRow, "peakGcOverheadPct", peakGcPct);
				putIfNotNull(dayRow, "maxResponseTimeMs", maxRespMs);
				putIfNotNull(dayRow, "maxSystemLoadAvg", maxLoad);
				telemetryDays.add(dayRow);
			}
		}

		boolean collapsePreTelemetry = zeroSampleDays.size() > 3 && !telemetryDays.isEmpty();
		List<Map<String, Object>> dailySummary;
		if (collapsePreTelemetry) {
			dailySummary = telemetryDays;
		} else {
			dailySummary = new ArrayList<>(zeroSampleDays.size() + telemetryDays.size());
			dailySummary.addAll(zeroSampleDays);
			dailySummary.addAll(telemetryDays);
			dailySummary.sort(Comparator.comparing(m -> String.valueOf(m.get("dateUtc"))));
		}

		List<Map<String, Object>> topPeakBuckets = pts.stream()
				.filter(p -> p.sampleCount() > 0)
				.sorted(Comparator.comparingDouble(CollectorForensicTools::resourceStressScore).reversed())
				.limit(12)
				.sorted(Comparator.comparing(ResourceCorrelationPoint::bucketStart))
				.map(CollectorForensicTools::toNonNullPointMap)
				.toList();

		Map<String, Object> compact = new LinkedHashMap<>();
		putCorrelationHeader(compact, dto);
		compact.put("totalBuckets", pts.size());
		if (collapsePreTelemetry) {
			Map<String, Object> preSummary = new LinkedHashMap<>();
			preSummary.put("daysCount", zeroSampleDays.size());
			preSummary.put("fromDateUtc", zeroFromDate);
			preSummary.put("toDateUtc", zeroToDate);
			preSummary.put("totalRequests", zeroSampleTotalReqs);
			preSummary.put("blockedRequests", zeroSampleBlocked);
			preSummary.put("note", "No JVM/Tomcat resource telemetry was recorded on these days; omitted from dailySummary to save space.");
			compact.put("preTelemetryTrafficSummary", preSummary);
		}
		compact.put("dailySummary", dailySummary);
		compact.put("topPeakBuckets", topPeakBuckets);
		compact.put("note", customNote != null ? customNote : ("Compacted " + pts.size() + " buckets into dailySummary ("
				+ dailySummary.size() + " days) and topPeakBuckets (top " + topPeakBuckets.size()
				+ " stress buckets). Pass detail='full' or narrow hours <= 24 with date/referenceTime for every bucket."));
		return compact;
	}

	private static double resourceStressScore(ResourceCorrelationPoint p) {
		double threads = p.maxBusyThreadsPct() != null ? p.maxBusyThreadsPct() * 2.0 : 0.0;
		double gc = p.gcOverheadPct() != null ? p.gcOverheadPct() * 3.0 : 0.0;
		double cpu = p.maxProcessCpuPct() != null ? p.maxProcessCpuPct() * 0.5 : 0.0;
		double latency = p.maxResponseTimeMs() != null ? Math.min(100.0, p.maxResponseTimeMs() / 100.0) : 0.0;
		return threads + gc + cpu + latency;
	}

	private static Double minDoubleVal(Double a, Double b) {
		if (a == null) return b;
		if (b == null) return a;
		return Math.min(a, b);
	}

	private static Double maxDoubleVal(Double a, Double b) {
		if (a == null) return b;
		if (b == null) return a;
		return Math.max(a, b);
	}

	private static Integer maxIntVal(Integer a, Integer b) {
		if (a == null) return b;
		if (b == null) return a;
		return Math.max(a, b);
	}

	private static Long maxLongVal(Long a, Long b) {
		if (a == null) return b;
		if (b == null) return a;
		return Math.max(a, b);
	}

	private Object executeAnalyzeEndpoints(Map<String, Object> args) {
		if (endpointAnalyticsService == null) {
			throw new IllegalStateException("EndpointAnalyticsService is not available.");
		}
		ResolvedWindow win = resolveWindow(args, 24);
		List<String> servers = resolveServersArg(args);
		List<String> valves = asStringList(args.get("valves"));
		List<String> clientTypes = asEnumStringList(args.get("clientTypes"), CLIENT_TYPES, "clientTypes");
		String drilldownPath = asString(args.get("endpointDrilldown"));
		boolean hasClientTypeFilter = clientTypes != null && !clientTypes.isEmpty();
		Instant earliestEvent = hasClientTypeFilter
				? knowledgeProvider.resolveDatasetHorizon().earliestEventSlotTime()
				: null;
		boolean windowPrecedesEvents = hasClientTypeFilter
				&& (earliestEvent == null || win.from().isBefore(earliestEvent.minus(5, ChronoUnit.MINUTES)));

		if (drilldownPath != null && !drilldownPath.isBlank()) {
			String method = asStringOrDefault(args.get("method"), "GET");
			EndpointAnalyticsService.EndpointDrilldownDto drilldown =
					endpointAnalyticsService.getEndpointDrilldown(
							drilldownPath, method, win.hours(), win.to(), servers, valves, clientTypes);
			Map<String, Object> out = new LinkedHashMap<>();
			out.put("summary", "Endpoint drilldown (" + win.hours() + "h) for " + method + " " + drilldownPath + ".");
			out.put("analysisWindow", win);
			if (hasClientTypeFilter) {
				out.put("appliedClientTypes", clientTypes);
			}
			if (windowPrecedesEvents) {
				out.put("clientEventsHorizonNote", buildClientEventsHorizonNote(earliestEvent));
			} else if (drilldown.topSubnets().isEmpty() && drilldown.totalRequests() > 0) {
				out.put("note", "Aggregate totals and hourlyTimeline were loaded from endpoint_rollups because raw per-client samples in client_events no longer cover this historical window. Use compare_traffic_windows or summarize_traffic_timeline to inspect active subnets in this period.");
			}
			out.put("drilldown", drilldown);
			return out;
		}

		boolean effExcludeAutomated = asBoolean(args.get("excludeAutomated"), false);
		boolean effExcludeInternal = args.get("excludeInternal") != null
				? asBoolean(args.get("excludeInternal"), false)
				: properties.getEndpointAnalytics().isDefaultExcludeInternal();
		String status = asStringOrDefault(args.get("status"), "ALL");
		int limit = boundedInt(args.get("limit"), 30, 1, 100);

		EndpointAnalyticsService.EndpointAnalyticsDashboard dashboard =
				endpointAnalyticsService.getEndpointAnalytics(
						win.hours(), win.to(), servers, valves, clientTypes, effExcludeInternal, effExcludeAutomated, status, limit);

		int endpointCount = dashboard.endpoints() != null ? dashboard.endpoints().size() : 0;
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("summary", String.format(
				"Endpoint hotspots (%dh, status=%s): %d endpoints returned.",
				win.hours(), status, endpointCount));
		out.put("analysisWindow", win);
		if (hasClientTypeFilter) {
			out.put("appliedClientTypes", clientTypes);
		}
		if (windowPrecedesEvents) {
			out.put("clientEventsHorizonNote", buildClientEventsHorizonNote(earliestEvent));
		}
		if (effExcludeAutomated && dashboard.excludedAutomatedEndpoints() > 0) {
			out.put("note", "Note: excludeAutomated=true hid " + dashboard.excludedAutomatedEndpoints()
					+ " automated/>=90%-internal endpoints (" + dashboard.excludedAutomatedRequests()
					+ " requests). Pass excludeAutomated=false to inspect internal feed or sync hotspots.");
		}
		out.put("dashboard", dashboard);
		return out;
	}

	private static String buildClientEventsHorizonNote(Instant earliestEvent) {
		if (earliestEvent == null) {
			return "clientTypes filters sampled client_events directly, and no raw client_events rows are retained in this dataset.";
		}
		return "clientTypes filters sampled client_events directly; retained client_events start at " + earliestEvent
				+ " (ACTIVE events have shorter retention than BLOCKED/MARKED events).";
	}

	private Object executeAnalyzeUserAgents(Map<String, Object> args) {
		if (analyticsService == null) {
			throw new IllegalStateException("AnalyticsService is not available.");
		}
		String detail = resolveDetailMode(args);
		boolean full = "full".equals(detail);
		ResolvedWindow win = resolveWindow(args, 24);
		List<String> servers = resolveServersArg(args);
		List<String> valves = asStringList(args.get("valves"));
		List<String> clientTypes = asEnumStringList(args.get("clientTypes"), CLIENT_TYPES, "clientTypes");
		boolean hasClientTypeFilter = clientTypes != null && !clientTypes.isEmpty();
		boolean suspiciousOnly = asBoolean(args.get("suspiciousOnly"), false);
		int limit = boundedInt(args.get("limit"), 30, 1, 100);

		UserAgentAnalyticsDto dto = analyticsService.getUserAgentAnalytics(
				win.hours(), win.from(), win.to(), servers, valves, clientTypes);
		List<UserAgentItemSummary> filteredItems = dto.userAgents() == null ? List.of() : dto.userAgents().stream()
				.filter(item -> !suspiciousOnly || item.isSuspicious())
				.limit(limit)
				.toList();
		long suspiciousCount = filteredItems.stream().filter(UserAgentItemSummary::isSuspicious).count();

		DatasetHorizon horizon = knowledgeProvider.resolveDatasetHorizon();
		Instant earliestEvent = horizon.earliestEventSlotTime();
		boolean windowPrecedesRawRetention = earliestEvent == null
				|| win.from().isBefore(earliestEvent.minus(5, ChronoUnit.MINUTES));

		List<Map<String, Object>> historicalRollups = List.of();
		long[] nonSuspHistoricalSummary = null;
		if (!hasClientTypeFilter && dto.totalSampledRequests() == 0 && windowPrecedesRawRetention) {
			historicalRollups = queryHistoricalUserAgentRollups(win.from(), win.to(), suspiciousOnly, limit);
			if (suspiciousOnly) {
				nonSuspHistoricalSummary = queryHistoricalNonSuspiciousUaSummary(win.from(), win.to());
			}
		}

		Map<String, Object> browserRef = knowledgeProvider.buildCompactBrowserReference();

		Map<String, Object> out = new LinkedHashMap<>();
		if (!historicalRollups.isEmpty() || (suspiciousOnly && nonSuspHistoricalSummary != null && nonSuspHistoricalSummary[1] > 0)) {
			long rollupReqTotal = 0L;
			for (Map<String, Object> row : historicalRollups) {
				Object reqObj = row.get("totalRequests");
				if (reqObj instanceof Number n) {
					rollupReqTotal += n.longValue();
				}
			}
			String scopeNote = (servers != null || valves != null)
					? " Note: user_agent_hourly_rollups stores fleet-wide aggregates, so servers/valves filters do not narrow this fallback."
					: "";
			String msg = "Historical Rollup Fallback: Raw per-client samples in client_events start at "
					+ (earliestEvent != null ? earliestEvent : "N/A")
					+ ", so fleet-wide hourly User-Agent rollups from user_agent_hourly_rollups were returned instead."
					+ scopeNote;
			if (suspiciousOnly && nonSuspHistoricalSummary != null && nonSuspHistoricalSummary[1] > 0) {
				out.put("excludedNonSuspiciousSummary", Map.of(
						"distinctUserAgents", nonSuspHistoricalSummary[0],
						"totalRequests", nonSuspHistoricalSummary[1],
						"blockedRequests", nonSuspHistoricalSummary[2]
				));
				if (historicalRollups.isEmpty()) {
					msg += " Traffic in this window came from non-suspicious/internal User-Agents ("
							+ nonSuspHistoricalSummary[1] + " requests, " + nonSuspHistoricalSummary[2]
							+ " blocked); pass suspiciousOnly=false to inspect them.";
				} else {
					msg += " suspiciousOnly=true additionally hid non-suspicious/internal User-Agents ("
							+ nonSuspHistoricalSummary[1] + " requests, " + nonSuspHistoricalSummary[2]
							+ " blocked); pass suspiciousOnly=false to inspect them.";
				}
			}
			out.put("summary", String.format(Locale.ROOT,
					"User-Agent historical rollups (%dh): %d distinct UAs (%d requests across returned items).",
					win.hours(), historicalRollups.size(), rollupReqTotal));
			out.put("detailMode", detail);
			out.put("dataSource", "user_agent_hourly_rollups");
			out.put("analysisWindow", win);
			if (browserRef != null) {
				out.put("browserReleaseReference", browserRef);
			}
			out.put("totalSampledRequests", 0L);
			out.put("totalSampledEvents", 0);
			out.put("distinctUserAgents", historicalRollups.size());
			out.put("hasLowSamplingConfidence", true);
			out.put("confidenceMessage", msg);
			out.put("indicatorStats", dto.indicatorStats());
			out.put("families", dto.families());
			out.put("returnedItemsCount", historicalRollups.size());
			out.put("historicalFleetRollups", historicalRollups);
			out.put("userAgents", List.of());
			return out;
		}

		String confidenceMessage = dto.confidenceMessage();
		if (hasClientTypeFilter && windowPrecedesRawRetention) {
			String ctNote = buildClientEventsHorizonNote(earliestEvent);
			confidenceMessage = (confidenceMessage == null || confidenceMessage.isBlank())
					? ctNote
					: confidenceMessage + " " + ctNote;
		} else if (dto.totalSampledRequests() == 0 && earliestEvent != null && win.to().isBefore(earliestEvent)) {
			confidenceMessage = "Outside Raw Event Retention: Requested window (" + win.from() + " .. " + win.to()
					+ ") precedes the earliest retained client_events record (" + earliestEvent
					+ "), and no matching user_agent_hourly_rollups rows were found.";
		} else if (suspiciousOnly && dto.userAgents() != null) {
			int excludedUas = 0;
			long excludedReqs = 0L;
			long excludedBlockedEvents = 0L;
			for (UserAgentItemSummary item : dto.userAgents()) {
				if (!item.isSuspicious()) {
					excludedUas++;
					excludedReqs += item.totalRequests();
					excludedBlockedEvents += item.blockedCount();
				}
			}
			if (excludedUas > 0) {
				out.put("excludedNonSuspiciousSummary", Map.of(
						"distinctUserAgents", excludedUas,
						"totalRequests", excludedReqs,
						"blockedEvents", excludedBlockedEvents
				));
				if (excludedBlockedEvents > 0) {
					String extra = "suspiciousOnly=true hid non-suspicious/internal User-Agents ("
							+ excludedBlockedEvents + " blocked events, " + excludedReqs
							+ " requests); pass suspiciousOnly=false to inspect internal or whitelisted clients.";
					confidenceMessage = (confidenceMessage == null || confidenceMessage.isBlank())
							? extra
							: confidenceMessage + " " + extra;
				}
			}
		}

		out.put("summary", String.format(
				"User-Agent forensics (%dh): %d distinct UAs across %d sampled requests (%d suspicious in returned %d items).",
				win.hours(), dto.distinctUserAgents(), dto.totalSampledRequests(), suspiciousCount, filteredItems.size()));
		out.put("detailMode", detail);
		out.put("analysisWindow", win);
		if (hasClientTypeFilter) {
			out.put("appliedClientTypes", clientTypes);
		}
		if (browserRef != null) {
			out.put("browserReleaseReference", browserRef);
		}
		out.put("totalSampledRequests", dto.totalSampledRequests());
		out.put("totalSampledEvents", dto.totalSampledEvents());
		out.put("distinctUserAgents", dto.distinctUserAgents());
		out.put("hasLowSamplingConfidence", dto.hasLowSamplingConfidence());
		out.put("confidenceMessage", confidenceMessage);
		out.put("indicatorStats", dto.indicatorStats());
		out.put("families", dto.families());
		out.put("returnedItemsCount", filteredItems.size());
		if (!full && !filteredItems.isEmpty()) {
			out.put("summaryNote",
					"Summary mode omits zero/default flags and caps topOrigins to 3 per User-Agent; pass detail='full' for all raw heuristic fields.");
			out.put("userAgents", filteredItems.stream().map(CollectorForensicTools::compactUserAgentSummary).toList());
		} else {
			out.put("userAgents", filteredItems);
		}
		return out;
	}

	private static Map<String, Object> formatHeartbeatForMcp(EndpointHeartbeat h, String group) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("serverId", h.serverId());
		if (group != null) {
			m.put("group", group);
		}
		m.put("url", h.url());
		m.put("online", h.online());
		m.put("lastPollAt", h.lastPollAt());
		m.put("lastSuccessAt", h.lastSuccessAt());
		if (h.lastError() != null) {
			m.put("lastError", h.lastError());
		}
		m.put("responseTimeMs", h.responseTimeMs());
		m.put("valvesCount", h.valvesCount());
		m.put("processCpuLoad", h.processCpuLoad());
		m.put("systemCpuLoad", h.systemCpuLoad());
		m.put("systemLoadAverage", h.systemLoadAverage());
		m.put("heapUsedBytes", h.heapUsedBytes());
		m.put("heapMaxBytes", h.heapMaxBytes());
		m.put("heapUsedPercent", h.heapUsedPercent());
		m.put("gcCollectionTimeMs", h.gcCollectionTimeMs());
		if (h.gcCollectionTimeMs() != null) {
			m.put("cumulativeGcSecondsSinceJvmStart", round1(h.gcCollectionTimeMs() / 1000.0));
		}
		m.put("tomcatBusyThreads", h.tomcatBusyThreads());
		m.put("tomcatMaxThreads", h.tomcatMaxThreads());
		return m;
	}

	private static Map<String, Object> compactUserAgentSummary(UserAgentItemSummary u) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("userAgent", u.userAgent());
		m.put("family", u.family());
		if (u.autoVerdict() != null) {
			m.put("autoVerdict", u.autoVerdict());
		}
		m.put("isSuspicious", u.isSuspicious());
		if (u.manualOverride() != null && u.manualOverride() != UserAgentManualOverride.AUTO) {
			m.put("manualOverride", u.manualOverride());
		}
		m.put("totalRequests", u.totalRequests());
		m.put("eventCount", u.eventCount());
		m.put("blockedCount", u.blockedCount());
		if (u.markedCount() > 0) {
			m.put("markedCount", u.markedCount());
		}
		m.put("activeCount", u.activeCount());
		m.put("authenticatedCount", u.authenticatedCount());
		m.put("blockMarkRatioPercent", u.blockMarkRatioPercent());
		m.put("distinctSubnets", u.distinctSubnets());
		m.put("distinctAsns", u.distinctAsns());
		if (u.datacenterRatioPercent() > 0.0) {
			m.put("datacenterRatioPercent", u.datacenterRatioPercent());
		}
		if (u.internalRatioPercent() > 0.0) {
			m.put("internalRatioPercent", u.internalRatioPercent());
		}
		if (u.uaMismatchRatioPercent() > 0.0) {
			m.put("uaMismatchRatioPercent", u.uaMismatchRatioPercent());
		}
		if (u.suspicionReason() != null && !u.suspicionReason().isBlank()) {
			m.put("suspicionReason", u.suspicionReason());
		}
		if (u.versionAssessment() != null && u.versionAssessment() != BrowserVersionLagAssessment.UNTRACKED) {
			m.put("versionAssessment", u.versionAssessment());
		}
		if (u.parsedMajorVersion() != null) {
			m.put("parsedMajorVersion", u.parsedMajorVersion());
		}
		if (u.versionLagMajors() != null && u.versionLagMajors() != 0) {
			m.put("versionLagMajors", u.versionLagMajors());
		}
		if (u.mitigationMatchDetails() != null && !u.mitigationMatchDetails().isBlank()) {
			m.put("mitigationMatchDetails", u.mitigationMatchDetails());
		}
		if (u.operatorNote() != null && !u.operatorNote().isBlank()) {
			m.put("operatorNote", u.operatorNote());
		}
		if (u.topOrigins() != null && !u.topOrigins().isEmpty()) {
			m.put("topOrigins", capList(u.topOrigins(), 3));
		}
		return m;
	}

	private List<Map<String, Object>> queryHistoricalUserAgentRollups(
			Instant from, Instant to, boolean suspiciousOnly, int limit) {
		StringBuilder sql = new StringBuilder("""
				SELECT
				    d.raw_user_agent,
				    d.browser_family,
				    d.auto_verdict,
				    d.auto_pillar,
				    d.manual_override,
				    COALESCE(SUM(r.total_requests), 0) AS total_requests,
				    COALESCE(SUM(r.blocked_requests), 0) AS blocked_requests,
				    COALESCE(SUM(r.marked_requests), 0) AS marked_requests,
				    COALESCE(SUM(r.authenticated_requests), 0) AS authenticated_requests,
				    COALESCE(SUM(r.returning_requests), 0) AS returning_requests,
				    COALESCE(MAX(r.distinct_subnets), 0) AS max_distinct_subnets,
				    COALESCE(MAX(r.distinct_asns), 0) AS max_distinct_asns
				FROM user_agent_hourly_rollups r
				JOIN dim_user_agent d ON d.id = r.ua_id
				WHERE r.bucket_start >= ? AND r.bucket_start < ?
				""");
		if (suspiciousOnly) {
			sql.append(" AND (d.manual_override = 'ALWAYS_BLOCK' OR d.auto_verdict LIKE 'SUSPICIOUS%' OR r.evaluated_verdict LIKE 'SUSPICIOUS%') ");
		}
		sql.append("""
				 GROUP BY d.id, d.raw_user_agent, d.browser_family, d.auto_verdict, d.auto_pillar, d.manual_override
				 ORDER BY total_requests DESC LIMIT ?
				""");
		try {
			return jdbcTemplate.query(sql.toString(), (rs, rowNum) -> {
				Map<String, Object> item = new LinkedHashMap<>();
				item.put("userAgent", rs.getString("raw_user_agent"));
				item.put("browserFamily", rs.getString("browser_family"));
				item.put("autoVerdict", rs.getString("auto_verdict"));
				item.put("autoPillar", rs.getString("auto_pillar"));
				item.put("manualOverride", rs.getString("manual_override"));
				item.put("totalRequests", rs.getLong("total_requests"));
				item.put("blockedRequests", rs.getLong("blocked_requests"));
				item.put("markedRequests", rs.getLong("marked_requests"));
				item.put("authenticatedRequests", rs.getLong("authenticated_requests"));
				item.put("returningRequests", rs.getLong("returning_requests"));
				item.put("maxDistinctSubnets", rs.getInt("max_distinct_subnets"));
				item.put("maxDistinctAsns", rs.getInt("max_distinct_asns"));
				return item;
			}, Timestamp.from(from), Timestamp.from(to), limit);
		} catch (Exception ignored) {
			return List.of();
		}
	}

	private long[] queryHistoricalNonSuspiciousUaSummary(Instant from, Instant to) {
		String sql = """
				SELECT
				    COUNT(DISTINCT d.id) AS distinct_uas,
				    COALESCE(SUM(r.total_requests), 0) AS total_requests,
				    COALESCE(SUM(r.blocked_requests), 0) AS blocked_requests
				FROM user_agent_hourly_rollups r
				JOIN dim_user_agent d ON d.id = r.ua_id
				WHERE r.bucket_start >= ? AND r.bucket_start < ?
				  AND NOT (COALESCE(d.manual_override, '') = 'ALWAYS_BLOCK'
				           OR COALESCE(d.auto_verdict, '') LIKE 'SUSPICIOUS%'
				           OR COALESCE(r.evaluated_verdict, '') LIKE 'SUSPICIOUS%')
				""";
		try {
			return jdbcTemplate.queryForObject(sql, (rs, rowNum) -> new long[] {
					rs.getLong("distinct_uas"),
					rs.getLong("total_requests"),
					rs.getLong("blocked_requests")
			}, Timestamp.from(from), Timestamp.from(to));
		} catch (Exception ignored) {
			return null;
		}
	}

	private Object executeNotesAndReports(Map<String, Object> args) {
		String detail = resolveDetailMode(args);
		boolean full = "full".equals(detail);
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("detailMode", detail);

		if (networkAnnotationService != null) {
			AnnotationTargetType targetType = parseEnum(args.get("targetType"), AnnotationTargetType.class);
			AnnotationVerdict verdict = parseEnum(args.get("verdict"), AnnotationVerdict.class);
			String query = asString(args.get("query"));
			List<NetworkAnnotation> notes = networkAnnotationService.getAnnotationsFiltered(targetType, verdict, query, "updated");
			out.put("annotationsTotalCount", networkAnnotationService.getTotalCount());
			out.put("annotationsVerdictCounts", networkAnnotationService.getVerdictCounts());
			out.put("annotationsReturnedCount", notes.size());
			if (full) {
				out.put("annotations", capList(notes, 100));
			} else {
				out.put("annotations", capList(notes, 25).stream()
						.map(CollectorForensicTools::compactAnnotationSummary)
						.toList());
			}
		}

		if (dailyReportService != null) {
			int recentLimit = boundedInt(args.get("includeRecentReports"), 7, 0, 30);
			if (recentLimit > 0) {
				List<DailyReport> recent = dailyReportService.getRecentReports(recentLimit);
				List<Map<String, Object>> summaries = new ArrayList<>(recent.size());
				for (DailyReport r : recent) {
					Map<String, Object> s = new LinkedHashMap<>();
					s.put("reportDate", r.reportDate());
					s.put("status", r.status());
					s.put("totalRequests", r.totalRequests());
					s.put("totalBlocked", r.totalBlocked());
					s.put("totalMarked", r.totalMarked());
					s.put("peakRequestsPerSec", r.peakRequestsPerSec());
					s.put("peakBlockedPerSec", r.peakBlockedPerSec());
					s.put("peakServerId", r.peakServerId());
					s.put("peakValveName", r.peakValveName());
					s.put("serverCount", r.serverCount());
					s.put("incidentCount", r.incidentCount());
					summaries.add(s);
				}
				out.put("recentDailyReports", summaries);
			}

			String reportDate = asString(args.get("reportDate"));
			if (reportDate != null) {
				String cleanDate = LocalDate.parse(reportDate.trim()).toString();
				out.put("requestedReportDate", cleanDate);
				try {
					out.put("reportOverview", knowledgeProvider.describeReportToc(cleanDate));
				} catch (IllegalArgumentException ex) {
					out.put("reportOverview", null);
					out.put("reportError", ex.getMessage());
				}
				Optional<DailyReportNote> noteOpt = dailyReportService.getNote(cleanDate);
				if (noteOpt.isPresent() && noteOpt.get().hasContent()) {
					String noteText = noteOpt.get().noteMarkdown();
					boolean cut = noteText.length() > 2000;
					out.put("reportOperatorNote", cut ? noteText.substring(0, 2000) + "…" : noteText);
					out.put("reportOperatorNoteTruncated", cut);
				}
			}
		}

		return out;
	}

	private Object executePreflightCheck(Map<String, Object> args) {
		if (mitigationService == null) {
			throw new IllegalStateException("MitigationService is not available.");
		}
		String detail = resolveDetailMode(args);
		boolean full = "full".equals(detail);
		List<String> cidrs = asStringList(args.get("cidrs"));
		String ua = asString(args.get("userAgent"));

		Instant mitigationAsOf = resolveMitigationReferenceTime(knowledgeProvider.resolveDatasetHorizon(), null);
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("detailMode", detail);
		out.put("referenceTime", mitigationAsOf);
		if (cidrs != null && !cidrs.isEmpty()) {
			out.put("cidrPreflight", mitigationService.evaluatePreflight(cidrs, mitigationAsOf));
		}
		if (ua != null) {
			out.put("userAgentPreflight", mitigationService.evaluateUaPreflight(ua, mitigationAsOf));
		}
		List<MitigationRule> activeCidrs = mitigationService.peekActiveRules(mitigationAsOf);
		List<MitigationUaRule> activeUas = mitigationService.peekActiveUaRules(mitigationAsOf);
		out.put("activeCidrRulesCount", activeCidrs.size());
		out.put("activeUaRulesCount", activeUas.size());
		if (full) {
			out.put("activeCidrRules", capList(activeCidrs, 50));
			out.put("activeUaRules", capList(activeUas, 50));
		} else {
			out.put("activeRulesNote", "Summary mode omits activeCidrRules/activeUaRules lists; pass detail='full' to list up to 50 rules of each.");
		}
		out.put("aiGuardrailsPolicy", Map.of(
				"minIpv4Prefix", properties.getSecurity().getAiGuardrails().getMinIpv4Prefix(),
				"minIpv6Prefix", properties.getSecurity().getAiGuardrails().getMinIpv6Prefix(),
				"maxTtlMinutes", properties.getSecurity().getAiGuardrails().getMaxTtlMinutes(),
				"maxBlocksPerHour", properties.getSecurity().getAiGuardrails().getMaxBlocksPerHour(),
				"allowAsnBatchBlock", properties.getSecurity().getAiGuardrails().isAllowAsnBatchBlock()
		));
		return out;
	}

	private Object executeForensicReference(Map<String, Object> args) {
		String topic = asString(args.get("topic"));
		if (topic == null) {
			throw new IllegalArgumentException(
					"Argument 'topic' is required (" + String.join(", ", REFERENCE_TOPICS) + ").");
		}
		String normalized = topic.toLowerCase(Locale.ROOT);
		return switch (normalized) {
			case "environment" -> parseJsonResource(CollectorKnowledgeProvider.URI_RUNTIME_ENV);
			case "schema" -> {
				String table = asString(args.get("table"));
				if (table != null) {
					yield knowledgeProvider.describeSingleTable(table);
				}
				var content = knowledgeProvider.readResource(CollectorKnowledgeProvider.URI_SCHEMA_CATALOG);
				yield Map.of("uri", content.uri(), "mimeType", content.mimeType(), "markdown", content.text());
			}
			case "crawlers" -> knowledgeProvider.describeCrawlerDirectory(
					asString(args.get("category")),
					asString(args.get("feedKey")));
			case "runbook_toc" -> parseJsonResource(CollectorKnowledgeProvider.URI_FORENSICS_TOC);
			case "runbook_section" -> {
				String section = asString(args.get("section"));
				if (section == null) {
					throw new IllegalArgumentException(
							"Argument 'section' is required when topic='runbook_section'. Call topic='runbook_toc' to list section anchors.");
				}
				var content = knowledgeProvider.readResource(
						CollectorKnowledgeProvider.URI_FORENSICS_SECTION_PREFIX + section);
				yield Map.of("uri", content.uri(), "mimeType", content.mimeType(), "markdown", content.text());
			}
			case "annotations" -> parseJsonResource(CollectorKnowledgeProvider.URI_ANNOTATIONS);
			case "report_toc" -> knowledgeProvider.describeReportToc(asString(args.get("date")));
			case "report_section" -> knowledgeProvider.readReportSection(
					asString(args.get("date")),
					asString(args.get("section")),
					boundedInt(args.get("offset"), 0, 0, 10_000_000));
			case "sql_predicates" -> buildSqlPredicatesHelper(args);
			default -> throw new IllegalArgumentException(
					"Unknown topic '" + topic + "'. Valid topics: " + String.join(", ", REFERENCE_TOPICS));
		};
	}

	private Map<String, Object> buildSqlPredicatesHelper(Map<String, Object> args) {
		ResolvedWindow win = resolveWindow(args, 24);
		String cidr = asString(args.get("cidr"));
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("dialect", sqlExecutor.getDialect());
		out.put("analysisWindow", win);

		if (cidr != null) {
			IpNetworkInfo info = IpNetworkUtil.parse(cidr);
			if (info.v4Start() == null && info.v6Start() == null) {
				throw new IllegalArgumentException("Invalid IPv4/IPv6 address or CIDR: " + cidr);
			}
			String clientEventsIpWhere = info.ipVersion() == 4
					? "ip_version = 4 AND ip_v4_start <= " + info.v4End() + " AND ip_v4_end >= " + info.v4Start()
					: "ip_version = 6 AND ip_v6_start <= '" + info.v6End() + "' AND ip_v6_end >= '" + info.v6Start() + "'";

			boolean exactSubnetBucket = (info.ipVersion() == 4 && info.cidrPrefix() >= 24)
					|| (info.ipVersion() == 6 && info.cidrPrefix() >= 64);
			String subnetRollupsIpWhere = exactSubnetBucket
					? "subnet_group = '" + info.subnetGroup() + "'"
					: null;

			out.put("parsedTarget", Map.of(
					"input", cidr,
					"ipVersion", info.ipVersion(),
					"cidrPrefix", info.cidrPrefix(),
					"subnetGroup", info.subnetGroup()
			));
			out.put("clientEventsIpWhere", clientEventsIpWhere);
			out.put("subnetRollupsIpWhere", subnetRollupsIpWhere);
			if (subnetRollupsIpWhere == null) {
				out.put("subnetRollupsNote",
						"Target prefix is broader than /24 (IPv4) or /64 (IPv6); use clientEventsIpWhere on client_events or call diagnose_block(ipAddress=...) instead of LIKE on subnet_group.");
			}
			out.put("exampleClientEventsQuery",
					"SELECT status, COUNT(*) AS events, SUM(request_count) AS requests, SUM(authenticated_count) AS auth_reqs "
							+ "FROM client_events WHERE " + clientEventsIpWhere + " AND " + win.sqlSlotTimeFilter()
							+ " GROUP BY status");
			if (subnetRollupsIpWhere != null) {
				out.put("exampleSubnetRollupsQuery",
						"SELECT bucket_start, server_id, valve_name, subnet_group, total_requests, blocked_requests, authenticated_requests, returning_requests "
								+ "FROM client_subnet_rollups WHERE " + subnetRollupsIpWhere + " AND " + win.sqlBucketStartFilter()
								+ " ORDER BY bucket_start DESC LIMIT 50");
			}
		}
		return out;
	}

	private Object executeCompareWindows(Map<String, Object> args) {
		String dateRaw = asString(args.get("date"));
		int recentHours = boundedInt(args.get("recentHours"), dateRaw != null ? 24 : 1, 1, 168);
		int baselineHours = boundedInt(args.get("baselineHours"), 24, 1, 720);
		int limit = boundedInt(args.get("limit"), 10, 1, 30);
		List<String> servers = resolveServersArg(args);
		List<String> valves = asStringList(args.get("valves"));

		Map<String, Object> recentWinArgs = new LinkedHashMap<>();
		recentWinArgs.put("hours", recentHours);
		if (dateRaw != null) {
			recentWinArgs.put("date", dateRaw);
		}
		if (args.get("referenceTime") != null) {
			recentWinArgs.put("referenceTime", args.get("referenceTime"));
		}
		ResolvedWindow recentWin = resolveWindow(recentWinArgs, recentHours);
		Instant baselineTo = recentWin.from();
		Instant baselineFrom = baselineTo.minus(baselineHours, ChronoUnit.HOURS);

		Timestamp recentFromTs = Timestamp.from(recentWin.from());
		Timestamp recentToTs = Timestamp.from(recentWin.to());
		Timestamp baseFromTs = Timestamp.from(baselineFrom);

		WindowSummary recentTotals = queryWindowRollupSummary(recentFromTs, recentToTs, false, servers, valves);
		WindowSummary baseTotals = queryWindowRollupSummary(baseFromTs, recentFromTs, false, servers, valves);

		boolean recentPartial = recentTotals.populatedHours > 0 && recentTotals.populatedHours < recentHours;
		boolean baselinePartial = baseTotals.populatedHours > 0 && baseTotals.populatedHours < baselineHours;
		long effectiveRecentHours = recentPartial ? recentTotals.populatedHours : recentHours;
		long effectiveBaselineHours = baselinePartial ? baseTotals.populatedHours : baselineHours;

		double recentReqPerHour = round1(recentTotals.totalRequests / (double) effectiveRecentHours);
		double baseReqPerHour = round1(baseTotals.totalRequests / (double) effectiveBaselineHours);
		double recentBlkPerHour = round1(recentTotals.blockedRequests / (double) effectiveRecentHours);
		double baseBlkPerHour = round1(baseTotals.blockedRequests / (double) effectiveBaselineHours);
		Double overallSurge = baseReqPerHour > 0 ? round1(recentReqPerHour / baseReqPerHour) : null;

		Map<Long, AsnBucket> recentAsns = queryAsnBuckets(recentFromTs, recentToTs, false, servers, valves);
		Map<Long, AsnBucket> baseAsns = queryAsnBuckets(baseFromTs, recentFromTs, false, servers, valves);
		List<Map<String, Object>> topSurgingAsns = buildWindowMovers(
				recentAsns, baseAsns, effectiveRecentHours, effectiveBaselineHours, limit,
				(asn, r, b, rRate, bRate, delta, surge, changeType) -> {
					Map<String, Object> m = new LinkedHashMap<>();
					m.put("asn", asn);
					m.put("asOrg", r.asOrg);
					m.put("recentRequests", r.totalRequests);
					m.put("baselineRequests", b != null ? b.totalRequests : 0L);
					m.put("recentReqPerHour", rRate);
					m.put("baselineReqPerHour", bRate);
					m.put("deltaReqPerHour", delta);
					m.put("surgeMultiplier", surge);
					m.put("recentBlocked", r.blockedRequests);
					m.put("recentAuthRequests", r.authRequests);
					m.put("distinctSubnets", r.distinctSubnets);
					m.put("changeType", changeType);
					return m;
				});

		Map<String, SubnetBucket> recentSubnets = querySubnetBuckets(recentFromTs, recentToTs, false, servers, valves);
		Map<String, SubnetBucket> baseSubnets = querySubnetBuckets(baseFromTs, recentFromTs, false, servers, valves);
		List<Map<String, Object>> topSurgingSubnets = buildWindowMovers(
				recentSubnets, baseSubnets, effectiveRecentHours, effectiveBaselineHours, limit,
				(subnet, r, b, rRate, bRate, delta, surge, changeType) -> {
					Map<String, Object> m = new LinkedHashMap<>();
					m.put("subnetGroup", subnet);
					m.put("asn", r.asn);
					m.put("asOrg", r.asOrg);
					m.put("clientType", r.clientType);
					m.put("recentRequests", r.totalRequests);
					m.put("baselineRequests", b != null ? b.totalRequests : 0L);
					m.put("recentReqPerHour", rRate);
					m.put("baselineReqPerHour", bRate);
					m.put("deltaReqPerHour", delta);
					m.put("surgeMultiplier", surge);
					m.put("recentBlocked", r.blockedRequests);
					m.put("recentAuthRequests", r.authRequests);
					m.put("changeType", changeType);
					return m;
				});

		Map<String, EndpointBucket> recentEndpoints = queryEndpointBuckets(recentFromTs, recentToTs, false, servers, valves);
		Map<String, EndpointBucket> baseEndpoints = queryEndpointBuckets(baseFromTs, recentFromTs, false, servers, valves);
		List<Map<String, Object>> topSurgingEndpoints = buildWindowMovers(
				recentEndpoints, baseEndpoints, effectiveRecentHours, effectiveBaselineHours, limit,
				(key, r, b, rRate, bRate, delta, surge, changeType) -> {
					Map<String, Object> m = new LinkedHashMap<>();
					m.put("method", r.method);
					m.put("endpoint", r.cleanEndpoint);
					m.put("recentRequests", r.totalRequests);
					m.put("baselineRequests", b != null ? b.totalRequests : 0L);
					m.put("recentReqPerHour", rRate);
					m.put("baselineReqPerHour", bRate);
					m.put("deltaReqPerHour", delta);
					m.put("surgeMultiplier", surge);
					m.put("recentBlocked", r.blockedRequests);
					m.put("changeType", changeType);
					return m;
				});

		String recentLabel = recentPartial
				? recentHours + "h (partial: " + effectiveRecentHours + "/" + recentHours + "h)"
				: recentHours + "h";
		String baseLabel = baselinePartial
				? baselineHours + "h (partial: " + effectiveBaselineHours + "/" + baselineHours + "h)"
				: baselineHours + "h";
		String summaryText = String.format(
				"Window comparison (%s recent vs. preceding %s baseline): %.1f req/h vs. %.1f req/h (%s) | Top surging subnets: %d, ASNs: %d, endpoints: %d.",
				recentLabel,
				baseLabel,
				recentReqPerHour,
				baseReqPerHour,
				overallSurge != null ? overallSurge + "x" : "no baseline traffic",
				topSurgingSubnets.size(),
				topSurgingAsns.size(),
				topSurgingEndpoints.size()
		);

		Map<String, Object> out = new LinkedHashMap<>();
		out.put("summary", summaryText);
		out.put("recentWindow", recentWin);
		Map<String, Object> baselineWindowMap = new LinkedHashMap<>();
		baselineWindowMap.put("from", baselineFrom);
		baselineWindowMap.put("to", baselineTo);
		baselineWindowMap.put("hours", baselineHours);
		baselineWindowMap.put("populatedHours", baseTotals.populatedHours);
		baselineWindowMap.put("effectiveHours", effectiveBaselineHours);
		baselineWindowMap.put("isPartialWindow", baselinePartial);
		out.put("baselineWindow", baselineWindowMap);
		if (recentPartial || baselinePartial) {
			out.put("partialWindowNote",
					"Hourly rates (req/h, blocked/h) and surge multipliers divide by populated hour buckets (effectiveHours) instead of nominal window hours to avoid distorting partial days.");
		}
		Map<String, Object> rateComparison = new LinkedHashMap<>();
		rateComparison.put("recentTotalRequests", recentTotals.totalRequests);
		rateComparison.put("baselineTotalRequests", baseTotals.totalRequests);
		rateComparison.put("recentPopulatedHours", recentTotals.populatedHours);
		rateComparison.put("recentEffectiveHours", effectiveRecentHours);
		rateComparison.put("recentIsPartialWindow", recentPartial);
		rateComparison.put("baselinePopulatedHours", baseTotals.populatedHours);
		rateComparison.put("baselineEffectiveHours", effectiveBaselineHours);
		rateComparison.put("baselineIsPartialWindow", baselinePartial);
		rateComparison.put("recentReqPerHour", recentReqPerHour);
		rateComparison.put("baselineReqPerHour", baseReqPerHour);
		rateComparison.put("overallSurgeMultiplier", overallSurge != null ? overallSurge : 0.0);
		rateComparison.put("recentBlockedPerHour", recentBlkPerHour);
		rateComparison.put("baselineBlockedPerHour", baseBlkPerHour);
		rateComparison.put("recentActiveSubnets", recentTotals.distinctSubnets);
		rateComparison.put("baselineActiveSubnets", baseTotals.distinctSubnets);
		rateComparison.put("countScope", "GROSS_ALL_VALVES_ROLLUPS");
		rateComparison.put("countScopeNote",
				"Sum of client_subnet_rollups across all matched Valves without pipeline deduplication. Hourly rates divide by populated hour buckets (effectiveHours) when a window is partial.");
		out.put("rateComparison", rateComparison);
		out.put("topSurgingAsns", topSurgingAsns);
		out.put("topSurgingSubnets", topSurgingSubnets);
		out.put("topSurgingEndpoints", topSurgingEndpoints);
		return out;
	}

	private interface RateCarrier {
		long totalRequests();
	}

	@FunctionalInterface
	private interface MoverMapper<K, V> {
		Map<String, Object> map(K key, V recent, V baseline, double rRate, double bRate,
				double delta, Double surge, String changeType);
	}

	private <K, V extends RateCarrier> List<Map<String, Object>> buildWindowMovers(
			Map<K, V> recentMap,
			Map<K, V> baseMap,
			long recentHours,
			long baselineHours,
			int limit,
			MoverMapper<K, V> mapper) {
		record Scored<K, V>(K key, V recent, V base, double rRate, double bRate, double delta, Double surge, String type) {}
		List<Scored<K, V>> list = new ArrayList<>();
		for (Map.Entry<K, V> e : recentMap.entrySet()) {
			V r = e.getValue();
			if (r.totalRequests() <= 0) {
				continue;
			}
			V b = baseMap.get(e.getKey());
			double rRate = round1(r.totalRequests() / (double) recentHours);
			double bRate = b != null ? round1(b.totalRequests() / (double) baselineHours) : 0.0;
			double delta = round1(rRate - bRate);
			if (delta <= 0) {
				continue;
			}
			Double surge = bRate > 0 ? round1(rRate / bRate) : null;
			String type = (b == null || b.totalRequests() == 0)
					? "NEW_IN_RECENT"
					: (surge != null && surge >= 2.0 ? "SURGING" : "ELEVATED");
			list.add(new Scored<>(e.getKey(), r, b, rRate, bRate, delta, surge, type));
		}
		list.sort((a, b) -> Double.compare(b.delta(), a.delta()));
		return list.stream()
				.limit(limit)
				.map(s -> mapper.map(s.key(), s.recent(), s.base(), s.rRate(), s.bRate(), s.delta(), s.surge(), s.type()))
				.toList();
	}

	private record WindowSummary(long totalRequests, long blockedRequests, long distinctSubnets, long populatedHours) {}

	private record AsnBucket(String asOrg, long totalRequests, long blockedRequests, long authRequests, long distinctSubnets)
			implements RateCarrier {}

	private record SubnetBucket(Long asn, String asOrg, String clientType, long totalRequests, long blockedRequests, long authRequests)
			implements RateCarrier {}

	private record EndpointBucket(String method, String cleanEndpoint, long totalRequests, long blockedRequests)
			implements RateCarrier {}

	private WindowSummary queryWindowRollupSummary(
			Timestamp from, Timestamp to, boolean inclusiveEnd, List<String> servers, List<String> valves) {
		StringBuilder sql = new StringBuilder(
				"SELECT COALESCE(SUM(total_requests), 0), COALESCE(SUM(blocked_requests), 0), COUNT(DISTINCT subnet_group), COUNT(DISTINCT bucket_start) "
						+ "FROM client_subnet_rollups WHERE bucket_start >= ? AND bucket_start "
						+ (inclusiveEnd ? "<= ?" : "< ?"));
		List<Object> params = new ArrayList<>();
		params.add(from);
		params.add(to);
		appendInFilter(sql, params, "server_id", servers);
		appendInFilter(sql, params, "valve_name", valves);
		try {
			return jdbcTemplate.queryForObject(sql.toString(), (rs, rowNum) ->
					new WindowSummary(rs.getLong(1), rs.getLong(2), rs.getLong(3), rs.getLong(4)), params.toArray());
		} catch (Exception e) {
			return new WindowSummary(0L, 0L, 0L, 0L);
		}
	}

	private Map<Long, AsnBucket> queryAsnBuckets(
			Timestamp from, Timestamp to, boolean inclusiveEnd, List<String> servers, List<String> valves) {
		StringBuilder sql = new StringBuilder(
				"SELECT asn, MAX(as_org), COALESCE(SUM(total_requests), 0), COALESCE(SUM(blocked_requests), 0), "
						+ "COALESCE(SUM(authenticated_requests), 0), COUNT(DISTINCT subnet_group) "
						+ "FROM client_subnet_rollups WHERE asn IS NOT NULL AND bucket_start >= ? AND bucket_start "
						+ (inclusiveEnd ? "<= ?" : "< ?"));
		List<Object> params = new ArrayList<>();
		params.add(from);
		params.add(to);
		appendInFilter(sql, params, "server_id", servers);
		appendInFilter(sql, params, "valve_name", valves);
		sql.append(" GROUP BY asn");
		Map<Long, AsnBucket> map = new LinkedHashMap<>();
		try {
			Map<Long, String> resolvedLabels = subnetRollupRepository.resolveAsnOrgLabels(
					null, servers, valves, from.toInstant(), to.toInstant(), inclusiveEnd, null, null);
			jdbcTemplate.query(sql.toString(), rs -> {
				long asn = rs.getLong(1);
				String label = resolvedLabels.getOrDefault(asn, rs.getString(2));
				map.put(asn, new AsnBucket(label, rs.getLong(3), rs.getLong(4), rs.getLong(5), rs.getLong(6)));
			}, params.toArray());
		} catch (Exception ignored) {
		}
		return map;
	}

	private Map<String, SubnetBucket> querySubnetBuckets(
			Timestamp from, Timestamp to, boolean inclusiveEnd, List<String> servers, List<String> valves) {
		StringBuilder sql = new StringBuilder(
				"SELECT subnet_group, MAX(asn), MAX(as_org), MAX(client_type), COALESCE(SUM(total_requests), 0), "
						+ "COALESCE(SUM(blocked_requests), 0), COALESCE(SUM(authenticated_requests), 0) "
						+ "FROM client_subnet_rollups WHERE bucket_start >= ? AND bucket_start "
						+ (inclusiveEnd ? "<= ?" : "< ?"));
		List<Object> params = new ArrayList<>();
		params.add(from);
		params.add(to);
		appendInFilter(sql, params, "server_id", servers);
		appendInFilter(sql, params, "valve_name", valves);
		sql.append(" GROUP BY subnet_group");
		Map<String, SubnetBucket> map = new LinkedHashMap<>();
		try {
			jdbcTemplate.query(sql.toString(), rs -> {
				String subnet = rs.getString(1);
				Long asn = rs.getObject(2) != null ? rs.getLong(2) : null;
				map.put(subnet, new SubnetBucket(asn, rs.getString(3), rs.getString(4), rs.getLong(5), rs.getLong(6), rs.getLong(7)));
			}, params.toArray());
		} catch (Exception ignored) {
		}
		return map;
	}

	private Map<String, EndpointBucket> queryEndpointBuckets(
			Timestamp from, Timestamp to, boolean inclusiveEnd, List<String> servers, List<String> valves) {
		StringBuilder sql = new StringBuilder(
				"SELECT sample_method, clean_endpoint, COALESCE(SUM(total_requests), 0), COALESCE(SUM(blocked_requests), 0) "
						+ "FROM endpoint_rollups WHERE bucket_start >= ? AND bucket_start "
						+ (inclusiveEnd ? "<= ?" : "< ?"));
		List<Object> params = new ArrayList<>();
		params.add(from);
		params.add(to);
		appendInFilter(sql, params, "server_id", servers);
		appendInFilter(sql, params, "valve_name", valves);
		sql.append(" GROUP BY sample_method, clean_endpoint");
		Map<String, EndpointBucket> map = new LinkedHashMap<>();
		try {
			jdbcTemplate.query(sql.toString(), rs -> {
				String m = rs.getString(1);
				String ep = rs.getString(2);
				map.put(m + " " + ep, new EndpointBucket(m, ep, rs.getLong(3), rs.getLong(4)));
			}, params.toArray());
		} catch (Exception ignored) {
		}
		return map;
	}

	private static void appendInFilter(StringBuilder sql, List<Object> params, String column, List<String> values) {
		if (values == null || values.isEmpty()) {
			return;
		}
		sql.append(" AND ").append(column).append(" IN (");
		for (int i = 0; i < values.size(); i++) {
			if (i > 0) {
				sql.append(',');
			}
			sql.append('?');
			params.add(values.get(i));
		}
		sql.append(')');
	}

	private static double round1(double val) {
		return Math.round(val * 10.0) / 10.0;
	}

	private Object parseJsonResource(String uri) {
		var content = knowledgeProvider.readResource(uri);
		try {
			return JSON_PARSER.readValue(content.text(), Object.class);
		} catch (Exception e) {
			return Map.of("uri", content.uri(), "text", content.text());
		}
	}

	private Object executeForensicSql(Map<String, Object> args) {
		String sql = asString(args.get("sql"));
		Integer limit = asInteger(args.get("limit"));
		ForensicSqlExecutor.SqlQueryResult res = sqlExecutor.executeQuery(sql, limit);
		Map<String, String> detectedTs = ForensicSqlExecutor.extractEpochMillisLiterals(sql);
		String emptyHint = (res.rowCount() == 0 && sql != null) ? buildEmptySqlResultHint(sql) : null;
		String truncHint = res.truncated()
				? "Result truncated at appliedLimit=" + res.appliedLimit() + "; narrow WHERE filters or add LIMIT/OFFSET."
				: null;

		ForensicSqlExecutor.SqlQueryResult enriched = res.withHints(emptyHint, detectedTs, truncHint);
		int maxChars = McpRequestContext.getMaxResponseChars();
		if (maxChars > 0 && res.rows() != null && !res.rows().isEmpty() && estimateJsonLength(enriched) > maxChars) {
			List<Map<String, Object>> allRows = res.rows();
			int lo = 1;
			int hi = allRows.size();
			int bestFit = 1;
			while (lo <= hi) {
				int mid = (lo + hi) >>> 1;
				List<Map<String, Object>> candidate = allRows.subList(0, mid);
				String capNote = "Result capped at " + mid + " of " + allRows.size()
						+ " rows to fit maxResponseChars=" + maxChars + "; add WHERE filters or LIMIT/OFFSET to paginate.";
				if (estimateJsonLength(res.withCappedRows(candidate, capNote, detectedTs, emptyHint)) <= maxChars) {
					bestFit = mid;
					lo = mid + 1;
				} else {
					hi = mid - 1;
				}
			}
			List<Map<String, Object>> capped = new ArrayList<>(allRows.subList(0, bestFit));
			String capNote = "Result capped at " + capped.size() + " of " + allRows.size()
					+ " rows to fit maxResponseChars=" + maxChars + "; add WHERE filters or LIMIT/OFFSET to paginate.";
			return res.withCappedRows(capped, capNote, detectedTs, emptyHint);
		}
		return enriched;
	}

	private String buildEmptySqlResultHint(String sql) {
		String lower = sql.toLowerCase(Locale.ROOT);
		List<String> boundsHints = new ArrayList<>();
		boolean mentionsTransientTable = false;
		List<String> sortedTables = new ArrayList<>(CollectorKnowledgeProvider.TIME_SERIES_COLUMNS.keySet());
		sortedTables.sort(String::compareTo);
		for (String table : sortedTables) {
			if (!Pattern.compile("\\b" + Pattern.quote(table) + "\\b").matcher(lower).find()) {
				continue;
			}
			if ("client_events".equals(table) || "slot_snapshots".equals(table)) {
				mentionsTransientTable = true;
			}
			var boundsOpt = knowledgeProvider.queryTableTimeBounds(table);
			if (boundsOpt.isEmpty()) {
				continue;
			}
			var b = boundsOpt.get();
			if (b.earliest() == null || b.latest() == null) {
				boundsHints.add(table + " (" + b.timeColumn() + ", " + b.storageFormat() + "): table is empty");
			} else {
				String epochNote = b.storageFormat().startsWith("EPOCH_MILLIS")
						? " [" + b.earliest().toEpochMilli() + " .. " + b.latest().toEpochMilli() + "]"
						: "";
				boundsHints.add(table + " (" + b.timeColumn() + ", " + b.storageFormat() + "): retained data runs from "
						+ b.earliest() + " to " + b.latest() + epochNote);
			}
		}
		if (boundsHints.isEmpty()) {
			return null;
		}
		StringBuilder sb = new StringBuilder("0 rows matched. Retained table bounds: ");
		sb.append(String.join("; ", boundsHints)).append('.');
		if (mentionsTransientTable) {
			sb.append(" For older dates outside raw slot retention, query client_subnet_rollups, endpoint_rollups, user_agent_hourly_rollups, or daily_reports.");
		}
		return sb.toString();
	}

	private long queryWindowTotalRequests(
			Timestamp fromTs, Timestamp toTs, List<String> servers, List<String> valves) {
		List<Object> params = new ArrayList<>();
		params.add(fromTs);
		params.add(toTs);
		StringBuilder whereClause = new StringBuilder("WHERE s.start_time >= ? AND s.start_time <= ?");
		appendInFilter(whereClause, params, "s.server_id", servers);
		appendInFilter(whereClause, params, "s.valve_name", valves);
		String sql = """
				WITH per_valve AS (
				    SELECT
				        s.server_id,
				        s.valve_name,
				        SUM(s.total_requests) AS valve_requests,
				        CASE
				            WHEN EXISTS (
				                SELECT 1 FROM monitored_valves mv
				                WHERE mv.server_id = s.server_id
				                  AND mv.valve_name = s.valve_name
				                  AND mv.dynamic_mitigation_enabled = TRUE
				                  AND (mv.relevant_paths IS NULL OR TRIM(mv.relevant_paths) = '')
				            ) THEN 1
				            ELSE 0
				        END AS is_pure_mitigation
				    FROM slot_snapshots s
				    """ + whereClause + """

				    GROUP BY s.server_id, s.valve_name
				),
				per_server AS (
				    SELECT
				        server_id,
				        COALESCE(MAX(CASE WHEN is_pure_mitigation = 0 THEN valve_requests END), 0)
				        + COALESCE(SUM(CASE WHEN is_pure_mitigation = 1 THEN valve_requests ELSE 0 END), 0) AS server_requests
				    FROM per_valve
				    GROUP BY server_id
				)
				SELECT COALESCE(SUM(server_requests), 0) FROM per_server
				""";
		return queryLong(sql, params.toArray());
	}

	private long queryWindowStatusRequests(
			String eventStatus, String snapshotColumn, Timestamp fromTs, Timestamp toTs,
			List<String> servers, List<String> valves) {
		List<Object> eventParams = new ArrayList<>();
		eventParams.add(eventStatus);
		eventParams.add(fromTs);
		eventParams.add(toTs);
		StringBuilder eventSql = new StringBuilder(
				"SELECT COALESCE(SUM(request_count), 0) FROM client_events WHERE status = ? AND slot_time >= ? AND slot_time <= ?");
		appendInFilter(eventSql, eventParams, "server_id", servers);
		appendInFilter(eventSql, eventParams, "valve_name", valves);
		long eventSum = queryLong(eventSql.toString(), eventParams.toArray());

		List<Object> snapshotParams = new ArrayList<>();
		snapshotParams.add(fromTs);
		snapshotParams.add(toTs);
		StringBuilder snapshotSql = new StringBuilder(
				"SELECT COALESCE(SUM(" + snapshotColumn + "), 0) FROM slot_snapshots WHERE start_time >= ? AND start_time <= ?");
		appendInFilter(snapshotSql, snapshotParams, "server_id", servers);
		appendInFilter(snapshotSql, snapshotParams, "valve_name", valves);
		long snapshotSum = queryLong(snapshotSql.toString(), snapshotParams.toArray());
		return Math.max(eventSum, snapshotSum);
	}

	private long queryWindowDistinctClients(
			String eventStatus, Timestamp fromTs, Timestamp toTs, List<String> servers, List<String> valves) {
		List<Object> params = new ArrayList<>();
		params.add(eventStatus);
		params.add(fromTs);
		params.add(toTs);
		StringBuilder sql = new StringBuilder(
				"SELECT COUNT(DISTINCT client_key) FROM client_events WHERE status = ? AND slot_time >= ? AND slot_time <= ?");
		appendInFilter(sql, params, "server_id", servers);
		appendInFilter(sql, params, "valve_name", valves);
		return queryLong(sql.toString(), params.toArray());
	}

	private long queryLong(String sql, Object... args) {
		try {
			Long val = jdbcTemplate.queryForObject(sql, Long.class, args);
			return val != null ? val : 0L;
		} catch (Exception e) {
			return 0L;
		}
	}

	private static Instant parseInstantFlexible(String raw) {
		String s = raw.trim();
		try {
			return Instant.parse(s);
		} catch (Exception ignored) {
		}
		try {
			return LocalDateTime.parse(s, FALLBACK_UTC_FMT).toInstant(ZoneOffset.UTC);
		} catch (Exception ignored) {
		}
		throw new IllegalArgumentException(
				"Invalid referenceTime '" + raw + "'. Expected ISO-8601 UTC timestamp such as '2026-11-22T15:00:00Z'.");
	}

	private static LocalDate parseDateStrict(String raw) {
		try {
			return LocalDate.parse(raw.trim());
		} catch (DateTimeParseException ex) {
			throw new IllegalArgumentException(
					"Invalid date '" + raw + "'. Expected YYYY-MM-DD such as '2026-12-03'.");
		}
	}

	private static <T> List<T> capList(List<T> list, int max) {
		if (list == null || list.isEmpty()) {
			return List.of();
		}
		return list.size() <= max ? list : list.subList(0, max);
	}

	private static String resolveDetailMode(Map<String, Object> args) {
		String raw = asString(args.get("detail"));
		if (raw == null) {
			return "summary";
		}
		String norm = raw.toLowerCase(Locale.ROOT);
		if ("summary".equals(norm) || "full".equals(norm)) {
			return norm;
		}
		throw new IllegalArgumentException("Invalid detail level '" + raw + "'. Allowed values: summary, full.");
	}

	private static Map<String, Object> compactValveSummary(MonitoredValve v) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("serverId", v.serverId());
		m.put("valveName", v.valveName());
		m.put("active", v.isActive());
		m.put("monitorMode", v.monitorMode());
		m.put("simulationMode", v.simulationMode());
		m.put("allowedRequestsPerSlot", v.allowedRequestsPerSlot());
		m.put("slotLength", v.slotLength());
		if (v.counterScope() != null && !"CLIENT".equalsIgnoreCase(v.counterScope())) {
			m.put("counterScope", v.counterScope());
		}
		m.put("relevantAuthScope", v.relevantAuthScope());
		m.put("activeSampleThreshold", v.activeSampleThreshold());
		m.put("dynamicMitigationEnabled", v.dynamicMitigationEnabled());
		return m;
	}

	private static Map<String, Object> fullValveSummary(MonitoredValve v) {
		return fullValveSummary(v, false);
	}

	private static String abbreviateValveValue(String val, String serverId, boolean compactLongPatterns) {
		if (!compactLongPatterns || val == null || val.length() <= 90) {
			return val;
		}
		return val.substring(0, 80) + "… [len=" + val.length() + "; pass servers=['" + serverId + "'] for full value]";
	}

	private static Map<String, Object> fullValveSummary(MonitoredValve v, boolean compactLongPatterns) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("serverId", v.serverId());
		m.put("valveName", v.valveName());
		m.put("pipelineOrder", v.pipelineOrder());
		m.put("monitorMode", v.monitorMode());
		m.put("allowedRequestsPerSlot", v.allowedRequestsPerSlot());
		m.put("slotLength", v.slotLength());
		m.put("numberOfSlots", v.numberOfSlots());
		if (!v.isActive()) {
			m.put("active", false);
		}
		if (v.simulationMode()) {
			m.put("simulationMode", true);
		}
		if (v.httpStatusCode() != 429) {
			m.put("httpStatusCode", v.httpStatusCode());
		}
		if (v.counterScope() != null && !"CLIENT".equalsIgnoreCase(v.counterScope())) {
			m.put("counterScope", v.counterScope());
		}
		if (v.ipv4SubnetMask() != 32) {
			m.put("ipv4SubnetMask", v.ipv4SubnetMask());
		}
		if (v.ipv6SubnetMask() != 128) {
			m.put("ipv6SubnetMask", v.ipv6SubnetMask());
		}
		if (v.relevantAuthScope() != null && !"ALL".equalsIgnoreCase(v.relevantAuthScope())) {
			m.put("relevantAuthScope", v.relevantAuthScope());
		}
		if (v.activeSampleThreshold() > 0) {
			m.put("activeSampleThreshold", v.activeSampleThreshold());
		}
		if (v.visitorCookieEnabled()) {
			m.put("visitorCookieEnabled", true);
		}
		if (v.authTrackingEnabled()) {
			m.put("authTrackingEnabled", true);
			if (v.authTrackingMode() != null && !v.authTrackingMode().isBlank()) {
				m.put("authTrackingMode", v.authTrackingMode());
			}
			if (v.authLoginPaths() != null && !v.authLoginPaths().isBlank()) {
				m.put("authLoginPaths", abbreviateValveValue(v.authLoginPaths(), v.serverId(), compactLongPatterns));
			}
		}
		if (v.description() != null && !v.description().isBlank()) {
			m.put("description", abbreviateValveValue(v.description(), v.serverId(), compactLongPatterns));
		}
		if (v.relevantPaths() != null && !v.relevantPaths().isBlank()) {
			m.put("relevantPaths", abbreviateValveValue(v.relevantPaths(), v.serverId(), compactLongPatterns));
		}
		if (v.nonRelevantPaths() != null && !v.nonRelevantPaths().isBlank()) {
			m.put("nonRelevantPaths", abbreviateValveValue(v.nonRelevantPaths(), v.serverId(), compactLongPatterns));
		}
		if (v.alwaysAllowedIPs() != null && !v.alwaysAllowedIPs().isBlank()) {
			m.put("alwaysAllowedIPs", abbreviateValveValue(v.alwaysAllowedIPs(), v.serverId(), compactLongPatterns));
		}
		if (v.alwaysForbiddenIPs() != null && !v.alwaysForbiddenIPs().isBlank()) {
			m.put("alwaysForbiddenIPs", abbreviateValveValue(v.alwaysForbiddenIPs(), v.serverId(), compactLongPatterns));
		}
		if (v.alwaysAllowPrivateIPs()) {
			m.put("alwaysAllowPrivateIPs", true);
		}
		if (v.serverWideBlocking()) {
			m.put("serverWideBlocking", true);
		}
		if (v.isHoneypot()) {
			m.put("honeypot", true);
		}
		if (v.shareOfRetainedFormerRequests() > 0.0f) {
			m.put("shareOfRetainedFormerRequests", v.shareOfRetainedFormerRequests());
		}
		if (v.dynamicMitigationEnabled()) {
			m.put("dynamicMitigationEnabled", true);
			if (v.dynamicBlocksActiveCount() > 0) {
				m.put("dynamicBlocksActiveCount", v.dynamicBlocksActiveCount());
			}
			if (v.dynamicBlocksBlockedRequests() > 0) {
				m.put("dynamicBlocksBlockedRequests", v.dynamicBlocksBlockedRequests());
			}
			if (v.dynamicUaBlocksActiveCount() > 0) {
				m.put("dynamicUaBlocksActiveCount", v.dynamicUaBlocksActiveCount());
			}
			if (v.dynamicUaBlocksBlockedRequests() > 0) {
				m.put("dynamicUaBlocksBlockedRequests", v.dynamicUaBlocksBlockedRequests());
			}
			if (v.dynamicUaBlocksBypassedRequests() > 0) {
				m.put("dynamicUaBlocksBypassedRequests", v.dynamicUaBlocksBypassedRequests());
			}
			if (!v.mitigationBypassPrivateIPs()) {
				m.put("mitigationBypassPrivateIPs", false);
			}
			if (v.mitigationBypassIPs() != null && !v.mitigationBypassIPs().isBlank()) {
				m.put("mitigationBypassIPs", abbreviateValveValue(v.mitigationBypassIPs(), v.serverId(), compactLongPatterns));
			}
		}
		return m;
	}

	private static Map<String, Object> compactAdvisorFinding(AdvisorFinding f) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("id", f.id());
		m.put("category", f.category());
		m.put("severity", f.severity());
		m.put("title", f.title());
		m.put("serverId", f.serverId());
		m.put("valveName", f.valveName());
		m.put("targetSubnet", f.targetSubnet());
		m.put("entityName", f.entityName());
		m.put("clientType", f.clientType());
		m.put("totalRequests", f.totalRequests());
		m.put("blockedRequests", f.blockedRequests());
		m.put("blockPercentage", f.blockPercentage());
		m.put("peakRequestsPerClient", f.peakRequestsPerClient());
		if (f.currentLimit() != null) {
			m.put("currentLimit", f.currentLimit());
		}
		if (f.currentSlotLength() != null) {
			m.put("currentSlotLength", f.currentSlotLength());
		}
		String exp = f.explanation();
		if (exp != null && exp.length() > 260) {
			exp = exp.substring(0, 260) + "…";
		}
		m.put("explanation", exp);
		String rec = f.recommendation();
		if (rec != null && rec.length() > 140) {
			rec = rec.substring(0, 140) + "…";
		}
		m.put("recommendation", rec);
		return m;
	}

	private static Map<String, Object> compactAnnotationSummary(NetworkAnnotation a) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("targetType", a.targetType());
		m.put("targetKey", a.targetKey());
		m.put("asn", a.asn());
		m.put("subnetGroup", a.subnetGroup());
		m.put("verdict", a.verdict());
		String md = a.noteMarkdown();
		if (md != null && md.length() > 200) {
			md = md.substring(0, 200) + "... [truncated]";
		}
		m.put("noteMarkdown", md);
		m.put("updatedAt", a.updatedAt());
		return m;
	}

	private static Map<String, Object> objectSchema(Map<String, Object> properties, List<String> required) {
		Map<String, Object> schema = new LinkedHashMap<>();
		schema.put("type", "object");
		schema.put("properties", properties);
		schema.put("additionalProperties", false);
		if (required != null && !required.isEmpty()) {
			schema.put("required", required);
		}
		return schema;
	}

	private static Map<String, Object> orderedProps(Object... kv) {
		Map<String, Object> props = new LinkedHashMap<>();
		for (int i = 0; i + 1 < kv.length; i += 2) {
			props.put(String.valueOf(kv[i]), kv[i + 1]);
		}
		return props;
	}

	private static Map<String, Object> dateWindowProp() {
		return strProp("Optional UTC calendar date YYYY-MM-DD (e.g. 2026-12-03). Evaluates that full day [00:00Z..24:00Z) without manual referenceTime math.");
	}

	private static Map<String, Object> strProp(String description) {
		return Map.of("type", "string", "description", description);
	}

	private static Map<String, Object> detailProp() {
		return enumProp(DETAIL_LEVELS, "summary",
				"Output verbosity: 'summary' (default, compact) or 'full' (includes complete raw records).");
	}

	private static Map<String, Object> enumProp(List<String> values, String defaultVal, String description) {
		Map<String, Object> prop = new LinkedHashMap<>();
		prop.put("type", "string");
		prop.put("enum", values);
		if (defaultVal != null) {
			prop.put("default", defaultVal);
		}
		prop.put("description", description);
		return prop;
	}

	private static Map<String, Object> boundedIntProp(int min, int max, Integer defaultVal, String description) {
		Map<String, Object> prop = new LinkedHashMap<>();
		prop.put("type", "integer");
		prop.put("minimum", min);
		prop.put("maximum", max);
		if (defaultVal != null) {
			prop.put("default", defaultVal);
		}
		prop.put("description", description);
		return prop;
	}

	private static Map<String, Object> boolProp(String description) {
		return Map.of("type", "boolean", "description", description);
	}

	private static Map<String, Object> strArrayProp(String description) {
		return Map.of(
				"type", "array",
				"items", Map.of("type", "string"),
				"description", description
		);
	}

	private static Map<String, Object> enumArrayProp(List<String> values, String description) {
		return Map.of(
				"type", "array",
				"items", Map.of("type", "string", "enum", values),
				"description", description
		);
	}

	private static String asString(Object val) {
		if (val == null) {
			return null;
		}
		String s = String.valueOf(val).trim();
		return s.isEmpty() ? null : s;
	}

	private static String asStringOrDefault(Object val, String defaultValue) {
		String s = asString(val);
		return s != null ? s : defaultValue;
	}

	private static Integer asInteger(Object val) {
		if (val == null) {
			return null;
		}
		if (val instanceof Number n) {
			return n.intValue();
		}
		String s = String.valueOf(val).trim();
		if (s.isEmpty()) {
			return null;
		}
		try {
			return Integer.parseInt(s);
		} catch (NumberFormatException e) {
			throw new IllegalArgumentException("Invalid integer parameter: " + val);
		}
	}

	private static Long asLong(Object val) {
		if (val == null) {
			return null;
		}
		if (val instanceof Number n) {
			return n.longValue();
		}
		String s = String.valueOf(val).trim();
		if (s.isEmpty()) {
			return null;
		}
		try {
			return Long.parseLong(s);
		} catch (NumberFormatException e) {
			throw new IllegalArgumentException("Invalid numeric parameter: " + val);
		}
	}

	private static int boundedInt(Object val, int defaultVal, int min, int max) {
		Integer parsed = asInteger(val);
		if (parsed == null) {
			return defaultVal;
		}
		return Math.max(min, Math.min(max, parsed));
	}

	private static boolean asBoolean(Object val, boolean defaultVal) {
		if (val == null) {
			return defaultVal;
		}
		if (val instanceof Boolean b) {
			return b;
		}
		String s = String.valueOf(val).trim().toLowerCase(Locale.ROOT);
		return "true".equals(s) || "1".equals(s) || "yes".equals(s);
	}

	private static List<String> asStringList(Object val) {
		if (val == null) {
			return null;
		}
		List<String> list = new ArrayList<>();
		if (val instanceof Collection<?> coll) {
			for (Object item : coll) {
				if (item != null && !String.valueOf(item).isBlank()) {
					list.add(String.valueOf(item).trim());
				}
			}
			return list.isEmpty() ? null : list;
		}

		String single = String.valueOf(val).trim();
		if (single.isEmpty()) {
			return null;
		}
		// Coerce JSON-encoded string arrays emitted by OpenAI/XML bridge wrappers (e.g. "[\"node-01\"]")
		if (single.startsWith("[") || single.endsWith("]")) {
			JsonNode arrayNode;
			try {
				arrayNode = JSON_PARSER.readTree(single);
			} catch (Exception e) {
				throw new IllegalArgumentException("Malformed JSON array argument: " + single);
			}
			if (arrayNode == null || !arrayNode.isArray()) {
				throw new IllegalArgumentException("Expected a JSON array of strings, got: " + single);
			}
			for (JsonNode item : arrayNode) {
				if (item == null || item.isNull()) {
					continue;
				}
				if (item.isContainerNode()) {
					throw new IllegalArgumentException("Array argument elements must be scalar strings, got: " + item);
				}
				String s = item.asText().trim();
				if (!s.isEmpty()) {
					list.add(s);
				}
			}
			return list.isEmpty() ? null : list;
		}

		for (String part : single.split(",")) {
			if (!part.isBlank()) {
				list.add(part.trim());
			}
		}
		return list.isEmpty() ? null : list;
	}

	private static List<String> asEnumStringList(Object val, List<String> allowedValues, String paramName) {
		List<String> parsed = asStringList(val);
		if (parsed == null) {
			return null;
		}
		List<String> normalized = new ArrayList<>(parsed.size());
		for (String item : parsed) {
			String upper = item.toUpperCase(Locale.ROOT);
			if (!allowedValues.contains(upper)) {
				throw new IllegalArgumentException(
						"Invalid value '" + item + "' for '" + paramName + "'. Allowed values: "
								+ String.join(", ", allowedValues));
			}
			normalized.add(upper);
		}
		return normalized;
	}

	private static <E extends Enum<E>> E parseEnum(Object raw, Class<E> enumType) {
		String s = asString(raw);
		if (s == null) {
			return null;
		}
		try {
			return Enum.valueOf(enumType, s.toUpperCase(Locale.ROOT));
		} catch (IllegalArgumentException e) {
			throw new IllegalArgumentException("Invalid value '" + s + "' for " + enumType.getSimpleName());
		}
	}
}
