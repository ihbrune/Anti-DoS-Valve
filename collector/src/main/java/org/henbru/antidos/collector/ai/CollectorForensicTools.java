package org.henbru.antidos.collector.ai;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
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
import org.henbru.antidos.collector.model.MitigationRule;
import org.henbru.antidos.collector.model.MitigationUaRule;
import org.henbru.antidos.collector.model.MonitoredValve;
import org.henbru.antidos.collector.model.NetworkAnnotation;
import org.henbru.antidos.collector.model.SubnetProfile;
import org.henbru.antidos.collector.model.UserAgentAnalyticsDto;
import org.henbru.antidos.collector.model.UserAgentItemSummary;
import org.henbru.antidos.collector.report.DailyReportService;
import org.henbru.antidos.collector.storage.HeartbeatRepository;
import org.henbru.antidos.collector.storage.MonitoredValveRepository;
import org.henbru.antidos.collector.storage.SubnetRollupRepository;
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
	private static final DateTimeFormatter FALLBACK_UTC_FMT =
			DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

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
			boolean anchoredToSnapshotHorizon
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
		List<ToolSpec> tools = new ArrayList<>();

		tools.add(new ToolSpec(
				"get_collector_overview",
				"Collector & Fleet Overview",
				"Returns Collector runtime mode, SQL dialect, dataset timestamp horizon (auto-anchoring historical snapshots), monitored server heartbeats, active Valve configurations, window request/block/mark totals, and active mitigation rule counts.",
				objectSchema(Map.of(
						"hours", intProp("Lookback window in hours (default: 24, max: 720)."),
						"referenceTime", strProp("Optional ISO-8601 window end timestamp (e.g. 2026-11-22T15:00:00Z). Defaults to latest dataset timestamp on historical snapshots or current UTC time on live instances.")
				), List.of()),
				false,
				this::executeOverview
		));

		tools.add(new ToolSpec(
				"run_advisor_diagnostics",
				"Expert Rate-Limit & Threat Advisor",
				"Evaluates telemetry against 8 expert rules: blocked authenticated users, search engine collateral, unwhitelisted RFC 1918 subnets, corporate NAT vs. chameleon scrapers, datacenter scraping waves, stealth carpet attacks, and missing active sampling.",
				objectSchema(Map.of(
						"hours", intProp("Lookback window in hours (default: 24, max: 720)."),
						"referenceTime", strProp("Optional ISO-8601 window end timestamp."),
						"servers", strArrayProp("Optional filter list of server IDs."),
						"valves", strArrayProp("Optional filter list of Valve monitor names.")
				), List.of()),
				false,
				this::executeAdvisor
		));

		tools.add(new ToolSpec(
				"diagnose_block",
				"6-Stage Client Block Diagnosis",
				"Investigates why a specific IPv4/IPv6 address, CIDR range, User-Agent, or URL path (e.g. /portal/course/catalog) was blocked, marked, or bypassed across Valve regex rules, dynamic CIDR/UA mitigations, observed slot events, and subnet rollups.",
				objectSchema(Map.of(
						"ipAddress", strProp("Client IPv4/IPv6 address or CIDR range (e.g. 203.0.113.42 or 198.51.100.0/24)."),
						"userAgent", strProp("Full User-Agent header or substring."),
						"urlOrPath", strProp("Target URL or request path (e.g. /api/v1/search)."),
						"hours", intProp("Lookback window in hours (default: 24, max: 720)."),
						"referenceTime", strProp("Optional ISO-8601 window end timestamp."),
						"servers", strArrayProp("Optional filter list of server IDs."),
						"valves", strArrayProp("Optional filter list of Valve monitor names."),
						"assumeAuthenticated", boolProp("Simulate evaluation as an authenticated user session (default: false)."),
						"assumeReturningVisitor", boolProp("Simulate evaluation with a valid returning visitor cookie (default: false).")
				), List.of()),
				false,
				this::executeDiagnoseBlock
		));

		tools.add(new ToolSpec(
				"query_subnet_rollups",
				"Query Aggregated Subnet Rollups",
				"Queries persistent /24 (IPv4) and /64 (IPv6) time-bucket rollups with request counts, blocked/marked counts, distinct client cardinality, User-Agent diversity, returning cookie counts, authenticated counts, ASN, and client classification.",
				objectSchema(Map.of(
						"hours", intProp("Lookback window in hours (default: 24, max: 720)."),
						"referenceTime", strProp("Optional ISO-8601 window end timestamp."),
						"servers", strArrayProp("Optional filter list of server IDs."),
						"valves", strArrayProp("Optional filter list of Valve monitor names."),
						"subnetQuery", strProp("Optional subnet prefix or ASN organization substring."),
						"asn", intProp("Optional Autonomous System Number (e.g. 64512)."),
						"clientTypes", strArrayProp("Optional client classifications (DATACENTER, RESIDENTIAL, MOBILE, SEARCH_ENGINE, AI_CRAWLER, PRIVACY_RELAY, TOR_EXIT_NODE, PRIVATE_NETWORK)."),
						"limit", intProp("Maximum rows to return (default: 50, max: 200)."),
						"offset", intProp("Pagination offset (default: 0).")
				), List.of()),
				false,
				this::executeQuerySubnetRollups
		));

		tools.add(new ToolSpec(
				"query_subnet_profiles",
				"Query 30-Day Subnet Surge Profiles",
				"Queries 30-day behavioral subnet profiles with baseline daily averages, 24h surge multipliers, dormancy breakouts, and blocked/marked request totals.",
				objectSchema(Map.of(
						"pattern", strProp("Activity filter: ALL (default), HIGH_SURGE, DORMANT_BREAKOUT, RECENT_BLOCKS, CONSISTENT."),
						"minRequests24h", intProp("Minimum 24h request count filter."),
						"subnetQuery", strProp("Optional subnet CIDR or organization search query."),
						"asn", intProp("Optional Autonomous System Number (e.g. 64512)."),
						"asOrg", strProp("Optional ASN organization substring."),
						"clientTypes", strArrayProp("Optional client classification filter list."),
						"sortBy", strProp("Sort order: SURGE (default), REQUESTS_24H, BLOCKED_24H, TOTAL_REQUESTS, DORMANT."),
						"limit", intProp("Maximum profiles to return (default: 50, max: 200)."),
						"offset", intProp("Pagination offset (default: 0).")
				), List.of()),
				false,
				this::executeQuerySubnetProfiles
		));

		tools.add(new ToolSpec(
				"analyze_endpoints",
				"Endpoint Hotspot & URI Drilldown",
				"Analyzes top requested or attacked normalized application endpoints (stripping session matrix parameters), or performs a subnet/User-Agent origin drilldown on a single endpoint path.",
				objectSchema(Map.of(
						"hours", intProp("Lookback window in hours (default: 24, max: 720)."),
						"referenceTime", strProp("Optional ISO-8601 window end timestamp."),
						"servers", strArrayProp("Optional filter list of server IDs."),
						"valves", strArrayProp("Optional filter list of Valve monitor names."),
						"excludeInternal", boolProp("Exclude internal network traffic."),
						"excludeAutomated", boolProp("Exclude configured automated health/sync prefixes."),
						"status", strProp("Event status filter: ALL (default), BLOCKED, MARKED, ACTIVE."),
						"endpointDrilldown", strProp("Optional specific endpoint path (e.g. /portal/course/catalog) to inspect top originating subnets and User-Agents."),
						"method", strProp("HTTP method for endpointDrilldown (default: GET)."),
						"limit", intProp("Maximum endpoints to return (default: 30, max: 100).")
				), List.of()),
				false,
				this::executeAnalyzeEndpoints
		));

		tools.add(new ToolSpec(
				"analyze_user_agents",
				"User-Agent Forensics & 3-Pillar Heuristics",
				"Evaluates sampled User-Agents using browser family classification, version lag, Stage-0 immunity checks, and 3-pillar botnet heuristics (ultra-spread residential proxy, incident/mitigation correlation, datacenter concentration).",
				objectSchema(Map.of(
						"hours", intProp("Lookback window in hours (default: 24, max: 720)."),
						"referenceTime", strProp("Optional ISO-8601 window end timestamp."),
						"servers", strArrayProp("Optional filter list of server IDs."),
						"valves", strArrayProp("Optional filter list of Valve monitor names."),
						"suspiciousOnly", boolProp("Return only User-Agent items flagged as suspicious (default: false)."),
						"limit", intProp("Maximum User-Agent items to return (default: 30, max: 100).")
				), List.of()),
				false,
				this::executeAnalyzeUserAgents
		));

		tools.add(new ToolSpec(
				"list_network_notes_and_reports",
				"Operator Annotations & Daily Operational Reports",
				"Retrieves persistent operator network annotations (ASN/SUBNET verdicts and Markdown notes) plus recent daily operational report summaries or the full report Markdown for a specific YYYY-MM-DD date.",
				objectSchema(Map.of(
						"targetType", strProp("Optional annotation target filter: ASN or SUBNET."),
						"verdict", strProp("Optional verdict filter: LEGITIMATE, INTERNAL, SUSPICIOUS, MALICIOUS, INFO."),
						"query", strProp("Optional search query across annotations."),
						"includeRecentReports", intProp("Number of recent daily report summaries to include (default: 7, max: 30, 0 to skip)."),
						"reportDate", strProp("Optional specific date (YYYY-MM-DD) to load full daily report Markdown and operator note.")
				), List.of()),
				false,
				this::executeNotesAndReports
		));

		tools.add(new ToolSpec(
				"preflight_mitigation_check",
				"Read-Only Mitigation Preflight Check",
				"Performs a read-only dry-run safety check for candidate CIDR blocks and/or a User-Agent signature against collateral-damage guardrails (authenticated users, search engines, private subnets, protected overrides) and lists currently active dynamic rules.",
				objectSchema(Map.of(
						"cidrs", strArrayProp("Optional list of candidate IPv4/IPv6 addresses or CIDRs (e.g. [\"198.51.100.0/24\"]) to evaluate."),
						"userAgent", strProp("Optional raw User-Agent string (or '<EMPTY>') to evaluate for dynamic UA blocking.")
				), List.of()),
				false,
				this::executePreflightCheck
		));

		if (properties.getMcp().isSqlToolEnabled()) {
			tools.add(new ToolSpec(
					"execute_forensic_sql",
					"Execute Read-Only Forensic SQL Query",
					"Executes a single read-only SELECT or WITH SQL query against the Collector database in a strict read-only sandbox with query timeout and row limit. Read antidos://runtime/environment and antidos://schema/catalog (or DB_FORENSICS_GUIDE sections) first to check SQL dialect and snapshot timestamp bounds.",
					objectSchema(Map.of(
							"sql", strProp("Single read-only SELECT or WITH SQL query. Semicolon chaining, PRAGMA, DDL, and DML keywords are forbidden."),
							"limit", intProp("Maximum rows to return (default: " + properties.getMcp().getSqlMaxRows() + ", max: " + properties.getMcp().getSqlMaxRows() + ").")
					), List.of("sql")),
					false,
					this::executeForensicSql
			));
		}

		return tools;
	}

	public Optional<ToolSpec> findTool(String name) {
		if (name == null || name.isBlank()) {
			return Optional.empty();
		}
		String trimmed = name.trim();
		return listTools().stream().filter(t -> t.name().equals(trimmed)).findFirst();
	}

	public Object callTool(String name, Map<String, Object> arguments) {
		ToolSpec spec = findTool(name)
				.orElseThrow(() -> new IllegalArgumentException("Unknown forensic tool: " + name));
		Map<String, Object> safeArgs = arguments != null ? arguments : Map.of();
		return spec.handler().apply(safeArgs);
	}

	public ResolvedWindow resolveWindow(Map<String, Object> args, int defaultHours) {
		int hours = boundedInt(args.get("hours"), defaultHours, 1, 720);
		String refRaw = asString(args.get("referenceTime"));
		DatasetHorizon horizon = knowledgeProvider.resolveDatasetHorizon();

		Instant to;
		boolean anchored;
		if (refRaw != null) {
			to = parseInstantFlexible(refRaw);
			anchored = false;
		} else {
			to = horizon.recommendedReferenceTime();
			anchored = horizon.historicalSnapshot();
		}
		Instant from = to.minus(hours, ChronoUnit.HOURS);
		return new ResolvedWindow(from, to, hours, anchored);
	}

	private Object executeOverview(Map<String, Object> args) {
		DatasetHorizon horizon = knowledgeProvider.resolveDatasetHorizon();
		ResolvedWindow win = resolveWindow(args, 24);
		Timestamp fromTs = Timestamp.from(win.from());
		Timestamp toTs = Timestamp.from(win.to());

		long totalRequests = queryWindowTotalRequests(fromTs, toTs);
		long blockedRequests = queryWindowStatusRequests("BLOCKED", "blocked_counters", fromTs, toTs);
		long markedRequests = queryWindowStatusRequests("MARKED", "marked_counters", fromTs, toTs);
		long distinctBlockedClients = queryLong(
				"SELECT COUNT(DISTINCT client_key) FROM client_events WHERE status = 'BLOCKED' AND slot_time >= ? AND slot_time <= ?",
				fromTs, toTs);
		long distinctMarkedClients = queryLong(
				"SELECT COUNT(DISTINCT client_key) FROM client_events WHERE status = 'MARKED' AND slot_time >= ? AND slot_time <= ?",
				fromTs, toTs);

		List<EndpointHeartbeat> heartbeats = heartbeatRepository != null
				? heartbeatRepository.findAll()
				: List.of();
		List<MonitoredValve> valves = monitoredValveRepository != null
				? monitoredValveRepository.findAll()
				: List.of();
		List<MitigationRule> activeCidrRules = mitigationService != null
				? mitigationService.getActiveRules()
				: List.of();
		List<MitigationUaRule> activeUaRules = mitigationService != null
				? mitigationService.getActiveUaRules()
				: List.of();

		int onlineEndpoints = (int) heartbeats.stream().filter(EndpointHeartbeat::online).count();

		Map<String, Object> out = new LinkedHashMap<>();
		out.put("configuredMode", properties.getMode().name());
		out.put("effectiveMode", properties.getEffectiveMode().name());
		out.put("databaseDialect", sqlExecutor.getDialect());
		out.put("datasetHorizon", horizon);
		out.put("analysisWindow", win);
		out.put("windowMetrics", Map.of(
				"totalRequests", totalRequests,
				"totalBlockedRequests", blockedRequests,
				"distinctBlockedClients", distinctBlockedClients,
				"totalMarkedRequests", markedRequests,
				"distinctMarkedClients", distinctMarkedClients
		));
		out.put("fleetEndpoints", Map.of(
				"totalEndpoints", heartbeats.size(),
				"onlineEndpoints", onlineEndpoints,
				"offlineEndpoints", heartbeats.size() - onlineEndpoints,
				"endpoints", heartbeats
		));
		out.put("monitoredValvesCount", valves.size());
		out.put("monitoredValves", valves);
		out.put("activeMitigationsSummary", Map.of(
				"activeCidrRulesCount", activeCidrRules.size(),
				"activeUaRulesCount", activeUaRules.size()
		));
		return out;
	}

	private Object executeAdvisor(Map<String, Object> args) {
		if (advisorService == null) {
			throw new IllegalStateException("AdvisorService is not available.");
		}
		ResolvedWindow win = resolveWindow(args, 24);
		List<String> servers = asStringList(args.get("servers"));
		List<String> valves = asStringList(args.get("valves"));
		AdvisorReport report = advisorService.generateReport(win.hours(), win.to(), servers, valves);

		Map<String, Object> out = new LinkedHashMap<>();
		out.put("analysisWindow", win);
		out.put("criticalCount", report.criticalCount());
		out.put("warningCount", report.warningCount());
		out.put("infoCount", report.infoCount());
		out.put("recommendedAlwaysAllowedSubnets", report.recommendedAlwaysAllowedSubnets());
		out.put("consolidatedAlwaysAllowedRegex", report.consolidatedAlwaysAllowedRegex());
		out.put("consolidatedServerXmlSnippet", report.consolidatedServerXmlSnippet());
		out.put("findings", report.findings());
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

		ResolvedWindow win = resolveWindow(args, 24);
		List<String> servers = asStringList(args.get("servers"));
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
		out.put("blockedOrMarkedEventsSample", capList(report.blockedOrMarkedEvents(), MAX_DIAGNOSIS_EVENT_SAMPLES));
		out.put("activeEventsTotal", report.activeEvents() != null ? report.activeEvents().size() : 0);
		out.put("activeEventsSample", capList(report.activeEvents(), MAX_DIAGNOSIS_EVENT_SAMPLES));
		out.put("matchedRollups", capList(report.matchedRollups(), MAX_DIAGNOSIS_EVENT_SAMPLES));
		return out;
	}

	private Object executeQuerySubnetRollups(Map<String, Object> args) {
		if (subnetRollupRepository == null) {
			throw new IllegalStateException("SubnetRollupRepository is not available.");
		}
		ResolvedWindow win = resolveWindow(args, 24);
		List<String> servers = asStringList(args.get("servers"));
		List<String> valves = asStringList(args.get("valves"));
		String subnetQuery = asString(args.get("subnetQuery"));
		Long asn = asLong(args.get("asn"));
		List<String> clientTypes = asStringList(args.get("clientTypes"));
		int limit = boundedInt(args.get("limit"), 50, 1, 200);
		int offset = boundedInt(args.get("offset"), 0, 0, 100_000);

		List<ClientSubnetRollup> rollups = subnetRollupRepository.findRollupsFiltered(
				servers, valves, win.from(), win.to(), subnetQuery, asn, clientTypes, limit, offset);
		long totalCount = subnetRollupRepository.countRollupsFiltered(
				servers, valves, win.from(), win.to(), subnetQuery, asn, clientTypes);

		Map<String, Object> out = new LinkedHashMap<>();
		out.put("analysisWindow", win);
		out.put("totalCount", totalCount);
		out.put("returnedCount", rollups.size());
		out.put("limit", limit);
		out.put("offset", offset);
		out.put("rollups", rollups);
		return out;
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
		List<String> clientTypes = asStringList(args.get("clientTypes"));
		String sortBy = asStringOrDefault(args.get("sortBy"), "SURGE");
		int limit = boundedInt(args.get("limit"), 50, 1, 200);
		int offset = boundedInt(args.get("offset"), 0, 0, 100_000);

		List<SubnetProfile> profiles = subnetProfileService.findProfilesFiltered(
				pattern, minReq, subnetQuery, asn, asOrg, clientTypes, sortBy, limit, offset);
		long total = subnetProfileService.countProfilesFiltered(
				pattern, minReq, subnetQuery, asn, asOrg, clientTypes);

		Map<String, Object> out = new LinkedHashMap<>();
		out.put("freshness", subnetProfileService.getProfileFreshness());
		out.put("stats", subnetProfileService.getProfileStats());
		out.put("totalMatchingProfiles", total);
		out.put("returnedCount", profiles.size());
		out.put("limit", limit);
		out.put("offset", offset);
		out.put("profiles", profiles);
		return out;
	}

	private Object executeAnalyzeEndpoints(Map<String, Object> args) {
		if (endpointAnalyticsService == null) {
			throw new IllegalStateException("EndpointAnalyticsService is not available.");
		}
		ResolvedWindow win = resolveWindow(args, 24);
		List<String> servers = asStringList(args.get("servers"));
		List<String> valves = asStringList(args.get("valves"));
		String drilldownPath = asString(args.get("endpointDrilldown"));

		if (drilldownPath != null && !drilldownPath.isBlank()) {
			String method = asStringOrDefault(args.get("method"), "GET");
			EndpointAnalyticsService.EndpointDrilldownDto drilldown =
					endpointAnalyticsService.getEndpointDrilldown(drilldownPath, method, win.hours(), win.to(), servers, valves);
			Map<String, Object> out = new LinkedHashMap<>();
			out.put("analysisWindow", win);
			out.put("drilldown", drilldown);
			return out;
		}

		boolean effExcludeAutomated = args.get("excludeAutomated") != null
				? asBoolean(args.get("excludeAutomated"), true)
				: properties.getEndpointAnalytics().isDefaultExcludeAutomated();
		boolean effExcludeInternal = args.get("excludeInternal") != null
				? asBoolean(args.get("excludeInternal"), false)
				: properties.getEndpointAnalytics().isDefaultExcludeInternal();
		String status = asStringOrDefault(args.get("status"), "ALL");
		int limit = boundedInt(args.get("limit"), 30, 1, 100);

		EndpointAnalyticsService.EndpointAnalyticsDashboard dashboard =
				endpointAnalyticsService.getEndpointAnalytics(
						win.hours(), win.to(), servers, valves, effExcludeInternal, effExcludeAutomated, status, limit);

		Map<String, Object> out = new LinkedHashMap<>();
		out.put("analysisWindow", win);
		out.put("dashboard", dashboard);
		return out;
	}

	private Object executeAnalyzeUserAgents(Map<String, Object> args) {
		if (analyticsService == null) {
			throw new IllegalStateException("AnalyticsService is not available.");
		}
		ResolvedWindow win = resolveWindow(args, 24);
		List<String> servers = asStringList(args.get("servers"));
		List<String> valves = asStringList(args.get("valves"));
		boolean suspiciousOnly = asBoolean(args.get("suspiciousOnly"), false);
		int limit = boundedInt(args.get("limit"), 30, 1, 100);

		UserAgentAnalyticsDto dto = analyticsService.getUserAgentAnalytics(
				win.hours(), win.from(), win.to(), servers, valves);
		List<UserAgentItemSummary> filteredItems = dto.userAgents() == null ? List.of() : dto.userAgents().stream()
				.filter(item -> !suspiciousOnly || item.isSuspicious())
				.limit(limit)
				.toList();

		Map<String, Object> out = new LinkedHashMap<>();
		out.put("analysisWindow", win);
		out.put("totalSampledRequests", dto.totalSampledRequests());
		out.put("totalSampledEvents", dto.totalSampledEvents());
		out.put("distinctUserAgents", dto.distinctUserAgents());
		out.put("hasLowSamplingConfidence", dto.hasLowSamplingConfidence());
		out.put("confidenceMessage", dto.confidenceMessage());
		out.put("indicatorStats", dto.indicatorStats());
		out.put("families", dto.families());
		out.put("returnedItemsCount", filteredItems.size());
		out.put("userAgents", filteredItems);
		return out;
	}

	private Object executeNotesAndReports(Map<String, Object> args) {
		Map<String, Object> out = new LinkedHashMap<>();

		if (networkAnnotationService != null) {
			AnnotationTargetType targetType = parseEnum(args.get("targetType"), AnnotationTargetType.class);
			AnnotationVerdict verdict = parseEnum(args.get("verdict"), AnnotationVerdict.class);
			String query = asString(args.get("query"));
			List<NetworkAnnotation> notes = networkAnnotationService.getAnnotationsFiltered(targetType, verdict, query, "updated");
			out.put("annotationsTotalCount", networkAnnotationService.getTotalCount());
			out.put("annotationsVerdictCounts", networkAnnotationService.getVerdictCounts());
			out.put("annotationsReturnedCount", notes.size());
			out.put("annotations", capList(notes, 100));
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
				Optional<DailyReport> reportOpt = dailyReportService.getReport(cleanDate);
				Optional<DailyReportNote> noteOpt = dailyReportService.getNote(cleanDate);
				out.put("requestedReportDate", cleanDate);
				out.put("reportDetail", reportOpt.orElse(null));
				out.put("reportOperatorNote", noteOpt.orElse(null));
			}
		}

		return out;
	}

	private Object executePreflightCheck(Map<String, Object> args) {
		if (mitigationService == null) {
			throw new IllegalStateException("MitigationService is not available.");
		}
		List<String> cidrs = asStringList(args.get("cidrs"));
		String ua = asString(args.get("userAgent"));

		Map<String, Object> out = new LinkedHashMap<>();
		if (cidrs != null && !cidrs.isEmpty()) {
			out.put("cidrPreflight", mitigationService.evaluatePreflight(cidrs));
		}
		if (ua != null) {
			out.put("userAgentPreflight", mitigationService.evaluateUaPreflight(ua));
		}
		List<MitigationRule> activeCidrs = mitigationService.getActiveRules();
		List<MitigationUaRule> activeUas = mitigationService.getActiveUaRules();
		out.put("activeCidrRulesCount", activeCidrs.size());
		out.put("activeCidrRules", capList(activeCidrs, 50));
		out.put("activeUaRulesCount", activeUas.size());
		out.put("activeUaRules", capList(activeUas, 50));
		out.put("aiGuardrailsPolicy", Map.of(
				"minIpv4Prefix", properties.getSecurity().getAiGuardrails().getMinIpv4Prefix(),
				"minIpv6Prefix", properties.getSecurity().getAiGuardrails().getMinIpv6Prefix(),
				"maxTtlMinutes", properties.getSecurity().getAiGuardrails().getMaxTtlMinutes(),
				"maxBlocksPerHour", properties.getSecurity().getAiGuardrails().getMaxBlocksPerHour(),
				"allowAsnBatchBlock", properties.getSecurity().getAiGuardrails().isAllowAsnBatchBlock()
		));
		return out;
	}

	private Object executeForensicSql(Map<String, Object> args) {
		String sql = asString(args.get("sql"));
		Integer limit = asInteger(args.get("limit"));
		return sqlExecutor.executeQuery(sql, limit);
	}

	private long queryWindowTotalRequests(Timestamp fromTs, Timestamp toTs) {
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
				    WHERE s.start_time >= ? AND s.start_time <= ?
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
		return queryLong(sql, fromTs, toTs);
	}

	private long queryWindowStatusRequests(String eventStatus, String snapshotColumn, Timestamp fromTs, Timestamp toTs) {
		long eventSum = queryLong(
				"SELECT COALESCE(SUM(request_count), 0) FROM client_events WHERE status = ? AND slot_time >= ? AND slot_time <= ?",
				eventStatus, fromTs, toTs);
		long snapshotSum = queryLong(
				"SELECT COALESCE(SUM(" + snapshotColumn + "), 0) FROM slot_snapshots WHERE start_time >= ? AND start_time <= ?",
				fromTs, toTs);
		return Math.max(eventSum, snapshotSum);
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

	private static <T> List<T> capList(List<T> list, int max) {
		if (list == null || list.isEmpty()) {
			return List.of();
		}
		return list.size() <= max ? list : list.subList(0, max);
	}

	private static Map<String, Object> objectSchema(Map<String, Object> properties, List<String> required) {
		Map<String, Object> schema = new LinkedHashMap<>();
		schema.put("type", "object");
		schema.put("properties", properties);
		if (required != null && !required.isEmpty()) {
			schema.put("required", required);
		}
		return schema;
	}

	private static Map<String, Object> strProp(String description) {
		return Map.of("type", "string", "description", description);
	}

	private static Map<String, Object> intProp(String description) {
		return Map.of("type", "integer", "description", description);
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
		try {
			return Integer.parseInt(String.valueOf(val).trim());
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
		try {
			return Long.parseLong(String.valueOf(val).trim());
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
		} else {
			String single = String.valueOf(val).trim();
			if (!single.isEmpty()) {
				for (String part : single.split(",")) {
					if (!part.isBlank()) {
						list.add(part.trim());
					}
				}
			}
		}
		return list.isEmpty() ? null : list;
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
