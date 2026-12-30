package org.henbru.antidos.collector.web;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

import org.henbru.antidos.collector.docs.DocumentationService;
import org.henbru.antidos.collector.model.ClientEvent;
import org.henbru.antidos.collector.model.EndpointHeartbeat;
import org.henbru.antidos.collector.model.FleetSummary;
import org.henbru.antidos.collector.model.PollEventLog;
import org.henbru.antidos.collector.model.SlotSnapshot;
import org.henbru.antidos.collector.model.TopOffenderSummary;
import org.henbru.antidos.collector.storage.ClientEventRepository;
import org.henbru.antidos.collector.storage.HeartbeatRepository;
import org.henbru.antidos.collector.storage.PollEventLogRepository;
import org.henbru.antidos.collector.storage.SlotSnapshotRepository;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

import com.fasterxml.jackson.core.JsonProcessingException;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Controller serving the main Web UI, specialized forensic investigation views, and dynamic HTMX fragments.
 */
@Controller
@org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication
@SuppressWarnings("null")
public class DashboardController {

	private static final DateTimeFormatter LOCAL_DT_FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm");

	private final HeartbeatRepository heartbeatRepository;
	private final SlotSnapshotRepository slotSnapshotRepository;
	private final ClientEventRepository clientEventRepository;
	private final PollEventLogRepository pollEventLogRepository;
	private final org.henbru.antidos.collector.storage.SubnetRollupRepository subnetRollupRepository;
	private final DocumentationService documentationService;
	private final org.henbru.antidos.collector.config.CollectorProperties properties;
	private final org.henbru.antidos.collector.config.ValveRuleResolver valveRuleResolver;
	private final org.henbru.antidos.collector.storage.MonitoredValveRepository monitoredValveRepository;
	private final org.henbru.antidos.collector.aggregation.AnalyticsService analyticsService;
	private final com.fasterxml.jackson.databind.ObjectMapper objectMapper;
	private final org.henbru.antidos.collector.annotation.NetworkAnnotationService annotationService;
	private final org.henbru.antidos.collector.aggregation.SubnetProfileService subnetProfileService;
	private final org.henbru.antidos.collector.poller.CollectorPollerService collectorPollerService;
	private final org.henbru.antidos.collector.aggregation.RollupAggregationService rollupAggregationService;
	private final org.henbru.antidos.collector.aggregation.UserAgentMemoryService userAgentMemoryService;
	private final org.henbru.antidos.collector.aggregation.EndpointAnalyticsService endpointAnalyticsService;
	private final org.henbru.antidos.collector.diagnosis.BlockDiagnosisService blockDiagnosisService;
	private org.henbru.antidos.collector.aggregation.ServerResourceService serverResourceService;

	@org.springframework.beans.factory.annotation.Autowired(required = false)
	public void setServerResourceService(org.henbru.antidos.collector.aggregation.ServerResourceService serverResourceService) {
		this.serverResourceService = serverResourceService;
	}

	@org.springframework.beans.factory.annotation.Autowired
	public DashboardController(
			HeartbeatRepository heartbeatRepository,
			SlotSnapshotRepository slotSnapshotRepository,
			ClientEventRepository clientEventRepository,
			PollEventLogRepository pollEventLogRepository,
			org.henbru.antidos.collector.storage.SubnetRollupRepository subnetRollupRepository,
			DocumentationService documentationService,
			org.henbru.antidos.collector.config.CollectorProperties properties,
			org.henbru.antidos.collector.config.ValveRuleResolver valveRuleResolver,
			@org.springframework.beans.factory.annotation.Autowired(required = false)
			org.henbru.antidos.collector.storage.MonitoredValveRepository monitoredValveRepository,
			@org.springframework.beans.factory.annotation.Autowired(required = false)
			org.henbru.antidos.collector.aggregation.AnalyticsService analyticsService,
			@org.springframework.beans.factory.annotation.Autowired(required = false)
			com.fasterxml.jackson.databind.ObjectMapper objectMapper,
			@org.springframework.beans.factory.annotation.Autowired(required = false)
			org.henbru.antidos.collector.annotation.NetworkAnnotationService annotationService,
			@org.springframework.beans.factory.annotation.Autowired(required = false)
			org.henbru.antidos.collector.aggregation.SubnetProfileService subnetProfileService,
			@org.springframework.beans.factory.annotation.Autowired(required = false)
			org.henbru.antidos.collector.poller.CollectorPollerService collectorPollerService,
			@org.springframework.beans.factory.annotation.Autowired(required = false)
			org.henbru.antidos.collector.aggregation.RollupAggregationService rollupAggregationService,
			@org.springframework.beans.factory.annotation.Autowired(required = false)
			org.henbru.antidos.collector.aggregation.UserAgentMemoryService userAgentMemoryService,
			@org.springframework.beans.factory.annotation.Autowired(required = false)
			org.henbru.antidos.collector.aggregation.EndpointAnalyticsService endpointAnalyticsService,
			@org.springframework.beans.factory.annotation.Autowired(required = false)
			org.henbru.antidos.collector.diagnosis.BlockDiagnosisService blockDiagnosisService) {
		this.heartbeatRepository = heartbeatRepository;
		this.slotSnapshotRepository = slotSnapshotRepository;
		this.clientEventRepository = clientEventRepository;
		this.pollEventLogRepository = pollEventLogRepository;
		this.subnetRollupRepository = subnetRollupRepository;
		this.documentationService = documentationService;
		this.properties = properties;
		this.valveRuleResolver = valveRuleResolver != null ? valveRuleResolver : new org.henbru.antidos.collector.config.ValveRuleResolver(properties);
		this.monitoredValveRepository = monitoredValveRepository;
		this.analyticsService = analyticsService;
		this.objectMapper = objectMapper != null ? objectMapper : new com.fasterxml.jackson.databind.ObjectMapper().findAndRegisterModules();
		this.annotationService = annotationService;
		this.subnetProfileService = subnetProfileService;
		this.collectorPollerService = collectorPollerService;
		this.rollupAggregationService = rollupAggregationService;
		this.userAgentMemoryService = userAgentMemoryService;
		this.endpointAnalyticsService = endpointAnalyticsService;
		this.blockDiagnosisService = blockDiagnosisService;
	}

	public DashboardController(
			HeartbeatRepository heartbeatRepository,
			SlotSnapshotRepository slotSnapshotRepository,
			ClientEventRepository clientEventRepository,
			PollEventLogRepository pollEventLogRepository,
			org.henbru.antidos.collector.storage.SubnetRollupRepository subnetRollupRepository,
			DocumentationService documentationService,
			org.henbru.antidos.collector.config.CollectorProperties properties,
			org.henbru.antidos.collector.config.ValveRuleResolver valveRuleResolver) {
		this(heartbeatRepository, slotSnapshotRepository, clientEventRepository, pollEventLogRepository,
				subnetRollupRepository, documentationService, properties, valveRuleResolver, null, null, null, null, null, null, null, null, null, null);
	}

	public DashboardController(
			HeartbeatRepository heartbeatRepository,
			SlotSnapshotRepository slotSnapshotRepository,
			ClientEventRepository clientEventRepository,
			PollEventLogRepository pollEventLogRepository,
			org.henbru.antidos.collector.storage.SubnetRollupRepository subnetRollupRepository,
			DocumentationService documentationService,
			org.henbru.antidos.collector.config.CollectorProperties properties) {
		this(heartbeatRepository, slotSnapshotRepository, clientEventRepository, pollEventLogRepository,
				subnetRollupRepository, documentationService, properties, new org.henbru.antidos.collector.config.ValveRuleResolver(properties), null, null, null, null, null, null, null, null, null, null);
	}

	@org.springframework.web.bind.annotation.ModelAttribute("demoMode")
	public boolean demoMode() {
		return properties.isDemoMode();
	}

	@org.springframework.web.bind.annotation.ModelAttribute("asnAnnotations")
	public Map<Long, org.henbru.antidos.collector.model.NetworkAnnotation> asnAnnotations() {
		return annotationService != null ? annotationService.getAsnAnnotationMap() : Map.of();
	}

	@org.springframework.web.bind.annotation.ModelAttribute("subnetAnnotations")
	public Map<String, org.henbru.antidos.collector.model.NetworkAnnotation> subnetAnnotations() {
		return annotationService != null ? annotationService.getSubnetAnnotationMap() : Map.of();
	}

	@GetMapping("/")
	public String index(Model model) {
		populateDashboardModel(model);
		return "index";
	}

	@GetMapping("/help")
	public String helpPage(
			@RequestParam(name = "doc", defaultValue = "ui") String docKey,
			Model model) {
		DocumentationService.DocumentationPayload payload = documentationService.getDocumentation(docKey);
		model.addAttribute("activeDoc", payload.docKey());
		model.addAttribute("docTitle", payload.title());
		model.addAttribute("docHtml", payload.html());
		model.addAttribute("docToc", payload.tableOfContents());
		return "help";
	}

	@GetMapping("/fragments/help")
	public String helpFragment(
			@RequestParam(name = "doc", defaultValue = "ui") String docKey,
			@RequestParam(name = "section", required = false) String section,
			Model model) {
		if (section != null && !section.isBlank()) {
			String sectionHtml = documentationService.getSectionHtml(docKey, section);
			model.addAttribute("docHtml", sectionHtml);
			model.addAttribute("activeDoc", docKey);
			model.addAttribute("sectionAnchor", section);
			return "fragments/help-drawer :: drawerContent";
		}
		DocumentationService.DocumentationPayload payload = documentationService.getDocumentation(docKey);
		model.addAttribute("activeDoc", payload.docKey());
		model.addAttribute("docTitle", payload.title());
		model.addAttribute("docHtml", payload.html());
		model.addAttribute("docToc", payload.tableOfContents());
		return "help :: docContent";
	}

	@GetMapping("/fragments/stats-overview")
	public String statsOverviewFragment(Model model) {
		List<EndpointHeartbeat> heartbeats = heartbeatRepository.findAll();
		model.addAttribute("fleetSummary", buildFleetSummary(heartbeats));
		model.addAttribute("groupHealth", buildGroupHealth(heartbeats));
		return "fragments/stats-overview :: statsOverview";
	}

	@GetMapping("/analytics")
	public String analyticsPage(
			@RequestParam(name = "servers", required = false) List<String> servers,
			@RequestParam(name = "valves", required = false) List<String> valves,
			@RequestParam(name = "hours", defaultValue = "24") int hours,
			@RequestParam(name = "fromTime", required = false) String fromTime,
			@RequestParam(name = "toTime", required = false) String toTime,
			@RequestParam(name = "tab", defaultValue = "charts") String tab,
			@RequestParam(name = "scatterGroupBy", defaultValue = "SUBNET") String scatterGroupBy,
			@RequestParam(name = "scatterTrafficFilter", defaultValue = "ALL") String scatterTrafficFilter,
			@RequestParam(name = "scatterAuthFilter", defaultValue = "ALL") String scatterAuthFilter,
			@RequestParam(name = "excludeInternal", required = false) Boolean excludeInternal,
			@RequestParam(name = "excludeAutomated", required = false) Boolean excludeAutomated,
			@RequestParam(name = "endpointStatus", defaultValue = "ALL") String endpointStatus,
			Model model) {
		populateAnalyticsModel(servers, valves, hours, fromTime, toTime, tab, scatterGroupBy, scatterTrafficFilter, scatterAuthFilter, excludeInternal, excludeAutomated, endpointStatus, model);
		return "analytics";
	}

	@GetMapping("/fragments/analytics-overview")
	public String analyticsOverviewFragment(
			@RequestParam(name = "hours", defaultValue = "24") int hours,
			@RequestParam(name = "servers", required = false) List<String> servers,
			@RequestParam(name = "valves", required = false) List<String> valves,
			@RequestParam(name = "fromTime", required = false) String fromTime,
			@RequestParam(name = "toTime", required = false) String toTime,
			@RequestParam(name = "tab", defaultValue = "charts") String tab,
			@RequestParam(name = "scatterGroupBy", defaultValue = "SUBNET") String scatterGroupBy,
			@RequestParam(name = "scatterTrafficFilter", defaultValue = "ALL") String scatterTrafficFilter,
			@RequestParam(name = "scatterAuthFilter", defaultValue = "ALL") String scatterAuthFilter,
			@RequestParam(name = "excludeInternal", required = false) Boolean excludeInternal,
			@RequestParam(name = "excludeAutomated", required = false) Boolean excludeAutomated,
			@RequestParam(name = "endpointStatus", defaultValue = "ALL") String endpointStatus,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model) {
		pushPageUrlIfOnPage(request, response, "/analytics");
		populateAnalyticsModel(servers, valves, hours, fromTime, toTime, tab, scatterGroupBy, scatterTrafficFilter, scatterAuthFilter, excludeInternal, excludeAutomated, endpointStatus, model);
		return "fragments/analytics-overview :: analyticsCard";
	}

	@GetMapping("/analytics/endpoint-drilldown")
	public String endpointDrilldownModal(
			@RequestParam("endpoint") String endpoint,
			@RequestParam(name = "method", defaultValue = "GET") String method,
			@RequestParam(name = "hours", defaultValue = "24") int hours,
			@RequestParam(name = "servers", required = false) List<String> servers,
			@RequestParam(name = "valves", required = false) List<String> valves,
			Model model) {
		if (endpointAnalyticsService != null) {
			model.addAttribute("drilldown", endpointAnalyticsService.getEndpointDrilldown(endpoint, method, hours, servers, valves));
		}
		return "fragments/endpoint-drilldown-modal :: endpointDrilldownModal";
	}

	@GetMapping("/analytics/asn-drilldown")
	public String asnDrilldownModal(
			@RequestParam("asn") long asn,
			@RequestParam(name = "hours", defaultValue = "24") int hours,
			Model model) {
		if (analyticsService != null) {
			org.henbru.antidos.collector.model.AsnDrilldownDto drilldown = analyticsService.getAsnDrilldown(asn, hours);
			model.addAttribute("drilldown", drilldown);
		}
		return "fragments/asn-drilldown-modal :: asnDrilldownModal";
	}

	@GetMapping("/analytics/user-agent-drilldown")
	public String userAgentDrilldownModal(
			@RequestParam("ua") String userAgent,
			@RequestParam(name = "hours", defaultValue = "168") int hours,
			Model model) {
		if (userAgentMemoryService != null) {
			model.addAttribute("drilldown", userAgentMemoryService.getUserAgentDrilldown(userAgent, hours));
		} else if (analyticsService != null) {
			model.addAttribute("drilldown", analyticsService.getUserAgentDrilldown(userAgent, hours));
		}
		model.addAttribute("overrideOptions", org.henbru.antidos.collector.model.UserAgentManualOverride.values());
		model.addAttribute("versionPatternPreview",
				org.henbru.antidos.collector.aggregation.UserAgentPatternUtil.normalizeVersionPattern(userAgent));
		return "fragments/ua-drilldown-modal :: uaDrilldownModal";
	}

	@PostMapping("/analytics/user-agents/override")
	public String updateUserAgentOverride(
			@RequestParam("ua") String userAgent,
			@RequestParam("manualOverride") String manualOverrideStr,
			@RequestParam(name = "operatorNote", required = false) String operatorNote,
			@RequestParam(name = "applyToFutureVersions", defaultValue = "false") boolean applyToFutureVersions,
			@RequestParam(name = "hours", defaultValue = "168") int hours,
			HttpServletResponse response,
			Model model) {
		if (properties.isViewerMode() || !properties.canModifyOperationalData()
				|| org.henbru.antidos.collector.security.CollectorAuthContext.isAiAgent()) {
			if (response != null) {
				response.setStatus(org.springframework.http.HttpStatus.FORBIDDEN.value());
			}
			model.addAttribute("uaModalError", "Modifying User-Agent overrides is disabled in " + properties.getEffectiveMode() + " mode.");
			if (userAgentMemoryService != null) {
				model.addAttribute("drilldown", userAgentMemoryService.getUserAgentDrilldown(userAgent, hours));
			}
			model.addAttribute("overrideOptions", org.henbru.antidos.collector.model.UserAgentManualOverride.values());
			return "fragments/ua-drilldown-modal :: uaDrilldownModal";
		}

		try {
			org.henbru.antidos.collector.model.UserAgentManualOverride override =
					org.henbru.antidos.collector.model.UserAgentManualOverride.fromString(manualOverrideStr);
			String actor = org.henbru.antidos.collector.security.CollectorAuthContext.getEffectiveActor(
					properties.getMode().isOperator() ? "OPERATOR" : "ADMIN");
			if (userAgentMemoryService != null) {
				userAgentMemoryService.updateManualOverride(userAgent, override, operatorNote, actor, applyToFutureVersions);
				model.addAttribute("drilldown", userAgentMemoryService.getUserAgentDrilldown(userAgent, hours));
			}
			model.addAttribute("uaModalSuccess", "Saved override '" + override.displayName() + "' to persistent User-Agent memory.");
			if (response != null) {
				response.setHeader("HX-Trigger", "uaChanged");
			}
		} catch (Exception e) {
			model.addAttribute("uaModalError", "Failed to save User-Agent override: " + e.getMessage());
			if (userAgentMemoryService != null) {
				model.addAttribute("drilldown", userAgentMemoryService.getUserAgentDrilldown(userAgent, hours));
			}
		}
		model.addAttribute("overrideOptions", org.henbru.antidos.collector.model.UserAgentManualOverride.values());
		model.addAttribute("versionPatternPreview",
				org.henbru.antidos.collector.aggregation.UserAgentPatternUtil.normalizeVersionPattern(userAgent));
		return "fragments/ua-drilldown-modal :: uaDrilldownModal";
	}

	@PostMapping("/analytics/user-agents/settings")
	public String updateUserAgentHeuristicSettings(
			@RequestParam(name = "internalImmunityMinRatioPct", defaultValue = "5.0") double internalImmunityMinRatioPct,
			@RequestParam(name = "internalImmunityMinRequests", defaultValue = "100") long internalImmunityMinRequests,
			@RequestParam(name = "searchEngineImmunityMinRatioPct", defaultValue = "50.0") double searchEngineImmunityMinRatioPct,
			@RequestParam(name = "authImmunityMinSampleRatioPct", defaultValue = "1.0") double authImmunityMinSampleRatioPct,
			@RequestParam(name = "authImmunityMinSlotRatioPct", defaultValue = "2.0") double authImmunityMinSlotRatioPct,
			@RequestParam(name = "spreadMinRequests", defaultValue = "10000") long spreadMinRequests,
			@RequestParam(name = "spreadMinSubnets", defaultValue = "200") int spreadMinSubnets,
			@RequestParam(name = "spreadMinAsns", defaultValue = "30") int spreadMinAsns,
			@RequestParam(name = "spreadMaxAvgSlotRequests", defaultValue = "10.0") double spreadMaxAvgSlotRequests,
			@RequestParam(name = "spreadMinVersionLagMajors", defaultValue = "2") int spreadMinVersionLagMajors,
			@RequestParam(name = "correlatedMinRequests", defaultValue = "2000") long correlatedMinRequests,
			@RequestParam(name = "correlatedMinIncidentRatioPct", defaultValue = "30.0") double correlatedMinIncidentRatioPct,
			@RequestParam(name = "correlatedMinMitigatedAsnRatioPct", defaultValue = "40.0") double correlatedMinMitigatedAsnRatioPct,
			@RequestParam(name = "correlatedMinUaMismatchRatioPct", defaultValue = "20.0") double correlatedMinUaMismatchRatioPct,
			@RequestParam(name = "datacenterMinRequests", defaultValue = "5000") long datacenterMinRequests,
			@RequestParam(name = "datacenterMinRatioPct", defaultValue = "80.0") double datacenterMinRatioPct,
			@RequestParam(name = "hours", defaultValue = "24") int hours,
			@RequestParam(name = "servers", required = false) List<String> servers,
			@RequestParam(name = "valves", required = false) List<String> valves,
			HttpServletResponse response,
			Model model) {
		if (!properties.canPerformSystemAdmin()
				|| org.henbru.antidos.collector.security.CollectorAuthContext.isAiAgent()) {
			if (response != null) {
				response.setStatus(org.springframework.http.HttpStatus.FORBIDDEN.value());
			}
			model.addAttribute("uaFeedbackError",
					"Updating User-Agent heuristic thresholds requires FULL admin mode (current: " + properties.getEffectiveMode() + ").");
			populateAnalyticsModel(servers, valves, hours, null, null, "useragents", "SUBNET", "ALL", "ALL", model);
			return "fragments/analytics-overview :: analyticsCard";
		}

		try {
			if (userAgentMemoryService != null) {
				String actor = org.henbru.antidos.collector.security.CollectorAuthContext.getEffectiveActor("ADMIN");
				var next = new org.henbru.antidos.collector.model.EffectiveUaHeuristicSettings(
						internalImmunityMinRatioPct,
						internalImmunityMinRequests,
						searchEngineImmunityMinRatioPct,
						authImmunityMinSampleRatioPct,
						authImmunityMinSlotRatioPct,
						spreadMinRequests,
						spreadMinSubnets,
						spreadMinAsns,
						spreadMaxAvgSlotRequests,
						spreadMinVersionLagMajors,
						correlatedMinRequests,
						correlatedMinIncidentRatioPct,
						correlatedMinMitigatedAsnRatioPct,
						correlatedMinUaMismatchRatioPct,
						datacenterMinRequests,
						datacenterMinRatioPct,
						true
				);
				userAgentMemoryService.updateSettings(next, actor);
				model.addAttribute("uaFeedbackSuccess", "User-Agent 3-pillar heuristic & immunity thresholds saved to system_settings.");
			}
		} catch (Exception e) {
			model.addAttribute("uaFeedbackError", "Failed to save User-Agent heuristic thresholds: " + e.getMessage());
		}
		populateAnalyticsModel(servers, valves, hours, null, null, "useragents", "SUBNET", "ALL", "ALL", model);
		return "fragments/analytics-overview :: analyticsCard";
	}

	@PostMapping("/analytics/user-agents/settings/reset")
	public String resetUserAgentHeuristicSettings(
			@RequestParam(name = "hours", defaultValue = "24") int hours,
			@RequestParam(name = "servers", required = false) List<String> servers,
			@RequestParam(name = "valves", required = false) List<String> valves,
			HttpServletResponse response,
			Model model) {
		if (!properties.canPerformSystemAdmin()
				|| org.henbru.antidos.collector.security.CollectorAuthContext.isAiAgent()) {
			if (response != null) {
				response.setStatus(org.springframework.http.HttpStatus.FORBIDDEN.value());
			}
			model.addAttribute("uaFeedbackError",
					"Resetting User-Agent heuristic thresholds requires FULL admin mode (current: " + properties.getEffectiveMode() + ").");
			populateAnalyticsModel(servers, valves, hours, null, null, "useragents", "SUBNET", "ALL", "ALL", model);
			return "fragments/analytics-overview :: analyticsCard";
		}
		try {
			if (userAgentMemoryService != null) {
				String actor = org.henbru.antidos.collector.security.CollectorAuthContext.getEffectiveActor("ADMIN");
				userAgentMemoryService.resetToDefaults(actor);
				model.addAttribute("uaFeedbackSuccess", "User-Agent heuristic thresholds reset to YAML defaults.");
			}
		} catch (Exception e) {
			model.addAttribute("uaFeedbackError", "Failed to reset thresholds: " + e.getMessage());
		}
		populateAnalyticsModel(servers, valves, hours, null, null, "useragents", "SUBNET", "ALL", "ALL", model);
		return "fragments/analytics-overview :: analyticsCard";
	}

	private void populateAnalyticsModel(
			List<String> servers,
			List<String> valves,
			int hours,
			String fromStr,
			String toStr,
			String tab,
			String scatterGroupBy,
			String scatterTrafficFilter,
			String scatterAuthFilter,
			Model model) {
		boolean defAutomated = properties != null && properties.getEndpointAnalytics() != null && properties.getEndpointAnalytics().isDefaultExcludeAutomated();
		boolean defInternal = properties != null && properties.getEndpointAnalytics() != null && properties.getEndpointAnalytics().isDefaultExcludeInternal();
		populateAnalyticsModel(servers, valves, hours, fromStr, toStr, tab, scatterGroupBy, scatterTrafficFilter, scatterAuthFilter, defInternal, defAutomated, "ALL", model);
	}

	private void populateAnalyticsModel(
			List<String> servers,
			List<String> valves,
			int hours,
			String fromStr,
			String toStr,
			String tab,
			String scatterGroupBy,
			String scatterTrafficFilter,
			String scatterAuthFilter,
			Boolean excludeInternal,
			Boolean excludeAutomated,
			String endpointStatus,
			Model model) {
		Instant fromTime = parseDateTime(fromStr);
		Instant toTime = parseDateTime(toStr);
		String effectiveGroupBy = ("ASN".equalsIgnoreCase(scatterGroupBy)) ? "ASN" : "SUBNET";
		String effectiveTraffic = (scatterTrafficFilter != null && !scatterTrafficFilter.isBlank()) ? scatterTrafficFilter.trim().toUpperCase() : "ALL";
		String effectiveAuth = (scatterAuthFilter != null && !scatterAuthFilter.isBlank()) ? scatterAuthFilter.trim().toUpperCase() : "ALL";

		boolean effExcludeAutomated = excludeAutomated != null ? excludeAutomated
				: (properties != null && properties.getEndpointAnalytics() != null && properties.getEndpointAnalytics().isDefaultExcludeAutomated());
		boolean effExcludeInternal = excludeInternal != null ? excludeInternal
				: (properties != null && properties.getEndpointAnalytics() != null && properties.getEndpointAnalytics().isDefaultExcludeInternal());

		String effectiveTab = (tab != null && !tab.isBlank()) ? tab.trim().toLowerCase() : "charts";

		if (analyticsService != null) {
			org.henbru.antidos.collector.model.AnalyticsDashboardDto analytics =
					analyticsService.getDashboardAnalytics(effectiveTab, hours, fromTime, toTime, servers, valves, effectiveGroupBy, effectiveTraffic, effectiveAuth, effExcludeInternal, effExcludeAutomated, endpointStatus);
			model.addAttribute("analytics", analytics);
			model.addAttribute("analyticsJson", toJson(analytics));
		}
		model.addAttribute("selectedHours", hours);
		model.addAttribute("activeTab", effectiveTab);
		model.addAttribute("scatterGroupBy", effectiveGroupBy);
		model.addAttribute("scatterTrafficFilter", effectiveTraffic);
		model.addAttribute("scatterAuthFilter", effectiveAuth);
		model.addAttribute("excludeInternal", effExcludeInternal);
		model.addAttribute("excludeAutomated", effExcludeAutomated);
		model.addAttribute("endpointStatus", endpointStatus != null ? endpointStatus : "ALL");
		model.addAttribute("availableServers", getAvailableServerIds());
		model.addAttribute("availableValves", getAvailableValveNames(servers));
		model.addAttribute("selectedServers", servers != null ? servers : List.of());
		model.addAttribute("selectedValves", valves != null ? valves : List.of());
	}

	@GetMapping("/fragments/fleet")
	public String fleetFragment(Model model) {
		List<EndpointHeartbeat> heartbeats = sortHeartbeatsByGroup(heartbeatRepository.findAll());
		model.addAttribute("heartbeats", heartbeats);
		model.addAttribute("fleetSummary", buildFleetSummary(heartbeats));
		model.addAttribute("groupHealth", buildGroupHealth(heartbeats));
		return "fragments/fleet :: fleetList";
	}

	@GetMapping("/fragments/top-offenders")
	public String topOffendersFragment(
			@RequestParam(name = "hours", defaultValue = "24") int hours,
			@RequestParam(name = "limit", defaultValue = "25") int limit,
			Model model) {
		Instant since = Instant.now().minus(hours, ChronoUnit.HOURS);
		List<TopOffenderSummary> offenders = clientEventRepository.findTopOffenders(since, limit);
		model.addAttribute("topOffenders", offenders);
		model.addAttribute("selectedHours", hours);
		return "fragments/top-offenders :: offenderTable";
	}

	@GetMapping("/fragments/recent-events")
	public String recentEventsFragment(
			@RequestParam(name = "serverId", required = false) String serverId,
			@RequestParam(name = "filterIp", required = false) String filterIp,
			@RequestParam(name = "status", required = false, defaultValue = "INCIDENTS") String status,
			@RequestParam(name = "limit", defaultValue = "50") int limit,
			Model model) {
		List<ClientEvent> events = clientEventRepository.findRecentEvents(serverId, filterIp, status, limit);
		model.addAttribute("recentEvents", events);
		model.addAttribute("selectedServer", serverId);
		model.addAttribute("filterIp", filterIp);
		model.addAttribute("selectedStatus", status);
		return "fragments/recent-events :: eventsTable";
	}

	@GetMapping("/events")
	public String eventsPage(
			@RequestParam(name = "tab", defaultValue = "incidents") String tab,
			@RequestParam(name = "servers", required = false) List<String> servers,
			@RequestParam(name = "valves", required = false) List<String> valves,
			@RequestParam(name = "from", required = false) String fromStr,
			@RequestParam(name = "to", required = false) String toStr,
			@RequestParam(name = "clientQuery", required = false) String clientQuery,
			@RequestParam(name = "clientTypes", required = false) List<String> clientTypes,
			@RequestParam(name = "asn", required = false) String asn,
			@RequestParam(name = "status", required = false) String status,
			@RequestParam(name = "limit", defaultValue = "50") int limit,
			@RequestParam(name = "ip", required = false) String diagIp,
			@RequestParam(name = "ua", required = false) String diagUa,
			@RequestParam(name = "url", required = false) String diagUrl,
			@RequestParam(name = "targetTime", required = false) String diagTargetTime,
			@RequestParam(name = "toleranceMinutes", defaultValue = "60") int diagToleranceMinutes,
			@RequestParam(name = "presetHours", defaultValue = "24") int diagPresetHours,
			@RequestParam(name = "server", required = false) String diagServer,
			@RequestParam(name = "valve", required = false) String diagValve,
			@RequestParam(name = "assumeAuth", defaultValue = "false") boolean diagAssumeAuth,
			@RequestParam(name = "assumeReturning", defaultValue = "false") boolean diagAssumeReturning,
			Model model) {
		List<org.henbru.antidos.collector.model.MonitoredValve> activeGlobalValves = monitoredValveRepository != null
				? monitoredValveRepository.findAllActive().stream()
						.filter(org.henbru.antidos.collector.model.MonitoredValve::isGlobalCounterScope)
						.sorted(java.util.Comparator.comparing(org.henbru.antidos.collector.model.MonitoredValve::serverId)
								.thenComparing(org.henbru.antidos.collector.model.MonitoredValve::valveName))
						.toList()
				: List.of();
		boolean hasGlobalValves = !activeGlobalValves.isEmpty();
		model.addAttribute("hasGlobalValves", hasGlobalValves);

		String activeTab;
		if ("diagnosis".equalsIgnoreCase(tab)) {
			activeTab = "diagnosis";
		} else if ("global".equalsIgnoreCase(tab) && hasGlobalValves) {
			activeTab = "global";
		} else {
			activeTab = "incidents";
		}
		model.addAttribute("activeTab", activeTab);
		if ("diagnosis".equals(activeTab)) {
			boolean runLookup = (diagIp != null && !diagIp.isBlank())
					|| (diagUa != null && !diagUa.isBlank())
					|| (diagUrl != null && !diagUrl.isBlank());
			populateDiagnosisModel(diagIp, diagUa, diagUrl, diagTargetTime, diagToleranceMinutes,
					diagPresetHours, diagServer, diagValve, diagAssumeAuth, diagAssumeReturning, runLookup, model);
		} else if ("global".equals(activeTab)) {
			populateGlobalValveHeadroomModel(activeGlobalValves, model);
		} else {
			populateEventsModel(servers, valves, fromStr, toStr, clientQuery, clientTypes, asn, status, limit, 0, model);
		}
		return "events";
	}

	public record GlobalValveHeadroomSummary(
			String serverId,
			String valveName,
			int allowedRequestsPerSlot,
			int slotLength,
			String relevantAuthScope,
			long totalSlots,
			long peak24h,
			Instant peak24hAt,
			double util24hPct,
			long availablePeak,
			Instant availablePeakAt,
			double availableUtilPct,
			Instant historyStartAt,
			Instant historyEndAt,
			String historySpanLabel,
			int bucketMinutes,
			long blockedSlots24h,
			long blockedSlotsAvailable,
			int historyPointCount
	) {}

	private static String formatHistorySpan(Instant start, Instant end) {
		if (start == null || end == null || !end.isAfter(start)) {
			return "No history";
		}
		long totalMinutes = java.time.Duration.between(start, end).toMinutes();
		if (totalMinutes < 60) {
			return Math.max(1, totalMinutes) + "m";
		}
		long hours = totalMinutes / 60;
		if (hours < 48) {
			return hours + "h";
		}
		long days = hours / 24;
		long remHours = hours % 24;
		return remHours > 0 ? days + "d " + remHours + "h" : days + "d";
	}

	private static int chooseHeadroomBucketMinutes(Instant start, Instant end) {
		if (start == null || end == null || !end.isAfter(start)) {
			return 15;
		}
		long hours = java.time.Duration.between(start, end).toHours();
		if (hours <= 6) {
			return 5;
		}
		if (hours <= 36) {
			return 15;
		}
		if (hours <= 72) {
			return 30;
		}
		return 60;
	}

	private void populateGlobalValveHeadroomModel(
			List<org.henbru.antidos.collector.model.MonitoredValve> globalValves,
			Model model) {
		Instant now = Instant.now();
		Instant since24h = now.minus(java.time.Duration.ofHours(24));
		Instant since7d = now.minus(java.time.Duration.ofDays(7));
		List<GlobalValveHeadroomSummary> summaries = new ArrayList<>();
		List<java.util.Map<String, Object>> chartPayloads = new ArrayList<>();
		for (int i = 0; i < globalValves.size(); i++) {
			var mv = globalValves.get(i);
			long[] cov = slotSnapshotRepository.queryGlobalValveCoverage(mv.serverId(), mv.valveName(), since24h, since7d);
			long totalSlots = cov[0];
			Instant historyStart = cov[1] > 0 ? Instant.ofEpochMilli(cov[1]) : null;
			Instant historyEnd = cov[2] > 0 ? Instant.ofEpochMilli(cov[2]) : null;
			long blockedCap = cov[3];
			long blocked24h = cov[4];

			long[] peak24 = slotSnapshotRepository.queryPeakSlot(mv.serverId(), mv.valveName(), since24h);
			long[] peakCap = slotSnapshotRepository.queryPeakSlot(mv.serverId(), mv.valveName(), since7d);
			double limit = Math.max(1, mv.allowedRequestsPerSlot());

			int bucketMinutes = chooseHeadroomBucketMinutes(historyStart, historyEnd);
			List<org.henbru.antidos.collector.storage.SlotSnapshotRepository.GlobalValveHistoryPoint> series =
					totalSlots > 0
							? slotSnapshotRepository.queryPeakHistorySeries(mv.serverId(), mv.valveName(), since7d, bucketMinutes)
							: List.of();
			String spanLabel = formatHistorySpan(historyStart, historyEnd);

			summaries.add(new GlobalValveHeadroomSummary(
					mv.serverId(),
					mv.valveName(),
					mv.allowedRequestsPerSlot(),
					mv.slotLength(),
					mv.relevantAuthScope(),
					totalSlots,
					peak24[0], peak24[1] > 0 ? Instant.ofEpochMilli(peak24[1]) : null, (peak24[0] * 100.0) / limit,
					peakCap[0], peakCap[1] > 0 ? Instant.ofEpochMilli(peakCap[1]) : null, (peakCap[0] * 100.0) / limit,
					historyStart,
					historyEnd,
					spanLabel,
					bucketMinutes,
					blocked24h,
					blockedCap,
					series.size()
			));

			java.util.Map<String, Object> chart = new java.util.LinkedHashMap<>();
			chart.put("canvasId", "globalValveChart-" + i);
			chart.put("title", mv.serverId() + " / " + mv.valveName());
			chart.put("limit", mv.allowedRequestsPerSlot());
			chart.put("slotLength", mv.slotLength());
			chart.put("bucketMinutes", bucketMinutes);
			chart.put("spanLabel", spanLabel);
			List<Long> timestamps = new ArrayList<>(series.size());
			List<Long> maxReqs = new ArrayList<>(series.size());
			List<Long> blockedPts = new ArrayList<>(series.size());
			for (var p : series) {
				timestamps.add(p.bucketStartMs());
				maxReqs.add(p.maxRequests());
				blockedPts.add(p.blockedSlots());
			}
			chart.put("timestamps", timestamps);
			chart.put("maxRequests", maxReqs);
			chart.put("blockedSlots", blockedPts);
			chartPayloads.add(chart);
		}
		model.addAttribute("globalValveHeadrooms", summaries);
		model.addAttribute("globalValveHeadroomJson", toJson(chartPayloads));
	}

	@GetMapping("/fragments/block-diagnosis")
	public String blockDiagnosisFragment(
			@RequestParam(name = "ip", required = false) String diagIp,
			@RequestParam(name = "ua", required = false) String diagUa,
			@RequestParam(name = "url", required = false) String diagUrl,
			@RequestParam(name = "targetTime", required = false) String diagTargetTime,
			@RequestParam(name = "toleranceMinutes", defaultValue = "60") int diagToleranceMinutes,
			@RequestParam(name = "presetHours", defaultValue = "24") int diagPresetHours,
			@RequestParam(name = "server", required = false) String diagServer,
			@RequestParam(name = "valve", required = false) String diagValve,
			@RequestParam(name = "assumeAuth", defaultValue = "false") boolean diagAssumeAuth,
			@RequestParam(name = "assumeReturning", defaultValue = "false") boolean diagAssumeReturning,
			jakarta.servlet.http.HttpServletResponse response,
			Model model) {
		populateDiagnosisModel(diagIp, diagUa, diagUrl, diagTargetTime, diagToleranceMinutes,
				diagPresetHours, diagServer, diagValve, diagAssumeAuth, diagAssumeReturning, true, model);
		if (response != null) {
			response.setHeader("HX-Push-Url", buildDiagnosisPushUrl(
					diagIp, diagUa, diagUrl, diagTargetTime, diagToleranceMinutes,
					diagPresetHours, diagServer, diagValve, diagAssumeAuth, diagAssumeReturning));
		}
		return "fragments/block-diagnosis :: diagnosisResults";
	}

	private void populateDiagnosisModel(
			String diagIp,
			String diagUa,
			String diagUrl,
			String diagTargetTime,
			int diagToleranceMinutes,
			int diagPresetHours,
			String diagServer,
			String diagValve,
			boolean diagAssumeAuth,
			boolean diagAssumeReturning,
			boolean runLookup,
			Model model) {
		int safePresetHours = Math.max(1, Math.min(diagPresetHours, 24 * 90));
		int safeToleranceMin = Math.max(5, Math.min(diagToleranceMinutes, 24 * 60));
		List<String> serverScope = (diagServer != null && !diagServer.isBlank()) ? List.of(diagServer.trim()) : List.of();
		List<String> valveScope = (diagValve != null && !diagValve.isBlank()) ? List.of(diagValve.trim()) : List.of();

		model.addAttribute("availableServers", getAvailableServerIds());
		model.addAttribute("availableValves", getAvailableValveNames(serverScope));
		model.addAttribute("diagIp", diagIp != null ? diagIp : "");
		model.addAttribute("diagUa", diagUa != null ? diagUa : "");
		model.addAttribute("diagUrl", diagUrl != null ? diagUrl : "");
		model.addAttribute("diagTargetTime", diagTargetTime != null ? diagTargetTime : "");
		model.addAttribute("diagToleranceMinutes", safeToleranceMin);
		model.addAttribute("diagPresetHours", safePresetHours);
		model.addAttribute("diagServer", diagServer != null ? diagServer : "");
		model.addAttribute("diagValve", diagValve != null ? diagValve : "");
		model.addAttribute("diagAssumeAuth", diagAssumeAuth);
		model.addAttribute("diagAssumeReturning", diagAssumeReturning);

		if (runLookup && blockDiagnosisService != null) {
			Instant referenceTime = parseDateTime(diagTargetTime);
			Instant now = Instant.now();
			Instant windowStart;
			Instant windowEnd;
			if (referenceTime != null) {
				windowStart = referenceTime.minusSeconds(safeToleranceMin * 60L);
				windowEnd = referenceTime.plusSeconds(safeToleranceMin * 60L);
			} else {
				windowEnd = now;
				windowStart = now.minusSeconds(safePresetHours * 3600L);
			}
			var request = new org.henbru.antidos.collector.diagnosis.BlockDiagnosisRequest(
					diagIp, diagUa, diagUrl, windowStart, windowEnd, referenceTime,
					serverScope, valveScope, diagAssumeAuth, diagAssumeReturning);
			model.addAttribute("diagnosisReport", blockDiagnosisService.diagnose(request));
		} else {
			model.addAttribute("diagnosisReport", null);
		}
	}

	private String buildDiagnosisPushUrl(
			String diagIp,
			String diagUa,
			String diagUrl,
			String diagTargetTime,
			int diagToleranceMinutes,
			int diagPresetHours,
			String diagServer,
			String diagValve,
			boolean diagAssumeAuth,
			boolean diagAssumeReturning) {
		StringBuilder sb = new StringBuilder("/events?tab=diagnosis");
		appendQueryParam(sb, "ip", diagIp);
		appendQueryParam(sb, "ua", diagUa);
		appendQueryParam(sb, "url", diagUrl);
		appendQueryParam(sb, "targetTime", diagTargetTime);
		sb.append("&toleranceMinutes=").append(Math.max(5, Math.min(diagToleranceMinutes, 24 * 60)));
		sb.append("&presetHours=").append(Math.max(1, Math.min(diagPresetHours, 24 * 90)));
		appendQueryParam(sb, "server", diagServer);
		appendQueryParam(sb, "valve", diagValve);
		if (diagAssumeAuth) {
			sb.append("&assumeAuth=true");
		}
		if (diagAssumeReturning) {
			sb.append("&assumeReturning=true");
		}
		return sb.toString();
	}

	private static void appendQueryParam(StringBuilder sb, String key, String value) {
		if (value != null && !value.isBlank()) {
			sb.append('&').append(key).append('=')
					.append(java.net.URLEncoder.encode(value.trim(), java.nio.charset.StandardCharsets.UTF_8));
		}
	}

	@GetMapping("/fragments/events-table")
	public String eventsTableFragment(
			@RequestParam(name = "servers", required = false) List<String> servers,
			@RequestParam(name = "valves", required = false) List<String> valves,
			@RequestParam(name = "from", required = false) String fromStr,
			@RequestParam(name = "to", required = false) String toStr,
			@RequestParam(name = "clientQuery", required = false) String clientQuery,
			@RequestParam(name = "clientTypes", required = false) List<String> clientTypes,
			@RequestParam(name = "asn", required = false) String asn,
			@RequestParam(name = "status", required = false) String status,
			@RequestParam(name = "limit", defaultValue = "50") int limit,
			@RequestParam(name = "offset", defaultValue = "0") int offset,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model) {
		pushPageUrlIfOnPage(request, response, "/events");
		populateEventsModel(servers, valves, fromStr, toStr, clientQuery, clientTypes, asn, status, limit, offset, model);
		return "fragments/events-table :: eventsTable";
	}

	@GetMapping("/offenders")
	public String offendersPage(
			@RequestParam(name = "servers", required = false) List<String> servers,
			@RequestParam(name = "valves", required = false) List<String> valves,
			@RequestParam(name = "from", required = false) String fromStr,
			@RequestParam(name = "to", required = false) String toStr,
			@RequestParam(name = "clientQuery", required = false) String clientQuery,
			@RequestParam(name = "search", required = false) String search,
			@RequestParam(name = "clientTypes", required = false) List<String> clientTypes,
			@RequestParam(name = "asn", required = false) String asn,
			@RequestParam(name = "status", required = false) String status,
			@RequestParam(name = "groupBy", defaultValue = "CLIENT") String groupBy,
			@RequestParam(name = "activityPattern", required = false, defaultValue = "ALL") String activityPattern,
			@RequestParam(name = "minRequests", required = false) Long minRequests,
			@RequestParam(name = "sortBy", required = false) String sortBy,
			@RequestParam(name = "limit", defaultValue = "25") int limit,
			Model model) {
		String effectiveClientQuery = (clientQuery != null && !clientQuery.isBlank()) ? clientQuery : search;
		populateOffendersModel(servers, valves, fromStr, toStr, effectiveClientQuery, clientTypes, asn, status, groupBy, activityPattern, minRequests, sortBy, limit, model);
		return "offenders";
	}

	@GetMapping("/fragments/offenders-table")
	public String offendersTableFragment(
			@RequestParam(name = "servers", required = false) List<String> servers,
			@RequestParam(name = "valves", required = false) List<String> valves,
			@RequestParam(name = "from", required = false) String fromStr,
			@RequestParam(name = "to", required = false) String toStr,
			@RequestParam(name = "clientQuery", required = false) String clientQuery,
			@RequestParam(name = "search", required = false) String search,
			@RequestParam(name = "clientTypes", required = false) List<String> clientTypes,
			@RequestParam(name = "asn", required = false) String asn,
			@RequestParam(name = "status", required = false) String status,
			@RequestParam(name = "groupBy", defaultValue = "CLIENT") String groupBy,
			@RequestParam(name = "activityPattern", required = false, defaultValue = "ALL") String activityPattern,
			@RequestParam(name = "minRequests", required = false) Long minRequests,
			@RequestParam(name = "sortBy", required = false) String sortBy,
			@RequestParam(name = "limit", defaultValue = "25") int limit,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model) {
		pushPageUrlIfOnPage(request, response, "/offenders");
		String effectiveClientQuery = (clientQuery != null && !clientQuery.isBlank()) ? clientQuery : search;
		populateOffendersModel(servers, valves, fromStr, toStr, effectiveClientQuery, clientTypes, asn, status, groupBy, activityPattern, minRequests, sortBy, limit, model);
		return "fragments/offenders-table :: offenderTable";
	}

	@GetMapping("/profiles")
	public String profilesPage(
			@RequestParam(name = "activityPattern", required = false, defaultValue = "ALL") String activityPattern,
			@RequestParam(name = "minRequests", required = false) Long minRequests,
			@RequestParam(name = "clientQuery", required = false) String clientQuery,
			@RequestParam(name = "asn", required = false) String asn,
			@RequestParam(name = "clientTypes", required = false) List<String> clientTypes,
			@RequestParam(name = "sortBy", required = false, defaultValue = "SURGE") String sortBy,
			@RequestParam(name = "limit", defaultValue = "50") int limit,
			@RequestParam(name = "offset", defaultValue = "0") int offset,
			Model model) {
		populateProfilesModel(activityPattern, minRequests, clientQuery, asn, clientTypes, sortBy, limit, offset, model);
		return "profiles";
	}

	@GetMapping("/fragments/profiles-table")
	public String profilesTableFragment(
			@RequestParam(name = "activityPattern", required = false, defaultValue = "ALL") String activityPattern,
			@RequestParam(name = "minRequests", required = false) Long minRequests,
			@RequestParam(name = "clientQuery", required = false) String clientQuery,
			@RequestParam(name = "asn", required = false) String asn,
			@RequestParam(name = "clientTypes", required = false) List<String> clientTypes,
			@RequestParam(name = "sortBy", required = false, defaultValue = "SURGE") String sortBy,
			@RequestParam(name = "limit", defaultValue = "50") int limit,
			@RequestParam(name = "offset", defaultValue = "0") int offset,
			HttpServletRequest request,
			HttpServletResponse response,
			Model model) {
		pushPageUrlIfOnPage(request, response, "/profiles");
		populateProfilesModel(activityPattern, minRequests, clientQuery, asn, clientTypes, sortBy, limit, offset, model);
		return "fragments/profiles-table :: profilesTable";
	}

	/**
	 * Sets {@code HX-Push-Url} to the full-page route (preserving query parameters) instead of
	 * letting HTMX push a {@code /fragments/...} URL into browser history. Only applies when the
	 * request originates from {@code pagePath} (checked via {@code HX-Current-URL}), so embedded
	 * widgets (such as the analytics card on {@code /}) never rewrite another page's URL.
	 */
	private static void pushPageUrlIfOnPage(
			HttpServletRequest request,
			HttpServletResponse response,
			String pagePath) {
		if (request == null || response == null || pagePath == null) {
			return;
		}
		String currentUrl = request.getHeader("HX-Current-URL");
		if (currentUrl == null || currentUrl.isBlank()) {
			return;
		}
		String contextPath = request.getContextPath() != null ? request.getContextPath() : "";
		String fullPagePath = contextPath + pagePath;
		try {
			String currentPath = java.net.URI.create(currentUrl.trim()).getPath();
			if (!fullPagePath.equals(currentPath)) {
				return;
			}
		} catch (IllegalArgumentException _) {
			return;
		}
		String qs = request.getQueryString();
		String target = (qs != null && !qs.isBlank()) ? fullPagePath + "?" + qs : fullPagePath;
		response.setHeader("HX-Push-Url", target);
	}

	@org.springframework.web.bind.annotation.PostMapping("/profiles/refresh")
	public String refreshProfiles(
			@RequestParam(name = "activityPattern", required = false, defaultValue = "ALL") String activityPattern,
			@RequestParam(name = "minRequests", required = false) Long minRequests,
			@RequestParam(name = "clientQuery", required = false) String clientQuery,
			@RequestParam(name = "asn", required = false) String asn,
			@RequestParam(name = "clientTypes", required = false) List<String> clientTypes,
			@RequestParam(name = "sortBy", required = false, defaultValue = "SURGE") String sortBy,
			@RequestParam(name = "limit", defaultValue = "50") int limit,
			@RequestParam(name = "offset", defaultValue = "0") int offset,
			HttpServletResponse response,
			Model model) {
		if (!properties.canPerformSystemAdmin()) {
			response.setStatus(org.springframework.http.HttpStatus.FORBIDDEN.value());
			model.addAttribute("errorMessage", "Subnet profile refresh is disabled in " + properties.getMode() + " mode.");
			populateProfilesModel(activityPattern, minRequests, clientQuery, asn, clientTypes, sortBy, limit, offset, model);
			return "profiles";
		}
		if (rollupAggregationService != null) {
			try {
				rollupAggregationService.executeManualCatchUp(6);
			} catch (Exception _) {
			}
		} else if (subnetProfileService != null) {
			try {
				subnetProfileService.refreshProfiles();
			} catch (Exception _) {
			}
		}
		populateProfilesModel(activityPattern, minRequests, clientQuery, asn, clientTypes, sortBy, limit, offset, model);
		return "redirect:/profiles";
	}

	public String serverDetails(String serverId, String valve, String status, Model model) {
		return serverDetails(serverId, valve, status, 6, model);
	}

	@GetMapping({"/server/{serverId}", "/servers/{serverId}"})
	public String serverDetails(
			@PathVariable(name = "serverId") String serverId,
			@RequestParam(name = "valve", required = false) String valve,
			@RequestParam(name = "status", required = false, defaultValue = "ALL") String status,
			@RequestParam(name = "resourceHours", defaultValue = "6") int resourceHours,
			Model model) {
		String effectiveStatus = (status != null && !status.isBlank()) ? status.trim().toUpperCase() : "ALL";
		if (!"BLOCKED".equals(effectiveStatus) && !"ACTIVE".equals(effectiveStatus) && !"MARKED".equals(effectiveStatus)) {
			effectiveStatus = "ALL";
		}
		String effectiveValve = (valve != null && !valve.isBlank()) ? valve.trim() : null;

		EndpointHeartbeat hb = heartbeatRepository.findByServerId(serverId).orElse(null);
		List<SlotSnapshot> recentSlots = slotSnapshotRepository.findRecent(serverId, effectiveValve, 50);
		List<ClientEvent> recentEvents = clientEventRepository.findRecentEventsFiltered(
				List.of(serverId),
				effectiveValve != null ? List.of(effectiveValve) : null,
				null,
				null,
				null,
				null,
				null,
				null,
				effectiveStatus,
				100,
				0);

		Instant minStartTime = recentSlots.isEmpty() ? null : recentSlots.get(recentSlots.size() - 1).startTime();
		List<ClientEvent> slotEvents = (minStartTime != null)
				? clientEventRepository.findRecentEventsFiltered(
						List.of(serverId),
						effectiveValve != null ? List.of(effectiveValve) : null,
						minStartTime,
						null,
						null,
						null,
						null,
						null,
						"INCIDENTS",
						500,
						0)
				: (("BLOCKED".equals(effectiveStatus) || "MARKED".equals(effectiveStatus))
						? recentEvents
						: clientEventRepository.findRecentEventsFiltered(
								List.of(serverId),
								effectiveValve != null ? List.of(effectiveValve) : null,
								null,
								null,
								null,
								null,
								null,
								null,
								"INCIDENTS",
								100,
								0));

		Map<String, List<ClientEvent>> slotEventsMap = new HashMap<>();
		for (ClientEvent event : slotEvents) {
			String key = event.valveName() + "_" + event.slotKey();
			slotEventsMap.computeIfAbsent(key, _ -> new ArrayList<>()).add(event);
		}

		// Resolve valves and active tracking rules for this server
		org.henbru.antidos.collector.config.EndpointConfig endpoint = properties.getEndpoints().stream()
				.filter(e -> e != null && e.getName() != null && e.getName().equalsIgnoreCase(serverId))
				.findFirst()
				.orElse(null);

		java.util.Set<String> valveNames = new java.util.LinkedHashSet<>();
		if (endpoint != null && endpoint.getValves() != null) {
			for (org.henbru.antidos.collector.config.EndpointValveConfig v : endpoint.getValves()) {
				if (v.getName() != null && !v.getName().isBlank()) {
					valveNames.add(v.getName().trim());
				}
			}
		}
		List<String> distinctValves = slotSnapshotRepository.findDistinctValvesForServer(serverId);
		valveNames.addAll(distinctValves);

		List<org.henbru.antidos.collector.model.MonitoredValve> runtimeValves =
				(monitoredValveRepository != null) ? monitoredValveRepository.findByServerId(serverId) : List.of();
		java.util.Map<String, org.henbru.antidos.collector.model.MonitoredValve> runtimeValvesMap = new java.util.LinkedHashMap<>();
		for (org.henbru.antidos.collector.model.MonitoredValve mv : runtimeValves) {
			runtimeValvesMap.put(mv.valveName(), mv);
			valveNames.add(mv.valveName());
		}

		List<org.henbru.antidos.collector.config.EffectiveValveRule> configuredValves = new ArrayList<>();
		for (String vName : valveNames) {
			configuredValves.add(valveRuleResolver.resolve(endpoint, vName));
		}
		configuredValves.sort((a, b) -> {
			org.henbru.antidos.collector.model.MonitoredValve ma = runtimeValvesMap.get(a.valveName());
			org.henbru.antidos.collector.model.MonitoredValve mb = runtimeValvesMap.get(b.valveName());
			boolean aActive = ma != null && ma.isActive();
			boolean bActive = mb != null && mb.isActive();
			if (aActive != bActive) {
				return aActive ? -1 : 1;
			}
			int orderA = ma != null ? ma.pipelineOrder() : 999;
			int orderB = mb != null ? mb.pipelineOrder() : 999;
			if (orderA != orderB) {
				return Integer.compare(orderA, orderB);
			}
			return a.valveName().compareToIgnoreCase(b.valveName());
		});

		List<org.henbru.antidos.collector.model.MonitoredValve> displayedRuntimeValves = runtimeValves;
		if (effectiveValve != null) {
			displayedRuntimeValves = runtimeValves.stream()
					.filter(mv -> mv.valveName().equalsIgnoreCase(effectiveValve))
					.toList();
		}
		displayedRuntimeValves = displayedRuntimeValves.stream()
				.sorted((a, b) -> {
					if (a.isActive() != b.isActive()) {
						return a.isActive() ? -1 : 1;
					}
					if (a.pipelineOrder() != b.pipelineOrder()) {
						return Integer.compare(a.pipelineOrder(), b.pipelineOrder());
					}
					return a.valveName().compareToIgnoreCase(b.valveName());
				})
				.toList();

		long activeValvesCount = runtimeValves.stream().filter(org.henbru.antidos.collector.model.MonitoredValve::isActive).count();
		long inactiveValvesCount = runtimeValves.size() - activeValvesCount;

		model.addAttribute("server", hb);
		String serverGroup = resolveExplicitGroup(serverId);
		model.addAttribute("serverGroup", serverGroup);
		List<EndpointHeartbeat> groupPeers = List.of();
		if (serverGroup != null) {
			groupPeers = heartbeatRepository.findAll().stream()
					.filter(peer -> !peer.serverId().equalsIgnoreCase(serverId))
					.filter(peer -> serverGroup.equalsIgnoreCase(resolveExplicitGroup(peer.serverId())))
					.sorted(java.util.Comparator.comparing(EndpointHeartbeat::serverId, String.CASE_INSENSITIVE_ORDER))
					.toList();
		}
		model.addAttribute("groupPeers", groupPeers);
		model.addAttribute("serverId", serverId);
		model.addAttribute("endpointConfig", endpoint);
		model.addAttribute("configuredValves", configuredValves);
		model.addAttribute("runtimeValves", displayedRuntimeValves);
		model.addAttribute("runtimeValvesMap", runtimeValvesMap);
		model.addAttribute("activeValvesCount", activeValvesCount);
		model.addAttribute("inactiveValvesCount", inactiveValvesCount);
		model.addAttribute("trafficAccountingRoles",
				org.henbru.antidos.collector.aggregation.PipelineTrafficAccounting.classifyServerPipeline(runtimeValves));
		model.addAttribute("selectedValve", effectiveValve);
		model.addAttribute("selectedStatus", effectiveStatus);
		model.addAttribute("recentSlots", recentSlots);
		model.addAttribute("recentEvents", recentEvents);
		model.addAttribute("slotEventsMap", slotEventsMap);
		populateServerResourceModel(serverId, effectiveValve, resourceHours, model);
		return "server-details";
	}

	@GetMapping("/fragments/server-resources")
	public String serverResourcesFragment(
			@RequestParam("serverId") String serverId,
			@RequestParam(name = "hours", defaultValue = "6") int hours,
			@RequestParam(name = "valve", required = false) String valve,
			Model model) {
		String effectiveValve = (valve != null && !valve.isBlank()) ? valve.trim() : null;
		populateServerResourceModel(serverId, effectiveValve, hours, model);
		return "fragments/server-resource-correlation :: serverResourceCard";
	}

	private void populateServerResourceModel(String serverId, String valve, int hours, Model model) {
		int safeHours = hours > 0 ? hours : 6;
		org.henbru.antidos.collector.model.ServerResourceCorrelationDto res = serverResourceService != null
				? serverResourceService.getCorrelation(
						safeHours,
						null,
						null,
						List.of(serverId),
						valve != null ? List.of(valve) : null,
						null)
				: null;
		model.addAttribute("serverId", serverId);
		model.addAttribute("selectedValve", valve);
		model.addAttribute("resourceHours", safeHours);
		model.addAttribute("serverResources", res);
		model.addAttribute("serverResourcesJson", res != null ? toJson(res) : "{}");
	}

	@PostMapping("/server/{serverId}/valves/{valveName}/delete")
	public String deleteValve(
			@PathVariable(name = "serverId") String serverId,
			@PathVariable(name = "valveName") String valveName,
			@RequestParam(name = "deleteHistory", required = false, defaultValue = "false") boolean deleteHistory,
			HttpServletResponse response,
			Model model,
			org.springframework.web.servlet.mvc.support.RedirectAttributes redirectAttributes) {

		if (!properties.canPerformSystemAdmin()) {
			response.setStatus(org.springframework.http.HttpStatus.FORBIDDEN.value());
			model.addAttribute("errorMessage", "Deleting valves or history is disabled in " + properties.getMode() + " mode.");
			return serverDetails(serverId, null, "ALL", model);
		}

		int configsDeleted = (monitoredValveRepository != null)
				? monitoredValveRepository.deleteByServerIdAndValveName(serverId, valveName)
				: 0;

		int slotsDeleted = 0;
		int eventsDeleted = 0;
		if (deleteHistory) {
			if (slotSnapshotRepository != null) {
				slotsDeleted = slotSnapshotRepository.deleteByServerIdAndValveName(serverId, valveName);
			}
			if (clientEventRepository != null) {
				eventsDeleted = clientEventRepository.deleteByServerIdAndValveName(serverId, valveName);
			}
		}

		if (collectorPollerService != null) {
			collectorPollerService.forgetValveConfig(serverId, valveName);
		}

		if (deleteHistory) {
			redirectAttributes.addFlashAttribute("message",
					"Valve '" + valveName + "' permanently deleted (" + configsDeleted + " configuration, "
							+ slotsDeleted + " snapshots, " + eventsDeleted + " events removed).");
		} else {
			redirectAttributes.addFlashAttribute("message",
					"Valve configuration for '" + valveName + "' removed.");
		}
		return "redirect:/server/" + serverId;
	}

	@GetMapping("/poll-log")
	public String pollLog(
			@RequestParam(name = "status", required = false, defaultValue = "ALL") String status,
			@RequestParam(name = "serverId", required = false) String serverId,
			Model model) {
		int limit = 30;
		List<PollEventLog> entries = pollEventLogRepository.findRecent(null, status, serverId, limit);
		boolean hasMore = entries.size() >= limit;
		Long nextBeforeId = hasMore && !entries.isEmpty() ? entries.getLast().id() : null;

		Instant since24h = Instant.now().minus(24, ChronoUnit.HOURS);
		long totalPolls24h = pollEventLogRepository.countSince(since24h);
		long errorCount24h = pollEventLogRepository.countByStatusSince("ERROR", since24h);
		long warningCount24h = pollEventLogRepository.countByStatusSince("WARNING", since24h);
		List<EndpointHeartbeat> heartbeats = heartbeatRepository.findAll();

		model.addAttribute("entries", entries);
		model.addAttribute("hasMore", hasMore);
		model.addAttribute("nextBeforeId", nextBeforeId);
		model.addAttribute("selectedStatus", status);
		model.addAttribute("selectedServer", serverId != null ? serverId : "");
		model.addAttribute("heartbeats", heartbeats);
		model.addAttribute("totalPolls24h", totalPolls24h);
		model.addAttribute("errorCount24h", errorCount24h);
		model.addAttribute("warningCount24h", warningCount24h);
		return "poll-log";
	}

	@GetMapping("/fragments/poll-log")
	public String pollLogFragment(
			@RequestParam(name = "beforeId", required = false) Long beforeId,
			@RequestParam(name = "status", required = false, defaultValue = "ALL") String status,
			@RequestParam(name = "serverId", required = false) String serverId,
			@RequestParam(name = "limit", defaultValue = "30") int limit,
			Model model) {
		List<PollEventLog> entries = pollEventLogRepository.findRecent(beforeId, status, serverId, limit);
		boolean hasMore = entries.size() >= limit;
		Long nextBeforeId = hasMore && !entries.isEmpty() ? entries.getLast().id() : null;

		model.addAttribute("entries", entries);
		model.addAttribute("hasMore", hasMore);
		model.addAttribute("nextBeforeId", nextBeforeId);
		model.addAttribute("selectedStatus", status);
		model.addAttribute("selectedServer", serverId != null ? serverId : "");
		return "fragments/poll-log :: logRows";
	}

	private void populateDashboardModel(Model model) {
		List<EndpointHeartbeat> heartbeats = sortHeartbeatsByGroup(heartbeatRepository.findAll());
		Instant since24h = Instant.now().minus(24, ChronoUnit.HOURS);

		List<TopOffenderSummary> topOffenders = clientEventRepository.findTopOffenders(since24h, 25);
		List<ClientEvent> recentEvents = clientEventRepository.findRecentEvents(null, null, "INCIDENTS", 50);
		List<SlotSnapshot> recentSlots = slotSnapshotRepository.findRecentFleet(20);

		model.addAttribute("heartbeats", heartbeats);
		model.addAttribute("fleetSummary", buildFleetSummary(heartbeats));
		model.addAttribute("groupHealth", buildGroupHealth(heartbeats));
		model.addAttribute("topOffenders", topOffenders);
		model.addAttribute("recentEvents", recentEvents);
		model.addAttribute("recentSlots", recentSlots);

		if (analyticsService != null) {
			org.henbru.antidos.collector.model.AnalyticsDashboardDto analytics =
					analyticsService.getDashboardAnalytics("charts", 24, null, null);
			model.addAttribute("analytics", analytics);
			model.addAttribute("analyticsJson", toJson(analytics));
		}
		model.addAttribute("selectedHours", 24);
		model.addAttribute("activeTab", "charts");
	}

	private void populateEventsModel(
			List<String> servers,
			List<String> valves,
			String fromStr,
			String toStr,
			String clientQuery,
			List<String> clientTypes,
			String asnStr,
			String status,
			int limit,
			int offset,
			Model model) {

		Instant now = Instant.now();
		Instant fromTime = parseDateTime(fromStr);
		Instant toTime = parseDateTime(toStr);

		if (fromTime == null && toTime == null) {
			fromTime = now.minus(24, ChronoUnit.HOURS);
			toTime = now;
		}

		Long parsedAsn = parseAsn(asnStr);
		String asOrgQuery = (parsedAsn == null && asnStr != null && !asnStr.isBlank()) ? asnStr.trim() : null;
		String normalizedStatus = (status != null && !status.isBlank() && !"ALL".equalsIgnoreCase(status.trim()))
				? status.trim().toUpperCase()
				: null;

		List<ClientEvent> events = clientEventRepository.findRecentEventsFiltered(
				servers, valves, fromTime, toTime, clientQuery, clientTypes, parsedAsn, asOrgQuery, normalizedStatus, limit, offset);
		long totalCount = clientEventRepository.countRecentEventsFiltered(
				servers, valves, fromTime, toTime, clientQuery, clientTypes, parsedAsn, asOrgQuery, normalizedStatus);

		boolean hasMore = (offset + events.size()) < totalCount;
		int nextOffset = offset + limit;

		model.addAttribute("events", events);
		model.addAttribute("totalCount", totalCount);
		model.addAttribute("hasMore", hasMore);
		model.addAttribute("nextOffset", nextOffset);
		model.addAttribute("limit", limit);

		model.addAttribute("availableServers", getAvailableServerIds());
		model.addAttribute("availableValves", getAvailableValveNames(servers));
		model.addAttribute("selectedServers", servers != null ? servers : List.of());
		model.addAttribute("selectedValves", valves != null ? valves : List.of());
		model.addAttribute("fromTime", formatDateTimeLocal(fromTime));
		model.addAttribute("toTime", formatDateTimeLocal(toTime));
		model.addAttribute("clientQuery", clientQuery != null ? clientQuery : "");
		model.addAttribute("selectedTypes", clientTypes != null ? clientTypes : List.of());
		model.addAttribute("selectedAsn", asnStr != null ? asnStr : "");
		model.addAttribute("selectedStatus", status != null ? status : "ALL");
		model.addAttribute("minSurgeRequests", properties != null ? properties.getSurgeMinRequests() : 1000L);
	}

	private void populateOffendersModel(
			List<String> servers,
			List<String> valves,
			String fromStr,
			String toStr,
			String clientQuery,
			List<String> clientTypes,
			String asnStr,
			String status,
			String groupBy,
			String activityPattern,
			Long minRequests,
			String sortBy,
			int limit,
			Model model) {

		Instant now = Instant.now();
		Instant fromTime = parseDateTime(fromStr);
		Instant toTime = parseDateTime(toStr);

		if (fromTime == null && toTime == null) {
			fromTime = now.minus(24, ChronoUnit.HOURS);
			toTime = now;
		}

		Long parsedAsn = parseAsn(asnStr);
		String asOrgQuery = (parsedAsn == null && asnStr != null && !asnStr.isBlank()) ? asnStr.trim() : null;
		String normalizedStatus = (status != null && !status.isBlank() && !"ALL".equalsIgnoreCase(status.trim()))
				? status.trim().toUpperCase()
				: null;

		boolean hasPatternFilter = activityPattern != null && !activityPattern.isBlank() && !"ALL".equalsIgnoreCase(activityPattern.trim());
		String effectiveGroupBy = "PROFILES".equalsIgnoreCase(groupBy) || "PROFILE".equalsIgnoreCase(groupBy) ? "PROFILES"
				: ("ROLLUP".equalsIgnoreCase(groupBy) ? "ROLLUP"
				: ("ASN".equalsIgnoreCase(groupBy) ? "ASN" : ("SUBNET".equalsIgnoreCase(groupBy) ? "SUBNET" : "CLIENT")));

		String effectiveSortBy = sortBy;
		if (effectiveSortBy == null || effectiveSortBy.isBlank()) {
			effectiveSortBy = "PROFILES".equals(effectiveGroupBy) ? "SURGE" : "BLOCKED";
		} else if (!"PROFILES".equals(effectiveGroupBy) && ("SURGE".equalsIgnoreCase(effectiveSortBy) || "DISTINCT_IPS".equalsIgnoreCase(effectiveSortBy) || "DORMANT".equalsIgnoreCase(effectiveSortBy))) {
			effectiveSortBy = "BLOCKED";
		}

		if (hasPatternFilter && "CLIENT".equals(effectiveGroupBy)) {
			effectiveGroupBy = "PROFILES";
		}

		switch (effectiveGroupBy) {
		case "PROFILES" -> {
			if (properties.canPerformSystemAdmin() && subnetProfileService != null
					&& subnetProfileService.countProfilesFiltered("ALL", null, null, null, null, null) == 0) {
				try {
					subnetProfileService.refreshProfiles();
				} catch (Exception _) {
				}
			}

			List<org.henbru.antidos.collector.model.SubnetProfile> profiles = (subnetProfileService != null)
					? subnetProfileService.findProfilesFiltered(activityPattern, minRequests, clientQuery, parsedAsn, asOrgQuery, clientTypes, effectiveSortBy, limit, 0)
					: List.of();
			long totalProfiles = (subnetProfileService != null)
					? subnetProfileService.countProfilesFiltered(activityPattern, minRequests, clientQuery, parsedAsn, asOrgQuery, clientTypes)
					: 0L;
			model.addAttribute("subnetProfiles", profiles);
			model.addAttribute("totalProfiles", totalProfiles);
			model.addAttribute("subnetRollups", List.of());
			model.addAttribute("totalRollups", 0L);
			model.addAttribute("topOffenders", List.of());
			model.addAttribute("subnetProfilesMap", Map.of());
		}
		case "ROLLUP" -> {
			List<org.henbru.antidos.collector.model.ClientSubnetRollup> subnetRollups = subnetRollupRepository.findRollupsFiltered(
					servers, valves, fromTime, toTime, clientQuery, parsedAsn, asOrgQuery, clientTypes, limit, 0);
			long totalRollups = subnetRollupRepository.countRollupsFiltered(
					servers, valves, fromTime, toTime, clientQuery, parsedAsn, asOrgQuery, clientTypes);

			if (hasPatternFilter && subnetProfileService != null) {
				List<org.henbru.antidos.collector.model.SubnetProfile> matched = subnetProfileService.findProfilesFiltered(
						activityPattern, minRequests, null, parsedAsn, asOrgQuery, clientTypes, "SURGE", 1000, 0);
				Set<String> matchedSubnets = matched.stream().map(org.henbru.antidos.collector.model.SubnetProfile::subnetGroup).collect(Collectors.toSet());
				subnetRollups = subnetRollups.stream().filter(r -> matchedSubnets.contains(r.subnetGroup())).toList();
				totalRollups = subnetRollups.size();
			}

			List<String> subnets = subnetRollups.stream()
					.map(org.henbru.antidos.collector.model.ClientSubnetRollup::subnetGroup)
					.filter(Objects::nonNull)
					.distinct()
					.toList();
			Map<String, org.henbru.antidos.collector.model.SubnetProfile> profileMap = (subnetProfileService != null && !subnets.isEmpty())
					? subnetProfileService.findSubnetProfilesMap(subnets)
					: Map.of();

			model.addAttribute("subnetRollups", subnetRollups);
			model.addAttribute("totalRollups", totalRollups);
			model.addAttribute("subnetProfilesMap", profileMap);
			model.addAttribute("topOffenders", List.of());
			model.addAttribute("subnetProfiles", List.of());
			model.addAttribute("totalProfiles", 0L);
		}
		default -> {
			List<TopOffenderSummary> topOffenders = clientEventRepository.findTopOffendersFiltered(
					servers, valves, fromTime, toTime, clientQuery, clientTypes, parsedAsn, asOrgQuery, normalizedStatus, effectiveGroupBy, effectiveSortBy, limit);

			if (hasPatternFilter && "SUBNET".equals(effectiveGroupBy) && subnetProfileService != null) {
				List<org.henbru.antidos.collector.model.SubnetProfile> matched = subnetProfileService.findProfilesFiltered(
						activityPattern, minRequests, null, parsedAsn, asOrgQuery, clientTypes, "SURGE", 1000, 0);
				Set<String> matchedSubnets = matched.stream().map(org.henbru.antidos.collector.model.SubnetProfile::subnetGroup).collect(Collectors.toSet());
				topOffenders = topOffenders.stream().filter(o -> matchedSubnets.contains(o.clientKey())).toList();
			}

			List<String> subnets = topOffenders.stream()
					.map(TopOffenderSummary::clientKey)
					.filter(Objects::nonNull)
					.distinct()
					.toList();
			Map<String, org.henbru.antidos.collector.model.SubnetProfile> profileMap = (subnetProfileService != null && "SUBNET".equals(effectiveGroupBy) && !subnets.isEmpty())
					? subnetProfileService.findSubnetProfilesMap(subnets)
					: Map.of();

			model.addAttribute("topOffenders", topOffenders);
			model.addAttribute("subnetProfilesMap", profileMap);
			model.addAttribute("subnetRollups", List.of());
			model.addAttribute("totalRollups", 0L);
			model.addAttribute("subnetProfiles", List.of());
			model.addAttribute("totalProfiles", 0L);
		}
		}

		model.addAttribute("groupBy", effectiveGroupBy);
		model.addAttribute("activityPattern", activityPattern != null ? activityPattern : "ALL");
		model.addAttribute("minRequests", minRequests != null ? minRequests : 0L);
		model.addAttribute("sortBy", effectiveSortBy);
		model.addAttribute("limit", limit);

		model.addAttribute("availableServers", getAvailableServerIds());
		model.addAttribute("availableValves", getAvailableValveNames(servers));
		model.addAttribute("selectedServers", servers != null ? servers : List.of());
		model.addAttribute("selectedValves", valves != null ? valves : List.of());
		model.addAttribute("fromTime", formatDateTimeLocal(fromTime));
		model.addAttribute("toTime", formatDateTimeLocal(toTime));
		model.addAttribute("clientQuery", clientQuery != null ? clientQuery : "");
		model.addAttribute("selectedTypes", clientTypes != null ? clientTypes : List.of());
		model.addAttribute("selectedAsn", asnStr != null ? asnStr : "");
		model.addAttribute("selectedStatus", status != null ? status : "ALL");
		model.addAttribute("minSurgeRequests", properties != null ? properties.getSurgeMinRequests() : 1000L);
	}

	private void populateProfilesModel(
			String activityPattern,
			Long minRequests,
			String clientQuery,
			String asnStr,
			List<String> clientTypes,
			String sortBy,
			int limit,
			int offset,
			Model model) {

		if (properties.canPerformSystemAdmin() && subnetProfileService != null
				&& subnetProfileService.countProfilesFiltered("ALL", null, null, null, null, null) == 0) {
			try {
				subnetProfileService.refreshProfiles();
			} catch (Exception _) {
			}
		}

		Long parsedAsn = parseAsn(asnStr);
		String asOrgQuery = (parsedAsn == null && asnStr != null && !asnStr.isBlank()) ? asnStr.trim() : null;

		List<org.henbru.antidos.collector.model.SubnetProfile> profiles = (subnetProfileService != null)
				? subnetProfileService.findProfilesFiltered(activityPattern, minRequests, clientQuery, parsedAsn, asOrgQuery, clientTypes, sortBy, limit, offset)
				: List.of();
		long totalProfiles = (subnetProfileService != null)
				? subnetProfileService.countProfilesFiltered(activityPattern, minRequests, clientQuery, parsedAsn, asOrgQuery, clientTypes)
				: 0L;

		org.henbru.antidos.collector.model.SubnetProfileStats stats = (subnetProfileService != null)
				? subnetProfileService.getProfileStats()
				: org.henbru.antidos.collector.model.SubnetProfileStats.empty();

		boolean hasMore = (offset + profiles.size()) < totalProfiles;
		int nextOffset = offset + limit;

		org.henbru.antidos.collector.model.SubnetProfileFreshness freshness = (subnetProfileService != null)
				? subnetProfileService.getProfileFreshness()
				: null;

		model.addAttribute("subnetProfiles", profiles);
		model.addAttribute("totalProfiles", totalProfiles);
		model.addAttribute("profileStats", stats);
		model.addAttribute("freshness", freshness);
		model.addAttribute("activityPattern", activityPattern != null ? activityPattern : "ALL");
		model.addAttribute("minRequests", minRequests != null ? minRequests : 0L);
		model.addAttribute("clientQuery", clientQuery != null ? clientQuery : "");
		model.addAttribute("selectedAsn", asnStr != null ? asnStr : "");
		model.addAttribute("selectedTypes", clientTypes != null ? clientTypes : List.of());
		model.addAttribute("sortBy", sortBy != null ? sortBy : "SURGE");
		model.addAttribute("limit", limit);
		model.addAttribute("offset", offset);
		model.addAttribute("hasMore", hasMore);
		model.addAttribute("nextOffset", nextOffset);
		model.addAttribute("minSurgeRequests", properties != null ? properties.getSurgeMinRequests() : 1000L);
	}

	/**
	 * Serializes {@code obj} to JSON that is safe to embed unescaped inside an HTML
	 * {@code <script type="application/json">} element. Telemetry strings (User-Agents, URIs) are
	 * attacker-controlled, so {@code <}, {@code >}, {@code &} and the JavaScript line separators are
	 * emitted as {@code \\uXXXX} escapes, which keeps the JSON valid but prevents a
	 * {@code </script>} breakout.
	 */
	private String toJson(Object obj) {
		if (obj == null) return "{}";
		try {
			return escapeJsonForHtmlScript(objectMapper.writeValueAsString(obj));
		} catch (JsonProcessingException e) {
			return "{}";
		}
	}

	static String escapeJsonForHtmlScript(String json) {
		if (json == null) {
			return "{}";
		}
		StringBuilder sb = null;
		for (int i = 0; i < json.length(); i++) {
			char c = json.charAt(i);
			String replacement = switch (c) {
				case '<' -> "\\u003c";
				case '>' -> "\\u003e";
				case '&' -> "\\u0026";
				case '\u2028' -> "\\u2028";
				case '\u2029' -> "\\u2029";
				default -> null;
			};
			if (replacement != null) {
				if (sb == null) {
					sb = new StringBuilder(json.length() + 16);
					sb.append(json, 0, i);
				}
				sb.append(replacement);
			} else if (sb != null) {
				sb.append(c);
			}
		}
		return sb != null ? sb.toString() : json;
	}

	private List<String> getAvailableServerIds() {
		Set<String> serverIds = new TreeSet<>();
		if (monitoredValveRepository != null) {
			for (org.henbru.antidos.collector.model.MonitoredValve v : monitoredValveRepository.findAll()) {
				if (v.serverId() != null && !v.serverId().isBlank()) {
					serverIds.add(v.serverId());
				}
			}
		}
		if (heartbeatRepository != null) {
			for (EndpointHeartbeat hb : heartbeatRepository.findAll()) {
				if (hb.serverId() != null && !hb.serverId().isBlank()) {
					serverIds.add(hb.serverId());
				}
			}
		}
		if (serverIds.isEmpty() && clientEventRepository != null) {
			serverIds.addAll(clientEventRepository.findDistinctServerIds());
		}
		return new ArrayList<>(serverIds);
	}

	private List<String> getAvailableValveNames(List<String> servers) {
		if (monitoredValveRepository != null) {
			List<String> valves = monitoredValveRepository.findAll().stream()
					.filter(v -> servers == null || servers.isEmpty() || servers.contains(v.serverId()))
					.map(org.henbru.antidos.collector.model.MonitoredValve::valveName)
					.filter(Objects::nonNull)
					.distinct()
					.sorted()
					.toList();
			if (!valves.isEmpty()) {
				return valves;
			}
		}
		return clientEventRepository != null ? clientEventRepository.findDistinctValveNames(servers) : List.of();
	}

	private Instant parseDateTime(String input) {
		if (input == null || input.trim().isEmpty()) {
			return null;
		}
		try {
			return LocalDateTime.parse(input.trim()).atZone(ZoneId.systemDefault()).toInstant();
		} catch (Exception e) {
			return null;
		}
	}

	private String formatDateTimeLocal(Instant instant) {
		if (instant == null) {
			return "";
		}
		return LOCAL_DT_FORMATTER.format(instant.atZone(ZoneId.systemDefault()));
	}

	public record GroupHealthSummary(
			int totalGroups,
			int healthyGroups,
			int degradedGroups,
			int outageGroups,
			boolean hasExplicitGroups
	) {}

	private String resolveExplicitGroup(String serverId) {
		if (serverId == null || serverId.isBlank() || properties == null || properties.getEndpoints() == null) {
			return null;
		}
		for (org.henbru.antidos.collector.config.EndpointConfig ep : properties.getEndpoints()) {
			if (ep.getName() != null && ep.getName().equalsIgnoreCase(serverId.trim())
					&& ep.getGroup() != null && !ep.getGroup().isBlank()) {
				return ep.getGroup().trim();
			}
		}
		return null;
	}

	private String resolveEffectiveGroup(String serverId) {
		String explicit = resolveExplicitGroup(serverId);
		return explicit != null ? explicit : (serverId != null ? serverId.trim() : "");
	}

	private List<EndpointHeartbeat> sortHeartbeatsByGroup(List<EndpointHeartbeat> heartbeats) {
		if (heartbeats == null || heartbeats.size() <= 1) {
			return heartbeats != null ? heartbeats : List.of();
		}
		return heartbeats.stream()
				.sorted(java.util.Comparator
						.comparing((EndpointHeartbeat hb) -> resolveEffectiveGroup(hb.serverId()), String.CASE_INSENSITIVE_ORDER)
						.thenComparing(EndpointHeartbeat::serverId, String.CASE_INSENSITIVE_ORDER))
				.toList();
	}

	private GroupHealthSummary buildGroupHealth(List<EndpointHeartbeat> heartbeats) {
		if (heartbeats == null || heartbeats.isEmpty()) {
			return new GroupHealthSummary(0, 0, 0, 0, false);
		}
		boolean hasExplicit = false;
		java.util.Map<String, int[]> counts = new java.util.TreeMap<>(String.CASE_INSENSITIVE_ORDER);
		for (EndpointHeartbeat hb : heartbeats) {
			if (resolveExplicitGroup(hb.serverId()) != null) {
				hasExplicit = true;
			}
			String group = resolveEffectiveGroup(hb.serverId());
			int[] arr = counts.computeIfAbsent(group, _ -> new int[2]); // [up, total]
			arr[1]++;
			if (hb.online()) {
				arr[0]++;
			}
		}
		int healthy = 0;
		int degraded = 0;
		int outage = 0;
		for (int[] arr : counts.values()) {
			if (arr[0] == arr[1]) {
				healthy++;
			} else if (arr[0] > 0) {
				degraded++;
			} else {
				outage++;
			}
		}
		return new GroupHealthSummary(counts.size(), healthy, degraded, outage, hasExplicit);
	}

	private FleetSummary buildFleetSummary(List<EndpointHeartbeat> heartbeats) {
		Instant since24h = Instant.now().minus(24, ChronoUnit.HOURS);
		int totalEndpoints = heartbeats.size();
		int online = (int) heartbeats.stream().filter(EndpointHeartbeat::online).count();
		int offline = totalEndpoints - online;
		int totalValves = heartbeats.stream().mapToInt(EndpointHeartbeat::valvesCount).sum();

		long totalRequests = slotSnapshotRepository.sumRequestsSince(since24h);
		long totalBlocked = slotSnapshotRepository.sumBlockedRequestsSince(since24h);
		long distinctBlocked = clientEventRepository.countDistinctBlockedClientsSince(since24h);
		long totalMarked = slotSnapshotRepository.sumMarkedRequestsSince(since24h);
		long distinctMarked = clientEventRepository.countDistinctMarkedClientsSince(since24h);

		return new FleetSummary(
				totalEndpoints,
				online,
				offline,
				totalValves,
				totalRequests,
				totalBlocked,
				distinctBlocked,
				totalMarked,
				distinctMarked
		);
	}

	private Long parseAsn(String input) {
		if (input == null || input.trim().isEmpty()) {
			return null;
		}
		String s = input.trim();
		if (s.regionMatches(true, 0, "AS", 0, 2)) {
			s = s.substring(2).trim();
		}
		try {
			return Long.valueOf(s);
		} catch (NumberFormatException e) {
			return null;
		}
	}
}
