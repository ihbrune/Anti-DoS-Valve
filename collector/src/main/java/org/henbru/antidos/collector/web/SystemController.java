package org.henbru.antidos.collector.web;

import org.henbru.antidos.collector.aggregation.RollupAggregationService;
import org.henbru.antidos.collector.ai.ForensicSqlExecutor;
import org.henbru.antidos.collector.ai.McpTelemetryService;
import org.henbru.antidos.collector.config.CollectorProperties;
import org.henbru.antidos.collector.enrichment.EntityResolver;
import org.henbru.antidos.collector.poller.CollectorScheduler;
import org.henbru.antidos.collector.security.CollectorAuthContext;
import org.henbru.antidos.collector.security.CollectorSecurityService;
import org.henbru.antidos.collector.system.SystemStatusDto;
import org.henbru.antidos.collector.system.SystemStatusService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

import jakarta.servlet.http.HttpServletResponse;

/**
 * Controller serving the System Status & Configuration dashboard, displaying data retention schedules,
 * telemetry cascades, threat intel indices, and operational maintenance triggers.
 */
@Controller
@ConditionalOnWebApplication
public class SystemController {

	private final SystemStatusService systemStatusService;
	private final CollectorScheduler collectorScheduler;
	private final RollupAggregationService rollupAggregationService;
	private final EntityResolver entityResolver;
	private final org.henbru.antidos.collector.system.DatabaseMaintenanceService databaseMaintenanceService;
	private final CollectorProperties properties;
	private final McpTelemetryService mcpTelemetryService;
	private final ForensicSqlExecutor forensicSqlExecutor;
	private final CollectorSecurityService securityService;

	public SystemController(
			SystemStatusService systemStatusService,
			CollectorScheduler collectorScheduler,
			RollupAggregationService rollupAggregationService,
			EntityResolver entityResolver,
			org.henbru.antidos.collector.system.DatabaseMaintenanceService databaseMaintenanceService,
			CollectorProperties properties,
			McpTelemetryService mcpTelemetryService,
			ForensicSqlExecutor forensicSqlExecutor) {
		this(systemStatusService, collectorScheduler, rollupAggregationService, entityResolver,
				databaseMaintenanceService, properties, mcpTelemetryService, forensicSqlExecutor, null);
	}

	@Autowired
	public SystemController(
			SystemStatusService systemStatusService,
			CollectorScheduler collectorScheduler,
			RollupAggregationService rollupAggregationService,
			EntityResolver entityResolver,
			@Autowired(required = false) org.henbru.antidos.collector.system.DatabaseMaintenanceService databaseMaintenanceService,
			CollectorProperties properties,
			@Autowired(required = false) McpTelemetryService mcpTelemetryService,
			@Autowired(required = false) ForensicSqlExecutor forensicSqlExecutor,
			@Autowired(required = false) CollectorSecurityService securityService) {
		this.systemStatusService = systemStatusService;
		this.collectorScheduler = collectorScheduler;
		this.rollupAggregationService = rollupAggregationService;
		this.entityResolver = entityResolver;
		this.databaseMaintenanceService = databaseMaintenanceService;
		this.properties = properties;
		this.mcpTelemetryService = mcpTelemetryService;
		this.forensicSqlExecutor = forensicSqlExecutor;
		this.securityService = securityService;
	}

	@ModelAttribute("demoMode")
	public boolean demoMode() {
		return properties.isDemoMode();
	}

	@GetMapping({"/system", "/settings"})
	public String systemPage(Model model) {
		populateModel(model);
		return "system";
	}

	@PostMapping("/system/retention-cleanup")
	public String triggerRetentionCleanup(HttpServletResponse response, Model model) {
		if (rejectViewerMaintenance(response, model, "Retention cleanup")) {
			return "fragments/retention-card :: retentionCard";
		}
		try {
			CollectorScheduler.RetentionCleanupResult result = collectorScheduler.runRetentionCleanup();
			model.addAttribute("actionSuccess", true);
			String vacuumSuffix = result.vacuumExecuted() ? ", and compacted SQLite database (VACUUM)" : "";
			model.addAttribute("actionMessage", String.format(
					"Retention cleanup executed successfully in %dms: purged %d snapshots, %d events (%d active), %d logs, %d orphan entities, and expired %d stale entities%s.",
					result.durationMs(), result.deletedSlots(), result.deletedEvents(), result.deletedActiveEvents(),
					result.deletedLogs(), result.deletedEntities(), result.expiredEntities(), vacuumSuffix
			));
		} catch (Exception e) {
			model.addAttribute("actionSuccess", false);
			model.addAttribute("actionMessage", "Failed to execute retention cleanup: " + e.getMessage());
		}
		populateModel(model);
		return "fragments/retention-card :: retentionCard";
	}

	@PostMapping("/system/vacuum")
	public String triggerVacuum(HttpServletResponse response, Model model) {
		if (rejectViewerMaintenance(response, model, "Database compaction (VACUUM)")) {
			return "fragments/retention-card :: retentionCard";
		}
		try {
			if (databaseMaintenanceService == null || !databaseMaintenanceService.isSqlite()) {
				model.addAttribute("actionSuccess", false);
				model.addAttribute("actionMessage", "Database compaction (VACUUM) is only applicable for SQLite standalone deployments.");
			} else {
				org.henbru.antidos.collector.system.DatabaseMaintenanceService.VacuumResult res = databaseMaintenanceService.vacuum();
				model.addAttribute("actionSuccess", res.success());
				model.addAttribute("actionMessage", res.message());
			}
		} catch (Exception e) {
			model.addAttribute("actionSuccess", false);
			model.addAttribute("actionMessage", "Failed to execute database VACUUM: " + e.getMessage());
		}
		populateModel(model);
		return "fragments/retention-card :: retentionCard";
	}

	@PostMapping("/system/rollup-catchup")
	public String triggerRollupCatchUp(HttpServletResponse response, Model model) {
		if (rejectViewerMaintenance(response, model, "Subnet rollup catch-up")) {
			return "fragments/retention-card :: retentionCard";
		}
		try {
			RollupAggregationService.RollupExecutionResult result = rollupAggregationService.executeManualCatchUp(6);
			model.addAttribute("actionSuccess", true);
			model.addAttribute("actionMessage", String.format(
					"Subnet rollup catch-up executed successfully in %dms: persisted %d subnet rollups across the last 6 hours.",
					result.durationMs(), result.persistedRollups()
			));
		} catch (Exception e) {
			model.addAttribute("actionSuccess", false);
			model.addAttribute("actionMessage", "Failed to execute subnet rollup catch-up: " + e.getMessage());
		}
		populateModel(model);
		return "fragments/retention-card :: retentionCard";
	}

	@PostMapping("/system/clear-cache")
	public String triggerClearCache(HttpServletResponse response, Model model) {
		if (rejectViewerMaintenance(response, model, "Cache invalidation")) {
			return "fragments/retention-card :: retentionCard";
		}
		try {
			if (entityResolver != null) {
				entityResolver.clearCache();
			}
			model.addAttribute("actionSuccess", true);
			model.addAttribute("actionMessage", "Entity resolution in-memory cache cleared successfully. Subsequent requests will query persistent storage and MMDB.");
		} catch (Exception e) {
			model.addAttribute("actionSuccess", false);
			model.addAttribute("actionMessage", "Failed to clear entity cache: " + e.getMessage());
		}
		populateModel(model);
		return "fragments/retention-card :: retentionCard";
	}

	@GetMapping("/system/mcp-telemetry")
	public String mcpTelemetryFragment(
			@RequestParam(name = "autoRefresh", defaultValue = "false") boolean autoRefresh,
			Model model) {
		populateMcpModel(model, autoRefresh);
		return "fragments/mcp-telemetry-card :: mcpTelemetryCard";
	}

	@PostMapping("/system/mcp-telemetry/reset")
	public String resetMcpTelemetry(
			@RequestParam(name = "autoRefresh", defaultValue = "false") boolean autoRefresh,
			HttpServletResponse response,
			Model model) {
		if (!canResetMcpTelemetry()) {
			response.setStatus(HttpStatus.FORBIDDEN.value());
			model.addAttribute("mcpActionSuccess", false);
			model.addAttribute("mcpActionMessage",
					"Resetting MCP telemetry requires an ADMIN or OPERATOR session when token authentication is enabled.");
			populateMcpModel(model, autoRefresh);
			return "fragments/mcp-telemetry-card :: mcpTelemetryCard";
		}
		if (mcpTelemetryService != null) {
			mcpTelemetryService.reset();
		}
		model.addAttribute("mcpActionSuccess", true);
		model.addAttribute("mcpActionMessage", "In-memory MCP telemetry counters and activity history have been reset.");
		populateMcpModel(model, autoRefresh);
		return "fragments/mcp-telemetry-card :: mcpTelemetryCard";
	}

	private boolean canResetMcpTelemetry() {
		if (securityService == null || !securityService.hasConfiguredTokens()) {
			return true;
		}
		CollectorAuthContext.AuthPrincipal principal = CollectorAuthContext.get();
		return principal != null
				&& principal.role() != null
				&& !principal.role().isViewer()
				&& !principal.role().isAiAgent();
	}

	private void populateMcpModel(Model model, boolean autoRefresh) {
		model.addAttribute("mcpConfig", properties.getMcp());
		model.addAttribute("mcpSqlEffective", properties.isMcpSqlToolEffectivelyEnabled());
		model.addAttribute("mcpTelemetry", mcpTelemetryService != null ? mcpTelemetryService.snapshot() : null);
		model.addAttribute("mcpPool", forensicSqlExecutor != null ? forensicSqlExecutor.getPoolDiagnostics() : null);
		model.addAttribute("mcpAutoRefresh", autoRefresh);
		model.addAttribute("canResetMcpTelemetry", canResetMcpTelemetry());
	}

	private boolean rejectViewerMaintenance(HttpServletResponse response, Model model, String actionName) {
		if (!properties.canPerformSystemAdmin()) {
			response.setStatus(HttpStatus.FORBIDDEN.value());
			model.addAttribute("actionSuccess", false);
			model.addAttribute("actionMessage", actionName + " is disabled in " + properties.getMode() + " mode.");
			populateModel(model);
			return true;
		}
		return false;
	}

	private void populateModel(Model model) {
		SystemStatusDto status = systemStatusService.getSystemStatus();
		model.addAttribute("status", status);
		populateMcpModel(model, false);
	}
}
