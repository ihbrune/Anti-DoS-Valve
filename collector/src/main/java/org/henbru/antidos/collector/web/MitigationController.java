package org.henbru.antidos.collector.web;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import org.henbru.antidos.collector.config.CollectorProperties;
import org.henbru.antidos.collector.security.CollectorAuthContext;
import org.henbru.antidos.collector.mitigation.AutoMitigationService;
import org.henbru.antidos.collector.mitigation.MitigationService;
import org.henbru.antidos.collector.model.MitigationAuditEntry;
import org.henbru.antidos.collector.model.MitigationRule;
import org.henbru.antidos.collector.model.MonitoredValve;
import org.henbru.antidos.collector.notification.AlertNotificationService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

import jakarta.servlet.http.HttpServletResponse;

/**
 * Web &amp; HTMX controller for managing dynamic CIDR mitigations, ASN batch blocks,
 * pre-flight collateral damage checks, deterrence monitoring, and audit trails.
 */
@Controller
@ConditionalOnWebApplication
public class MitigationController {

	private final MitigationService mitigationService;
	private final AutoMitigationService autoMitigationService;
	private final AlertNotificationService notificationService;
	private final CollectorProperties properties;

	@Autowired
	public MitigationController(
			MitigationService mitigationService,
			AutoMitigationService autoMitigationService,
			@Autowired(required = false) AlertNotificationService notificationService,
			CollectorProperties properties) {
		this.mitigationService = mitigationService;
		this.autoMitigationService = autoMitigationService;
		this.notificationService = notificationService;
		this.properties = properties;
	}

	public MitigationController(
			MitigationService mitigationService,
			AutoMitigationService autoMitigationService,
			CollectorProperties properties) {
		this(mitigationService, autoMitigationService, null, properties);
	}

	@GetMapping("/mitigation")
	public String mitigationPage(
			@RequestParam(value = "tab", defaultValue = "overview") String tab,
			@RequestParam(value = "historySearch", required = false) String historySearch,
			@RequestParam(value = "historyStatus", defaultValue = "ALL") String historyStatus,
			@RequestParam(value = "historyPage", defaultValue = "1") int historyPage,
			@RequestParam(value = "historyLimit", defaultValue = "50") int historyLimit,
			@RequestParam(value = "uaHistorySearch", required = false) String uaHistorySearch,
			@RequestParam(value = "uaHistoryStatus", defaultValue = "ALL") String uaHistoryStatus,
			@RequestParam(value = "uaHistoryPage", defaultValue = "1") int uaHistoryPage,
			@RequestParam(value = "uaHistoryLimit", defaultValue = "50") int uaHistoryLimit,
			@RequestParam(value = "auditSearch", required = false) String auditSearch,
			@RequestParam(value = "auditAction", defaultValue = "ALL") String auditAction,
			@RequestParam(value = "auditActor", defaultValue = "ALL") String auditActor,
			@RequestParam(value = "auditTargetType", defaultValue = "ALL") String auditTargetType,
			@RequestParam(value = "auditPage", defaultValue = "1") int auditPage,
			@RequestParam(value = "auditLimit", defaultValue = "50") int auditLimit,
			@RequestParam(value = "cidr", required = false) String prefillCidr,
			@RequestParam(value = "asn", required = false) Long prefillAsn,
			@RequestParam(value = "reason", required = false) String prefillReason,
			@RequestParam(value = "ttlMinutes", required = false) Integer prefillTtlMinutes,
			@RequestParam(value = "source", required = false) String prefillSource,
			@RequestParam(value = "prefillUa", required = false) String prefillUa,
			@RequestParam(value = "filterAsn", required = false) String filterAsn,
			Model model) {

		String effectiveRequestTab = tab;
		if ("overview".equalsIgnoreCase(effectiveRequestTab)) {
			if ((prefillCidr != null && !prefillCidr.isBlank()) || (prefillAsn != null && prefillAsn > 0)) {
				effectiveRequestTab = "active";
			} else if (prefillUa != null && !prefillUa.isBlank()) {
				effectiveRequestTab = "useragents";
			}
		}

		populateMitigationModel(model, effectiveRequestTab, historySearch, historyStatus, historyPage, historyLimit,
				uaHistorySearch, uaHistoryStatus, uaHistoryPage, uaHistoryLimit,
				auditSearch, auditAction, auditActor, auditTargetType, auditPage, auditLimit, null, null);
		model.addAttribute("initialFilterAsn", filterAsn != null ? filterAsn.trim() : "");
		int defaultTtl = (prefillTtlMinutes != null && prefillTtlMinutes > 0)
				? prefillTtlMinutes
				: properties.getDefaultMitigationTtlMinutes();
		model.addAttribute("prefillCidr", prefillCidr != null ? prefillCidr.trim() : "");
		model.addAttribute("prefillAsn", prefillAsn);
		model.addAttribute("prefillReason", prefillReason != null ? prefillReason.trim() : "");
		model.addAttribute("prefillTtlMinutes", defaultTtl);
		model.addAttribute("prefillSource", prefillSource != null ? prefillSource.trim() : MitigationRule.SOURCE_MANUAL);
		model.addAttribute("prefillUa", prefillUa != null ? prefillUa.trim() : "");

		if (prefillCidr != null && !prefillCidr.isBlank()) {
			List<String> lines = parseInputCidrs(prefillCidr);
			model.addAttribute("preflightResult", mitigationService.evaluatePreflight(lines));
		}
		if (prefillAsn != null && prefillAsn > 0) {
			model.addAttribute("asnPreview", mitigationService.previewAsnBatch(prefillAsn, 24));
		}
		if (prefillUa != null && !prefillUa.isBlank()) {
			model.addAttribute("uaPreflightResult", mitigationService.evaluateUaPreflight(prefillUa.trim()));
		}

		return "mitigation";
	}

	@GetMapping("/fragments/mitigation-content")
	public String mitigationContentFragment(
			@RequestParam(value = "tab", defaultValue = "overview") String tab,
			@RequestParam(value = "historySearch", required = false) String historySearch,
			@RequestParam(value = "historyStatus", defaultValue = "ALL") String historyStatus,
			@RequestParam(value = "historyPage", defaultValue = "1") int historyPage,
			@RequestParam(value = "historyLimit", defaultValue = "50") int historyLimit,
			@RequestParam(value = "uaHistorySearch", required = false) String uaHistorySearch,
			@RequestParam(value = "uaHistoryStatus", defaultValue = "ALL") String uaHistoryStatus,
			@RequestParam(value = "uaHistoryPage", defaultValue = "1") int uaHistoryPage,
			@RequestParam(value = "uaHistoryLimit", defaultValue = "50") int uaHistoryLimit,
			@RequestParam(value = "auditSearch", required = false) String auditSearch,
			@RequestParam(value = "auditAction", defaultValue = "ALL") String auditAction,
			@RequestParam(value = "auditActor", defaultValue = "ALL") String auditActor,
			@RequestParam(value = "auditTargetType", defaultValue = "ALL") String auditTargetType,
			@RequestParam(value = "auditPage", defaultValue = "1") int auditPage,
			@RequestParam(value = "auditLimit", defaultValue = "50") int auditLimit,
			@RequestParam(value = "filterAsn", required = false) String filterAsn,
			Model model) {
		populateMitigationModel(model, tab, historySearch, historyStatus, historyPage, historyLimit,
				uaHistorySearch, uaHistoryStatus, uaHistoryPage, uaHistoryLimit,
				auditSearch, auditAction, auditActor, auditTargetType, auditPage, auditLimit, null, null);
		model.addAttribute("initialFilterAsn", filterAsn != null ? filterAsn.trim() : "");
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	@PostMapping("/mitigation/preflight")
	public String evaluatePreflight(
			@RequestParam(value = "cidrInput", required = false) String cidrInput,
			Model model) {
		List<String> cidrs = parseInputCidrs(cidrInput);
		MitigationService.PreflightCheckResult preflight = mitigationService.evaluatePreflight(cidrs);
		model.addAttribute("preflightResult", preflight);
		model.addAttribute("preflightCheckedAt",
				java.time.LocalTime.now().format(java.time.format.DateTimeFormatter.ofPattern("HH:mm:ss")));
		return "fragments/mitigation-content :: preflightBox";
	}

	@PostMapping("/mitigation/asn-preview")
	public String previewAsn(
			@RequestParam(value = "asn", required = false) Long asn,
			@RequestParam(value = "hours", defaultValue = "24") int hours,
			Model model) {
		if (asn != null && asn > 0) {
			model.addAttribute("asnPreview", mitigationService.previewAsnBatch(asn, hours));
		} else {
			model.addAttribute("asnPreviewError", "Please enter a valid ASN number (e.g. 64496) before previewing.");
		}
		return "fragments/mitigation-content :: asnPreviewBox";
	}

	@GetMapping("/mitigation/radar")
	public String carpetRadarFragment(
			@RequestParam(value = "hours", required = false) Integer hours,
			Model model) {
		AutoMitigationService.EffectiveAutoSettings config = autoMitigationService.getEffectiveSettings();
		int effectiveHours = (hours != null && hours > 0) ? hours : config.carpetWindowHours();
		model.addAttribute("autoSettings", config);
		model.addAttribute("carpetRadar", autoMitigationService.getCarpetRadar(effectiveHours));
		return "fragments/mitigation-content :: carpetRadarSection";
	}

	@PostMapping("/mitigation/block")
	public String createBlock(
			@RequestParam("cidrInput") String cidrInput,
			@RequestParam(value = "ttlMinutes", defaultValue = "60") int ttlMinutes,
			@RequestParam(value = "reason", required = false) String reason,
			@RequestParam(value = "source", defaultValue = "MANUAL") String source,
			@RequestParam(value = "confirmOverride", defaultValue = "false") boolean confirmOverride,
			HttpServletResponse response,
			Model model) {

		if (rejectViewerMutation(response, model, "Creating dynamic blocks")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}

		List<String> rawCidrs = parseInputCidrs(cidrInput);
		MitigationService.PreflightCheckResult preflight = mitigationService.evaluatePreflight(rawCidrs);

		if (!preflight.invalidInputs().isEmpty()) {
			populateMitigationModel(model, null, "Validation failed: " + String.join("; ", preflight.invalidInputs()));
			model.addAttribute("preflightResult", preflight);
			return "fragments/mitigation-content :: mitigationDashboard";
		}

		if (preflight.validCidrs().isEmpty()) {
			populateMitigationModel(model, null, "Please enter at least one valid IPv4 (/16..32) or IPv6 (/32..128) CIDR.");
			return "fragments/mitigation-content :: mitigationDashboard";
		}

		if (preflight.hasCriticalWarnings() && !confirmOverride) {
			populateMitigationModel(model, null,
					"Pre-flight safety check detected collateral damage risk (authenticated users, search engines, or private network). Check 'Override Safety Warning' to proceed.");
			model.addAttribute("preflightResult", preflight);
			return "fragments/mitigation-content :: mitigationDashboard";
		}

		try {
			String actor = CollectorAuthContext.getEffectiveActor(properties.getMode().isOperator() ? "OPERATOR" : "ADMIN");
			if (preflight.validCidrs().size() == 1) {
				MitigationRule saved = mitigationService.createOrUpdateBlock(
						preflight.validCidrs().getFirst(), ttlMinutes, reason, source, null, actor);
				populateMitigationModel(model,
						"Dynamic block active for " + saved.cidr() + " (TTL: " + ttlMinutes + " min) and synchronized to fleet.",
						null);
			} else {
				List<MitigationRule> created = mitigationService.createBatchBlocks(
						preflight.validCidrs(), ttlMinutes, reason, source, "MANUAL-BATCH", actor);
				populateMitigationModel(model,
						"Activated batch of " + created.size() + " dynamic CIDR blocks (TTL: " + ttlMinutes + " min) and synchronized to fleet.",
						null);
			}
		} catch (Exception e) {
			populateMitigationModel(model, null, "Could not create dynamic block: " + e.getMessage());
		}

		return "fragments/mitigation-content :: mitigationDashboard";
	}

	@PostMapping("/mitigation/asn-block")
	public String blockAsnSubnets(
			@RequestParam("asn") long asn,
			@RequestParam(value = "hours", defaultValue = "24") int hours,
			@RequestParam(value = "ttlMinutes", defaultValue = "60") int ttlMinutes,
			@RequestParam(value = "reason", required = false) String reason,
			HttpServletResponse response,
			Model model) {
		if (rejectViewerMutation(response, model, "Blocking ASN subnets")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		try {
			String actor = CollectorAuthContext.getEffectiveActor(properties.getMode().isOperator() ? "OPERATOR" : "ADMIN");
			List<MitigationRule> created = mitigationService.blockAsnSubnets(asn, hours, ttlMinutes, reason, actor);
			if (created.isEmpty()) {
				populateMitigationModel(model, null, null);
				model.addAttribute("asnPreviewError",
						"No eligible unauthenticated subnets found for ASN " + asn + " in the last " + hours + "h.");
			} else {
				populateMitigationModel(model,
						"Blocked " + created.size() + " active unauthenticated subnet(s) from ASN " + asn
								+ " (Batch ID: " + created.getFirst().batchId() + ", TTL: " + ttlMinutes + " min).",
						null);
			}
		} catch (Exception e) {
			populateMitigationModel(model, null, "ASN batch mitigation failed: " + e.getMessage());
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	@PostMapping("/mitigation/{id}/extend")
	public String extendRule(
			@PathVariable("id") long id,
			@RequestParam(value = "additionalMinutes", defaultValue = "60") int additionalMinutes,
			@RequestParam(value = "tab", defaultValue = "active") String tab,
			HttpServletResponse response,
			Model model) {
		if (rejectViewerMutation(response, model, "Extending dynamic blocks")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		String actor = CollectorAuthContext.getEffectiveActor(properties.getMode().isOperator() ? "OPERATOR" : "ADMIN");
		var updated = mitigationService.extendBlock(id, additionalMinutes, actor);
		if (updated.isPresent()) {
			populateMitigationModel(model, tab, null, "ALL", 1, 50, null, "ALL", "ALL", 1, 50,
					"Extended dynamic block " + updated.get().cidr() + " by +" + additionalMinutes + " minutes.",
					null);
		} else {
			populateMitigationModel(model, tab, null, "ALL", 1, 50, null, "ALL", "ALL", 1, 50,
					null, "Rule #" + id + " not found.");
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	@PostMapping("/mitigation/{id}/revoke")
	public String revokeRule(
			@PathVariable("id") long id,
			@RequestParam(value = "reason", required = false) String reason,
			@RequestParam(value = "tab", defaultValue = "active") String tab,
			HttpServletResponse response,
			Model model) {
		if (rejectViewerMutation(response, model, "Revoking dynamic blocks")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		String actor = CollectorAuthContext.getEffectiveActor(properties.getMode().isOperator() ? "OPERATOR" : "ADMIN");
		var revoked = mitigationService.revokeBlock(id, reason, actor);
		if (revoked.isPresent()) {
			populateMitigationModel(model, tab, null, "ALL", 1, 50, null, "ALL", "ALL", 1, 50,
					"Revoked dynamic block " + revoked.get().cidr() + " and removed from fleet.",
					null);
		} else {
			populateMitigationModel(model, tab, null, "ALL", 1, 50, null, "ALL", "ALL", 1, 50,
					null, "Rule #" + id + " not found.");
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	@PostMapping("/mitigation/batch/revoke")
	public String revokeBatch(
			@RequestParam("batchId") String batchId,
			@RequestParam(value = "reason", required = false) String reason,
			HttpServletResponse response,
			Model model) {
		if (rejectViewerMutation(response, model, "Revoking mitigation batches")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		String actor = CollectorAuthContext.getEffectiveActor(properties.getMode().isOperator() ? "OPERATOR" : "ADMIN");
		int count = mitigationService.revokeBatch(batchId, reason, actor);
		populateMitigationModel(model,
				"Revoked " + count + " rule(s) in batch '" + batchId + "' and synchronized to fleet.",
				null);
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	@PostMapping("/mitigation/asn/revoke")
	public String revokeByAsn(
			@RequestParam("asn") long asn,
			@RequestParam(value = "reason", required = false) String reason,
			@RequestParam(value = "tab", defaultValue = "active") String tab,
			HttpServletResponse response,
			Model model) {
		String targetTab = "overview".equalsIgnoreCase(tab) ? "overview" : "active";
		if (rejectViewerMutation(response, model, "Revoking ASN mitigation rules", targetTab)) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		if (asn <= 0) {
			populateTabModel(model, targetTab, null, "Invalid ASN specified for revocation.");
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		String actor = CollectorAuthContext.getEffectiveActor(properties.getMode().isOperator() ? "OPERATOR" : "ADMIN");
		int count = mitigationService.revokeByAsn(asn, reason, actor);
		if (count > 0) {
			populateTabModel(model, targetTab,
					"Revoked all " + count + " active CIDR rule(s) for ASN " + asn + " and synchronized to fleet.",
					null);
		} else {
			populateTabModel(model, targetTab,
					"No active CIDR rules found for ASN " + asn + ".",
					null);
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	@PostMapping("/mitigation/flush")
	public String flushAllRules(
			@RequestParam(value = "reason", required = false) String reason,
			HttpServletResponse response,
			Model model) {
		if (rejectViewerMutation(response, model, "Emergency flush")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		String actor = CollectorAuthContext.getEffectiveActor(properties.getMode().isOperator() ? "OPERATOR" : "ADMIN");
		int count = mitigationService.revokeAll(reason, actor);
		populateMitigationModel(model,
				"Emergency flush executed: Revoked all " + count + " active dynamic rule(s) across the entire fleet.",
				null);
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	@PostMapping("/mitigation/prune-to-cap")
	public String pruneRulesToCap(
			@RequestParam(value = "targetCap", required = false) Integer targetCap,
			HttpServletResponse response,
			Model model) {
		if (rejectViewerMutation(response, model, "Pruning mitigation rules to cap")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		try {
			int effectiveCap = (targetCap != null && targetCap > 0)
					? targetCap
					: autoMitigationService.getEffectiveSettings().maxActiveRules();
			String actor = CollectorAuthContext.getEffectiveActor(properties.getMode().isOperator() ? "OPERATOR" : "ADMIN");
			MitigationService.PruneToCapResult res = mitigationService.pruneActiveRulesToCap(effectiveCap, actor);
			if (res.revokedCount() == 0) {
				populateMitigationModel(model,
						"Active rules (" + res.beforeCount() + ") are already within the configured cap of " + res.targetCap() + ".",
						null);
			} else {
				populateMitigationModel(model,
						"Trimmed active rules from " + res.beforeCount() + " down to " + res.afterCount()
								+ " (cap: " + res.targetCap() + "). Revoked " + res.revokedCount()
								+ " lowest-priority rule(s): " + res.revokedUnusedCount() + " unused, "
								+ res.revokedDeterredCount() + " deterred, " + res.revokedObservingCount()
								+ " observing, " + res.revokedPersistentCount() + " persistent — and synchronized to fleet.",
						null);
			}
		} catch (Exception e) {
			populateMitigationModel(model, null, "Failed to prune active rules to cap: " + e.getMessage());
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	public String pruneRulesToCap(Integer targetCap, Model model) {
		return pruneRulesToCap(targetCap, null, model);
	}

	@PostMapping("/mitigation/sync")
	public String syncFleet(HttpServletResponse response, Model model) {
		if (rejectNonAdminMutation(response, model, "Fleet mitigation synchronization", "overview")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		mitigationService.refreshDeterrenceMetrics();
		MitigationService.FleetSyncResult res = mitigationService.syncFleetMitigations();
		if (res.errors().isEmpty()) {
			populateTabModel(model, "overview",
					"Synchronized " + res.activeRulesCount() + " active rule(s) to " + res.syncedValvesCount()
							+ "/" + res.targetValvesCount() + " mitigation-enabled Valve(s) (revision: " + res.revision() + ").",
					null);
		} else {
			populateTabModel(model, "overview",
					"Synchronized " + res.syncedValvesCount() + "/" + res.targetValvesCount() + " Valve(s).",
					"Sync warnings: " + String.join("; ", res.errors()));
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	@PostMapping("/mitigation/auto/settings")
	public String updateAutoMitigationSettings(
			@RequestParam(value = "enabled", defaultValue = "false") boolean enabled,
			@RequestParam(value = "dryRun", defaultValue = "false") boolean dryRun,
			@RequestParam(value = "carpetMinSubnets", defaultValue = "3") int carpetMinSubnets,
			@RequestParam(value = "carpetMinRequests", defaultValue = "5000") long carpetMinRequests,
			@RequestParam(value = "carpetWindowHours", defaultValue = "1") int carpetWindowHours,
			@RequestParam(value = "protectedAsns", defaultValue = "8075,16509,14618,15169,13335") String protectedAsns,
			@RequestParam(value = "blockedAsns", required = false, defaultValue = "") String blockedAsns,
			@RequestParam(value = "maxReturningRatioPct", defaultValue = "5.0") double maxReturningRatioPct,
			@RequestParam(value = "maxAuthenticatedRequests", defaultValue = "0") long maxAuthenticatedRequests,
			@RequestParam(value = "carpetMinRequestsPerSubnet", defaultValue = "20") long carpetMinRequestsPerSubnet,
			@RequestParam(value = "maxActiveRules", defaultValue = "50") int maxActiveRules,
			@RequestParam(value = "defaultTtlMinutes", defaultValue = "60") int defaultTtlMinutes,
			@RequestParam(value = "autoExtendPersistent", defaultValue = "false") boolean autoExtendPersistent,
			@RequestParam(value = "maxExtensionHours", defaultValue = "24") int maxExtensionHours,
			@RequestParam(value = "webhookEnabled", defaultValue = "false") boolean webhookEnabled,
			@RequestParam(value = "webhookUrl", required = false) String webhookUrl,
			@RequestParam(value = "notifyOnDryRun", defaultValue = "false") boolean notifyOnDryRun,
			@RequestParam(value = "notifyOnEmergencyFlush", defaultValue = "false") boolean notifyOnEmergencyFlush,
			HttpServletResponse response,
			Model model) {
		if (rejectNonAdminMutation(response, model, "Updating autonomous defense settings")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		try {
			autoMitigationService.updateSettings(
					enabled, dryRun, carpetMinSubnets, carpetMinRequests,
					carpetWindowHours, protectedAsns, blockedAsns,
					maxReturningRatioPct, maxAuthenticatedRequests, carpetMinRequestsPerSubnet,
					maxActiveRules, defaultTtlMinutes,
					autoExtendPersistent, maxExtensionHours, "ADMIN");
			if (notificationService != null) {
				notificationService.updateSettings(webhookEnabled, webhookUrl, notifyOnDryRun, notifyOnEmergencyFlush, "ADMIN");
			}
			populateMitigationModel(model, "Autonomous defense and notification settings saved to system_settings.", null);
		} catch (Exception e) {
			populateMitigationModel(model, null, "Failed to update autonomous defense settings: " + e.getMessage());
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	public String updateAutoMitigationSettings(
			boolean enabled,
			boolean dryRun,
			int carpetMinSubnets,
			long carpetMinRequests,
			int carpetWindowHours,
			String protectedAsns,
			double maxReturningRatioPct,
			int maxActiveRules,
			int defaultTtlMinutes,
			boolean autoExtendPersistent,
			int maxExtensionHours,
			Model model) {
		return updateAutoMitigationSettings(
				enabled, dryRun, carpetMinSubnets, carpetMinRequests, carpetWindowHours,
				protectedAsns, maxReturningRatioPct, 0L, maxActiveRules, defaultTtlMinutes,
				autoExtendPersistent, maxExtensionHours, model);
	}

	public String updateAutoMitigationSettings(
			boolean enabled,
			boolean dryRun,
			int carpetMinSubnets,
			long carpetMinRequests,
			int carpetWindowHours,
			String protectedAsns,
			double maxReturningRatioPct,
			long maxAuthenticatedRequests,
			int maxActiveRules,
			int defaultTtlMinutes,
			boolean autoExtendPersistent,
			int maxExtensionHours,
			Model model) {
		return updateAutoMitigationSettings(
				enabled, dryRun, carpetMinSubnets, carpetMinRequests, carpetWindowHours,
				protectedAsns, maxReturningRatioPct, maxAuthenticatedRequests,
				autoMitigationService.getEffectiveSettings().carpetMinRequestsPerSubnet(),
				maxActiveRules, defaultTtlMinutes, autoExtendPersistent, maxExtensionHours, model);
	}

	public String updateAutoMitigationSettings(
			boolean enabled,
			boolean dryRun,
			int carpetMinSubnets,
			long carpetMinRequests,
			int carpetWindowHours,
			String protectedAsns,
			double maxReturningRatioPct,
			long maxAuthenticatedRequests,
			long carpetMinRequestsPerSubnet,
			int maxActiveRules,
			int defaultTtlMinutes,
			boolean autoExtendPersistent,
			int maxExtensionHours,
			Model model) {
		if (!properties.canPerformSystemAdmin()) {
			populateMitigationModel(model, null, "Updating autonomous defense settings is disabled in " + properties.getMode() + " mode.");
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		try {
			autoMitigationService.updateSettings(
					enabled, dryRun, carpetMinSubnets, carpetMinRequests,
					carpetWindowHours, protectedAsns,
					maxReturningRatioPct, maxAuthenticatedRequests, carpetMinRequestsPerSubnet,
					maxActiveRules, defaultTtlMinutes,
					autoExtendPersistent, maxExtensionHours, "ADMIN");
			populateMitigationModel(model, "Autonomous defense and notification settings saved to system_settings.", null);
		} catch (Exception e) {
			populateMitigationModel(model, null, "Failed to update autonomous defense settings: " + e.getMessage());
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	@PostMapping("/mitigation/auto/toggle")
	public String toggleAutoMitigationSetting(
			@RequestParam("property") String property,
			HttpServletResponse response,
			Model model) {
		if (rejectNonAdminMutation(response, model, "Toggling autonomous defense settings")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		try {
			AutoMitigationService.EffectiveAutoSettings current = autoMitigationService.getEffectiveSettings();
			boolean newEnabled = current.enabled();
			boolean newDryRun = current.dryRun();
			if ("enabled".equalsIgnoreCase(property)) {
				newEnabled = !newEnabled;
			} else if ("dryRun".equalsIgnoreCase(property)) {
				newDryRun = !newDryRun;
			}
			autoMitigationService.updateSettings(
					newEnabled, newDryRun, current.carpetMinSubnets(), current.carpetMinRequests(),
					current.carpetWindowHours(), current.protectedAsns(),
					current.maxReturningRatioPct(), current.maxAuthenticatedRequests(),
					current.carpetMinRequestsPerSubnet(),
					current.maxActiveRules(), current.defaultTtlMinutes(),
					current.autoExtendPersistent(), current.maxExtensionHours(), "ADMIN");
			populateMitigationModel(model, "Toggled " + property + " to " + ("enabled".equalsIgnoreCase(property) ? newEnabled : newDryRun) + ".", null);
		} catch (Exception e) {
			populateMitigationModel(model, null, "Failed to toggle setting: " + e.getMessage());
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	public String toggleAutoMitigationSetting(String property, Model model) {
		return toggleAutoMitigationSetting(property, null, model);
	}

	@PostMapping("/mitigation/auto/reset")
	public String resetAutoMitigationSettings(HttpServletResponse response, Model model) {
		if (rejectNonAdminMutation(response, model, "Resetting autonomous defense settings")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		try {
			autoMitigationService.resetToDefaults("ADMIN");
			if (notificationService != null) {
				notificationService.resetToDefaults("ADMIN");
			}
			populateMitigationModel(model, "Autonomous defense and notification settings reset to application.yaml defaults.", null);
		} catch (Exception e) {
			populateMitigationModel(model, null, "Failed to reset settings: " + e.getMessage());
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	public String resetAutoMitigationSettings(Model model) {
		return resetAutoMitigationSettings(null, model);
	}

	@PostMapping("/mitigation/webhook/test")
	public String testWebhook(HttpServletResponse response, Model model) {
		if (rejectNonAdminMutation(response, model, "Sending test webhook notifications")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		if (notificationService != null) {
			AlertNotificationService.TestResult res = notificationService.sendTestNotification();
			if (res.success()) {
				populateMitigationModel(model, res.message(), null);
			} else {
				populateMitigationModel(model, null, res.message());
			}
		} else {
			populateMitigationModel(model, null, "AlertNotificationService is not available.");
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	@PostMapping("/mitigation/auto/evaluate")
	public String triggerAutoEvaluation(HttpServletResponse response, Model model) {
		if (rejectNonAdminMutation(response, model, "Autonomous defense evaluation")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		try {
			AutoMitigationService.EffectiveAutoSettings config = autoMitigationService.getEffectiveSettings();
			var candidates = autoMitigationService.runEvaluationCycle(config);
			populateMitigationModel(model, "Autonomous evaluation completed. Evaluated " + candidates.size() + " candidate ASN(s).", null);
		} catch (Exception e) {
			populateMitigationModel(model, null, "Evaluation error: " + e.getMessage());
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	public String triggerAutoEvaluation(Model model) {
		return triggerAutoEvaluation(null, model);
	}

	// =========================================================================
	// User-Agent Defense Endpoints (Tab 2)
	// =========================================================================

	@PostMapping("/mitigation/ua/preflight")
	public String evaluateUaPreflight(
			@RequestParam(value = "uaInput", required = false) String uaInput,
			Model model) {
		MitigationService.UaPreflightCheckResult preflight = mitigationService.evaluateUaPreflight(uaInput);
		model.addAttribute("uaPreflightResult", preflight);
		model.addAttribute("uaPreflightCheckedAt",
				java.time.LocalTime.now().format(java.time.format.DateTimeFormatter.ofPattern("HH:mm:ss")));
		return "fragments/mitigation-content :: uaPreflightBox";
	}

	@PostMapping("/mitigation/ua/block")
	public String createUaBlock(
			@RequestParam(value = "uaInput", required = false) String uaInput,
			@RequestParam(value = "ttlMinutes", defaultValue = "120") int ttlMinutes,
			@RequestParam(value = "reason", required = false) String reason,
			@RequestParam(value = "confirmOverride", defaultValue = "false") boolean confirmOverride,
			HttpServletResponse response,
			Model model) {
		if (rejectViewerMutation(response, model, "Creating dynamic User-Agent blocks", "useragents")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		MitigationService.UaPreflightCheckResult preflight = mitigationService.evaluateUaPreflight(uaInput);
		if (!preflight.valid()) {
			populateUaModel(model, null, "User-Agent header is invalid.");
			model.addAttribute("prefillUa", uaInput != null ? uaInput.trim() : "");
			model.addAttribute("uaPreflightResult", preflight);
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		if (preflight.hasCriticalWarnings() && !confirmOverride) {
			populateUaModel(model, null,
					"Pre-flight safety check detected Stage-0 immunity, ALWAYS_ALLOW override, or authenticated sessions. Check 'Override Safety Warning' to proceed.");
			model.addAttribute("prefillUa", preflight.rawUserAgent());
			model.addAttribute("uaPreflightResult", preflight);
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		try {
			String actor = CollectorAuthContext.getEffectiveActor(properties.getMode().isOperator() ? "OPERATOR" : "ADMIN");
			var saved = mitigationService.createOrUpdateUaBlock(
					preflight.rawUserAgent(), ttlMinutes, reason,
					org.henbru.antidos.collector.model.MitigationUaRule.SOURCE_MANUAL,
					null, confirmOverride, actor);
			populateUaModel(model,
					"Dynamic User-Agent block active for " + saved.hexHash32()
							+ " (" + saved.shortUserAgent() + ", TTL: " + ttlMinutes + " min) and synchronized to fleet.",
					null);
		} catch (Exception e) {
			populateUaModel(model, null, "Could not activate dynamic User-Agent block: " + e.getMessage());
			model.addAttribute("prefillUa", uaInput != null ? uaInput.trim() : "");
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	@PostMapping("/mitigation/ua/{id}/extend")
	public String extendUaRule(
			@PathVariable("id") long id,
			@RequestParam(value = "additionalMinutes", defaultValue = "60") int additionalMinutes,
			HttpServletResponse response,
			Model model) {
		if (rejectViewerMutation(response, model, "Extending dynamic User-Agent blocks", "useragents")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		String actor = CollectorAuthContext.getEffectiveActor(properties.getMode().isOperator() ? "OPERATOR" : "ADMIN");
		var updated = mitigationService.extendUaBlock(id, additionalMinutes, actor);
		if (updated.isPresent()) {
			populateUaModel(model,
					"Extended User-Agent rule " + updated.get().hexHash32() + " by +" + additionalMinutes + " minutes.",
					null);
		} else {
			populateUaModel(model, null, "User-Agent rule #" + id + " not found.");
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	@PostMapping("/mitigation/ua/{id}/revoke")
	public String revokeUaRule(
			@PathVariable("id") long id,
			@RequestParam(value = "reason", required = false) String reason,
			HttpServletResponse response,
			Model model) {
		if (rejectViewerMutation(response, model, "Revoking dynamic User-Agent blocks", "useragents")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		String actor = CollectorAuthContext.getEffectiveActor(properties.getMode().isOperator() ? "OPERATOR" : "ADMIN");
		var revoked = mitigationService.revokeUaBlock(id, reason, actor);
		if (revoked.isPresent()) {
			populateUaModel(model,
					"Revoked dynamic User-Agent block " + revoked.get().hexHash32() + " and removed from fleet.",
					null);
		} else {
			populateUaModel(model, null, "User-Agent rule #" + id + " not found.");
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	@PostMapping("/mitigation/ua/flush")
	public String flushAllUaRules(
			@RequestParam(value = "reason", required = false) String reason,
			HttpServletResponse response,
			Model model) {
		if (rejectViewerMutation(response, model, "Emergency flush of User-Agent blocks", "useragents")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		String actor = CollectorAuthContext.getEffectiveActor(properties.getMode().isOperator() ? "OPERATOR" : "ADMIN");
		int count = mitigationService.revokeAllUaBlocks(reason, actor);
		populateUaModel(model,
				"Emergency flush executed: Revoked all " + count + " active dynamic User-Agent rule(s) across the fleet.",
				null);
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	@PostMapping("/mitigation/ua/auto/toggle")
	public String toggleUaAutoSetting(
			@RequestParam("property") String property,
			HttpServletResponse response,
			Model model) {
		if (rejectNonAdminMutation(response, model, "Toggling autonomous User-Agent defense settings", "useragents")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		try {
			var cur = mitigationService.getEffectiveUaAutoSettings();
			boolean newEnabled = cur.enabled();
			boolean newDryRun = cur.dryRun();
			if ("enabled".equalsIgnoreCase(property)) {
				newEnabled = !newEnabled;
			} else if ("dryRun".equalsIgnoreCase(property)) {
				newDryRun = !newDryRun;
			}
			mitigationService.updateUaAutoSettings(
					newEnabled, newDryRun, cur.defaultTtlMinutes(), cur.maxActiveRules(), cur.minRequests24h(),
					cur.blockManualCandidates(), cur.blockPillar1Spread(), cur.blockPillar2Correlated(),
					cur.blockPillar3Datacenter(), cur.blockSignatureAnomalies(), "ADMIN");
			populateUaModel(model,
					"Toggled UA auto " + property + " to " + ("enabled".equalsIgnoreCase(property) ? newEnabled : newDryRun) + ".",
					null);
		} catch (Exception e) {
			populateUaModel(model, null, "Failed to toggle User-Agent setting: " + e.getMessage());
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	@PostMapping("/mitigation/ua/auto/settings")
	public String updateUaAutoSettings(
			@RequestParam(value = "enabled", defaultValue = "false") boolean enabled,
			@RequestParam(value = "dryRun", defaultValue = "false") boolean dryRun,
			@RequestParam(value = "defaultTtlMinutes", defaultValue = "120") int defaultTtlMinutes,
			@RequestParam(value = "maxActiveRules", defaultValue = "100") int maxActiveRules,
			@RequestParam(value = "minRequests24h", defaultValue = "500") long minRequests24h,
			@RequestParam(value = "blockManualCandidates", defaultValue = "false") boolean blockManualCandidates,
			@RequestParam(value = "blockPillar1Spread", defaultValue = "false") boolean blockPillar1Spread,
			@RequestParam(value = "blockPillar2Correlated", defaultValue = "false") boolean blockPillar2Correlated,
			@RequestParam(value = "blockPillar3Datacenter", defaultValue = "false") boolean blockPillar3Datacenter,
			@RequestParam(value = "blockSignatureAnomalies", defaultValue = "false") boolean blockSignatureAnomalies,
			HttpServletResponse response,
			Model model) {
		if (rejectNonAdminMutation(response, model, "Updating autonomous User-Agent defense settings", "useragents")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		try {
			mitigationService.updateUaAutoSettings(
					enabled, dryRun, defaultTtlMinutes, maxActiveRules, minRequests24h,
					blockManualCandidates, blockPillar1Spread, blockPillar2Correlated,
					blockPillar3Datacenter, blockSignatureAnomalies, "ADMIN");
			populateUaModel(model, "Autonomous User-Agent defense settings saved to system_settings.", null);
		} catch (Exception e) {
			populateUaModel(model, null, "Failed to update User-Agent defense settings: " + e.getMessage());
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	@PostMapping("/mitigation/ua/auto/reset")
	public String resetUaAutoSettings(HttpServletResponse response, Model model) {
		if (rejectNonAdminMutation(response, model, "Resetting autonomous User-Agent defense settings", "useragents")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		try {
			mitigationService.resetUaAutoSettingsToDefaults("ADMIN");
			populateUaModel(model, "Autonomous User-Agent defense settings reset to defaults.", null);
		} catch (Exception e) {
			populateUaModel(model, null, "Failed to reset User-Agent settings: " + e.getMessage());
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	@PostMapping("/mitigation/ua/auto/evaluate")
	public String triggerUaAutoEvaluation(HttpServletResponse response, Model model) {
		if (rejectNonAdminMutation(response, model, "Autonomous User-Agent defense evaluation", "useragents")) {
			return "fragments/mitigation-content :: mitigationDashboard";
		}
		try {
			var res = mitigationService.evaluateAutoUaMitigation("ADMIN");
			populateUaModel(model,
					"User-Agent auto evaluation completed: " + res.candidatesEvaluated()
							+ " eligible candidate(s), " + res.rulesActivated() + " rule(s) activated, "
							+ res.dryRunLogged() + " dry-run event(s) logged, "
							+ res.skippedProtected() + " protected profile(s) skipped.",
					null);
		} catch (Exception e) {
			populateUaModel(model, null, "User-Agent evaluation error: " + e.getMessage());
		}
		return "fragments/mitigation-content :: mitigationDashboard";
	}

	private boolean rejectViewerMutation(HttpServletResponse response, Model model, String actionLabel) {
		return rejectViewerMutation(response, model, actionLabel, "active");
	}

	private boolean rejectViewerMutation(HttpServletResponse response, Model model, String actionLabel, String tab) {
		if (CollectorAuthContext.isAiAgent()) {
			if (response != null) {
				response.setStatus(HttpStatus.FORBIDDEN.value());
			}
			populateTabModel(model, tab, null, actionLabel + " is disabled on Web-UI routes for AI_AGENT. Use guarded /api/v1/mitigation endpoints.");
			return true;
		}
		if (properties.isViewerMode()) {
			if (response != null) {
				response.setStatus(HttpStatus.FORBIDDEN.value());
			}
			populateTabModel(model, tab, null, actionLabel + " is disabled in read-only VIEWER mode.");
			return true;
		}
		return false;
	}

	private boolean rejectNonAdminMutation(HttpServletResponse response, Model model, String actionLabel) {
		return rejectNonAdminMutation(response, model, actionLabel, "active");
	}

	private boolean rejectNonAdminMutation(HttpServletResponse response, Model model, String actionLabel, String tab) {
		if (!properties.canPerformSystemAdmin()) {
			if (response != null) {
				response.setStatus(HttpStatus.FORBIDDEN.value());
			}
			populateTabModel(model, tab, null, actionLabel + " is disabled in " + properties.getMode() + " mode.");
			return true;
		}
		return false;
	}

	private void populateTabModel(Model model, String tab, String feedbackSuccess, String feedbackError) {
		populateMitigationModel(model, tab, null, "ALL", 1, 50, null, "ALL", 1, 50,
				null, "ALL", "ALL", "ALL", 1, 50, feedbackSuccess, feedbackError);
	}

	private void populateUaModel(Model model, String feedbackSuccess, String feedbackError) {
		populateTabModel(model, "useragents", feedbackSuccess, feedbackError);
	}

	// =========================================================================
	// JSON REST API Endpoints
	// =========================================================================

	@GetMapping("/api/v1/mitigation/rules")
	@ResponseBody
	public ResponseEntity<Map<String, Object>> apiGetRules() {
		Instant now = Instant.now();
		List<MitigationRule> active = mitigationService.getActiveRules();
		List<MonitoredValve> valves = mitigationService.getMitigationCapableValves();
		Map<String, Object> body = new LinkedHashMap<>();
		body.put("serverTime", now.toString());
		body.put("expectedRevision", mitigationService.getExpectedRevision(now));
		body.put("activeRulesCount", active.size());
		body.put("mitigationValvesCount", valves.size());
		body.put("activeRules", active);
		return ResponseEntity.ok(body);
	}

	@GetMapping("/api/v1/mitigation/alerts")
	@ResponseBody
	public ResponseEntity<Map<String, Object>> apiGetAlerts(
			@RequestParam(value = "sinceId", required = false) Long sinceId) {
		long latestId = mitigationService.getLatestAlertAuditId();
		List<MitigationAuditEntry> alerts;
		if (sinceId == null || sinceId < 0) {
			alerts = List.of();
		} else {
			alerts = mitigationService.getAlertEntriesSince(sinceId, 50);
		}
		Map<String, Object> body = new LinkedHashMap<>();
		body.put("latestId", latestId);
		body.put("hasNewAlerts", !alerts.isEmpty());
		body.put("alerts", alerts);
		return ResponseEntity.ok(body);
	}

	private void populateMitigationModel(
			Model model,
			String tab,
			String historySearch,
			String historyStatus,
			int historyPage,
			int historyLimit,
			String auditSearch,
			String auditAction,
			String auditActor,
			int auditPage,
			int auditLimit,
			String feedbackSuccess,
			String feedbackError) {
		populateMitigationModel(model, tab, historySearch, historyStatus, historyPage, historyLimit,
				null, "ALL", 1, 50, auditSearch, auditAction, auditActor, "ALL", auditPage, auditLimit,
				feedbackSuccess, feedbackError);
	}

	private void populateMitigationModel(
			Model model,
			String tab,
			String historySearch,
			String historyStatus,
			int historyPage,
			int historyLimit,
			String uaHistorySearch,
			String uaHistoryStatus,
			int uaHistoryPage,
			int uaHistoryLimit,
			String auditSearch,
			String auditAction,
			String auditActor,
			String auditTargetType,
			int auditPage,
			int auditLimit,
			String feedbackSuccess,
			String feedbackError) {
		Instant now = Instant.now();
		mitigationService.refreshDeterrenceMetricsIfStale(Duration.ofSeconds(15));
		List<MitigationRule> activeRules = mitigationService.getActiveRules();
		List<org.henbru.antidos.collector.model.MitigationUaRule> activeUaRules = mitigationService.getActiveUaRules();
		List<MonitoredValve> mitigationValves = mitigationService.getMitigationCapableValves();

		long persistentCount = activeRules.stream()
				.filter(r -> MitigationRule.DETERRENCE_PERSISTENT.equals(r.deterrenceState()))
				.count();
		long deterredCount = activeRules.stream()
				.filter(r -> MitigationRule.DETERRENCE_DETERRED.equals(r.deterrenceState()))
				.count();
		long totalDynamicHits = activeRules.stream()
				.mapToLong(MitigationRule::totalBlockedHits)
				.sum();
		ActiveCidrStats activeCidrStats = computeActiveCidrStats(activeRules);

		// Collect distinct active batch metadata for quick batch overview & revocation
		Map<String, ActiveBatchSummary> activeBatches = new LinkedHashMap<>();
		for (MitigationRule r : activeRules) {
			if (r.batchId() != null && !r.batchId().isBlank()) {
				activeBatches.compute(r.batchId(), (k, existing) -> {
					if (existing == null) {
						return new ActiveBatchSummary(r.batchId(), 1, r.createdAt(), r.expiresAt(), r.reason());
					} else {
						Instant earliestCreated = existing.createdAt().isBefore(r.createdAt()) ? existing.createdAt() : r.createdAt();
						Instant latestExpires = existing.expiresAt().isAfter(r.expiresAt()) ? existing.expiresAt() : r.expiresAt();
						return new ActiveBatchSummary(k, existing.ruleCount() + 1, earliestCreated, latestExpires,
								existing.reason() != null ? existing.reason() : r.reason());
					}
				});
			}
		}

		String effectiveTab = (tab != null && (tab.equalsIgnoreCase("overview") || tab.equalsIgnoreCase("active")
				|| tab.equalsIgnoreCase("history") || tab.equalsIgnoreCase("audit")
				|| tab.equalsIgnoreCase("radar") || tab.equalsIgnoreCase("useragents")))
				? tab.toLowerCase()
				: "overview";

		// Global counts for tab badges
		long totalHistoricalCount = mitigationService.countHistoricalRulesFiltered(null, "ALL");
		long totalAuditCount = mitigationService.countAuditEntriesFiltered(null, "ALL", "ALL", "ALL");

		// Load teasers / paginated lists only for the actually active tab
		List<MitigationRule> teaserHistoricalRules = "overview".equals(effectiveTab)
				? mitigationService.getHistoricalRulesFiltered(null, "ALL", 0, 5)
				: List.of();
		List<MitigationAuditEntry> teaserAuditEntries = "overview".equals(effectiveTab)
				? mitigationService.getAuditEntriesFiltered(null, "ALL", "ALL", "ALL", 0, 5)
				: List.of();

		// History tab pagination & filtering
		int hPage = Math.max(1, historyPage);
		int hLimit = (historyLimit > 0 && historyLimit <= 500) ? historyLimit : 50;
		int hOffset = (hPage - 1) * hLimit;
		boolean historyUnfiltered = (historySearch == null || historySearch.isBlank())
				&& (historyStatus == null || historyStatus.isBlank() || "ALL".equalsIgnoreCase(historyStatus));
		long filteredHistoryCount = "history".equals(effectiveTab)
				? (historyUnfiltered ? totalHistoricalCount : mitigationService.countHistoricalRulesFiltered(historySearch, historyStatus))
				: totalHistoricalCount;
		List<MitigationRule> historicalRules = "history".equals(effectiveTab)
				? mitigationService.getHistoricalRulesFiltered(historySearch, historyStatus, hOffset, hLimit)
				: List.of();
		int totalHistoryPages = Math.max(1, (int) Math.ceil((double) filteredHistoryCount / hLimit));

		// UA Defense tab: historical UA rules pagination & candidate profiles
		int uahPage = Math.max(1, uaHistoryPage);
		int uahLimit = (uaHistoryLimit > 0 && uaHistoryLimit <= 500) ? uaHistoryLimit : 50;
		int uahOffset = (uahPage - 1) * uahLimit;
		long filteredUaHistoryCount = "useragents".equals(effectiveTab)
				? mitigationService.countHistoricalUaRulesFiltered(uaHistorySearch, uaHistoryStatus)
				: 0L;
		List<org.henbru.antidos.collector.model.MitigationUaRule> historicalUaRules = "useragents".equals(effectiveTab)
				? mitigationService.getHistoricalUaRulesFiltered(uaHistorySearch, uaHistoryStatus, uahOffset, uahLimit)
				: List.of();
		int totalUaHistoryPages = Math.max(1, (int) Math.ceil((double) filteredUaHistoryCount / uahLimit));

		List<org.henbru.antidos.collector.model.UserAgentProfile> uaCandidateProfiles = List.of();
		if ("useragents".equals(effectiveTab)) {
			java.util.Set<String> activeUaHashes = activeUaRules.stream()
					.map(org.henbru.antidos.collector.model.MitigationUaRule::userAgentHash)
					.collect(java.util.stream.Collectors.toSet());
			uaCandidateProfiles = mitigationService.getUaCandidateProfiles(30).stream()
					.filter(p -> !activeUaHashes.contains(p.userAgentHash()))
					.toList();
		}

		// Audit tab pagination & filtering
		int aPage = Math.max(1, auditPage);
		int aLimit = (auditLimit > 0 && auditLimit <= 500) ? auditLimit : 50;
		int aOffset = (aPage - 1) * aLimit;
		String effectiveTargetType = auditTargetType != null && !auditTargetType.isBlank()
				? auditTargetType.trim().toUpperCase() : "ALL";
		boolean auditUnfiltered = (auditSearch == null || auditSearch.isBlank())
				&& (auditAction == null || auditAction.isBlank() || "ALL".equalsIgnoreCase(auditAction))
				&& (auditActor == null || auditActor.isBlank() || "ALL".equalsIgnoreCase(auditActor))
				&& "ALL".equalsIgnoreCase(effectiveTargetType);
		long filteredAuditCount = "audit".equals(effectiveTab)
				? (auditUnfiltered ? totalAuditCount : mitigationService.countAuditEntriesFiltered(auditSearch, auditAction, auditActor, effectiveTargetType))
				: totalAuditCount;
		List<MitigationAuditEntry> auditEntries = "audit".equals(effectiveTab)
				? mitigationService.getAuditEntriesFiltered(auditSearch, auditAction, auditActor, effectiveTargetType, aOffset, aLimit)
				: List.of();
		int totalAuditPages = Math.max(1, (int) Math.ceil((double) filteredAuditCount / aLimit));

		model.addAttribute("now", now);
		model.addAttribute("activeTab", effectiveTab);
		model.addAttribute("activeRules", activeRules);
		model.addAttribute("activeUaRules", activeUaRules);
		model.addAttribute("activeUaRuleCount", activeUaRules.size());
		model.addAttribute("teaserHistoricalRules", teaserHistoricalRules);
		model.addAttribute("teaserAuditEntries", teaserAuditEntries);
		model.addAttribute("totalHistoricalCount", totalHistoricalCount);
		model.addAttribute("totalAuditCount", totalAuditCount);

		// History tab attributes
		model.addAttribute("historicalRules", historicalRules);
		model.addAttribute("historySearch", historySearch != null ? historySearch.trim() : "");
		model.addAttribute("historyStatus", historyStatus != null ? historyStatus.trim().toUpperCase() : "ALL");
		model.addAttribute("historyPage", hPage);
		model.addAttribute("historyLimit", hLimit);
		model.addAttribute("historyTotalCount", filteredHistoryCount);
		model.addAttribute("historyTotalPages", totalHistoryPages);
		model.addAttribute("historyHasPrev", hPage > 1);
		model.addAttribute("historyHasNext", hPage < totalHistoryPages);

		// User-Agent Defense tab attributes
		model.addAttribute("uaAutoSettings", mitigationService.getEffectiveUaAutoSettings());
		model.addAttribute("historicalUaRules", historicalUaRules);
		model.addAttribute("uaHistorySearch", uaHistorySearch != null ? uaHistorySearch.trim() : "");
		model.addAttribute("uaHistoryStatus", uaHistoryStatus != null ? uaHistoryStatus.trim().toUpperCase() : "ALL");
		model.addAttribute("uaHistoryPage", uahPage);
		model.addAttribute("uaHistoryLimit", uahLimit);
		model.addAttribute("uaHistoryTotalCount", filteredUaHistoryCount);
		model.addAttribute("uaHistoryTotalPages", totalUaHistoryPages);
		model.addAttribute("uaHistoryHasPrev", uahPage > 1);
		model.addAttribute("uaHistoryHasNext", uahPage < totalUaHistoryPages);
		model.addAttribute("uaCandidateProfiles", uaCandidateProfiles);

		// Audit tab attributes
		model.addAttribute("auditEntries", auditEntries);
		model.addAttribute("auditSearch", auditSearch != null ? auditSearch.trim() : "");
		model.addAttribute("auditAction", auditAction != null ? auditAction.trim().toUpperCase() : "ALL");
		model.addAttribute("auditActor", auditActor != null ? auditActor.trim().toUpperCase() : "ALL");
		model.addAttribute("auditTargetType", effectiveTargetType);
		model.addAttribute("auditPage", aPage);
		model.addAttribute("auditLimit", aLimit);
		model.addAttribute("auditTotalCount", filteredAuditCount);
		model.addAttribute("auditTotalPages", totalAuditPages);
		model.addAttribute("auditHasPrev", aPage > 1);
		model.addAttribute("auditHasNext", aPage < totalAuditPages);

		long expectedRevision = MitigationService.computeRevisionForCidrs(
				activeRules.stream().map(MitigationRule::cidr).toList());
		long expectedUaRevision = MitigationService.computeRevisionForUaHashes(
				activeUaRules.stream().map(org.henbru.antidos.collector.model.MitigationUaRule::uaHash32).toList());
		long fleetTotalUaBlockedHits = mitigationValves.stream().mapToLong(MonitoredValve::dynamicUaBlocksBlockedRequests).sum();
		long fleetTotalUaBypassedHits = mitigationValves.stream().mapToLong(MonitoredValve::dynamicUaBlocksBypassedRequests).sum();

		model.addAttribute("mitigationValves", mitigationValves);
		model.addAttribute("expectedRevision", expectedRevision);
		model.addAttribute("expectedUaRevision", expectedUaRevision);
		model.addAttribute("fleetTotalUaBlockedHits", fleetTotalUaBlockedHits);
		model.addAttribute("fleetTotalUaBypassedHits", fleetTotalUaBypassedHits);
		Map<String, Boolean> valveCircuitBreakers = new LinkedHashMap<>();
		long combinedExpected = expectedUaRevision == 0L ? expectedRevision : (expectedRevision ^ (expectedUaRevision * 31L));
		for (MonitoredValve mv : mitigationValves) {
			boolean suppressed = mitigationService.isValveSyncSuppressed(mv.serverId(), mv.valveName(), combinedExpected, now);
			valveCircuitBreakers.put(mv.serverId() + "/" + mv.valveName(), suppressed);
		}
		model.addAttribute("valveCircuitBreakers", valveCircuitBreakers);
		model.addAttribute("persistentCount", persistentCount);
		model.addAttribute("deterredCount", deterredCount);
		model.addAttribute("totalDynamicHits", totalDynamicHits);
		model.addAttribute("activeCidrStats", activeCidrStats);
		model.addAttribute("activeBatches", activeBatches.values());
		model.addAttribute("defaultTtlMinutes", properties.getDefaultMitigationTtlMinutes());
		AutoMitigationService.EffectiveAutoSettings autoConfig = autoMitigationService.getEffectiveSettings();
		model.addAttribute("autoSettings", autoConfig);
		List<org.henbru.antidos.collector.model.CarpetRadarEntry> radar = "radar".equals(effectiveTab)
				? autoMitigationService.getCarpetRadar(autoConfig.carpetWindowHours())
				: autoMitigationService.getCachedCarpetRadar(autoConfig.carpetWindowHours());
		model.addAttribute("carpetRadar", radar);
		long qualifiedCount = radar != null ? radar.stream().filter(r -> "QUALIFIED".equals(r.status())).count() : 0L;
		model.addAttribute("carpetQualifiedCount", qualifiedCount);
		model.addAttribute("notificationSettings", notificationService != null ? notificationService.getEffectiveSettings() : null);
		model.addAttribute("feedbackSuccess", feedbackSuccess);
		model.addAttribute("feedbackError", feedbackError);
	}

	private void populateMitigationModel(Model model, String feedbackSuccess, String feedbackError) {
		populateMitigationModel(model, "active", null, "ALL", 1, 50, null, "ALL", 1, 50,
				null, "ALL", "ALL", "ALL", 1, 50, feedbackSuccess, feedbackError);
	}

	public record ActiveBatchSummary(
			String batchId,
			int ruleCount,
			Instant createdAt,
			Instant expiresAt,
			String reason
	) {
		public String getBatchId() { return batchId; }
		public int getRuleCount() { return ruleCount; }
		public Instant getCreatedAt() { return createdAt; }
		public Instant getExpiresAt() { return expiresAt; }
		public String getReason() { return reason; }

		public String formattedCreatedAt() {
			if (createdAt == null) return "—";
			return createdAt.atZone(java.time.ZoneId.systemDefault())
					.format(java.time.format.DateTimeFormatter.ofPattern("HH:mm"));
		}

		public String formattedExpiresAt() {
			if (expiresAt == null) return "—";
			return expiresAt.atZone(java.time.ZoneId.systemDefault())
					.format(java.time.format.DateTimeFormatter.ofPattern("HH:mm"));
		}

		public String remainingFormatted(Instant now) {
			if (expiresAt == null || !expiresAt.isAfter(now)) {
				return "Expired";
			}
			long sec = java.time.temporal.ChronoUnit.SECONDS.between(now, expiresAt);
			if (sec < 60) return sec + "s";
			long min = sec / 60;
			if (min < 60) return min + "m";
			long h = min / 60;
			long remM = min % 60;
			return remM > 0 ? h + "h " + remM + "m" : h + "h";
		}
	}

	/**
	 * Aggregated prefix-length bucket (e.g. IPv4 {@code /16}, IPv4 {@code /24}, IPv6 {@code /64})
	 * across active dynamic CIDR rules.
	 */
	public record PrefixBreakdownEntry(
			int ipVersion,
			int prefixLength,
			int ruleCount
	) {
		public int getIpVersion() { return ipVersion; }
		public int getPrefixLength() { return prefixLength; }
		public int getRuleCount() { return ruleCount; }

		public String filterKey() {
			return "v" + ipVersion + "/" + prefixLength;
		}

		public String getFilterKey() { return filterKey(); }

		public String displayLabel(boolean hasMixedVersions) {
			if (ipVersion == 6) {
				return "/" + prefixLength + " (v6)";
			}
			if (hasMixedVersions && prefixLength == 32) {
				return "/32 (v4)";
			}
			return "/" + prefixLength;
		}

		public String getShortLabel() {
			return ipVersion == 6 ? "/" + prefixLength + " (v6)" : "/" + prefixLength;
		}
	}

	/**
	 * Per-ASN summary aggregated across all currently active CIDR mitigation rules.
	 */
	public record ActiveAsnSummary(
			Long asn,
			String asnOrganization,
			int ruleCount,
			int ipv4Count,
			int ipv6Count,
			int persistentCount,
			int deterredCount,
			int observingCount,
			int autoCount,
			int manualCount,
			long totalBlockedHits,
			List<PrefixBreakdownEntry> prefixBreakdown,
			Instant latestExpiresAt
	) {
		public Long getAsn() { return asn; }
		public String getAsnOrganization() { return asnOrganization; }
		public int getRuleCount() { return ruleCount; }
		public int getIpv4Count() { return ipv4Count; }
		public int getIpv6Count() { return ipv6Count; }
		public int getPersistentCount() { return persistentCount; }
		public int getDeterredCount() { return deterredCount; }
		public int getObservingCount() { return observingCount; }
		public int getAutoCount() { return autoCount; }
		public int getManualCount() { return manualCount; }
		public long getTotalBlockedHits() { return totalBlockedHits; }
		public List<PrefixBreakdownEntry> getPrefixBreakdown() { return prefixBreakdown; }
		public Instant getLatestExpiresAt() { return latestExpiresAt; }

		public boolean isKnownAsn() {
			return asn != null && asn > 0;
		}

		public String filterKey() {
			return isKnownAsn() ? String.valueOf(asn) : "UNASSIGNED";
		}

		public String getFilterKey() { return filterKey(); }

		public String displayOrg() {
			if (asnOrganization != null && !asnOrganization.isBlank()) {
				return asnOrganization;
			}
			return isKnownAsn() ? "Unknown Organization" : "No ASN metadata";
		}

		public String getDisplayOrg() { return displayOrg(); }

		public boolean hasMixedVersions() {
			return ipv4Count > 0 && ipv6Count > 0;
		}
	}

	/**
	 * Aggregated statistics across all currently active dynamic CIDR rules:
	 * total counts, IPv4/IPv6 split, prefix-length breakdown, and per-ASN summary.
	 */
	public record ActiveCidrStats(
			int totalRules,
			int distinctAsnCount,
			int unassignedAsnRuleCount,
			int ipv4Count,
			int ipv6Count,
			int autoCount,
			int manualCount,
			int observingCount,
			List<PrefixBreakdownEntry> prefixBreakdown,
			List<ActiveAsnSummary> asnSummaries
	) {
		public int getTotalRules() { return totalRules; }
		public int getDistinctAsnCount() { return distinctAsnCount; }
		public int getUnassignedAsnRuleCount() { return unassignedAsnRuleCount; }
		public int getIpv4Count() { return ipv4Count; }
		public int getIpv6Count() { return ipv6Count; }
		public int getAutoCount() { return autoCount; }
		public int getManualCount() { return manualCount; }
		public int getObservingCount() { return observingCount; }
		public List<PrefixBreakdownEntry> getPrefixBreakdown() { return prefixBreakdown; }
		public List<ActiveAsnSummary> getAsnSummaries() { return asnSummaries; }

		public boolean hasMixedVersions() {
			return ipv4Count > 0 && ipv6Count > 0;
		}

		public List<ActiveAsnSummary> topAsnSummaries(int limit) {
			if (asnSummaries == null || asnSummaries.size() <= limit) {
				return asnSummaries != null ? asnSummaries : List.of();
			}
			return asnSummaries.subList(0, limit);
		}
	}

	static ActiveCidrStats computeActiveCidrStats(List<MitigationRule> activeRules) {
		if (activeRules == null || activeRules.isEmpty()) {
			return new ActiveCidrStats(0, 0, 0, 0, 0, 0, 0, 0, List.of(), List.of());
		}

		// Keyed by (ipVersion * 1000 + prefixLength) so IPv4 comes before IPv6 and broader prefixes come first
		TreeMap<Integer, Integer> globalPrefixes = new TreeMap<>();
		int ipv4Count = 0;
		int ipv6Count = 0;
		int autoCount = 0;
		int manualCount = 0;
		int observingCount = 0;
		int unassignedAsnRules = 0;

		final class AsnBucket {
			final Long asn;
			String org;
			int ruleCount;
			int ipv4;
			int ipv6;
			int persistent;
			int deterred;
			int observing;
			int autoCnt;
			int manualCnt;
			long hits;
			Instant latestExpires;
			final TreeMap<Integer, Integer> prefixes = new TreeMap<>();

			AsnBucket(Long asn) {
				this.asn = asn;
			}
		}

		Map<Long, AsnBucket> buckets = new LinkedHashMap<>();
		for (MitigationRule r : activeRules) {
			int ver = r.ipVersion() == 6 ? 6 : 4;
			int pLen = r.prefixLength();
			int prefixSortKey = ver * 1000 + pLen;
			globalPrefixes.merge(prefixSortKey, 1, Integer::sum);

			if (ver == 6) {
				ipv6Count++;
			} else {
				ipv4Count++;
			}
			boolean isAuto = r.source() != null && r.source().toUpperCase(java.util.Locale.ROOT).startsWith("AUTO");
			if (isAuto) {
				autoCount++;
			} else {
				manualCount++;
			}

			boolean isPersistent = MitigationRule.DETERRENCE_PERSISTENT.equals(r.deterrenceState());
			boolean isDeterred = MitigationRule.DETERRENCE_DETERRED.equals(r.deterrenceState());
			if (!isPersistent && !isDeterred) {
				observingCount++;
			}

			Long effAsn = r.effectiveAsn();
			if (effAsn == null) {
				unassignedAsnRules++;
			}
			AsnBucket b = buckets.computeIfAbsent(effAsn, AsnBucket::new);
			b.ruleCount++;
			if (ver == 6) b.ipv6++; else b.ipv4++;
			if (isPersistent) b.persistent++;
			else if (isDeterred) b.deterred++;
			else b.observing++;
			if (isAuto) b.autoCnt++; else b.manualCnt++;
			b.hits += Math.max(0L, r.totalBlockedHits());
			b.prefixes.merge(prefixSortKey, 1, Integer::sum);
			if (r.expiresAt() != null && (b.latestExpires == null || r.expiresAt().isAfter(b.latestExpires))) {
				b.latestExpires = r.expiresAt();
			}
			if ((b.org == null || b.org.isBlank()) && r.asnOrganization() != null && !r.asnOrganization().isBlank()) {
				b.org = r.asnOrganization().trim();
			}
		}

		List<PrefixBreakdownEntry> globalPrefixList = toPrefixBreakdown(globalPrefixes);

		List<ActiveAsnSummary> asnSummaries = buckets.values().stream()
				.map(b -> new ActiveAsnSummary(
						b.asn,
						b.org,
						b.ruleCount,
						b.ipv4,
						b.ipv6,
						b.persistent,
						b.deterred,
						b.observing,
						b.autoCnt,
						b.manualCnt,
						b.hits,
						toPrefixBreakdown(b.prefixes),
						b.latestExpires
				))
				.sorted(Comparator
						.comparing((ActiveAsnSummary s) -> !s.isKnownAsn()) // known ASNs first, unassigned last
						.thenComparing(Comparator.comparingInt(ActiveAsnSummary::ruleCount).reversed())
						.thenComparing(Comparator.comparingLong(ActiveAsnSummary::totalBlockedHits).reversed())
						.thenComparing(s -> s.asn() != null ? s.asn() : Long.MAX_VALUE))
				.toList();

		int distinctKnownAsns = (int) asnSummaries.stream().filter(ActiveAsnSummary::isKnownAsn).count();

		return new ActiveCidrStats(
				activeRules.size(),
				distinctKnownAsns,
				unassignedAsnRules,
				ipv4Count,
				ipv6Count,
				autoCount,
				manualCount,
				observingCount,
				globalPrefixList,
				asnSummaries
		);
	}

	private static List<PrefixBreakdownEntry> toPrefixBreakdown(TreeMap<Integer, Integer> prefixCounts) {
		List<PrefixBreakdownEntry> list = new ArrayList<>(prefixCounts.size());
		for (Map.Entry<Integer, Integer> e : prefixCounts.entrySet()) {
			int ver = e.getKey() / 1000;
			int pLen = e.getKey() % 1000;
			list.add(new PrefixBreakdownEntry(ver, pLen, e.getValue()));
		}
		return List.copyOf(list);
	}

	private static List<String> parseInputCidrs(String input) {
		if (input == null || input.isBlank()) {
			return List.of();
		}
		List<String> result = new ArrayList<>();
		Arrays.stream(input.split("[,\\r\\n\\s]+"))
				.map(String::trim)
				.filter(s -> !s.isEmpty())
				.forEach(result::add);
		return result;
	}
}

