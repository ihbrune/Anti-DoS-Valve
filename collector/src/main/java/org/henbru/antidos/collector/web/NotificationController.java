package org.henbru.antidos.collector.web;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.henbru.antidos.collector.config.CollectorProperties;
import org.henbru.antidos.collector.model.EndpointHeartbeat;
import org.henbru.antidos.collector.notification.NotificationDispatcherService;
import org.henbru.antidos.collector.notification.NotificationEventType;
import org.henbru.antidos.collector.notification.NotificationModels;
import org.henbru.antidos.collector.notification.NotificationModels.DeliveryMode;
import org.henbru.antidos.collector.notification.NotificationModels.Format;
import org.henbru.antidos.collector.notification.NotificationModels.NotificationRule;
import org.henbru.antidos.collector.notification.NotificationModels.NotificationState;
import org.henbru.antidos.collector.notification.NotificationModels.NotificationTarget;
import org.henbru.antidos.collector.notification.NotificationModels.ServerFilterMode;
import org.henbru.antidos.collector.notification.NotificationRepository;
import org.henbru.antidos.collector.security.CollectorAuthContext;
import org.henbru.antidos.collector.storage.HeartbeatRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/**
 * Web UI controller for managing multi-target Slack/JSON webhook destinations,
 * anti-fatigue notification rules, mute controls, end-to-end queued test execution,
 * and recent delivery logs. Editable in {@code FULL} and {@code OPERATOR} modes;
 * strictly read-only in {@code VIEWER} mode.
 */
@Controller
@ConditionalOnWebApplication
public class NotificationController {

	private static final DateTimeFormatter TS_FMT =
			DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

	public record RuleScheduleInfo(
			String lastHeartbeat,
			String nextHeartbeat,
			String heartbeatNote,
			String lastDigest,
			String nextDigest,
			int pendingDigestCount,
			String mutedUntilFormatted
	) {}

	private final NotificationRepository repository;
	private final NotificationDispatcherService dispatcher;
	private final HeartbeatRepository heartbeatRepository;
	private final CollectorProperties properties;

	public NotificationController(
			NotificationRepository repository,
			NotificationDispatcherService dispatcher,
			@Autowired(required = false) HeartbeatRepository heartbeatRepository,
			CollectorProperties properties) {
		this.repository = repository;
		this.dispatcher = dispatcher;
		this.heartbeatRepository = heartbeatRepository;
		this.properties = properties;
	}

	@GetMapping("/notifications")
	public String notificationsPage(
			@RequestParam(required = false) Long editTargetId,
			@RequestParam(required = false) Long editRuleId,
			Model model) {
		Instant now = Instant.now();
		ZoneId zone = ZoneId.systemDefault();
		List<NotificationTarget> targets = repository.findAllTargets();
		List<NotificationRule> rules = repository.findAllRules();
		Map<Long, String> targetNames = new LinkedHashMap<>();
		Map<Long, Boolean> targetEnabled = new LinkedHashMap<>();
		for (NotificationTarget t : targets) {
			targetNames.put(t.id(), t.name());
			targetEnabled.put(t.id(), t.enabled());
		}

		NotificationTarget editingTarget = (editTargetId != null && editTargetId > 0)
				? targets.stream().filter(t -> t.id().equals(editTargetId)).findFirst().orElse(null)
				: null;
		NotificationRule editingRule = (editRuleId != null && editRuleId > 0)
				? rules.stream().filter(r -> r.id().equals(editRuleId)).findFirst().orElse(null)
				: null;

		Map<Long, RuleScheduleInfo> ruleSchedules = new LinkedHashMap<>();
		for (NotificationRule rule : rules) {
			ruleSchedules.put(rule.id(), buildScheduleInfo(rule, targetEnabled.getOrDefault(rule.targetId(), false), now, zone));
		}

		List<String> knownServers = heartbeatRepository != null
				? heartbeatRepository.findAll().stream().map(EndpointHeartbeat::serverId).sorted().toList()
				: List.of();

		model.addAttribute("targets", targets);
		model.addAttribute("rules", rules);
		model.addAttribute("targetNames", targetNames);
		model.addAttribute("ruleSchedules", ruleSchedules);
		model.addAttribute("editingTarget", editingTarget);
		model.addAttribute("editingRule", editingRule);
		model.addAttribute("deliveryLogs", repository.findRecentDeliveryLogs(50));
		model.addAttribute("eventTypes", List.of(
				NotificationEventType.AUTO_BLOCK,
				NotificationEventType.AUTO_DRY_RUN,
				NotificationEventType.CIRCUIT_BREAKER,
				NotificationEventType.EMERGENCY_FLUSH,
				NotificationEventType.SERVER_DOWN,
				NotificationEventType.SERVER_RECOVERED,
				NotificationEventType.TRAFFIC_SURGE,
				NotificationEventType.DAILY_REPORT_READY,
				NotificationEventType.HEARTBEAT
		));
		model.addAttribute("knownServers", knownServers);
		model.addAttribute("canEdit", properties.getMode().canModifyOperationalData());
		model.addAttribute("deliveryAllowed", dispatcher.isDeliveryAllowed());
		model.addAttribute("proxyActive", dispatcher.isProxyActive());
		model.addAttribute("proxyConfig", properties.getNotification() != null ? properties.getNotification().getProxy() : null);
		model.addAttribute("now", now);
		model.addAttribute("timeZoneId", zone.getId());
		return "notifications";
	}

	private RuleScheduleInfo buildScheduleInfo(NotificationRule rule, boolean targetEnabled, Instant now, ZoneId zone) {
		List<NotificationState> states = repository.findStatesByRuleId(rule.id());
		NotificationState hbState = states.stream()
				.filter(s -> ("heartbeat:" + rule.id()).equals(s.stateKey()))
				.findFirst().orElse(null);
		NotificationState digestState = states.stream()
				.filter(s -> ("digest:" + rule.id()).equals(s.stateKey()))
				.findFirst().orElse(null);

		String lastHb = (hbState != null && hbState.lastSentAt() != null) ? TS_FMT.format(hbState.lastSentAt()) : "Never";
		String nextHb = null;
		String hbNote = null;
		if (rule.matchesEvent(NotificationEventType.HEARTBEAT)) {
			if (rule.heartbeatIntervalMinutes() <= 0) {
				nextHb = "Disabled";
				hbNote = "Interval is 0 minutes — edit rule to set e.g. 120.";
			} else if (!rule.enabled()) {
				nextHb = "Paused";
				hbNote = "Rule is paused.";
			} else if (!targetEnabled) {
				nextHb = "Blocked";
				hbNote = "Webhook target is disabled.";
			} else if (rule.isMuted(now)) {
				nextHb = "Muted";
				hbNote = "Muted until " + TS_FMT.format(rule.mutedUntil());
			} else if (rule.isInQuietHours(now, zone)) {
				nextHb = "Deferred (quiet hours)";
				hbNote = "Quiet hours: " + rule.quietHoursStart() + "–" + rule.quietHoursEnd();
			} else if (hbState == null || hbState.lastSentAt() == null) {
				nextHb = "Due on next cycle (~15s)";
				hbNote = "No heartbeat sent yet.";
			} else {
				Instant dueAt = hbState.lastSentAt().plus(Duration.ofMinutes(rule.heartbeatIntervalMinutes()));
				if (!dueAt.isAfter(now)) {
					nextHb = "Due on next cycle (~15s)";
				} else {
					long minsLeft = Duration.between(now, dueAt).toMinutes();
					nextHb = TS_FMT.format(dueAt) + " (in ~" + Math.max(1, minsLeft) + "m)";
				}
			}
		}

		String lastDigest = (digestState != null && digestState.lastSentAt() != null) ? TS_FMT.format(digestState.lastSentAt()) : null;
		int pendingCount = dispatcher.countPendingDigestEvents(digestState);
		String nextDigest = null;
		if (rule.deliveryMode() == DeliveryMode.DIGEST) {
			if (pendingCount == 0) {
				nextDigest = "Waiting for events";
			} else if (digestState == null || digestState.lastSentAt() == null) {
				nextDigest = "Due on next cycle (~15s)";
			} else {
				Instant dueAt = digestState.lastSentAt().plus(Duration.ofMinutes(Math.max(1, rule.digestIntervalMinutes())));
				nextDigest = !dueAt.isAfter(now) ? "Due on next cycle (~15s)" : TS_FMT.format(dueAt);
			}
		}

		String mutedUntilFmt = rule.isMuted(now) ? TS_FMT.format(rule.mutedUntil()) : null;
		return new RuleScheduleInfo(lastHb, nextHb, hbNote, lastDigest, nextDigest, pendingCount, mutedUntilFmt);
	}

	@PostMapping("/notifications/targets")
	public String saveTarget(
			@RequestParam(required = false) Long id,
			@RequestParam String name,
			@RequestParam String webhookUrl,
			@RequestParam(defaultValue = "SLACK") String format,
			@RequestParam(defaultValue = "false") boolean enabled,
			@RequestParam(required = false) String description,
			RedirectAttributes redirect) {
		if (!properties.getMode().canModifyOperationalData()) {
			redirect.addFlashAttribute("errorMsg", "Webhook configuration is read-only in " + properties.getEffectiveMode() + " mode.");
			return "redirect:/notifications";
		}
		String trimmedName = name != null ? name.trim() : "";
		String trimmedUrl = webhookUrl != null ? webhookUrl.trim() : "";
		if (trimmedName.isEmpty()) {
			redirect.addFlashAttribute("errorMsg", "Target name is required.");
			return "redirect:/notifications";
		}
		if (!NotificationDispatcherService.isValidWebhookUrl(trimmedUrl)) {
			redirect.addFlashAttribute("errorMsg", "Webhook URL must start with https://, http://, or env:VARIABLE_NAME.");
			return "redirect:/notifications";
		}

		try {
			Format fmt = Format.fromString(format);
			String actor = currentActor();
			if (id != null && id > 0) {
				NotificationTarget existing = repository.findTargetById(id).orElse(null);
				if (existing == null) {
					redirect.addFlashAttribute("errorMsg", "Webhook target not found.");
					return "redirect:/notifications";
				}
				repository.updateTarget(new NotificationTarget(
						id, trimmedName, trimmedUrl, fmt, enabled,
						description != null ? description.trim() : null,
						existing.createdBy(), existing.createdAt(), Instant.now()));
				redirect.addFlashAttribute("successMsg", "Updated webhook target '" + trimmedName + "'.");
			} else {
				repository.createTarget(new NotificationTarget(
						null, trimmedName, trimmedUrl, fmt, enabled,
						description != null ? description.trim() : null,
						actor, Instant.now(), Instant.now()));
				redirect.addFlashAttribute("successMsg", "Created webhook target '" + trimmedName + "'.");
			}
		} catch (Exception e) {
			redirect.addFlashAttribute("errorMsg", "Failed to save webhook target: " + e.getMessage());
		}
		return "redirect:/notifications";
	}

	@PostMapping("/notifications/targets/{id}/delete")
	public String deleteTarget(@PathVariable long id, RedirectAttributes redirect) {
		if (!properties.getMode().canModifyOperationalData()) {
			redirect.addFlashAttribute("errorMsg", "Webhook configuration is read-only in " + properties.getEffectiveMode() + " mode.");
			return "redirect:/notifications";
		}
		repository.deleteTarget(id);
		redirect.addFlashAttribute("successMsg", "Deleted webhook target and its associated rules.");
		return "redirect:/notifications";
	}

	@PostMapping("/notifications/targets/{id}/test")
	public String testTarget(@PathVariable long id, RedirectAttributes redirect) {
		if (!properties.getMode().canModifyOperationalData()) {
			redirect.addFlashAttribute("errorMsg", "Test notifications are disabled in " + properties.getEffectiveMode() + " mode.");
			return "redirect:/notifications";
		}
		NotificationTarget target = repository.findTargetById(id).orElse(null);
		if (target == null) {
			redirect.addFlashAttribute("errorMsg", "Webhook target not found.");
			return "redirect:/notifications";
		}
		String actor = currentActor();
		if (dispatcher.isDeliveryAllowed()) {
			NotificationDispatcherService.DispatchResult res = dispatcher.sendDirectTest(target, actor);
			if (res.delivered()) {
				redirect.addFlashAttribute("successMsg", "Test notification delivered to '" + target.name() + "' (" + res.message() + ").");
			} else {
				redirect.addFlashAttribute("errorMsg", "Test notification to '" + target.name() + "' failed: " + res.message());
			}
		} else {
			dispatcher.queueTestForTarget(target.id(), actor);
			redirect.addFlashAttribute("successMsg",
					"Queued end-to-end test notification for '" + target.name()
							+ "'. The active HEADLESS/FULL collector will pick it up and send it via its configured proxy.");
		}
		return "redirect:/notifications";
	}

	@PostMapping("/notifications/rules")
	public String saveRule(
			@RequestParam(required = false) Long id,
			@RequestParam long targetId,
			@RequestParam String name,
			@RequestParam(defaultValue = "false") boolean enabled,
			@RequestParam(required = false) List<String> eventTypes,
			@RequestParam(defaultValue = "ALL") String serverFilterMode,
			@RequestParam(required = false) String servers,
			@RequestParam(defaultValue = "IMMEDIATE") String deliveryMode,
			@RequestParam(defaultValue = "15") int cooldownMinutes,
			@RequestParam(defaultValue = "60") int digestIntervalMinutes,
			@RequestParam(defaultValue = "0") int heartbeatIntervalMinutes,
			@RequestParam(defaultValue = "3") int downFailureThreshold,
			@RequestParam(defaultValue = "60") int downRealertMinutes,
			@RequestParam(required = false) String quietHoursStart,
			@RequestParam(required = false) String quietHoursEnd,
			RedirectAttributes redirect) {
		if (!properties.getMode().canModifyOperationalData()) {
			redirect.addFlashAttribute("errorMsg", "Notification rules are read-only in " + properties.getEffectiveMode() + " mode.");
			return "redirect:/notifications";
		}
		String trimmedName = name != null ? name.trim() : "";
		if (trimmedName.isEmpty()) {
			redirect.addFlashAttribute("errorMsg", "Rule name is required.");
			return "redirect:/notifications";
		}
		Set<NotificationEventType> selectedTypes = new LinkedHashSet<>();
		if (eventTypes != null) {
			for (String raw : eventTypes) {
				NotificationEventType.fromString(raw).ifPresent(selectedTypes::add);
			}
		}
		if (selectedTypes.isEmpty()) {
			redirect.addFlashAttribute("errorMsg", "Select at least one event type.");
			return "redirect:/notifications";
		}
		if (selectedTypes.contains(NotificationEventType.HEARTBEAT) && heartbeatIntervalMinutes <= 0) {
			redirect.addFlashAttribute("errorMsg",
					"Heartbeat Interval must be greater than 0 minutes when 'Heartbeat / Quick Status' is selected (e.g., 120 for every 2 hours).");
			return (id != null && id > 0) ? ("redirect:/notifications?editRuleId=" + id) : "redirect:/notifications";
		}

		try {
			NotificationRule existing = (id != null && id > 0) ? repository.findRuleById(id).orElse(null) : null;
			NotificationRule rule = new NotificationRule(
					(id != null && id > 0) ? id : null,
					targetId,
					trimmedName,
					enabled,
					selectedTypes,
					ServerFilterMode.fromString(serverFilterMode),
					NotificationModels.parseCsvStrings(servers),
					DeliveryMode.fromString(deliveryMode),
					Math.max(0, cooldownMinutes),
					Math.max(1, digestIntervalMinutes),
					Math.max(0, heartbeatIntervalMinutes),
					Math.max(1, downFailureThreshold),
					Math.max(0, downRealertMinutes),
					quietHoursStart,
					quietHoursEnd,
					existing != null ? existing.mutedUntil() : null,
					existing != null ? existing.createdBy() : currentActor(),
					existing != null ? existing.createdAt() : Instant.now(),
					Instant.now()
			);
			if (id != null && id > 0) {
				repository.updateRule(rule);
				redirect.addFlashAttribute("successMsg", "Updated notification rule '" + trimmedName + "'.");
			} else {
				repository.createRule(rule);
				redirect.addFlashAttribute("successMsg", "Created notification rule '" + trimmedName + "'.");
			}
		} catch (Exception e) {
			redirect.addFlashAttribute("errorMsg", "Failed to save notification rule: " + e.getMessage());
		}
		return "redirect:/notifications";
	}

	@PostMapping("/notifications/rules/{id}/toggle")
	public String toggleRule(@PathVariable long id, @RequestParam boolean enabled, RedirectAttributes redirect) {
		if (!properties.getMode().canModifyOperationalData()) {
			redirect.addFlashAttribute("errorMsg", "Notification rules are read-only in " + properties.getEffectiveMode() + " mode.");
			return "redirect:/notifications";
		}
		repository.setRuleEnabled(id, enabled);
		redirect.addFlashAttribute("successMsg", enabled ? "Rule enabled." : "Rule paused.");
		return "redirect:/notifications";
	}

	@PostMapping("/notifications/rules/{id}/mute")
	public String muteRule(@PathVariable long id, @RequestParam int minutes, RedirectAttributes redirect) {
		if (!properties.getMode().canModifyOperationalData()) {
			redirect.addFlashAttribute("errorMsg", "Notification rules are read-only in " + properties.getEffectiveMode() + " mode.");
			return "redirect:/notifications";
		}
		Instant until = minutes > 0 ? Instant.now().plus(Duration.ofMinutes(minutes)) : null;
		repository.setRuleMutedUntil(id, until);
		redirect.addFlashAttribute("successMsg", minutes > 0 ? ("Rule muted for " + minutes + " minute(s).") : "Rule unmuted.");
		return "redirect:/notifications";
	}

	@PostMapping("/notifications/rules/{id}/delete")
	public String deleteRule(@PathVariable long id, RedirectAttributes redirect) {
		if (!properties.getMode().canModifyOperationalData()) {
			redirect.addFlashAttribute("errorMsg", "Notification rules are read-only in " + properties.getEffectiveMode() + " mode.");
			return "redirect:/notifications";
		}
		repository.deleteRule(id);
		redirect.addFlashAttribute("successMsg", "Deleted notification rule.");
		return "redirect:/notifications";
	}

	private String currentActor() {
		CollectorAuthContext.AuthPrincipal principal = CollectorAuthContext.get();
		if (principal != null && principal.name() != null && !principal.name().isBlank()) {
			return principal.name();
		}
		return properties.isOperatorMode() ? "OPERATOR" : "ADMIN";
	}
}
