package org.henbru.antidos.collector.notification;

import java.io.IOException;
import java.net.Authenticator;
import java.net.InetSocketAddress;
import java.net.PasswordAuthentication;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import org.henbru.antidos.collector.config.CollectorProperties;
import org.henbru.antidos.collector.model.EndpointHeartbeat;
import org.henbru.antidos.collector.notification.NotificationModels.DeliveryMode;
import org.henbru.antidos.collector.notification.NotificationModels.Format;
import org.henbru.antidos.collector.notification.NotificationModels.NotificationDeliveryLog;
import org.henbru.antidos.collector.notification.NotificationModels.NotificationEvent;
import org.henbru.antidos.collector.notification.NotificationModels.NotificationRule;
import org.henbru.antidos.collector.notification.NotificationModels.NotificationState;
import org.henbru.antidos.collector.notification.NotificationModels.NotificationTarget;
import org.henbru.antidos.collector.storage.HeartbeatRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Rule-based multi-target webhook dispatcher supporting Slack and generic JSON payloads,
 * outbound HTTP proxy configuration, anti-fatigue cooldowns, persistent digests, server
 * down/recovered hysteresis, periodic status heartbeats, and queued test execution from
 * OPERATOR mode against HEADLESS/FULL instances.
 */
@Service
public class NotificationDispatcherService {

	private static final Logger log = LoggerFactory.getLogger(NotificationDispatcherService.class);
	private static final int MAX_BUFFERED_DIGEST_EVENTS = 100;
	private static final Pattern ENV_VAR_PATTERN = Pattern.compile("^env:[A-Za-z_][A-Za-z0-9_]*$");

	private final CollectorProperties properties;
	private final NotificationRepository repository;
	private final HeartbeatRepository heartbeatRepository;
	private final ObjectMapper objectMapper;
	private final HttpClient httpClient;
	private final ZoneId zoneId;

	public record DispatchResult(boolean delivered, int statusCode, String message) {}

	@Autowired
	public NotificationDispatcherService(
			CollectorProperties properties,
			NotificationRepository repository,
			@Autowired(required = false) HeartbeatRepository heartbeatRepository,
			ObjectMapper objectMapper) {
		this(properties, repository, heartbeatRepository, objectMapper, buildHttpClient(properties), ZoneId.systemDefault());
	}

	public NotificationDispatcherService(
			CollectorProperties properties,
			NotificationRepository repository,
			HeartbeatRepository heartbeatRepository,
			ObjectMapper objectMapper,
			HttpClient httpClient,
			ZoneId zoneId) {
		this.properties = properties;
		this.repository = repository;
		this.heartbeatRepository = heartbeatRepository;
		this.objectMapper = objectMapper;
		this.httpClient = httpClient;
		this.zoneId = zoneId != null ? zoneId : ZoneId.systemDefault();
	}

	/**
	 * Builds a Java 21 {@link HttpClient} honoring {@code collector.notification.proxy.*} settings.
	 */
	public static HttpClient buildHttpClient(CollectorProperties properties) {
		CollectorProperties.NotificationConfig cfg = properties != null ? properties.getNotification() : new CollectorProperties.NotificationConfig();
		return org.henbru.antidos.collector.config.OutboundHttpClientFactory
				.newBuilder(properties, Duration.ofSeconds(cfg.getConnectTimeoutSeconds()))
				.build();
	}

	// =========================================================================
	// Event Dispatching
	// =========================================================================

	/**
	 * Dispatches a notification event to all matching enabled rules.
	 * Only executes HTTP deliveries when background processing is enabled ({@code FULL} or {@code HEADLESS}).
	 */
	public void dispatch(NotificationEvent event) {
		if (event == null || !isDeliveryAllowed()) {
			return;
		}
		Instant now = event.timestamp() != null ? event.timestamp() : Instant.now();
		List<NotificationRule> rules;
		try {
			rules = repository.findEnabledRules();
		} catch (Exception e) {
			log.warn("Failed to load notification rules: {}", e.getMessage());
			return;
		}
		if (rules.isEmpty()) {
			return;
		}

		for (NotificationRule rule : rules) {
			if (!rule.matchesEvent(event.type()) || !rule.matchesServer(event.serverId())) {
				continue;
			}
			try {
				processRuleForEvent(rule, event, now);
			} catch (Exception e) {
				log.warn("Error evaluating notification rule '{}' for {}: {}", rule.name(), event.type(), e.getMessage());
			}
		}
	}

	/**
	 * Tracks endpoint health transitions with configurable consecutive-failure hysteresis,
	 * optional down re-alerting, and paired recovery notifications.
	 */
	public void onServerPollResult(String serverId, boolean healthy, String errorMessage, Instant pollTime) {
		if (serverId == null || serverId.isBlank() || !isDeliveryAllowed()) {
			return;
		}
		Instant now = pollTime != null ? pollTime : Instant.now();
		List<NotificationRule> rules;
		try {
			rules = repository.findEnabledRules();
		} catch (Exception e) {
			return;
		}

		for (NotificationRule rule : rules) {
			boolean wantsDown = rule.matchesEvent(NotificationEventType.SERVER_DOWN);
			boolean wantsRecovered = rule.matchesEvent(NotificationEventType.SERVER_RECOVERED);
			if ((!wantsDown && !wantsRecovered) || !rule.matchesServer(serverId)) {
				continue;
			}

			String stateKey = "server:" + rule.id() + ":" + serverId.trim().toLowerCase(Locale.ROOT);
			NotificationState state = repository.findState(stateKey)
					.orElse(new NotificationState(stateKey, rule.id(), null, 0, false, null, null, now));

			if (healthy) {
				if (state.isDown() && wantsRecovered) {
					GroupStatus gs = computeGroupStatusForServer(serverId, true);
					boolean fullRedundancy = gs.upNodes() >= gs.totalNodes();
					String severity = fullRedundancy ? "OK" : "WARN";
					String groupLabel = gs.totalNodes() > 1
							? " [" + gs.groupName() + ": " + gs.upNodes() + "/" + gs.totalNodes() + " UP" + (fullRedundancy ? " — full redundancy" : "") + "]"
							: "";
					String title = "Server recovered" + (gs.totalNodes() > 1 && !fullRedundancy ? " (partial)" : "") + ": " + serverId + groupLabel;
					StringBuilder body = new StringBuilder();
					body.append("*Server:* `").append(SlackPayloadFormatter.escapeSlackText(serverId)).append("` is reachable again.\n");
					if (gs.totalNodes() > 1) {
						body.append("• *Group:* `").append(SlackPayloadFormatter.escapeSlackText(gs.groupName())).append("` (*")
								.append(gs.upNodes()).append("/").append(gs.totalNodes()).append("* UP");
						if (!gs.downServerIds().isEmpty()) {
							body.append(", still down: ").append(formatServerCodeList(gs.downServerIds()));
						}
						body.append(")\n");
					}
					body.append("• *Previous consecutive failures:* ").append(state.consecutiveFailures());

					Map<String, Object> details = new LinkedHashMap<>();
					details.put("serverId", serverId);
					details.put("group", gs.groupName());
					details.put("groupUpCount", gs.upNodes());
					details.put("groupTotalCount", gs.totalNodes());
					details.put("previousFailures", state.consecutiveFailures());

					NotificationEvent recovered = new NotificationEvent(
							NotificationEventType.SERVER_RECOVERED,
							severity,
							title,
							body.toString(),
							serverId,
							serverId,
							details,
							now
					);
					processRuleForEvent(rule, recovered, now);
				}
				if (state.isDown() || state.consecutiveFailures() > 0) {
					repository.upsertState(new NotificationState(stateKey, rule.id(), state.lastSentAt(), 0, false, null, null, now));
				}
			} else {
				int failures = state.consecutiveFailures() + 1;
				int threshold = Math.max(1, rule.downFailureThreshold());
				boolean shouldAlertDown = false;

				if (!state.isDown() && failures >= threshold) {
					shouldAlertDown = true;
				} else if (state.isDown() && rule.downRealertMinutes() > 0 && state.downAlertedAt() != null) {
					Duration sinceAlert = Duration.between(state.downAlertedAt(), now);
					if (sinceAlert.toMinutes() >= rule.downRealertMinutes()) {
						shouldAlertDown = true;
					}
				}

				Instant newAlertedAt = state.downAlertedAt();
				boolean newIsDown = state.isDown();
				if (shouldAlertDown && wantsDown) {
					newIsDown = true;
					newAlertedAt = now;
					String safeErr = errorMessage != null && !errorMessage.isBlank() ? errorMessage.trim() : "Connection failed";
					GroupStatus gs = computeGroupStatusForServer(serverId, false);
					boolean groupOutage = gs.upNodes() == 0;
					String severity = groupOutage ? "CRITICAL" : "WARN";
					String prefix = groupOutage
							? (state.isDown() ? "CRITICAL outage continues: " : "CRITICAL outage: ")
							: (state.isDown() ? "Server still down (reduced redundancy): " : "Server down (reduced redundancy): ");
					String groupSuffix = gs.totalNodes() > 1
							? " [" + gs.groupName() + ": " + gs.upNodes() + "/" + gs.totalNodes() + " UP]"
							: "";
					StringBuilder body = new StringBuilder();
					body.append("*Server:* `").append(SlackPayloadFormatter.escapeSlackText(serverId))
							.append("` failed *").append(failures).append("* consecutive poll(s).\n");
					if (gs.totalNodes() > 1) {
						body.append("• *Group:* `").append(SlackPayloadFormatter.escapeSlackText(gs.groupName())).append("` (*")
								.append(gs.upNodes()).append("/").append(gs.totalNodes()).append("* UP — ")
								.append(groupOutage ? "all nodes down" : "reduced redundancy");
						if (!gs.downServerIds().isEmpty()) {
							body.append(", down: ").append(formatServerCodeList(gs.downServerIds()));
						}
						body.append(")\n");
					}
					body.append("• *Last error:* ").append(SlackPayloadFormatter.escapeSlackText(safeErr));

					Map<String, Object> details = new LinkedHashMap<>();
					details.put("serverId", serverId);
					details.put("group", gs.groupName());
					details.put("groupUpCount", gs.upNodes());
					details.put("groupTotalCount", gs.totalNodes());
					details.put("groupOutage", groupOutage);
					details.put("consecutiveFailures", failures);
					details.put("error", safeErr);

					NotificationEvent downEvent = new NotificationEvent(
							NotificationEventType.SERVER_DOWN,
							severity,
							prefix + serverId + groupSuffix,
							body.toString(),
							serverId,
							serverId,
							details,
							now
					);
					processRuleForEvent(rule, downEvent, now);
				} else if (!state.isDown() && failures >= threshold) {
					newIsDown = true;
				}

				repository.upsertState(new NotificationState(stateKey, rule.id(), state.lastSentAt(), failures, newIsDown, newAlertedAt, null, now));
			}
		}
	}

	/**
	 * Periodic background runner executing queued test requests from OPERATOR mode,
	 * flushing due digest batches, and emitting due heartbeat/quick-status messages.
	 */
	@Scheduled(fixedDelay = 15000, initialDelay = 8000)
	public void runScheduledMaintenance() {
		if (!isDeliveryAllowed()) {
			return;
		}
		try {
			processQueuedTestRequests();
		} catch (Exception e) {
			log.warn("Failed processing queued webhook test requests: {}", e.getMessage());
		}
		try {
			flushDueDigests(Instant.now());
		} catch (Exception e) {
			log.warn("Failed flushing webhook digests: {}", e.getMessage());
		}
		try {
			sendDueHeartbeats(Instant.now());
		} catch (Exception e) {
			log.warn("Failed sending webhook heartbeats: {}", e.getMessage());
		}
	}

	/**
	 * Queues a test notification in the database so that HEADLESS or FULL executes it through
	 * the real outbound proxy path.
	 */
	public NotificationDeliveryLog queueTestForTarget(long targetId, String actor) {
		NotificationTarget target = repository.findTargetById(targetId)
				.orElseThrow(() -> new IllegalArgumentException("Webhook target not found: " + targetId));
		String safeActor = (actor != null && !actor.isBlank()) ? actor.trim() : "OPERATOR";
		return repository.insertDeliveryLog(
				target.id(),
				null,
				NotificationEventType.TEST.name(),
				"QUEUED",
				null,
				target.name() + " (" + target.maskedUrl() + ")",
				"Queued test notification (waiting for HEADLESS/FULL collector pickup)",
				null,
				safeActor,
				null
		);
	}

	/**
	 * Executes a direct synchronous test notification (used in {@code FULL} mode or by {@code HEADLESS}
	 * when processing a queued request).
	 */
	public DispatchResult sendDirectTest(NotificationTarget target, String requestedBy) {
		NotificationEvent testEvent = new NotificationEvent(
				NotificationEventType.TEST,
				"INFO",
				"Webhook test notification — " + target.name(),
				"Connectivity check via Anti-DoS Collector (`" + properties.getEffectiveMode() + "` mode).\n"
						+ "• *Target:* " + SlackPayloadFormatter.escapeSlackText(target.name()) + "\n"
						+ "• *Format:* `" + target.format() + "`\n"
						+ "• *Proxy enabled:* `" + isProxyActive() + "`\n"
						+ "• *Requested by:* `" + SlackPayloadFormatter.escapeSlackText(requestedBy != null ? requestedBy : "ADMIN") + "`",
				null,
				"test",
				Map.of("targetName", target.name(), "proxyEnabled", isProxyActive()),
				Instant.now()
		);
		Map<String, Object> payload = SlackPayloadFormatter.formatSingle(target.format(), testEvent);
		return executeHttpPost(target, null, NotificationEventType.TEST.name(), payload, testEvent.title(), requestedBy, false);
	}

	public int processQueuedTestRequests() {
		List<NotificationDeliveryLog> queued = repository.findQueuedTestRequests(10);
		int processed = 0;
		for (NotificationDeliveryLog entry : queued) {
			processed++;
			if (entry.targetId() == null) {
				repository.updateDeliveryLogResult(entry.id(), "FAILED", null, entry.summary(), "Missing target_id on queued test.");
				continue;
			}
			Optional<NotificationTarget> targetOpt = repository.findTargetById(entry.targetId());
			if (targetOpt.isEmpty()) {
				repository.updateDeliveryLogResult(entry.id(), "FAILED", null, entry.summary(), "Webhook target no longer exists.");
				continue;
			}
			NotificationTarget target = targetOpt.get();
			NotificationEvent testEvent = new NotificationEvent(
					NotificationEventType.TEST,
					"INFO",
					"Webhook test notification — " + target.name(),
					"End-to-end test executed by `" + properties.getEffectiveMode() + "` collector instance.\n"
							+ "• *Target:* " + SlackPayloadFormatter.escapeSlackText(target.name()) + "\n"
							+ "• *Format:* `" + target.format() + "`\n"
							+ "• *Proxy enabled:* `" + isProxyActive() + "`\n"
							+ "• *Requested by:* `" + SlackPayloadFormatter.escapeSlackText(entry.requestedBy() != null ? entry.requestedBy() : "OPERATOR") + "`",
					null,
					"test",
					Map.of("targetName", target.name(), "proxyEnabled", isProxyActive(), "queuedTestId", entry.id()),
					Instant.now()
			);
			Map<String, Object> payload = SlackPayloadFormatter.formatSingle(target.format(), testEvent);
			DispatchResult res = executeHttpPost(target, null, NotificationEventType.TEST.name(), payload, testEvent.title(), entry.requestedBy(), true);
			repository.updateDeliveryLogResult(
					entry.id(),
					res.delivered() ? "SENT" : "FAILED",
					res.statusCode() > 0 ? res.statusCode() : null,
					res.delivered() ? "Delivered via " + properties.getEffectiveMode() + " (" + res.message() + ")" : "Test failed",
					res.delivered() ? null : res.message()
			);
		}
		return processed;
	}

	public int flushDueDigests(Instant now) {
		List<NotificationRule> rules = repository.findEnabledRules();
		int flushed = 0;
		for (NotificationRule rule : rules) {
			if (rule.deliveryMode() != DeliveryMode.DIGEST || rule.isMuted(now)) {
				continue;
			}
			String stateKey = "digest:" + rule.id();
			Optional<NotificationState> stateOpt = repository.findState(stateKey);
			if (stateOpt.isEmpty()) {
				continue;
			}
			NotificationState state = stateOpt.get();
			if (state.pendingPayload() == null || state.pendingPayload().isBlank()) {
				continue;
			}
			Instant lastSent = state.lastSentAt();
			if (lastSent != null && Duration.between(lastSent, now).toMinutes() < Math.max(1, rule.digestIntervalMinutes())) {
				continue;
			}
			List<NotificationEvent> events = deserializeDigestEvents(state.pendingPayload());
			if (events.isEmpty()) {
				repository.upsertState(new NotificationState(stateKey, rule.id(), state.lastSentAt(), 0, false, null, null, now));
				continue;
			}
			Optional<NotificationTarget> targetOpt = repository.findTargetById(rule.targetId());
			if (targetOpt.isEmpty() || !targetOpt.get().enabled()) {
				continue;
			}
			NotificationTarget target = targetOpt.get();
			Map<String, Object> payload = SlackPayloadFormatter.formatDigest(target.format(), rule.name(), events);
			DispatchResult res = executeHttpPost(target, rule.id(), "DIGEST", payload,
					"Digest (" + events.size() + " event(s)) — " + rule.name(), "SYSTEM", false);
			if (res.delivered()) {
				flushed++;
				repository.upsertState(new NotificationState(stateKey, rule.id(), now, 0, false, null, null, now));
			}
		}
		return flushed;
	}

	public int sendDueHeartbeats(Instant now) {
		List<NotificationRule> rules = repository.findEnabledRules();
		int sent = 0;
		for (NotificationRule rule : rules) {
			if (!rule.matchesEvent(NotificationEventType.HEARTBEAT) || rule.heartbeatIntervalMinutes() <= 0) {
				continue;
			}
			if (rule.isMuted(now) || rule.isInQuietHours(now, zoneId)) {
				continue;
			}
			String stateKey = "heartbeat:" + rule.id();
			NotificationState state = repository.findState(stateKey)
					.orElse(new NotificationState(stateKey, rule.id(), null, 0, false, null, null, now));
			if (state.lastSentAt() != null && Duration.between(state.lastSentAt(), now).toMinutes() < rule.heartbeatIntervalMinutes()) {
				continue;
			}

			Optional<NotificationTarget> targetOpt = repository.findTargetById(rule.targetId());
			if (targetOpt.isEmpty() || !targetOpt.get().enabled()) {
				continue;
			}
			NotificationEvent hbEvent = buildHeartbeatEvent(rule, now);
			Map<String, Object> payload = SlackPayloadFormatter.formatSingle(targetOpt.get().format(), hbEvent);
			DispatchResult res = executeHttpPost(targetOpt.get(), rule.id(), NotificationEventType.HEARTBEAT.name(),
					payload, hbEvent.title(), "SYSTEM", false);
			if (res.delivered()) {
				sent++;
				repository.upsertState(new NotificationState(stateKey, rule.id(), now, 0, false, null, null, now));
			}
		}
		return sent;
	}

	public int purgeOldDeliveryLogs() {
		int days = properties.getNotification() != null ? properties.getNotification().getDeliveryLogRetentionDays() : 7;
		Instant cutoff = Instant.now().minus(Duration.ofDays(Math.max(1, days)));
		return repository.deleteDeliveryLogsOlderThan(cutoff);
	}

	public boolean isProxyActive() {
		return org.henbru.antidos.collector.config.OutboundHttpClientFactory.isProxyActive(properties);
	}

	public boolean isDeliveryAllowed() {
		return properties.getMode().isBackgroundProcessingEnabled();
	}

	public static boolean isValidWebhookUrl(String url) {
		if (url == null || url.isBlank()) {
			return false;
		}
		String trimmed = url.trim();
		if (ENV_VAR_PATTERN.matcher(trimmed).matches()) {
			return true;
		}
		try {
			URI uri = URI.create(trimmed);
			String scheme = uri.getScheme();
			return scheme != null && (scheme.equalsIgnoreCase("https") || scheme.equalsIgnoreCase("http"))
					&& uri.getHost() != null && !uri.getHost().isBlank();
		} catch (Exception e) {
			return false;
		}
	}

	public String resolveWebhookUrl(String configured) {
		if (configured == null || configured.isBlank()) {
			return null;
		}
		String trimmed = configured.trim();
		if (trimmed.startsWith("env:")) {
			String envName = trimmed.substring(4).trim();
			String val = System.getenv(envName);
			return (val != null && !val.isBlank()) ? val.trim() : null;
		}
		return trimmed;
	}

	// =========================================================================
	// Internal Processing
	// =========================================================================

	private void processRuleForEvent(NotificationRule rule, NotificationEvent event, Instant now) {
		Optional<NotificationTarget> targetOpt = repository.findTargetById(rule.targetId());
		if (targetOpt.isEmpty() || !targetOpt.get().enabled()) {
			return;
		}
		NotificationTarget target = targetOpt.get();

		if (rule.isMuted(now)) {
			repository.insertDeliveryLog(target.id(), rule.id(), event.type().name(), "SUPPRESSED", null,
					target.name(), event.title(), "Rule is temporarily muted", "SYSTEM", now);
			return;
		}
		if (!event.type().bypassesQuietHours() && rule.isInQuietHours(now, zoneId)) {
			repository.insertDeliveryLog(target.id(), rule.id(), event.type().name(), "SUPPRESSED", null,
					target.name(), event.title(), "Suppressed during quiet hours", "SYSTEM", now);
			return;
		}

		if (rule.deliveryMode() == DeliveryMode.DIGEST) {
			appendToDigestBuffer(rule, event, now);
			return;
		}

		// IMMEDIATE mode with per-(rule, eventType, scopeKey) cooldown
		String scope = (event.scopeKey() != null && !event.scopeKey().isBlank())
				? event.scopeKey().trim().toLowerCase(Locale.ROOT)
				: (event.serverId() != null ? event.serverId().trim().toLowerCase(Locale.ROOT) : "global");
		String stateKey = "cooldown:" + rule.id() + ":" + event.type().name() + ":" + scope;
		if (rule.cooldownMinutes() > 0 && event.type() != NotificationEventType.SERVER_RECOVERED) {
			Optional<NotificationState> stateOpt = repository.findState(stateKey);
			if (stateOpt.isPresent() && stateOpt.get().lastSentAt() != null) {
				long elapsedMin = Duration.between(stateOpt.get().lastSentAt(), now).toMinutes();
				if (elapsedMin < rule.cooldownMinutes()) {
					repository.insertDeliveryLog(target.id(), rule.id(), event.type().name(), "SUPPRESSED", null,
							target.name(), event.title(),
							"Cooldown active (" + elapsedMin + "/" + rule.cooldownMinutes() + " min)", "SYSTEM", now);
					return;
				}
			}
		}

		Map<String, Object> payload = SlackPayloadFormatter.formatSingle(target.format(), event);
		DispatchResult res = executeHttpPost(target, rule.id(), event.type().name(), payload, event.title(), "SYSTEM", false);
		if (res.delivered()) {
			repository.upsertState(new NotificationState(stateKey, rule.id(), now, 0, false, null, null, now));
		}
	}

	private void appendToDigestBuffer(NotificationRule rule, NotificationEvent event, Instant now) {
		String stateKey = "digest:" + rule.id();
		NotificationState state = repository.findState(stateKey)
				.orElse(new NotificationState(stateKey, rule.id(), null, 0, false, null, null, now));
		List<NotificationEvent> events = new ArrayList<>(deserializeDigestEvents(state.pendingPayload()));
		if (events.size() < MAX_BUFFERED_DIGEST_EVENTS) {
			events.add(event);
		}
		try {
			String json = objectMapper.writeValueAsString(events);
			repository.upsertState(new NotificationState(stateKey, rule.id(), state.lastSentAt(), 0, false, null, json, now));
		} catch (Exception e) {
			log.warn("Failed serializing digest buffer for rule '{}': {}", rule.name(), e.getMessage());
		}
	}

	private record GroupStatus(String groupName, int totalNodes, int upNodes, List<String> downServerIds) {}

	private String resolveGroupForServer(String serverId) {
		if (serverId == null || serverId.isBlank()) {
			return "default";
		}
		if (properties != null && properties.getEndpoints() != null) {
			for (org.henbru.antidos.collector.config.EndpointConfig ep : properties.getEndpoints()) {
				if (ep.getName() != null && ep.getName().equalsIgnoreCase(serverId.trim())) {
					return ep.effectiveGroup();
				}
			}
		}
		return serverId.trim();
	}

	private GroupStatus computeGroupStatusForServer(String serverId, boolean effectiveHealthy) {
		String groupName = resolveGroupForServer(serverId);
		Map<String, Boolean> memberHealth = new java.util.TreeMap<>(String.CASE_INSENSITIVE_ORDER);

		if (properties != null && properties.getEndpoints() != null) {
			for (org.henbru.antidos.collector.config.EndpointConfig ep : properties.getEndpoints()) {
				if (ep.isEnabled() && ep.getName() != null && groupName.equalsIgnoreCase(ep.effectiveGroup())) {
					memberHealth.put(ep.getName(), Boolean.TRUE);
				}
			}
		}
		if (heartbeatRepository != null) {
			for (EndpointHeartbeat hb : heartbeatRepository.findAll()) {
				if (groupName.equalsIgnoreCase(resolveGroupForServer(hb.serverId()))) {
					memberHealth.put(hb.serverId(), hb.online());
				}
			}
		}
		memberHealth.put(serverId.trim(), effectiveHealthy);

		int up = 0;
		List<String> down = new ArrayList<>();
		for (var entry : memberHealth.entrySet()) {
			if (Boolean.TRUE.equals(entry.getValue())) {
				up++;
			} else {
				down.add(entry.getKey());
			}
		}
		return new GroupStatus(groupName, memberHealth.size(), up, down);
	}

	private static String formatServerCodeList(List<String> serverIds) {
		return String.join(", ", serverIds.stream()
				.map(s -> "`" + SlackPayloadFormatter.escapeSlackText(s) + "`")
				.toList());
	}

	private NotificationEvent buildHeartbeatEvent(NotificationRule rule, Instant now) {
		List<EndpointHeartbeat> all = heartbeatRepository != null ? heartbeatRepository.findAll() : List.of();
		List<EndpointHeartbeat> matching = all.stream()
				.filter(hb -> rule.matchesServer(hb.serverId()))
				.toList();
		long upCount = matching.stream().filter(EndpointHeartbeat::online).count();
		long downCount = matching.size() - upCount;

		Map<String, List<EndpointHeartbeat>> byGroup = new java.util.TreeMap<>(String.CASE_INSENSITIVE_ORDER);
		for (EndpointHeartbeat hb : matching) {
			byGroup.computeIfAbsent(resolveGroupForServer(hb.serverId()), k -> new ArrayList<>()).add(hb);
		}

		int fullGroups = 0;
		int degradedGroups = 0;
		int outageGroups = 0;
		StringBuilder groupLines = new StringBuilder();
		List<Map<String, Object>> groupSummaries = new ArrayList<>();

		for (var entry : byGroup.entrySet()) {
			String groupName = entry.getKey();
			List<EndpointHeartbeat> members = entry.getValue();
			int gTotal = members.size();
			int gUp = (int) members.stream().filter(EndpointHeartbeat::online).count();
			List<String> gDown = members.stream()
					.filter(hb -> !hb.online())
					.map(EndpointHeartbeat::serverId)
					.sorted()
					.toList();

			String icon;
			String statusText;
			if (gUp == gTotal) {
				fullGroups++;
				icon = "🟢";
				statusText = gUp + "/" + gTotal + " UP";
			} else if (gUp > 0) {
				degradedGroups++;
				icon = "🟡";
				statusText = gUp + "/" + gTotal + " UP — reduced redundancy (down: " + formatServerCodeList(gDown) + ")";
			} else {
				outageGroups++;
				icon = "🔴";
				statusText = "0/" + gTotal + " UP — OUTAGE (down: " + formatServerCodeList(gDown) + ")";
			}
			groupLines.append("• ").append(icon).append(" `")
					.append(SlackPayloadFormatter.escapeSlackText(groupName))
					.append("` — ").append(statusText).append("\n");

			Map<String, Object> gsMap = new LinkedHashMap<>();
			gsMap.put("group", groupName);
			gsMap.put("up", gUp);
			gsMap.put("total", gTotal);
			gsMap.put("downServers", gDown);
			groupSummaries.add(gsMap);
		}

		String severity = outageGroups > 0 ? "CRITICAL" : (degradedGroups > 0 ? "WARN" : "OK");
		String title = "Status heartbeat: " + fullGroups + "/" + byGroup.size() + " group(s) fully UP ("
				+ upCount + "/" + matching.size() + " server(s) UP)";
		StringBuilder body = new StringBuilder();
		body.append("*Collector mode:* `").append(properties.getEffectiveMode()).append("`\n");
		body.append("*Groups:* *").append(fullGroups).append(" healthy*, *")
				.append(degradedGroups).append(" degraded*, *").append(outageGroups).append(" outage*\n");
		body.append("*Servers:* *").append(upCount).append(" UP*, *").append(downCount).append(" DOWN*\n\n");
		if (!matching.isEmpty()) {
			body.append(groupLines);
		} else {
			body.append("_No server heartbeats match this rule's filter yet._");
		}

		Map<String, Object> details = new LinkedHashMap<>();
		details.put("totalServers", matching.size());
		details.put("upCount", upCount);
		details.put("downCount", downCount);
		details.put("healthyGroups", fullGroups);
		details.put("degradedGroups", degradedGroups);
		details.put("outageGroups", outageGroups);
		details.put("groups", groupSummaries);
		return new NotificationEvent(NotificationEventType.HEARTBEAT, severity, title, body.toString(), null, "heartbeat", details, now);
	}

	private DispatchResult executeHttpPost(
			NotificationTarget target,
			Long ruleId,
			String eventType,
			Map<String, Object> payload,
			String summary,
			String requestedBy,
			boolean skipLogInsert) {
		String resolvedUrl = resolveWebhookUrl(target.webhookUrl());
		if (resolvedUrl == null || resolvedUrl.isBlank()) {
			String msg = target.usesEnvReference()
					? "Environment variable not set for " + target.webhookUrl()
					: "Webhook URL is empty";
			if (!skipLogInsert) {
				repository.insertDeliveryLog(target.id(), ruleId, eventType, "FAILED", null,
						target.name(), summary, msg, requestedBy, Instant.now());
			}
			return new DispatchResult(false, 0, msg);
		}
		if (!isValidWebhookUrl(resolvedUrl)) {
			String msg = "Invalid webhook URL scheme or host";
			if (!skipLogInsert) {
				repository.insertDeliveryLog(target.id(), ruleId, eventType, "FAILED", null,
						target.name(), summary, msg, requestedBy, Instant.now());
			}
			return new DispatchResult(false, 0, msg);
		}

		int timeoutSec = properties.getNotification() != null ? properties.getNotification().getRequestTimeoutSeconds() : 8;
		try {
			String json = objectMapper.writeValueAsString(payload);
			HttpRequest request = HttpRequest.newBuilder()
					.uri(URI.create(resolvedUrl))
					.timeout(Duration.ofSeconds(timeoutSec))
					.header("Content-Type", "application/json; charset=UTF-8")
					.header("User-Agent", "Anti-DoS-Collector/2.4.0")
					.POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
					.build();

			HttpResponse<String> resp = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
			boolean ok = resp.statusCode() >= 200 && resp.statusCode() < 300;
			String err = ok ? null : ("HTTP " + resp.statusCode() + (resp.body() != null && !resp.body().isBlank() ? ": " + truncate(resp.body().trim(), 200) : ""));
			if (!skipLogInsert) {
				repository.insertDeliveryLog(target.id(), ruleId, eventType, ok ? "SENT" : "FAILED",
						resp.statusCode(), target.name(), summary, err, requestedBy, Instant.now());
			}
			if (ok) {
				log.debug("Webhook '{}' delivered to '{}' (HTTP {})", eventType, target.name(), resp.statusCode());
				return new DispatchResult(true, resp.statusCode(), "HTTP " + resp.statusCode());
			}
			log.warn("Webhook '{}' to '{}' returned {}", eventType, target.name(), err);
			return new DispatchResult(false, resp.statusCode(), err);
		} catch (Exception e) {
			String msg = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
			if (!skipLogInsert) {
				repository.insertDeliveryLog(target.id(), ruleId, eventType, "FAILED", null,
						target.name(), summary, truncate(msg, 240), requestedBy, Instant.now());
			}
			log.warn("Webhook '{}' to '{}' failed: {}", eventType, target.name(), msg);
			return new DispatchResult(false, 0, msg);
		}
	}

	public int countPendingDigestEvents(NotificationState state) {
		if (state == null || state.pendingPayload() == null || state.pendingPayload().isBlank()) {
			return 0;
		}
		return deserializeDigestEvents(state.pendingPayload()).size();
	}

	private List<NotificationEvent> deserializeDigestEvents(String json) {
		if (json == null || json.isBlank()) {
			return List.of();
		}
		try {
			return objectMapper.readValue(json, new TypeReference<List<NotificationEvent>>() {});
		} catch (Exception e) {
			log.warn("Could not deserialize digest payload: {}", e.getMessage());
			return List.of();
		}
	}

	private static String truncate(String s, int max) {
		if (s == null) {
			return null;
		}
		return s.length() <= max ? s : s.substring(0, max) + "...";
	}
}
