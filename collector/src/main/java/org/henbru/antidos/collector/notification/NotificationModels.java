package org.henbru.antidos.collector.notification;

import java.time.Instant;
import java.time.LocalTime;
import java.time.ZoneId;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Domain models for multi-target webhook notifications, rules, runtime state, and delivery logs.
 */
public final class NotificationModels {

	private NotificationModels() {}

	public enum Format {
		SLACK,
		GENERIC_JSON;

		public static Format fromString(String raw) {
			if (raw == null || raw.isBlank()) {
				return SLACK;
			}
			String norm = raw.trim().toUpperCase(Locale.ROOT);
			return "GENERIC_JSON".equals(norm) ? GENERIC_JSON : SLACK;
		}
	}

	public enum DeliveryMode {
		IMMEDIATE,
		DIGEST;

		public static DeliveryMode fromString(String raw) {
			if (raw == null || raw.isBlank()) {
				return IMMEDIATE;
			}
			return "DIGEST".equalsIgnoreCase(raw.trim()) ? DIGEST : IMMEDIATE;
		}
	}

	public enum ServerFilterMode {
		ALL,
		INCLUDE,
		EXCLUDE;

		public static ServerFilterMode fromString(String raw) {
			if (raw == null || raw.isBlank()) {
				return ALL;
			}
			String norm = raw.trim().toUpperCase(Locale.ROOT);
			return switch (norm) {
				case "INCLUDE" -> INCLUDE;
				case "EXCLUDE" -> EXCLUDE;
				default -> ALL;
			};
		}
	}

	public record NotificationTarget(
			Long id,
			String name,
			String webhookUrl,
			Format format,
			boolean enabled,
			String description,
			String createdBy,
			Instant createdAt,
			Instant updatedAt
	) {
		public boolean usesEnvReference() {
			return webhookUrl != null && webhookUrl.trim().startsWith("env:");
		}

		public String maskedUrl() {
			if (webhookUrl == null || webhookUrl.isBlank()) {
				return "-";
			}
			if (usesEnvReference()) {
				return webhookUrl.trim();
			}
			return AlertNotificationService.maskUrl(webhookUrl);
		}
	}

	public record NotificationRule(
			Long id,
			long targetId,
			String name,
			boolean enabled,
			Set<NotificationEventType> eventTypes,
			ServerFilterMode serverFilterMode,
			Set<String> servers,
			DeliveryMode deliveryMode,
			int cooldownMinutes,
			int digestIntervalMinutes,
			int heartbeatIntervalMinutes,
			int downFailureThreshold,
			int downRealertMinutes,
			String quietHoursStart,
			String quietHoursEnd,
			Instant mutedUntil,
			String createdBy,
			Instant createdAt,
			Instant updatedAt
	) {
		public boolean matchesEvent(NotificationEventType type) {
			return eventTypes != null && eventTypes.contains(type);
		}

		public boolean matchesServer(String serverId) {
			if (serverFilterMode == null || serverFilterMode == ServerFilterMode.ALL) {
				return true;
			}
			if (serverId == null || serverId.isBlank()) {
				// Fleet-wide events (e.g., daily report, emergency flush) pass ALL or EXCLUDE checks.
				return serverFilterMode != ServerFilterMode.INCLUDE || servers == null || servers.isEmpty();
			}
			String normalized = serverId.trim().toLowerCase(Locale.ROOT);
			Set<String> lowerServers = servers == null ? Set.of() : servers.stream()
					.map(s -> s.trim().toLowerCase(Locale.ROOT))
					.collect(Collectors.toSet());
			if (lowerServers.isEmpty()) {
				return true;
			}
			boolean listed = lowerServers.contains(normalized);
			return serverFilterMode == ServerFilterMode.INCLUDE ? listed : !listed;
		}

		public boolean isMuted(Instant now) {
			return mutedUntil != null && now.isBefore(mutedUntil);
		}

		public boolean isInQuietHours(Instant now, ZoneId zone) {
			if (quietHoursStart == null || quietHoursStart.isBlank()
					|| quietHoursEnd == null || quietHoursEnd.isBlank()) {
				return false;
			}
			try {
				LocalTime start = LocalTime.parse(quietHoursStart.trim());
				LocalTime end = LocalTime.parse(quietHoursEnd.trim());
				if (start.equals(end)) {
					return false;
				}
				LocalTime current = now.atZone(zone).toLocalTime();
				if (start.isBefore(end)) {
					return !current.isBefore(start) && current.isBefore(end);
				} else {
					// Overnight window (e.g., 22:00 to 07:00)
					return !current.isBefore(start) || current.isBefore(end);
				}
			} catch (Exception e) {
				return false;
			}
		}

		public String eventTypesCsv() {
			if (eventTypes == null || eventTypes.isEmpty()) {
				return "";
			}
			return eventTypes.stream().map(Enum::name).collect(Collectors.joining(","));
		}

		public String serversCsv() {
			if (servers == null || servers.isEmpty()) {
				return "";
			}
			return String.join(",", servers);
		}
	}

	public record NotificationState(
			String stateKey,
			Long ruleId,
			Instant lastSentAt,
			int consecutiveFailures,
			boolean isDown,
			Instant downAlertedAt,
			String pendingPayload,
			Instant updatedAt
	) {}

	public record NotificationDeliveryLog(
			Long id,
			Long targetId,
			Long ruleId,
			String eventType,
			String status,
			Integer httpStatus,
			String targetLabel,
			String summary,
			String errorMessage,
			String requestedBy,
			Instant createdAt,
			Instant processedAt
	) {}

	public record NotificationEvent(
			NotificationEventType type,
			String severity,
			String title,
			String message,
			String serverId,
			String scopeKey,
			Map<String, Object> details,
			Instant timestamp
	) {
		public NotificationEvent(
				NotificationEventType type,
				String title,
				String message,
				String serverId,
				String scopeKey,
				Map<String, Object> details) {
			this(type, type.getDefaultSeverity(), title, message, serverId, scopeKey, details, Instant.now());
		}
	}

	public static Set<NotificationEventType> parseEventTypesCsv(String csv) {
		if (csv == null || csv.isBlank()) {
			return Set.of();
		}
		Set<NotificationEventType> result = new LinkedHashSet<>();
		for (String part : csv.split(",")) {
			NotificationEventType.fromString(part).ifPresent(result::add);
		}
		return result;
	}

	public static Set<String> parseCsvStrings(String csv) {
		if (csv == null || csv.isBlank()) {
			return Set.of();
		}
		return Arrays.stream(csv.split(","))
				.map(String::trim)
				.filter(s -> !s.isEmpty())
				.collect(Collectors.toCollection(LinkedHashSet::new));
	}
}
