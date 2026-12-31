package org.henbru.antidos.collector.notification;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.henbru.antidos.collector.notification.NotificationModels.Format;
import org.henbru.antidos.collector.notification.NotificationModels.NotificationEvent;

/**
 * Formats single events and digests into Slack Incoming Webhook payloads (with attachments/mrkdwn
 * and mention-injection protection) or generic structured JSON payloads.
 */
public final class SlackPayloadFormatter {

	private static final DateTimeFormatter TS_FMT =
			DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss z").withZone(ZoneId.systemDefault());

	private SlackPayloadFormatter() {}

	public static Map<String, Object> formatSingle(Format format, NotificationEvent event) {
		if (format == Format.GENERIC_JSON) {
			Map<String, Object> payload = new LinkedHashMap<>();
			payload.put("event", event.type().name());
			payload.put("severity", event.severity());
			payload.put("title", event.title());
			payload.put("text", event.message());
			payload.put("serverId", event.serverId());
			payload.put("timestamp", event.timestamp().toString());
			if (event.details() != null && !event.details().isEmpty()) {
				payload.put("details", event.details());
			}
			return payload;
		}

		String emoji = emojiFor(event.type(), event.severity());
		String safeTitle = escapeSlackText(event.title());
		String safeMessage = sanitizeSlackMrkdwn(event.message());
		String color = colorFor(event.severity());

		String fallbackText = emoji + " [" + event.type().name() + "] " + safeTitle;

		Map<String, Object> attachment = new LinkedHashMap<>();
		attachment.put("color", color);
		attachment.put("title", emoji + " " + safeTitle);
		attachment.put("text", safeMessage);
		attachment.put("mrkdwn_in", List.of("text"));
		attachment.put("footer", buildFooter(event));
		attachment.put("ts", event.timestamp().getEpochSecond());

		Map<String, Object> payload = new LinkedHashMap<>();
		payload.put("text", fallbackText);
		payload.put("attachments", List.of(attachment));
		return payload;
	}

	public static Map<String, Object> formatDigest(Format format, String ruleName, List<NotificationEvent> events) {
		Instant now = Instant.now();
		int total = events.size();
		String headline = "Anti-DoS Digest: " + total + " event(s) — " + ruleName;

		Map<String, Integer> countsByType = new LinkedHashMap<>();
		String highestSeverity = "INFO";
		for (NotificationEvent ev : events) {
			countsByType.merge(ev.type().name(), 1, Integer::sum);
			if ("CRITICAL".equalsIgnoreCase(ev.severity())) {
				highestSeverity = "CRITICAL";
			} else if ("WARN".equalsIgnoreCase(ev.severity()) && !"CRITICAL".equalsIgnoreCase(highestSeverity)) {
				highestSeverity = "WARN";
			}
		}

		StringBuilder sb = new StringBuilder();
		sb.append("*Summary:* ");
		List<String> parts = new ArrayList<>();
		countsByType.forEach((type, cnt) -> parts.add(cnt + "× `" + type + "`"));
		sb.append(String.join(", ", parts)).append("\n\n");

		int maxLines = Math.min(total, 15);
		for (int i = 0; i < maxLines; i++) {
			NotificationEvent ev = events.get(i);
			sb.append("• ").append(emojiFor(ev.type(), ev.severity())).append(" *")
					.append(escapeSlackText(ev.title())).append("*");
			if (ev.serverId() != null && !ev.serverId().isBlank()) {
				sb.append(" (`").append(escapeSlackText(ev.serverId())).append("`)");
			}
			sb.append("\n");
		}
		if (total > maxLines) {
			sb.append("_... and ").append(total - maxLines).append(" more event(s)._");
		}

		if (format == Format.GENERIC_JSON) {
			Map<String, Object> payload = new LinkedHashMap<>();
			payload.put("event", "DIGEST");
			payload.put("severity", highestSeverity);
			payload.put("title", headline);
			payload.put("text", sb.toString());
			payload.put("count", total);
			payload.put("countsByType", countsByType);
			payload.put("timestamp", now.toString());
			return payload;
		}

		Map<String, Object> attachment = new LinkedHashMap<>();
		attachment.put("color", colorFor(highestSeverity));
		attachment.put("title", "📦 " + escapeSlackText(headline));
		attachment.put("text", sb.toString());
		attachment.put("mrkdwn_in", List.of("text"));
		attachment.put("footer", "Anti-DoS Collector Digest • " + TS_FMT.format(now));
		attachment.put("ts", now.getEpochSecond());

		Map<String, Object> payload = new LinkedHashMap<>();
		payload.put("text", escapeSlackText(headline));
		payload.put("attachments", List.of(attachment));
		return payload;
	}

	private static final java.util.regex.Pattern SLACK_SPECIAL_TOKEN_PATTERN =
			java.util.regex.Pattern.compile("<([!@#][^>]*|https?://[^>]*|mailto:[^>]*)>", java.util.regex.Pattern.CASE_INSENSITIVE);

	/**
	 * Neutralizes Slack special sequences so untrusted strings (User-Agent, ASN org, error text, etc.)
	 * cannot trigger mass mentions ({@code <!channel>}, {@code <!here>}, {@code <!everyone>}) or inject links.
	 */
	public static String escapeSlackText(String raw) {
		if (raw == null || raw.isEmpty()) {
			return "";
		}
		return raw
				.replace("&", "&amp;")
				.replace("<", "&lt;")
				.replace(">", "&gt;");
	}

	/**
	 * Sanitizes Slack mrkdwn messages while preserving deliberate formatting ({@code *bold*}, {@code `code`},
	 * newlines) and neutralizing all mass mentions ({@code <!channel>}, {@code <!channel|label>},
	 * {@code <!here>}, {@code <!everyone>}, {@code <!subteam...>}), user/channel mentions
	 * ({@code <@U...>}, {@code <#C...>}), and injected links ({@code <https://...|label>}).
	 */
	public static String sanitizeSlackMrkdwn(String raw) {
		if (raw == null || raw.isEmpty()) {
			return "";
		}
		String replaced = raw
				.replace("<!channel>", "@channel")
				.replace("<!here>", "@here")
				.replace("<!everyone>", "@everyone");
		return SLACK_SPECIAL_TOKEN_PATTERN.matcher(replaced)
				.replaceAll(mr -> "&lt;" + java.util.regex.Matcher.quoteReplacement(mr.group(1)) + "&gt;");
	}

	private static String buildFooter(NotificationEvent event) {
		StringBuilder footer = new StringBuilder("Anti-DoS Collector • ");
		footer.append(event.type().name());
		if (event.serverId() != null && !event.serverId().isBlank()) {
			footer.append(" • ").append(escapeSlackText(event.serverId()));
		}
		footer.append(" • ").append(TS_FMT.format(event.timestamp()));
		return footer.toString();
	}

	private static String emojiFor(NotificationEventType type, String severity) {
		return switch (type) {
			case AUTO_BLOCK -> "🛡️";
			case AUTO_DRY_RUN -> "🧪";
			case CIRCUIT_BREAKER -> "⚠️";
			case EMERGENCY_FLUSH -> "🚨";
			case SERVER_DOWN -> "🔴";
			case SERVER_RECOVERED -> "🟢";
			case TRAFFIC_SURGE -> "📈";
			case DAILY_REPORT_READY -> "📊";
			case HEARTBEAT -> "💓";
			case TEST -> "✅";
		};
	}

	private static String colorFor(String severity) {
		if (severity == null) {
			return "#3b82f6";
		}
		return switch (severity.toUpperCase()) {
			case "CRITICAL" -> "#dc2626";
			case "WARN", "WARNING" -> "#f59e0b";
			case "OK", "RESOLVED" -> "#16a34a";
			default -> "#3b82f6";
		};
	}
}
