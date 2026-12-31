package org.henbru.antidos.collector.notification;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * Formats mitigation lifecycle alerts and dispatches them to {@link NotificationDispatcherService}
 * (configured via the {@code /notifications} multi-target rules engine).
 */
@Service
public class AlertNotificationService {

	private NotificationDispatcherService dispatcherService;

	public AlertNotificationService() {
	}

	@Autowired
	public AlertNotificationService(@Autowired(required = false) NotificationDispatcherService dispatcherService) {
		this.dispatcherService = dispatcherService;
	}

	public void setDispatcherService(NotificationDispatcherService dispatcherService) {
		this.dispatcherService = dispatcherService;
	}

	public void sendAutoBlockAlert(long asn, String asOrg, List<String> subnets, String batchId, int ttlMinutes, String reason) {
		if (dispatcherService == null) {
			return;
		}
		String safeOrg = (asOrg != null && !asOrg.isBlank()) ? asOrg.trim() : "Unknown Organization";
		String escapedOrg = SlackPayloadFormatter.escapeSlackText(safeOrg);
		String escapedReason = SlackPayloadFormatter.escapeSlackText(reason);
		String escapedBatch = SlackPayloadFormatter.escapeSlackText(batchId);
		int count = subnets != null ? subnets.size() : 0;
		String sampleSubnets = (subnets != null && !subnets.isEmpty())
				? String.join(", ", subnets.stream().limit(8).map(s -> "`" + SlackPayloadFormatter.escapeSlackText(s) + "`").toList())
				: "`none`";
		if (count > 8) {
			sampleSubnets += " _(+" + (count - 8) + " more)_";
		}

		String text = """
				🚨 *[Anti-DoS Autonomous Defense]* Auto-blocked *%d* subnet(s) for *ASN %d (%s)*
				• *Subnets:* %s
				• *Batch ID:* `%s`
				• *TTL:* %d minutes
				• *Reason:* %s
				""".formatted(count, asn, escapedOrg, sampleSubnets, escapedBatch, ttlMinutes, escapedReason);

		Map<String, Object> details = new LinkedHashMap<>();
		details.put("asn", asn);
		details.put("asnOrg", safeOrg);
		details.put("subnetsCount", count);
		details.put("subnets", subnets);
		details.put("batchId", batchId);
		details.put("ttlMinutes", ttlMinutes);
		details.put("reason", reason);

		dispatcherService.dispatch(new NotificationModels.NotificationEvent(
				NotificationEventType.AUTO_BLOCK,
				"Auto-blocked " + count + " subnet(s) — ASN " + asn + " (" + safeOrg + ")",
				text,
				null,
				"asn:" + asn,
				details
		));
	}

	public void sendDryRunAlert(long asn, String asOrg, List<String> subnets, String batchId, int ttlMinutes, String reason) {
		if (dispatcherService == null) {
			return;
		}
		String safeOrg = (asOrg != null && !asOrg.isBlank()) ? asOrg.trim() : "Unknown Organization";
		String escapedOrg = SlackPayloadFormatter.escapeSlackText(safeOrg);
		String escapedReason = SlackPayloadFormatter.escapeSlackText(reason);
		int count = subnets != null ? subnets.size() : 0;
		String sampleSubnets = (subnets != null && !subnets.isEmpty())
				? String.join(", ", subnets.stream().limit(8).map(s -> "`" + SlackPayloadFormatter.escapeSlackText(s) + "`").toList())
				: "`none`";
		if (count > 8) {
			sampleSubnets += " _(+" + (count - 8) + " more)_";
		}

		String text = """
				🧪 *[Anti-DoS Dry-Run Simulation]* Would block *%d* subnet(s) for *ASN %d (%s)*
				• *Subnets:* %s
				• *Reason:* %s
				• *Note:* No live blocks pushed to Valves (Simulation Mode active).
				""".formatted(count, asn, escapedOrg, sampleSubnets, escapedReason);

		Map<String, Object> details = new LinkedHashMap<>();
		details.put("asn", asn);
		details.put("asnOrg", safeOrg);
		details.put("subnetsCount", count);
		details.put("subnets", subnets);
		details.put("batchId", batchId);
		details.put("ttlMinutes", ttlMinutes);
		details.put("reason", reason);

		dispatcherService.dispatch(new NotificationModels.NotificationEvent(
				NotificationEventType.AUTO_DRY_RUN,
				"Dry-run would block " + count + " subnet(s) — ASN " + asn + " (" + safeOrg + ")",
				text,
				null,
				"asn:" + asn,
				details
		));
	}

	public void sendCircuitBreakerAlert(long currentAutoCount, int maxActiveRules, long asn, int subnetsCount) {
		if (dispatcherService == null) {
			return;
		}
		String text = """
				⚠️ *[Anti-DoS Circuit Breaker]* Autonomous mitigation limit reached (*%d* / *%d* active rules)
				• *Action:* Skipped auto-blocking *ASN %d* (%d candidate subnets)
				• *Status:* Maximum concurrent autonomous rules reached across the fleet. Operator review recommended.
				""".formatted(currentAutoCount, maxActiveRules, asn, subnetsCount);

		Map<String, Object> details = new LinkedHashMap<>();
		details.put("currentAutoCount", currentAutoCount);
		details.put("maxActiveRules", maxActiveRules);
		details.put("skippedAsn", asn);
		details.put("skippedSubnetsCount", subnetsCount);

		dispatcherService.dispatch(new NotificationModels.NotificationEvent(
				NotificationEventType.CIRCUIT_BREAKER,
				"Circuit breaker reached (" + currentAutoCount + "/" + maxActiveRules + " rules)",
				text,
				null,
				"circuit-breaker",
				details
		));
	}

	public void sendEmergencyFlushAlert(int revokedCount, String reason, String actor) {
		if (dispatcherService == null) {
			return;
		}
		String safeActor = actor != null ? actor : "ADMIN";
		String safeReason = reason != null ? reason : "Emergency operator override";
		String text = """
				🚨 *[Anti-DoS Emergency Flush]* Fleet-wide panic flush executed
				• *Revoked Rules:* *%d* active dynamic CIDR blocks cleared
				• *Operator:* `%s`
				• *Reason:* %s
				• *Status:* All dynamic blocks immediately removed from all Tomcat Valves across the fleet.
				""".formatted(revokedCount, SlackPayloadFormatter.escapeSlackText(safeActor), SlackPayloadFormatter.escapeSlackText(safeReason));

		Map<String, Object> details = new LinkedHashMap<>();
		details.put("revokedCount", revokedCount);
		details.put("actor", safeActor);
		details.put("reason", safeReason);

		dispatcherService.dispatch(new NotificationModels.NotificationEvent(
				NotificationEventType.EMERGENCY_FLUSH,
				"Fleet emergency flush executed (" + revokedCount + " rule(s) cleared)",
				text,
				null,
				"emergency-flush",
				details
		));
	}

	public static String maskUrl(String url) {
		if (url == null || url.isBlank()) {
			return "-";
		}
		try {
			URI uri = URI.create(url.trim());
			String host = uri.getHost() != null ? uri.getHost() : "webhook";
			String path = uri.getPath() != null ? uri.getPath() : "";
			if (path.length() > 14) {
				path = path.substring(0, 10) + "...";
			}
			return uri.getScheme() + "://" + host + path;
		} catch (Exception e) {
			return url.length() > 15 ? url.substring(0, 15) + "..." : url;
		}
	}
}
