package org.henbru.antidos.collector.notification;

import java.util.Arrays;
import java.util.Locale;
import java.util.Optional;

/**
 * Supported webhook notification event types across mitigation, availability, traffic, reports, and status heartbeats.
 */
public enum NotificationEventType {

	AUTO_BLOCK("Autonomous Block", "Mitigation", "WARN", "Triggered when autonomous mitigation enforces a dynamic CIDR block."),
	AUTO_DRY_RUN("Dry-Run Simulation", "Mitigation", "INFO", "Triggered when autonomous mitigation would block a subnet in simulation mode."),
	CIRCUIT_BREAKER("Circuit Breaker", "Mitigation", "CRITICAL", "Triggered when autonomous mitigation reaches its maximum active rule limit."),
	EMERGENCY_FLUSH("Emergency Flush", "Mitigation", "CRITICAL", "Triggered when an operator executes a fleet-wide panic flush."),
	SERVER_DOWN("Server Down", "Health", "CRITICAL", "Triggered after a configured number of consecutive failed polls for a server."),
	SERVER_RECOVERED("Server Recovered", "Health", "INFO", "Triggered when a previously reported down server responds normally again."),
	TRAFFIC_SURGE("Traffic Surge", "Traffic", "WARN", "Triggered when a valve slot experiences a significant request surge."),
	DAILY_REPORT_READY("Daily Report Ready", "Reports", "INFO", "Triggered when a new daily operational summary report is generated."),
	HEARTBEAT("Heartbeat / Quick Status", "Status", "INFO", "Periodic concise status summary of selected servers and valves."),
	TEST("Test Notification", "System", "INFO", "Manual connectivity test dispatched via the notification pipeline.");

	private final String displayName;
	private final String category;
	private final String defaultSeverity;
	private final String description;

	NotificationEventType(String displayName, String category, String defaultSeverity, String description) {
		this.displayName = displayName;
		this.category = category;
		this.defaultSeverity = defaultSeverity;
		this.description = description;
	}

	public String getDisplayName() {
		return displayName;
	}

	public String getCategory() {
		return category;
	}

	public String getDefaultSeverity() {
		return defaultSeverity;
	}

	public String getDescription() {
		return description;
	}

	public boolean bypassesQuietHours() {
		return this == SERVER_DOWN || this == EMERGENCY_FLUSH || this == CIRCUIT_BREAKER || this == TEST;
	}

	public static Optional<NotificationEventType> fromString(String raw) {
		if (raw == null || raw.isBlank()) {
			return Optional.empty();
		}
		String normalized = raw.trim().toUpperCase(Locale.ROOT);
		return Arrays.stream(values()).filter(t -> t.name().equals(normalized)).findFirst();
	}
}
