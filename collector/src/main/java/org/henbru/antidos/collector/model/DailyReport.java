package org.henbru.antidos.collector.model;

import java.time.Instant;

/**
 * Entity representing a permanent operational daily summary report.
 * Generated automatically before nightly retention cleanups to preserve
 * fleet-wide metrics, normalized peak rates, connectivity logs, and top threats.
 */
public record DailyReport(
		Long id,
		String reportDate, // "YYYY-MM-DD"
		String status,     // "NORMAL", "DEGRADED", "ATTACK_MITIGATED"
		long totalRequests,
		long totalBlocked,
		long totalMarked,
		double peakRequestsPerSec,
		double peakBlockedPerSec,
		double peakMarkedPerSec,
		String peakValveName,
		String peakServerId,
		int serverCount,
		int incidentCount,
		String reportMarkdown,
		Instant createdAt,
		Instant updatedAt
) {

	/**
	 * Backward-compatible constructor defaulting totalMarked and peakMarkedPerSec to 0.
	 */
	public DailyReport(
			Long id,
			String reportDate,
			String status,
			long totalRequests,
			long totalBlocked,
			double peakRequestsPerSec,
			double peakBlockedPerSec,
			String peakValveName,
			String peakServerId,
			int serverCount,
			int incidentCount,
			String reportMarkdown,
			Instant createdAt,
			Instant updatedAt
	) {
		this(id, reportDate, status, totalRequests, totalBlocked, 0L,
				peakRequestsPerSec, peakBlockedPerSec, 0.0,
				peakValveName, peakServerId, serverCount, incidentCount,
				reportMarkdown, createdAt, updatedAt);
	}

	public double markRatePercentage() {
		if (totalRequests <= 0) {
			return 0.0;
		}
		return (totalMarked * 100.0) / totalRequests;
	}

	public String formattedMarkRate() {
		return String.format(java.util.Locale.US, "%.2f%%", markRatePercentage());
	}

	public String formattedPeakMarkedPerSec() {
		return String.format(java.util.Locale.US, "%.1f", peakMarkedPerSec);
	}

	public double blockRatePercentage() {
		if (totalRequests <= 0) {
			return 0.0;
		}
		return (totalBlocked * 100.0) / totalRequests;
	}

	public String formattedBlockRate() {
		return String.format(java.util.Locale.US, "%.2f%%", blockRatePercentage());
	}

	public String formattedPeakRequestsPerSec() {
		return String.format(java.util.Locale.US, "%.1f", peakRequestsPerSec);
	}

	public String formattedPeakBlockedPerSec() {
		return String.format(java.util.Locale.US, "%.1f", peakBlockedPerSec);
	}

	public String statusBadgeClass() {
		if (status == null) {
			return "badge-success";
		}
		return switch (status.toUpperCase()) {
			case "CRITICAL" -> "badge-danger";
			case "DEGRADED", "ATTACK_MITIGATED", "WARNING" -> "badge-warning";
			case "ELEVATED" -> "badge-info";
			default -> "badge-success";
		};
	}

	public String statusIcon() {
		if (status == null) {
			return "🟢";
		}
		return switch (status.toUpperCase()) {
			case "CRITICAL" -> "🔴";
			case "DEGRADED" -> "🟠";
			case "ATTACK_MITIGATED", "WARNING" -> "🟡";
			case "ELEVATED" -> "🔵";
			default -> "🟢";
		};
	}

	public String statusLabel() {
		if (status == null) {
			return "OPERATIONAL";
		}
		return switch (status.toUpperCase()) {
			case "CRITICAL" -> "CRITICAL";
			case "ATTACK_MITIGATED" -> "ATTACK MITIGATED";
			case "DEGRADED" -> "DEGRADED";
			case "ELEVATED" -> "ELEVATED";
			case "WARNING" -> "WARNING";
			default -> "OPERATIONAL";
		};
	}
}
