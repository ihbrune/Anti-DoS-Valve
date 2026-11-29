package org.henbru.antidos.collector.ai;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.atomic.LongAdder;
import org.henbru.antidos.collector.config.CollectorProperties;
import org.henbru.antidos.collector.system.SystemStatusService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * In-memory telemetry tracker and {@code MCP_AUDIT} logger for Collector MCP usage,
 * client identities, tool distribution, response sizes, truncation frequency,
 * unified RPC activity history, and recent forensic SQL executions surfaced on {@code /system}.
 */
@Service
public class McpTelemetryService {

	private static final Logger auditLog = LoggerFactory.getLogger("MCP_AUDIT");

	private static final int MAX_SQL_HISTORY = 25;
	private static final int MAX_SQL_PREVIEW_CHARS = 240;
	private static final int MAX_ACTIVITY_HISTORY = 50;
	private static final int MAX_TRACKED_CLIENTS = 32;
	private static final int MAX_ARGS_PREVIEW_CHARS = 180;
	private static final int MAX_DETAIL_CHARS = 240;

	public record ToolUsageStat(
			String toolName,
			long calls,
			long errors,
			long timeouts,
			long truncatedCalls,
			double avgDurationMs,
			long maxDurationMs,
			long avgResponseBytes,
			long maxResponseBytes,
			Instant lastCalledAt
	) {
		public String formattedAvgBytes() {
			return SystemStatusService.formatBytes(avgResponseBytes);
		}

		public String formattedMaxBytes() {
			return SystemStatusService.formatBytes(maxResponseBytes);
		}
	}

	public record SqlExecutionRecord(
			Instant timestamp,
			String actor,
			long durationMs,
			int rowCount,
			boolean truncated,
			String outcome,
			String sqlPreview
	) {}

	public record ClientSummary(
			String clientName,
			String actor,
			String protocolVersion,
			long calls,
			Instant lastSeenAt
	) {}

	public record McpActivityRecord(
			Instant timestamp,
			String actor,
			String clientName,
			String method,
			String targetName,
			String argsPreview,
			long durationMs,
			long responseBytes,
			boolean truncated,
			String outcome,
			String detailMessage
	) {
		public String formattedResponseBytes() {
			return responseBytes > 0 ? SystemStatusService.formatBytes(responseBytes) : "-";
		}
	}

	public record McpTelemetrySnapshot(
			long totalRpcRequests,
			long discoverCalls,
			long initializeCalls,
			long resourceReads,
			long promptGets,
			long totalToolCalls,
			long curatedToolCalls,
			long sqlToolCalls,
			double sqlFallbackPercent,
			boolean highSqlFallbackWarning,
			long rejectedOrErrorCalls,
			long timedOutCalls,
			long busyRejections,
			long truncatedToolCalls,
			Map<String, Long> protocolVersionCounts,
			List<ToolUsageStat> toolStats,
			List<SqlExecutionRecord> recentSqlQueries,
			List<ClientSummary> activeClients,
			List<McpActivityRecord> recentActivities
	) {}

	private static final class MutableToolCounter {
		final LongAdder calls = new LongAdder();
		final LongAdder errors = new LongAdder();
		final LongAdder timeouts = new LongAdder();
		final LongAdder truncated = new LongAdder();
		final LongAdder totalDurationMs = new LongAdder();
		final AtomicLong maxDurationMs = new AtomicLong(0L);
		final LongAdder totalResponseBytes = new LongAdder();
		final AtomicLong maxResponseBytes = new AtomicLong(0L);
		final AtomicReference<Instant> lastCalledAt = new AtomicReference<>();

		void record(long durationMs, long responseBytes, boolean isTruncated, boolean error, boolean timeout) {
			calls.increment();
			if (error) {
				errors.increment();
			}
			if (timeout) {
				timeouts.increment();
			}
			if (isTruncated) {
				truncated.increment();
			}
			long safeDuration = Math.max(0L, durationMs);
			totalDurationMs.add(safeDuration);
			maxDurationMs.accumulateAndGet(safeDuration, Math::max);
			long safeBytes = Math.max(0L, responseBytes);
			totalResponseBytes.add(safeBytes);
			maxResponseBytes.accumulateAndGet(safeBytes, Math::max);
			lastCalledAt.set(Instant.now());
		}

		ToolUsageStat toStat(String name) {
			long c = calls.sum();
			double avgMs = c > 0 ? Math.round((totalDurationMs.sum() * 10.0) / c) / 10.0 : 0.0;
			long avgBytes = c > 0 ? totalResponseBytes.sum() / c : 0L;
			return new ToolUsageStat(
					name,
					c,
					errors.sum(),
					timeouts.sum(),
					truncated.sum(),
					avgMs,
					maxDurationMs.get(),
					avgBytes,
					maxResponseBytes.get(),
					lastCalledAt.get()
			);
		}
	}

	private static final class MutableClientCounter {
		final String clientName;
		final String actor;
		final AtomicReference<String> protocolVersion = new AtomicReference<>();
		final LongAdder calls = new LongAdder();
		final AtomicReference<Instant> lastSeenAt = new AtomicReference<>(Instant.now());

		MutableClientCounter(String clientName, String actor) {
			this.clientName = clientName;
			this.actor = actor;
		}

		void touch(String protocolVer) {
			calls.increment();
			if (protocolVer != null && !protocolVer.isBlank()) {
				protocolVersion.set(protocolVer);
			}
			lastSeenAt.set(Instant.now());
		}

		ClientSummary toSummary() {
			return new ClientSummary(
					clientName,
					actor,
					protocolVersion.get(),
					calls.sum(),
					lastSeenAt.get()
			);
		}
	}

	private final CollectorProperties properties;
	private final LongAdder totalRpcRequests = new LongAdder();
	private final LongAdder discoverCalls = new LongAdder();
	private final LongAdder initializeCalls = new LongAdder();
	private final LongAdder resourceReads = new LongAdder();
	private final LongAdder promptGets = new LongAdder();
	private final LongAdder totalToolCalls = new LongAdder();
	private final LongAdder curatedToolCalls = new LongAdder();
	private final LongAdder sqlToolCalls = new LongAdder();
	private final LongAdder rejectedOrErrorCalls = new LongAdder();
	private final LongAdder timedOutCalls = new LongAdder();
	private final LongAdder busyRejections = new LongAdder();
	private final LongAdder truncatedToolCalls = new LongAdder();
	private final ConcurrentHashMap<String, LongAdder> protocolVersionCounts = new ConcurrentHashMap<>();
	private final ConcurrentHashMap<String, MutableToolCounter> toolCounters = new ConcurrentHashMap<>();
	private final ConcurrentHashMap<String, MutableClientCounter> clientSummaries = new ConcurrentHashMap<>();
	private final ConcurrentLinkedDeque<SqlExecutionRecord> recentSqlQueries = new ConcurrentLinkedDeque<>();
	private final ConcurrentLinkedDeque<McpActivityRecord> recentActivities = new ConcurrentLinkedDeque<>();

	public McpTelemetryService() {
		this(null);
	}

	@Autowired
	public McpTelemetryService(@Autowired(required = false) CollectorProperties properties) {
		this.properties = properties;
	}

	public void recordRpcRequest(String method, String protocolVersion) {
		totalRpcRequests.increment();
		if (protocolVersion != null && !protocolVersion.isBlank()) {
			protocolVersionCounts
					.computeIfAbsent(protocolVersion.trim(), k -> new LongAdder())
					.increment();
		}
		if (method == null) {
			return;
		}
		switch (method) {
			case "server/discover" -> discoverCalls.increment();
			case "initialize" -> initializeCalls.increment();
			case "resources/read" -> resourceReads.increment();
			case "prompts/get" -> promptGets.increment();
			default -> {
			}
		}
	}

	public void recordBusyRejection() {
		busyRejections.increment();
		rejectedOrErrorCalls.increment();
	}

	public void recordToolExecution(String toolName, long durationMs, boolean isError, boolean timedOut) {
		recordToolExecution(toolName, durationMs, 0L, false, isError, timedOut);
	}

	public void recordToolExecution(
			String toolName,
			long durationMs,
			long responseBytes,
			boolean truncated,
			boolean isError,
			boolean timedOut) {
		if (toolName == null || toolName.isBlank()) {
			return;
		}
		totalToolCalls.increment();
		if ("execute_forensic_sql".equals(toolName)) {
			sqlToolCalls.increment();
		} else {
			curatedToolCalls.increment();
		}
		if (isError) {
			rejectedOrErrorCalls.increment();
		}
		if (timedOut) {
			timedOutCalls.increment();
		}
		if (truncated) {
			truncatedToolCalls.increment();
		}
		toolCounters
				.computeIfAbsent(toolName, k -> new MutableToolCounter())
				.record(durationMs, responseBytes, truncated, isError, timedOut);
	}

	public void recordClientSeen(String clientName, String actor, String protocolVersion) {
		String safeClient = sanitizeWithFallback(clientName, 80, "unknown-client");
		String safeActor = sanitizeWithFallback(actor, 80, "loopback");
		String safeProto = sanitizeSingleLine(protocolVersion, 32);
		if (safeProto != null && safeProto.isEmpty()) {
			safeProto = null;
		}
		String key = safeClient + "|" + safeActor;
		MutableClientCounter existing = clientSummaries.get(key);
		if (existing == null && clientSummaries.size() >= MAX_TRACKED_CLIENTS) {
			evictOldestClient();
		}
		clientSummaries
				.computeIfAbsent(key, k -> new MutableClientCounter(safeClient, safeActor))
				.touch(safeProto);
	}

	public void recordTransportRejection(
			String actor,
			String clientName,
			String method,
			String targetName,
			String outcome,
			String detailMessage) {
		rejectedOrErrorCalls.increment();
		recordActivity(
				actor,
				clientName,
				method,
				targetName,
				null,
				0L,
				0L,
				false,
				outcome != null ? outcome : "REJECTED",
				detailMessage
		);
	}

	public void recordActivity(
			String actor,
			String clientName,
			String method,
			String targetName,
			String argsPreview,
			long durationMs,
			long responseBytes,
			boolean truncated,
			String outcome,
			String detailMessage) {
		String safeActor = sanitizeWithFallback(actor, 80, "loopback");
		String safeClient = sanitizeWithFallback(clientName, 80, "unknown-client");
		String safeMethod = sanitizeWithFallback(method, 64, "unknown");
		String safeTarget = sanitizeWithFallback(targetName, 160, "-");
		String safeArgs = sanitizeSingleLine(argsPreview, MAX_ARGS_PREVIEW_CHARS);
		String safeOutcome = sanitizeWithFallback(outcome, 32, "OK");
		String safeDetail = sanitizeSingleLine(detailMessage, MAX_DETAIL_CHARS);
		if (safeDetail != null && safeDetail.isEmpty()) {
			safeDetail = null;
		}
		long safeDuration = Math.max(0L, durationMs);
		long safeBytes = Math.max(0L, responseBytes);

		McpActivityRecord rec = new McpActivityRecord(
				Instant.now(),
				safeActor,
				safeClient,
				safeMethod,
				safeTarget,
				safeArgs != null ? safeArgs : "",
				safeDuration,
				safeBytes,
				truncated,
				safeOutcome,
				safeDetail
		);
		recentActivities.addFirst(rec);
		while (recentActivities.size() > MAX_ACTIVITY_HISTORY) {
			recentActivities.pollLast();
		}

		recordClientSeen(safeClient, safeActor, null);

		if (isAuditLogEnabled()) {
			if ("OK".equals(safeOutcome)) {
				auditLog.info("MCP [OK] actor={} client=\"{}\" method={} target={} duration={}ms bytes={} truncated={} args={}",
						safeActor, safeClient, safeMethod, safeTarget, safeDuration, safeBytes, truncated,
						safeArgs != null && !safeArgs.isEmpty() ? safeArgs : "{}");
			} else {
				auditLog.warn("MCP [{}] actor={} client=\"{}\" method={} target={} duration={}ms detail=\"{}\" args={}",
						safeOutcome, safeActor, safeClient, safeMethod, safeTarget, safeDuration,
						safeDetail != null ? safeDetail : "-",
						safeArgs != null && !safeArgs.isEmpty() ? safeArgs : "{}");
			}
		}
	}

	public void recordSqlQuery(
			String rawSql,
			String actor,
			long durationMs,
			int rowCount,
			boolean truncated,
			String outcome) {
		String normalized = sanitizeSingleLine(rawSql, MAX_SQL_PREVIEW_CHARS);
		String safeActor = sanitizeWithFallback(actor, 80, "loopback");
		SqlExecutionRecord rec = new SqlExecutionRecord(
				Instant.now(),
				safeActor,
				Math.max(0L, durationMs),
				Math.max(0, rowCount),
				truncated,
				outcome != null ? outcome : "OK",
				normalized != null ? normalized : ""
		);
		recentSqlQueries.addFirst(rec);
		while (recentSqlQueries.size() > MAX_SQL_HISTORY) {
			recentSqlQueries.pollLast();
		}
	}

	public McpTelemetrySnapshot snapshot() {
		long totalTools = totalToolCalls.sum();
		long curated = curatedToolCalls.sum();
		long sql = sqlToolCalls.sum();
		double sqlPct = totalTools > 0 ? Math.round((sql * 1000.0) / totalTools) / 10.0 : 0.0;
		boolean highFallback = totalTools >= 5 && sqlPct >= 35.0;

		Map<String, Long> versions = new LinkedHashMap<>();
		protocolVersionCounts.entrySet().stream()
				.sorted(Map.Entry.<String, LongAdder>comparingByKey().reversed())
				.forEach(e -> versions.put(e.getKey(), e.getValue().sum()));

		List<ToolUsageStat> stats = new ArrayList<>();
		for (Map.Entry<String, MutableToolCounter> e : toolCounters.entrySet()) {
			stats.add(e.getValue().toStat(e.getKey()));
		}
		stats.sort(Comparator.comparingLong(ToolUsageStat::calls).reversed()
				.thenComparing(ToolUsageStat::toolName));

		List<ClientSummary> clients = new ArrayList<>();
		for (MutableClientCounter c : clientSummaries.values()) {
			clients.add(c.toSummary());
		}
		clients.sort(Comparator.comparing(ClientSummary::lastSeenAt, Comparator.nullsLast(Comparator.reverseOrder()))
				.thenComparing(ClientSummary::clientName));

		return new McpTelemetrySnapshot(
				totalRpcRequests.sum(),
				discoverCalls.sum(),
				initializeCalls.sum(),
				resourceReads.sum(),
				promptGets.sum(),
				totalTools,
				curated,
				sql,
				sqlPct,
				highFallback,
				rejectedOrErrorCalls.sum(),
				timedOutCalls.sum(),
				busyRejections.sum(),
				truncatedToolCalls.sum(),
				Map.copyOf(versions),
				List.copyOf(stats),
				List.copyOf(recentSqlQueries),
				List.copyOf(clients),
				List.copyOf(recentActivities)
		);
	}

	public void reset() {
		totalRpcRequests.reset();
		discoverCalls.reset();
		initializeCalls.reset();
		resourceReads.reset();
		promptGets.reset();
		totalToolCalls.reset();
		curatedToolCalls.reset();
		sqlToolCalls.reset();
		rejectedOrErrorCalls.reset();
		timedOutCalls.reset();
		busyRejections.reset();
		truncatedToolCalls.reset();
		protocolVersionCounts.clear();
		toolCounters.clear();
		clientSummaries.clear();
		recentSqlQueries.clear();
		recentActivities.clear();
	}

	/**
	 * Strips control characters, collapses whitespace, and caps string length for safe UI display
	 * and single-line {@code MCP_AUDIT} log output.
	 */
	public static String sanitizeSingleLine(String raw, int maxChars) {
		if (raw == null) {
			return null;
		}
		StringBuilder sb = new StringBuilder(Math.min(raw.length(), maxChars + 8));
		boolean lastWasSpace = true;
		for (int i = 0; i < raw.length(); i++) {
			char c = raw.charAt(i);
			boolean isControlOrSpace = (c < 0x20 || c == 0x7f || Character.isWhitespace(c));
			if (isControlOrSpace) {
				if (!lastWasSpace) {
					sb.append(' ');
					lastWasSpace = true;
				}
			} else {
				sb.append(c);
				lastWasSpace = false;
			}
		}
		String cleaned = sb.toString().trim();
		if (maxChars > 0 && cleaned.length() > maxChars) {
			return cleaned.substring(0, maxChars) + "...";
		}
		return cleaned;
	}

	private static String sanitizeWithFallback(String raw, int maxChars, String fallback) {
		String cleaned = sanitizeSingleLine(raw, maxChars);
		return (cleaned == null || cleaned.isEmpty()) ? fallback : cleaned;
	}

	private boolean isAuditLogEnabled() {
		return properties == null || properties.getMcp().isAuditLogEnabled();
	}

	private void evictOldestClient() {
		String oldestKey = null;
		Instant oldestTs = null;
		for (Map.Entry<String, MutableClientCounter> e : clientSummaries.entrySet()) {
			Instant ts = e.getValue().lastSeenAt.get();
			if (oldestTs == null || (ts != null && ts.isBefore(oldestTs))) {
				oldestTs = ts;
				oldestKey = e.getKey();
			}
		}
		if (oldestKey != null) {
			clientSummaries.remove(oldestKey);
		}
	}
}
