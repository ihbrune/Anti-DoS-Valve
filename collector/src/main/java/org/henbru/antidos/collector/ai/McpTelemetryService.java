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
import org.springframework.stereotype.Service;

/**
 * In-memory telemetry tracker for Collector MCP usage, tool distribution, SQL fallback ratio,
 * protocol versions, and recent forensic SQL executions surfaced on {@code /system}.
 */
@Service
public class McpTelemetryService {

	private static final int MAX_SQL_HISTORY = 25;
	private static final int MAX_SQL_PREVIEW_CHARS = 240;

	public record ToolUsageStat(
			String toolName,
			long calls,
			long errors,
			long timeouts,
			double avgDurationMs,
			long maxDurationMs,
			Instant lastCalledAt
	) {}

	public record SqlExecutionRecord(
			Instant timestamp,
			String actor,
			long durationMs,
			int rowCount,
			boolean truncated,
			String outcome,
			String sqlPreview
	) {}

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
			Map<String, Long> protocolVersionCounts,
			List<ToolUsageStat> toolStats,
			List<SqlExecutionRecord> recentSqlQueries
	) {}

	private static final class MutableToolCounter {
		final LongAdder calls = new LongAdder();
		final LongAdder errors = new LongAdder();
		final LongAdder timeouts = new LongAdder();
		final LongAdder totalDurationMs = new LongAdder();
		final AtomicLong maxDurationMs = new AtomicLong(0L);
		final AtomicReference<Instant> lastCalledAt = new AtomicReference<>();

		void record(long durationMs, boolean error, boolean timeout) {
			calls.increment();
			if (error) {
				errors.increment();
			}
			if (timeout) {
				timeouts.increment();
			}
			long safeDuration = Math.max(0L, durationMs);
			totalDurationMs.add(safeDuration);
			maxDurationMs.accumulateAndGet(safeDuration, Math::max);
			lastCalledAt.set(Instant.now());
		}

		ToolUsageStat toStat(String name) {
			long c = calls.sum();
			double avg = c > 0 ? Math.round((totalDurationMs.sum() * 10.0) / c) / 10.0 : 0.0;
			return new ToolUsageStat(
					name,
					c,
					errors.sum(),
					timeouts.sum(),
					avg,
					maxDurationMs.get(),
					lastCalledAt.get()
			);
		}
	}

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
	private final ConcurrentHashMap<String, LongAdder> protocolVersionCounts = new ConcurrentHashMap<>();
	private final ConcurrentHashMap<String, MutableToolCounter> toolCounters = new ConcurrentHashMap<>();
	private final ConcurrentLinkedDeque<SqlExecutionRecord> recentSqlQueries = new ConcurrentLinkedDeque<>();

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
		toolCounters
				.computeIfAbsent(toolName, k -> new MutableToolCounter())
				.record(durationMs, isError, timedOut);
	}

	public void recordSqlQuery(
			String rawSql,
			String actor,
			long durationMs,
			int rowCount,
			boolean truncated,
			String outcome) {
		String normalized = rawSql == null ? "" : rawSql.replaceAll("\\s+", " ").trim();
		if (normalized.length() > MAX_SQL_PREVIEW_CHARS) {
			normalized = normalized.substring(0, MAX_SQL_PREVIEW_CHARS) + "...";
		}
		SqlExecutionRecord rec = new SqlExecutionRecord(
				Instant.now(),
				(actor == null || actor.isBlank()) ? "loopback" : actor,
				Math.max(0L, durationMs),
				Math.max(0, rowCount),
				truncated,
				outcome != null ? outcome : "OK",
				normalized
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
				Map.copyOf(versions),
				List.copyOf(stats),
				List.copyOf(recentSqlQueries)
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
		protocolVersionCounts.clear();
		toolCounters.clear();
		recentSqlQueries.clear();
	}
}
