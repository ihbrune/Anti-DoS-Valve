package org.henbru.antidos.collector.model;

import java.time.Instant;

/**
 * Aggregated host, JVM, and Tomcat connector resource utilization metrics
 * for a single server over a configured rollup bucket (e.g., 5 minutes).
 * Stores exact counts, sums, min/max envelopes, and cumulative GC deltas
 * so both short-interval single-point polls and future 1-second ring-buffer
 * windows are represented uniformly.
 */
public record ServerResourceRollup(
		Long id,
		Instant bucketStart,
		int bucketMinutes,
		String serverId,
		int sampleCount,
		int cpuSamples,
		Double minProcessCpuPct,
		double sumProcessCpuPct,
		Double maxProcessCpuPct,
		int sysCpuSamples,
		Double minSystemCpuPct,
		double sumSystemCpuPct,
		Double maxSystemCpuPct,
		int loadSamples,
		Double minSystemLoadAvg,
		double sumSystemLoadAvg,
		Double maxSystemLoadAvg,
		int heapSamples,
		Double minHeapUsedPct,
		double sumHeapUsedPct,
		Double maxHeapUsedPct,
		Long minHeapUsedBytes,
		Long maxHeapUsedBytes,
		Long lastHeapMaxBytes,
		int threadSamples,
		Integer minBusyThreads,
		long sumBusyThreads,
		Integer maxBusyThreads,
		Integer lastMaxThreads,
		long gcCountDelta,
		long gcTimeDeltaMs,
		long gcElapsedMs,
		int latencySamples,
		Long minResponseTimeMs,
		long sumResponseTimeMs,
		Long maxResponseTimeMs,
		Instant updatedAt
) {

	public Double avgProcessCpuPct() {
		return cpuSamples > 0 ? round1(sumProcessCpuPct / cpuSamples) : null;
	}

	public Double avgSystemCpuPct() {
		return sysCpuSamples > 0 ? round1(sumSystemCpuPct / sysCpuSamples) : null;
	}

	public Double avgSystemLoadAvg() {
		return loadSamples > 0 ? round2(sumSystemLoadAvg / loadSamples) : null;
	}

	public Double avgHeapUsedPct() {
		return heapSamples > 0 ? round1(sumHeapUsedPct / heapSamples) : null;
	}

	public Double avgBusyThreads() {
		return threadSamples > 0 ? round1((double) sumBusyThreads / threadSamples) : null;
	}

	public Double avgBusyThreadsPct() {
		if (threadSamples <= 0 || lastMaxThreads == null || lastMaxThreads <= 0) {
			return null;
		}
		return round1(((double) sumBusyThreads / threadSamples) * 100.0 / lastMaxThreads);
	}

	public Double maxBusyThreadsPct() {
		if (maxBusyThreads == null || lastMaxThreads == null || lastMaxThreads <= 0) {
			return null;
		}
		return round1(maxBusyThreads * 100.0 / lastMaxThreads);
	}

	public Double gcOverheadPct() {
		if (gcElapsedMs <= 0) {
			return null;
		}
		double pct = ((double) gcTimeDeltaMs / gcElapsedMs) * 100.0;
		return round2(Math.min(100.0, Math.max(0.0, pct)));
	}

	public Double avgResponseTimeMs() {
		return latencySamples > 0 ? round1((double) sumResponseTimeMs / latencySamples) : null;
	}

	private static double round1(double val) {
		return Math.round(val * 10.0) / 10.0;
	}

	private static double round2(double val) {
		return Math.round(val * 100.0) / 100.0;
	}
}
