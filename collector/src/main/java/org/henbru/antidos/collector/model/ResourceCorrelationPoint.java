package org.henbru.antidos.collector.model;

import java.time.Instant;

/**
 * Single aligned time bucket combining incoming traffic counters with
 * JVM/Tomcat resource utilization metrics for load correlation analysis.
 */
public record ResourceCorrelationPoint(
		Instant bucketStart,
		long totalRequests,
		long allowedRequests,
		long blockedRequests,
		long markedRequests,
		int sampleCount,
		Double avgProcessCpuPct,
		Double maxProcessCpuPct,
		Double avgSystemCpuPct,
		Double maxSystemLoadAvg,
		Double minHeapUsedPct,
		Double avgHeapUsedPct,
		Double maxHeapUsedPct,
		Long minHeapUsedMb,
		Long maxHeapUsedMb,
		Long heapMaxMb,
		Double avgBusyThreads,
		Integer maxBusyThreads,
		Integer maxThreads,
		Double avgBusyThreadsPct,
		Double maxBusyThreadsPct,
		Double gcOverheadPct,
		long gcTimeDeltaMs,
		long gcCountDelta,
		Double avgResponseTimeMs,
		Long maxResponseTimeMs
) {
}
