package org.henbru.antidos.collector.model;

import java.time.Instant;
import java.util.List;

/**
 * Composite analytical payload correlating traffic volume (allowed, blocked, marked)
 * with server resource telemetry (CPU, post-GC heap floor/peak, Tomcat busy threads,
 * exact GC overhead, and poll response latency).
 */
public record ServerResourceCorrelationDto(
		Instant windowFrom,
		Instant windowTo,
		int hours,
		int bucketMinutes,
		List<ResourceCorrelationPoint> points,
		long totalSamples,
		long totalRequests,
		long totalBlocked,
		long totalMarked,
		Double avgProcessCpuPct,
		Double peakProcessCpuPct,
		Double minHeapFloorPct,
		Double avgHeapUsedPct,
		Double maxHeapPeakPct,
		Double heapFloorDriftPct,
		Double avgBusyThreadsPct,
		Double peakBusyThreadsPct,
		Integer peakBusyThreads,
		Integer maxThreads,
		long totalGcTimeMs,
		long totalGcCount,
		Double avgGcOverheadPct,
		Double peakGcOverheadPct,
		Double avgResponseTimeMs,
		Long peakResponseTimeMs,
		boolean hasResourceTelemetry,
		boolean hasTrafficTelemetry
) {
}
