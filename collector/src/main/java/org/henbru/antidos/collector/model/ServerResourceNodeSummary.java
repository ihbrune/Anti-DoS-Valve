package org.henbru.antidos.collector.model;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.time.Instant;

/**
 * Aggregated resource peak and average telemetry for a single monitored server across an analysis window.
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ServerResourceNodeSummary(
		String serverId,
		long sampleCount,
		Double avgProcessCpuPct,
		Double maxProcessCpuPct,
		Double minHeapFloorPct,
		Double maxHeapUsedPct,
		Integer maxBusyThreads,
		Integer maxThreads,
		Double maxBusyThreadsPct,
		Double peakGcOverheadPct,
		Long maxResponseTimeMs,
		Double maxSystemLoadAvg,
		Instant peakBucketStart
) {
}
