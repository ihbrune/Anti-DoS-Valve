package org.henbru.antidos.collector.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/**
 * Aggregated 1-second ring-buffer telemetry returned by AntiDoSValve in {@code systemWindow}.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record SystemWindowDto(
		Long windowStart,
		Long windowEnd,
		Long sampleIntervalMs,
		Integer sampleCount,
		Boolean truncated,
		DoubleWindowStat processCpuLoad,
		DoubleWindowStat systemCpuLoad,
		DoubleWindowStat systemLoadAverage,
		DoubleWindowStat heapUsedPercent,
		LongMinMax heapUsedBytes,
		Long heapMaxBytes,
		IntWindowStat tomcatBusyThreads,
		Integer tomcatMaxThreads,
		Long gcCollectionCountDelta,
		Long gcCollectionTimeMsDelta
) {
	@JsonIgnoreProperties(ignoreUnknown = true)
	public record DoubleWindowStat(Double min, Double avg, Double max) {}

	@JsonIgnoreProperties(ignoreUnknown = true)
	public record LongMinMax(Long min, Long max) {}

	@JsonIgnoreProperties(ignoreUnknown = true)
	public record IntWindowStat(Integer min, Double avg, Integer max) {}
}
