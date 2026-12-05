package org.henbru.antidos.collector.aggregation;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import org.henbru.antidos.collector.config.CollectorProperties;
import org.henbru.antidos.collector.model.ResourceCorrelationPoint;
import org.henbru.antidos.collector.model.ServerResourceCorrelationDto;
import org.henbru.antidos.collector.model.ServerResourceNodeSummary;
import org.henbru.antidos.collector.model.ServerResourceRollup;
import org.henbru.antidos.collector.model.SystemMetricsDto;
import org.henbru.antidos.collector.model.SystemWindowDto;
import org.henbru.antidos.collector.storage.ServerResourceRollupRepository;
import org.henbru.antidos.collector.storage.SubnetRollupRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Aggregates host/JVM resource telemetry into time-bucketed rollups, computes exact
 * cumulative GC pause deltas between polls, and correlates server resource curves
 * with incoming/blocked/marked traffic windows.
 */
@Service
public class ServerResourceService {

	private static final long MAX_GC_DELTA_GAP_MS = 600_000L; // 10 minutes
	private static final long BYTES_PER_MB = 1024L * 1024L;

	private record GcBaseline(Instant pollTime, Long gcCount, Long gcTimeMs) {}

	private static final class ServerBucketAcc {
		int sampleCount;
		int cpuSamples;
		Double minCpu;
		double sumCpu;
		Double maxCpu;
		int sysCpuSamples;
		Double minSysCpu;
		double sumSysCpu;
		Double maxSysCpu;
		int loadSamples;
		Double minLoad;
		double sumLoad;
		Double maxLoad;
		int heapSamples;
		Double minHeapPct;
		double sumHeapPct;
		Double maxHeapPct;
		Long minHeapBytes;
		Long maxHeapBytes;
		Long lastHeapMaxBytes;
		int threadSamples;
		Integer minThreads;
		long sumThreads;
		Integer maxThreads;
		Integer lastMaxThreads;
		long gcCountDelta;
		long gcTimeDeltaMs;
		long gcElapsedMs;
		int latencySamples;
		Long minLatencyMs;
		long sumLatencyMs;
		Long maxLatencyMs;

		void add(ServerResourceRollup r) {
			sampleCount += r.sampleCount();
			if (r.cpuSamples() > 0) {
				cpuSamples += r.cpuSamples();
				sumCpu += r.sumProcessCpuPct();
				minCpu = minDouble(minCpu, r.minProcessCpuPct());
				maxCpu = maxDouble(maxCpu, r.maxProcessCpuPct());
			}
			if (r.sysCpuSamples() > 0) {
				sysCpuSamples += r.sysCpuSamples();
				sumSysCpu += r.sumSystemCpuPct();
				minSysCpu = minDouble(minSysCpu, r.minSystemCpuPct());
				maxSysCpu = maxDouble(maxSysCpu, r.maxSystemCpuPct());
			}
			if (r.loadSamples() > 0) {
				loadSamples += r.loadSamples();
				sumLoad += r.sumSystemLoadAvg();
				minLoad = minDouble(minLoad, r.minSystemLoadAvg());
				maxLoad = maxDouble(maxLoad, r.maxSystemLoadAvg());
			}
			if (r.heapSamples() > 0) {
				heapSamples += r.heapSamples();
				sumHeapPct += r.sumHeapUsedPct();
				minHeapPct = minDouble(minHeapPct, r.minHeapUsedPct());
				maxHeapPct = maxDouble(maxHeapPct, r.maxHeapUsedPct());
				minHeapBytes = minLong(minHeapBytes, r.minHeapUsedBytes());
				maxHeapBytes = maxLong(maxHeapBytes, r.maxHeapUsedBytes());
			}
			if (r.lastHeapMaxBytes() != null && r.lastHeapMaxBytes() > 0) {
				lastHeapMaxBytes = r.lastHeapMaxBytes();
			}
			if (r.threadSamples() > 0) {
				threadSamples += r.threadSamples();
				sumThreads += r.sumBusyThreads();
				minThreads = minInt(minThreads, r.minBusyThreads());
				maxThreads = maxInt(maxThreads, r.maxBusyThreads());
			}
			if (r.lastMaxThreads() != null && r.lastMaxThreads() > 0) {
				lastMaxThreads = r.lastMaxThreads();
			}
			gcCountDelta += r.gcCountDelta();
			gcTimeDeltaMs += r.gcTimeDeltaMs();
			gcElapsedMs += r.gcElapsedMs();
			if (r.latencySamples() > 0) {
				latencySamples += r.latencySamples();
				sumLatencyMs += r.sumResponseTimeMs();
				minLatencyMs = minLong(minLatencyMs, r.minResponseTimeMs());
				maxLatencyMs = maxLong(maxLatencyMs, r.maxResponseTimeMs());
			}
		}
	}

	private static final class PerServerWindowAcc {
		final String serverId;
		long sampleCount;
		double cpuSum;
		int cpuSamples;
		Double maxCpu;
		Double minHeapPct;
		Double maxHeapPct;
		Integer maxBusyThreads;
		Integer maxThreads;
		Double maxBusyThreadsPct;
		Double peakGcOverheadPct;
		Long maxResponseTimeMs;
		Double maxSystemLoadAvg;
		Instant peakBucketStart;
		double highestStressScore = -1.0;

		PerServerWindowAcc(String serverId) {
			this.serverId = serverId;
		}

		void accumulate(Instant bucket, ServerBucketAcc acc, double bucketStressScore) {
			sampleCount += acc.sampleCount;
			if (acc.cpuSamples > 0) {
				cpuSum += acc.sumCpu;
				cpuSamples += acc.cpuSamples;
				maxCpu = maxDouble(maxCpu, acc.maxCpu);
			}
			if (acc.loadSamples > 0) {
				maxSystemLoadAvg = maxDouble(maxSystemLoadAvg, acc.maxLoad);
			}
			if (acc.heapSamples > 0) {
				minHeapPct = minDouble(minHeapPct, acc.minHeapPct);
				maxHeapPct = maxDouble(maxHeapPct, acc.maxHeapPct);
			}
			if (acc.threadSamples > 0) {
				maxBusyThreads = maxInt(maxBusyThreads, acc.maxThreads);
				if (acc.lastMaxThreads != null && acc.lastMaxThreads > 0) {
					maxThreads = maxInt(maxThreads, acc.lastMaxThreads);
					if (acc.maxThreads != null) {
						double pct = round1(acc.maxThreads * 100.0 / acc.lastMaxThreads);
						maxBusyThreadsPct = maxDouble(maxBusyThreadsPct, pct);
					}
				}
			}
			if (acc.gcElapsedMs > 0) {
				double gcPct = round2(Math.min(100.0, Math.max(0.0, ((double) acc.gcTimeDeltaMs / acc.gcElapsedMs) * 100.0)));
				peakGcOverheadPct = maxDouble(peakGcOverheadPct, gcPct);
			}
			if (acc.latencySamples > 0) {
				maxResponseTimeMs = maxLong(maxResponseTimeMs, acc.maxLatencyMs);
			}
			if (bucketStressScore > highestStressScore) {
				highestStressScore = bucketStressScore;
				peakBucketStart = bucket;
			}
		}

		double overallStressScore() {
			double threads = maxBusyThreadsPct != null ? maxBusyThreadsPct * 2.0 : 0.0;
			double gc = peakGcOverheadPct != null ? peakGcOverheadPct * 3.0 : 0.0;
			double cpu = maxCpu != null ? maxCpu * 0.5 : 0.0;
			double lat = maxResponseTimeMs != null ? Math.min(100.0, maxResponseTimeMs / 100.0) : 0.0;
			return threads + gc + cpu + lat;
		}

		ServerResourceNodeSummary toSummary() {
			Double avgCpu = cpuSamples > 0 ? round1(cpuSum / cpuSamples) : null;
			return new ServerResourceNodeSummary(
					serverId,
					sampleCount,
					avgCpu,
					maxCpu,
					minHeapPct,
					maxHeapPct,
					maxBusyThreads,
					maxThreads,
					maxBusyThreadsPct,
					peakGcOverheadPct,
					maxResponseTimeMs,
					maxSystemLoadAvg,
					peakBucketStart
			);
		}
	}

	private static double computeServerBucketStressScore(ServerBucketAcc acc) {
		double threads = 0.0;
		if (acc.threadSamples > 0 && acc.maxThreads != null && acc.lastMaxThreads != null && acc.lastMaxThreads > 0) {
			threads = (acc.maxThreads * 100.0 / acc.lastMaxThreads) * 2.0;
		}
		double gc = acc.gcElapsedMs > 0
				? Math.min(100.0, Math.max(0.0, ((double) acc.gcTimeDeltaMs / acc.gcElapsedMs) * 100.0)) * 3.0
				: 0.0;
		double cpu = acc.maxCpu != null ? acc.maxCpu * 0.5 : 0.0;
		double latency = acc.maxLatencyMs != null ? Math.min(100.0, acc.maxLatencyMs / 100.0) : 0.0;
		return threads + gc + cpu + latency;
	}

	private static final class TrafficBucketAcc {
		long totalRequests;
		long slotBlockedCounters;
		long slotMarkedCounters;
		long eventBlockedRequests;
		long eventMarkedRequests;
	}

	private final ServerResourceRollupRepository repository;
	private final JdbcTemplate jdbcTemplate;
	private final CollectorProperties properties;
	private final SubnetRollupRepository subnetRollupRepository;
	private final ConcurrentHashMap<String, GcBaseline> gcBaselines = new ConcurrentHashMap<>();

	@Autowired
	public ServerResourceService(
			ServerResourceRollupRepository repository,
			JdbcTemplate jdbcTemplate,
			CollectorProperties properties,
			@Autowired(required = false) SubnetRollupRepository subnetRollupRepository
	) {
		this.repository = repository;
		this.jdbcTemplate = jdbcTemplate;
		this.properties = properties;
		this.subnetRollupRepository = subnetRollupRepository;
	}

	/**
	 * Records a single endpoint poll observation into the configured time bucket,
	 * converting CPU ratios to percentages and computing exact cumulative GC deltas.
	 */
	public void recordEndpointPoll(String serverId, Instant pollTime, long responseTimeMs, SystemMetricsDto sys) {
		recordEndpointPoll(serverId, pollTime, responseTimeMs, sys, null);
	}

	/**
	 * Records an endpoint poll observation, preferring the 1-second ring-buffer
	 * {@link SystemWindowDto} summary when available and falling back to single-point
	 * {@link SystemMetricsDto} otherwise.
	 */
	public void recordEndpointPoll(String serverId, Instant pollTime, long responseTimeMs,
			SystemMetricsDto sys, SystemWindowDto window) {
		if (serverId == null || serverId.isBlank() || pollTime == null) {
			return;
		}
		int bucketMinutes = properties != null ? Math.max(1, properties.getResourceRollupWindowMinutes()) : 5;
		if (window != null && window.sampleCount() != null && window.sampleCount() > 0) {
			recordWindowPoll(serverId, pollTime, responseTimeMs, sys, window, bucketMinutes);
			return;
		}
		Instant bucketStart = alignToBucket(pollTime, bucketMinutes);

		Double procCpuPct = null;
		int cpuSamples = 0;
		double sumCpu = 0.0;
		if (sys != null && sys.processCpuLoad() != null && !sys.processCpuLoad().isNaN() && sys.processCpuLoad() >= 0.0) {
			procCpuPct = clampPct(sys.processCpuLoad() * 100.0);
			cpuSamples = 1;
			sumCpu = procCpuPct;
		}

		Double sysCpuPct = null;
		int sysCpuSamples = 0;
		double sumSysCpu = 0.0;
		if (sys != null && sys.systemCpuLoad() != null && !sys.systemCpuLoad().isNaN() && sys.systemCpuLoad() >= 0.0) {
			sysCpuPct = clampPct(sys.systemCpuLoad() * 100.0);
			sysCpuSamples = 1;
			sumSysCpu = sysCpuPct;
		}

		Double loadAvg = null;
		int loadSamples = 0;
		double sumLoad = 0.0;
		if (sys != null && sys.systemLoadAverage() != null && !sys.systemLoadAverage().isNaN() && sys.systemLoadAverage() >= 0.0) {
			loadAvg = round2(sys.systemLoadAverage());
			loadSamples = 1;
			sumLoad = loadAvg;
		}

		Double heapPct = null;
		Long heapUsed = null;
		Long heapMax = null;
		int heapSamples = 0;
		double sumHeap = 0.0;
		if (sys != null && sys.heapUsedPercent() != null && !sys.heapUsedPercent().isNaN() && sys.heapUsedPercent() >= 0.0) {
			heapPct = clampPct(sys.heapUsedPercent());
			heapSamples = 1;
			sumHeap = heapPct;
		}
		if (sys != null && sys.heapUsedBytes() != null && sys.heapUsedBytes() >= 0) {
			heapUsed = sys.heapUsedBytes();
		}
		if (sys != null && sys.heapMaxBytes() != null && sys.heapMaxBytes() > 0) {
			heapMax = sys.heapMaxBytes();
		}

		Integer busyThreads = null;
		Integer maxThreads = null;
		int threadSamples = 0;
		long sumThreads = 0L;
		if (sys != null && sys.tomcatBusyThreads() != null && sys.tomcatBusyThreads() >= 0) {
			busyThreads = sys.tomcatBusyThreads();
			threadSamples = 1;
			sumThreads = busyThreads;
		}
		if (sys != null && sys.tomcatMaxThreads() != null && sys.tomcatMaxThreads() > 0) {
			maxThreads = sys.tomcatMaxThreads();
		}

		long[] gcDelta = computeAndUpdateGcDelta(serverId, pollTime, sys);

		Long latency = responseTimeMs >= 0 ? responseTimeMs : null;
		int latencySamples = latency != null ? 1 : 0;
		long sumLatency = latency != null ? latency : 0L;

		if (sys == null && latency == null) {
			return;
		}

		ServerResourceRollup rollup = new ServerResourceRollup(
				null,
				bucketStart,
				bucketMinutes,
				serverId,
				1,
				cpuSamples, procCpuPct, sumCpu, procCpuPct,
				sysCpuSamples, sysCpuPct, sumSysCpu, sysCpuPct,
				loadSamples, loadAvg, sumLoad, loadAvg,
				heapSamples, heapPct, sumHeap, heapPct,
				heapUsed, heapUsed, heapMax,
				threadSamples, busyThreads, sumThreads, busyThreads, maxThreads,
				gcDelta[0], gcDelta[1], gcDelta[2],
				latencySamples, latency, sumLatency, latency,
				pollTime
		);
		repository.recordSample(rollup);
	}

	private void recordWindowPoll(String serverId, Instant pollTime, long responseTimeMs,
			SystemMetricsDto sys, SystemWindowDto window, int bucketMinutes) {
		Instant effectiveTime = window.windowEnd() != null ? Instant.ofEpochMilli(window.windowEnd()) : pollTime;
		Instant bucketStart = alignToBucket(effectiveTime, bucketMinutes);
		int n = window.sampleCount();

		Double minCpu = null, maxCpu = null;
		int cpuSamples = 0;
		double sumCpu = 0.0;
		if (isValidStat(window.processCpuLoad())) {
			minCpu = clampPct(window.processCpuLoad().min() * 100.0);
			maxCpu = clampPct(window.processCpuLoad().max() * 100.0);
			sumCpu = clampPct(window.processCpuLoad().avg() * 100.0) * n;
			cpuSamples = n;
		}

		Double minSysCpu = null, maxSysCpu = null;
		int sysCpuSamples = 0;
		double sumSysCpu = 0.0;
		if (isValidStat(window.systemCpuLoad())) {
			minSysCpu = clampPct(window.systemCpuLoad().min() * 100.0);
			maxSysCpu = clampPct(window.systemCpuLoad().max() * 100.0);
			sumSysCpu = clampPct(window.systemCpuLoad().avg() * 100.0) * n;
			sysCpuSamples = n;
		}

		Double minLoad = null, maxLoad = null;
		int loadSamples = 0;
		double sumLoad = 0.0;
		if (isValidStat(window.systemLoadAverage())) {
			minLoad = round2(window.systemLoadAverage().min());
			maxLoad = round2(window.systemLoadAverage().max());
			sumLoad = window.systemLoadAverage().avg() * n;
			loadSamples = n;
		}

		Double minHeapPct = null, maxHeapPct = null;
		int heapSamples = 0;
		double sumHeap = 0.0;
		if (isValidStat(window.heapUsedPercent())) {
			minHeapPct = clampPct(window.heapUsedPercent().min());
			maxHeapPct = clampPct(window.heapUsedPercent().max());
			sumHeap = clampPct(window.heapUsedPercent().avg()) * n;
			heapSamples = n;
		}
		Long minHeapBytes = window.heapUsedBytes() != null ? window.heapUsedBytes().min() : null;
		Long maxHeapBytes = window.heapUsedBytes() != null ? window.heapUsedBytes().max() : null;
		Long heapMax = (window.heapMaxBytes() != null && window.heapMaxBytes() > 0) ? window.heapMaxBytes() : null;

		Integer minThreads = null, maxThreadsSeen = null;
		int threadSamples = 0;
		long sumThreads = 0L;
		if (window.tomcatBusyThreads() != null && window.tomcatBusyThreads().min() != null
				&& window.tomcatBusyThreads().avg() != null && window.tomcatBusyThreads().max() != null) {
			minThreads = window.tomcatBusyThreads().min();
			maxThreadsSeen = window.tomcatBusyThreads().max();
			sumThreads = Math.round(window.tomcatBusyThreads().avg() * n);
			threadSamples = n;
		}
		Integer maxThreads = (window.tomcatMaxThreads() != null && window.tomcatMaxThreads() > 0)
				? window.tomcatMaxThreads() : null;

		long gcCountDelta = window.gcCollectionCountDelta() != null ? Math.max(0L, window.gcCollectionCountDelta()) : 0L;
		long gcTimeDelta = window.gcCollectionTimeMsDelta() != null ? Math.max(0L, window.gcCollectionTimeMsDelta()) : 0L;
		long intervalMs = (window.sampleIntervalMs() != null && window.sampleIntervalMs() > 0)
				? window.sampleIntervalMs() : 1000L;
		long gcElapsedMs = n * intervalMs;
		if (sys != null) {
			computeAndUpdateGcDelta(serverId, effectiveTime, sys);
		}

		Long latency = responseTimeMs >= 0 ? responseTimeMs : null;
		int latencySamples = latency != null ? 1 : 0;
		long sumLatency = latency != null ? latency : 0L;

		ServerResourceRollup rollup = new ServerResourceRollup(
				null,
				bucketStart,
				bucketMinutes,
				serverId,
				n,
				cpuSamples, minCpu, sumCpu, maxCpu,
				sysCpuSamples, minSysCpu, sumSysCpu, maxSysCpu,
				loadSamples, minLoad, sumLoad, maxLoad,
				heapSamples, minHeapPct, sumHeap, maxHeapPct,
				minHeapBytes, maxHeapBytes, heapMax,
				threadSamples, minThreads, sumThreads, maxThreadsSeen, maxThreads,
				gcCountDelta, gcTimeDelta, gcElapsedMs,
				latencySamples, latency, sumLatency, latency,
				effectiveTime
		);
		repository.recordSample(rollup);
	}

	private static boolean isValidStat(SystemWindowDto.DoubleWindowStat stat) {
		return stat != null && stat.min() != null && stat.avg() != null && stat.max() != null
				&& !stat.min().isNaN() && !stat.avg().isNaN() && !stat.max().isNaN()
				&& stat.min() >= 0.0;
	}

	private long[] computeAndUpdateGcDelta(String serverId, Instant pollTime, SystemMetricsDto sys) {
		if (sys == null || sys.gcCollectionTimeMs() == null || sys.gcCollectionTimeMs() < 0) {
			return new long[] {0L, 0L, 0L};
		}
		Long currCount = (sys.gcCollectionCount() != null && sys.gcCollectionCount() >= 0)
				? sys.gcCollectionCount() : null;
		long currTime = sys.gcCollectionTimeMs();

		long[] delta = new long[] {0L, 0L, 0L};
		gcBaselines.compute(serverId, (k, prev) -> {
			if (prev != null && pollTime.isAfter(prev.pollTime())) {
				long elapsedMs = pollTime.toEpochMilli() - prev.pollTime().toEpochMilli();
				boolean countValid = currCount == null || prev.gcCount() == null || currCount >= prev.gcCount();
				if (elapsedMs > 0 && elapsedMs <= MAX_GC_DELTA_GAP_MS && countValid && currTime >= prev.gcTimeMs()) {
					delta[0] = (currCount != null && prev.gcCount() != null) ? (currCount - prev.gcCount()) : 0L;
					delta[1] = currTime - prev.gcTimeMs();
					delta[2] = elapsedMs;
				}
			}
			return new GcBaseline(pollTime, currCount, currTime);
		});
		return delta;
	}

	/**
	 * Queries and correlates traffic volume with host/JVM resource utilization across
	 * aligned time buckets for the specified lookback window and optional server/valve filters.
	 */
	public ServerResourceCorrelationDto getCorrelation(
			int hours,
			Instant fromTime,
			Instant toTime,
			List<String> servers,
			List<String> valves,
			Integer requestedBucketMinutes
	) {
		int safeHours = hours > 0 ? hours : 24;
		int baseBucketMin = properties != null ? Math.max(1, properties.getResourceRollupWindowMinutes()) : 5;
		int stepMinutes = resolveStepMinutes(safeHours, baseBucketMin, requestedBucketMinutes);

		Instant to = toTime;
		if (to == null) {
			to = Instant.now();
			if (fromTime == null && properties != null && properties.isViewerMode()) {
				Instant latestDatasetTs = resolveViewerSnapshotHorizon(servers);
				if (latestDatasetTs != null && latestDatasetTs.isBefore(to.minus(1, ChronoUnit.HOURS))) {
					to = latestDatasetTs.plus(baseBucketMin, ChronoUnit.MINUTES);
				}
			}
		}
		Instant rawFrom = fromTime != null ? fromTime : to.minus(safeHours, ChronoUnit.HOURS);
		Instant alignedFrom = alignToBucket(rawFrom, stepMinutes);
		Instant alignedTo = to;

		List<ServerResourceRollup> rollups = repository.findByWindow(servers, alignedFrom, alignedTo);
		Map<Instant, Map<String, ServerBucketAcc>> resourceByBucketAndServer = new TreeMap<>();
		for (ServerResourceRollup r : rollups) {
			Instant aligned = alignToBucket(r.bucketStart(), stepMinutes);
			resourceByBucketAndServer
					.computeIfAbsent(aligned, k -> new LinkedHashMap<>())
					.computeIfAbsent(r.serverId(), k -> new ServerBucketAcc())
					.add(r);
		}
		if (rollups.isEmpty() && jdbcTemplate != null) {
			loadFallbackFromPollEventLog(alignedFrom, alignedTo, stepMinutes, servers, resourceByBucketAndServer);
		}

		Map<Instant, TrafficBucketAcc> trafficByBucket = loadTrafficBuckets(alignedFrom, alignedTo, stepMinutes, servers, valves);

		TreeSet<Instant> allBuckets = new TreeSet<>();
		allBuckets.addAll(resourceByBucketAndServer.keySet());
		allBuckets.addAll(trafficByBucket.keySet());

		List<ResourceCorrelationPoint> points = new ArrayList<>(allBuckets.size());

		long totalSamples = 0L;
		long totalRequests = 0L;
		long totalBlocked = 0L;
		long totalMarked = 0L;

		double winCpuSum = 0.0;
		int winCpuWeight = 0;
		Double winCpuPeak = null;

		double winHeapSum = 0.0;
		int winHeapWeight = 0;
		Double winHeapMinFloor = null;
		Double winHeapPeak = null;

		double winThreadPctSum = 0.0;
		int winThreadPctCount = 0;
		Double winThreadPctPeak = null;
		Integer winPeakBusyThreads = null;
		Integer winMaxThreads = null;

		long winGcTimeMs = 0L;
		long winGcCount = 0L;
		long winGcElapsedMs = 0L;
		Double winGcOverheadPeak = null;

		long winLatencySum = 0L;
		int winLatencyWeight = 0;
		Long winLatencyPeak = null;

		List<Double> bucketHeapFloors = new ArrayList<>();
		boolean hasResourceTelemetry = false;
		boolean hasTrafficTelemetry = false;
		Map<String, PerServerWindowAcc> perServerWindow = new LinkedHashMap<>();

		for (Instant bucket : allBuckets) {
			TrafficBucketAcc t = trafficByBucket.get(bucket);
			long reqs = t != null ? t.totalRequests : 0L;
			long blk = t != null ? (t.eventBlockedRequests > 0 ? t.eventBlockedRequests : t.slotBlockedCounters) : 0L;
			long mrk = t != null ? (t.eventMarkedRequests > 0 ? t.eventMarkedRequests : t.slotMarkedCounters) : 0L;
			long allowed = Math.max(0L, reqs - blk - mrk);
			if (reqs > 0 || blk > 0 || mrk > 0) {
				hasTrafficTelemetry = true;
			}
			totalRequests += reqs;
			totalBlocked += blk;
			totalMarked += mrk;

			Map<String, ServerBucketAcc> serverMap = resourceByBucketAndServer.get(bucket);
			int bSamples = 0;
			Double bAvgCpu = null;
			Double bMaxCpu = null;
			Double bAvgSysCpu = null;
			Double bMaxLoad = null;
			Double bMinHeapPct = null;
			Double bAvgHeapPct = null;
			Double bMaxHeapPct = null;
			Long bMinHeapMb = null;
			Long bMaxHeapMb = null;
			Long bHeapMaxMb = null;
			Double bAvgBusyThreads = null;
			Integer bMaxBusyThreads = null;
			Integer bMaxThreads = null;
			Double bAvgBusyThreadsPct = null;
			Double bMaxBusyThreadsPct = null;
			Double bGcOverheadPct = null;
			long bGcTimeMs = 0L;
			long bGcCount = 0L;
			Double bAvgLatency = null;
			Long bMaxLatency = null;
			String bPeakServerId = null;
			Integer bPeakServerBusyThreads = null;
			Integer bPeakServerMaxThreads = null;

			if (serverMap != null && !serverMap.isEmpty()) {
				hasResourceTelemetry = true;
				int bCpuN = 0;
				double bCpuSum = 0.0;
				int bSysCpuN = 0;
				double bSysCpuSum = 0.0;

				int bHeapN = 0;
				double bHeapSum = 0.0;
				double bHeapFloorSum = 0.0;
				int bHeapFloorCount = 0;

				int bThreadN = 0;
				long bThreadSum = 0L;
				double bThreadPctSum = 0.0;
				int bThreadPctCount = 0;
				int sumServerMaxBusy = 0;
				int sumServerMaxThreads = 0;
				boolean anyThreadCap = false;

				long bGcElapsed = 0L;
				int bLatencyN = 0;
				long bLatencySum = 0L;
				double bHighestServerStress = -1.0;

				for (Map.Entry<String, ServerBucketAcc> serverEntry : serverMap.entrySet()) {
					String serverId = serverEntry.getKey();
					ServerBucketAcc acc = serverEntry.getValue();
					double serverStress = computeServerBucketStressScore(acc);
					perServerWindow.computeIfAbsent(serverId, PerServerWindowAcc::new)
							.accumulate(bucket, acc, serverStress);
					if (bPeakServerId == null
							|| serverStress > bHighestServerStress
							|| (Double.compare(serverStress, bHighestServerStress) == 0
									&& serverId.compareTo(bPeakServerId) < 0)) {
						bHighestServerStress = serverStress;
						bPeakServerId = serverId;
						bPeakServerBusyThreads = acc.maxThreads;
						bPeakServerMaxThreads = acc.lastMaxThreads;
					}
					bSamples += acc.sampleCount;
					if (acc.cpuSamples > 0) {
						bCpuN += acc.cpuSamples;
						bCpuSum += acc.sumCpu;
						bMaxCpu = maxDouble(bMaxCpu, acc.maxCpu);
					}
					if (acc.sysCpuSamples > 0) {
						bSysCpuN += acc.sysCpuSamples;
						bSysCpuSum += acc.sumSysCpu;
					}
					if (acc.loadSamples > 0) {
						bMaxLoad = maxDouble(bMaxLoad, acc.maxLoad);
					}
					if (acc.heapSamples > 0) {
						bHeapN += acc.heapSamples;
						bHeapSum += acc.sumHeapPct;
						if (acc.minHeapPct != null) {
							bHeapFloorSum += acc.minHeapPct;
							bHeapFloorCount++;
						}
						bMaxHeapPct = maxDouble(bMaxHeapPct, acc.maxHeapPct);
					}
					if (acc.minHeapBytes != null) {
						bMinHeapMb = minLong(bMinHeapMb, acc.minHeapBytes / BYTES_PER_MB);
					}
					if (acc.maxHeapBytes != null) {
						bMaxHeapMb = maxLong(bMaxHeapMb, acc.maxHeapBytes / BYTES_PER_MB);
					}
					if (acc.lastHeapMaxBytes != null && acc.lastHeapMaxBytes > 0) {
						bHeapMaxMb = maxLong(bHeapMaxMb, acc.lastHeapMaxBytes / BYTES_PER_MB);
					}
					if (acc.threadSamples > 0) {
						bThreadN += acc.threadSamples;
						bThreadSum += acc.sumThreads;
						if (acc.maxThreads != null) {
							sumServerMaxBusy += acc.maxThreads;
						}
						if (acc.lastMaxThreads != null && acc.lastMaxThreads > 0) {
							anyThreadCap = true;
							sumServerMaxThreads += acc.lastMaxThreads;
							double serverAvgPct = ((double) acc.sumThreads / acc.threadSamples) * 100.0 / acc.lastMaxThreads;
							bThreadPctSum += serverAvgPct;
							bThreadPctCount++;
							if (acc.maxThreads != null) {
								double serverPeakPct = acc.maxThreads * 100.0 / acc.lastMaxThreads;
								bMaxBusyThreadsPct = maxDouble(bMaxBusyThreadsPct, round1(serverPeakPct));
							}
						}
					}
					bGcTimeMs += acc.gcTimeDeltaMs;
					bGcCount += acc.gcCountDelta;
					bGcElapsed += acc.gcElapsedMs;

					if (acc.latencySamples > 0) {
						bLatencyN += acc.latencySamples;
						bLatencySum += acc.sumLatencyMs;
						bMaxLatency = maxLong(bMaxLatency, acc.maxLatencyMs);
					}
				}

				totalSamples += bSamples;
				if (bCpuN > 0) {
					bAvgCpu = round1(bCpuSum / bCpuN);
					winCpuSum += bCpuSum;
					winCpuWeight += bCpuN;
					winCpuPeak = maxDouble(winCpuPeak, bMaxCpu);
				}
				if (bSysCpuN > 0) {
					bAvgSysCpu = round1(bSysCpuSum / bSysCpuN);
				}
				if (bHeapN > 0) {
					bAvgHeapPct = round1(bHeapSum / bHeapN);
					winHeapSum += bHeapSum;
					winHeapWeight += bHeapN;
					winHeapPeak = maxDouble(winHeapPeak, bMaxHeapPct);
				}
				if (bHeapFloorCount > 0) {
					bMinHeapPct = round1(bHeapFloorSum / bHeapFloorCount);
					bucketHeapFloors.add(bMinHeapPct);
					winHeapMinFloor = minDouble(winHeapMinFloor, bMinHeapPct);
				}
				if (bThreadN > 0) {
					bAvgBusyThreads = round1((double) bThreadSum / bThreadN);
					bMaxBusyThreads = sumServerMaxBusy;
					winPeakBusyThreads = maxInt(winPeakBusyThreads, bMaxBusyThreads);
				}
				if (anyThreadCap) {
					bMaxThreads = sumServerMaxThreads;
					winMaxThreads = maxInt(winMaxThreads, bMaxThreads);
				}
				if (bThreadPctCount > 0) {
					bAvgBusyThreadsPct = round1(bThreadPctSum / bThreadPctCount);
					winThreadPctSum += bAvgBusyThreadsPct;
					winThreadPctCount++;
					winThreadPctPeak = maxDouble(winThreadPctPeak, bMaxBusyThreadsPct);
				}
				if (bGcElapsed > 0) {
					double pct = Math.min(100.0, Math.max(0.0, ((double) bGcTimeMs / bGcElapsed) * 100.0));
					bGcOverheadPct = round2(pct);
					winGcTimeMs += bGcTimeMs;
					winGcCount += bGcCount;
					winGcElapsedMs += bGcElapsed;
					winGcOverheadPeak = maxDouble(winGcOverheadPeak, bGcOverheadPct);
				}
				if (bLatencyN > 0) {
					bAvgLatency = round1((double) bLatencySum / bLatencyN);
					winLatencySum += bLatencySum;
					winLatencyWeight += bLatencyN;
					winLatencyPeak = maxLong(winLatencyPeak, bMaxLatency);
				}
			}

			points.add(new ResourceCorrelationPoint(
					bucket,
					reqs,
					allowed,
					blk,
					mrk,
					bSamples,
					bAvgCpu,
					bMaxCpu,
					bAvgSysCpu,
					bMaxLoad,
					bMinHeapPct,
					bAvgHeapPct,
					bMaxHeapPct,
					bMinHeapMb,
					bMaxHeapMb,
					bHeapMaxMb,
					bAvgBusyThreads,
					bMaxBusyThreads,
					bMaxThreads,
					bAvgBusyThreadsPct,
					bMaxBusyThreadsPct,
					bGcOverheadPct,
					bGcTimeMs,
					bGcCount,
					bAvgLatency,
					bMaxLatency,
					bPeakServerId,
					bPeakServerBusyThreads,
					bPeakServerMaxThreads
			));
		}

		List<ServerResourceNodeSummary> perServerSummary = perServerWindow.values().stream()
				.sorted(Comparator.comparingDouble(PerServerWindowAcc::overallStressScore).reversed()
						.thenComparing(acc -> acc.serverId))
				.map(PerServerWindowAcc::toSummary)
				.toList();

		Double heapFloorDriftPct = computeHeapFloorDrift(bucketHeapFloors);
		Double avgProcessCpuPct = winCpuWeight > 0 ? round1(winCpuSum / winCpuWeight) : null;
		Double avgHeapUsedPct = winHeapWeight > 0 ? round1(winHeapSum / winHeapWeight) : null;
		Double avgBusyThreadsPct = winThreadPctCount > 0 ? round1(winThreadPctSum / winThreadPctCount) : null;
		Double avgGcOverheadPct = winGcElapsedMs > 0
				? round2(Math.min(100.0, Math.max(0.0, ((double) winGcTimeMs / winGcElapsedMs) * 100.0)))
				: null;
		Double avgResponseTimeMs = winLatencyWeight > 0 ? round1((double) winLatencySum / winLatencyWeight) : null;

		return new ServerResourceCorrelationDto(
				alignedFrom,
				alignedTo,
				safeHours,
				stepMinutes,
				points,
				totalSamples,
				totalRequests,
				totalBlocked,
				totalMarked,
				avgProcessCpuPct,
				winCpuPeak,
				winHeapMinFloor,
				avgHeapUsedPct,
				winHeapPeak,
				heapFloorDriftPct,
				avgBusyThreadsPct,
				winThreadPctPeak,
				winPeakBusyThreads,
				winMaxThreads,
				winGcTimeMs,
				winGcCount,
				avgGcOverheadPct,
				winGcOverheadPeak,
				avgResponseTimeMs,
				winLatencyPeak,
				hasResourceTelemetry,
				hasTrafficTelemetry,
				perServerSummary
		);
	}

	private Map<Instant, TrafficBucketAcc> loadTrafficBuckets(
			Instant from,
			Instant to,
			int stepMinutes,
			List<String> servers,
			List<String> valves
	) {
		Map<Instant, TrafficBucketAcc> map = new TreeMap<>();
		if (jdbcTemplate == null) {
			return map;
		}

		Set<String> pureMitigationKeys = loadPureMitigationValveKeys(servers);

		StringBuilder slotSql = new StringBuilder(
				"SELECT server_id, valve_name, start_time, total_requests, blocked_counters, COALESCE(marked_counters, 0) AS marked_counters "
				+ "FROM slot_snapshots WHERE start_time >= ? AND start_time < ? ");
		List<Object> slotParams = new ArrayList<>();
		slotParams.add(Timestamp.from(from));
		slotParams.add(Timestamp.from(to));
		appendInFilter(slotSql, slotParams, "server_id", servers);
		appendInFilter(slotSql, slotParams, "valve_name", valves);

		Set<Instant> slotCoveredBuckets = new HashSet<>();
		Instant[] earliestSlotBucket = {null};
		Map<Instant, Map<String, Map<String, Long>>> slotServerValveReqs = new TreeMap<>();
		jdbcTemplate.query(slotSql.toString(), rs -> {
			Timestamp ts = rs.getTimestamp("start_time");
			if (ts != null) {
				Instant aligned = alignToBucket(ts.toInstant(), stepMinutes);
				slotCoveredBuckets.add(aligned);
				if (earliestSlotBucket[0] == null || aligned.isBefore(earliestSlotBucket[0])) {
					earliestSlotBucket[0] = aligned;
				}
				String serverId = rs.getString("server_id");
				String valveName = rs.getString("valve_name");
				long reqs = rs.getLong("total_requests");
				slotServerValveReqs
						.computeIfAbsent(aligned, k -> new LinkedHashMap<>())
						.computeIfAbsent(serverId != null ? serverId : "", k -> new LinkedHashMap<>())
						.merge(valveName != null ? valveName : "", reqs, Long::sum);
				TrafficBucketAcc acc = map.computeIfAbsent(aligned, k -> new TrafficBucketAcc());
				acc.slotBlockedCounters += rs.getInt("blocked_counters");
				acc.slotMarkedCounters += rs.getInt("marked_counters");
			}
		}, slotParams.toArray());

		for (Map.Entry<Instant, Map<String, Map<String, Long>>> entry : slotServerValveReqs.entrySet()) {
			TrafficBucketAcc acc = map.computeIfAbsent(entry.getKey(), k -> new TrafficBucketAcc());
			acc.totalRequests += deduplicateServerValveRequests(entry.getValue(), pureMitigationKeys);
		}

		StringBuilder eventSql = new StringBuilder(
				"SELECT slot_time, status, SUM(request_count) AS req_count "
				+ "FROM client_events WHERE status IN ('BLOCKED', 'MARKED') AND slot_time >= ? AND slot_time < ? ");
		List<Object> eventParams = new ArrayList<>();
		eventParams.add(Timestamp.from(from));
		eventParams.add(Timestamp.from(to));
		appendInFilter(eventSql, eventParams, "server_id", servers);
		appendInFilter(eventSql, eventParams, "valve_name", valves);
		eventSql.append("GROUP BY slot_time, status");

		jdbcTemplate.query(eventSql.toString(), rs -> {
			Timestamp ts = rs.getTimestamp("slot_time");
			if (ts != null) {
				Instant aligned = alignToBucket(ts.toInstant(), stepMinutes);
				TrafficBucketAcc acc = map.computeIfAbsent(aligned, k -> new TrafficBucketAcc());
				String st = rs.getString("status");
				long count = rs.getLong("req_count");
				if ("BLOCKED".equalsIgnoreCase(st)) {
					acc.eventBlockedRequests += count;
				} else if ("MARKED".equalsIgnoreCase(st)) {
					acc.eventMarkedRequests += count;
				}
			}
		}, eventParams.toArray());

		boolean needsRollupBackfill = slotCoveredBuckets.isEmpty()
				|| from.isBefore(earliestSlotBucket[0].plus(stepMinutes, ChronoUnit.MINUTES));
		if (needsRollupBackfill) {
			try {
				StringBuilder rollupSql = new StringBuilder(
						"SELECT bucket_start, server_id, valve_name, "
						+ "SUM(total_requests) AS total_reqs, "
						+ "SUM(blocked_requests) AS blocked_reqs, "
						+ "SUM(COALESCE(marked_requests, 0)) AS marked_reqs "
						+ "FROM client_subnet_rollups WHERE bucket_start >= ? AND bucket_start < ? ");
				List<Object> rollupParams = new ArrayList<>();
				rollupParams.add(Timestamp.from(from));
				rollupParams.add(Timestamp.from(to));
				appendInFilter(rollupSql, rollupParams, "server_id", servers);
				appendInFilter(rollupSql, rollupParams, "valve_name", valves);
				rollupSql.append("GROUP BY bucket_start, server_id, valve_name");

				Map<Instant, Map<String, Map<String, Long>>> rollupServerValveReqs = new TreeMap<>();
				Map<Instant, long[]> rollupStatusByBucket = new TreeMap<>();
				jdbcTemplate.query(rollupSql.toString(), rs -> {
					Timestamp ts = rs.getTimestamp("bucket_start");
					if (ts != null) {
						Instant aligned = alignToBucket(ts.toInstant(), stepMinutes);
						String serverId = rs.getString("server_id");
						String valveName = rs.getString("valve_name");
						rollupServerValveReqs
								.computeIfAbsent(aligned, k -> new LinkedHashMap<>())
								.computeIfAbsent(serverId != null ? serverId : "", k -> new LinkedHashMap<>())
								.merge(valveName != null ? valveName : "", rs.getLong("total_reqs"), Long::sum);
						long[] rAcc = rollupStatusByBucket.computeIfAbsent(aligned, k -> new long[2]);
						rAcc[0] += rs.getLong("blocked_reqs");
						rAcc[1] += rs.getLong("marked_reqs");
					}
				}, rollupParams.toArray());

				for (Map.Entry<Instant, Map<String, Map<String, Long>>> entry : rollupServerValveReqs.entrySet()) {
					Instant bucket = entry.getKey();
					long rollupTotal = deduplicateServerValveRequests(entry.getValue(), pureMitigationKeys);
					long[] stAcc = rollupStatusByBucket.getOrDefault(bucket, new long[2]);
					if (!slotCoveredBuckets.contains(bucket)) {
						TrafficBucketAcc acc = map.computeIfAbsent(bucket, k -> new TrafficBucketAcc());
						acc.totalRequests += rollupTotal;
						acc.eventBlockedRequests = Math.max(acc.eventBlockedRequests, stAcc[0]);
						acc.eventMarkedRequests = Math.max(acc.eventMarkedRequests, stAcc[1]);
					} else if (bucket.equals(earliestSlotBucket[0])) {
						TrafficBucketAcc acc = map.computeIfAbsent(bucket, k -> new TrafficBucketAcc());
						acc.totalRequests = Math.max(acc.totalRequests, rollupTotal);
						acc.eventBlockedRequests = Math.max(acc.eventBlockedRequests, stAcc[0]);
						acc.eventMarkedRequests = Math.max(acc.eventMarkedRequests, stAcc[1]);
					}
				}
			} catch (Exception ignored) {
			}
		}

		return map;
	}

	private Set<String> loadPureMitigationValveKeys(List<String> servers) {
		try {
			StringBuilder sql = new StringBuilder(
					"SELECT server_id, valve_name FROM monitored_valves "
					+ "WHERE dynamic_mitigation_enabled = TRUE "
					+ "AND (relevant_paths IS NULL OR TRIM(relevant_paths) = '') ");
			List<Object> params = new ArrayList<>();
			appendInFilter(sql, params, "server_id", servers);
			Set<String> keys = new HashSet<>();
			jdbcTemplate.query(sql.toString(), rs -> {
				String serverId = rs.getString("server_id");
				String valveName = rs.getString("valve_name");
				if (serverId != null && valveName != null) {
					keys.add(serverId + "\u0000" + valveName);
				}
			}, params.toArray());
			return keys;
		} catch (Exception ignored) {
			return Set.of();
		}
	}

	private static long deduplicateServerValveRequests(
			Map<String, Map<String, Long>> perServerValves,
			Set<String> pureMitigationKeys
	) {
		if (perServerValves == null || perServerValves.isEmpty()) {
			return 0L;
		}
		long total = 0L;
		for (Map.Entry<String, Map<String, Long>> serverEntry : perServerValves.entrySet()) {
			String serverId = serverEntry.getKey();
			long maxRegular = 0L;
			long sumPureMitigation = 0L;
			for (Map.Entry<String, Long> valveEntry : serverEntry.getValue().entrySet()) {
				long reqs = valveEntry.getValue();
				if (pureMitigationKeys.contains(serverId + "\u0000" + valveEntry.getKey())) {
					sumPureMitigation += reqs;
				} else {
					maxRegular = Math.max(maxRegular, reqs);
				}
			}
			total += maxRegular + sumPureMitigation;
		}
		return total;
	}

	private Instant resolveViewerSnapshotHorizon(List<String> servers) {
		Instant maxTs = repository.findLatestBucketStart(servers).orElse(null);
		maxTs = maxInstant(maxTs, queryMaxTimestamp("SELECT MAX(poll_time) FROM poll_event_log WHERE 1=1 ", servers));
		maxTs = maxInstant(maxTs, queryMaxTimestamp("SELECT MAX(start_time) FROM slot_snapshots WHERE 1=1 ", servers));
		return maxTs;
	}

	private Instant queryMaxTimestamp(String baseSql, List<String> servers) {
		if (jdbcTemplate == null) {
			return null;
		}
		try {
			StringBuilder sql = new StringBuilder(baseSql);
			List<Object> params = new ArrayList<>();
			appendInFilter(sql, params, "server_id", servers);
			Timestamp ts = jdbcTemplate.query(sql.toString(),
					rs -> rs.next() ? rs.getTimestamp(1) : null, params.toArray());
			return ts != null ? ts.toInstant() : null;
		} catch (Exception ignored) {
			return null;
		}
	}

	private void loadFallbackFromPollEventLog(
			Instant from,
			Instant to,
			int stepMinutes,
			List<String> servers,
			Map<Instant, Map<String, ServerBucketAcc>> resourceByBucketAndServer
	) {
		try {
			StringBuilder sql = new StringBuilder(
					"SELECT server_id, poll_time, response_time_ms, cpu_process, heap_used_percent, busy_threads, max_threads "
					+ "FROM poll_event_log WHERE status != 'ERROR' AND poll_time >= ? AND poll_time < ? ");
			List<Object> params = new ArrayList<>();
			params.add(Timestamp.from(from));
			params.add(Timestamp.from(to));
			appendInFilter(sql, params, "server_id", servers);
			sql.append("ORDER BY poll_time ASC");

			jdbcTemplate.query(sql.toString(), rs -> {
				String serverId = rs.getString("server_id");
				Timestamp pollTs = rs.getTimestamp("poll_time");
				if (serverId == null || pollTs == null) {
					return;
				}
				Instant pollTime = pollTs.toInstant();
				Instant aligned = alignToBucket(pollTime, stepMinutes);

				Double rawCpu = rs.getObject("cpu_process") instanceof Number n ? n.doubleValue() : null;
				Double cpuPct = (rawCpu != null && !rawCpu.isNaN() && rawCpu >= 0.0) ? clampPct(rawCpu * 100.0) : null;
				int cpuSamples = cpuPct != null ? 1 : 0;

				Double rawHeap = rs.getObject("heap_used_percent") instanceof Number n ? n.doubleValue() : null;
				Double heapPct = (rawHeap != null && !rawHeap.isNaN() && rawHeap >= 0.0) ? clampPct(rawHeap) : null;
				int heapSamples = heapPct != null ? 1 : 0;

				Integer busyThreads = rs.getObject("busy_threads") instanceof Number n ? n.intValue() : null;
				Integer maxThreads = rs.getObject("max_threads") instanceof Number n ? n.intValue() : null;
				int threadSamples = (busyThreads != null && busyThreads >= 0) ? 1 : 0;

				Long latency = rs.getObject("response_time_ms") instanceof Number n && n.longValue() >= 0 ? n.longValue() : null;
				int latencySamples = latency != null ? 1 : 0;

				if (cpuSamples == 0 && heapSamples == 0 && threadSamples == 0 && latencySamples == 0) {
					return;
				}

				ServerResourceRollup synthetic = new ServerResourceRollup(
						null, aligned, stepMinutes, serverId, 1,
						cpuSamples, cpuPct, cpuPct != null ? cpuPct : 0.0, cpuPct,
						0, null, 0.0, null,
						0, null, 0.0, null,
						heapSamples, heapPct, heapPct != null ? heapPct : 0.0, heapPct,
						null, null, null,
						threadSamples, busyThreads, threadSamples > 0 ? busyThreads : 0L, busyThreads, maxThreads,
						0L, 0L, 0L,
						latencySamples, latency, latency != null ? latency : 0L, latency,
						pollTime
				);
				resourceByBucketAndServer
						.computeIfAbsent(aligned, k -> new LinkedHashMap<>())
						.computeIfAbsent(serverId, k -> new ServerBucketAcc())
						.add(synthetic);
			}, params.toArray());
		} catch (Exception ignored) {
			// Gracefully skip on pre-V37 snapshots lacking system metric columns in poll_event_log
		}
	}

	private static Instant maxInstant(Instant a, Instant b) {
		if (a == null) return b;
		if (b == null) return a;
		return a.isAfter(b) ? a : b;
	}

	private static void appendInFilter(StringBuilder sql, List<Object> params, String col, List<String> values) {
		if (values != null && !values.isEmpty()) {
			String placeholders = String.join(", ", Collections.nCopies(values.size(), "?"));
			sql.append("AND ").append(col).append(" IN (").append(placeholders).append(") ");
			params.addAll(values);
		}
	}

	private static int resolveStepMinutes(int safeHours, int baseBucketMin, Integer requestedBucketMinutes) {
		if (requestedBucketMinutes != null && requestedBucketMinutes > 0) {
			return Math.min(1440, requestedBucketMinutes);
		}
		if (safeHours <= 6) {
			return Math.max(baseBucketMin, 5);
		}
		if (safeHours <= 24) {
			return Math.max(baseBucketMin, 15);
		}
		if (safeHours <= 168) {
			return 60;
		}
		return 120;
	}

	public static Instant alignToBucket(Instant ts, int bucketMinutes) {
		long stepSeconds = Math.max(1, bucketMinutes) * 60L;
		long aligned = (ts.getEpochSecond() / stepSeconds) * stepSeconds;
		return Instant.ofEpochSecond(aligned);
	}

	private static Double computeHeapFloorDrift(List<Double> floors) {
		if (floors == null || floors.size() < 3) {
			return null;
		}
		int third = Math.max(1, floors.size() / 3);
		double firstSum = 0.0;
		for (int i = 0; i < third; i++) {
			firstSum += floors.get(i);
		}
		double lastSum = 0.0;
		for (int i = floors.size() - third; i < floors.size(); i++) {
			lastSum += floors.get(i);
		}
		double firstAvg = firstSum / third;
		double lastAvg = lastSum / third;
		return round1(lastAvg - firstAvg);
	}

	private static double clampPct(double val) {
		return round2(Math.min(100.0, Math.max(0.0, val)));
	}

	private static double round1(double val) {
		return Math.round(val * 10.0) / 10.0;
	}

	private static double round2(double val) {
		return Math.round(val * 100.0) / 100.0;
	}

	private static Double minDouble(Double a, Double b) {
		if (a == null) return b;
		if (b == null) return a;
		return Math.min(a, b);
	}

	private static Double maxDouble(Double a, Double b) {
		if (a == null) return b;
		if (b == null) return a;
		return Math.max(a, b);
	}

	private static Long minLong(Long a, Long b) {
		if (a == null) return b;
		if (b == null) return a;
		return Math.min(a, b);
	}

	private static Long maxLong(Long a, Long b) {
		if (a == null) return b;
		if (b == null) return a;
		return Math.max(a, b);
	}

	private static Integer minInt(Integer a, Integer b) {
		if (a == null) return b;
		if (b == null) return a;
		return Math.min(a, b);
	}

	private static Integer maxInt(Integer a, Integer b) {
		if (a == null) return b;
		if (b == null) return a;
		return Math.max(a, b);
	}
}
