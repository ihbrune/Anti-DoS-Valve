package org.henbru.antidos;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import org.apache.catalina.Container;
import org.apache.catalina.Service;
import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;

/**
 * Background 1-second system telemetry sampler maintaining a 300-second ring buffer per Tomcat {@link Service}.
 *
 * <p>A single shared daemon thread per ClassLoader is started when the first {@link AntiDoSValve} starts and
 * stopped when the last valve stops. On each 1-second tick, metrics are collected only if at least one
 * registered valve currently reports {@link AntiDoSValve#isExtendedMetricsActive()} as {@code true}.</p>
 */
public final class AntiDoSSystemSampler {

	private static final Log log = LogFactory.getLog(AntiDoSSystemSampler.class);

	public static final int RING_CAPACITY = 300;
	public static final long SAMPLE_INTERVAL_MS = 1000L;
	public static final long DEFAULT_WINDOW_MS = 60_000L;
	private static final long ACTIVE_SAMPLE_STALENESS_MS = 5_000L;

	private static final Object DEFAULT_SERVICE_KEY = new Object();

	private static final Set<AntiDoSValve> registeredValves = ConcurrentHashMap.newKeySet();
	private static final ConcurrentHashMap<Object, ServiceRingBuffer> buffers = new ConcurrentHashMap<>();
	private static final Object LIFECYCLE_LOCK = new Object();
	private static ScheduledExecutorService scheduler;

	/** Immutable sample stored in the ring buffer. */
	record Sample(long timestampMs, AntiDoSSystemMetrics metrics) {}

	/** Min / avg / max summary for floating-point metrics over a time window. */
	public record DoubleWindowStat(double min, double avg, double max) {}

	/** Min / max summary for byte-sized metrics over a time window. */
	public record LongMinMax(long min, long max) {}

	/** Min / avg / max summary for integer metrics over a time window. */
	public record IntWindowStat(int min, double avg, int max) {}

	/** Aggregated window telemetry returned in JSON {@code systemWindow} and HTML Host Telemetry. */
	public record SystemWindowSnapshot(
			long windowStart,
			long windowEnd,
			long sampleIntervalMs,
			int sampleCount,
			boolean truncated,
			DoubleWindowStat processCpuLoad,
			DoubleWindowStat systemCpuLoad,
			DoubleWindowStat systemLoadAverage,
			DoubleWindowStat heapUsedPercent,
			LongMinMax heapUsedBytes,
			Long heapMaxBytes,
			IntWindowStat tomcatBusyThreads,
			Integer tomcatMaxThreads,
			Long gcCollectionCountDelta,
			Long gcCollectionTimeMsDelta) {

		/** Appends this snapshot as {@code "systemWindow": { ... }} (without trailing comma or newline). */
		public void appendJson(StringBuilder sb) {
			sb.append("  \"systemWindow\": {\n");
			sb.append("    \"windowStart\": ").append(windowStart).append(",\n");
			sb.append("    \"windowEnd\": ").append(windowEnd).append(",\n");
			sb.append("    \"sampleIntervalMs\": ").append(sampleIntervalMs).append(",\n");
			sb.append("    \"sampleCount\": ").append(sampleCount).append(",\n");
			sb.append("    \"truncated\": ").append(truncated);
			if (sampleCount > 0) {
				appendDoubleStat(sb, "processCpuLoad", processCpuLoad, 4);
				appendDoubleStat(sb, "systemCpuLoad", systemCpuLoad, 4);
				appendDoubleStat(sb, "systemLoadAverage", systemLoadAverage, 4);
				appendDoubleStat(sb, "heapUsedPercent", heapUsedPercent, 2);
				if (heapUsedBytes != null) {
					sb.append(",\n    \"heapUsedBytes\": { \"min\": ").append(heapUsedBytes.min())
							.append(", \"max\": ").append(heapUsedBytes.max()).append(" }");
				}
				if (heapMaxBytes != null) {
					sb.append(",\n    \"heapMaxBytes\": ").append(heapMaxBytes);
				}
				if (tomcatBusyThreads != null) {
					sb.append(",\n    \"tomcatBusyThreads\": { \"min\": ").append(tomcatBusyThreads.min())
							.append(", \"avg\": ").append(round(tomcatBusyThreads.avg(), 2))
							.append(", \"max\": ").append(tomcatBusyThreads.max()).append(" }");
				}
				if (tomcatMaxThreads != null) {
					sb.append(",\n    \"tomcatMaxThreads\": ").append(tomcatMaxThreads);
				}
				if (gcCollectionCountDelta != null) {
					sb.append(",\n    \"gcCollectionCountDelta\": ").append(gcCollectionCountDelta);
				}
				if (gcCollectionTimeMsDelta != null) {
					sb.append(",\n    \"gcCollectionTimeMsDelta\": ").append(gcCollectionTimeMsDelta);
				}
			}
			sb.append("\n  }");
		}

		private static void appendDoubleStat(StringBuilder sb, String name, DoubleWindowStat stat, int decimals) {
			if (stat == null) {
				return;
			}
			sb.append(",\n    \"").append(name).append("\": { \"min\": ").append(round(stat.min(), decimals))
					.append(", \"avg\": ").append(round(stat.avg(), decimals))
					.append(", \"max\": ").append(round(stat.max(), decimals)).append(" }");
		}
	}

	private AntiDoSSystemSampler() {
	}

	/**
	 * Registers a started {@link AntiDoSValve} and starts the shared sampler daemon if not yet running.
	 */
	public static void registerValve(AntiDoSValve valve) {
		if (valve == null) {
			return;
		}
		registeredValves.add(valve);
		synchronized (LIFECYCLE_LOCK) {
			if (scheduler == null || scheduler.isShutdown()) {
				ScheduledExecutorService exec = Executors.newSingleThreadScheduledExecutor(r -> {
					Thread t = new Thread(r, "antidos-system-sampler");
					t.setDaemon(true);
					return t;
				});
				exec.scheduleAtFixedRate(() -> {
					try {
						sampleNow(System.currentTimeMillis());
					} catch (Throwable t) {
						if (log.isDebugEnabled()) {
							log.debug("Unexpected error during system telemetry sampling", t);
						}
					}
				}, SAMPLE_INTERVAL_MS, SAMPLE_INTERVAL_MS, TimeUnit.MILLISECONDS);
				scheduler = exec;
			}
		}
	}

	/**
	 * Unregisters a stopped {@link AntiDoSValve} and shuts down the sampler daemon when no valves remain.
	 */
	public static void unregisterValve(AntiDoSValve valve) {
		if (valve == null) {
			return;
		}
		registeredValves.remove(valve);
		synchronized (LIFECYCLE_LOCK) {
			if (registeredValves.isEmpty() && scheduler != null) {
				scheduler.shutdownNow();
				scheduler = null;
				buffers.clear();
			}
		}
	}

	/**
	 * Executes one sampling tick at the given epoch timestamp. Collects JVM metrics once and thread-pool
	 * metrics once per distinct Tomcat {@link Service} that has at least one active valve.
	 */
	static void sampleNow(long nowMs) {
		if (registeredValves.isEmpty()) {
			return;
		}
		Map<Object, Container> activeServices = null;
		for (AntiDoSValve v : registeredValves) {
			if (v.isExtendedMetricsActive()) {
				if (activeServices == null) {
					activeServices = new HashMap<>(4);
				}
				Container c = v.getContainer();
				Object key = serviceKey(c);
				activeServices.putIfAbsent(key, c);
			}
		}
		if (activeServices == null || activeServices.isEmpty()) {
			return;
		}
		AntiDoSSystemMetrics jvm = AntiDoSSystemMetrics.collectFresh();
		for (Map.Entry<Object, Container> entry : activeServices.entrySet()) {
			AntiDoSSystemMetrics.ThreadPoolUsage threads = AntiDoSSystemMetrics.collectThreadPoolUsage(entry.getValue());
			AntiDoSSystemMetrics combined = jvm.withThreads(threads.busyThreads(), threads.maxThreads());
			recordSample(entry.getKey(), nowMs, combined);
		}
	}

	/** Package-private hook for deterministic unit tests. */
	static void recordSample(Container container, long timestampMs, AntiDoSSystemMetrics metrics) {
		recordSample(serviceKey(container), timestampMs, metrics);
	}

	private static void recordSample(Object key, long timestampMs, AntiDoSSystemMetrics metrics) {
		ServiceRingBuffer buffer = buffers.computeIfAbsent(key, k -> new ServiceRingBuffer(RING_CAPACITY));
		buffer.add(new Sample(timestampMs, metrics));
	}

	/**
	 * Returns the latest sampled metrics for the given container if any registered valve for that service
	 * has extended metrics active and a fresh sample (&lt; 5s) exists. Avoids distorting 1s CPU averages
	 * when status endpoints are polled manually.
	 */
	static AntiDoSSystemMetrics latestSampleIfActive(Container container) {
		if (registeredValves.isEmpty()) {
			return null;
		}
		Object key = serviceKey(container);
		boolean anyActive = false;
		for (AntiDoSValve v : registeredValves) {
			if (v.isExtendedMetricsActive() && serviceKey(v.getContainer()).equals(key)) {
				anyActive = true;
				break;
			}
		}
		if (!anyActive) {
			return null;
		}
		ServiceRingBuffer buffer = buffers.get(key);
		if (buffer == null) {
			return null;
		}
		Sample latest = buffer.latest();
		if (latest == null || (System.currentTimeMillis() - latest.timestampMs()) > ACTIVE_SAMPLE_STALENESS_MS) {
			return null;
		}
		return latest.metrics();
	}

	/**
	 * Queries aggregated window telemetry for the given container's Tomcat {@link Service}.
	 *
	 * @param container       the Valve's container (or {@code null})
	 * @param sinceEpochMs    optional exclusive lower bound cursor; when {@code null}, returns the last
	 *                        {@code defaultWindowMs} milliseconds
	 * @param defaultWindowMs fallback window duration when {@code sinceEpochMs} is {@code null}
	 * @return aggregated snapshot, or {@code null} if no samples are buffered yet (or no {@code since} cursor
	 *         was given and the buffer is empty)
	 */
	public static SystemWindowSnapshot queryWindow(Container container, Long sinceEpochMs, long defaultWindowMs) {
		ServiceRingBuffer buffer = buffers.get(serviceKey(container));
		if (buffer == null) {
			if (sinceEpochMs != null) {
				return new SystemWindowSnapshot(sinceEpochMs, sinceEpochMs, SAMPLE_INTERVAL_MS, 0, false,
						null, null, null, null, null, null, null, null, null, null);
			}
			return null;
		}
		return buffer.query(sinceEpochMs, defaultWindowMs);
	}

	/** Package-private cleanup for unit tests. */
	static void resetForTests() {
		registeredValves.clear();
		synchronized (LIFECYCLE_LOCK) {
			if (scheduler != null) {
				scheduler.shutdownNow();
				scheduler = null;
			}
		}
		buffers.clear();
	}

	private static Object serviceKey(Container container) {
		Service service = AntiDoSSystemMetrics.findService(container);
		return service != null ? service : DEFAULT_SERVICE_KEY;
	}

	private static double round(double value, int decimals) {
		double factor = Math.pow(10, decimals);
		return Math.round(value * factor) / factor;
	}

	private static final class ServiceRingBuffer {
		private final Sample[] ring;
		private int head = 0;
		private int count = 0;

		ServiceRingBuffer(int capacity) {
			this.ring = new Sample[capacity];
		}

		synchronized void add(Sample sample) {
			int insertIdx = (head + count) % ring.length;
			ring[insertIdx] = sample;
			if (count == ring.length) {
				head = (head + 1) % ring.length;
			} else {
				count++;
			}
		}

		synchronized Sample latest() {
			if (count == 0) {
				return null;
			}
			int lastIdx = (head + count - 1) % ring.length;
			return ring[lastIdx];
		}

		synchronized SystemWindowSnapshot query(Long sinceEpochMs, long defaultWindowMs) {
			if (count == 0) {
				if (sinceEpochMs != null) {
					return new SystemWindowSnapshot(sinceEpochMs, sinceEpochMs, SAMPLE_INTERVAL_MS, 0, false,
							null, null, null, null, null, null, null, null, null, null);
				}
				return null;
			}

			Sample oldest = ring[head];
			Sample newest = ring[(head + count - 1) % ring.length];

			long lowerBoundExclusive;
			boolean truncated = false;
			if (sinceEpochMs != null) {
				lowerBoundExclusive = sinceEpochMs;
				if (count == ring.length && oldest.timestampMs() > sinceEpochMs + SAMPLE_INTERVAL_MS + 500L) {
					truncated = true;
				}
			} else {
				lowerBoundExclusive = newest.timestampMs() - defaultWindowMs;
			}

			List<Sample> matched = new ArrayList<>(Math.min(count, 64));
			Sample preceding = null;
			for (int i = 0; i < count; i++) {
				Sample s = ring[(head + i) % ring.length];
				if (s.timestampMs() > lowerBoundExclusive) {
					matched.add(s);
				} else {
					preceding = s;
				}
			}

			if (matched.isEmpty()) {
				long cursor = sinceEpochMs != null ? sinceEpochMs : newest.timestampMs();
				return new SystemWindowSnapshot(cursor, cursor, SAMPLE_INTERVAL_MS, 0, truncated,
						null, null, null, null, null, null, null, null, null, null);
			}

			return aggregate(matched, preceding, truncated);
		}

		private static SystemWindowSnapshot aggregate(List<Sample> samples, Sample preceding, boolean truncated) {
			long windowStart = samples.get(0).timestampMs();
			long windowEnd = samples.get(samples.size() - 1).timestampMs();

			DoubleAcc procCpu = new DoubleAcc();
			DoubleAcc sysCpu = new DoubleAcc();
			DoubleAcc loadAvg = new DoubleAcc();
			DoubleAcc heapPct = new DoubleAcc();
			long heapMin = Long.MAX_VALUE;
			long heapMax = Long.MIN_VALUE;
			boolean hasHeapBytes = false;
			Long latestHeapMax = null;

			int busyMin = Integer.MAX_VALUE;
			int busyMax = Integer.MIN_VALUE;
			long busySum = 0;
			int busyCount = 0;
			Integer latestTomcatMax = null;

			Long firstGcCount = preceding != null ? preceding.metrics().gcCollectionCount() : null;
			Long lastGcCount = null;
			Long firstGcTime = preceding != null ? preceding.metrics().gcCollectionTimeMs() : null;
			Long lastGcTime = null;

			for (Sample s : samples) {
				AntiDoSSystemMetrics m = s.metrics();
				procCpu.accept(m.processCpuLoad());
				sysCpu.accept(m.systemCpuLoad());
				loadAvg.accept(m.systemLoadAverage());
				heapPct.accept(m.heapUsedPercent());

				if (m.heapUsedBytes() != null) {
					hasHeapBytes = true;
					heapMin = Math.min(heapMin, m.heapUsedBytes());
					heapMax = Math.max(heapMax, m.heapUsedBytes());
				}
				if (m.heapMaxBytes() != null) {
					latestHeapMax = m.heapMaxBytes();
				}
				if (m.tomcatBusyThreads() != null) {
					int b = m.tomcatBusyThreads();
					busyMin = Math.min(busyMin, b);
					busyMax = Math.max(busyMax, b);
					busySum += b;
					busyCount++;
				}
				if (m.tomcatMaxThreads() != null) {
					latestTomcatMax = m.tomcatMaxThreads();
				}
				if (m.gcCollectionCount() != null) {
					if (firstGcCount == null) {
						firstGcCount = m.gcCollectionCount();
					}
					lastGcCount = m.gcCollectionCount();
				}
				if (m.gcCollectionTimeMs() != null) {
					if (firstGcTime == null) {
						firstGcTime = m.gcCollectionTimeMs();
					}
					lastGcTime = m.gcCollectionTimeMs();
				}
			}

			Long gcCountDelta = (firstGcCount != null && lastGcCount != null)
					? Math.max(0L, lastGcCount - firstGcCount) : null;
			Long gcTimeDelta = (firstGcTime != null && lastGcTime != null)
					? Math.max(0L, lastGcTime - firstGcTime) : null;

			return new SystemWindowSnapshot(
					windowStart,
					windowEnd,
					SAMPLE_INTERVAL_MS,
					samples.size(),
					truncated,
					procCpu.build(),
					sysCpu.build(),
					loadAvg.build(),
					heapPct.build(),
					hasHeapBytes ? new LongMinMax(heapMin, heapMax) : null,
					latestHeapMax,
					busyCount > 0 ? new IntWindowStat(busyMin, (double) busySum / busyCount, busyMax) : null,
					latestTomcatMax,
					gcCountDelta,
					gcTimeDelta);
		}
	}

	private static final class DoubleAcc {
		private double min = Double.POSITIVE_INFINITY;
		private double max = Double.NEGATIVE_INFINITY;
		private double sum = 0.0;
		private int count = 0;

		void accept(Double v) {
			if (v == null || Double.isNaN(v) || Double.isInfinite(v)) {
				return;
			}
			min = Math.min(min, v);
			max = Math.max(max, v);
			sum += v;
			count++;
		}

		DoubleWindowStat build() {
			return count > 0 ? new DoubleWindowStat(min, sum / count, max) : null;
		}
	}
}
