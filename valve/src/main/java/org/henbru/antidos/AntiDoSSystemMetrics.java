package org.henbru.antidos;

import java.lang.management.GarbageCollectorMXBean;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryMXBean;
import java.lang.management.MemoryUsage;
import java.lang.management.OperatingSystemMXBean;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executor;

import org.apache.catalina.Container;
import org.apache.catalina.Engine;
import org.apache.catalina.Service;
import org.apache.catalina.connector.Connector;
import org.apache.coyote.ProtocolHandler;
import org.apache.tomcat.util.threads.ResizableExecutor;

/**
 * Lightweight, zero-runtime-dependency collector for JVM and Tomcat host resource telemetry
 * (CPU load, Heap memory utilization, GC pause times, and Tomcat connector worker threads).
 * <p>
 * JVM metrics are read through the standard in-process {@code java.lang.management} API.
 * Connector worker threads are read directly from the Tomcat object graph
 * (Valve container &rarr; Engine &rarr; Service &rarr; Connectors &rarr; protocol executors),
 * without querying the JMX MBean server.
 */
public record AntiDoSSystemMetrics(
		Double processCpuLoad,
		Double systemCpuLoad,
		Double systemLoadAverage,
		Long heapUsedBytes,
		Long heapMaxBytes,
		Double heapUsedPercent,
		Long gcCollectionCount,
		Long gcCollectionTimeMs,
		Integer tomcatBusyThreads,
		Integer tomcatMaxThreads
) {

	public static final long CACHE_TTL_MS = 1000L;

	/** Busy and maximum connector worker threads of one Tomcat service. */
	record ThreadPoolUsage(Integer busyThreads, Integer maxThreads) {
		static final ThreadPoolUsage UNKNOWN = new ThreadPoolUsage(null, null);
	}

	private record CachedSnapshot(long timestampMs, AntiDoSSystemMetrics jvmMetrics) {}

	private static volatile CachedSnapshot cachedSnapshot = null;

	/**
	 * Gathers JVM metrics only (no connector thread data). Kept for callers without a Tomcat container.
	 */
	public static AntiDoSSystemMetrics collect() {
		return collect(null);
	}

	/**
	 * Gathers JVM metrics (cached for {@link #CACHE_TTL_MS} across multi-valve polls) and the
	 * connector worker threads of the Tomcat service that owns the given Valve container.
	 *
	 * @param container the Valve's container (Engine, Host, or Context), or {@code null}
	 */
	public static AntiDoSSystemMetrics collect(Container container) {
		AntiDoSSystemMetrics sampled = AntiDoSSystemSampler.latestSampleIfActive(container);
		if (sampled != null) {
			return sampled;
		}
		long now = System.currentTimeMillis();
		CachedSnapshot snap = cachedSnapshot;
		AntiDoSSystemMetrics jvm;
		if (snap != null && now - snap.timestampMs() >= 0 && now - snap.timestampMs() < CACHE_TTL_MS) {
			jvm = snap.jvmMetrics();
		} else {
			jvm = collectJvm();
			cachedSnapshot = new CachedSnapshot(now, jvm);
		}
		ThreadPoolUsage threads = collectThreadPoolUsage(container);
		return jvm.withThreads(threads.busyThreads(), threads.maxThreads());
	}

	/**
	 * Uncached collection of JVM metrics (no connector thread data).
	 */
	public static AntiDoSSystemMetrics collectFresh() {
		return collectJvm();
	}

	AntiDoSSystemMetrics withThreads(Integer busy, Integer max) {
		return new AntiDoSSystemMetrics(processCpuLoad, systemCpuLoad, systemLoadAverage, heapUsedBytes,
				heapMaxBytes, heapUsedPercent, gcCollectionCount, gcCollectionTimeMs, busy, max);
	}

	/**
	 * Sums busy and maximum worker threads over all connectors of the service owning the container.
	 * Uses the same executor values that Tomcat itself reports as {@code currentThreadsBusy} / {@code maxThreads}.
	 * Connectors without a bounded thread pool (e.g. virtual thread executors) are skipped.
	 */
	static ThreadPoolUsage collectThreadPoolUsage(Container container) {
		try {
			Service service = findService(container);
			if (service == null) {
				return ThreadPoolUsage.UNKNOWN;
			}
			Connector[] connectors = service.findConnectors();
			if (connectors == null || connectors.length == 0) {
				return ThreadPoolUsage.UNKNOWN;
			}
			int busySum = 0;
			int maxSum = 0;
			boolean found = false;
			Set<Executor> seen = connectors.length > 1 ? Collections.newSetFromMap(new IdentityHashMap<>(connectors.length)) : null;
			for (Connector connector : connectors) {
				ProtocolHandler handler = connector != null ? connector.getProtocolHandler() : null;
				Executor executor = handler != null ? handler.getExecutor() : null;
				if (executor == null || (seen != null && !seen.add(executor))) {
					continue;
				}
				int[] usage = readExecutor(executor);
				if (usage != null) {
					busySum += usage[0];
					maxSum += usage[1];
					found = true;
				}
			}
			return found ? new ThreadPoolUsage(busySum, maxSum) : ThreadPoolUsage.UNKNOWN;
		} catch (Throwable ignored) {
			return ThreadPoolUsage.UNKNOWN;
		}
	}

	static Service findService(Container container) {
		Container current = container;
		while (current != null && !(current instanceof Engine)) {
			current = current.getParent();
		}
		return current instanceof Engine engine ? engine.getService() : null;
	}

	/** @return {@code [busy, max]} or {@code null} if the executor has no bounded thread pool */
	private static int[] readExecutor(Executor executor) {
		if (executor instanceof ResizableExecutor shared) {
			// Shared <Executor> element (StandardThreadExecutor)
			return new int[] { shared.getActiveCount(), shared.getMaxThreads() };
		}
		if (executor instanceof org.apache.tomcat.util.threads.ThreadPoolExecutor tomcatPool) {
			// Internal connector pool (Tomcat's own ThreadPoolExecutor)
			return new int[] { tomcatPool.getActiveCount(), tomcatPool.getMaximumPoolSize() };
		}
		if (executor instanceof java.util.concurrent.ThreadPoolExecutor jdkPool) {
			return new int[] { jdkPool.getActiveCount(), jdkPool.getMaximumPoolSize() };
		}
		return null;
	}

	private static AntiDoSSystemMetrics collectJvm() {
		Double processCpu = null;
		Double systemCpu = null;
		Double loadAvg = null;

		try {
			OperatingSystemMXBean osBean = ManagementFactory.getOperatingSystemMXBean();
			if (osBean != null) {
				double la = osBean.getSystemLoadAverage();
				if (la >= 0) {
					loadAvg = Math.round(la * 100.0) / 100.0;
				}
				if (osBean instanceof com.sun.management.OperatingSystemMXBean sunOs) {
					double pc = sunOs.getProcessCpuLoad();
					if (pc >= 0) {
						processCpu = Math.round(pc * 10000.0) / 10000.0;
					}
					double sc = sunOs.getCpuLoad();
					if (sc >= 0) {
						systemCpu = Math.round(sc * 10000.0) / 10000.0;
					}
				}
			}
		} catch (Throwable ignored) {
		}

		Long heapUsed = null;
		Long heapMax = null;
		Double heapPct = null;

		try {
			MemoryMXBean memBean = ManagementFactory.getMemoryMXBean();
			if (memBean != null) {
				MemoryUsage heap = memBean.getHeapMemoryUsage();
				if (heap != null) {
					heapUsed = heap.getUsed();
					heapMax = heap.getMax();
					if (heapMax > 0 && heapUsed >= 0) {
						heapPct = Math.round(((double) heapUsed / (double) heapMax * 100.0) * 10.0) / 10.0;
					}
				}
			}
		} catch (Throwable ignored) {
		}

		Long gcCount = null;
		Long gcTimeMs = null;

		try {
			List<GarbageCollectorMXBean> gcBeans = ManagementFactory.getGarbageCollectorMXBeans();
			if (gcBeans != null && !gcBeans.isEmpty()) {
				long totalCount = 0;
				long totalTime = 0;
				boolean any = false;
				for (GarbageCollectorMXBean gc : gcBeans) {
					long c = gc.getCollectionCount();
					long t = gc.getCollectionTime();
					if (c >= 0) {
						totalCount += c;
						any = true;
					}
					if (t >= 0) {
						totalTime += t;
						any = true;
					}
				}
				if (any) {
					gcCount = totalCount;
					gcTimeMs = totalTime;
				}
			}
		} catch (Throwable ignored) {
		}

		Integer busyThreads = null;
		Integer maxThreads = null;

		return new AntiDoSSystemMetrics(
				processCpu,
				systemCpu,
				loadAvg,
				heapUsed,
				heapMax,
				heapPct,
				gcCount,
				gcTimeMs,
				busyThreads,
				maxThreads
		);
	}

	/**
	 * Appends formatted JSON fragment for this system metrics block.
	 */
	public void appendJson(StringBuilder sb) {
		sb.append("  \"system\": {\n")
				.append("    \"processCpuLoad\": ").append(processCpuLoad != null ? processCpuLoad : "null").append(",\n")
				.append("    \"systemCpuLoad\": ").append(systemCpuLoad != null ? systemCpuLoad : "null").append(",\n")
				.append("    \"systemLoadAverage\": ").append(systemLoadAverage != null ? systemLoadAverage : "null").append(",\n")
				.append("    \"heapUsedBytes\": ").append(heapUsedBytes != null ? heapUsedBytes : "null").append(",\n")
				.append("    \"heapMaxBytes\": ").append(heapMaxBytes != null ? heapMaxBytes : "null").append(",\n")
				.append("    \"heapUsedPercent\": ").append(heapUsedPercent != null ? heapUsedPercent : "null").append(",\n")
				.append("    \"gcCollectionCount\": ").append(gcCollectionCount != null ? gcCollectionCount : "null").append(",\n")
				.append("    \"gcCollectionTimeMs\": ").append(gcCollectionTimeMs != null ? gcCollectionTimeMs : "null").append(",\n")
				.append("    \"tomcatBusyThreads\": ").append(tomcatBusyThreads != null ? tomcatBusyThreads : "null").append(",\n")
				.append("    \"tomcatMaxThreads\": ").append(tomcatMaxThreads != null ? tomcatMaxThreads : "null").append("\n")
				.append("  }");
	}
}
