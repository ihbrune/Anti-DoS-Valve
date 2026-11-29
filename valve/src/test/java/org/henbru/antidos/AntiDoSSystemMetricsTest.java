package org.henbru.antidos;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import org.apache.catalina.connector.Connector;
import org.apache.catalina.core.StandardEngine;
import org.apache.catalina.core.StandardHost;
import org.apache.catalina.core.StandardService;
import org.apache.tomcat.util.threads.ThreadPoolExecutor;
import org.junit.jupiter.api.Test;

public class AntiDoSSystemMetricsTest {

	@Test
	void testCollectAndJson() {
		AntiDoSSystemMetrics metrics = AntiDoSSystemMetrics.collect();
		assertNotNull(metrics);

		// Memory and GC should always be measurable on any standard JVM
		assertNotNull(metrics.heapUsedBytes());
		assertTrue(metrics.heapUsedBytes() > 0);

		StringBuilder sb = new StringBuilder();
		metrics.appendJson(sb);
		String json = sb.toString();

		assertTrue(json.contains("\"system\":"));
		assertTrue(json.contains("\"heapUsedBytes\":"));
		assertTrue(json.contains("\"heapUsedPercent\":"));
		assertTrue(json.contains("\"processCpuLoad\":"));
		assertTrue(json.contains("\"tomcatBusyThreads\":"));
	}

	@Test
	void testStatusRendererIncludesSystemMetrics() {
		AntiDoSValve valve = new AntiDoSValve();
		valve.setMonitorName("METRICS_TEST_VALVE");
		AntiDoSStatusRenderer renderer = new AntiDoSStatusRenderer(valve);

		String overviewJson = renderer.buildStatusJson(null);
		assertTrue(overviewJson.contains("\"system\":"));
		assertTrue(overviewJson.contains("\"heapUsedBytes\":"));

		String detailsJson = renderer.buildStatusJsonDetails("METRICS_TEST_VALVE");
		assertTrue(detailsJson.contains("\"system\":"));
		assertTrue(detailsJson.contains("\"heapUsedBytes\":"));

		String html = renderer.buildStatusHtml(null, "token");
		assertNotNull(html);
		assertTrue(html.contains("Host Telemetry"));
	}

	@Test
	void testCollectWithoutContainerHasNoThreadData() {
		AntiDoSSystemMetrics metrics = AntiDoSSystemMetrics.collect(null);
		assertNotNull(metrics.heapUsedBytes());
		assertNull(metrics.tomcatBusyThreads());
		assertNull(metrics.tomcatMaxThreads());
	}

	@Test
	void testConnectorThreadsReadFromTomcatObjectGraph() throws Exception {
		StandardService service = new StandardService();
		StandardEngine engine = new StandardEngine();
		service.setContainer(engine);
		StandardHost host = new StandardHost();
		host.setName("localhost");
		engine.addChild(host);

		Connector connector = new Connector("HTTP/1.1");
		ThreadPoolExecutor pool = new ThreadPoolExecutor(5, 25, 60, TimeUnit.SECONDS, new LinkedBlockingQueue<>());
		connector.getProtocolHandler().setExecutor(pool);
		service.addConnector(connector);

		CountDownLatch running = new CountDownLatch(3);
		CountDownLatch release = new CountDownLatch(1);
		try {
			for (int i = 0; i < 3; i++) {
				pool.execute(() -> {
					running.countDown();
					try {
						release.await();
					} catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
				});
			}
			assertTrue(running.await(5, TimeUnit.SECONDS));

			// Valve attached at Host level: lookup must walk up to the Engine's Service
			AntiDoSValve valve = new AntiDoSValve();
			valve.setContainer(host);
			AntiDoSSystemMetrics metrics = AntiDoSSystemMetrics.collect(valve.getContainer());
			assertEquals(3, metrics.tomcatBusyThreads());
			assertEquals(25, metrics.tomcatMaxThreads());

			// Valve attached at Engine level
			AntiDoSSystemMetrics.ThreadPoolUsage engineUsage = AntiDoSSystemMetrics.collectThreadPoolUsage(engine);
			assertEquals(3, engineUsage.busyThreads());
			assertEquals(25, engineUsage.maxThreads());
		} finally {
			release.countDown();
			pool.shutdownNow();
		}
	}

	@Test
	void testConnectorWithoutBoundedPoolIsSkipped() {
		StandardService service = new StandardService();
		StandardEngine engine = new StandardEngine();
		service.setContainer(engine);
		Connector connector = new Connector("HTTP/1.1");
		// Unbounded executor (comparable to a virtual thread executor) has no busy/max semantics
		connector.getProtocolHandler().setExecutor(Runnable::run);
		service.addConnector(connector);

		AntiDoSSystemMetrics.ThreadPoolUsage usage = AntiDoSSystemMetrics.collectThreadPoolUsage(engine);
		assertNull(usage.busyThreads());
		assertNull(usage.maxThreads());
	}

	@Test
	void testSharedExecutorAcrossConnectorsIsCountedOnce() throws InterruptedException {
		StandardService service = new StandardService();
		StandardEngine engine = new StandardEngine();
		service.setContainer(engine);

		ThreadPoolExecutor sharedPool = new ThreadPoolExecutor(2, 40, 60L, TimeUnit.SECONDS, new LinkedBlockingQueue<>());
		Connector httpConnector = new Connector("HTTP/1.1");
		httpConnector.getProtocolHandler().setExecutor(sharedPool);
		Connector httpsConnector = new Connector("HTTP/1.1");
		httpsConnector.getProtocolHandler().setExecutor(sharedPool);
		service.addConnector(httpConnector);
		service.addConnector(httpsConnector);

		// Add a third connector with its own distinct pool to verify separate pools are still summed
		ThreadPoolExecutor separatePool = new ThreadPoolExecutor(1, 10, 60L, TimeUnit.SECONDS, new LinkedBlockingQueue<>());
		Connector extraConnector = new Connector("HTTP/1.1");
		extraConnector.getProtocolHandler().setExecutor(separatePool);
		service.addConnector(extraConnector);

		CountDownLatch running = new CountDownLatch(2);
		CountDownLatch release = new CountDownLatch(1);
		try {
			sharedPool.execute(() -> {
				running.countDown();
				try {
					release.await(5, TimeUnit.SECONDS);
				} catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
			});
			separatePool.execute(() -> {
				running.countDown();
				try {
					release.await(5, TimeUnit.SECONDS);
				} catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
			});
			assertTrue(running.await(5, TimeUnit.SECONDS));

			AntiDoSSystemMetrics.ThreadPoolUsage usage = AntiDoSSystemMetrics.collectThreadPoolUsage(engine);
			// sharedPool (1 busy, 40 max) counted once + separatePool (1 busy, 10 max) = 2 busy, 50 max
			assertEquals(2, usage.busyThreads());
			assertEquals(50, usage.maxThreads());
		} finally {
			release.countDown();
			sharedPool.shutdownNow();
			separatePool.shutdownNow();
		}
	}
}
