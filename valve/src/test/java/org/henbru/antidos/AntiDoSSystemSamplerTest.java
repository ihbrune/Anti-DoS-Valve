package org.henbru.antidos;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.apache.catalina.core.StandardEngine;
import org.apache.catalina.core.StandardHost;
import org.apache.catalina.core.StandardService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

public class AntiDoSSystemSamplerTest {

	@BeforeEach
	@AfterEach
	void resetSampler() {
		AntiDoSSystemSampler.resetForTests();
	}

	private static AntiDoSSystemMetrics sample(double cpu, double heapPct, long gcCount, long gcMs, int busyThreads) {
		return new AntiDoSSystemMetrics(
				cpu,
				cpu + 0.05,
				1.25,
				500_000_000L,
				1_000_000_000L,
				heapPct,
				gcCount,
				gcMs,
				busyThreads,
				200);
	}

	@Test
	void testRingBufferWraparoundAndTruncatedFlag() {
		long base = 1_795_939_000_000L;
		for (int i = 0; i < 350; i++) {
			AntiDoSSystemSampler.recordSample(null, base + i * 1000L,
					sample(0.1 + (i % 5) * 0.1, 40.0 + (i % 10), i, i * 10L, 5 + (i % 15)));
		}

		// Asking from base (evicted: oldest retained is base + 50_000) -> truncated = true, 300 samples
		AntiDoSSystemSampler.SystemWindowSnapshot truncatedSnap = AntiDoSSystemSampler.queryWindow(null, base, 60_000L);
		assertNotNull(truncatedSnap);
		assertEquals(300, truncatedSnap.sampleCount());
		assertTrue(truncatedSnap.truncated());
		assertEquals(base + 50_000L, truncatedSnap.windowStart());
		assertEquals(base + 349_000L, truncatedSnap.windowEnd());

		// Asking from base + 300_000 -> 49 samples, truncated = false, GC delta uses sample at 300_000
		AntiDoSSystemSampler.SystemWindowSnapshot incremental = AntiDoSSystemSampler.queryWindow(null, base + 300_000L, 60_000L);
		assertNotNull(incremental);
		assertEquals(49, incremental.sampleCount());
		assertFalse(incremental.truncated());
		assertEquals(base + 301_000L, incremental.windowStart());
		assertEquals(base + 349_000L, incremental.windowEnd());
		assertEquals(49L, incremental.gcCollectionCountDelta());
		assertEquals(490L, incremental.gcCollectionTimeMsDelta());
	}

	@Test
	void testSinceCursorWithNoNewSamplesReturnsZeroCountAndPreservesCursor() {
		long base = 1_795_939_000_000L;
		AntiDoSSystemSampler.recordSample(null, base + 1000L, sample(0.1, 30.0, 1L, 10L, 4));
		AntiDoSSystemSampler.recordSample(null, base + 2000L, sample(0.2, 32.0, 2L, 25L, 8));

		AntiDoSSystemSampler.SystemWindowSnapshot empty = AntiDoSSystemSampler.queryWindow(null, base + 2000L, 60_000L);
		assertNotNull(empty);
		assertEquals(0, empty.sampleCount());
		assertEquals(base + 2000L, empty.windowEnd());
		assertFalse(empty.truncated());
		assertNull(empty.processCpuLoad());

		StringBuilder json = new StringBuilder();
		empty.appendJson(json);
		assertTrue(json.toString().contains("\"sampleCount\": 0"));
		assertTrue(json.toString().contains("\"windowEnd\": " + (base + 2000L)));
	}

	@Test
	void testDefault60sWindowWhenSinceOmitted() {
		long base = 1_795_939_000_000L;
		for (int i = 0; i < 120; i++) {
			AntiDoSSystemSampler.recordSample(null, base + i * 1000L, sample(0.2, 50.0, i, i * 5L, 10));
		}

		AntiDoSSystemSampler.SystemWindowSnapshot win = AntiDoSSystemSampler.queryWindow(null, null, 60_000L);
		assertNotNull(win);
		assertEquals(60, win.sampleCount());
		assertFalse(win.truncated());
		assertEquals(base + 60_000L, win.windowStart());
		assertEquals(base + 119_000L, win.windowEnd());
	}

	@Test
	void testCollectorIntegrationGatingAndLifecycle() throws Exception {
		StandardService service = new StandardService();
		StandardEngine engine = new StandardEngine();
		service.setContainer(engine);
		StandardHost host = new StandardHost();
		engine.addChild(host);

		AntiDoSValve valve = new AntiDoSValve();
		valve.setContainer(host);
		valve.setMonitorName("sampler-test-valve");
		valve.setAllowedRequestsPerSlot(100);
		valve.setSlotLength(10);
		valve.setNumberOfSlots(5);
		valve.setMaxIPCacheSize(100);
		valve.setCollectorIntegration("false");
		valve.start();

		try {
			long t = System.currentTimeMillis();
			AntiDoSSystemSampler.sampleNow(t);
			assertNull(AntiDoSSystemSampler.queryWindow(host, null, 60_000L));

			valve.setCollectorIntegration("auto");
			AntiDoSSystemSampler.sampleNow(t + 1000L);
			assertNull(AntiDoSSystemSampler.queryWindow(host, null, 60_000L));

			valve.touchCollectorLease();
			AntiDoSSystemSampler.sampleNow(t + 2000L);
			AntiDoSSystemSampler.SystemWindowSnapshot snap = AntiDoSSystemSampler.queryWindow(host, null, 60_000L);
			assertNotNull(snap);
			assertEquals(1, snap.sampleCount());

			String json = valve.buildStatusJson(null);
			assertTrue(json.contains("\"systemWindow\":"));
			assertTrue(json.contains("\"sampleCount\": 1"));

			String html = valve.buildStatusHtml(null);
			assertTrue(html.contains("Last 60s (1 samples, min / avg / max):"));
		} finally {
			valve.stop();
		}

		// Last valve stopped -> buffers cleared
		assertNull(AntiDoSSystemSampler.queryWindow(host, null, 60_000L));
	}
}
