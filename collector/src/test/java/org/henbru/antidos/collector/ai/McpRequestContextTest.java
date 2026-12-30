package org.henbru.antidos.collector.ai;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class McpRequestContextTest {

	@Test
	void testUnboundDefaultsToZero() {
		assertEquals(0, McpRequestContext.getMaxResponseChars());
	}

	@Test
	void testNormalizeBudgetClamping() {
		assertEquals(0, McpRequestContext.normalizeBudget(-100));
		assertEquals(0, McpRequestContext.normalizeBudget(0));
		assertEquals(McpRequestContext.MIN_RESPONSE_CHARS, McpRequestContext.normalizeBudget(1));
		assertEquals(McpRequestContext.MIN_RESPONSE_CHARS, McpRequestContext.normalizeBudget(1_999));
		assertEquals(15_000, McpRequestContext.normalizeBudget(15_000));
		assertEquals(McpRequestContext.MAX_RESPONSE_CHARS, McpRequestContext.normalizeBudget(500_000));
		assertEquals(McpRequestContext.MAX_RESPONSE_CHARS, McpRequestContext.normalizeBudget(999_999));
	}

	@Test
	void testCallWithMaxResponseCharsBindsAndAutomaticallyUnbinds() {
		assertEquals(0, McpRequestContext.getMaxResponseChars());

		String result = McpRequestContext.callWithMaxResponseChars(12_000, () -> {
			assertEquals(12_000, McpRequestContext.getMaxResponseChars());
			return "ok";
		});

		assertEquals("ok", result);
		assertEquals(0, McpRequestContext.getMaxResponseChars(),
				"ScopedValue must automatically unbind after leaving callWithMaxResponseChars");
	}

	@Test
	void testRunWithMaxResponseCharsNormalizesAndUnbinds() {
		AtomicInteger observed = new AtomicInteger(-1);

		McpRequestContext.runWithMaxResponseChars(500, () -> observed.set(McpRequestContext.getMaxResponseChars()));

		assertEquals(McpRequestContext.MIN_RESPONSE_CHARS, observed.get());
		assertEquals(0, McpRequestContext.getMaxResponseChars());
	}

	@Test
	void testExceptionStillUnbindsScopedValue() {
		IOException thrown = assertThrows(IOException.class, () ->
				McpRequestContext.callWithMaxResponseChars(25_000, () -> {
					assertEquals(25_000, McpRequestContext.getMaxResponseChars());
					throw new IOException("simulated failure");
				})
		);

		assertEquals("simulated failure", thrown.getMessage());
		assertEquals(0, McpRequestContext.getMaxResponseChars(),
				"ScopedValue must automatically unbind even when the scoped operation throws");
	}

	@Test
	void testNestedScopesRestoreOuterValue() {
		assertEquals(0, McpRequestContext.getMaxResponseChars());

		McpRequestContext.runWithMaxResponseChars(20_000, () -> {
			assertEquals(20_000, McpRequestContext.getMaxResponseChars());

			int innerObserved = McpRequestContext.callWithMaxResponseChars(5_000,
					McpRequestContext::getMaxResponseChars);
			assertEquals(5_000, innerObserved);

			assertEquals(20_000, McpRequestContext.getMaxResponseChars(),
					"Outer ScopedValue binding must be restored after inner scope exits");
		});

		assertEquals(0, McpRequestContext.getMaxResponseChars());
	}

	@Test
	void testConcurrentVirtualThreadsRemainIsolated() throws Exception {
		int tasks = 32;
		try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
			List<Future<Integer>> futures = new ArrayList<>(tasks);
			for (int i = 0; i < tasks; i++) {
				int expectedBudget = 3_000 + (i * 1_000);
				futures.add(executor.submit(() -> McpRequestContext.callWithMaxResponseChars(expectedBudget, () -> {
					Thread.sleep(5);
					return McpRequestContext.getMaxResponseChars();
				})));
			}
			for (int i = 0; i < tasks; i++) {
				int expectedBudget = 3_000 + (i * 1_000);
				assertEquals(expectedBudget, futures.get(i).get(),
						"Each virtual thread must observe only its own ScopedValue binding");
			}
		}
		assertEquals(0, McpRequestContext.getMaxResponseChars());
	}
}
