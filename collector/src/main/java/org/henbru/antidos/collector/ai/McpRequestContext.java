package org.henbru.antidos.collector.ai;

/**
 * Per-request execution context holding the effective MCP tool response character budget.
 * Backed by a Java 25 {@link ScopedValue} so the budget is bound strictly to the lexical scope
 * of a single HTTP request and automatically unbound on exit (including exceptions), eliminating
 * manual {@code ThreadLocal} cleanup risks on virtual threads.
 *
 * <p>Allows individual MCP clients (for example via {@code ?maxResponseChars=15000} or
 * {@code X-MCP-Max-Response-Chars}) to override {@code collector.mcp.max-response-chars}
 * for the duration of a single HTTP request.
 */
public final class McpRequestContext {

	public static final int MIN_RESPONSE_CHARS = 2_000;
	public static final int MAX_RESPONSE_CHARS = 500_000;

	private static final ScopedValue<Integer> MAX_RESPONSE_CHARS_SV = ScopedValue.newInstance();

	private McpRequestContext() {
	}

	/**
	 * Normalizes a requested character cap: {@code <= 0} disables the extra cap ({@code 0});
	 * positive values are clamped to {@code [2000, 500000]}.
	 */
	public static int normalizeBudget(int raw) {
		if (raw <= 0) {
			return 0;
		}
		return Math.max(MIN_RESPONSE_CHARS, Math.min(MAX_RESPONSE_CHARS, raw));
	}

	/**
	 * Executes {@code action} with the normalized MCP response character budget bound to the
	 * current execution scope. Once {@code action} finishes (normally or exceptionally), the
	 * binding is automatically removed or restored to any enclosing scope.
	 */
	public static <T, X extends Throwable> T callWithMaxResponseChars(
			int chars, ScopedValue.CallableOp<T, X> action) throws X {
		return ScopedValue.where(MAX_RESPONSE_CHARS_SV, normalizeBudget(chars)).call(action);
	}

	/**
	 * Executes {@code action} with the normalized MCP response character budget bound to the
	 * current execution scope.
	 */
	public static void runWithMaxResponseChars(int chars, Runnable action) {
		ScopedValue.where(MAX_RESPONSE_CHARS_SV, normalizeBudget(chars)).run(action);
	}

	public static int getMaxResponseChars() {
		return MAX_RESPONSE_CHARS_SV.orElse(0);
	}
}
