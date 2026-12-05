package org.henbru.antidos.collector.ai;

/**
 * Per-request execution context holding the effective MCP tool response character budget.
 * Allows individual MCP clients (for example via {@code ?maxResponseChars=15000} or
 * {@code X-MCP-Max-Response-Chars}) to override {@code collector.mcp.max-response-chars}
 * for the duration of a single HTTP request.
 */
public final class McpRequestContext {

	public static final int MIN_RESPONSE_CHARS = 2_000;
	public static final int MAX_RESPONSE_CHARS = 500_000;

	private static final ThreadLocal<Integer> MAX_RESPONSE_CHARS_TL = new ThreadLocal<>();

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

	public static void setMaxResponseChars(int chars) {
		MAX_RESPONSE_CHARS_TL.set(normalizeBudget(chars));
	}

	public static int getMaxResponseChars() {
		Integer val = MAX_RESPONSE_CHARS_TL.get();
		return val != null ? val : 0;
	}

	public static void clear() {
		MAX_RESPONSE_CHARS_TL.remove();
	}
}
