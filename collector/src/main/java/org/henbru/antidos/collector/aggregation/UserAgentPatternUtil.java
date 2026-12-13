package org.henbru.antidos.collector.aggregation;

import java.util.regex.Pattern;

/**
 * Normalizes User-Agent strings into version-agnostic glob patterns (using {@code *})
 * and evaluates whether a newly seen User-Agent matches a persisted override pattern.
 */
public final class UserAgentPatternUtil {

	private static final Pattern DOTTED_VERSION_PATTERN =
			Pattern.compile("(?<![A-Za-z0-9])v?\\d+(?:\\.\\d+)+(?![A-Za-z0-9])");
	private static final Pattern SLASH_SINGLE_VERSION_PATTERN =
			Pattern.compile("(?<=/)v?\\d+(?=$|[\\s;),\\]])");
	private static final Pattern MULTI_WILDCARD_PATTERN = Pattern.compile("\\*{2,}");
	private static final int MAX_PATTERN_LENGTH = 512;

	private UserAgentPatternUtil() {
	}

	/**
	 * Replaces version tokens (e.g. {@code 25.0.9}, {@code 1.4}, {@code v2.3.1}, {@code /165})
	 * with {@code *} so minor/patch version updates remain matched by the same pattern.
	 */
	public static String normalizeVersionPattern(String rawUserAgent) {
		if (rawUserAgent == null) {
			return "";
		}
		String trimmed = rawUserAgent.trim();
		if (trimmed.isEmpty()) {
			return "";
		}
		String normalized = DOTTED_VERSION_PATTERN.matcher(trimmed).replaceAll("*");
		normalized = SLASH_SINGLE_VERSION_PATTERN.matcher(normalized).replaceAll("*");
		normalized = MULTI_WILDCARD_PATTERN.matcher(normalized).replaceAll("*");
		if (normalized.length() > MAX_PATTERN_LENGTH) {
			normalized = normalized.substring(0, MAX_PATTERN_LENGTH);
		}
		return normalized;
	}

	/**
	 * Matches a raw User-Agent string against a {@code *}-wildcard pattern.
	 */
	public static boolean matchesPattern(String rawUserAgent, String pattern) {
		if (rawUserAgent == null || pattern == null || pattern.isBlank()) {
			return false;
		}
		String trimmedUa = rawUserAgent.trim();
		String trimmedPattern = pattern.trim();
		if (trimmedUa.equals(trimmedPattern)) {
			return true;
		}
		if (!trimmedPattern.contains("*")) {
			return false;
		}
		String[] parts = trimmedPattern.split("\\*", -1);
		StringBuilder regex = new StringBuilder("^");
		for (int i = 0; i < parts.length; i++) {
			if (i > 0) {
				regex.append(".*");
			}
			regex.append(Pattern.quote(parts[i]));
		}
		regex.append("$");
		return Pattern.compile(regex.toString()).matcher(trimmedUa).matches();
	}
}
