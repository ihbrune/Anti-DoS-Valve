package org.henbru.antidos.collector.util;

/**
 * Normalization of untrusted, attacker-influenced telemetry strings (sampled request method, URI
 * and User-Agent) as they enter the Collector.
 *
 * <p>The rule deliberately mirrors the sanitization already applied by the Valve
 * ({@code AntiDoSCounter.sanitizeUserAgent}/{@code sanitizeUri}): only printable ASCII
 * (0x20..0x7E) survives. For data produced by the Valve this is therefore the identity function, so
 * User-Agent hashes and stored evidence stay unchanged, while input from any other source
 * (an outdated or manipulated Valve, a forged status response) can no longer smuggle control
 * characters, line breaks or non-ASCII look-alike characters into the database.
 *
 * <p>Characters such as {@code <}, {@code >}, {@code "} and {@code &} are intentionally preserved:
 * they are legitimate parts of real User-Agent strings and forensic evidence. Safe rendering is the
 * responsibility of each output sink (HTML escaping, Markdown escaping, JSON-in-script escaping).
 */
public final class UntrustedText {

	public static final int MAX_USER_AGENT_CHARS = 512;
	public static final int MAX_URI_CHARS = 512;
	public static final int MAX_METHOD_CHARS = 16;

	private UntrustedText() {
	}

	/**
	 * Keeps only printable ASCII, trims surrounding whitespace and caps the length.
	 *
	 * @return the normalized text, or {@code null} if nothing printable remains
	 */
	public static String printableAscii(String raw, int maxChars) {
		if (raw == null) {
			return null;
		}
		String trimmed = raw.trim();
		StringBuilder sb = new StringBuilder(Math.min(trimmed.length(), maxChars));
		for (int i = 0; i < trimmed.length() && sb.length() < maxChars; i++) {
			char c = trimmed.charAt(i);
			if (c >= 0x20 && c <= 0x7e) {
				sb.append(c);
			}
		}
		String result = sb.toString().trim();
		return result.isEmpty() ? null : result;
	}

	public static String userAgent(String raw) {
		return printableAscii(raw, MAX_USER_AGENT_CHARS);
	}

	public static String uri(String raw) {
		return printableAscii(raw, MAX_URI_CHARS);
	}

	/**
	 * Keeps only ASCII letters of an HTTP method token, upper-cased and length-capped.
	 */
	public static String method(String raw) {
		if (raw == null) {
			return null;
		}
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < raw.length() && sb.length() < MAX_METHOD_CHARS; i++) {
			char c = raw.charAt(i);
			if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
				sb.append(Character.toUpperCase(c));
			}
		}
		return sb.length() > 0 ? sb.toString() : null;
	}
}
