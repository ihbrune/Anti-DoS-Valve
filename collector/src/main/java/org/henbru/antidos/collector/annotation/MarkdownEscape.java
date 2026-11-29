package org.henbru.antidos.collector.annotation;

/**
 * Helpers for embedding untrusted text (User-Agent strings, request URIs, organisation names)
 * into generated Markdown without letting it break out of its intended context.
 *
 * <p>This is a source-side safeguard that complements the output-side HTML restrictions in
 * {@link AnnotationMarkdownService}: untrusted values stay inside their code span or text run and
 * cannot inject Markdown structure or raw HTML.
 */
public final class MarkdownEscape {

	private static final String MARKDOWN_PUNCTUATION = "\\`*_[]()<>&#|~!{}";

	private MarkdownEscape() {
	}

	/**
	 * Wraps {@code raw} in an inline code span whose backtick fence is longer than any backtick run
	 * inside the value, so the value can never terminate the span. Control characters and line breaks
	 * are replaced by spaces. Returns an en dash for null or blank input.
	 */
	public static String codeSpan(String raw) {
		String clean = singleLine(raw);
		if (clean.isEmpty()) {
			return "–";
		}
		int longestRun = 0;
		int currentRun = 0;
		for (int i = 0; i < clean.length(); i++) {
			if (clean.charAt(i) == '`') {
				currentRun++;
				longestRun = Math.max(longestRun, currentRun);
			} else {
				currentRun = 0;
			}
		}
		String fence = "`".repeat(longestRun + 1);
		boolean needsPadding = clean.charAt(0) == '`' || clean.charAt(clean.length() - 1) == '`'
				|| clean.charAt(0) == ' ' || clean.charAt(clean.length() - 1) == ' ';
		return needsPadding ? fence + " " + clean + " " + fence : fence + clean + fence;
	}

	/**
	 * Escapes {@code raw} for use as plain Markdown text: control characters become spaces and every
	 * Markdown or HTML-significant punctuation character is backslash-escaped. Returns an en dash for
	 * null or blank input.
	 */
	public static String text(String raw) {
		String clean = singleLine(raw);
		if (clean.isEmpty()) {
			return "–";
		}
		StringBuilder sb = new StringBuilder(clean.length() + 8);
		for (int i = 0; i < clean.length(); i++) {
			char c = clean.charAt(i);
			if (MARKDOWN_PUNCTUATION.indexOf(c) >= 0) {
				sb.append('\\');
			}
			sb.append(c);
		}
		return sb.toString();
	}

	private static String singleLine(String raw) {
		if (raw == null) {
			return "";
		}
		StringBuilder sb = new StringBuilder(raw.length());
		for (int i = 0; i < raw.length(); i++) {
			char c = raw.charAt(i);
			sb.append((c < 0x20 || c == 0x7f) ? ' ' : c);
		}
		return sb.toString().trim();
	}
}
