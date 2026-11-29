package org.henbru.antidos.collector.report;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * Splits a stored daily report (Markdown) into its top-level sections so that AI clients can read a
 * report piece by piece instead of loading tens of kilobytes at once.
 *
 * <p>Sections are derived from the level-2 headings ({@code ## ...}) of the stored Markdown, never from a
 * hard-coded list. New, renamed, or reordered report sections therefore appear automatically. Headings
 * inside fenced code blocks are ignored. Text before the first level-2 heading becomes the
 * {@code report-header} section.
 */
public final class DailyReportSections {

	public static final String HEADER_ANCHOR = "report-header";

	public record Section(String anchor, String title, int chars, String markdown) {}

	public record TruncatedMarkdown(String markdown, int truncatedCells) {}

	private DailyReportSections() {
	}

	public static List<Section> split(String markdown) {
		List<Section> sections = new ArrayList<>();
		if (markdown == null || markdown.isBlank()) {
			return sections;
		}
		Set<String> usedAnchors = new HashSet<>();
		String[] lines = markdown.split("\\R", -1);
		StringBuilder current = new StringBuilder();
		String currentTitle = "Report header";
		boolean currentIsHeader = true;
		boolean fenced = false;

		for (String line : lines) {
			String trimmed = line.trim();
			if (trimmed.startsWith("```") || trimmed.startsWith("~~~")) {
				fenced = !fenced;
			}
			if (!fenced && line.startsWith("## ")) {
				flush(sections, usedAnchors, current, currentTitle, currentIsHeader);
				current = new StringBuilder();
				currentTitle = displayTitle(line.substring(3));
				currentIsHeader = false;
			}
			current.append(line).append('\n');
		}
		flush(sections, usedAnchors, current, currentTitle, currentIsHeader);
		return sections;
	}

	/**
	 * Finds a section by exact anchor, by a unique anchor prefix or fragment (for example
	 * {@code executive-summary}), or by its leading number (for example {@code 5}).
	 */
	public static Optional<Section> find(List<Section> sections, String key) {
		if (key == null || key.isBlank()) {
			return Optional.empty();
		}
		String needle = slug(key);
		for (Section s : sections) {
			if (s.anchor().equals(needle)) {
				return Optional.of(s);
			}
		}
		if (needle.chars().allMatch(Character::isDigit)) {
			List<Section> numbered = sections.stream()
					.filter(s -> s.anchor().startsWith(needle + "-"))
					.toList();
			return numbered.size() == 1 ? Optional.of(numbered.get(0)) : Optional.empty();
		}
		List<Section> prefix = sections.stream().filter(s -> s.anchor().startsWith(needle)).toList();
		if (prefix.size() == 1) {
			return Optional.of(prefix.get(0));
		}
		List<Section> contains = sections.stream().filter(s -> s.anchor().contains(needle)).toList();
		return contains.size() == 1 ? Optional.of(contains.get(0)) : Optional.empty();
	}

	/**
	 * Shortens over-long cells of Markdown tables. Free-text columns such as mitigation reasons or User-Agent
	 * strings can carry attacker- or agent-authored text; limiting their length keeps AI context small and
	 * limits the room for embedded instructions.
	 */
	public static TruncatedMarkdown truncateLongTableCells(String markdown, int maxCellChars) {
		if (markdown == null || markdown.isEmpty() || maxCellChars < 8) {
			return new TruncatedMarkdown(markdown == null ? "" : markdown, 0);
		}
		int truncated = 0;
		StringBuilder out = new StringBuilder(markdown.length());
		String[] lines = markdown.split("\n", -1);
		for (int i = 0; i < lines.length; i++) {
			String line = lines[i];
			if (line.startsWith("|") && !isSeparatorRow(line)) {
				String[] parts = line.split("(?<!\\\\)\\|", -1);
				boolean changed = false;
				for (int p = 1; p < parts.length; p++) {
					String cell = parts[p].trim();
					if (cell.length() > maxCellChars) {
						int cut = maxCellChars;
						if (Character.isHighSurrogate(cell.charAt(cut - 1))) {
							cut--;
						}
						parts[p] = " " + cell.substring(0, cut) + "… [cell truncated] ";
						truncated++;
						changed = true;
					}
				}
				if (changed) {
					line = String.join("|", parts);
				}
			}
			out.append(line);
			if (i < lines.length - 1) {
				out.append('\n');
			}
		}
		return new TruncatedMarkdown(out.toString(), truncated);
	}

	static String slug(String text) {
		String lower = text.toLowerCase(Locale.ROOT);
		StringBuilder sb = new StringBuilder(lower.length());
		boolean lastDash = true;
		for (int i = 0; i < lower.length(); i++) {
			char c = lower.charAt(i);
			if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
				sb.append(c);
				lastDash = false;
			} else if (!lastDash) {
				sb.append('-');
				lastDash = true;
			}
		}
		int end = sb.length();
		while (end > 0 && sb.charAt(end - 1) == '-') {
			end--;
		}
		return sb.substring(0, end);
	}

	private static void flush(
			List<Section> sections, Set<String> usedAnchors, StringBuilder content, String title, boolean header) {
		String text = content.toString();
		if (text.isBlank()) {
			return;
		}
		String base = header ? HEADER_ANCHOR : slug(title);
		if (base.isEmpty()) {
			base = "section";
		}
		String anchor = base;
		int n = 2;
		while (!usedAnchors.add(anchor)) {
			anchor = base + "-" + n++;
		}
		sections.add(new Section(anchor, title, text.length(), text));
	}

	private static String displayTitle(String raw) {
		String cleaned = raw.trim().replaceAll("^[^\\p{L}\\p{N}]+", "").trim();
		return cleaned.isEmpty() ? raw.trim() : cleaned;
	}

	private static boolean isSeparatorRow(String line) {
		String stripped = line.replace("|", "").replace(":", "").replace("-", "").trim();
		return stripped.isEmpty() && line.contains("-");
	}
}
