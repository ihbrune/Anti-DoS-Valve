package org.henbru.antidos.collector.diagnosis;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.OptionalInt;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.henbru.antidos.collector.aggregation.UserAgentClassifier;
import org.henbru.antidos.collector.model.UserAgentFamily;
import org.henbru.antidos.collector.storage.UserAgentMemoryRepository;

/**
 * Parses User-Agent search queries (full headers, reduced log summaries such as
 * {@code Windows/10 (Chrome/149.0)}, substrings, or explicit 32-bit hashes) into
 * semantic OS/browser/version clauses and SQL pre-filter anchor disjunctions.
 */
public final class UserAgentQueryMatcher {

	private static final Pattern HEX_HASH_PATTERN = Pattern.compile("^0x([0-9a-fA-F]{1,8})$");
	private static final Pattern UA_PREFIX_HEX_PATTERN = Pattern.compile("^ua:(?:0x)?([0-9a-fA-F]{8})$", Pattern.CASE_INSENSITIVE);
	private static final Pattern UA_PREFIX_0X_PATTERN = Pattern.compile("^ua:0x([0-9a-fA-F]{1,8})$", Pattern.CASE_INSENSITIVE);
	private static final Pattern UA_PREFIX_DEC_PATTERN = Pattern.compile("^ua:(-?\\d+)$", Pattern.CASE_INSENSITIVE);

	private static final Pattern SEGMENT_SPLIT_PATTERN = Pattern.compile("[();,]+");

	private static final int MAX_ANCHOR_GROUPS = 4;

	private UserAgentQueryMatcher() {
	}

	public record UaClause(
			String rawSegment,
			String labelLower,
			String normalizedVersion
	) {
	}

	public record ParsedUaQuery(
			String cleanedQuery,
			boolean emptyUaSentinel,
			OptionalInt explicitHash32,
			boolean reducedSummary,
			boolean mentionsAndroid,
			boolean mentionsAlternativeChromiumWrapper,
			List<UaClause> clauses,
			List<List<String>> sqlAnchorDisjunctions
	) {
	}

	/**
	 * Trims input and strips one pair of matching surrounding single or double quotes.
	 */
	public static String stripSurroundingQuotes(String rawInput) {
		if (rawInput == null) {
			return "";
		}
		String s = rawInput.trim();
		if (s.length() >= 2) {
			char first = s.charAt(0);
			char last = s.charAt(s.length() - 1);
			if ((first == '\'' && last == '\'') || (first == '"' && last == '"')) {
				s = s.substring(1, s.length() - 1).trim();
			}
		}
		return s;
	}

	/**
	 * Parses explicit 32-bit hash queries such as {@code 0x98af6905}, {@code UA:98af6905},
	 * {@code UA:0x98af6905}, or {@code UA:-1733334779}.
	 */
	public static OptionalInt parseExplicitUaHash32(String rawInput) {
		String s = stripSurroundingQuotes(rawInput);
		if (s.isEmpty()) {
			return OptionalInt.empty();
		}

		Matcher m0x = HEX_HASH_PATTERN.matcher(s);
		if (m0x.matches()) {
			return OptionalInt.of((int) Long.parseUnsignedLong(m0x.group(1), 16));
		}

		Matcher mUa0x = UA_PREFIX_0X_PATTERN.matcher(s);
		if (mUa0x.matches()) {
			return OptionalInt.of((int) Long.parseUnsignedLong(mUa0x.group(1), 16));
		}

		Matcher mUaDec = UA_PREFIX_DEC_PATTERN.matcher(s);
		if (mUaDec.matches()) {
			String numStr = mUaDec.group(1);
			// Distinguish 8-digit zero-padded hex (e.g. UA:00001234) from signed decimal ints
			boolean looksLikeZeroPaddedHex = numStr.length() == 8 && numStr.startsWith("0");
			if (!looksLikeZeroPaddedHex) {
				try {
					return OptionalInt.of(Integer.parseInt(numStr));
				} catch (NumberFormatException ignored) {
					// Fall through to hex check if 8 digits overflowed signed int
				}
			}
		}

		Matcher mUaHex = UA_PREFIX_HEX_PATTERN.matcher(s);
		if (mUaHex.matches()) {
			return OptionalInt.of((int) Long.parseUnsignedLong(mUaHex.group(1), 16));
		}

		return OptionalInt.empty();
	}

	/**
	 * Detects whether a cleaned User-Agent query looks like a condensed log summary
	 * (e.g. {@code Windows/10 (Chrome/149.0)}, {@code Mac OS X/10.15 (Safari/18.2)}).
	 */
	public static boolean looksLikeReducedSummary(String cleanedQuery) {
		if (cleanedQuery == null || cleanedQuery.isBlank()) {
			return false;
		}
		String lower = cleanedQuery.trim().toLowerCase(Locale.ROOT);
		if (lower.startsWith("mozilla/")) {
			return false;
		}
		int openParen = lower.indexOf('(');
		int closeParen = openParen >= 0 ? lower.indexOf(')', openParen + 1) : -1;
		if (openParen > 0 && closeParen > openParen) {
			String inside = lower.substring(openParen + 1, closeParen);
			if (inside.contains("/")) {
				return true;
			}
		}
		return lower.startsWith("windows/")
				|| lower.startsWith("windows ")
				|| lower.startsWith("mac os")
				|| lower.startsWith("macos/")
				|| lower.startsWith("macos ")
				|| lower.startsWith("ios/")
				|| lower.startsWith("ios ")
				|| lower.startsWith("ipados/")
				|| lower.startsWith("iphone")
				|| lower.startsWith("ipad")
				|| lower.startsWith("android/")
				|| lower.startsWith("android ")
				|| lower.startsWith("linux/")
				|| lower.startsWith("chrome os/")
				|| lower.startsWith("chrome os ");
	}

	/**
	 * Parses a raw User-Agent search string into structured clauses and SQL anchors.
	 */
	public static ParsedUaQuery parse(String rawInput) {
		String cleaned = stripSurroundingQuotes(rawInput);
		if (cleaned.isEmpty() || "<EMPTY>".equalsIgnoreCase(cleaned)) {
			return new ParsedUaQuery(
					cleaned,
					true,
					OptionalInt.empty(),
					false,
					false,
					false,
					List.of(),
					List.of());
		}

		OptionalInt explicitHash = parseExplicitUaHash32(cleaned);
		if (explicitHash.isPresent()) {
			return new ParsedUaQuery(
					cleaned,
					false,
					explicitHash,
					false,
					false,
					false,
					List.of(),
					List.of());
		}

		String cleanedLower = cleaned.toLowerCase(Locale.ROOT);
		boolean reduced = looksLikeReducedSummary(cleaned);
		boolean mentionsAndroid = cleanedLower.contains("android");
		boolean mentionsAltChromium = cleanedLower.contains("edge")
				|| cleanedLower.contains("edg")
				|| cleanedLower.contains("opera")
				|| cleanedLower.contains("opr")
				|| cleanedLower.contains("samsung")
				|| cleanedLower.contains("ucbrowser");

		List<UaClause> clauses = parseClauses(cleaned);
		List<List<String>> anchors = buildSqlAnchorDisjunctions(cleanedLower, clauses, reduced);

		return new ParsedUaQuery(
				cleaned,
				false,
				OptionalInt.empty(),
				reduced,
				mentionsAndroid,
				mentionsAltChromium,
				List.copyOf(clauses),
				anchors);
	}

	/**
	 * Evaluates whether a complete candidate {@code rawUserAgent} satisfies the parsed query.
	 */
	public static boolean matchesCandidate(ParsedUaQuery query, String candidateRawUa) {
		if (query == null) {
			return false;
		}
		if (query.emptyUaSentinel()) {
			return candidateRawUa == null
					|| candidateRawUa.isBlank()
					|| "<EMPTY>".equalsIgnoreCase(candidateRawUa.trim());
		}
		if (candidateRawUa == null || candidateRawUa.isBlank()) {
			return false;
		}
		if (query.explicitHash32().isPresent()) {
			return UserAgentMemoryRepository.computeUaHash32(candidateRawUa) == query.explicitHash32().getAsInt();
		}

		String candidateTrimmed = candidateRawUa.trim();
		String candidateLower = candidateTrimmed.toLowerCase(Locale.ROOT);
		String queryLower = query.cleanedQuery().toLowerCase(Locale.ROOT);

		if (candidateLower.contains(queryLower)) {
			return true;
		}

		if (query.clauses().isEmpty()) {
			return false;
		}

		for (UaClause clause : query.clauses()) {
			if (!matchesClause(clause, candidateTrimmed, candidateLower, query)) {
				return false;
			}
		}
		return true;
	}

	static String normalizeVersion(String rawVersion) {
		if (rawVersion == null) {
			return null;
		}
		String v = rawVersion.trim().replace('_', '.');
		if (v.isEmpty()) {
			return null;
		}
		while (v.endsWith(".0")) {
			String stripped = v.substring(0, v.length() - 2);
			if (stripped.isEmpty()) {
				break;
			}
			v = stripped;
		}
		return v;
	}

	private static List<UaClause> parseClauses(String cleaned) {
		String[] rawParts = SEGMENT_SPLIT_PATTERN.split(cleaned);
		List<UaClause> clauses = new ArrayList<>();
		for (String part : rawParts) {
			String trimmed = part.trim();
			if (trimmed.isEmpty()) {
				continue;
			}
			int slashIdx = trimmed.lastIndexOf('/');
			if (slashIdx > 0 && slashIdx < trimmed.length() - 1) {
				String right = trimmed.substring(slashIdx + 1).trim();
				if (!right.isEmpty() && Character.isDigit(right.charAt(0))) {
					String label = trimmed.substring(0, slashIdx).trim().toLowerCase(Locale.ROOT);
					String normVer = normalizeVersion(right);
					if (!label.isEmpty()) {
						clauses.add(new UaClause(trimmed, label, normVer));
						continue;
					}
				}
			}
			clauses.add(new UaClause(trimmed, trimmed.toLowerCase(Locale.ROOT), null));
		}
		return clauses;
	}

	private static List<List<String>> buildSqlAnchorDisjunctions(
			String cleanedLower,
			List<UaClause> clauses,
			boolean reducedSummary) {
		List<List<String>> groups = new ArrayList<>();

		if (!clauses.isEmpty() && (reducedSummary || clauses.size() > 1 || clauses.getFirst().normalizedVersion() != null)) {
			for (UaClause clause : clauses) {
				addClauseAnchors(clause, groups);
				if (groups.size() >= MAX_ANCHOR_GROUPS) {
					break;
				}
			}
		}

		if (groups.isEmpty()) {
			String[] words = cleanedLower.split("\\s+");
			for (String w : words) {
				String cleanWord = w.trim();
				if (cleanWord.length() >= 2) {
					groups.add(List.of(cleanWord));
					if (groups.size() >= MAX_ANCHOR_GROUPS) {
						break;
					}
				}
			}
			if (groups.isEmpty() && !cleanedLower.isBlank()) {
				groups.add(List.of(cleanedLower));
			}
		}

		if (groups.size() > MAX_ANCHOR_GROUPS) {
			return List.copyOf(groups.subList(0, MAX_ANCHOR_GROUPS));
		}
		return List.copyOf(groups);
	}

	private static void addClauseAnchors(UaClause clause, List<List<String>> groups) {
		String label = clause.labelLower();
		String ver = clause.normalizedVersion();

		if (isWindowsLabel(label)) {
			groups.add(List.of("windows", "win64", "win32", "winnt"));
			if (ver != null && groups.size() < MAX_ANCHOR_GROUPS) {
				if ("11".equals(ver) || ver.startsWith("11.")) {
					groups.add(List.of("10", "11"));
				} else if ("8.1".equals(ver)) {
					groups.add(List.of("6.3", "8.1"));
				} else if ("8".equals(ver)) {
					groups.add(List.of("6.2", "8"));
				} else if ("7".equals(ver)) {
					groups.add(List.of("6.1", "7"));
				} else {
					addVersionAnchorGroup(ver, groups);
				}
			}
			return;
		}

		if (isMacOsLabel(label)) {
			groups.add(List.of("macintosh", "mac os"));
			if (ver != null && groups.size() < MAX_ANCHOR_GROUPS) {
				Integer major = parseMajorVersion(ver);
				if (major != null && major >= 11) {
					Set<String> opts = new LinkedHashSet<>();
					addVersionVariants(ver, opts);
					opts.add("10_15");
					opts.add("10.15");
					groups.add(List.copyOf(opts));
				} else {
					addVersionAnchorGroup(ver, groups);
				}
			}
			return;
		}

		if (isIosLabel(label)) {
			groups.add(List.of("iphone", "ipad", "ipod", "cpu os"));
			if (ver != null && groups.size() < MAX_ANCHOR_GROUPS) {
				addVersionAnchorGroup(ver, groups);
			}
			return;
		}

		if (isAndroidLabel(label)) {
			groups.add(List.of("android"));
			if (ver != null && groups.size() < MAX_ANCHOR_GROUPS) {
				addVersionAnchorGroup(ver, groups);
			}
			return;
		}

		if (isLinuxLabel(label)) {
			groups.add(List.of("linux", "x11", "ubuntu"));
			return;
		}

		if (isChromeOsLabel(label)) {
			groups.add(List.of("cros"));
			return;
		}

		if (isChromeLabel(label)) {
			groups.add(List.of("chrome/", "crios/", "chromium/"));
			if (ver != null && groups.size() < MAX_ANCHOR_GROUPS) {
				addVersionAnchorGroup(ver, groups);
			}
			return;
		}

		if (isEdgeLabel(label)) {
			groups.add(List.of("edg/", "edga/", "edgios/", "edge/"));
			if (ver != null && groups.size() < MAX_ANCHOR_GROUPS) {
				addVersionAnchorGroup(ver, groups);
			}
			return;
		}

		if (isFirefoxLabel(label)) {
			groups.add(List.of("firefox/", "fxios/"));
			if (ver != null && groups.size() < MAX_ANCHOR_GROUPS) {
				addVersionAnchorGroup(ver, groups);
			}
			return;
		}

		if (isSafariLabel(label)) {
			groups.add(List.of("safari/"));
			if (ver != null && groups.size() < MAX_ANCHOR_GROUPS) {
				addVersionAnchorGroup(ver, groups);
			}
			return;
		}

		if (isOperaLabel(label)) {
			groups.add(List.of("opr/", "opera/", "opera "));
			if (ver != null && groups.size() < MAX_ANCHOR_GROUPS) {
				addVersionAnchorGroup(ver, groups);
			}
			return;
		}

		if (isSamsungLabel(label)) {
			groups.add(List.of("samsungbrowser/"));
			if (ver != null && groups.size() < MAX_ANCHOR_GROUPS) {
				addVersionAnchorGroup(ver, groups);
			}
			return;
		}

		// Generic product / token clause
		if (label.length() >= 2) {
			groups.add(List.of(label));
		}
		if (ver != null && groups.size() < MAX_ANCHOR_GROUPS) {
			addVersionAnchorGroup(ver, groups);
		}
	}

	private static void addVersionAnchorGroup(String ver, List<List<String>> groups) {
		Set<String> opts = new LinkedHashSet<>();
		addVersionVariants(ver, opts);
		if (!opts.isEmpty()) {
			groups.add(List.copyOf(opts));
		}
	}

	private static void addVersionVariants(String ver, Set<String> out) {
		if (ver == null || ver.isBlank()) {
			return;
		}
		out.add(ver);
		if (ver.contains(".")) {
			out.add(ver.replace('.', '_'));
		}
	}

	private static boolean matchesClause(
			UaClause clause,
			String candidateRaw,
			String candidateLower,
			ParsedUaQuery query) {
		String label = clause.labelLower();
		String ver = clause.normalizedVersion();

		if (isWindowsLabel(label)) {
			return matchesWindowsClause(ver, candidateLower);
		}
		if (isMacOsLabel(label)) {
			return matchesMacOsClause(ver, candidateLower);
		}
		if (isIosLabel(label)) {
			return matchesIosClause(ver, candidateLower);
		}
		if (isAndroidLabel(label)) {
			return matchesAndroidClause(ver, candidateLower);
		}
		if (isLinuxLabel(label)) {
			boolean hasLinux = candidateLower.contains("linux")
					|| candidateLower.contains("x11")
					|| candidateLower.contains("ubuntu");
			return hasLinux && (query.mentionsAndroid() || !candidateLower.contains("android"));
		}
		if (isChromeOsLabel(label)) {
			if (!candidateLower.contains("cros")) {
				return false;
			}
			return ver == null || containsVersionToken(candidateLower, ver);
		}
		if (isChromeLabel(label)) {
			return matchesChromeClause(label, ver, candidateLower, query);
		}
		if (isEdgeLabel(label)) {
			return matchesEdgeClause(label, ver, candidateLower);
		}
		if (isFirefoxLabel(label)) {
			return matchesFirefoxClause(label, ver, candidateLower);
		}
		if (isSafariLabel(label)) {
			return matchesSafariClause(label, ver, candidateRaw, candidateLower);
		}
		if (isOperaLabel(label)) {
			return matchesOperaClause(ver, candidateLower);
		}
		if (isSamsungLabel(label)) {
			return matchesPrefixListVersion(candidateLower, ver, List.of("samsungbrowser/"));
		}

		return matchesGenericClause(label, ver, candidateLower);
	}

	private static boolean matchesWindowsClause(String ver, String candidateLower) {
		boolean hasWindows = candidateLower.contains("windows")
				|| candidateLower.contains("win64")
				|| candidateLower.contains("win32")
				|| candidateLower.contains("winnt");
		if (!hasWindows) {
			return false;
		}
		if (ver == null) {
			return true;
		}
		return switch (ver) {
			case "10" -> matchesPrefixListVersion(candidateLower, "10", List.of("windows nt ", "windows "));
			case "11" -> matchesPrefixListVersion(candidateLower, "10", List.of("windows nt ", "windows "))
					|| matchesPrefixListVersion(candidateLower, "11", List.of("windows nt ", "windows "));
			case "8.1" -> matchesPrefixListVersion(candidateLower, "6.3", List.of("windows nt "))
					|| matchesPrefixListVersion(candidateLower, "8.1", List.of("windows "));
			case "8" -> matchesPrefixListVersion(candidateLower, "6.2", List.of("windows nt "))
					|| matchesPrefixListVersion(candidateLower, "8", List.of("windows "));
			case "7" -> matchesPrefixListVersion(candidateLower, "6.1", List.of("windows nt "))
					|| matchesPrefixListVersion(candidateLower, "7", List.of("windows "));
			default -> matchesPrefixListVersion(candidateLower, ver, List.of("windows nt ", "windows ", "winnt "));
		};
	}

	private static boolean matchesMacOsClause(String ver, String candidateLower) {
		boolean hasMac = candidateLower.contains("macintosh")
				|| (candidateLower.contains("mac os") && !candidateLower.contains("like mac os"));
		if (!hasMac) {
			return false;
		}
		if (ver == null) {
			return true;
		}
		if (matchesPrefixListVersion(candidateLower, ver, List.of("mac os x ", "mac os ", "macos/", "macos "))) {
			return true;
		}
		Integer major = parseMajorVersion(ver);
		if (major != null && major >= 11) {
			return matchesPrefixListVersion(candidateLower, "10.15", List.of("mac os x ", "mac os "));
		}
		return false;
	}

	private static boolean matchesIosClause(String ver, String candidateLower) {
		boolean hasIos = candidateLower.contains("iphone")
				|| candidateLower.contains("ipad")
				|| candidateLower.contains("ipod")
				|| candidateLower.contains("cpu os");
		if (!hasIos) {
			return false;
		}
		if (ver == null) {
			return true;
		}
		return matchesPrefixListVersion(candidateLower, ver,
				List.of("iphone os ", "cpu os ", "ios/", "ios ", "ipados/", "ipados "));
	}

	private static boolean matchesAndroidClause(String ver, String candidateLower) {
		if (!candidateLower.contains("android")) {
			return false;
		}
		if (ver == null) {
			return true;
		}
		return matchesPrefixListVersion(candidateLower, ver, List.of("android ", "android/"));
	}

	private static boolean matchesChromeClause(
			String label,
			String ver,
			String candidateLower,
			ParsedUaQuery query) {
		if (!query.mentionsAlternativeChromiumWrapper() && containsAlternativeChromiumWrapper(candidateLower)) {
			return false;
		}
		if (label.contains("headless") && !candidateLower.contains("headless")) {
			return false;
		}
		if (label.contains("mobile") && !hasMobileIndicator(candidateLower, "crios/")) {
			return false;
		}
		List<String> prefixes = List.of("chrome/", "crios/", "chromium/", "headlesschrome/");
		if (ver == null) {
			return prefixes.stream().anyMatch(candidateLower::contains);
		}
		return matchesPrefixListVersion(candidateLower, ver, prefixes);
	}

	private static boolean matchesEdgeClause(String label, String ver, String candidateLower) {
		if (label.contains("mobile") && !hasMobileIndicator(candidateLower, "edga/", "edgios/")) {
			return false;
		}
		List<String> prefixes = List.of("edg/", "edga/", "edgios/", "edge/");
		if (ver == null) {
			return prefixes.stream().anyMatch(candidateLower::contains);
		}
		return matchesPrefixListVersion(candidateLower, ver, prefixes);
	}

	private static boolean matchesFirefoxClause(String label, String ver, String candidateLower) {
		if ((label.contains("mobile") || label.contains("ios"))
				&& !hasMobileIndicator(candidateLower, "fxios/", "ipad")) {
			return false;
		}
		List<String> prefixes = List.of("firefox/", "fxios/");
		if (ver == null) {
			return prefixes.stream().anyMatch(candidateLower::contains);
		}
		return matchesPrefixListVersion(candidateLower, ver, prefixes);
	}

	private static boolean matchesSafariClause(
			String label,
			String ver,
			String candidateRaw,
			String candidateLower) {
		UserAgentFamily fam = UserAgentClassifier.classify(candidateRaw);
		if (fam != UserAgentFamily.SAFARI_DESKTOP && fam != UserAgentFamily.SAFARI_MOBILE) {
			return false;
		}
		if (label.contains("mobile") && fam != UserAgentFamily.SAFARI_MOBILE) {
			return false;
		}
		if (ver == null) {
			return true;
		}
		return matchesPrefixListVersion(candidateLower, ver, List.of("version/", "safari/"));
	}

	private static boolean matchesOperaClause(String ver, String candidateLower) {
		List<String> prefixes = List.of("opr/", "opera/");
		if (ver == null) {
			return prefixes.stream().anyMatch(candidateLower::contains) || candidateLower.contains("opera ");
		}
		if (matchesPrefixListVersion(candidateLower, ver, prefixes)) {
			return true;
		}
		return candidateLower.contains("opera")
				&& matchesPrefixListVersion(candidateLower, ver, List.of("version/", "opera "));
	}

	private static boolean matchesGenericClause(String label, String ver, String candidateLower) {
		String[] tokens = label.split("\\s+");
		for (String token : tokens) {
			if (!token.isEmpty() && !candidateLower.contains(token)) {
				return false;
			}
		}
		if (ver == null) {
			return true;
		}
		if (matchesPrefixListVersion(candidateLower, ver, List.of(label + "/", label + " "))) {
			return true;
		}
		return containsVersionToken(candidateLower, ver);
	}

	private static boolean containsAlternativeChromiumWrapper(String candidateLower) {
		return candidateLower.contains("edg/")
				|| candidateLower.contains("edga/")
				|| candidateLower.contains("edgios/")
				|| candidateLower.contains("edge/")
				|| candidateLower.contains("opr/")
				|| candidateLower.contains("opera/")
				|| candidateLower.contains("samsungbrowser/")
				|| candidateLower.contains("ucbrowser/");
	}

	private static boolean hasMobileIndicator(String candidateLower, String... extraMarkers) {
		if (candidateLower.contains("mobile")
				|| candidateLower.contains("android")
				|| candidateLower.contains("iphone")) {
			return true;
		}
		for (String marker : extraMarkers) {
			if (candidateLower.contains(marker)) {
				return true;
			}
		}
		return false;
	}

	private static boolean matchesPrefixListVersion(
			String candidateLower,
			String normVersion,
			List<String> prefixes) {
		for (String prefix : prefixes) {
			int from = 0;
			while (true) {
				int idx = candidateLower.indexOf(prefix, from);
				if (idx < 0) {
					break;
				}
				int verStart = idx + prefix.length();
				if (matchesVersionAt(candidateLower, verStart, normVersion)) {
					return true;
				}
				from = idx + 1;
			}
		}
		return false;
	}

	private static boolean containsVersionToken(String candidateLower, String normVersion) {
		int len = candidateLower.length();
		for (int i = 0; i < len; i++) {
			if (i > 0 && Character.isDigit(candidateLower.charAt(i - 1))) {
				continue;
			}
			if (matchesVersionAt(candidateLower, i, normVersion)) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Matches {@code normVersion} at {@code startIndex} in {@code candidateLower}, treating
	 * {@code '.'} and {@code '_'} as equivalent and requiring a non-digit boundary immediately after.
	 */
	static boolean matchesVersionAt(String candidateLower, int startIndex, String normVersion) {
		if (normVersion == null || normVersion.isEmpty()) {
			return true;
		}
		int vLen = normVersion.length();
		if (startIndex < 0 || startIndex + vLen > candidateLower.length()) {
			return false;
		}
		for (int i = 0; i < vLen; i++) {
			char vc = normVersion.charAt(i);
			char cc = candidateLower.charAt(startIndex + i);
			if (vc == '.') {
				if (cc != '.' && cc != '_') {
					return false;
				}
			} else if (vc != cc) {
				return false;
			}
		}
		int afterIdx = startIndex + vLen;
		if (afterIdx < candidateLower.length()) {
			char after = candidateLower.charAt(afterIdx);
			if (after >= '0' && after <= '9') {
				return false;
			}
		}
		return true;
	}

	private static Integer parseMajorVersion(String normVersion) {
		if (normVersion == null || normVersion.isEmpty()) {
			return null;
		}
		int dotIdx = normVersion.indexOf('.');
		String majorPart = dotIdx > 0 ? normVersion.substring(0, dotIdx) : normVersion;
		try {
			return Integer.valueOf(majorPart);
		} catch (NumberFormatException e) {
			return null;
		}
	}

	private static boolean isWindowsLabel(String label) {
		return "windows".equals(label) || "win".equals(label) || "windows nt".equals(label);
	}

	private static boolean isMacOsLabel(String label) {
		return "mac os x".equals(label) || "macos".equals(label) || "mac os".equals(label) || "macintosh".equals(label);
	}

	private static boolean isIosLabel(String label) {
		return "ios".equals(label) || "iphone os".equals(label) || "iphone".equals(label)
				|| "ipad".equals(label) || "ipados".equals(label);
	}

	private static boolean isAndroidLabel(String label) {
		return "android".equals(label);
	}

	private static boolean isLinuxLabel(String label) {
		return "linux".equals(label) || "ubuntu".equals(label) || "x11".equals(label);
	}

	private static boolean isChromeOsLabel(String label) {
		return "chrome os".equals(label) || "cros".equals(label) || "chromeos".equals(label);
	}

	private static boolean isChromeLabel(String label) {
		return "chrome".equals(label)
				|| "chrome mobile".equals(label)
				|| "chrome mobile ios".equals(label)
				|| "chromium".equals(label)
				|| "headlesschrome".equals(label)
				|| "headless chrome".equals(label);
	}

	private static boolean isEdgeLabel(String label) {
		return "edge".equals(label) || "edg".equals(label) || "edge mobile".equals(label) || "microsoft edge".equals(label);
	}

	private static boolean isFirefoxLabel(String label) {
		return "firefox".equals(label)
				|| "firefox mobile".equals(label)
				|| "firefox ios".equals(label)
				|| "mozilla firefox".equals(label);
	}

	private static boolean isSafariLabel(String label) {
		return "safari".equals(label) || "mobile safari".equals(label);
	}

	private static boolean isOperaLabel(String label) {
		return "opera".equals(label) || "opera mobile".equals(label) || "opr".equals(label);
	}

	private static boolean isSamsungLabel(String label) {
		return "samsung browser".equals(label) || "samsungbrowser".equals(label) || "samsung internet".equals(label);
	}
}
