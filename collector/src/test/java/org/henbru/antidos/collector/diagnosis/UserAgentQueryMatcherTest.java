package org.henbru.antidos.collector.diagnosis;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.henbru.antidos.collector.diagnosis.UserAgentQueryMatcher.ParsedUaQuery;
import org.henbru.antidos.collector.storage.UserAgentMemoryRepository;
import org.junit.jupiter.api.Test;

class UserAgentQueryMatcherTest {

	@Test
	void testWindowsChromeReducedSummaryMatchesChromeAndHeadlessChromeOnly() {
		String chrome149Win10 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36";
		String headless149Win10 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/149.0.6668.90 Safari/537.36";
		String edge149Win10 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36 Edg/149.0.0.0";
		String opera149Win10 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36 OPR/115.0.0.0";
		String chrome148Win10 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36";
		String chrome149Mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36";

		ParsedUaQuery parsed = UserAgentQueryMatcher.parse("'Windows/10 (Chrome/149.0)'");
		assertTrue(parsed.reducedSummary());
		assertEquals("Windows/10 (Chrome/149.0)", parsed.cleanedQuery());
		assertFalse(parsed.sqlAnchorDisjunctions().isEmpty());

		assertTrue(UserAgentQueryMatcher.matchesCandidate(parsed, chrome149Win10));
		assertTrue(UserAgentQueryMatcher.matchesCandidate(parsed, headless149Win10));

		assertFalse(UserAgentQueryMatcher.matchesCandidate(parsed, edge149Win10));
		assertFalse(UserAgentQueryMatcher.matchesCandidate(parsed, opera149Win10));
		assertFalse(UserAgentQueryMatcher.matchesCandidate(parsed, chrome148Win10));
		assertFalse(UserAgentQueryMatcher.matchesCandidate(parsed, chrome149Mac));
	}

	@Test
	void testWindows11EdgeMatchesFrozenWindowsNt10() {
		String edge148Win = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36 Edg/148.0.2900.51";
		String chrome148Win = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36";

		ParsedUaQuery parsed = UserAgentQueryMatcher.parse("Windows/11 (Edge/148.0)");
		assertTrue(parsed.reducedSummary());
		assertTrue(UserAgentQueryMatcher.matchesCandidate(parsed, edge148Win));
		assertFalse(UserAgentQueryMatcher.matchesCandidate(parsed, chrome148Win));
	}

	@Test
	void testMacOsSafariRejectsChromeAndIphoneLikeMacOsX() {
		String macSafari182 = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15";
		String macChrome = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
		String iphoneSafari182 = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1";

		ParsedUaQuery parsed = UserAgentQueryMatcher.parse("Mac OS X/10.15 (Safari/18.2)");
		assertTrue(parsed.reducedSummary());
		assertTrue(UserAgentQueryMatcher.matchesCandidate(parsed, macSafari182));
		assertFalse(UserAgentQueryMatcher.matchesCandidate(parsed, macChrome));
		assertFalse(UserAgentQueryMatcher.matchesCandidate(parsed, iphoneSafari182));

		ParsedUaQuery clientHintMac = UserAgentQueryMatcher.parse("macOS/15 (Safari/18.2)");
		assertTrue(UserAgentQueryMatcher.matchesCandidate(clientHintMac, macSafari182));
	}

	@Test
	void testIosMobileSafariAndAndroidChromeMobile() {
		String iosSafari = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1";
		String androidChrome = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.6668.40 Mobile Safari/537.36";
		String desktopLinuxChrome = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36";

		ParsedUaQuery iosQuery = UserAgentQueryMatcher.parse("iOS/18.1 (Mobile Safari/18.1)");
		assertTrue(UserAgentQueryMatcher.matchesCandidate(iosQuery, iosSafari));
		assertFalse(UserAgentQueryMatcher.matchesCandidate(iosQuery, androidChrome));

		ParsedUaQuery androidQuery = UserAgentQueryMatcher.parse("Android/14 (Chrome Mobile/149.0)");
		assertTrue(UserAgentQueryMatcher.matchesCandidate(androidQuery, androidChrome));
		assertFalse(UserAgentQueryMatcher.matchesCandidate(androidQuery, desktopLinuxChrome));

		ParsedUaQuery linuxQuery = UserAgentQueryMatcher.parse("Linux (Chrome/149.0)");
		assertTrue(UserAgentQueryMatcher.matchesCandidate(linuxQuery, desktopLinuxChrome));
		assertFalse(UserAgentQueryMatcher.matchesCandidate(linuxQuery, androidChrome));
	}

	@Test
	void testExplicitHashParsing() {
		String ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) HeadlessChrome/149.0.6668.90";
		int hash32 = UserAgentMemoryRepository.computeUaHash32(ua);
		String hex = String.format("0x%08x", hash32);
		String ua0xHex = String.format("UA:0x%08x", hash32);
		String uaDec = "UA:" + hash32;

		assertEquals(hash32, UserAgentQueryMatcher.parseExplicitUaHash32(hex).orElseThrow());
		assertEquals(hash32, UserAgentQueryMatcher.parseExplicitUaHash32(ua0xHex).orElseThrow());
		assertEquals(hash32, UserAgentQueryMatcher.parseExplicitUaHash32(uaDec).orElseThrow());
		assertEquals(0x98af6905, UserAgentQueryMatcher.parseExplicitUaHash32("UA:98af6905").orElseThrow());

		ParsedUaQuery parsed = UserAgentQueryMatcher.parse(hex);
		assertTrue(parsed.explicitHash32().isPresent());
		assertTrue(UserAgentQueryMatcher.matchesCandidate(parsed, ua));
		assertFalse(UserAgentQueryMatcher.matchesCandidate(parsed, "OtherAgent/1.0"));
	}
}
