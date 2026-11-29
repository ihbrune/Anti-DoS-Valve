package org.henbru.antidos.collector.util;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.Test;

class UntrustedTextTest {

	@Test
	void valveSanitizedValuesPassThroughUnchanged() {
		String ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36";
		assertEquals(ua, UntrustedText.userAgent(ua));
		assertEquals("/portal/course/catalog;jsessionid=abc", UntrustedText.uri("/portal/course/catalog;jsessionid=abc"));
		assertEquals("GET", UntrustedText.method("GET"));
	}

	@Test
	void htmlSignificantCharactersArePreservedAsForensicEvidence() {
		String ua = "</script><img src=x onerror=\"alert(1)\"> & `tick`";
		assertEquals(ua, UntrustedText.userAgent(ua));
	}

	@Test
	void controlCharactersAndNonAsciiAreRemoved() {
		assertEquals("abcdef", UntrustedText.userAgent("abc\r\n\u0000\u202edef\u00e9"));
		assertEquals("/a/b", UntrustedText.uri("/a\t/b\u2028"));
	}

	@Test
	void blankAndNullBecomeNull() {
		assertNull(UntrustedText.userAgent(null));
		assertNull(UntrustedText.userAgent("   "));
		assertNull(UntrustedText.userAgent("\r\n"));
		assertNull(UntrustedText.uri(null));
		assertNull(UntrustedText.method(""));
		assertNull(UntrustedText.method("123"));
	}

	@Test
	void lengthIsCapped() {
		assertEquals(UntrustedText.MAX_USER_AGENT_CHARS, UntrustedText.userAgent("a".repeat(5000)).length());
		assertEquals(UntrustedText.MAX_URI_CHARS, UntrustedText.uri("/".repeat(5000)).length());
		assertEquals(UntrustedText.MAX_METHOD_CHARS, UntrustedText.method("g".repeat(100)).length());
	}

	@Test
	void methodIsUpperCasedAndStrippedToLetters() {
		assertEquals("GET", UntrustedText.method(" get\r\n"));
		assertEquals("POST", UntrustedText.method("po-st1"));
	}
}
