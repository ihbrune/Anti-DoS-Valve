package org.henbru.antidos.collector.security;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;

class RequestPathFirewallFilterTest {

	@ParameterizedTest
	@ValueSource(strings = {
			"/",
			"/login",
			"/logout",
			"/events",
			"/offenders",
			"/notifications",
			"/notifications/targets/42/test",
			"/reports/2026-12-31",
			"/api/v1/fleet",
			"/api/v1/notes",
			"/api/v1/mitigation/123/revoke",
			"/mcp",
			"/css/collector.css",
			"/js/htmx.min.js",
			"/js/chart.umd.min.js",
			"/favicon.ico",
			"/server/edge-01.example.com/valves/TEST%20VALVE/delete",
			"/api/v1/valves/SUBNET%20MONITORING%20VALVE",
			"/offenders/198.51.100.42",
			"/offenders/2001:db8::1",
			"/notes/v2.4.0-rc1",
			"/docs/setup..guide", // dots inside a filename (not a '..' path segment) are harmless
			"/files/.hidden-config", // leading dot in a filename (not '.' segment) is harmless
			"/search/a%2Bb%20c" // encoded '+' and space
	})
	void allowsHarmlessCanonicalPaths(String path) {
		assertNull(RequestPathFirewallFilter.validateRawRequestUri(path),
				() -> "Expected harmless path to be allowed: " + path);
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"",
			"api/v1/fleet",
			"relative/path"
	})
	void rejectsNullOrNonLeadingSlashPaths(String path) {
		assertNotNull(RequestPathFirewallFilter.validateRawRequestUri(path));
		assertNotNull(RequestPathFirewallFilter.validateRawRequestUri(null));
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"/api/v1;x=1/fleet",
			"/mcp;a=b",
			"/login;x=.css",
			"/notifications;jsessionid=ABC123DEF456",
			"/api/v1/fleet;",
			"/api/v1%3bx=1/fleet",
			"/mcp%3Bfoo=bar"
	})
	void rejectsSemicolonAndMatrixParameters(String path) {
		assertNotNull(RequestPathFirewallFilter.validateRawRequestUri(path),
				() -> "Expected matrix parameter path to be rejected: " + path);
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"/..",
			"/.",
			"/../api/v1/fleet",
			"/./api/v1/fleet",
			"/css/../api/v1/fleet",
			"/css/./style.css",
			"/api/v1/..",
			"/api/v1/.",
			"/%2e/api/v1/fleet",
			"/%2E/api/v1/fleet",
			"/%2e%2e/api/v1/fleet",
			"/%2E%2E/api/v1/fleet",
			"/css/%2e./api/v1/fleet",
			"/css/.%2e/api/v1/fleet"
	})
	void rejectsDotSegmentsAndEncodedDots(String path) {
		assertNotNull(RequestPathFirewallFilter.validateRawRequestUri(path),
				() -> "Expected dot-segment / traversal path to be rejected: " + path);
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"//",
			"//api/v1/fleet",
			"/api//v1/fleet",
			"/api/v1/fleet//",
			"/api%2fv1/fleet",
			"/api%2Fv1/fleet",
			"/api\\v1\\fleet",
			"/api/v1%5cfleet",
			"/api/v1%5Cfleet"
	})
	void rejectsDoubleSlashesEncodedSlashesAndBackslashes(String path) {
		assertNotNull(RequestPathFirewallFilter.validateRawRequestUri(path),
				() -> "Expected slash/backslash confusion path to be rejected: " + path);
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"/api/v1%252ffleet",
			"/api/v1%252e%252e/secret",
			"/mcp%253bx=1",
			"/api/v1%",
			"/api/v1%2",
			"/api/v1%ZZ/fleet"
	})
	void rejectsDoubleEncodingAndMalformedPercentEscapes(String path) {
		assertNotNull(RequestPathFirewallFilter.validateRawRequestUri(path),
				() -> "Expected double-encoded or malformed percent escape to be rejected: " + path);
	}

	@ParameterizedTest
	@ValueSource(strings = {
			"/api/v1%00/fleet",
			"/api/v1%0d%0a/fleet",
			"/api/v1%09/fleet",
			"/api/v1%1f/fleet",
			"/api/v1%7f/fleet",
			"/api/v1%7F/fleet",
			"/api/v1\u0000/fleet",
			"/api/v1\r\n/fleet",
			"/api/v1\u007f/fleet"
	})
	void rejectsControlCharactersAndNullBytes(String path) {
		assertNotNull(RequestPathFirewallFilter.validateRawRequestUri(path),
				() -> "Expected control-character path to be rejected: " + path);
	}

	@Test
	void canonicalPathDecodesPercentEncodedLettersAndStripsContextAndMatrixParams() {
		MockHttpServletRequest encodedApi = new MockHttpServletRequest("GET", "/%61pi/v1/fleet");
		assertEquals("/api/v1/fleet", RequestPathFirewallFilter.canonicalPath(encodedApi));

		MockHttpServletRequest encodedMcp = new MockHttpServletRequest("POST", "/%6dcp");
		assertEquals("/mcp", RequestPathFirewallFilter.canonicalPath(encodedMcp));

		MockHttpServletRequest withContext = new MockHttpServletRequest("GET", "/collector/api/v1/valves/TEST%20VALVE");
		withContext.setContextPath("/collector");
		assertEquals("/api/v1/valves/TEST VALVE", RequestPathFirewallFilter.canonicalPath(withContext));

		assertEquals("/api/v1/fleet",
				RequestPathFirewallFilter.decodeAndStripMatrixParams("/api/v1;x=1/fleet;jsessionid=123"));
	}
}
