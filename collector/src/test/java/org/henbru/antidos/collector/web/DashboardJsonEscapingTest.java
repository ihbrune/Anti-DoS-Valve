package org.henbru.antidos.collector.web;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;
import java.util.Map;
import org.junit.jupiter.api.Test;

class DashboardJsonEscapingTest {

	private final ObjectMapper mapper = JsonMapper.builder().build();

	@Test
	void scriptBreakoutSequencesAreEscapedButJsonRoundTripsUnchanged() throws Exception {
		String maliciousUa = "</script><script>alert(1)</script><!-- & \u2028\u2029";
		String json = DashboardController.escapeJsonForHtmlScript(
				mapper.writeValueAsString(Map.of("userAgent", maliciousUa)));

		assertFalse(json.contains("<"), json);
		assertFalse(json.contains(">"), json);
		assertFalse(json.contains("&"), json);
		assertFalse(json.contains("\u2028"), json);
		assertFalse(json.contains("\u2029"), json);
		assertTrue(json.contains("\\u003c/script\\u003e"), json);

		JsonNode parsed = mapper.readTree(json);
		assertEquals(maliciousUa, parsed.get("userAgent").asString());
	}

	@Test
	void jsonWithoutDangerousCharactersIsReturnedAsIs() {
		String json = "{\"a\":1,\"b\":\"plain\"}";

		assertSame(json, DashboardController.escapeJsonForHtmlScript(json));
		assertEquals("{}", DashboardController.escapeJsonForHtmlScript(null));
	}
}
