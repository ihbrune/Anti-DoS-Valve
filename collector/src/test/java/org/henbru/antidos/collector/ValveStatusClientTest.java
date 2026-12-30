package org.henbru.antidos.collector;

import tools.jackson.databind.ObjectMapper;
import org.henbru.antidos.collector.model.ValveDetailsDto;
import org.henbru.antidos.collector.model.ValveOverviewDto;
import org.henbru.antidos.collector.poller.ValveStatusClient;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ValveStatusClientTest {

	private final ObjectMapper objectMapper = ValveStatusClient.createDefaultObjectMapper();

	@Test
	void testParseOverviewJson() throws Exception {
		String json = """
				{
				  "serverTime": "2026-10-17T10:30:00Z",
				  "valves": [
				    {
				      "monitorName": "STATUS VALVE",
				      "pipelineOrder": 1,
				      "monitorMode": "BLOCKING",
				      "simulationMode": false,
				      "serverWideBlocking": false,
				      "allowedRequestsPerSlot": 50,
				      "slotLength": 60,
				      "numberOfSlots": 5,
				      "currentActiveCounters": 10,
				      "currentBlockedCounters": 2,
				      "currentSlotKey": 174620,
				      "lastCompletedSlotKey": 174619,
				      "totalRequests": 5000,
				      "previousTotalRequests": 450,
				      "previousActiveCounters": 12,
				      "previousBlockedCounters": 2
				    }
				  ]
				}
				""";

		ValveOverviewDto dto = objectMapper.readValue(json, ValveOverviewDto.class);
		assertNotNull(dto);
		assertEquals("2026-10-17T10:30:00Z", dto.serverTime());
		assertNotNull(dto.valves());
		assertEquals(1, dto.valves().size());

		ValveOverviewDto.ValveSummaryDto v = dto.valves().getFirst();
		assertEquals("STATUS VALVE", v.monitorName());
		assertEquals(174620L, v.currentSlotKey());
		assertEquals(174619L, v.lastCompletedSlotKey());
		assertEquals(2, v.currentBlockedCounters());
		assertEquals(450L, v.previousTotalRequests());
	}

	@Test
	void testParseDetailsJson() throws Exception {
		String json = """
				{
				  "serverTime": "2026-10-17T10:30:00Z",
				  "valve": {
				    "monitorName": "STATUS VALVE",
				    "currentSlotKey": 174620,
				    "lastCompletedSlotKey": 174619,
				    "slotLength": 60,
				    "numberOfSlots": 5
				  },
				  "selectedSlot": {
				    "type": "previous",
				    "index": 4,
				    "slotKey": 174619,
				    "isCurrent": false,
				    "startTime": "2026-10-17T10:29:00Z",
				    "endTime": "2026-10-17T10:30:00Z",
				    "totalRequests": 1200,
				    "activeCounters": 40,
				    "blockedCounters": 2
				  },
				  "totalBlockedClients": 2,
				  "blockedLimit": "all",
				  "blockedClients": [
				    {
				      "key": "198.51.100.25",
				      "count": 75,
				      "retained": 10,
				      "locked": true,
				      "lastUpdate": "2026-10-17T10:29:45Z"
				    },
				    {
				      "key": "203.0.113.88",
				      "count": 60,
				      "retained": 0,
				      "locked": true,
				      "lastUpdate": "2026-10-17T10:29:50Z"
				    }
				  ]
				}
				""";

		ValveDetailsDto dto = objectMapper.readValue(json, ValveDetailsDto.class);
		assertNotNull(dto);
		assertNotNull(dto.selectedSlot());
		assertEquals("previous", dto.selectedSlot().type());
		assertEquals(174619L, dto.selectedSlot().slotKey());
		assertEquals(1200L, dto.selectedSlot().totalRequests());

		assertEquals(2, dto.totalBlockedClients());
		assertEquals("all", dto.blockedLimit());
		assertNotNull(dto.blockedClients());
		assertEquals(2, dto.blockedClients().size());
		assertEquals("198.51.100.25", dto.blockedClients().getFirst().key());
		assertEquals(75, dto.blockedClients().getFirst().count());
		assertTrue(dto.blockedClients().getFirst().locked());
	}

	@Test
	void testFormatErrorMessageConnectException() {
		java.net.ConnectException ce = new java.net.ConnectException(null);
		String msg = ValveStatusClient.formatErrorMessage(ce);
		assertTrue(msg.contains("Connection refused"), "Should indicate connection refused");
		assertTrue(msg.contains("port incorrect"), "Should mention port incorrect");

		java.io.IOException wrapped = new java.io.IOException(null, ce);
		String wrappedMsg = ValveStatusClient.formatErrorMessage(wrapped);
		assertTrue(wrappedMsg.contains("Connection refused"), "Wrapped ConnectException should be detected");
	}

	@Test
	void testFormatErrorMessageUnknownHost() {
		java.net.UnknownHostException uhe = new java.net.UnknownHostException("invalid-host.local");
		String msg = ValveStatusClient.formatErrorMessage(uhe);
		assertTrue(msg.contains("Host not found"), "Should indicate host not found");
		assertTrue(msg.contains("invalid-host.local"), "Should include host name");
	}

	@Test
	void testFormatErrorMessageNullMessageFallback() {
		Exception ex = new RuntimeException((String) null);
		String msg = ValveStatusClient.formatErrorMessage(ex);
		assertEquals("RuntimeException", msg, "Should fall back to simple class name instead of 'null'");
	}

	@Test
	void testDeserializeDetailsJsonWithDeltaFields() throws Exception {
		String json = """
				{
				  "serverTime": "2026-10-21T12:00:00Z",
				  "valve": {
				    "monitorName": "DELTA_VALVE",
				    "currentSlotKey": 500,
				    "lastCompletedSlotKey": 499,
				    "slotLength": 60,
				    "numberOfSlots": 5
				  },
				  "selectedSlot": {
				    "type": "current",
				    "index": 0,
				    "slotKey": 500,
				    "isCurrent": true,
				    "startTime": "2026-10-21T12:00:00Z",
				    "endTime": "2026-10-21T12:01:00Z",
				    "totalRequests": 250,
				    "activeCounters": 50,
				    "blockedCounters": 1
				  },
				  "blockedLimit": 50,
				  "totalBlockedClients": 1,
				  "maxBlockedOrder": 9876543210,
				  "sinceBlockedOrder": 9876540000,
				  "blockedClients": [
				    {
				      "key": "10.0.0.99",
				      "count": 55,
				      "retained": 0,
				      "effective": 55,
				      "limit": 50,
				      "status": "BLOCKED"
				    }
				  ],
				  "activeLimit": 50,
				  "totalActiveClients": 50,
				  "maxActiveOrder": 1234567890123,
				  "sinceActiveOrder": 1234567800000,
				  "activeMinCount": 2,
				  "topActiveClients": [
				    {
				      "key": "192.168.10.5",
				      "count": 12,
				      "retained": 0,
				      "effective": 12,
				      "limit": 50,
				      "quotaPercent": 24
				    }
				  ]
				}
				""";

		ValveDetailsDto dto = objectMapper.readValue(json, ValveDetailsDto.class);
		assertNotNull(dto);
		assertEquals(9876543210L, dto.maxBlockedOrder());
		assertEquals(9876540000L, dto.sinceBlockedOrder());
		assertEquals(1234567890123L, dto.maxActiveOrder());
		assertEquals(1234567800000L, dto.sinceActiveOrder());
		assertEquals(2, dto.activeMinCount());
		assertEquals(50, dto.totalActiveClients());

		assertNotNull(dto.topActiveClients());
		assertEquals(1, dto.topActiveClients().size());
		ValveDetailsDto.ActiveClientDto activeClient = dto.topActiveClients().getFirst();
		assertEquals("192.168.10.5", activeClient.key());
		assertEquals(12, activeClient.count());
		assertEquals(12, activeClient.effective());
		assertEquals(24, activeClient.quotaPercent());
	}

	@Test
	void testParseMitigationCommandResponseWithGuardrails() throws Exception {
		String json = """
				{
				  "status": "OK",
				  "valve": "TEST-VALVE",
				  "action": "upsert",
				  "dynamicBlocksActiveCount": 3,
				  "dynamicRulesRevision": 123456789,
				  "dynamicBlocksBlockedRequests": 42,
				  "ttlCappedCount": 1,
				  "mitigationMaxTtlSeconds": 3600,
				  "mitigationMaxActiveBlocks": 100
				}
				""";
		ValveStatusClient.MitigationCommandResponse resp =
				objectMapper.readValue(json, ValveStatusClient.MitigationCommandResponse.class);
		assertNotNull(resp);
		assertEquals("OK", resp.status());
		assertEquals("TEST-VALVE", resp.valve());
		assertEquals(3, resp.activeCount());
		assertEquals(123456789L, resp.revision());
		assertEquals(42L, resp.dynamicBlocksBlockedRequests());
		assertEquals(1, resp.dynamicRulesHashVersionOrDefault(), "Missing dynamicRulesHashVersion must fallback to 1");
		assertEquals(1, resp.ttlCappedCountOrDefault());
		assertEquals(3600, resp.mitigationMaxTtlSecondsOrDefault());
		assertEquals(100, resp.mitigationMaxActiveBlocksOrDefault());
	}

	@Test
	void testParseOverviewJsonWithMitigationGuardrails() throws Exception {
		String json = """
				{
				  "serverTime": "2026-11-08T13:00:00Z",
				  "valves": [
				    {
				      "monitorName": "GUARDRAIL-VALVE",
				      "pipelineOrder": 1,
				      "monitorMode": "BLOCKING",
				      "simulationMode": false,
				      "serverWideBlocking": false,
				      "allowedRequestsPerSlot": 50,
				      "slotLength": 60,
				      "numberOfSlots": 5,
				      "dynamicMitigationEnabled": true,
				      "mitigationUri": "/antidos-mitigate",
				      "dynamicBlocksActiveCount": 5,
				      "dynamicBlocksBlockedRequests": 100,
				      "dynamicRulesRevision": 9999,
				      "mitigationMinPrefixV4": 24,
				      "mitigationMinPrefixV6": 48,
				      "mitigationMaxTtlSeconds": 7200,
				      "mitigationMaxActiveBlocks": 250
				    }
				  ]
				}
				""";
		ValveOverviewDto dto = objectMapper.readValue(json, ValveOverviewDto.class);
		assertNotNull(dto);
		ValveOverviewDto.ValveSummaryDto v = dto.valves().getFirst();
		assertEquals("GUARDRAIL-VALVE", v.monitorName());
		assertTrue(v.dynamicMitigationEnabledOrDefault());
		assertEquals("/antidos-mitigate", v.mitigationUri());
		assertEquals(24, v.mitigationMinPrefixV4OrDefault());
		assertEquals(48, v.mitigationMinPrefixV6OrDefault());
		assertEquals(7200, v.mitigationMaxTtlSecondsOrDefault());
		assertEquals(250, v.mitigationMaxActiveBlocksOrDefault());
	}

	@Test
	void testParseOverviewAndDetailsWithServerGenerationMs() throws Exception {
		String overviewJson = """
				{
				  "serverTime": "2026-11-10T12:00:00Z",
				  "serverGenerationMs": 14,
				  "valves": []
				}
				""";
		ValveOverviewDto overviewDto = objectMapper.readValue(overviewJson, ValveOverviewDto.class);
		assertNotNull(overviewDto);
		assertEquals(14, overviewDto.serverGenerationMsOrDefault());
		assertEquals(0L, overviewDto.payloadBytesOrDefault());

		ValveOverviewDto enrichedOverview = overviewDto.withPayloadBytes(512L);
		assertEquals(512L, enrichedOverview.payloadBytesOrDefault());
		assertEquals(14, enrichedOverview.serverGenerationMsOrDefault());

		String detailsJson = """
				{
				  "serverTime": "2026-11-10T12:00:00Z",
				  "serverGenerationMs": 42,
				  "selectedSlot": {
				    "slotKey": 100,
				    "type": "previous",
				    "totalRequests": 10
				  }
				}
				""";
		ValveDetailsDto detailsDto = objectMapper.readValue(detailsJson, ValveDetailsDto.class);
		assertNotNull(detailsDto);
		assertEquals(42, detailsDto.serverGenerationMsOrDefault());
		assertEquals(0L, detailsDto.payloadBytesOrDefault());

		ValveDetailsDto enrichedDetails = detailsDto.withPayloadBytes(4096L);
		assertEquals(4096L, enrichedDetails.payloadBytesOrDefault());
		assertEquals(42, enrichedDetails.serverGenerationMsOrDefault());
	}

	@Test
	void testExtractHostKey() {
		ValveStatusClient client = new ValveStatusClient(objectMapper);
		assertEquals("localhost:8080", client.extractHostKey("http://localhost:8080/antidos-status?format=json"));
		assertEquals("pub04.corp.internal:443", client.extractHostKey("https://pub04.corp.internal/antidos-status"));
		assertEquals("pub04.corp.internal:80", client.extractHostKey("http://pub04.corp.internal/antidos-status"));
		assertEquals("pub04.corp.internal:8443", client.extractHostKey("https://pub04.corp.internal:8443/antidos-status"));
		assertEquals("default", client.extractHostKey(""));
	}

	@Test
	void testHostPermitTracking() {
		ValveStatusClient client = new ValveStatusClient(objectMapper);
		String url = "http://node-1.corp.internal:8080/antidos-status";
		assertEquals(1, client.getAvailableHostPermits(url));
	}

	@Test
	void testBuildSlotDetailsUrlIncludesDynamicBlocksFalse() {
		String url = ValveStatusClient.buildSlotDetailsUrl("http://localhost:8080/antidos-status",
				"MY_VALVE", "previous", "all", "all", "0", null, null, null);
		assertTrue(url.contains("includeDynamicBlocks=false"), "Slot details query must explicitly set includeDynamicBlocks=false");
		assertTrue(url.contains("view=details"));
		assertTrue(url.contains("format=json"));
		assertTrue(url.contains("valve=MY_VALVE"));
		assertTrue(url.contains("slot=previous"));
	}
}
