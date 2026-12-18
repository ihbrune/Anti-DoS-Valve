package org.henbru.antidos.collector.aggregation;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import org.henbru.antidos.collector.aggregation.PipelineTrafficAccounting.Role;
import org.henbru.antidos.collector.model.MonitoredValve;
import static org.junit.jupiter.api.Assertions.assertEquals;
import org.junit.jupiter.api.Test;

class PipelineTrafficAccountingTest {

	private static MonitoredValve valve(String name, int order, String mode, String authScope, boolean active) {
		return new MonitoredValve(
				"Srv01", name, "", order, mode, false, false, 429,
				100, 30, 10, 0.8f, 24, 64, 1000, 1000,
				null, null, null, null, "/antidos-status", "127.0.0.1",
				"auto", false, "_adv", false, "OFF", null, null, 900, 50000,
				authScope, 5, false, null, 0, 0L, 0L,
				16, 32, 86400, 5000, Instant.now(), 1, active
		);
	}

	@Test
	void testPubStyleCascade() {
		List<MonitoredValve> valves = List.of(
				valve("STATUS-AND-MITIGATION", 1, "BLOCKING", "ALL", true),
				valve("SUBNET-MONITORING", 2, "MARKING", "ALL", true),
				valve("FUER EXTERNE", 3, "BLOCKING", "UNAUTHENTICATED_ONLY", true),
				valve("FUER ALLE", 4, "BLOCKING", "ALL", true),
				valve("LETZTE-VERTEIDIGUNG", 5, "BLOCKING", "UNAUTHENTICATED_ONLY", true),
				valve("OLD-INACTIVE", 0, "BLOCKING", "ALL", false)
		);
		Map<String, Role> roles = PipelineTrafficAccounting.classifyServerPipeline(valves);
		assertEquals(Role.PRE_BLOCK, roles.get("STATUS-AND-MITIGATION"));
		assertEquals(Role.NET_ENTRY, roles.get("SUBNET-MONITORING"));
		assertEquals(Role.DOWNSTREAM, roles.get("FUER EXTERNE"));
		assertEquals(Role.DOWNSTREAM, roles.get("FUER ALLE"));
		assertEquals(Role.DOWNSTREAM, roles.get("LETZTE-VERTEIDIGUNG"));
		assertEquals(Role.DOWNSTREAM, roles.get("OLD-INACTIVE"));
	}

	@Test
	void testIdpStyleWithoutPreBlock() {
		List<MonitoredValve> valves = List.of(
				valve("SUBNET-MONITORING", 2, "MARKING", "ALL", true),
				valve("HONEYPOT-VALVE", 3, "BLOCKING", "ALL", true),
				valve("FUER ALLE", 4, "BLOCKING", "ALL", true)
		);
		Map<String, Role> roles = PipelineTrafficAccounting.classifyServerPipeline(valves);
		assertEquals(Role.NET_ENTRY, roles.get("SUBNET-MONITORING"));
		assertEquals(Role.DOWNSTREAM, roles.get("HONEYPOT-VALVE"));
		assertEquals(Role.DOWNSTREAM, roles.get("FUER ALLE"));
	}

	@Test
	void testFallbackWhenNoMarkingValveExists() {
		List<MonitoredValve> valves = List.of(
				valve("ANON-ONLY", 1, "BLOCKING", "UNAUTHENTICATED_ONLY", true),
				valve("MAIN-BLOCK", 2, "BLOCKING", "ALL", true),
				valve("SECONDARY-BLOCK", 3, "BLOCKING", "ALL", true)
		);
		Map<String, Role> roles = PipelineTrafficAccounting.classifyServerPipeline(valves);
		assertEquals(Role.PRE_BLOCK, roles.get("ANON-ONLY"));
		assertEquals(Role.NET_ENTRY, roles.get("MAIN-BLOCK"));
		assertEquals(Role.DOWNSTREAM, roles.get("SECONDARY-BLOCK"));
	}
}
