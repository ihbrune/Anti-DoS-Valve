package org.henbru.antidos.collector;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@SuppressWarnings("null")
class DashboardControllerTest {

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private org.henbru.antidos.collector.storage.SlotSnapshotRepository slotSnapshotRepository;

	@Autowired
	private org.henbru.antidos.collector.storage.ClientEventRepository clientEventRepository;

	@Autowired
	private org.henbru.antidos.collector.storage.MonitoredValveRepository monitoredValveRepository;

	@Autowired
	private org.henbru.antidos.collector.annotation.NetworkAnnotationService annotationService;

	@Autowired
	private org.henbru.antidos.collector.storage.PollEventLogRepository pollEventLogRepository;

	@Autowired
	private org.henbru.antidos.collector.storage.HeartbeatRepository heartbeatRepository;

	@Autowired
	private org.henbru.antidos.collector.storage.SubnetProfileRepository subnetProfileRepository;

	@Autowired
	private org.henbru.antidos.collector.storage.SubnetRollupRepository subnetRollupRepository;

	@Autowired
	private org.henbru.antidos.collector.config.CollectorProperties collectorProperties;

	@Autowired
	private org.henbru.antidos.collector.aggregation.UserAgentMemoryService userAgentMemoryService;

	@Autowired
	private org.springframework.jdbc.core.JdbcTemplate jdbcTemplate;

	@Autowired
	private org.henbru.antidos.collector.aggregation.ServerResourceService serverResourceService;

	@Test
	void testIndexPageLoads() throws Exception {
		mockMvc.perform(get("/"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Anti-DoS Fleet Manager")))
				.andExpect(content().string(containsString("Monitored Server Nodes")))
				.andExpect(content().string(containsString("/js/htmx.min.js")))
				.andExpect(content().string(not(containsString("unpkg.com"))))
				.andExpect(content().string(containsString("hx-target=\"#stats-overview\" hx-swap=\"outerMorph\"")))
				.andExpect(content().string(containsString("hx-target=\"#fleet-container\" hx-swap=\"outerMorph\"")))
				.andExpect(content().string(containsString("id=\"note-modal-container\"")));
	}

	@Test
	void testLocalHtmxStaticAssetServed() throws Exception {
		mockMvc.perform(get("/js/htmx.min.js"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("htmx")));
	}

	@Test
	void testStatsOverviewFragment() throws Exception {
		mockMvc.perform(get("/fragments/stats-overview"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("stats-overview")))
				.andExpect(content().string(containsString("Total Requests (24h)")));
	}

	@Test
	void testFleetFragment() throws Exception {
		mockMvc.perform(get("/fragments/fleet"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("endpoint-grid")));
	}

	@Test
	void testTopOffendersFragment() throws Exception {
		mockMvc.perform(get("/fragments/top-offenders").param("hours", "24"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("offender-container")))
				.andExpect(content().string(containsString("annotationChanged from:body")));
	}

	@Test
	void testRecentEventsFragment() throws Exception {
		clientEventRepository.batchUpsert(List.of(
				new org.henbru.antidos.collector.model.ClientEvent(
						null, "TestServer", "RateLimiter", 1001L,
						Instant.now(), "198.51.100.99",
						150, 0, true, "BLOCKED", true, Instant.now()
				),
				new org.henbru.antidos.collector.model.ClientEvent(
						null, "TestServer", "RateLimiter", 1002L,
						Instant.now(), "203.0.113.88",
						50, 0, false, "ACTIVE", true, Instant.now()
				)
		));

		mockMvc.perform(get("/fragments/recent-events"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("events-container")))
				.andExpect(content().string(containsString("annotationChanged from:body")))
				.andExpect(content().string(containsString("198.51.100.99")))
				.andExpect(content().string(not(containsString("203.0.113.88"))));
	}

	@Test
	void testFleetJsonApi() throws Exception {
		mockMvc.perform(get("/api/v1/fleet"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.summary").exists())
				.andExpect(jsonPath("$.endpoints").isArray());
	}

	@Test
	void testBlockedIpReputationExportTextAndJson() throws Exception {
		mockMvc.perform(get("/api/v1/reputation/blocked-ips").param("format", "text"))
				.andExpect(status().isOk())
				.andExpect(content().contentTypeCompatibleWith("text/plain"));

		mockMvc.perform(get("/api/v1/reputation/blocked-ips").param("format", "json"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.blockedIps").isArray());
	}

	@Test
	void testPollLogPageLoads() throws Exception {
		mockMvc.perform(get("/poll-log"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Collector Polling Events")))
				.andExpect(content().string(containsString("Total Polls (24h)")))
				.andExpect(content().string(containsString("Poll Timestamp")));
	}

	@Test
	void testPollLogFragmentLoads() throws Exception {
		pollEventLogRepository.insert(new org.henbru.antidos.collector.model.PollEventLog(
				null, "TEST-LOG-NODE", "http://test:8080/antidos-status",
				Instant.now(), "SUCCESS", 200, 45L, 2, 2, 105, 5,
				"Polled 2 valve(s), 2 slot(s), 105 event(s) (5 blocked, 100 active)", null
		));

		mockMvc.perform(get("/fragments/poll-log").param("status", "ALL"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("TEST-LOG-NODE")))
				.andExpect(content().string(containsString("5 blocked")))
				.andExpect(content().string(containsString("100 active")))
				.andExpect(content().string(not(containsString("105 blocked"))));
	}

	@Test
	void testPollLogJsonApi() throws Exception {
		mockMvc.perform(get("/api/v1/poll-log"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$").isArray());
	}

	@Test
	void testEventsPageAndFragment() throws Exception {
		clientEventRepository.batchUpsert(List.of(
				new org.henbru.antidos.collector.model.ClientEvent(
						null, "TestServer", "RateLimiter", 2001L,
						Instant.now(), "198.51.100.77",
						40, 0, false, "BLOCKED", true, Instant.now()
				)
		));

		mockMvc.perform(get("/events"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Multi-Server Incident Explorer")))
				.andExpect(content().string(containsString("events-filter-form")))
				.andExpect(content().string(not(containsString("th:if="))));

		mockMvc.perform(get("/events")
						.param("clientTypes", "PRIVATE_NETWORK")
						.param("asn", "3320"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Multi-Server Incident Explorer")));

		mockMvc.perform(get("/events")
						.param("clientTypes", "TOR_EXIT_NODE"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Tor Exit Node")));

		mockMvc.perform(get("/events")
						.param("asn", "Cloudflare"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Multi-Server Incident Explorer")));

		mockMvc.perform(get("/fragments/events-table")
						.param("clientQuery", "198.51.100.")
						.param("clientTypes", "TOR_EXIT_NODE")
						.param("asn", "AS3320")
						.param("limit", "25"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("events-table-container")))
				.andExpect(content().string(not(containsString("th:if="))));
	}

	@Test
	void testOffendersPageAndFragment() throws Exception {
		mockMvc.perform(get("/offenders"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Top Offender Analytics &amp; Subnet Rollup")))
				.andExpect(content().string(containsString("Subnet Rollup (/24 &amp; /64)")));

		mockMvc.perform(get("/offenders")
						.param("groupBy", "ASN")
						.param("clientTypes", "DATACENTER")
						.param("asn", "8075"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("ASN Rollup (Fleet Autonomous System)")));

		mockMvc.perform(get("/offenders")
						.param("asn", "Amazon"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Top Offender Analytics &amp; Subnet Rollup")));

		mockMvc.perform(get("/offenders")
						.param("search", "198.51.100.0/24"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("value=\"198.51.100.0/24\"")));

		mockMvc.perform(get("/fragments/offenders-table")
						.param("groupBy", "SUBNET")
						.param("limit", "25"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("offenders-table-container")));

		mockMvc.perform(get("/fragments/offenders-table")
						.param("groupBy", "ASN")
						.param("clientTypes", "PRIVATE_NETWORK")
						.param("limit", "25"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("offenders-table-container")));
	}

	@Test
	void testOffendersAsnRollupNoteIntegration() throws Exception {
		annotationService.saveAnnotation(null,
				org.henbru.antidos.collector.model.AnnotationTargetType.ASN,
				"AS24940",
				org.henbru.antidos.collector.model.AnnotationVerdict.SUSPICIOUS,
				"Hetzner Scanners");

		java.time.Instant now = java.time.Instant.now();
		clientEventRepository.batchUpsert(List.of(
				new org.henbru.antidos.collector.model.ClientEvent(
						null, "Asn-Rollup-Server", "ASN-VALVE", 55556L,
						now.minusSeconds(30), "192.0.2.77",
						4, 32, null, null, null, null, "192.0.2.0/24",
						25, 0, false, org.henbru.antidos.collector.model.ClientEvent.STATUS_BLOCKED, true, now,
						24940L, "Hetzner Online GmbH", "DE",
						org.henbru.antidos.collector.model.ClientType.DATACENTER, null
				)
		));

		mockMvc.perform(get("/fragments/offenders-table")
						.param("groupBy", "ASN")
						.param("limit", "25"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("AS24940")))
				.andExpect(content().string(containsString("targetType=ASN")))
				.andExpect(content().string(containsString("targetKey=AS24940")))
				.andExpect(content().string(containsString("ASN Note: Suspicious")))
				.andExpect(content().string(containsString("href=\"/events?asn=24940\"")));
	}

	@Test
	void testServerDetailsPageLoads() throws Exception {
		java.time.Instant now = java.time.Instant.now();
		slotSnapshotRepository.upsert(new org.henbru.antidos.collector.model.SlotSnapshot(
				null, "Demo-Server", "TEST-VALVE", 55555L,
				now.minusSeconds(60), now, 1250L, 10, 2, true, now
		));

		clientEventRepository.batchUpsert(List.of(
				new org.henbru.antidos.collector.model.ClientEvent(
						null, "Demo-Server", "TEST-VALVE", 55555L,
						now.minusSeconds(60), "198.51.100.42",
						4, 32, null, null, null, null, "198.51.100.0/24",
						15, 0, false, org.henbru.antidos.collector.model.ClientEvent.STATUS_BLOCKED, true, now,
						8075L, "OpenAI / Microsoft", "US",
						org.henbru.antidos.collector.model.ClientType.AI_CRAWLER,
						org.henbru.antidos.collector.model.EnrichmentStatus.ENRICHED
				),
				new org.henbru.antidos.collector.model.ClientEvent(
						null, "Demo-Server", "TEST-VALVE", 55555L,
						now.minusSeconds(60), "198.51.100.99",
						4, 32, null, null, null, null, "198.51.100.0/24",
						5, 0, false, org.henbru.antidos.collector.model.ClientEvent.STATUS_ACTIVE, true, now,
						8075L, "OpenAI / Microsoft", "US",
						org.henbru.antidos.collector.model.ClientType.AI_CRAWLER,
						org.henbru.antidos.collector.model.EnrichmentStatus.ENRICHED
				)
		));

		monitoredValveRepository.upsert(new org.henbru.antidos.collector.model.MonitoredValve(
				"Demo-Server", "TEST-VALVE", "Primary edge rate limiter", 1,
				"BLOCKING", false, false, 429,
				100, 60, 5, 0.8f,
				32, 64, 10000, 5000,
				"/api/*", "*.css", "127.0.0.1", "198.51.100.0/24",
				"/antidos-status", "127.0.0.1", now, 12345
		));

		heartbeatRepository.upsert(new org.henbru.antidos.collector.model.EndpointHeartbeat(
				"Demo-Server", "http://localhost:8080/antidos-status", true, now, now, null, 15L, 1,
				0.28, 0.45, 1.25, 1073741824L, 2147483648L, 50.0, 450L, 18, 200
		));

		mockMvc.perform(get("/server/Demo-Server"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Demo-Server")))
				.andExpect(content().string(containsString("Process CPU")))
				.andExpect(content().string(containsString("28%")))
				.andExpect(content().string(containsString("Heap Memory")))
				.andExpect(content().string(containsString("50% (1024 MB / 2048 MB)")))
				.andExpect(content().string(containsString("Tomcat Threads")))
				.andExpect(content().string(containsString("18 / 200")))
				.andExpect(content().string(containsString("Node Incidents")))
				.andExpect(content().string(containsString("Monitored Valves &amp; Active Tracking Configuration")))
				.andExpect(content().string(containsString("Global Default")))
				.andExpect(content().string(containsString("Client Traffic &amp; Incidents on this Server")))
				.andExpect(content().string(containsString("All Traffic")))
				.andExpect(content().string(containsString("Blocked Only")))
				.andExpect(content().string(containsString("Allowed (Unblocked)")))
				.andExpect(content().string(containsString("55555")))
				.andExpect(content().string(containsString("TEST-VALVE")))
				.andExpect(content().string(containsString("AI Bot")))
				.andExpect(content().string(containsString("AS8075")))
				.andExpect(content().string(containsString("198.51.100.42")))
				.andExpect(content().string(containsString("198.51.100.99")))
				.andExpect(content().string(containsString("View Incidents &rarr;")))
				.andExpect(content().string(containsString("Discovered Valve Runtime Configurations")))
				.andExpect(content().string(containsString("Primary edge rate limiter")))
				.andExpect(content().string(containsString("COLLECTOR: AUTO")))
				.andExpect(content().string(containsString("COOKIE: OFF")))
				.andExpect(content().string(containsString("AUTH: OFF")))
				.andExpect(content().string(containsString("Visitor Tracking &amp; Cookies")))
				.andExpect(content().string(containsString("Auth Session Tracking")))
				.andExpect(content().string(containsString("Collector Integration")))
				.andExpect(content().string(containsString("/32 (IPv4) &bull; /64 (IPv6)")))
				.andExpect(content().string(containsString("100 req / 60s")))
				.andExpect(content().string(containsString("Window: 300s (5 x 60s)")))
				.andExpect(content().string(containsString("Decay: 80%")))
				.andExpect(content().string(containsString("/js/htmx.min.js")))
				.andExpect(content().string(containsString("/js/htmx-lite.js")))
				.andExpect(content().string(containsString("id=\"note-modal-container\"")))
				.andExpect(content().string(containsString("targetType=ASN")));

		// BLOCKED filter
		mockMvc.perform(get("/server/Demo-Server").param("status", "BLOCKED"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Blocked Client Incidents on this Server")))
				.andExpect(content().string(containsString("198.51.100.42")))
				.andExpect(content().string(containsString("count-blocked")))
				.andExpect(content().string(not(containsString("count-active"))))
				.andExpect(content().string(not(containsString("198.51.100.99"))));

		// ACTIVE filter
		mockMvc.perform(get("/server/Demo-Server").param("status", "ACTIVE"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Allowed Client Traffic on this Server")))
				.andExpect(content().string(containsString("198.51.100.99")))
				.andExpect(content().string(containsString("count-active")))
				.andExpect(content().string(not(containsString("count-blocked"))));
	}

	@Test
	void testServerDetailsPageValveFiltering() throws Exception {
		java.time.Instant now = java.time.Instant.now();
		monitoredValveRepository.upsert(new org.henbru.antidos.collector.model.MonitoredValve(
				"Demo-Server", "FILTERED-VALVE-A", "Valve A description", 1,
				"BLOCKING", false, false, 429,
				100, 60, 5, 0.8f,
				32, 64, 10000, 5000,
				"/api/*", null, null, null,
				"/antidos-status", null, "true", now, 111
		));
		monitoredValveRepository.upsert(new org.henbru.antidos.collector.model.MonitoredValve(
				"Demo-Server", "FILTERED-VALVE-B", "Valve B description", 2,
				"MARKING", true, false, 429,
				200, 30, 10, 0.5f,
				24, 48, 10000, 5000,
				null, null, null, null,
				"/antidos-status", null, "false", now, 222
		));

		// 1. Unfiltered request: both valve configurations displayed
		mockMvc.perform(get("/server/Demo-Server"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Valve A description")))
				.andExpect(content().string(containsString("Valve B description")))
				.andExpect(content().string(containsString("COLLECTOR: ALWAYS ON")))
				.andExpect(content().string(containsString("COLLECTOR: DISABLED")))
				.andExpect(content().string(not(containsString("(Filtered:"))));

		// 2. Filtered request for VALVE-A: only VALVE-A shown in runtime configuration section
		mockMvc.perform(get("/server/Demo-Server").param("valve", "FILTERED-VALVE-A"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("(Filtered: FILTERED-VALVE-A)")))
				.andExpect(content().string(containsString("Valve A description")))
				.andExpect(content().string(not(containsString("Valve B description"))));

		// 3. Filtered request for non-existing valve: empty state shown
		mockMvc.perform(get("/server/Demo-Server").param("valve", "NON-EXISTENT"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("(Filtered: NON-EXISTENT)")))
				.andExpect(content().string(containsString("No live runtime configuration discovered yet for valve '<span>NON-EXISTENT</span>'.")));

		// 4. Request with empty valve parameter (e.g. ?valve=&status=ALL) does not treat empty string as valve name
		mockMvc.perform(get("/server/Demo-Server").param("valve", "").param("status", "ALL"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Valve A description")))
				.andExpect(content().string(containsString("Valve B description")))
				.andExpect(content().string(not(containsString("(Filtered:"))))
				.andExpect(content().string(not(containsString("?valve=&"))))
				.andExpect(content().string(containsString("href=\"/server/Demo-Server?status=ALL\"")))
				.andExpect(content().string(containsString("href=\"/server/Demo-Server?status=BLOCKED\"")))
				.andExpect(content().string(containsString("href=\"/server/Demo-Server?status=ACTIVE\"")))
				.andExpect(content().string(containsString("id=\"server-slots-section\"")))
				.andExpect(content().string(containsString("id=\"server-events-section\"")))
				.andExpect(content().string(containsString("hx-trigger=\"annotationChanged from:body\"")));
	}

	@Test
	void testServerDetailsNoteStatusAndAnnotationUpdate() throws Exception {
		java.time.Instant now = java.time.Instant.now();
		clientEventRepository.batchUpsert(List.of(
				new org.henbru.antidos.collector.model.ClientEvent(
						null, "Demo-Server", "TEST-VALVE", 66666L,
						now.minusSeconds(30), "198.51.100.42",
						4, 32, null, null, null, null, "198.51.100.0/24",
						15, 0, false, org.henbru.antidos.collector.model.ClientEvent.STATUS_BLOCKED, true, now,
						8075L, "OpenAI / Microsoft", "US",
						org.henbru.antidos.collector.model.ClientType.AI_CRAWLER,
						org.henbru.antidos.collector.model.EnrichmentStatus.ENRICHED
				)
		));

		// 1. Initial page load without notes contains note modal trigger and add-note button
		mockMvc.perform(get("/server/Demo-Server"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("+📝")))
				.andExpect(content().string(containsString("id=\"note-modal-container\"")));

		// 2. Add an annotation for 198.51.100.0/24
		annotationService.saveAnnotation(null,
				org.henbru.antidos.collector.model.AnnotationTargetType.SUBNET,
				"198.51.100.0/24",
				org.henbru.antidos.collector.model.AnnotationVerdict.SUSPICIOUS,
				"Suspicious crawler subnet");

		// 3. Next fetch (as triggered by annotationChanged from:body) reflects the updated note badge
		mockMvc.perform(get("/server/Demo-Server"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Subnet Note: Suspicious")))
				.andExpect(content().string(containsString("badge-warning")));
	}

	@Test
	void testInvestigationHistoryNavigationRendered() throws Exception {
		mockMvc.perform(get("/"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("collector-history.js")))
				.andExpect(content().string(containsString("history-toggle-btn")))
				.andExpect(content().string(containsString("id=\"history-drawer\"")))
				.andExpect(content().string(containsString("id=\"history-search-input\"")))
				.andExpect(content().string(containsString("id=\"history-drawer-list\"")));

		mockMvc.perform(get("/events"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("collector-history.js")))
				.andExpect(content().string(containsString("history-toggle-btn")))
				.andExpect(content().string(containsString("id=\"history-drawer\"")));
	}

	@Test
	void testInactiveValveDisplayAndDelete() throws Exception {
		java.time.Instant now = java.time.Instant.now();
		monitoredValveRepository.upsert(new org.henbru.antidos.collector.model.MonitoredValve(
				"Demo-Server", "ACTIVE-VALVE", "Active valve", 1,
				"BLOCKING", false, false, 429,
				100, 60, 5, 0.8f,
				32, 64, 10000, 5000,
				"/api/*", null, null, null,
				"/antidos-status", null, "auto", false, "_adv", now, 111, true
		));
		monitoredValveRepository.upsert(new org.henbru.antidos.collector.model.MonitoredValve(
				"Demo-Server", "OLD-RENAMED-VALVE", "Old renamed valve", 2,
				"BLOCKING", false, false, 429,
				100, 60, 5, 0.8f,
				32, 64, 10000, 5000,
				"/api/*", null, null, null,
				"/antidos-status", null, "auto", false, "_adv", now, 222, false
		));

		// 1. Check server details page renders INACTIVE badge and alert banner
		mockMvc.perform(get("/server/Demo-Server"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("ACTIVE-VALVE")))
				.andExpect(content().string(containsString("OLD-RENAMED-VALVE")))
				.andExpect(content().string(containsString("INACTIVE")))
				.andExpect(content().string(containsString("Inactive Valve Configuration:")))
				.andExpect(content().string(containsString("Remove Configuration")));

		// 2. Perform delete on OLD-RENAMED-VALVE
		mockMvc.perform(post("/server/Demo-Server/valves/OLD-RENAMED-VALVE/delete"))
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("/server/Demo-Server"))
				.andExpect(flash().attribute("message", containsString("OLD-RENAMED-VALVE")));

		// 3. Verify it was deleted from repository
		assertTrue(monitoredValveRepository.findByServerIdAndValveName("Demo-Server", "OLD-RENAMED-VALVE").isEmpty());
		assertTrue(monitoredValveRepository.findByServerIdAndValveName("Demo-Server", "ACTIVE-VALVE").isPresent());
	}


	@Test
	void testHelpPageLoadsUiGuideByDefault() throws Exception {
		mockMvc.perform(get("/help"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Anti-DoS Fleet Manager")))
				.andExpect(content().string(containsString("Documentation &amp; Forensics Guide")))
				.andExpect(content().string(containsString("Contents &amp; Topics")))
				.andExpect(content().string(containsString("Dashboard &amp; Forensics Guide")))
				.andExpect(content().string(containsString("Setup &amp; Operations Reference")))
				.andExpect(content().string(containsString("id=\"fleet-overview-dashboard\"")))
				.andExpect(content().string(containsString("id=\"system-status--configuration\"")));
	}

	@Test
	void testHelpPageLoadsSetupGuide() throws Exception {
		mockMvc.perform(get("/help").param("doc", "setup"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Anti-DoS Fleet Manager")))
				.andExpect(content().string(containsString("Production Setup")))
				.andExpect(content().string(containsString("Database Configuration")))
				.andExpect(content().string(containsString("id=\"zero-configuration-demo-mode\"")));
	}

	@Test
	void testHelpFragmentWithSectionReturnsDrawerSection() throws Exception {
		mockMvc.perform(get("/fragments/help").param("doc", "ui").param("section", "system-status-configuration"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("System Status &amp; Configuration")))
				.andExpect(content().string(containsString("Runtime &amp; Database Telemetry")))
				.andExpect(content().string(containsString("Operational Maintenance Triggers")));
	}

	@Test
	void testHelpFragmentWithServerDetailsSectionReturnsDrawerSection() throws Exception {
		mockMvc.perform(get("/fragments/help").param("doc", "ui").param("section", "server-node-detail-view"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Server Node Detail View")))
				.andExpect(content().string(containsString("Discovered Valve Runtime Configurations")))
				.andExpect(content().string(containsString("Rate Limit Threshold Card")));
	}

	@Test
	void testHelpFragmentWithReportsSectionReturnsDrawerSection() throws Exception {
		mockMvc.perform(get("/fragments/help").param("doc", "ui").param("section", "operational-day-reports"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Operational Day Reports &amp; Operator Notes")))
				.andExpect(content().string(containsString("Purpose &amp; Retention Immunity")));
	}

	@Test
	void testHelpFragmentWithCrawlersSectionReturnsDrawerSection() throws Exception {
		mockMvc.perform(get("/fragments/help").param("doc", "ui").param("section", "verified-crawlers"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Verified Crawlers, AI Bots &amp; Browser Intelligence Manager")))
				.andExpect(content().string(containsString("Browser Release Intelligence Feeds &amp; Safari Configuration")));
	}

	@Test
	void testOffendersPageWithRollupModeLoads() throws Exception {
		mockMvc.perform(get("/offenders").param("groupBy", "ROLLUP"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Top Offender Analytics &amp; Subnet Rollup")))
				.andExpect(content().string(containsString("Subnet Time Rollups (Long-Term)")));
	}

	@Test
	void testOffendersFragmentWithRollupMode() throws Exception {
		mockMvc.perform(get("/fragments/offenders-table").param("groupBy", "ROLLUP"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"offenders-table-container\"")));
	}

	@Test
	void testApiRollupEndpoints() throws Exception {
		mockMvc.perform(get("/api/v1/rollups/subnets"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.totalCount").exists())
				.andExpect(jsonPath("$.rollups").isArray());

		mockMvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/api/v1/rollups/subnets/aggregate").param("hours", "1"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("SUCCESS"));
	}

	@Test
	void testStaticChartAssetsServed() throws Exception {
		mockMvc.perform(get("/js/chart.umd.min.js"))
				.andExpect(status().isOk());

		mockMvc.perform(get("/js/collector-charts.js"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("AntiDoSCharts")));
	}

	@Test
	void testAnalyticsOverviewFragmentLoads() throws Exception {
		mockMvc.perform(get("/fragments/analytics-overview").param("hours", "24"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("analytics-container")))
				.andExpect(content().string(containsString("Visual Telemetry &amp; Attack Forensics")))
				.andExpect(content().string(containsString("id=\"analytics-data-payload\">{\"")))
				.andExpect(content().string(not(containsString("id=\"analytics-data-payload\">{&quot;"))));

		mockMvc.perform(get("/analytics"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("analytics-container")))
				.andExpect(content().string(containsString("id=\"analytics-data-payload\">{\"")))
				.andExpect(content().string(not(containsString("id=\"analytics-data-payload\">{&quot;"))));
	}

	@Test
	void testAnalyticsApiEndpoints() throws Exception {
		java.time.Instant now = java.time.Instant.now();
		subnetRollupRepository.batchUpsert(List.of(new org.henbru.antidos.collector.model.ClientSubnetRollup(
				null,
				now.minus(1, java.time.temporal.ChronoUnit.HOURS),
				now,
				60,
				"Demo-Server",
				"SUBNET-MONITORING",
				"198.51.100.0/24",
				500L, 450L, 50L, 0L, 12, 2, 1, 60, 1,
				24940L, "Hetzner Online GmbH", "DE",
				org.henbru.antidos.collector.model.ClientType.DATACENTER,
				now, 0L, 100L, 0L, 100L
		)));

		mockMvc.perform(get("/api/v1/analytics/overview").param("hours", "24"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.timeline").isArray())
				.andExpect(jsonPath("$.composition").isArray())
				.andExpect(jsonPath("$.scatterPoints").isArray());

		mockMvc.perform(get("/fragments/analytics-overview")
						.param("hours", "24")
						.param("tab", "scatter")
						.param("scatterGroupBy", "ASN")
						.param("scatterTrafficFilter", "EXCLUDE_BOTS")
						.param("scatterAuthFilter", "NO_LOGINS"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("data-scatter-group-by=\"ASN\"")))
				.andExpect(content().string(containsString("data-scatter-traffic=\"EXCLUDE_BOTS\"")))
				.andExpect(content().string(containsString("data-scatter-auth=\"NO_LOGINS\"")))
				.andExpect(content().string(containsString("Autonomous System (ASN) Cluster &amp; Botnet Analysis")));

		mockMvc.perform(get("/api/v1/analytics/overview")
						.param("hours", "24")
						.param("groupBy", "ASN")
						.param("trafficFilter", "EXCLUDE_BOTS")
						.param("authFilter", "NO_LOGINS"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.scatterGroupBy").value("ASN"))
				.andExpect(jsonPath("$.scatterTrafficFilter").value("EXCLUDE_BOTS"))
				.andExpect(jsonPath("$.scatterAuthFilter").value("NO_LOGINS"));

		mockMvc.perform(get("/fragments/analytics-overview")
						.param("hours", "24")
						.param("tab", "useragents"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("User-Agents")))
				.andExpect(content().string(containsString("Distinct User-Agents")));
	}

	@Test
	void testOffendersPageWithProfilesModeLoads() throws Exception {
		mockMvc.perform(get("/offenders").param("groupBy", "PROFILES").param("activityPattern", "SURGE"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Subnet Baselines &amp; Surge Radar")))
				.andExpect(content().string(containsString("Subnet Activity &amp; Anomaly Filter")));
	}

	@Test
	void testOffendersFragmentWithProfilesMode() throws Exception {
		mockMvc.perform(get("/fragments/offenders-table").param("groupBy", "PROFILES"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"offenders-table-container\"")));
	}

	@Test
	void testApiSubnetProfileEndpoints() throws Exception {
		mockMvc.perform(get("/api/v1/rollups/subnets/profiles"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.total").exists())
				.andExpect(jsonPath("$.profiles").isArray());

		mockMvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/api/v1/rollups/subnets/profiles/refresh"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("SUCCESS"));
	}

	@Test
	void testOffendersAutoPivotToProfilesWhenPatternProvided() throws Exception {
		subnetProfileRepository.batchUpsert(List.of(new org.henbru.antidos.collector.model.SubnetProfile(
				"198.51.100.0/24",
				Instant.now().minusSeconds(86400 * 10),
				Instant.now(),
				0,
				2500L,
				2500L,
				0L,
				10.0,
				5,
				1200L,
				1200L,
				5,
				0L,
				20.0,
				13335L,
				"Cloudflare",
				"US",
				org.henbru.antidos.collector.model.ClientType.RESIDENTIAL
		)));

		mockMvc.perform(get("/fragments/offenders-table")
						.param("groupBy", "CLIENT")
						.param("activityPattern", "SURGE"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"offenders-table-container\"")))
				.andExpect(content().string(containsString("Subnet &amp; Provider")));
	}

	@Test
	void testOffendersFragmentWithSubnetModeAndPattern() throws Exception {
		mockMvc.perform(get("/fragments/offenders-table")
						.param("groupBy", "SUBNET")
						.param("activityPattern", "DORMANT"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"offenders-table-container\"")));
	}

	@Test
	void testOffendersFragmentWithRollupModeAndPattern() throws Exception {
		mockMvc.perform(get("/fragments/offenders-table")
						.param("groupBy", "ROLLUP")
						.param("activityPattern", "PROXY_POOL"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"offenders-table-container\"")));
	}

	@Test
	void testProfilesPageLoads() throws Exception {
		mockMvc.perform(get("/profiles"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Subnet Profiles &amp; Baseline Radar")))
				.andExpect(content().string(containsString("Total Subnets Tracked")))
				.andExpect(content().string(containsString("id=\"profiles-table-container\"")))
				.andExpect(content().string(containsString("id=\"profiles-filter-form\"")));
	}

	@Test
	void testProfilesTableFragmentLoads() throws Exception {
		mockMvc.perform(get("/fragments/profiles-table")
						.param("activityPattern", "ALL")
						.param("sortBy", "SURGE"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"profiles-table-container\"")));
	}

	@Test
	void testProfilesTableFragmentWithPatternAndSearch() throws Exception {
		mockMvc.perform(get("/fragments/profiles-table")
						.param("activityPattern", "SURGE")
						.param("clientQuery", "195.181.168.")
						.param("sortBy", "REQUESTS"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("id=\"profiles-table-container\"")));
	}

	@Test
	void testHelpFragmentWithSubnetProfilesSection() throws Exception {
		mockMvc.perform(get("/fragments/help")
						.param("doc", "ui")
						.param("section", "subnet-profiles"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Subnet Profiles &amp; Baseline Radar")))
				.andExpect(content().string(containsString("Real-Time KPI Summary Cards")));
	}

	@Test
	void testProfilesFilterActionsLeftAlignedAndFreshness() throws Exception {
		mockMvc.perform(get("/profiles"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("Data Cutoff:")))
				.andExpect(content().string(containsString("class=\"filter-actions\"")))
				.andExpect(content().string(containsString("Apply Filters")))
				.andExpect(content().string(containsString("Reset Filters")));
	}

	@Test
	void testProfilesRefreshPost() throws Exception {
		mockMvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/profiles/refresh"))
				.andExpect(status().is3xxRedirection())
				.andExpect(header().string("Location", "/profiles"));
	}

	@Test
	void testProfilesTableLinksStayInProfiles() throws Exception {
		mockMvc.perform(get("/fragments/profiles-table"))
				.andExpect(status().isOk())
				.andExpect(content().string(not(containsString("/events(clientQuery="))));
	}

	@Test
	void testUserAgentsAnalyticsControlsDualStatusAndDrilldown() throws Exception {
		Instant now = Instant.now().truncatedTo(ChronoUnit.HOURS);
		Instant bucketStart = now.minus(1, ChronoUnit.HOURS);
		Instant t1 = bucketStart.plus(15, ChronoUnit.MINUTES);
		String ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/142.0.0.0 ScraperCheck";

		try {
			collectorProperties.setMode(org.henbru.antidos.collector.config.CollectorMode.FULL);
			jdbcTemplate.update("DELETE FROM user_agent_hourly_rollups");
			jdbcTemplate.update("DELETE FROM dim_user_agent");
			jdbcTemplate.update("DELETE FROM client_events");
			jdbcTemplate.update("DELETE FROM system_settings WHERE setting_key LIKE 'ua.heuristic.%'");

			clientEventRepository.batchUpsert(List.of(
					new org.henbru.antidos.collector.model.ClientEvent(
							null, "Demo-Server", "Limiter", 881L, t1, "198.51.100.70",
							4, 24, null, null, null, null, "198.51.100.0/24",
							6000, 0, true, org.henbru.antidos.collector.model.ClientEvent.STATUS_BLOCKED, true, t1,
							64520L, "Cloud Host Alpha", "DE",
							org.henbru.antidos.collector.model.ClientType.DATACENTER,
							org.henbru.antidos.collector.model.EnrichmentStatus.ENRICHED,
							null, 1, 1, 0, 0, 0, "GET", "/portal/course/catalog", ua, false
					)
			));

			userAgentMemoryService.aggregateHourlyWindow(bucketStart, now);
			userAgentMemoryService.refreshProfiles24h();
			userAgentMemoryService.updateManualOverride(
					ua,
					org.henbru.antidos.collector.model.UserAgentManualOverride.ALWAYS_ALLOW,
					"Verified synthetic probe",
					"ADMIN:test"
			);

			// 1. User-Agents tab renders threshold settings panel, dual status, operator note, and modal button
			mockMvc.perform(get("/analytics").param("tab", "useragents").param("hours", "24"))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("User-Agent 3-Pillar Heuristic &amp; Immunity Thresholds")))
					.andExpect(content().string(containsString("Always Allowed (Protected)")))
					.andExpect(content().string(containsString("Auto-Heuristic:")))
					.andExpect(content().string(containsString("Verified synthetic probe")))
					.andExpect(content().string(containsString("History &amp; Override")))
					.andExpect(content().string(containsString("id=\"ua-drilldown-modal-container\"")));

			// 2. Drilldown modal renders automatic verdict, manual override form, and hourly history
			mockMvc.perform(get("/analytics/user-agent-drilldown").param("ua", ua).param("hours", "168"))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("id=\"ua-modal-wrapper\"")))
					.andExpect(content().string(containsString("Automatic 3-Pillar Heuristic Verdict")))
					.andExpect(content().string(containsString("Manual Override &amp; Operator Note")))
					.andExpect(content().string(containsString("Chronological Hourly Evaluation History")));

			// 3. Updating manual override succeeds in FULL and OPERATOR modes, and emits HX-Trigger: uaChanged
			mockMvc.perform(post("/analytics/user-agents/override")
							.param("ua", ua)
							.param("manualOverride", "MANUAL_BLOCK")
							.param("operatorNote", "Testing manual block candidate")
							.param("hours", "168"))
					.andExpect(status().isOk())
					.andExpect(header().string("HX-Trigger", "uaChanged"))
					.andExpect(content().string(containsString("Manual Block Candidate")))
					.andExpect(content().string(containsString("Testing manual block candidate")));

			collectorProperties.setMode(org.henbru.antidos.collector.config.CollectorMode.OPERATOR);
			mockMvc.perform(post("/analytics/user-agents/override")
							.param("ua", ua)
							.param("manualOverride", "OBSERVE_ONLY")
							.param("operatorNote", "Operator watchlist")
							.param("hours", "168"))
					.andExpect(status().isOk())
					.andExpect(header().string("HX-Trigger", "uaChanged"))
					.andExpect(content().string(containsString("Observe Only (Watchlist)")));

			// 4. Updating manual override is forbidden in VIEWER mode
			collectorProperties.setMode(org.henbru.antidos.collector.config.CollectorMode.VIEWER);
			mockMvc.perform(post("/analytics/user-agents/override")
							.param("ua", ua)
							.param("manualOverride", "AUTO")
							.param("operatorNote", "Denied"))
					.andExpect(status().isForbidden());

			// 5. Updating/resetting global thresholds requires FULL mode (403 in OPERATOR/VIEWER)
			collectorProperties.setMode(org.henbru.antidos.collector.config.CollectorMode.OPERATOR);
			mockMvc.perform(post("/analytics/user-agents/settings")
							.param("internalImmunityMinRatioPct", "8.0")
							.param("internalImmunityMinRequests", "120")
							.param("searchEngineImmunityMinRatioPct", "55.0")
							.param("authImmunityMinSampleRatioPct", "1.5")
							.param("authImmunityMinSlotRatioPct", "2.5")
							.param("spreadMinRequests", "15000")
							.param("spreadMinSubnets", "300")
							.param("spreadMinAsns", "45")
							.param("spreadMaxAvgSlotRequests", "9.0")
							.param("spreadMinVersionLagMajors", "2")
							.param("correlatedMinRequests", "2500")
							.param("correlatedMinIncidentRatioPct", "30.0")
							.param("correlatedMinMitigatedAsnRatioPct", "40.0")
							.param("correlatedMinUaMismatchRatioPct", "20.0")
							.param("datacenterMinRequests", "6000")
							.param("datacenterMinRatioPct", "85.0")
							.param("hours", "24"))
					.andExpect(status().isForbidden());

			collectorProperties.setMode(org.henbru.antidos.collector.config.CollectorMode.FULL);
			mockMvc.perform(post("/analytics/user-agents/settings")
							.param("internalImmunityMinRatioPct", "8.0")
							.param("internalImmunityMinRequests", "120")
							.param("searchEngineImmunityMinRatioPct", "55.0")
							.param("authImmunityMinSampleRatioPct", "1.5")
							.param("authImmunityMinSlotRatioPct", "2.5")
							.param("spreadMinRequests", "15000")
							.param("spreadMinSubnets", "300")
							.param("spreadMinAsns", "45")
							.param("spreadMaxAvgSlotRequests", "9.0")
							.param("spreadMinVersionLagMajors", "2")
							.param("correlatedMinRequests", "2500")
							.param("correlatedMinIncidentRatioPct", "30.0")
							.param("correlatedMinMitigatedAsnRatioPct", "40.0")
							.param("correlatedMinUaMismatchRatioPct", "20.0")
							.param("datacenterMinRequests", "6000")
							.param("datacenterMinRatioPct", "85.0")
							.param("hours", "24"))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("Custom DB Overrides Active")))
					.andExpect(content().string(containsString("15,000")));

			mockMvc.perform(post("/analytics/user-agents/settings/reset")
							.param("hours", "24"))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("reset to YAML defaults")));
		} finally {
			collectorProperties.setMode(org.henbru.antidos.collector.config.CollectorMode.FULL);
			jdbcTemplate.update("DELETE FROM system_settings WHERE setting_key LIKE 'ua.heuristic.%'");
			jdbcTemplate.update("DELETE FROM user_agent_hourly_rollups");
			jdbcTemplate.update("DELETE FROM dim_user_agent");
		}
	}

	@Test
	void testBlockDiagnosisTabsFragmentViewerModeAndServerBypassDisplay() throws Exception {
		Instant now = Instant.now();
		monitoredValveRepository.upsert(new org.henbru.antidos.collector.model.MonitoredValve(
				"DIAG-WEB-SRV", "MitBypassValve", "Diagnosis Web Test Valve", 1,
				"BLOCKING", false, false, 429,
				100, 60, 5, 0.8f,
				32, 64, 10000, 5000,
				"/portal/.*", null, null, true, null,
				"/antidos-status", "127.0.0.1", "auto",
				false, "_rv", false, "OFF", null, null, 900, 10000,
				"ALL", 0,
				true, "/antidos-mitigation",
				0, 0L, 0L, 1, 24, 64, 86400, 5000,
				0, 0L, 0L, 0L,
				false, "^198\\.51\\.100\\.250$",
				now, 88888, true
		));
		heartbeatRepository.upsert(new org.henbru.antidos.collector.model.EndpointHeartbeat(
				"DIAG-WEB-SRV", "http://localhost:8080/antidos-status", true, now, now, null, 10L, 1,
				0.10, 0.20, 0.50, 512L, 1024L, 50.0, 100L, 5, 100
		));

		try {
			// 1. Server details shows Dynamic Mitigation Private Bypass and Bypass IPs regex
			mockMvc.perform(get("/server/DIAG-WEB-SRV"))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("Dynamic Mitigation Private Bypass:")))
					.andExpect(content().string(containsString("ENFORCED ON PRIVATE IPs")))
					.andExpect(content().string(containsString("Dynamic Mitigation Bypass IPs:")))
					.andExpect(content().string(containsString("^198\\.51\\.100\\.250$")));

			// 2. Block Diagnosis tab renders cleanly in Incidents without unrendered Thymeleaf tags
			mockMvc.perform(get("/events").param("tab", "diagnosis"))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("Block Diagnosis (Support Lookup)")))
					.andExpect(content().string(containsString("block-diagnosis-form")))
					.andExpect(content().string(not(containsString("th:if="))));

			// 3. HTMX diagnosis fragment works in VIEWER mode and sets HX-Push-Url
			collectorProperties.setMode(org.henbru.antidos.collector.config.CollectorMode.VIEWER);
			mockMvc.perform(get("/fragments/block-diagnosis")
							.param("ip", "198.51.100.42")
							.param("presetHours", "24"))
					.andExpect(status().isOk())
					.andExpect(header().string("HX-Push-Url", org.hamcrest.Matchers.startsWith("/events?tab=diagnosis")))
					.andExpect(content().string(containsString("diagnosis-results-container")))
					.andExpect(content().string(containsString("198.51.100.42")))
					.andExpect(content().string(not(containsString("th:if="))));

			// 4. Reduced UA summary triggers open UA candidate resolution table with 1-click Diagnose Exact UA
			collectorProperties.setMode(org.henbru.antidos.collector.config.CollectorMode.FULL);
			String testUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/149.0.0.0 Safari/537.36 DiagWebTest";
			userAgentMemoryService.updateManualOverride(
					testUa, org.henbru.antidos.collector.model.UserAgentManualOverride.AUTO, null, "TEST");
			mockMvc.perform(get("/fragments/block-diagnosis")
							.param("ua", "Windows/10 (Chrome/149.0)")
							.param("presetHours", "24"))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("Resolved Full User-Agent Candidates")))
					.andExpect(content().string(containsString("Diagnose Exact UA")))
					.andExpect(content().string(containsString("DiagWebTest")))
					.andExpect(content().string(not(containsString("th:if="))));
		} finally {
			collectorProperties.setMode(org.henbru.antidos.collector.config.CollectorMode.FULL);
			jdbcTemplate.update("DELETE FROM dim_user_agent WHERE raw_user_agent LIKE '%DiagWebTest%'");
			jdbcTemplate.update("DELETE FROM monitored_valves WHERE server_id = 'DIAG-WEB-SRV'");
			jdbcTemplate.update("DELETE FROM endpoint_heartbeats WHERE server_id = 'DIAG-WEB-SRV'");
		}
	}

	@Test
	void testServerResourceCorrelationViewsAndApi() throws Exception {
		java.time.Instant now = java.time.Instant.now();
		String srv = "RES-WEB-SRV";
		try {
			serverResourceService.recordEndpointPoll(srv, now.minusSeconds(60), 22L,
					new org.henbru.antidos.collector.model.SystemMetricsDto(
							0.32, 0.45, 1.1, 700_000_000L, 2_000_000_000L, 35.0, 5L, 120L, 25, 200));
			serverResourceService.recordEndpointPoll(srv, now.minusSeconds(30), 38L,
					new org.henbru.antidos.collector.model.SystemMetricsDto(
							0.58, 0.68, 1.8, 1_300_000_000L, 2_000_000_000L, 65.0, 7L, 270L, 62, 200));

			mockMvc.perform(get("/server/" + srv))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("Load &amp; Resource Correlation")))
					.andExpect(content().string(containsString("id=\"server-resource-data-payload\">{\"")))
					.andExpect(content().string(not(containsString("id=\"server-resource-data-payload\">{&quot;"))))
					.andExpect(content().string(containsString("serverResourceCorrelationChart")));

			mockMvc.perform(get("/fragments/server-resources")
							.param("serverId", srv)
							.param("hours", "24"))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("server-resource-correlation-section")))
					.andExpect(content().string(containsString("Process CPU (Avg / Peak)")))
					.andExpect(content().string(not(containsString("th:if="))));

			mockMvc.perform(get("/fragments/analytics-overview")
							.param("hours", "24")
							.param("tab", "resources")
							.param("servers", srv))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("Server Load &amp; Traffic Correlation")))
					.andExpect(content().string(containsString("fleetResourceCorrelationChart")));

			mockMvc.perform(get("/api/v1/analytics/resources")
							.param("hours", "24")
							.param("servers", srv))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.hasResourceTelemetry").value(true))
					.andExpect(jsonPath("$.totalSamples").value(2))
					.andExpect(jsonPath("$.points").isArray());
		} finally {
			jdbcTemplate.update("DELETE FROM server_resource_rollups WHERE server_id = ?", srv);
		}
	}

	@Test
	void testEndpointDrilldownModalRendersSuccessfully() throws Exception {
		String srv = "ep-drilldown-test-srv";
		java.time.Instant now = java.time.Instant.now();
		try {
			jdbcTemplate.update(
					"""
					INSERT INTO client_events (
					    server_id, valve_name, slot_key, slot_time, client_key, subnet_group,
					    ip_version, cidr_prefix, ip_v4_start, ip_v4_end,
					    request_count, retained_count, status, distinct_clients, distinct_user_agents,
					    returning_count, authenticated_count, ua_mismatch_count,
					    asn, as_org, country_code, client_type, enrichment_status,
					    sample_method, sample_uri, sample_user_agent, sample_authenticated, sample_returning_visitor,
					    last_updated_at
					) VALUES (?, 'TestValve', 'slot-1', ?, '198.51.100.10', '198.51.100.0/24',
					          4, 24, 3325256714, 3325256714,
					          120, 120, 'ACTIVE', 1, 1,
					          0, 12, 0,
					          64512, 'Cloud Host', 'DE', 'DATACENTER', 'ENRICHED',
					          'POST', '/portal/course/catalog', 'TestAgent/1.0', TRUE, FALSE, ?)
					""",
					srv, java.sql.Timestamp.from(now.minusSeconds(300)), java.sql.Timestamp.from(now)
			);

			mockMvc.perform(get("/analytics/endpoint-drilldown")
							.param("endpoint", "/portal/course/catalog")
							.param("method", "POST")
							.param("hours", "168")
							.param("servers", srv))
					.andExpect(status().isOk())
					.andExpect(content().string(containsString("id=\"endpoint-modal-wrapper\"")))
					.andExpect(content().string(containsString("/portal/course/catalog")))
					.andExpect(content().string(containsString("198.51.100.0/24")))
					.andExpect(content().string(containsString("TestAgent/1.0")));
		} finally {
			jdbcTemplate.update("DELETE FROM client_events WHERE server_id = ?", srv);
		}
	}
}

