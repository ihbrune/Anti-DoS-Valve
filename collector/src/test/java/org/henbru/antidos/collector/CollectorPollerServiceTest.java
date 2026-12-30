package org.henbru.antidos.collector;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.henbru.antidos.collector.config.EndpointConfig;
import org.henbru.antidos.collector.model.EndpointHeartbeat;
import org.henbru.antidos.collector.model.ValveDetailsDto;
import org.henbru.antidos.collector.model.ValveOverviewDto;
import org.henbru.antidos.collector.poller.CollectorPollerService;
import org.henbru.antidos.collector.poller.ValveStatusClient;
import org.henbru.antidos.collector.storage.ClientEventRepository;
import org.henbru.antidos.collector.storage.HeartbeatRepository;
import org.henbru.antidos.collector.storage.PollEventLogRepository;
import org.henbru.antidos.collector.storage.SlotSnapshotRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@SpringBootTest
class CollectorPollerServiceTest {

	@Autowired
	private CollectorPollerService pollerService;

	@MockitoBean
	private ValveStatusClient statusClient;

	@Autowired
	private HeartbeatRepository heartbeatRepository;

	@Autowired
	private SlotSnapshotRepository slotSnapshotRepository;

	@Autowired
	private ClientEventRepository clientEventRepository;

	@Autowired
	private PollEventLogRepository pollEventLogRepository;

	@Autowired
	private org.henbru.antidos.collector.storage.MonitoredValveRepository monitoredValveRepository;

	@Autowired
	private org.henbru.antidos.collector.enrichment.EntityResolver entityResolver;

	@Autowired
	private JdbcTemplate jdbcTemplate;

	@Autowired
	private org.henbru.antidos.collector.config.CollectorProperties properties;

	@BeforeEach
	void setUp() {
		jdbcTemplate.update("DELETE FROM client_events");
		jdbcTemplate.update("DELETE FROM slot_snapshots");
		jdbcTemplate.update("DELETE FROM poll_event_log");
		jdbcTemplate.update("DELETE FROM endpoint_heartbeats");
		jdbcTemplate.update("DELETE FROM monitored_valves");
		jdbcTemplate.update("DELETE FROM server_resource_rollups");
		pollerService.clearConfigHashes();
	}

	@Test
	void testPollEndpointNormalFlow() throws Exception {
		EndpointConfig endpoint = new EndpointConfig("POLL-TEST-NODE", "http://localhost:8080/antidos-status", "tok", false, true);

		ValveOverviewDto.ValveSummaryDto summary = new ValveOverviewDto.ValveSummaryDto(
				"POLL_VALVE", 1, "BLOCKING", false, false, 50, 60, 5, 5, 1, 500L, 499L, 2000L, 200L, 10, 1
		);
		org.henbru.antidos.collector.model.SystemMetricsDto sys = new org.henbru.antidos.collector.model.SystemMetricsDto(
				0.35, 0.50, 1.80, 536870912L, 2147483648L, 25.0, 42L, 180L, 24, 200
		);
		ValveOverviewDto overview = new ValveOverviewDto("2026-10-17T10:00:00Z", List.of(summary), null, 10L, 2048L, sys);
		when(statusClient.fetchOverview(any())).thenReturn(overview);

		ValveDetailsDto.SelectedSlotDto slotDto = new ValveDetailsDto.SelectedSlotDto(
				"previous", 4, 499L, false, "2026-10-17T09:59:00Z", "2026-10-17T10:00:00Z", 200L, 10, 1
		);
		ValveDetailsDto.BlockedClientDto blockedClient = new ValveDetailsDto.BlockedClientDto(
				"192.0.2.1", 60, 5, true, "2026-10-17T09:59:30Z"
		);
		ValveDetailsDto details = new ValveDetailsDto(
				"2026-10-17T10:00:00Z", null, slotDto, 1, "all", List.of(blockedClient), null
		);
		when(statusClient.fetchSlotDetails(any(), eq("POLL_VALVE"), eq("previous"), eq("all"), eq("all"), eq("0"))).thenReturn(details);

		pollerService.pollEndpoint(endpoint);

		// Verify heartbeat
		Optional<EndpointHeartbeat> hb = heartbeatRepository.findByServerId("POLL-TEST-NODE");
		assertTrue(hb.isPresent());
		assertTrue(hb.get().online());
		assertEquals(1, hb.get().valvesCount());
		assertEquals(0.35, hb.get().processCpuLoad());
		assertEquals(25.0, hb.get().heapUsedPercent());
		assertEquals(24, hb.get().tomcatBusyThreads());
		assertEquals(200, hb.get().tomcatMaxThreads());

		// Verify snapshot
		Optional<Long> latestKey = slotSnapshotRepository.findLatestSlotKey("POLL-TEST-NODE", "POLL_VALVE");
		assertTrue(latestKey.isPresent());
		assertEquals(499L, latestKey.get());

		// Verify blocked event
		var events = clientEventRepository.findRecentEvents("POLL-TEST-NODE", "192.0.2.1", 10);
		assertFalse(events.isEmpty());
		assertEquals("192.0.2.1", events.getFirst().clientKey());
		assertEquals(60, events.getFirst().requestCount());

		// Verify poll event log entry
		var pollLogs = pollEventLogRepository.findRecent(null, "ALL", "POLL-TEST-NODE", 10);
		assertFalse(pollLogs.isEmpty());
		assertEquals("SUCCESS", pollLogs.getFirst().status());
		assertEquals(200, pollLogs.getFirst().httpStatusCode());
		assertEquals(1, pollLogs.getFirst().valvesPolled());
		assertEquals(1, pollLogs.getFirst().slotsIngested());
		assertEquals(1, pollLogs.getFirst().eventsIngested());
		assertEquals(1, pollLogs.getFirst().blockedEventsIngested());
		assertEquals(0, pollLogs.getFirst().activeEventsIngested());
		assertEquals(0.35, pollLogs.getFirst().processCpuLoad());
		assertEquals(25.0, pollLogs.getFirst().heapUsedPercent());
		assertEquals(24, pollLogs.getFirst().tomcatBusyThreads());
		assertEquals(200, pollLogs.getFirst().tomcatMaxThreads());

		// Verify server resource rollup was persisted from poll telemetry
		Integer rollupCount = jdbcTemplate.queryForObject(
				"SELECT COUNT(*) FROM server_resource_rollups WHERE server_id = 'POLL-TEST-NODE'", Integer.class);
		assertEquals(1, rollupCount);
		Double avgCpuPct = jdbcTemplate.queryForObject(
				"SELECT sum_process_cpu_pct / cpu_samples FROM server_resource_rollups WHERE server_id = 'POLL-TEST-NODE'", Double.class);
		assertEquals(35.0, avgCpuPct, 0.01);
	}

	@Test
	void testPollEndpointWithActiveAndBlockedClients() throws Exception {
		EndpointConfig endpoint = new EndpointConfig("SUBNET-TEST-NODE", "http://localhost:8080/antidos-status", "tok", false, true);
		endpoint.setValves(List.of(new org.henbru.antidos.collector.config.EndpointValveConfig("SUBNET_VALVE", true, 10, "1000")));

		ValveOverviewDto.ValveSummaryDto summary = new ValveOverviewDto.ValveSummaryDto(
				"SUBNET_VALVE", 1, "BLOCKING", false, false, 50, 60, 5, 5, 1, 500L, 499L, 2000L, 200L, 10, 1
		);
		ValveOverviewDto overview = new ValveOverviewDto("2026-10-17T10:00:00Z", List.of(summary), null);
		when(statusClient.fetchOverview(any())).thenReturn(overview);

		ValveDetailsDto.SelectedSlotDto slotDto = new ValveDetailsDto.SelectedSlotDto(
				"previous", 4, 499L, false, "2026-10-17T09:59:00Z", "2026-10-17T10:00:00Z", 200L, 10, 1
		);
		ValveDetailsDto.BlockedClientDto blockedClient = new ValveDetailsDto.BlockedClientDto(
				"198.51.100.1", 70, 5, true, "2026-10-17T09:59:30Z"
		);
		ValveDetailsDto.ActiveClientDto activeClient1 = new ValveDetailsDto.ActiveClientDto(
				"203.0.113.0/24", 25, 0, 25, 100, 25
		);
		ValveDetailsDto.ActiveClientDto activeClient2 = new ValveDetailsDto.ActiveClientDto(
				"192.0.2.0/24", 15, 0, 15, 100, 15
		);
		// Sub-threshold active client (count = 1 < activeMinCount = 10) must be filtered out on ingest
		ValveDetailsDto.ActiveClientDto subThresholdClient = new ValveDetailsDto.ActiveClientDto(
				"198.18.0.0/24", 1, 0, 1, 100, 1
		);
		ValveDetailsDto details = new ValveDetailsDto(
				"2026-10-17T10:00:00Z",
				null,
				slotDto,
				1,
				"all",
				null,
				null,
				List.of(blockedClient),
				3,
				"1000",
				null,
				null,
				10,
				List.of(activeClient1, activeClient2, subThresholdClient),
				null
		);
		when(statusClient.fetchSlotDetails(any(), eq("SUBNET_VALVE"), eq("previous"), eq("all"), eq("all"), eq("1000"), isNull(), isNull(), eq(10))).thenReturn(details);

		pollerService.pollEndpoint(endpoint);

		var pollLogs = pollEventLogRepository.findRecent(null, "ALL", "SUBNET-TEST-NODE", 10);
		assertFalse(pollLogs.isEmpty());
		var log = pollLogs.getFirst();
		assertEquals(3, log.eventsIngested());
		assertEquals(1, log.blockedEventsIngested());
		assertEquals(2, log.activeEventsIngested());
		assertTrue(log.details().contains("3 event(s) (1 blocked, 2 active)"));
		assertTrue(clientEventRepository.findRecentEvents("SUBNET-TEST-NODE", "198.18.0.0/24", 5).isEmpty(),
				"Sub-threshold active client below activeMinCount=10 must not be stored");
	}

	@Test
	void testPollEndpointSkipsAlreadyCompletedSlot() throws Exception {
		EndpointConfig endpoint = new EndpointConfig("DEDUP-TEST-NODE", "http://localhost:8080/antidos-status", "tok", false, true);

		ValveOverviewDto.ValveSummaryDto summary = new ValveOverviewDto.ValveSummaryDto(
				"DEDUP_VALVE", 1, "BLOCKING", false, false, 50, 60, 5, 5, 0, 500L, 499L, 2000L, 200L, 10, 0
		);
		ValveOverviewDto overview = new ValveOverviewDto("2026-10-17T10:00:00Z", List.of(summary), null);
		when(statusClient.fetchOverview(any())).thenReturn(overview);

		ValveDetailsDto.SelectedSlotDto slotDto = new ValveDetailsDto.SelectedSlotDto(
				"previous", 4, 499L, false, "2026-10-17T09:59:00Z", "2026-10-17T10:00:00Z", 200L, 10, 0
		);
		ValveDetailsDto details = new ValveDetailsDto(
				"2026-10-17T10:00:00Z", null, slotDto, 0, "all", List.of(), null
		);
		when(statusClient.fetchSlotDetails(any(), eq("DEDUP_VALVE"), eq("previous"), eq("all"), eq("all"), eq("0"))).thenReturn(details);

		// First poll: ingests slot 499L
		pollerService.pollEndpoint(endpoint);
		verify(statusClient, times(1)).fetchSlotDetails(any(), eq("DEDUP_VALVE"), eq("previous"), eq("all"), eq("all"), eq("0"));

		// Second poll in same slot interval: lastCompletedSlotKey is still 499L
		pollerService.pollEndpoint(endpoint);

		// fetchSlotDetails must NOT have been called a second time
		verify(statusClient, times(1)).fetchSlotDetails(any(), eq("DEDUP_VALVE"), eq("previous"), eq("all"), eq("all"), eq("0"));
	}

	@Test
	void testPollEndpointFailureLogging() throws Exception {
		EndpointConfig endpoint = new EndpointConfig("FAIL-TEST-NODE", "http://localhost:8080/antidos-status", null, false, true);
		when(statusClient.fetchOverview(any())).thenThrow(new java.io.IOException("Connection refused"));

		pollerService.pollEndpoint(endpoint);

		var failLogs = pollEventLogRepository.findRecent(null, "ERROR", "FAIL-TEST-NODE", 10);
		assertFalse(failLogs.isEmpty());
		assertEquals("ERROR", failLogs.getFirst().status());
		assertTrue(failLogs.getFirst().errorMessage().contains("Connection refused"));
	}

	@Test
	void testPollEndpointWithValveFiltering() throws Exception {
		EndpointConfig endpoint = new EndpointConfig("FILTER-TEST-NODE", "http://localhost:8080/antidos-status", "tok", false, true, List.of("VALVE-WANTED"));

		ValveOverviewDto.ValveSummaryDto vWanted = new ValveOverviewDto.ValveSummaryDto(
				"VALVE-WANTED", 1, "BLOCKING", false, false, 50, 60, 5, 5, 0, 500L, 499L, 1000L, 100L, 5, 0
		);
		ValveOverviewDto.ValveSummaryDto vIgnored = new ValveOverviewDto.ValveSummaryDto(
				"VALVE-IGNORED", 2, "MONITORING", false, false, 50, 60, 5, 0, 0, 500L, 499L, 100L, 10L, 0, 0
		);
		ValveOverviewDto overview = new ValveOverviewDto("2026-10-17T10:00:00Z", List.of(vWanted, vIgnored), null);
		when(statusClient.fetchOverview(any())).thenReturn(overview);

		ValveDetailsDto.SelectedSlotDto slotDto = new ValveDetailsDto.SelectedSlotDto(
				"previous", 4, 499L, false, "2026-10-17T09:59:00Z", "2026-10-17T10:00:00Z", 100L, 5, 0
		);
		ValveDetailsDto details = new ValveDetailsDto("2026-10-17T10:00:00Z", null, slotDto, 0, "all", List.of(), null);
		when(statusClient.fetchSlotDetails(any(), eq("VALVE-WANTED"), eq("previous"), eq("all"), eq("all"), eq("0"))).thenReturn(details);

		pollerService.pollEndpoint(endpoint);

		// Verify only 1 valve was recorded in heartbeat
		Optional<EndpointHeartbeat> hb = heartbeatRepository.findByServerId("FILTER-TEST-NODE");
		assertTrue(hb.isPresent());
		assertEquals(1, hb.get().valvesCount());

		// Wanted valve polled
		verify(statusClient, times(1)).fetchSlotDetails(any(), eq("VALVE-WANTED"), eq("previous"), eq("all"), eq("all"), eq("0"));
		// Ignored valve was never polled
		verify(statusClient, never()).fetchSlotDetails(any(), eq("VALVE-IGNORED"), any(), any(), any(), any());
	}

	@Test
	void testPollFleetParallelExecution() throws Exception {
		EndpointConfig ep1 = new EndpointConfig("FLEET-NODE-1", "http://node1:8080/antidos-status", null, false, true);
		EndpointConfig ep2 = new EndpointConfig("FLEET-NODE-2", "http://node2:8080/antidos-status", null, false, true);

		ValveOverviewDto.ValveSummaryDto v1 = new ValveOverviewDto.ValveSummaryDto(
				"V1", 1, "BLOCKING", false, false, 50, 60, 5, 2, 0, 500L, 499L, 500L, 50L, 2, 0
		);
		ValveOverviewDto overview1 = new ValveOverviewDto("2026-10-18T10:00:00Z", List.of(v1), null);

		ValveOverviewDto.ValveSummaryDto v2 = new ValveOverviewDto.ValveSummaryDto(
				"V2", 1, "BLOCKING", false, false, 50, 60, 5, 3, 0, 500L, 499L, 800L, 80L, 3, 0
		);
		ValveOverviewDto overview2 = new ValveOverviewDto("2026-10-18T10:00:00Z", List.of(v2), null);

		when(statusClient.fetchOverview(argThat(ep -> ep != null && "FLEET-NODE-1".equals(ep.getName())))).thenReturn(overview1);
		when(statusClient.fetchOverview(argThat(ep -> ep != null && "FLEET-NODE-2".equals(ep.getName())))).thenReturn(overview2);

		ValveDetailsDto.SelectedSlotDto slotDto = new ValveDetailsDto.SelectedSlotDto(
				"previous", 4, 499L, false, "2026-10-18T09:59:00Z", "2026-10-18T10:00:00Z", 50L, 2, 0
		);
		ValveDetailsDto details = new ValveDetailsDto("2026-10-18T10:00:00Z", null, slotDto, 0, "all", List.of(), null);
		when(statusClient.fetchSlotDetails(any(), any(), eq("previous"), any(), any(), any())).thenReturn(details);

		org.henbru.antidos.collector.config.CollectorProperties testProps = new org.henbru.antidos.collector.config.CollectorProperties();
		testProps.setEndpoints(List.of(ep1, ep2));
		testProps.setParallelFleetPolling(true);

		CollectorPollerService customPoller = new CollectorPollerService(
				testProps,
				statusClient,
				heartbeatRepository,
				slotSnapshotRepository,
				clientEventRepository,
				pollEventLogRepository
		);

		customPoller.pollFleet();

		// Verify both endpoints were polled and recorded heartbeats
		Optional<EndpointHeartbeat> hb1 = heartbeatRepository.findByServerId("FLEET-NODE-1");
		Optional<EndpointHeartbeat> hb2 = heartbeatRepository.findByServerId("FLEET-NODE-2");

		assertTrue(hb1.isPresent());
		assertTrue(hb1.get().online());
		assertEquals("FLEET-NODE-1", hb1.get().serverId());

		assertTrue(hb2.isPresent());
		assertTrue(hb2.get().online());
		assertEquals("FLEET-NODE-2", hb2.get().serverId());

		customPoller.shutdown();
	}

	@Test
	void testPollEndpointWithActiveTrackingRule() throws Exception {
		org.henbru.antidos.collector.config.CollectorProperties testProps = new org.henbru.antidos.collector.config.CollectorProperties();
		testProps.getValveRules().put("SUBNET-VALVE", new org.henbru.antidos.collector.config.ValveRuleConfig(true, 1, "2000"));

		EndpointConfig ep = new EndpointConfig("SUBNET-NODE", "http://subnet-host:8080/antidos-status", null, false, true);
		testProps.setEndpoints(List.of(ep));

		ValveOverviewDto.ValveSummaryDto v = new ValveOverviewDto.ValveSummaryDto(
				"SUBNET-VALVE", 1, "BLOCKING", false, false, 50, 60, 5, 3, 0, 500L, 499L, 800L, 80L, 3, 0
		);
		ValveOverviewDto overview = new ValveOverviewDto("2026-10-18T10:00:00Z", List.of(v), null);
		when(statusClient.fetchOverview(any())).thenReturn(overview);

		ValveDetailsDto.SelectedSlotDto slotDto = new ValveDetailsDto.SelectedSlotDto(
				"previous", 4, 499L, false, "2026-10-18T09:59:00Z", "2026-10-18T10:00:00Z", 50L, 2, 0
		);
		ValveDetailsDto details = new ValveDetailsDto("2026-10-18T10:00:00Z", null, slotDto, 0, "all", List.of(), null);
		when(statusClient.fetchSlotDetails(any(), eq("SUBNET-VALVE"), eq("previous"), eq("all"), eq("all"), eq("2000"), isNull(), isNull(), eq(1)))
				.thenReturn(details);

		CollectorPollerService customPoller = new CollectorPollerService(
				testProps,
				statusClient,
				heartbeatRepository,
				slotSnapshotRepository,
				clientEventRepository,
				pollEventLogRepository
		);

		customPoller.pollFleet();

		verify(statusClient, times(1)).fetchSlotDetails(any(), eq("SUBNET-VALVE"), eq("previous"), eq("all"), eq("all"), eq("2000"), isNull(), isNull(), eq(1));
		customPoller.shutdown();
	}

	@Test
	void testPollerInMemoryConfigDirtyCheck() throws Exception {
		EndpointConfig endpoint = new EndpointConfig("DIRTY-CHECK-NODE", "http://localhost:8080/antidos-status", "tok", false, true);

		ValveOverviewDto.ValveSummaryDto v1 = new ValveOverviewDto.ValveSummaryDto(
				"RATE_LIMITER",
				"Description 1",
				1,
				"BLOCKING",
				false,
				false,
				429,
				50,
				60,
				5,
				0.8f,
				32,
				64,
				10000,
				10000,
				"/api/*",
				"*.css",
				"127.0.0.1",
				null,
				"/antidos-status",
				"127.0.0.1",
				0L,
				10,
				0,
				500L,
				499L,
				1000L,
				100L,
				10,
				0,
				5,
				true,
				true
		);
		when(statusClient.fetchOverview(any())).thenReturn(new ValveOverviewDto("2026-10-18T10:00:00Z", List.of(v1), null));

		ValveDetailsDto.SelectedSlotDto slotDto = new ValveDetailsDto.SelectedSlotDto(
				"previous", 4, 499L, false, "2026-10-18T09:59:00Z", "2026-10-18T10:00:00Z", 100L, 10, 0
		);
		when(statusClient.fetchSlotDetails(any(), any(), any(), any(), any(), any())).thenReturn(
				new ValveDetailsDto("2026-10-18T10:00:00Z", null, slotDto, 0, "all", List.of(), null)
		);

		// 1. First poll -> Must write to monitored_valves
		pollerService.pollEndpoint(endpoint);

		var valveOpt1 = monitoredValveRepository.findByServerIdAndValveName("DIRTY-CHECK-NODE", "RATE_LIMITER");
		assertTrue(valveOpt1.isPresent());
		assertEquals(50, valveOpt1.get().allowedRequestsPerSlot());
		assertEquals("Description 1", valveOpt1.get().description());
		Instant firstUpdated = valveOpt1.get().lastUpdatedAt();

		// Wait briefly to ensure timestamps would differ if written
		Thread.sleep(50);

		// 2. Second poll with SAME config (only transient traffic counter changed, e.g. totalRequests = 1200)
		ValveOverviewDto.ValveSummaryDto v1SameConfig = new ValveOverviewDto.ValveSummaryDto(
				"RATE_LIMITER",
				"Description 1",
				1,
				"BLOCKING",
				false,
				false,
				429,
				50,
				60,
				5,
				0.8f,
				32,
				64,
				10000,
				10000,
				"/api/*",
				"*.css",
				"127.0.0.1",
				null,
				"/antidos-status",
				"127.0.0.1",
				0L,
				15, // traffic counter changed
				0,
				500L,
				499L,
				1200L, // traffic counter changed
				100L,
				10,
				0,
				5,
				true,
				true
		);
		when(statusClient.fetchOverview(any())).thenReturn(new ValveOverviewDto("2026-10-18T10:00:15Z", List.of(v1SameConfig), null));

		pollerService.pollEndpoint(endpoint);

		var valveOpt2 = monitoredValveRepository.findByServerIdAndValveName("DIRTY-CHECK-NODE", "RATE_LIMITER");
		assertTrue(valveOpt2.isPresent());
		// In-Memory Dirty Check: Timestamp must be EXACTLY the same, meaning 0 DB writes occurred!
		assertEquals(firstUpdated, valveOpt2.get().lastUpdatedAt());

		// 3. Third poll with CHANGED config (allowedRequestsPerSlot = 80, description = "Updated Description")
		Thread.sleep(50);
		ValveOverviewDto.ValveSummaryDto v2ChangedConfig = new ValveOverviewDto.ValveSummaryDto(
				"RATE_LIMITER",
				"Updated Description",
				1,
				"BLOCKING",
				false,
				false,
				429,
				80, // changed!
				60,
				5,
				0.8f,
				32,
				64,
				10000,
				10000,
				"/api/*",
				"*.css",
				"127.0.0.1",
				null,
				"/antidos-status",
				"127.0.0.1",
				0L,
				15,
				0,
				500L,
				499L,
				1250L,
				100L,
				10,
				0,
				5,
				true,
				true
		);
		when(statusClient.fetchOverview(any())).thenReturn(new ValveOverviewDto("2026-10-18T10:00:30Z", List.of(v2ChangedConfig), null));

		pollerService.pollEndpoint(endpoint);

		var valveOpt3 = monitoredValveRepository.findByServerIdAndValveName("DIRTY-CHECK-NODE", "RATE_LIMITER");
		assertTrue(valveOpt3.isPresent());
		assertEquals(80, valveOpt3.get().allowedRequestsPerSlot());
		assertEquals("Updated Description", valveOpt3.get().description());
		assertNotEquals(firstUpdated, valveOpt3.get().lastUpdatedAt());
	}

	@Test
	void testPollEndpointVisitorCookieHandling() throws Exception {
		EndpointConfig endpoint = new EndpointConfig("COOKIE-TEST-NODE", "http://localhost:8080/antidos-status", "tok", false, true);

		ValveOverviewDto.ValveSummaryDto summary = new ValveOverviewDto.ValveSummaryDto(
				"COOKIE_VALVE", 1, "BLOCKING", false, false, 50, 60, 5, 5, 1, 500L, 499L, 2000L, 200L, 10, 1
		);
		ValveOverviewDto overview = new ValveOverviewDto("2026-10-17T10:00:00Z", List.of(summary), null);
		when(statusClient.fetchOverview(any())).thenReturn(overview);

		ValveDetailsDto.SelectedSlotDto slotDto = new ValveDetailsDto.SelectedSlotDto(
				"previous", 4, 499L, false, "2026-10-17T09:59:00Z", "2026-10-17T10:00:00Z", 200L, 10, 1
		);

		// Case 1: Header has visitorCookieEnabled = true
		ValveDetailsDto.ValveHeaderDto headerEnabled = new ValveDetailsDto.ValveHeaderDto(
				"COOKIE_VALVE", 500L, 499L, 60, 5, true
		);
		ValveDetailsDto.BlockedClientDto blockedClient = new ValveDetailsDto.BlockedClientDto(
				"192.0.2.1", 60, 5, 65, true, "2026-10-17T09:59:30Z", 1, 15, 3
		);
		ValveDetailsDto.ActiveClientDto activeClient = new ValveDetailsDto.ActiveClientDto(
				"192.0.2.2", 25, 0, 25, 50, 50, 1, 20, 1
		);
		ValveDetailsDto detailsEnabled = new ValveDetailsDto(
				"2026-10-17T10:00:00Z", headerEnabled, slotDto, 1, "all", null, null, List.of(blockedClient), 1, "all", null, null, null, List.of(activeClient), null
		);
		when(statusClient.fetchSlotDetails(any(), eq("COOKIE_VALVE"), eq("previous"), eq("all"), eq("all"), eq("0"))).thenReturn(detailsEnabled);

		pollerService.pollEndpoint(endpoint);

		var blockedEvents = clientEventRepository.findRecentEvents("COOKIE-TEST-NODE", "192.0.2.1", 5);
		assertFalse(blockedEvents.isEmpty());
		assertEquals(15, blockedEvents.getFirst().returningCount());
		assertEquals(3, blockedEvents.getFirst().authenticatedCount());

		var activeEvents = clientEventRepository.findRecentEvents("COOKIE-TEST-NODE", "192.0.2.2", 5);
		assertFalse(activeEvents.isEmpty());
		assertEquals(20, activeEvents.getFirst().returningCount());
		assertEquals(1, activeEvents.getFirst().authenticatedCount());

		// Case 2: Header has visitorCookieEnabled = false -> counts must be stored as null!
		ValveOverviewDto.ValveSummaryDto summary2 = new ValveOverviewDto.ValveSummaryDto(
				"COOKIE_VALVE", 1, "BLOCKING", false, false, 50, 60, 5, 5, 1, 501L, 500L, 2000L, 200L, 10, 1
		);
		when(statusClient.fetchOverview(any())).thenReturn(new ValveOverviewDto("2026-10-17T10:01:00Z", List.of(summary2), null));

		ValveDetailsDto.ValveHeaderDto headerDisabled = new ValveDetailsDto.ValveHeaderDto(
				"COOKIE_VALVE", 501L, 500L, 60, 5, false, false
		);
		ValveDetailsDto.SelectedSlotDto slotDto2 = new ValveDetailsDto.SelectedSlotDto(
				"previous", 4, 500L, false, "2026-10-17T10:00:00Z", "2026-10-17T10:01:00Z", 200L, 10, 1
		);
		ValveDetailsDto detailsDisabled = new ValveDetailsDto(
				"2026-10-17T10:01:00Z", headerDisabled, slotDto2, 1, "all", null, null, List.of(blockedClient), 1, "all", null, null, null, List.of(activeClient), null
		);
		when(statusClient.fetchSlotDetails(any(), eq("COOKIE_VALVE"), eq("previous"), eq("all"), eq("all"), eq("0"))).thenReturn(detailsDisabled);

		pollerService.pollEndpoint(endpoint);

		var blockedEventsDisabled = clientEventRepository.findRecentEvents("COOKIE-TEST-NODE", "192.0.2.1", 5)
				.stream().filter(e -> e.slotKey() == 500L).findFirst();
		assertTrue(blockedEventsDisabled.isPresent());
		assertNull(blockedEventsDisabled.get().returningCount(), "Should be null when visitor tracking is disabled");
		assertNull(blockedEventsDisabled.get().authenticatedCount(), "Should be null when auth tracking is disabled");
	}

	@Test
	void testPollHoneypotValveTagsClientEntity() throws Exception {
		EndpointConfig endpoint = new EndpointConfig(
				"HONEYPOT-NODE", "http://localhost:8080/antidos-status", null, false, true
		);

		ValveOverviewDto.ValveSummaryDto honeypotSummary = new ValveOverviewDto.ValveSummaryDto(
				"HONEYPOT-PROBE-VALVE", 1, "BLOCKING", false, true, 0, 60, 5, 5, 1, 600L, 599L, 100L, 1L, 1, 1
		);
		when(statusClient.fetchOverview(any())).thenReturn(new ValveOverviewDto("2026-10-17T10:00:00Z", List.of(honeypotSummary), null));

		ValveDetailsDto.ValveHeaderDto header = new ValveDetailsDto.ValveHeaderDto(
				"HONEYPOT-PROBE-VALVE", 600L, 599L, 60, 5, false
		);
		ValveDetailsDto.SelectedSlotDto slotDto = new ValveDetailsDto.SelectedSlotDto(
				"previous", 4, 599L, false, "2026-10-17T09:59:00Z", "2026-10-17T10:00:00Z", 1L, 1, 1
		);
		ValveDetailsDto.BlockedClientDto blockedClient = new ValveDetailsDto.BlockedClientDto(
				"198.51.100.222", 1, 0, 1, true, "2026-10-17T09:59:10Z", 1, null, null
		);
		ValveDetailsDto details = new ValveDetailsDto(
				"2026-10-17T10:00:00Z", header, slotDto, 1, "all", null, null, List.of(blockedClient), 0, "all", null, null, null, List.of(), null
		);
		when(statusClient.fetchSlotDetails(any(), eq("HONEYPOT-PROBE-VALVE"), eq("previous"), eq("all"), eq("all"), eq("0"))).thenReturn(details);

		pollerService.pollEndpoint(endpoint);

		var events = clientEventRepository.findRecentEvents("HONEYPOT-NODE", "198.51.100.222", 5);
		assertFalse(events.isEmpty());
		assertTrue(events.getFirst().isHoneypot());

		var entity = entityResolver.getOrCreate("198.51.100.222", Instant.now());
		assertNotNull(entity.tags());
		assertTrue(entity.tags().contains("HONEYPOT_TRIGGERED"));
	}

	@Test
	void testPollRenamedValveDeactivatesOldValve() throws Exception {
		EndpointConfig endpoint = new EndpointConfig(
				"RENAME-NODE", "http://localhost:8080/antidos-status", null, false, true
		);

		// 1. Initial poll with old valve name "OLD_VALVE_NAME"
		ValveOverviewDto.ValveSummaryDto oldValve = new ValveOverviewDto.ValveSummaryDto(
				"OLD_VALVE_NAME", 1, "BLOCKING", false, true, 50, 60, 5, 5, 1, 100L, 99L, 100L, 0L, 1, 0
		);
		when(statusClient.fetchOverview(any())).thenReturn(new ValveOverviewDto("2026-10-18T10:00:00Z", List.of(oldValve), null));
		when(statusClient.fetchSlotDetails(any(), any(), any(), any(), any(), any())).thenReturn(
				new ValveDetailsDto("2026-10-18T10:00:00Z", null, null, 0, "all", List.of(), null)
		);

		pollerService.pollEndpoint(endpoint);

		var oldValveOpt = monitoredValveRepository.findByServerIdAndValveName("RENAME-NODE", "OLD_VALVE_NAME");
		assertTrue(oldValveOpt.isPresent());
		assertTrue(oldValveOpt.get().isActive());

		// 2. Server renames valve to "NEW_VALVE_NAME" -> Poll returns only new valve
		ValveOverviewDto.ValveSummaryDto newValve = new ValveOverviewDto.ValveSummaryDto(
				"NEW_VALVE_NAME", 1, "BLOCKING", false, true, 50, 60, 5, 5, 1, 101L, 100L, 150L, 0L, 1, 0
		);
		when(statusClient.fetchOverview(any())).thenReturn(new ValveOverviewDto("2026-10-18T10:00:15Z", List.of(newValve), null));

		pollerService.pollEndpoint(endpoint);

		var oldValveOptAfter = monitoredValveRepository.findByServerIdAndValveName("RENAME-NODE", "OLD_VALVE_NAME");
		assertTrue(oldValveOptAfter.isPresent());
		assertFalse(oldValveOptAfter.get().isActive(), "Old valve should be marked inactive after renaming");

		var newValveOpt = monitoredValveRepository.findByServerIdAndValveName("RENAME-NODE", "NEW_VALVE_NAME");
		assertTrue(newValveOpt.isPresent());
		assertTrue(newValveOpt.get().isActive(), "New valve should be active");
	}

	@Test
	void testPollEndpointDifferentiatesMarkingAndSimulationValves() throws Exception {
		EndpointConfig endpoint = new EndpointConfig(
				"MARKING-TEST-NODE", "http://localhost:8080/antidos-status", "tok", false, true
		);

		ValveOverviewDto.ValveSummaryDto markingValve = new ValveOverviewDto.ValveSummaryDto(
				"GEGEN MAILSAMMLER", 1, "MARKING", false, false, 15, 60, 5, 5, 2, 700L, 699L, 1000L, 120L, 10, 2
		);
		ValveOverviewDto.ValveSummaryDto simulationValve = new ValveOverviewDto.ValveSummaryDto(
				"SUBNET-SIM", 2, "BLOCKING", true, false, 100, 60, 5, 5, 1, 700L, 699L, 500L, 150L, 5, 1
		);
		ValveOverviewDto overview = new ValveOverviewDto(
				"2026-10-31T12:00:00Z", List.of(markingValve, simulationValve), null
		);
		when(statusClient.fetchOverview(any())).thenReturn(overview);

		ValveDetailsDto.SelectedSlotDto markingSlot = new ValveDetailsDto.SelectedSlotDto(
				"previous", 4, 699L, false, "2026-10-31T11:59:00Z", "2026-10-31T12:00:00Z", 120L, 10, 2
		);
		ValveDetailsDto.BlockedClientDto markedClient1 = new ValveDetailsDto.BlockedClientDto(
				"198.51.100.77", 15, 8, true, "2026-10-31T11:59:20Z"
		);
		ValveDetailsDto.BlockedClientDto markedClient2 = new ValveDetailsDto.BlockedClientDto(
				"198.51.100.78", 15, 4, true, "2026-10-31T11:59:40Z"
		);
		ValveDetailsDto markingDetails = new ValveDetailsDto(
				"2026-10-31T12:00:00Z", null, markingSlot, 2, "all", List.of(markedClient1, markedClient2), null
		);
		when(statusClient.fetchSlotDetails(any(), eq("GEGEN MAILSAMMLER"), eq("previous"), eq("all"), eq("all"), eq("0")))
				.thenReturn(markingDetails);

		ValveDetailsDto.SelectedSlotDto simSlot = new ValveDetailsDto.SelectedSlotDto(
				"previous", 4, 699L, false, "2026-10-31T11:59:00Z", "2026-10-31T12:00:00Z", 150L, 5, 1
		);
		ValveDetailsDto.BlockedClientDto simClient = new ValveDetailsDto.BlockedClientDto(
				"203.0.113.0/24", 100, 35, true, "2026-10-31T11:59:30Z"
		);
		ValveDetailsDto simDetails = new ValveDetailsDto(
				"2026-10-31T12:00:00Z", null, simSlot, 1, "all", List.of(simClient), null
		);
		when(statusClient.fetchSlotDetails(any(), eq("SUBNET-SIM"), eq("previous"), eq("all"), eq("all"), eq("0")))
				.thenReturn(simDetails);

		pollerService.pollEndpoint(endpoint);

		// Verify ClientEvents have status = MARKED
		var events1 = clientEventRepository.findRecentEvents("MARKING-TEST-NODE", "198.51.100.77", 5);
		assertEquals(1, events1.size());
		assertEquals(org.henbru.antidos.collector.model.ClientEvent.STATUS_MARKED, events1.getFirst().status());
		assertTrue(events1.getFirst().isMarked());
		assertFalse(events1.getFirst().isBlocked());

		var simEvents = clientEventRepository.findRecentEvents("MARKING-TEST-NODE", "203.0.113.0/24", 5);
		assertEquals(1, simEvents.size());
		assertEquals(org.henbru.antidos.collector.model.ClientEvent.STATUS_MARKED, simEvents.getFirst().status());
		assertTrue(simEvents.getFirst().isMarked());

		// Verify SlotSnapshots have blockedCounters = 0 and markedCounters > 0
		var snapshots = slotSnapshotRepository.findRecent("MARKING-TEST-NODE", "GEGEN MAILSAMMLER", 5);
		assertEquals(1, snapshots.size());
		assertEquals(0, snapshots.getFirst().blockedCounters());
		assertEquals(2, snapshots.getFirst().markedCounters());

		// Verify PollEventLog records 0 blocked and 3 marked events
		var pollLogs = pollEventLogRepository.findRecent(null, "ALL", "MARKING-TEST-NODE", 5);
		assertFalse(pollLogs.isEmpty());
		var log = pollLogs.getFirst();
		assertEquals(3, log.eventsIngested());
		assertEquals(0, log.blockedEventsIngested());
		assertEquals(3, log.markedEventsIngested());
		assertEquals(0, log.activeEventsIngested());
		assertTrue(log.details().contains("3 marked"));
	}

	@Test
	void testPollEndpointRelevantAuthScope() throws Exception {
		EndpointConfig endpoint = new EndpointConfig("SCOPE-TEST-NODE", "http://localhost:8080/antidos-status", "tok", false, true);

		ValveOverviewDto.ValveSummaryDto v1 = new ValveOverviewDto.ValveSummaryDto(
				"SCOPE_VALVE",
				"Scope Limiter Test",
				1,
				"BLOCKING",
				false,
				false,
				429,
				50,
				60,
				5,
				0.8f,
				32,
				64,
				10000,
				10000,
				"/api/*",
				"*.css",
				"127.0.0.1",
				null,
				"/antidos-status",
				"127.0.0.1",
				"auto",
				false,
				"_adv",
				true,
				"COOKIE",
				"AUTH_COOKIE",
				"/trust",
				900,
				50000,
				25,
				"AUTHENTICATED_ONLY",
				0L,
				10,
				0,
				500L,
				499L,
				1000L,
				800L,
				950L,
				750L,
				10,
				0,
				5,
				true,
				true
		);
		when(statusClient.fetchOverview(any())).thenReturn(new ValveOverviewDto("2026-10-18T10:00:00Z", List.of(v1), null));

		pollerService.pollEndpoint(endpoint);

		var valveOpt = monitoredValveRepository.findByServerIdAndValveName("SCOPE-TEST-NODE", "SCOPE_VALVE");
		assertTrue(valveOpt.isPresent());
		assertEquals("AUTHENTICATED_ONLY", valveOpt.get().relevantAuthScope());
		assertEquals("badge-success", valveOpt.get().relevantAuthScopeBadgeClass());

		// Second poll with scope changed to UNAUTHENTICATED_ONLY
		ValveOverviewDto.ValveSummaryDto v2 = new ValveOverviewDto.ValveSummaryDto(
				"SCOPE_VALVE",
				"Scope Limiter Test",
				1,
				"BLOCKING",
				false,
				false,
				429,
				50,
				60,
				5,
				0.8f,
				32,
				64,
				10000,
				10000,
				"/api/*",
				"*.css",
				"127.0.0.1",
				null,
				"/antidos-status",
				"127.0.0.1",
				"auto",
				false,
				"_adv",
				true,
				"COOKIE",
				"AUTH_COOKIE",
				"/trust",
				900,
				50000,
				25,
				"UNAUTHENTICATED_ONLY",
				0L,
				10,
				0,
				500L,
				499L,
				1050L,
				820L,
				950L,
				750L,
				10,
				0,
				5,
				true,
				true
		);
		when(statusClient.fetchOverview(any())).thenReturn(new ValveOverviewDto("2026-10-18T10:01:00Z", List.of(v2), null));

		pollerService.pollEndpoint(endpoint);

		var updatedOpt = monitoredValveRepository.findByServerIdAndValveName("SCOPE-TEST-NODE", "SCOPE_VALVE");
		assertTrue(updatedOpt.isPresent());
		assertEquals("UNAUTHENTICATED_ONLY", updatedOpt.get().relevantAuthScope());
		assertEquals("badge-warning", updatedOpt.get().relevantAuthScopeBadgeClass());
	}

	@Test
	void testCatchUpThrottledToMaxSlotsPerPoll() throws Exception {
		EndpointConfig endpoint = new EndpointConfig("THROTTLE-NODE", "http://localhost:8080/antidos-status", "tok", false, true);

		// Seed previous completed slot 100 in DB
		slotSnapshotRepository.upsert(new org.henbru.antidos.collector.model.SlotSnapshot(
				null, "THROTTLE-NODE", "THROTTLE_VALVE", 100L,
				Instant.now().minusSeconds(60), Instant.now().minusSeconds(50),
				100L, 5, 0, 0, true, Instant.now()
		));

		// Valve summary reports currentSlotKey=106, lastCompletedSlotKey=105
		// Missed slots are: 101, 102, 103, 104
		ValveOverviewDto.ValveSummaryDto summary = new ValveOverviewDto.ValveSummaryDto(
				"THROTTLE_VALVE", 1, "BLOCKING", false, false, 50, 10, 10, 5, 1,
				106L, 105L, 5000L, 450L, 10, 0
		);
		when(statusClient.fetchOverview(any())).thenReturn(new ValveOverviewDto("2026-11-10T12:00:00Z", List.of(summary), null));

		ValveDetailsDto.SelectedSlotDto slot101 = new ValveDetailsDto.SelectedSlotDto(
				"101", 1, 101L, false, "2026-11-10T11:59:10Z", "2026-11-10T11:59:20Z", 100L, 5, 0
		);
		ValveDetailsDto.SelectedSlotDto slot102 = new ValveDetailsDto.SelectedSlotDto(
				"102", 2, 102L, false, "2026-11-10T11:59:20Z", "2026-11-10T11:59:30Z", 100L, 5, 0
		);

		when(statusClient.fetchSlotDetails(any(), eq("THROTTLE_VALVE"), eq("101"), any(), any(), any()))
				.thenReturn(new ValveDetailsDto("2026-11-10T12:00:00Z", null, slot101, 0, "all", List.of(), null));
		when(statusClient.fetchSlotDetails(any(), eq("THROTTLE_VALVE"), eq("102"), any(), any(), any()))
				.thenReturn(new ValveDetailsDto("2026-11-10T12:00:00Z", null, slot102, 0, "all", List.of(), null));

		properties.setMaxCatchUpSlotsPerPoll(2);

		pollerService.pollEndpoint(endpoint);

		// Must have fetched slot 101 and 102
		verify(statusClient, times(1)).fetchSlotDetails(any(), eq("THROTTLE_VALVE"), eq("101"), any(), any(), any());
		verify(statusClient, times(1)).fetchSlotDetails(any(), eq("THROTTLE_VALVE"), eq("102"), any(), any(), any());

		// Must NOT have fetched slot 103 or 104 in this cycle due to maxCatchUpSlotsPerPoll = 2
		verify(statusClient, never()).fetchSlotDetails(any(), eq("THROTTLE_VALVE"), eq("103"), any(), any(), any());
		verify(statusClient, never()).fetchSlotDetails(any(), eq("THROTTLE_VALVE"), eq("104"), any(), any(), any());

		// Latest completed key in snapshot repo should now be 102
		Optional<Long> latest = slotSnapshotRepository.findLatestCompletedSlotKey("THROTTLE-NODE", "THROTTLE_VALVE");
		assertTrue(latest.isPresent());
		assertEquals(102L, latest.get());
	}

	@Test
	void testCatchUpFastFailCircuitBreaker() throws Exception {
		EndpointConfig endpoint = new EndpointConfig("CB-NODE", "http://localhost:8080/antidos-status", "tok", false, true);

		// Seed previous completed slot 100 in DB
		slotSnapshotRepository.upsert(new org.henbru.antidos.collector.model.SlotSnapshot(
				null, "CB-NODE", "CB_VALVE", 100L,
				Instant.now().minusSeconds(60), Instant.now().minusSeconds(50),
				100L, 5, 0, 0, true, Instant.now()
		));

		// Valve summary reports currentSlotKey=106, lastCompletedSlotKey=105
		ValveOverviewDto.ValveSummaryDto summary = new ValveOverviewDto.ValveSummaryDto(
				"CB_VALVE", 1, "BLOCKING", false, false, 50, 10, 10, 5, 1,
				106L, 105L, 5000L, 450L, 10, 0
		);
		when(statusClient.fetchOverview(any())).thenReturn(new ValveOverviewDto("2026-11-10T12:00:00Z", List.of(summary), null));

		// Slot 101 times out
		when(statusClient.fetchSlotDetails(any(), eq("CB_VALVE"), eq("101"), any(), any(), any()))
				.thenThrow(new java.net.http.HttpTimeoutException("request timed out"));

		properties.setMaxCatchUpSlotsPerPoll(5);

		pollerService.pollEndpoint(endpoint);

		// Must have attempted slot 101
		verify(statusClient, times(1)).fetchSlotDetails(any(), eq("CB_VALVE"), eq("101"), any(), any(), any());

		// Circuit breaker must immediately abort: no slots 102..104 and no "previous"
		verify(statusClient, never()).fetchSlotDetails(any(), eq("CB_VALVE"), eq("102"), any(), any(), any());
		verify(statusClient, never()).fetchSlotDetails(any(), eq("CB_VALVE"), eq("103"), any(), any(), any());
		verify(statusClient, never()).fetchSlotDetails(any(), eq("CB_VALVE"), eq("previous"), any(), any(), any());

		// Poll log status should be WARNING with error details
		var pollLogs = pollEventLogRepository.findRecent(null, "ALL", "CB-NODE", 5);
		assertFalse(pollLogs.isEmpty());
		assertEquals("WARNING", pollLogs.getFirst().status());
		assertTrue(pollLogs.getFirst().errorMessage().contains("slot '101' failed"));
	}

	@Test
	void testCatchUpDropsAncientSlotsBeyondMaxLag() throws Exception {
		EndpointConfig endpoint = new EndpointConfig("LAG-NODE", "http://localhost:8080/antidos-status", "tok", false, true);

		// Seed previous completed slot 50 in DB
		slotSnapshotRepository.upsert(new org.henbru.antidos.collector.model.SlotSnapshot(
				null, "LAG-NODE", "LAG_VALVE", 50L,
				Instant.now().minusSeconds(600), Instant.now().minusSeconds(590),
				100L, 5, 0, 0, true, Instant.now()
		));

		// Server advanced to lastCompletedSlotKey = 100, numberOfSlots = 20
		// Total missing = 50 slots!
		ValveOverviewDto.ValveSummaryDto summary = new ValveOverviewDto.ValveSummaryDto(
				"LAG_VALVE", 1, "BLOCKING", false, false, 50, 10, 20, 5, 1,
				101L, 100L, 5000L, 450L, 10, 0
		);
		when(statusClient.fetchOverview(any())).thenReturn(new ValveOverviewDto("2026-11-10T12:00:00Z", List.of(summary), null));

		// Set max lag to 4 slots (100 - 4 = 96) and max catch up slots to 2
		properties.setMaxCatchUpLagSlots(4);
		properties.setMaxCatchUpSlotsPerPoll(2);

		ValveDetailsDto.SelectedSlotDto slot96 = new ValveDetailsDto.SelectedSlotDto(
				"96", 1, 96L, false, "2026-11-10T11:59:10Z", "2026-11-10T11:59:20Z", 100L, 5, 0
		);
		ValveDetailsDto.SelectedSlotDto slot97 = new ValveDetailsDto.SelectedSlotDto(
				"97", 2, 97L, false, "2026-11-10T11:59:20Z", "2026-11-10T11:59:30Z", 100L, 5, 0
		);

		when(statusClient.fetchSlotDetails(any(), eq("LAG_VALVE"), eq("96"), any(), any(), any()))
				.thenReturn(new ValveDetailsDto("2026-11-10T12:00:00Z", null, slot96, 0, "all", List.of(), null));
		when(statusClient.fetchSlotDetails(any(), eq("LAG_VALVE"), eq("97"), any(), any(), any()))
				.thenReturn(new ValveDetailsDto("2026-11-10T12:00:00Z", null, slot97, 0, "all", List.of(), null));

		pollerService.pollEndpoint(endpoint);

		// Slots 51..95 were dropped! Must start at 96
		verify(statusClient, never()).fetchSlotDetails(any(), eq("LAG_VALVE"), eq("51"), any(), any(), any());
		verify(statusClient, times(1)).fetchSlotDetails(any(), eq("LAG_VALVE"), eq("96"), any(), any(), any());
		verify(statusClient, times(1)).fetchSlotDetails(any(), eq("LAG_VALVE"), eq("97"), any(), any(), any());
	}

	@Test
	void testPayloadBytesAndServerGenerationMsPersisted() throws Exception {
		EndpointConfig endpoint = new EndpointConfig("TELEMETRY-NODE", "http://localhost:8080/antidos-status", "tok", false, true);

		ValveOverviewDto.ValveSummaryDto summary = new ValveOverviewDto.ValveSummaryDto(
				"TEL_VALVE", 1, "BLOCKING", false, false, 50, 60, 5, 5, 1, 500L, 499L, 2000L, 200L, 10, 0
		);
		// Overview with 12ms server generation and 1024 bytes
		ValveOverviewDto overview = new ValveOverviewDto("2026-11-10T12:00:00Z", List.of(summary), null, 12L)
				.withPayloadBytes(1024L);
		when(statusClient.fetchOverview(any())).thenReturn(overview);

		ValveDetailsDto.SelectedSlotDto slotDto = new ValveDetailsDto.SelectedSlotDto(
				"previous", 4, 499L, false, "2026-11-10T11:59:00Z", "2026-11-10T12:00:00Z", 200L, 10, 0
		);
		// Details with 38ms server generation and 5120 bytes
		ValveDetailsDto details = new ValveDetailsDto(
				"2026-11-10T12:00:00Z", null, slotDto, 0, "all", null, null,
				List.of(), 0, null, null, null, null, null, null, 38L, 5120L
		);
		when(statusClient.fetchSlotDetails(any(), eq("TEL_VALVE"), eq("previous"), any(), any(), any())).thenReturn(details);

		pollerService.pollEndpoint(endpoint);

		var pollLogs = pollEventLogRepository.findRecent(null, "ALL", "TELEMETRY-NODE", 5);
		assertFalse(pollLogs.isEmpty());
		var log = pollLogs.getFirst();
		assertEquals("SUCCESS", log.status());
		assertEquals(6144L, log.payloadBytes()); // 1024 + 5120
		assertEquals(50, log.serverGenerationMs()); // 12 + 38
		assertEquals("6.0 KB", log.formattedPayloadSize());
	}

	@Test
	void testPollEndpointAlwaysAllowPrivateIPs() throws Exception {
		EndpointConfig endpoint = new EndpointConfig("PRIVATE-IP-NODE", "http://localhost:8080/antidos-status", "tok", false, true);

		ValveOverviewDto.ValveSummaryDto summary = new ValveOverviewDto.ValveSummaryDto(
				"PRIVATE_IP_VALVE",
				"Test Valve with alwaysAllowPrivateIPs",
				1,
				"BLOCKING",
				false,
				false,
				429,
				100,
				60,
				5,
				0.8f,
				32,
				64,
				10000,
				10000,
				null,
				null,
				null,
				null,
				"/antidos-status",
				"127.0.0.1",
				"auto",
				false,
				"_adv",
				false,
				"OFF",
				null,
				null,
				900,
				50000,
				0,
				"ALL",
				0,
				false,
				null,
				null,
				0,
				0L,
				0L,
				1,
				16,
				32,
				86400,
				5000,
				true,
				0L,
				0,
				0,
				500L,
				499L,
				100L,
				0L,
				0L,
				0L,
				0,
				0,
				5,
				true,
				true
		);
		when(statusClient.fetchOverview(any())).thenReturn(new ValveOverviewDto("2026-10-18T10:00:00Z", List.of(summary), null));

		pollerService.pollEndpoint(endpoint);

		var valveOpt = monitoredValveRepository.findByServerIdAndValveName("PRIVATE-IP-NODE", "PRIVATE_IP_VALVE");
		assertTrue(valveOpt.isPresent());
		assertTrue(valveOpt.get().alwaysAllowPrivateIPs());
		assertTrue(valveOpt.get().hasIpLists());
		assertTrue(valveOpt.get().mitigationBypassPrivateIPs());
	}

	@Test
	void testPollEndpointMitigationBypassSettings() throws Exception {
		EndpointConfig endpoint = new EndpointConfig("MIT-BYPASS-NODE", "http://localhost:8080/antidos-status", "tok", false, true);

		ValveOverviewDto.ValveSummaryDto summary = new ValveOverviewDto.ValveSummaryDto(
				"MIT_BYPASS_VALVE",
				"Test Valve with custom mitigation bypass",
				1,
				"BLOCKING",
				false,
				false,
				429,
				100,
				60,
				5,
				0.8f,
				32,
				64,
				10000,
				10000,
				null,
				null,
				null,
				null,
				"/antidos-status",
				"127.0.0.1",
				"auto",
				false,
				"_adv",
				false,
				"OFF",
				null,
				null,
				900,
				50000,
				0,
				"ALL",
				0,
				true,
				"/antidos-mitigation",
				null,
				false,
				"^198\\.51\\.100\\.250$",
				0,
				0L,
				0L,
				1,
				16,
				32,
				86400,
				5000,
				0,
				0L,
				0L,
				0L,
				false,
				0L,
				0,
				0,
				500L,
				499L,
				100L,
				0L,
				0L,
				0L,
				0,
				0,
				5,
				true,
				true
		);
		when(statusClient.fetchOverview(any())).thenReturn(new ValveOverviewDto("2026-10-18T10:00:00Z", List.of(summary), null));

		pollerService.pollEndpoint(endpoint);

		var valveOpt = monitoredValveRepository.findByServerIdAndValveName("MIT-BYPASS-NODE", "MIT_BYPASS_VALVE");
		assertTrue(valveOpt.isPresent());
		assertFalse(valveOpt.get().mitigationBypassPrivateIPs());
		assertEquals("^198\\.51\\.100\\.250$", valveOpt.get().mitigationBypassIPs());
		assertTrue(valveOpt.get().hasIpLists());
	}

	@Test
	void testPollEndpointGlobalCounterScopeAndSyntheticKey() throws Exception {
		EndpointConfig endpoint = new EndpointConfig("GLOBAL-CAP-NODE", "http://localhost:8080/antidos-status", "tok", false, true);

		ValveOverviewDto.ValveSummaryDto summary = new ValveOverviewDto.ValveSummaryDto(
				"GLOBAL_CAP_VALVE",
				"Global surge cap valve",
				2,
				"BLOCKING",
				false,
				false,
				429,
				200,
				5,
				12,
				0.0f,
				"GLOBAL",
				32,
				128,
				10,
				10,
				"/portal/.*",
				null,
				null,
				null,
				"/antidos-status",
				"127.0.0.1",
				"auto",
				false,
				"_adv",
				false,
				"OFF",
				null,
				null,
				900,
				50000,
				0,
				"UNAUTHENTICATED_ONLY",
				0,
				false,
				null,
				null,
				true,
				null,
				0,
				0L,
				0L,
				1,
				16,
				32,
				86400,
				5000,
				0,
				0L,
				0L,
				0L,
				true,
				0L,
				0,
				1,
				500L,
				499L,
				250L,
				0L,
				250L,
				0L,
				0,
				1,
				12,
				true,
				true
		);
		when(statusClient.fetchOverview(any())).thenReturn(new ValveOverviewDto("2026-10-18T10:00:00Z", List.of(summary), null));

		ValveDetailsDto.SelectedSlotDto slotDto = new ValveDetailsDto.SelectedSlotDto(
				"previous", 4, 499L, false, "2026-10-18T09:59:55Z", "2026-10-18T10:00:00Z", 250L, 0, 1
		);
		ValveDetailsDto.BlockedClientDto globalCounter = new ValveDetailsDto.BlockedClientDto(
				"GLOBAL:ALL", 250, 0, 250, true, "2026-10-18T09:59:59Z", 180, 12, 0, 0, 0,
				"GET", "/portal/course/catalog", "Mozilla/5.0", false, false
		);
		ValveDetailsDto details = new ValveDetailsDto(
				"2026-10-18T10:00:00Z", null, slotDto, 1, "all", List.of(globalCounter), null
		);
		when(statusClient.fetchSlotDetails(any(), eq("GLOBAL_CAP_VALVE"), eq("previous"), eq("all"), eq("all"), eq("0"))).thenReturn(details);

		pollerService.pollEndpoint(endpoint);

		// 1. MonitoredValve persisted with counterScope="GLOBAL"
		var valveOpt = monitoredValveRepository.findByServerIdAndValveName("GLOBAL-CAP-NODE", "GLOBAL_CAP_VALVE");
		assertTrue(valveOpt.isPresent());
		assertEquals("GLOBAL", valveOpt.get().counterScope());
		assertTrue(valveOpt.get().isGlobalCounterScope());

		// 2. ClientEvent stored as ENRICHED without creating a network_entity
		var globalEvents = clientEventRepository.findRecentEventsFiltered(
				List.of("GLOBAL-CAP-NODE"), List.of("GLOBAL_CAP_VALVE"), null, null, "GLOBAL:ALL", 10, 0);
		assertEquals(1, globalEvents.size());
		var ev = globalEvents.getFirst();
		assertEquals("GLOBAL:ALL", ev.clientKey());
		assertEquals(org.henbru.antidos.collector.model.EnrichmentStatus.ENRICHED, ev.enrichmentStatus());
		assertEquals("Global Server Rate Cap", ev.asOrg());
		assertEquals("", ev.subnetGroup());
		assertNull(ev.ipV4Start());
		assertNull(ev.ipV6Start());
		assertEquals(180, ev.distinctClients());

		Integer entityCount = jdbcTemplate.queryForObject(
				"SELECT COUNT(*) FROM network_entity WHERE client_key = ?", Integer.class, "GLOBAL:ALL");
		assertEquals(0, entityCount);

		// 3. Unrelated IPv4 search must NOT match GLOBAL:ALL
		var ipSearch = clientEventRepository.findRecentEventsFiltered(
				List.of("GLOBAL-CAP-NODE"), List.of("GLOBAL_CAP_VALVE"), null, null, "198.51.100.42", 10, 0);
		assertTrue(ipSearch.isEmpty(), "Unrelated IP search must not match synthetic GLOBAL:ALL event");

		// 4. Top offenders ranking must exclude synthetic GLOBAL:ALL key
		var offenders = clientEventRepository.findTopOffendersFiltered(
				List.of("GLOBAL-CAP-NODE"), List.of("GLOBAL_CAP_VALVE"), null, null, null, "CLIENT", 10);
		assertTrue(offenders.stream().noneMatch(o -> o.clientKey().startsWith("GLOBAL:")));
	}

	@Test
	void testPollEndpointAdvancesSystemWindowCursor() throws Exception {
		EndpointConfig endpoint = new EndpointConfig("CURSOR-NODE", "http://cursor-host:8080/antidos-status", null, false, true);
		long w1End = 1_795_949_000_000L;
		var win1 = new org.henbru.antidos.collector.model.SystemWindowDto(
				w1End - 29_000L, w1End, 1000L, 30, false,
				new org.henbru.antidos.collector.model.SystemWindowDto.DoubleWindowStat(0.1, 0.2, 0.4),
				null, null, null, null, null, null, null, 2L, 30L);
		var overview1 = new ValveOverviewDto("2026-11-29T10:00:00Z", List.of(), null, 5L, 1024L, null, win1);
		var overview2 = new ValveOverviewDto("2026-11-29T10:00:30Z", List.of(), null, 5L, 1024L, null, null);

		when(statusClient.fetchOverview(eq(endpoint), any())).thenReturn(overview1).thenReturn(overview2);

		pollerService.pollEndpoint(endpoint);
		pollerService.pollEndpoint(endpoint);

		verify(statusClient, times(1)).fetchOverview(eq(endpoint), eq(w1End));
	}
}



