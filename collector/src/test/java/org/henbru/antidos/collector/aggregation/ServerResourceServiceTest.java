package org.henbru.antidos.collector.aggregation;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import org.henbru.antidos.collector.advisor.AdvisorCategory;
import org.henbru.antidos.collector.advisor.AdvisorFinding;
import org.henbru.antidos.collector.advisor.AdvisorReport;
import org.henbru.antidos.collector.advisor.AdvisorService;
import org.henbru.antidos.collector.model.ClientEvent;
import org.henbru.antidos.collector.model.ClientType;
import org.henbru.antidos.collector.model.ResourceCorrelationPoint;
import org.henbru.antidos.collector.model.ServerResourceCorrelationDto;
import org.henbru.antidos.collector.model.ServerResourceRollup;
import org.henbru.antidos.collector.model.SlotSnapshot;
import org.henbru.antidos.collector.model.SystemMetricsDto;
import org.henbru.antidos.collector.storage.ClientEventRepository;
import org.henbru.antidos.collector.storage.ServerResourceRollupRepository;
import org.henbru.antidos.collector.storage.SlotSnapshotRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;

@SpringBootTest
class ServerResourceServiceTest {

	private static final String TEST_SERVER = "RES-TEST-NODE";

	@Autowired
	private ServerResourceService serverResourceService;

	@Autowired
	private ServerResourceRollupRepository resourceRollupRepository;

	@Autowired
	private SlotSnapshotRepository slotSnapshotRepository;

	@Autowired
	private ClientEventRepository clientEventRepository;

	@Autowired
	private AdvisorService advisorService;

	@Autowired
	private AnalyticsService analyticsService;

	@Autowired
	private org.henbru.antidos.collector.config.CollectorProperties properties;

	@Autowired
	private org.henbru.antidos.collector.storage.PollEventLogRepository pollEventLogRepository;

	@Autowired
	private JdbcTemplate jdbcTemplate;

	@Autowired
	private org.henbru.antidos.collector.storage.SubnetRollupRepository subnetRollupRepository;

	@AfterEach
	void cleanup() {
		jdbcTemplate.update("DELETE FROM server_resource_rollups WHERE server_id = ?", TEST_SERVER);
		jdbcTemplate.update("DELETE FROM slot_snapshots WHERE server_id = ?", TEST_SERVER);
		jdbcTemplate.update("DELETE FROM client_events WHERE server_id = ?", TEST_SERVER);
		jdbcTemplate.update("DELETE FROM client_subnet_rollups WHERE server_id = ?", TEST_SERVER);
		jdbcTemplate.update("DELETE FROM poll_event_log WHERE server_id = ?", TEST_SERVER);
		jdbcTemplate.update("DELETE FROM monitored_valves WHERE server_id = ?", TEST_SERVER);
	}

	@Test
	void testRecordEndpointPollGcDeltasAndRestartGuard() {
		Instant t0 = ServerResourceService.alignToBucket(Instant.now().minus(25, ChronoUnit.MINUTES), 5);

		// Poll 1: establishes GC baseline (no GC delta emitted yet)
		serverResourceService.recordEndpointPoll(TEST_SERVER, t0, 20L,
				new SystemMetricsDto(0.25, 0.40, 1.2, 500_000_000L, 2_000_000_000L, 25.0, 10L, 100L, 12, 200));

		// Poll 2 (+30s): GC count +2, GC time +150ms over 30,000ms wall time, heap spiked to 72%
		serverResourceService.recordEndpointPoll(TEST_SERVER, t0.plusSeconds(30), 40L,
				new SystemMetricsDto(0.55, 0.70, 2.4, 1_440_000_000L, 2_000_000_000L, 72.0, 12L, 250L, 48, 200));

		// Poll 3 (+60s): Tomcat restarted -> GC counters reset to lower values (no negative delta!)
		serverResourceService.recordEndpointPoll(TEST_SERVER, t0.plusSeconds(60), 30L,
				new SystemMetricsDto(0.15, 0.25, 0.8, 400_000_000L, 2_000_000_000L, 20.0, 1L, 15L, 8, 200));

		// Poll 4 (+25min): Stale gap > 10 min -> baseline updated, delta ignored
		serverResourceService.recordEndpointPoll(TEST_SERVER, t0.plus(25, ChronoUnit.MINUTES), 25L,
				new SystemMetricsDto(0.20, 0.30, 1.0, 600_000_000L, 2_000_000_000L, 30.0, 100L, 5000L, 10, 200));

		List<ServerResourceRollup> rows = resourceRollupRepository.findByWindow(
				List.of(TEST_SERVER), t0.minus(5, ChronoUnit.MINUTES), Instant.now().plus(5, ChronoUnit.MINUTES));
		assertEquals(2, rows.size());

		ServerResourceRollup firstBucket = rows.get(0);
		assertEquals(3, firstBucket.sampleCount());
		assertEquals(15.0, firstBucket.minProcessCpuPct(), 0.01);
		assertEquals(55.0, firstBucket.maxProcessCpuPct(), 0.01);
		assertEquals(20.0, firstBucket.minHeapUsedPct(), 0.01);
		assertEquals(72.0, firstBucket.maxHeapUsedPct(), 0.01);
		assertEquals(8, firstBucket.minBusyThreads());
		assertEquals(48, firstBucket.maxBusyThreads());
		assertEquals(2L, firstBucket.gcCountDelta());
		assertEquals(150L, firstBucket.gcTimeDeltaMs());
		assertEquals(30_000L, firstBucket.gcElapsedMs());

		ServerResourceRollup secondBucket = rows.get(1);
		assertEquals(0L, secondBucket.gcCountDelta());
		assertEquals(0L, secondBucket.gcTimeDeltaMs());
	}

	@Test
	void testCorrelationAlignmentHeapDriftAndAdvisorFinding() {
		Instant now = Instant.now();
		Instant b1 = ServerResourceService.alignToBucket(now.minus(90, ChronoUnit.MINUTES), 5);
		Instant b2 = b1.plus(15, ChronoUnit.MINUTES);
		Instant b3 = b1.plus(30, ChronoUnit.MINUTES);
		Instant b4 = b1.plus(45, ChronoUnit.MINUTES);

		long heapMax = 2147483648L;
		resourceRollupRepository.batchUpsert(List.of(
				makeRollup(b1, 20.0, 30.0, 25.0, 55.0, 15, 200, 100L, 300_000L),
				makeRollup(b2, 55.0, 82.0, 32.0, 68.0, 165, 200, 35_000L, 300_000L),
				makeRollup(b3, 68.0, 89.0, 42.0, 79.0, 180, 200, 42_000L, 300_000L),
				makeRollup(b4, 72.0, 92.0, 50.0, 84.0, 192, 200, 45_000L, 300_000L)
		));

		slotSnapshotRepository.batchUpsert(List.of(
				new SlotSnapshot(null, TEST_SERVER, "API-VALVE", 1001L, b1, b1.plusSeconds(60), 1200L, 200, 0, 0, true, b1),
				new SlotSnapshot(null, TEST_SERVER, "API-VALVE", 1002L, b3, b3.plusSeconds(60), 2500L, 450, 2, 0, true, b3)
		));
		clientEventRepository.batchUpsert(List.of(
				new ClientEvent(null, TEST_SERVER, "API-VALVE", 1002L, b3, "198.51.100.10",
						4, 32, 3325256714L, 3325256714L, null, null, "198.51.100.0/24",
						12, 0, true, ClientEvent.STATUS_BLOCKED, true, b3,
						64496L, "Test ISP", "DE", ClientType.DATACENTER,
						org.henbru.antidos.collector.model.EnrichmentStatus.ENRICHED, null,
						1, 1, null, null, null, null, null, null, null, null)
		));

		ServerResourceCorrelationDto dto = serverResourceService.getCorrelation(
				3, null, null, List.of(TEST_SERVER), null, 15);
		assertTrue(dto.hasResourceTelemetry());
		assertTrue(dto.hasTrafficTelemetry());
		assertEquals(4, dto.points().size());
		assertEquals(3700L, dto.totalRequests());
		assertEquals(12L, dto.totalBlocked());
		assertNotNull(dto.heapFloorDriftPct());
		assertTrue(dto.heapFloorDriftPct() >= 20.0, "Expected positive post-GC heap floor drift");
		assertEquals(92.0, dto.peakProcessCpuPct(), 0.01);
		assertEquals(192, dto.peakBusyThreads());

		ResourceCorrelationPoint p3 = dto.points().get(2);
		assertEquals(2500L, p3.totalRequests());
		assertEquals(12L, p3.blockedRequests());
		assertEquals(14.0, p3.gcOverheadPct(), 0.01);

		AdvisorReport report = advisorService.generateReport(3, now.plusSeconds(60), List.of(TEST_SERVER), null);
		List<AdvisorFinding> pressureFindings = report.findings().stream()
				.filter(f -> f.category() == AdvisorCategory.RESOURCE_PRESSURE)
				.toList();
		assertFalse(pressureFindings.isEmpty(), "Expected RESOURCE_PRESSURE finding for strained unmitigated node");
		assertTrue(pressureFindings.getFirst().title().contains(TEST_SERVER));
	}

	@Test
	void testPreV44SnapshotViewerModeWithoutResourceRollupsTable() {
		Instant yesterday = Instant.now().minus(18, ChronoUnit.HOURS).truncatedTo(ChronoUnit.HOURS);
		pollEventLogRepository.insert(new org.henbru.antidos.collector.model.PollEventLog(
				null, TEST_SERVER, "http://localhost:8080/antidos-status",
				yesterday, "SUCCESS", 200, 35L, 1, 1, 10, 0, 0,
				"Polled OK", null, 512L, 5, 0.42, 55.0, 36, 200));
		slotSnapshotRepository.batchUpsert(List.of(
				new SlotSnapshot(null, TEST_SERVER, "API-VALVE", 2001L, yesterday, yesterday.plusSeconds(60),
						800L, 120, 0, 0, true, yesterday)
		));

		org.henbru.antidos.collector.config.CollectorMode prevMode = properties.getMode();
		boolean renamed = false;
		try {
			jdbcTemplate.execute("ALTER TABLE server_resource_rollups RENAME TO server_resource_rollups_bak");
			renamed = true;
			properties.setMode(org.henbru.antidos.collector.config.CollectorMode.VIEWER);

			// Index page uses tab="charts" -> must succeed without touching missing table
			org.henbru.antidos.collector.model.AnalyticsDashboardDto chartsDto =
					analyticsService.getDashboardAnalytics("charts", 24, List.of(TEST_SERVER), null);
			assertNotNull(chartsDto);

			// Server Load tab & /server/{id} must fall back seamlessly to poll_event_log & anchor horizon
			org.henbru.antidos.collector.model.AnalyticsDashboardDto resDto =
					analyticsService.getDashboardAnalytics("resources", 6, List.of(TEST_SERVER), null);
			assertNotNull(resDto);
			ServerResourceCorrelationDto corr = resDto.resourceCorrelation();
			assertNotNull(corr);
			assertTrue(corr.hasResourceTelemetry(), "Expected poll_event_log fallback telemetry");
			assertEquals(42.0, corr.avgProcessCpuPct(), 0.01);
			assertEquals(55.0, corr.minHeapFloorPct(), 0.01);
			assertEquals(36, corr.peakBusyThreads());
			assertEquals(800L, corr.totalRequests());
		} finally {
			properties.setMode(prevMode);
			if (renamed) {
				jdbcTemplate.execute("ALTER TABLE server_resource_rollups_bak RENAME TO server_resource_rollups");
			}
		}
	}

	@Test
	void testRecordWindowPollPersistsMinAvgMaxAndGcDeltas() {
		Instant windowEnd = Instant.parse("2026-11-29T10:12:30Z");
		long endMs = windowEnd.toEpochMilli();
		var window = new org.henbru.antidos.collector.model.SystemWindowDto(
				endMs - 29_000L,
				endMs,
				1000L,
				30,
				false,
				new org.henbru.antidos.collector.model.SystemWindowDto.DoubleWindowStat(0.08, 0.25, 0.96),
				new org.henbru.antidos.collector.model.SystemWindowDto.DoubleWindowStat(0.12, 0.35, 0.98),
				new org.henbru.antidos.collector.model.SystemWindowDto.DoubleWindowStat(1.10, 1.50, 2.20),
				new org.henbru.antidos.collector.model.SystemWindowDto.DoubleWindowStat(28.0, 48.0, 74.0),
				new org.henbru.antidos.collector.model.SystemWindowDto.LongMinMax(600_000_000L, 1_580_000_000L),
				2_147_483_648L,
				new org.henbru.antidos.collector.model.SystemWindowDto.IntWindowStat(4, 22.0, 180),
				200,
				12L,
				240L
		);

		serverResourceService.recordEndpointPoll(TEST_SERVER, windowEnd, 15L, null, window);

		Instant bucket = Instant.parse("2026-11-29T10:10:00Z");
		var rows = resourceRollupRepository.findByWindow(List.of(TEST_SERVER), bucket, bucket.plusSeconds(300));
		assertEquals(1, rows.size());
		ServerResourceRollup row = rows.getFirst();
		assertEquals(30, row.sampleCount());
		assertEquals(8.0, row.minProcessCpuPct(), 0.01);
		assertEquals(96.0, row.maxProcessCpuPct(), 0.01);
		assertEquals(25.0, row.avgProcessCpuPct(), 0.01);
		assertEquals(4, row.minBusyThreads());
		assertEquals(180, row.maxBusyThreads());
		assertEquals(12L, row.gcCountDelta());
		assertEquals(240L, row.gcTimeDeltaMs());
		assertEquals(30_000L, row.gcElapsedMs());
	}

	@Test
	void testCorrelationBackfillsHistoricalBucketsFromSubnetRollupsWhenSlotSnapshotsCoverOnlyRecentHours() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.HOURS);
		Instant threeDaysAgo = now.minus(72, ChronoUnit.HOURS);
		Instant recentHour = now.minus(1, ChronoUnit.HOURS);

		resourceRollupRepository.batchUpsert(List.of(
				makeRollup(threeDaysAgo, 35.0, 90.0, 20.0, 75.0, 120, 600, 12_000L, 3_600_000L),
				makeRollup(recentHour, 15.0, 40.0, 18.0, 50.0, 18, 600, 3_000L, 3_600_000L)
		));

		// slot_snapshots only retained for the most recent hour; older traffic exists in client_subnet_rollups
		slotSnapshotRepository.batchUpsert(List.of(
				new SlotSnapshot(null, TEST_SERVER, "API-VALVE", 3001L,
						recentHour, recentHour.plusSeconds(60), 1500L, 40, 200, 0, true, recentHour)
		));
		subnetRollupRepository.batchUpsert(List.of(
				new org.henbru.antidos.collector.model.ClientSubnetRollup(
						0L, threeDaysAgo, threeDaysAgo.plus(1, ChronoUnit.HOURS), 60,
						TEST_SERVER, "API-VALVE", "198.51.100.0/24",
						9200L, 8000L, 1200L, 0L, 25, 2, 10, 400, 12,
						64512L, "Example Hosting", "DE", ClientType.DATACENTER,
						threeDaysAgo, 0L, 9200L, 0L, 9200L, 0L)
		));

		ServerResourceCorrelationDto dto = serverResourceService.getCorrelation(
				168, now.minus(168, ChronoUnit.HOURS), now.plus(1, ChronoUnit.HOURS),
				List.of(TEST_SERVER), null, null);
		assertTrue(dto.hasResourceTelemetry());
		assertTrue(dto.hasTrafficTelemetry());
		assertEquals(10700L, dto.totalRequests());
		assertEquals(1400L, dto.totalBlocked());

		ResourceCorrelationPoint olderPoint = dto.points().stream()
				.filter(p -> p.bucketStart().equals(threeDaysAgo))
				.findFirst()
				.orElseThrow();
		assertEquals(9200L, olderPoint.totalRequests());
		assertEquals(1200L, olderPoint.blockedRequests());
		assertEquals(120, olderPoint.maxBusyThreads());

		ResourceCorrelationPoint newerPoint = dto.points().stream()
				.filter(p -> p.bucketStart().equals(recentHour))
				.findFirst()
				.orElseThrow();
		assertEquals(1500L, newerPoint.totalRequests());
		assertEquals(200L, newerPoint.blockedRequests());
	}

	@Test
	void testCorrelationDeduplicatesStackedValvesAcrossSnapshotsAndRollups() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.HOURS);
		Instant olderHour = now.minus(48, ChronoUnit.HOURS);
		Instant recentHour = now.minus(1, ChronoUnit.HOURS);

		jdbcTemplate.update(
				"INSERT INTO monitored_valves (server_id, valve_name, pipeline_order, allowed_requests_per_slot, slot_length, number_of_slots, relevant_paths, dynamic_mitigation_enabled, last_updated_at) "
						+ "VALUES (?, ?, ?, 5000, 120, 10, NULL, FALSE, ?)",
				TEST_SERVER, "SUBNET-MONITORING", 1, java.sql.Timestamp.from(now));
		jdbcTemplate.update(
				"INSERT INTO monitored_valves (server_id, valve_name, pipeline_order, allowed_requests_per_slot, slot_length, number_of_slots, relevant_paths, dynamic_mitigation_enabled, last_updated_at) "
						+ "VALUES (?, ?, ?, 50, 10, 6, NULL, FALSE, ?)",
				TEST_SERVER, "RATE-LIMITER", 2, java.sql.Timestamp.from(now));
		jdbcTemplate.update(
				"INSERT INTO monitored_valves (server_id, valve_name, pipeline_order, allowed_requests_per_slot, slot_length, number_of_slots, relevant_paths, dynamic_mitigation_enabled, last_updated_at) "
						+ "VALUES (?, ?, ?, 1000, 30, 6, NULL, TRUE, ?)",
				TEST_SERVER, "MITIGATION-VALVE", 0, java.sql.Timestamp.from(now));

		resourceRollupRepository.batchUpsert(List.of(
				makeRollup(olderHour, 25.0, 70.0, 20.0, 60.0, 40, 600, 2_000L, 3_600_000L),
				makeRollup(recentHour, 20.0, 50.0, 18.0, 55.0, 20, 600, 1_500L, 3_600_000L)
		));

		subnetRollupRepository.batchUpsert(List.of(
				new org.henbru.antidos.collector.model.ClientSubnetRollup(
						0L, olderHour, olderHour.plus(1, ChronoUnit.HOURS), 60,
						TEST_SERVER, "SUBNET-MONITORING", "198.51.100.0/24",
						6000L, 6000L, 0L, 0L, 12, 1, 10, 500, 10,
						64512L, "Example Transit", "DE", ClientType.DATACENTER,
						olderHour, 0L, 6000L, 0L, 6000L, 0L),
				new org.henbru.antidos.collector.model.ClientSubnetRollup(
						0L, olderHour, olderHour.plus(1, ChronoUnit.HOURS), 60,
						TEST_SERVER, "RATE-LIMITER", "198.51.100.0/24",
						2500L, 0L, 2500L, 0L, 8, 1, 10, 300, 8,
						64512L, "Example Transit", "DE", ClientType.DATACENTER,
						olderHour, 0L, 2500L, 0L, 2500L, 0L)
		));

		slotSnapshotRepository.batchUpsert(List.of(
				new SlotSnapshot(null, TEST_SERVER, "SUBNET-MONITORING", 4001L,
						recentHour, recentHour.plusSeconds(120), 6100L, 30, 0, 0, true, recentHour),
				new SlotSnapshot(null, TEST_SERVER, "RATE-LIMITER", 4002L,
						recentHour, recentHour.plusSeconds(10), 5700L, 20, 40, 0, true, recentHour),
				new SlotSnapshot(null, TEST_SERVER, "MITIGATION-VALVE", 4003L,
						recentHour, recentHour.plusSeconds(30), 60L, 5, 60, 0, true, recentHour)
		));

		ServerResourceCorrelationDto dto = serverResourceService.getCorrelation(
				72, olderHour, now.plus(1, ChronoUnit.HOURS), List.of(TEST_SERVER), null, null);
		assertEquals(12160L, dto.totalRequests());

		ResourceCorrelationPoint olderPoint = dto.points().stream()
				.filter(p -> p.bucketStart().equals(olderHour))
				.findFirst()
				.orElseThrow();
		assertEquals(6000L, olderPoint.totalRequests());
		assertEquals(2500L, olderPoint.blockedRequests());

		ResourceCorrelationPoint recentPoint = dto.points().stream()
				.filter(p -> p.bucketStart().equals(recentHour))
				.findFirst()
				.orElseThrow();
		assertEquals(6160L, recentPoint.totalRequests());
	}

	@Test
	void testAdvisorResourcePressureHandlesActiveBlockingHistoricalRollupsPeakTimestampAndIgnoresBriefCpuSpikes() {
		Instant dayA = Instant.parse("2026-12-02T14:00:00Z");
		Instant dayB1 = Instant.parse("2026-12-03T06:25:00Z");
		Instant dayB2 = Instant.parse("2026-12-03T06:35:00Z");
		Instant dayCHour = Instant.parse("2026-12-04T10:00:00Z");

		// Day A: calm averages (6% avg CPU, 15/600 threads, <1% GC) despite brief 1s max CPU blips (96%) -> must NOT trigger
		resourceRollupRepository.batchUpsert(List.of(
				makeRollup(dayA, 6.0, 96.0, 20.0, 50.0, 15, 600, 1_000L, 300_000L),
				makeRollup(dayA.plus(5, ChronoUnit.MINUTES), 6.0, 96.0, 20.0, 50.0, 15, 600, 1_000L, 300_000L),
				// Day B: severe thread-pool + GC saturation peaking at 06:35Z (600/600 threads, 88% avg CPU, 70% GC)
				makeRollup(dayB1, 75.0, 99.0, 35.0, 92.0, 540, 600, 120_000L, 300_000L),
				makeRollup(dayB2, 88.0, 99.5, 45.0, 96.0, 600, 600, 210_000L, 300_000L)
		));

		// Day B historical rollups (no slot_snapshots!): 30% blocked (10,000 total, 3,000 blocked across stacked valves)
		Instant dayBHour = Instant.parse("2026-12-03T06:00:00Z");
		subnetRollupRepository.batchUpsert(List.of(
				new org.henbru.antidos.collector.model.ClientSubnetRollup(
						0L, dayBHour, dayBHour.plus(1, ChronoUnit.HOURS), 60,
						TEST_SERVER, "SUBNET-MONITORING", "198.51.100.0/24",
						10000L, 10000L, 0L, 0L, 10, 1, 10, 500, 10,
						64512L, "Example Transit", "DE", ClientType.DATACENTER,
						dayBHour, 0L, 10000L, 0L, 10000L, 0L),
				new org.henbru.antidos.collector.model.ClientSubnetRollup(
						0L, dayBHour, dayBHour.plus(1, ChronoUnit.HOURS), 60,
						TEST_SERVER, "RATE-LIMITER", "198.51.100.0/24",
						3000L, 0L, 3000L, 0L, 5, 1, 10, 200, 5,
						64512L, "Example Transit", "DE", ClientType.DATACENTER,
						dayBHour, 0L, 3000L, 0L, 3000L, 0L),
				// Day C (after anchor!): must be excluded when querying Day B
				new org.henbru.antidos.collector.model.ClientSubnetRollup(
						0L, dayCHour, dayCHour.plus(1, ChronoUnit.HOURS), 60,
						TEST_SERVER, "RATE-LIMITER", "203.0.113.0/24",
						400L, 0L, 400L, 0L, 4, 1, 5, 50, 4,
						64513L, "Future Crawler", "US", ClientType.SEARCH_ENGINE,
						dayCHour, 0L, 400L, 0L, 400L, 0L)
		));

		AdvisorReport dayAReport = advisorService.generateReport(
				24, Instant.parse("2026-12-03T00:00:00Z"), List.of(TEST_SERVER), null);
		assertTrue(dayAReport.findings().stream().noneMatch(f -> f.category() == AdvisorCategory.RESOURCE_PRESSURE),
				"Brief 1s CPU spikes with calm averages must not trigger RESOURCE_PRESSURE");

		AdvisorReport dayBReport = advisorService.generateReport(
				24, Instant.parse("2026-12-04T00:00:00Z"), List.of(TEST_SERVER), null);
		List<AdvisorFinding> pressureFindings = dayBReport.findings().stream()
				.filter(f -> f.category() == AdvisorCategory.RESOURCE_PRESSURE)
				.toList();
		assertEquals(1, pressureFindings.size());
		AdvisorFinding finding = pressureFindings.getFirst();
		assertEquals(org.henbru.antidos.collector.advisor.AdvisorSeverity.CRITICAL, finding.severity());
		assertEquals(10000L, finding.totalRequests());
		assertEquals(3000L, finding.blockedRequests());
		assertTrue(finding.title().contains("Despite Active Blocking"));
		assertTrue(finding.title().contains("2026-12-03T06:35:00Z"));
		assertTrue(finding.explanation().contains("2026-12-03T06:35:00Z"));

		assertTrue(dayBReport.findings().stream().noneMatch(f -> "203.0.113.0/24".equals(f.targetSubnet())),
				"Findings after anchorTs (Day C) must be excluded from Day B report");
	}

	@Test
	void testMultiServerCorrelationExposesPerServerSummaryAndBucketPeakServerAttribution() {
		Instant now = Instant.now().truncatedTo(ChronoUnit.HOURS);
		Instant peakBucket = now.minus(1, ChronoUnit.HOURS);

		try {
			resourceRollupRepository.batchUpsert(List.of(
					makeRollupForServer("app-node-01", peakBucket, 8.0, 22.0, 20.0, 45.0, 50, 600, 1_500L, 300_000L),
					makeRollupForServer("blog-node-01", peakBucket, 92.0, 99.5, 45.0, 96.0, 600, 600, 210_000L, 300_000L)
			));

			ServerResourceCorrelationDto dto = serverResourceService.getCorrelation(
					6, now.minus(6, ChronoUnit.HOURS), now.plus(1, ChronoUnit.HOURS),
					List.of("app-node-01", "blog-node-01"), null, 60);
			assertNotNull(dto.perServerSummary());
			assertEquals(2, dto.perServerSummary().size());

			// Highest-stressed server comes first with exact single-node saturation (600/600 = 100%)
			var top = dto.perServerSummary().get(0);
			assertEquals("blog-node-01", top.serverId());
			assertEquals(600, top.maxBusyThreads());
			assertEquals(600, top.maxThreads());
			assertEquals(100.0, top.maxBusyThreadsPct());
			assertEquals(peakBucket, top.peakBucketStart());

			var second = dto.perServerSummary().get(1);
			assertEquals("app-node-01", second.serverId());
			assertEquals(50, second.maxBusyThreads());

			// Fleet-level maxThreads sums across both nodes (1200), while the bucket carries peakServerId attribution
			assertEquals(650, dto.peakBusyThreads());
			assertEquals(1200, dto.maxThreads());
			ResourceCorrelationPoint pt = dto.points().stream()
					.filter(p -> p.bucketStart().equals(peakBucket))
					.findFirst()
					.orElseThrow();
			assertEquals("blog-node-01", pt.peakServerId());
			assertEquals(600, pt.peakServerBusyThreads());
			assertEquals(600, pt.peakServerMaxThreads());
		} finally {
			jdbcTemplate.update("DELETE FROM server_resource_rollups WHERE server_id IN ('app-node-01', 'blog-node-01')");
		}
	}

	private static ServerResourceRollup makeRollup(
			Instant bucketStart,
			double avgCpu,
			double peakCpu,
			double floorHeap,
			double peakHeap,
			int peakThreads,
			int maxThreads,
			long gcTimeMs,
			long gcElapsedMs
	) {
		return makeRollupForServer(
				TEST_SERVER, bucketStart, avgCpu, peakCpu, floorHeap, peakHeap,
				peakThreads, maxThreads, gcTimeMs, gcElapsedMs);
	}

	private static ServerResourceRollup makeRollupForServer(
			String serverId,
			Instant bucketStart,
			double avgCpu,
			double peakCpu,
			double floorHeap,
			double peakHeap,
			int peakThreads,
			int maxThreads,
			long gcTimeMs,
			long gcElapsedMs
	) {
		long heapMax = 2147483648L;
		int samples = 10;
		return new ServerResourceRollup(
				null,
				bucketStart,
				5,
				serverId,
				samples,
				samples, avgCpu - 5.0, avgCpu * samples, peakCpu,
				samples, avgCpu, (avgCpu + 5.0) * samples, Math.min(100.0, peakCpu + 5.0),
				samples, 1.0, 1.5 * samples, 2.5,
				samples, floorHeap, ((floorHeap + peakHeap) / 2.0) * samples, peakHeap,
				(long) (heapMax * (floorHeap / 100.0)),
				(long) (heapMax * (peakHeap / 100.0)),
				heapMax,
				samples, peakThreads / 2, (long) (peakThreads * 0.7) * samples, peakThreads, maxThreads,
				4L, gcTimeMs, gcElapsedMs,
				samples, 10L, 25L * samples, 80L,
				bucketStart
		);
	}
}
