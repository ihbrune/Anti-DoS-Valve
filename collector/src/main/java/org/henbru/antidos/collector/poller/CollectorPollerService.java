package org.henbru.antidos.collector.poller;

import java.io.IOException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import org.henbru.antidos.collector.config.CollectorProperties;
import org.henbru.antidos.collector.config.EndpointConfig;
import org.henbru.antidos.collector.config.ValveRuleResolver;
import org.henbru.antidos.collector.enrichment.EntityResolver;
import org.henbru.antidos.collector.model.ClientEvent;
import org.henbru.antidos.collector.model.EndpointHeartbeat;
import org.henbru.antidos.collector.model.NetworkEntity;
import org.henbru.antidos.collector.model.PollEventLog;
import org.henbru.antidos.collector.model.SlotSnapshot;
import org.henbru.antidos.collector.model.ValveDetailsDto;
import org.henbru.antidos.collector.model.ValveOverviewDto;
import org.henbru.antidos.collector.storage.ClientEventRepository;
import org.henbru.antidos.collector.storage.HeartbeatRepository;
import org.henbru.antidos.collector.storage.PollEventLogRepository;
import org.henbru.antidos.collector.storage.SlotSnapshotRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import jakarta.annotation.PreDestroy;

/**
 * Service that orchestrates periodic polling, gap catch-up, and telemetry persistence for monitored endpoints.
 */
@Service
public class CollectorPollerService {

	private static final Logger log = LoggerFactory.getLogger(CollectorPollerService.class);

	private final CollectorProperties properties;
	private final ValveStatusClient statusClient;
	private final HeartbeatRepository heartbeatRepository;
	private final SlotSnapshotRepository slotSnapshotRepository;
	private final ClientEventRepository clientEventRepository;
	private final PollEventLogRepository pollEventLogRepository;
	private final org.henbru.antidos.collector.storage.MonitoredValveRepository monitoredValveRepository;
	private final EntityResolver entityResolver;
	private final ValveRuleResolver valveRuleResolver;
	private final ExecutorService pollerExecutor;
	private org.henbru.antidos.collector.aggregation.RollupAggregationService rollupAggregationService;
	private org.henbru.antidos.collector.mitigation.MitigationService mitigationService;
	private org.henbru.antidos.collector.aggregation.ServerResourceService serverResourceService;
	private org.henbru.antidos.collector.notification.NotificationDispatcherService notificationDispatcher;

	@Autowired(required = false)
	public void setNotificationDispatcher(
			org.henbru.antidos.collector.notification.NotificationDispatcherService notificationDispatcher) {
		this.notificationDispatcher = notificationDispatcher;
	}

	private final java.util.concurrent.ConcurrentMap<String, Integer> knownConfigHashes = new java.util.concurrent.ConcurrentHashMap<>();
	private final java.util.concurrent.ConcurrentMap<String, Long> systemWindowCursors = new java.util.concurrent.ConcurrentHashMap<>();

	@Autowired(required = false)
	public void setRollupAggregationService(org.henbru.antidos.collector.aggregation.RollupAggregationService rollupAggregationService) {
		this.rollupAggregationService = rollupAggregationService;
	}

	@Autowired(required = false)
	public void setMitigationService(org.henbru.antidos.collector.mitigation.MitigationService mitigationService) {
		this.mitigationService = mitigationService;
	}

	@Autowired(required = false)
	public void setServerResourceService(org.henbru.antidos.collector.aggregation.ServerResourceService serverResourceService) {
		this.serverResourceService = serverResourceService;
	}

	@Autowired
	public CollectorPollerService(
			CollectorProperties properties,
			ValveStatusClient statusClient,
			HeartbeatRepository heartbeatRepository,
			SlotSnapshotRepository slotSnapshotRepository,
			ClientEventRepository clientEventRepository,
			PollEventLogRepository pollEventLogRepository,
			org.henbru.antidos.collector.storage.MonitoredValveRepository monitoredValveRepository,
			EntityResolver entityResolver,
			ValveRuleResolver valveRuleResolver) {
		this(properties, statusClient, heartbeatRepository, slotSnapshotRepository, clientEventRepository, pollEventLogRepository,
				monitoredValveRepository, entityResolver, valveRuleResolver, Executors.newVirtualThreadPerTaskExecutor());
	}

	public CollectorPollerService(
			CollectorProperties properties,
			ValveStatusClient statusClient,
			HeartbeatRepository heartbeatRepository,
			SlotSnapshotRepository slotSnapshotRepository,
			ClientEventRepository clientEventRepository,
			PollEventLogRepository pollEventLogRepository,
			EntityResolver entityResolver,
			ValveRuleResolver valveRuleResolver) {
		this(properties, statusClient, heartbeatRepository, slotSnapshotRepository, clientEventRepository, pollEventLogRepository,
				null, entityResolver, valveRuleResolver, Executors.newVirtualThreadPerTaskExecutor());
	}

	public CollectorPollerService(
			CollectorProperties properties,
			ValveStatusClient statusClient,
			HeartbeatRepository heartbeatRepository,
			SlotSnapshotRepository slotSnapshotRepository,
			ClientEventRepository clientEventRepository,
			PollEventLogRepository pollEventLogRepository,
			EntityResolver entityResolver,
			ExecutorService pollerExecutor) {
		this(properties, statusClient, heartbeatRepository, slotSnapshotRepository, clientEventRepository, pollEventLogRepository,
				null, entityResolver, new ValveRuleResolver(properties), pollerExecutor);
	}

	public CollectorPollerService(
			CollectorProperties properties,
			ValveStatusClient statusClient,
			HeartbeatRepository heartbeatRepository,
			SlotSnapshotRepository slotSnapshotRepository,
			ClientEventRepository clientEventRepository,
			PollEventLogRepository pollEventLogRepository,
			org.henbru.antidos.collector.storage.MonitoredValveRepository monitoredValveRepository,
			EntityResolver entityResolver,
			ValveRuleResolver valveRuleResolver,
			ExecutorService pollerExecutor) {
		this.properties = properties;
		this.statusClient = statusClient;
		this.heartbeatRepository = heartbeatRepository;
		this.slotSnapshotRepository = slotSnapshotRepository;
		this.clientEventRepository = clientEventRepository;
		this.pollEventLogRepository = pollEventLogRepository;
		this.monitoredValveRepository = monitoredValveRepository;
		this.entityResolver = entityResolver;
		this.valveRuleResolver = valveRuleResolver != null ? valveRuleResolver : new ValveRuleResolver(properties);
		this.pollerExecutor = pollerExecutor != null ? pollerExecutor : Executors.newVirtualThreadPerTaskExecutor();
	}

	public CollectorPollerService(
			CollectorProperties properties,
			ValveStatusClient statusClient,
			HeartbeatRepository heartbeatRepository,
			SlotSnapshotRepository slotSnapshotRepository,
			ClientEventRepository clientEventRepository,
			PollEventLogRepository pollEventLogRepository) {
		this(properties, statusClient, heartbeatRepository, slotSnapshotRepository, clientEventRepository, pollEventLogRepository,
				null, null, new ValveRuleResolver(properties), Executors.newVirtualThreadPerTaskExecutor());
	}

	@PreDestroy
	public void shutdown() {
		if (pollerExecutor != null && !pollerExecutor.isShutdown()) {
			pollerExecutor.shutdown();
		}
	}

	private volatile Instant lastFleetPollTime;

	public Instant getLastFleetPollTime() {
		return lastFleetPollTime;
	}

	public void pollFleet() {
		this.lastFleetPollTime = Instant.now();
		List<EndpointConfig> enabledEndpoints = properties.getEndpoints().stream()
				.filter(endpoint -> endpoint != null && endpoint.isEnabled())
				.toList();

		if (enabledEndpoints.isEmpty()) {
			log.debug("No endpoints configured for polling.");
			return;
		}

		if (enabledEndpoints.size() == 1 || !properties.isParallelFleetPolling()) {
			for (EndpointConfig endpoint : enabledEndpoints) {
				pollEndpoint(endpoint);
			}
			return;
		}

		// Parallel polling across different servers using Java 25 Virtual Threads.
		// Requests to valves on the same host remain strictly sequential.
		List<CompletableFuture<Void>> futures = new ArrayList<>(enabledEndpoints.size());
		for (EndpointConfig endpoint : enabledEndpoints) {
			futures.add(CompletableFuture.runAsync(() -> {
				try {
					pollEndpoint(endpoint);
				} catch (Throwable t) {
					log.error("Unexpected error in parallel poll for endpoint '{}': {}", endpoint.getName(), t.getMessage(), t);
				}
			}, pollerExecutor));
		}

		CompletableFuture.allOf(futures.toArray(CompletableFuture[]::new)).join();
	}

	public void pollEndpoint(EndpointConfig endpoint) {
		long start = System.currentTimeMillis();
		Instant now = Instant.now();
		int valvesPolled = 0;
		int slotsIngested = 0;
		int eventsIngested = 0;
		int blockedEventsIngested = 0;
		int markedEventsIngested = 0;
		long totalNetworkMs = 0;
		long totalPayloadBytes = 0;
		int totalServerGenerationMs = 0;
		List<String> warnings = new ArrayList<>();

		try {
			long overviewStart = System.currentTimeMillis();
			long pollIntervalMs = (properties != null ? Math.max(1, properties.getPollIntervalSeconds()) : 30) * 1000L;
			Long sinceCursor = systemWindowCursors.computeIfAbsent(endpoint.getName(),
					_ -> Math.max(0L, overviewStart - pollIntervalMs));
			ValveOverviewDto overview = statusClient.fetchOverview(endpoint, sinceCursor);
			if (overview == null) {
				overview = statusClient.fetchOverview(endpoint);
			}
			if (overview != null && overview.systemWindow() != null && overview.systemWindow().windowEnd() != null) {
				systemWindowCursors.put(endpoint.getName(), overview.systemWindow().windowEnd());
			}
			long overviewDuration = System.currentTimeMillis() - overviewStart;
			totalNetworkMs += overviewDuration;
			totalPayloadBytes += overview.payloadBytesOrDefault();
			totalServerGenerationMs += overview.serverGenerationMsOrDefault();

			int valveCount = overview.valves() != null
					? (int) overview.valves().stream().filter(v -> endpoint.isValveIncluded(v.monitorName())).count()
					: 0;
			org.henbru.antidos.collector.model.SystemMetricsDto sys = overview.system();
			heartbeatRepository.upsert(new EndpointHeartbeat(
					endpoint.getName(),
					endpoint.getUrl(),
					true,
					now,
					now,
					null,
					overviewDuration,
					valveCount,
					sys != null ? sys.processCpuLoad() : null,
					sys != null ? sys.systemCpuLoad() : null,
					sys != null ? sys.systemLoadAverage() : null,
					sys != null ? sys.heapUsedBytes() : null,
					sys != null ? sys.heapMaxBytes() : null,
					sys != null ? sys.heapUsedPercent() : null,
					sys != null ? sys.gcCollectionTimeMs() : null,
					sys != null ? sys.tomcatBusyThreads() : null,
					sys != null ? sys.tomcatMaxThreads() : null
			));
			if (notificationDispatcher != null) {
				try {
					notificationDispatcher.onServerPollResult(endpoint.getName(), true, null, now);
				} catch (Exception e) {
					log.debug("Notification health hook failed for '{}': {}", endpoint.getName(), e.getMessage());
				}
			}
			if (serverResourceService != null) {
				try {
					serverResourceService.recordEndpointPoll(endpoint.getName(), now, overviewDuration, sys, overview.systemWindow());
				} catch (Exception e) {
					log.debug("Failed to record server resource rollup for '{}': {}", endpoint.getName(), e.getMessage());
				}
			}

			java.util.Set<String> activeIncludedValveNames = new java.util.HashSet<>();
			long endpointTimeoutMs = properties.getEndpointPollTimeoutMs();
			if (overview.valves() != null && !overview.valves().isEmpty()) {
				for (ValveOverviewDto.ValveSummaryDto v : overview.valves()) {
					if (!endpoint.isValveIncluded(v.monitorName())) {
						log.debug("Skipping valve '{}' on '{}' (excluded by endpoint configuration)", v.monitorName(), endpoint.getName());
						continue;
					}

					long elapsed = System.currentTimeMillis() - start;
					if (elapsed > endpointTimeoutMs) {
						String timeoutWarning = "Endpoint poll deadline exceeded (" + elapsed + " ms > "
								+ endpointTimeoutMs + " ms): skipping remaining valve(s)";
						log.warn("Aborting poll on '{}': {}", endpoint.getName(), timeoutWarning);
						warnings.add(timeoutWarning);
						break;
					}

					activeIncludedValveNames.add(v.monitorName());
					valvesPolled++;
					updateValveConfigIfChanged(endpoint.getName(), v, now);
					if (monitoredValveRepository != null) {
						monitoredValveRepository.updateDynamicMitigationStats(
								endpoint.getName(),
								v.monitorName(),
								v.dynamicMitigationEnabledOrDefault(),
								v.mitigationUri(),
								v.dynamicBlocksActiveCountOrDefault(),
								v.dynamicBlocksBlockedRequestsOrDefault(),
								v.dynamicRulesRevisionOrDefault(),
								v.dynamicRulesHashVersionOrDefault(),
								v.dynamicUaBlocksActiveCountOrDefault(),
								v.dynamicUaBlocksBlockedRequestsOrDefault(),
								v.dynamicUaBlocksBypassedRequestsOrDefault(),
								v.dynamicUaRulesRevisionOrDefault(),
								now
						);
					}
					if (mitigationService != null && v.dynamicMitigationEnabledOrDefault()) {
						mitigationService.syncValveIfNeeded(endpoint, v, now);
					}
					IngestResult result = ingestValve(endpoint, v, now);
					slotsIngested += result.slotsIngested();
					eventsIngested += result.eventsIngested();
					blockedEventsIngested += result.blockedEventsIngested();
					markedEventsIngested += result.markedEventsIngested();
					warnings.addAll(result.warnings());
					totalNetworkMs += result.networkDurationMs();
					totalPayloadBytes += result.payloadBytes();
					totalServerGenerationMs += result.serverGenerationMs();
				}
			}
			if (monitoredValveRepository != null) {
				monitoredValveRepository.syncActiveValves(endpoint.getName(), activeIncludedValveNames);
			}
			if (eventsIngested > 0) {
				if (rollupAggregationService != null) {
					rollupAggregationService.signalRealtimeRollupRefresh();
				}
				if (mitigationService != null) {
					mitigationService.refreshDeterrenceMetricsAsync();
				}
			}

			long totalDuration = System.currentTimeMillis() - start;
			long dbDuration = Math.max(0, totalDuration - totalNetworkMs);
			String status = "SUCCESS";
			int activeEventsIngested = Math.max(0, eventsIngested - blockedEventsIngested - markedEventsIngested);
			String eventsBreakdown;
			if (blockedEventsIngested > 0 && markedEventsIngested > 0) {
				eventsBreakdown = eventsIngested + " event(s) (" + blockedEventsIngested + " blocked, " + markedEventsIngested + " marked, " + activeEventsIngested + " active)";
			} else if (blockedEventsIngested > 0) {
				eventsBreakdown = eventsIngested + " event(s) (" + blockedEventsIngested + " blocked, " + activeEventsIngested + " active)";
			} else if (markedEventsIngested > 0) {
				eventsBreakdown = eventsIngested + " event(s) (" + markedEventsIngested + " marked, " + activeEventsIngested + " active)";
			} else {
				eventsBreakdown = eventsIngested + " event(s)";
			}
			String details = "Polled " + valvesPolled + " valve(s), " + slotsIngested + " slot(s), " + eventsBreakdown
					+ " in " + totalDuration + " ms (network: " + totalNetworkMs + " ms, db: " + dbDuration + " ms)";
			String errorMsg = null;

			if (!warnings.isEmpty()) {
				status = "WARNING";
				details = "Partial success (" + warnings.size() + " issue(s)): " + String.join("; ", warnings)
						+ " (network: " + totalNetworkMs + " ms, db: " + dbDuration + " ms)";
				errorMsg = String.join("; ", warnings);
			} else if (totalNetworkMs > properties.getSlowPollThresholdMs()) {
				status = "WARNING";
				details = "Slow endpoint response: " + totalNetworkMs + " ms (threshold: " + properties.getSlowPollThresholdMs() + " ms)";
			}

			pollEventLogRepository.insert(new PollEventLog(
					null,
					endpoint.getName(),
					endpoint.getUrl(),
					now,
					status,
					200,
					totalNetworkMs,
					valvesPolled,
					slotsIngested,
					eventsIngested,
					blockedEventsIngested,
					markedEventsIngested,
					details,
					errorMsg,
					totalPayloadBytes,
					totalServerGenerationMs,
					sys != null ? sys.processCpuLoad() : null,
					sys != null ? sys.heapUsedPercent() : null,
					sys != null ? sys.tomcatBusyThreads() : null,
					sys != null ? sys.tomcatMaxThreads() : null
			));

		} catch (IOException | InterruptedException | RuntimeException e) {
			long duration = System.currentTimeMillis() - start;
			String errorMsg = ValveStatusClient.formatErrorMessage(e);
			log.warn("Failed to poll endpoint '{}' ({}): {}", endpoint.getName(), endpoint.getUrl(), errorMsg);
			heartbeatRepository.upsert(new EndpointHeartbeat(
					endpoint.getName(),
					endpoint.getUrl(),
					false,
					now,
					null,
					errorMsg,
					duration,
					0
			));

			if (notificationDispatcher != null) {
				try {
					notificationDispatcher.onServerPollResult(endpoint.getName(), false, errorMsg, now);
				} catch (Exception ne) {
					log.debug("Notification health hook failed for '{}': {}", endpoint.getName(), ne.getMessage());
				}
			}

			int httpStatus = extractStatusCode(e);
			pollEventLogRepository.insert(new PollEventLog(
					null,
					endpoint.getName(),
					endpoint.getUrl(),
					now,
					"ERROR",
					httpStatus,
					duration,
					0,
					0,
					0,
					0,
					0,
					"Connection failed: " + errorMsg,
					errorMsg,
					0L,
					0
			));
		}
	}

	private IngestResult ingestValve(EndpointConfig endpoint, ValveOverviewDto.ValveSummaryDto summary, Instant pollTime) {
		String valveName = summary.monitorName();
		long lastCompletedKey = summary.lastCompletedSlotKey();
		boolean isMarkingOrSim = "MARKING".equalsIgnoreCase(summary.monitorMode()) || summary.simulationMode();
		int slots = 0;
		int events = 0;
		int blockedEvents = 0;
		int markedEvents = 0;
		long networkMs = 0;
		long payloadBytes = 0;
		int serverGenerationMs = 0;
		List<String> warnings = new ArrayList<>();
		boolean catchUpFailed = false;

		// 1. Check for missed slots (catch-up recovery)
		Optional<Long> latestCompletedKey = slotSnapshotRepository.findLatestCompletedSlotKey(endpoint.getName(), valveName);
		if (latestCompletedKey.isPresent() && lastCompletedKey > 0) {
			long lastStored = latestCompletedKey.get();
			int ringBufferCapacity = summary.numberOfSlots() > 0 ? summary.numberOfSlots() : 5;
			long earliestRetrievableKey = Math.max(0, summary.currentSlotKey() - ringBufferCapacity);

			// Safeguard against ancient lag: drop slots older than maxCatchUpLagSlots
			int maxLag = Math.max(1, properties.getMaxCatchUpLagSlots());
			long lagCutoffKey = Math.max(0, lastCompletedKey - maxLag);
			long catchUpStart = Math.max(lastStored + 1, Math.max(earliestRetrievableKey, lagCutoffKey));

			if (catchUpStart > lastStored + 1) {
				long droppedCount = catchUpStart - (lastStored + 1);
				log.warn("Catch-up gap recovery on '{}/{}': dropped {} expired slots (lag exceeded buffer/limit, starting at key {})",
						endpoint.getName(), valveName, droppedCount, catchUpStart);
			}

			int maxSlotsPerPoll = Math.max(1, properties.getMaxCatchUpSlotsPerPoll());
			int slotsAttemptedInCatchUp = 0;

			for (long k = catchUpStart; k < lastCompletedKey; k++) {
				if (slotsAttemptedInCatchUp >= maxSlotsPerPoll) {
					log.info("Throttling catch-up for '{}/{}': processed max {} slot(s) this cycle (remaining lag: {} slot(s))",
							endpoint.getName(), valveName, slotsAttemptedInCatchUp, lastCompletedKey - k);
					break;
				}

				SlotIngestResult r = fetchAndStoreSlot(endpoint, valveName, String.valueOf(k), true, pollTime, isMarkingOrSim);
				slots += r.slotsCount();
				events += r.eventsCount();
				blockedEvents += r.blockedEventsCount();
				markedEvents += r.markedEventsCount();
				networkMs += r.networkDurationMs();
				payloadBytes += r.payloadBytes();
				serverGenerationMs += r.serverGenerationMs();

				if (r.warning() != null) {
					warnings.add(r.warning());
					log.warn("Fast-fail circuit breaker triggered for '{}/{}' on slot key {}: aborting catch-up loop",
							endpoint.getName(), valveName, k);
					catchUpFailed = true;
					break;
				}
				slotsAttemptedInCatchUp++;
			}
		}

		// 2. Poll the finalized previous slot (normal flow)
		// Completed slots are immutable; only fetch if this finalized slot has not been ingested yet and catch-up did not fail
		boolean previousFetched = false;
		if (!catchUpFailed && lastCompletedKey > 0 && (latestCompletedKey.isEmpty() || latestCompletedKey.get() < lastCompletedKey)) {
			SlotIngestResult r = fetchAndStoreSlot(endpoint, valveName, "previous", true, pollTime, isMarkingOrSim);
			previousFetched = r.slotsCount() > 0;
			slots += r.slotsCount();
			events += r.eventsCount();
			blockedEvents += r.blockedEventsCount();
			markedEvents += r.markedEventsCount();
			networkMs += r.networkDurationMs();
			payloadBytes += r.payloadBytes();
			serverGenerationMs += r.serverGenerationMs();
			if (r.warning() != null) {
				warnings.add(r.warning());
				catchUpFailed = true;
			}
		}

		// 3. Poll intermediate snapshot of current in-progress slot if configured,
		// or as fallback when a single-slot ring buffer (numberOfSlots == 1) already evicted the previous slot
		boolean singleSlotFallback = summary.numberOfSlots() == 1 && !previousFetched;
		if (!catchUpFailed && (endpoint.isPollIntermediateSlots() || singleSlotFallback)) {
			SlotIngestResult r = fetchAndStoreSlot(endpoint, valveName, "current", false, pollTime, isMarkingOrSim);
			slots += r.slotsCount();
			events += r.eventsCount();
			blockedEvents += r.blockedEventsCount();
			markedEvents += r.markedEventsCount();
			networkMs += r.networkDurationMs();
			payloadBytes += r.payloadBytes();
			serverGenerationMs += r.serverGenerationMs();
			if (r.warning() != null) {
				warnings.add(r.warning());
			}
		}

		return new IngestResult(slots, events, blockedEvents, markedEvents, warnings, networkMs, payloadBytes, serverGenerationMs);
	}

	private SlotIngestResult fetchAndStoreSlot(EndpointConfig endpoint, String valveName, String slotParam, boolean completed, Instant pollTime, boolean isMarkingOrSim) {
		long netStart = System.currentTimeMillis();
		try {
			// Apply effective telemetry rules (activeLimit=0 if disabled, or activeLimit + activeMinCount)
			org.henbru.antidos.collector.config.EffectiveValveRule rule = valveRuleResolver.resolve(endpoint, valveName);
			String activeLimitParam = rule.collectActive() ? rule.activeLimit() : "0";
			Integer activeMinCountParam = rule.collectActive() ? rule.activeMinCount() : null;

			ValveDetailsDto details = (activeMinCountParam != null)
					? statusClient.fetchSlotDetails(endpoint, valveName, slotParam, "all", "all", activeLimitParam, null, null, activeMinCountParam)
					: statusClient.fetchSlotDetails(endpoint, valveName, slotParam, "all", "all", activeLimitParam);
			long netDuration = System.currentTimeMillis() - netStart;
			long payloadBytes = details != null ? details.payloadBytesOrDefault() : 0L;
			int serverGenMs = details != null ? details.serverGenerationMsOrDefault() : 0;
			if (details == null || details.selectedSlot() == null) {
				return new SlotIngestResult(0, 0, 0, 0, null, netDuration, payloadBytes, serverGenMs);
			}

			ValveDetailsDto.SelectedSlotDto slot = details.selectedSlot();
			Instant start = parseInstantOrFallback(slot.startTime(), pollTime);
			Instant end = parseInstantOrFallback(slot.endTime(), pollTime);

			int effectiveBlockedCounters = isMarkingOrSim ? 0 : slot.blockedCounters();
			int effectiveMarkedCounters = isMarkingOrSim ? slot.blockedCounters() : 0;

			SlotSnapshot snapshot = new SlotSnapshot(
					null,
					endpoint.getName(),
					valveName,
					slot.slotKey(),
					start,
					end,
					slot.totalRequests(),
					slot.activeCounters(),
					effectiveBlockedCounters,
					effectiveMarkedCounters,
					completed,
					pollTime
			);
			slotSnapshotRepository.upsert(snapshot);

			if (completed && notificationDispatcher != null
					&& slot.totalRequests() >= properties.getSurgeMinRequests()
					&& (effectiveBlockedCounters > 0 || effectiveMarkedCounters > 0)) {
				try {
					java.util.Map<String, Object> surgeDetails = new java.util.LinkedHashMap<>();
					surgeDetails.put("serverId", endpoint.getName());
					surgeDetails.put("valveName", valveName);
					surgeDetails.put("slotKey", slot.slotKey());
					surgeDetails.put("totalRequests", slot.totalRequests());
					surgeDetails.put("blockedCounters", effectiveBlockedCounters);
					surgeDetails.put("markedCounters", effectiveMarkedCounters);
					String escapedServer = org.henbru.antidos.collector.notification.SlackPayloadFormatter.escapeSlackText(endpoint.getName());
					String escapedValve = org.henbru.antidos.collector.notification.SlackPayloadFormatter.escapeSlackText(valveName);
					String msg = "*Server:* `" + escapedServer + "` • *Valve:* `" + escapedValve + "`\n"
							+ "• *Total requests in slot:* `" + String.format(java.util.Locale.US, "%,d", slot.totalRequests()) + "` (threshold: `"
							+ String.format(java.util.Locale.US, "%,d", properties.getSurgeMinRequests()) + "`)\n"
							+ "• *Blocked counters:* `" + effectiveBlockedCounters + "` • *Marked counters:* `" + effectiveMarkedCounters + "`";
					notificationDispatcher.dispatch(new org.henbru.antidos.collector.notification.NotificationModels.NotificationEvent(
							org.henbru.antidos.collector.notification.NotificationEventType.TRAFFIC_SURGE,
							"Traffic surge on " + endpoint.getName() + "/" + valveName + " (" + slot.totalRequests() + " reqs)",
							msg,
							endpoint.getName(),
							endpoint.getName() + ":" + valveName,
							surgeDetails
					));
				} catch (Exception ne) {
					log.debug("Notification surge hook failed for '{}/{}': {}", endpoint.getName(), valveName, ne.getMessage());
				}
			}

			int eventsCount = 0;
			int blockedCount = 0;
			int markedCount = 0;
			List<ClientEvent> events = new ArrayList<>();

			boolean isVisitorTrackingActive = (details.valve() != null && Boolean.TRUE.equals(details.valve().visitorCookieEnabled()))
					|| (monitoredValveRepository != null && monitoredValveRepository.findByServerIdAndValveName(endpoint.getName(), valveName)
							.map(v -> v.visitorCookieEnabled())
							.orElse(false));
			boolean isAuthTrackingExplicitlyDisabled = (details.valve() != null && Boolean.FALSE.equals(details.valve().authTrackingEnabled()));

			boolean isHoneypot = isHoneypotValve(valveName);
			String targetEventStatus = isMarkingOrSim ? ClientEvent.STATUS_MARKED : ClientEvent.STATUS_BLOCKED;

			// 1. Ingest blocked/marked clients (status = BLOCKED or MARKED, locked = true)
			if (details.blockedClients() != null && !details.blockedClients().isEmpty()) {
				if (isMarkingOrSim) {
					markedCount = details.blockedClients().size();
				} else {
					blockedCount = details.blockedClients().size();
				}
				for (ValveDetailsDto.BlockedClientDto c : details.blockedClients()) {
					Long entityId = null;
					if (entityResolver != null && !org.henbru.antidos.collector.util.IpNetworkUtil.isSyntheticCounterKey(c.key())) {
						entityId = entityResolver.getCached(c.key())
								.map(entity -> entity.id())
								.orElse(null);
						if (entityId == null) {
							try {
								NetworkEntity entity = entityResolver.getOrCreate(c.key(), start);
								entityId = entity.id();
							} catch (Exception e) {
								log.debug("Could not resolve entity for key {}: {}", c.key(), e.getMessage());
							}
						}
						if (isHoneypot) {
							entityResolver.recordHoneypotTrigger(c.key());
						}
					}
					Integer dc = c.distinctClients();
					int distinct = dc != null && dc > 0 ? dc : 1;
					Integer distinctUas = c.distinctUserAgents();
					Integer returning = (isVisitorTrackingActive && c.returningCount() != null) ? c.returningCount() : null;
					Integer authenticated = (!isAuthTrackingExplicitlyDisabled && c.authenticatedCount() != null) ? c.authenticatedCount() : null;
					Integer uaMismatch = (isVisitorTrackingActive && c.uaMismatchCount() != null) ? c.uaMismatchCount() : null;
					events.add(new ClientEvent(
							null,
							endpoint.getName(),
							valveName,
							slot.slotKey(),
							start,
							c.key(),
							c.count(),
							c.retained(),
							c.locked(),
							targetEventStatus,
							completed,
							pollTime,
							distinct,
							distinctUas,
							returning,
							authenticated,
							uaMismatch,
							org.henbru.antidos.collector.util.UntrustedText.method(c.sampleMethod()),
							org.henbru.antidos.collector.util.UntrustedText.uri(c.sampleUri()),
							org.henbru.antidos.collector.util.UntrustedText.userAgent(c.sampleUserAgent()),
							c.sampleAuthenticated(),
							c.sampleReturningVisitor()
					).withEntityId(entityId));
				}
			}

			// 2. Ingest active clients (status = ACTIVE, locked = false)
			// Uses memory-cached entity lookup to avoid synchronous DB write storms during parallel polling;
			// uncached entities are enriched asynchronously by BackgroundEnrichmentWorker.
			if (details.topActiveClients() != null && !details.topActiveClients().isEmpty()) {
				for (ValveDetailsDto.ActiveClientDto c : details.topActiveClients()) {
					if (activeMinCountParam != null && activeMinCountParam > 1) {
						int effectiveCount = c.count() + Math.max(0, c.retained());
						if (effectiveCount < activeMinCountParam) {
							continue;
						}
					}
					Long entityId = null;
					if (entityResolver != null && !org.henbru.antidos.collector.util.IpNetworkUtil.isSyntheticCounterKey(c.key())) {
						entityId = entityResolver.getCached(c.key())
								.map(entity -> entity.id())
								.orElse(null);
						if (isHoneypot) {
							entityResolver.recordHoneypotTrigger(c.key());
						}
					}
					Integer dc = c.distinctClients();
					int distinct = dc != null && dc > 0 ? dc : 1;
					Integer distinctUas = c.distinctUserAgents();
					Integer returning = (isVisitorTrackingActive && c.returningCount() != null) ? c.returningCount() : null;
					Integer authenticated = (!isAuthTrackingExplicitlyDisabled && c.authenticatedCount() != null) ? c.authenticatedCount() : null;
					Integer uaMismatch = (isVisitorTrackingActive && c.uaMismatchCount() != null) ? c.uaMismatchCount() : null;
					events.add(new ClientEvent(
							null,
							endpoint.getName(),
							valveName,
							slot.slotKey(),
							start,
							c.key(),
							c.count(),
							c.retained(),
							false,
							ClientEvent.STATUS_ACTIVE,
							completed,
							pollTime,
							distinct,
							distinctUas,
							returning,
							authenticated,
							uaMismatch,
							org.henbru.antidos.collector.util.UntrustedText.method(c.sampleMethod()),
							org.henbru.antidos.collector.util.UntrustedText.uri(c.sampleUri()),
							org.henbru.antidos.collector.util.UntrustedText.userAgent(c.sampleUserAgent()),
							c.sampleAuthenticated(),
							c.sampleReturningVisitor()
					).withEntityId(entityId));
				}
			}

			if (!events.isEmpty()) {
				clientEventRepository.batchUpsert(events);
				eventsCount = events.size();
			}

			return new SlotIngestResult(1, eventsCount, blockedCount, markedCount, null, netDuration, payloadBytes, serverGenMs);

		} catch (IOException | InterruptedException | RuntimeException e) {
			long netDuration = System.currentTimeMillis() - netStart;
			String err = "Valve '" + valveName + "' slot '" + slotParam + "' failed: " + ValveStatusClient.formatErrorMessage(e);
			log.warn("Could not fetch slot '{}' for valve '{}' on '{}': {}",
					slotParam, valveName, endpoint.getName(), ValveStatusClient.formatErrorMessage(e));
			return new SlotIngestResult(0, 0, 0, 0, err, netDuration, 0L, 0);
		}
	}

	private static int extractStatusCode(Throwable t) {
		if (t == null) {
			return 0;
		}
		String msg = t.getMessage();
		if (msg != null && msg.startsWith("HTTP ")) {
			try {
				int end = msg.indexOf(' ', 5);
				String codeStr = end > 5 ? msg.substring(5, end) : msg.substring(5, Math.min(msg.length(), 8));
				return Integer.parseInt(codeStr.trim());
			} catch (NumberFormatException _) {
			}
		}
		return 0;
	}

	private void updateValveConfigIfChanged(String serverId, ValveOverviewDto.ValveSummaryDto v, Instant now) {
		if (monitoredValveRepository == null) {
			return;
		}
		String key = serverId + "#" + v.monitorName();
		int currentHash = v.configHashCode();
		Integer previousHash = knownConfigHashes.get(key);
		if (previousHash == null || previousHash != currentHash) {
			monitoredValveRepository.upsert(toMonitoredValve(serverId, v, now, currentHash));
			knownConfigHashes.put(key, currentHash);
			log.info("Ingested updated valve configuration for '{}/{}' (configHash: {})", serverId, v.monitorName(), currentHash);
		}
	}

	private org.henbru.antidos.collector.model.MonitoredValve toMonitoredValve(
			String serverId, ValveOverviewDto.ValveSummaryDto v, Instant now, int configHash) {
		return new org.henbru.antidos.collector.model.MonitoredValve(
				serverId,
				v.monitorName(),
				v.description(),
				v.pipelineOrder(),
				v.monitorMode() != null ? v.monitorMode() : "BLOCKING",
				v.simulationMode(),
				v.serverWideBlocking(),
				v.httpStatusCode() > 0 ? v.httpStatusCode() : 429,
				v.allowedRequestsPerSlot(),
				v.slotLength(),
				v.numberOfSlots(),
				v.shareOfRetainedFormerRequests(),
				v.counterScopeOrDefault(),
				v.ipv4SubnetMask() > 0 ? v.ipv4SubnetMask() : 32,
				v.ipv6SubnetMask() > 0 ? v.ipv6SubnetMask() : 64,
				v.maxIPCacheSize() > 0 ? v.maxIPCacheSize() : 10000,
				v.maxBlockedIPCacheSize() > 0 ? v.maxBlockedIPCacheSize() : 10000,
				v.relevantPaths(),
				v.nonRelevantPaths(),
				v.alwaysAllowedIPs(),
				v.alwaysAllowPrivateIPsOrDefault(),
				v.alwaysForbiddenIPs(),
				v.statusUri(),
				v.statusAllowedIPs(),
				v.collectorIntegration() != null && !v.collectorIntegration().isBlank() ? v.collectorIntegration() : "auto",
				v.visitorCookieEnabled(),
				v.visitorCookieName() != null && !v.visitorCookieName().isBlank() ? v.visitorCookieName() : "_adv",
				v.authTrackingEnabled(),
				v.authTrackingMode() != null && !v.authTrackingMode().isBlank() ? v.authTrackingMode() : "OFF",
				v.authCookieName(),
				v.authLoginPaths(),
				v.authSessionTtlSeconds() > 0 ? v.authSessionTtlSeconds() : 900,
				v.maxAuthCacheSize() > 0 ? v.maxAuthCacheSize() : 50000,
				v.relevantAuthScopeOrDefault(),
				v.activeSampleThresholdOrDefault(),
				v.dynamicMitigationEnabledOrDefault(),
				v.mitigationUri(),
				v.dynamicBlocksActiveCountOrDefault(),
				v.dynamicBlocksBlockedRequestsOrDefault(),
				v.dynamicRulesRevisionOrDefault(),
				v.dynamicRulesHashVersionOrDefault(),
				v.mitigationMinPrefixV4OrDefault(),
				v.mitigationMinPrefixV6OrDefault(),
				v.mitigationMaxTtlSecondsOrDefault(),
				v.mitigationMaxActiveBlocksOrDefault(),
				v.dynamicUaBlocksActiveCountOrDefault(),
				v.dynamicUaBlocksBlockedRequestsOrDefault(),
				v.dynamicUaBlocksBypassedRequestsOrDefault(),
				v.dynamicUaRulesRevisionOrDefault(),
				v.mitigationBypassPrivateIPsOrDefault(),
				v.mitigationBypassIPs(),
				v.mitigationCidrEnabledOrDefault(),
				v.mitigationUaEnabledOrDefault(),
				now,
				configHash,
				true
		);
	}

	public void clearConfigHashes() {
		this.knownConfigHashes.clear();
	}

	public void forgetValveConfig(String serverId, String valveName) {
		this.knownConfigHashes.remove(serverId + "#" + valveName);
	}

	private record SlotIngestResult(int slotsCount, int eventsCount, int blockedEventsCount, int markedEventsCount, String warning, long networkDurationMs, long payloadBytes, int serverGenerationMs) {}
	private record IngestResult(int slotsIngested, int eventsIngested, int blockedEventsIngested, int markedEventsIngested, List<String> warnings, long networkDurationMs, long payloadBytes, int serverGenerationMs) {}

	private static Instant parseInstantOrFallback(String str, Instant fallback) {
		if (str == null || str.trim().isEmpty()) {
			return fallback;
		}
		try {
			return Instant.parse(str.trim());
		} catch (DateTimeParseException e) {
			return fallback;
		}
	}

	public static boolean isHoneypotValve(String valveName) {
		return valveName != null && valveName.toUpperCase().contains("HONEYPOT");
	}
}
