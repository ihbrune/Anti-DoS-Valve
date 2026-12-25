package org.henbru.antidos.collector.model;

import java.time.Instant;

/**
 * Entity representing persistent Valve runtime configuration and telemetry limits
 * discovered from Anti-DoS Valve instances across the fleet.
 */
public record MonitoredValve(
		String serverId,
		String valveName,
		String description,
		int pipelineOrder,
		String monitorMode,
		boolean simulationMode,
		boolean serverWideBlocking,
		int httpStatusCode,
		int allowedRequestsPerSlot,
		int slotLength,
		int numberOfSlots,
		float shareOfRetainedFormerRequests,
		String counterScope,
		int ipv4SubnetMask,
		int ipv6SubnetMask,
		int maxIPCacheSize,
		int maxBlockedIPCacheSize,
		String relevantPaths,
		String nonRelevantPaths,
		String alwaysAllowedIPs,
		boolean alwaysAllowPrivateIPs,
		String alwaysForbiddenIPs,
		String statusUri,
		String statusAllowedIPs,
		String collectorIntegration,
		boolean visitorCookieEnabled,
		String visitorCookieName,
		boolean authTrackingEnabled,
		String authTrackingMode,
		String authCookieName,
		String authLoginPaths,
		int authSessionTtlSeconds,
		int maxAuthCacheSize,
		String relevantAuthScope,
		int activeSampleThreshold,
		boolean dynamicMitigationEnabled,
		String mitigationUri,
		int dynamicBlocksActiveCount,
		long dynamicBlocksBlockedRequests,
		long dynamicRulesRevision,
		int dynamicRulesHashVersion,
		int mitigationMinPrefixV4,
		int mitigationMinPrefixV6,
		int mitigationMaxTtlSeconds,
		int mitigationMaxActiveBlocks,
		int dynamicUaBlocksActiveCount,
		long dynamicUaBlocksBlockedRequests,
		long dynamicUaBlocksBypassedRequests,
		long dynamicUaRulesRevision,
		boolean mitigationBypassPrivateIPs,
		String mitigationBypassIPs,
		boolean mitigationCidrEnabled,
		boolean mitigationUaEnabled,
		Instant lastUpdatedAt,
		int configHash,
		boolean isActive
) {
	/**
	 * Backwards-compatible constructor without mitigationCidrEnabled / mitigationUaEnabled (both default to true).
	 */
	public MonitoredValve(
			String serverId,
			String valveName,
			String description,
			int pipelineOrder,
			String monitorMode,
			boolean simulationMode,
			boolean serverWideBlocking,
			int httpStatusCode,
			int allowedRequestsPerSlot,
			int slotLength,
			int numberOfSlots,
			float shareOfRetainedFormerRequests,
			String counterScope,
			int ipv4SubnetMask,
			int ipv6SubnetMask,
			int maxIPCacheSize,
			int maxBlockedIPCacheSize,
			String relevantPaths,
			String nonRelevantPaths,
			String alwaysAllowedIPs,
			boolean alwaysAllowPrivateIPs,
			String alwaysForbiddenIPs,
			String statusUri,
			String statusAllowedIPs,
			String collectorIntegration,
			boolean visitorCookieEnabled,
			String visitorCookieName,
			boolean authTrackingEnabled,
			String authTrackingMode,
			String authCookieName,
			String authLoginPaths,
			int authSessionTtlSeconds,
			int maxAuthCacheSize,
			String relevantAuthScope,
			int activeSampleThreshold,
			boolean dynamicMitigationEnabled,
			String mitigationUri,
			int dynamicBlocksActiveCount,
			long dynamicBlocksBlockedRequests,
			long dynamicRulesRevision,
			int dynamicRulesHashVersion,
			int mitigationMinPrefixV4,
			int mitigationMinPrefixV6,
			int mitigationMaxTtlSeconds,
			int mitigationMaxActiveBlocks,
			int dynamicUaBlocksActiveCount,
			long dynamicUaBlocksBlockedRequests,
			long dynamicUaBlocksBypassedRequests,
			long dynamicUaRulesRevision,
			boolean mitigationBypassPrivateIPs,
			String mitigationBypassIPs,
			Instant lastUpdatedAt,
			int configHash,
			boolean isActive
	) {
		this(
				serverId, valveName, description, pipelineOrder, monitorMode,
				simulationMode, serverWideBlocking, httpStatusCode, allowedRequestsPerSlot,
				slotLength, numberOfSlots, shareOfRetainedFormerRequests, counterScope,
				ipv4SubnetMask, ipv6SubnetMask, maxIPCacheSize, maxBlockedIPCacheSize,
				relevantPaths, nonRelevantPaths, alwaysAllowedIPs, alwaysAllowPrivateIPs, alwaysForbiddenIPs,
				statusUri, statusAllowedIPs, collectorIntegration, visitorCookieEnabled, visitorCookieName,
				authTrackingEnabled, authTrackingMode, authCookieName, authLoginPaths,
				authSessionTtlSeconds, maxAuthCacheSize, relevantAuthScope, activeSampleThreshold,
				dynamicMitigationEnabled, mitigationUri, dynamicBlocksActiveCount, dynamicBlocksBlockedRequests,
				dynamicRulesRevision, dynamicRulesHashVersion, mitigationMinPrefixV4, mitigationMinPrefixV6,
				mitigationMaxTtlSeconds, mitigationMaxActiveBlocks,
				dynamicUaBlocksActiveCount, dynamicUaBlocksBlockedRequests, dynamicUaBlocksBypassedRequests,
				dynamicUaRulesRevision, mitigationBypassPrivateIPs, mitigationBypassIPs,
				true, true,
				lastUpdatedAt, configHash, isActive
		);
	}
	/**
	 * Backwards-compatible constructor without counterScope.
	 */
	public MonitoredValve(
			String serverId,
			String valveName,
			String description,
			int pipelineOrder,
			String monitorMode,
			boolean simulationMode,
			boolean serverWideBlocking,
			int httpStatusCode,
			int allowedRequestsPerSlot,
			int slotLength,
			int numberOfSlots,
			float shareOfRetainedFormerRequests,
			int ipv4SubnetMask,
			int ipv6SubnetMask,
			int maxIPCacheSize,
			int maxBlockedIPCacheSize,
			String relevantPaths,
			String nonRelevantPaths,
			String alwaysAllowedIPs,
			boolean alwaysAllowPrivateIPs,
			String alwaysForbiddenIPs,
			String statusUri,
			String statusAllowedIPs,
			String collectorIntegration,
			boolean visitorCookieEnabled,
			String visitorCookieName,
			boolean authTrackingEnabled,
			String authTrackingMode,
			String authCookieName,
			String authLoginPaths,
			int authSessionTtlSeconds,
			int maxAuthCacheSize,
			String relevantAuthScope,
			int activeSampleThreshold,
			boolean dynamicMitigationEnabled,
			String mitigationUri,
			int dynamicBlocksActiveCount,
			long dynamicBlocksBlockedRequests,
			long dynamicRulesRevision,
			int dynamicRulesHashVersion,
			int mitigationMinPrefixV4,
			int mitigationMinPrefixV6,
			int mitigationMaxTtlSeconds,
			int mitigationMaxActiveBlocks,
			int dynamicUaBlocksActiveCount,
			long dynamicUaBlocksBlockedRequests,
			long dynamicUaBlocksBypassedRequests,
			long dynamicUaRulesRevision,
			boolean mitigationBypassPrivateIPs,
			String mitigationBypassIPs,
			Instant lastUpdatedAt,
			int configHash,
			boolean isActive
	) {
		this(serverId, valveName, description, pipelineOrder, monitorMode, simulationMode,
				serverWideBlocking, httpStatusCode, allowedRequestsPerSlot, slotLength, numberOfSlots,
				shareOfRetainedFormerRequests, "CLIENT", ipv4SubnetMask, ipv6SubnetMask, maxIPCacheSize,
				maxBlockedIPCacheSize, relevantPaths, nonRelevantPaths, alwaysAllowedIPs,
				alwaysAllowPrivateIPs, alwaysForbiddenIPs, statusUri, statusAllowedIPs, collectorIntegration,
				visitorCookieEnabled, visitorCookieName, authTrackingEnabled, authTrackingMode,
				authCookieName, authLoginPaths, authSessionTtlSeconds, maxAuthCacheSize,
				relevantAuthScope, activeSampleThreshold,
				dynamicMitigationEnabled, mitigationUri, dynamicBlocksActiveCount,
				dynamicBlocksBlockedRequests, dynamicRulesRevision, dynamicRulesHashVersion,
				mitigationMinPrefixV4, mitigationMinPrefixV6, mitigationMaxTtlSeconds, mitigationMaxActiveBlocks,
				dynamicUaBlocksActiveCount, dynamicUaBlocksBlockedRequests,
				dynamicUaBlocksBypassedRequests, dynamicUaRulesRevision,
				mitigationBypassPrivateIPs, mitigationBypassIPs,
				lastUpdatedAt, configHash, isActive);
	}

	/**
	 * Backwards-compatible constructor without mitigation bypass fields.
	 */
	public MonitoredValve(
			String serverId,
			String valveName,
			String description,
			int pipelineOrder,
			String monitorMode,
			boolean simulationMode,
			boolean serverWideBlocking,
			int httpStatusCode,
			int allowedRequestsPerSlot,
			int slotLength,
			int numberOfSlots,
			float shareOfRetainedFormerRequests,
			int ipv4SubnetMask,
			int ipv6SubnetMask,
			int maxIPCacheSize,
			int maxBlockedIPCacheSize,
			String relevantPaths,
			String nonRelevantPaths,
			String alwaysAllowedIPs,
			boolean alwaysAllowPrivateIPs,
			String alwaysForbiddenIPs,
			String statusUri,
			String statusAllowedIPs,
			String collectorIntegration,
			boolean visitorCookieEnabled,
			String visitorCookieName,
			boolean authTrackingEnabled,
			String authTrackingMode,
			String authCookieName,
			String authLoginPaths,
			int authSessionTtlSeconds,
			int maxAuthCacheSize,
			String relevantAuthScope,
			int activeSampleThreshold,
			boolean dynamicMitigationEnabled,
			String mitigationUri,
			int dynamicBlocksActiveCount,
			long dynamicBlocksBlockedRequests,
			long dynamicRulesRevision,
			int dynamicRulesHashVersion,
			int mitigationMinPrefixV4,
			int mitigationMinPrefixV6,
			int mitigationMaxTtlSeconds,
			int mitigationMaxActiveBlocks,
			int dynamicUaBlocksActiveCount,
			long dynamicUaBlocksBlockedRequests,
			long dynamicUaBlocksBypassedRequests,
			long dynamicUaRulesRevision,
			Instant lastUpdatedAt,
			int configHash,
			boolean isActive
	) {
		this(serverId, valveName, description, pipelineOrder, monitorMode, simulationMode,
				serverWideBlocking, httpStatusCode, allowedRequestsPerSlot, slotLength, numberOfSlots,
				shareOfRetainedFormerRequests, ipv4SubnetMask, ipv6SubnetMask, maxIPCacheSize,
				maxBlockedIPCacheSize, relevantPaths, nonRelevantPaths, alwaysAllowedIPs,
				alwaysAllowPrivateIPs, alwaysForbiddenIPs, statusUri, statusAllowedIPs, collectorIntegration,
				visitorCookieEnabled, visitorCookieName, authTrackingEnabled, authTrackingMode,
				authCookieName, authLoginPaths, authSessionTtlSeconds, maxAuthCacheSize,
				relevantAuthScope, activeSampleThreshold,
				dynamicMitigationEnabled, mitigationUri, dynamicBlocksActiveCount,
				dynamicBlocksBlockedRequests, dynamicRulesRevision, dynamicRulesHashVersion,
				mitigationMinPrefixV4, mitigationMinPrefixV6, mitigationMaxTtlSeconds, mitigationMaxActiveBlocks,
				dynamicUaBlocksActiveCount, dynamicUaBlocksBlockedRequests,
				dynamicUaBlocksBypassedRequests, dynamicUaRulesRevision,
				true, null,
				lastUpdatedAt, configHash, isActive);
	}

	/**
	 * Backwards-compatible constructor without User-Agent dynamic mitigation fields.
	 */
	public MonitoredValve(
			String serverId,
			String valveName,
			String description,
			int pipelineOrder,
			String monitorMode,
			boolean simulationMode,
			boolean serverWideBlocking,
			int httpStatusCode,
			int allowedRequestsPerSlot,
			int slotLength,
			int numberOfSlots,
			float shareOfRetainedFormerRequests,
			int ipv4SubnetMask,
			int ipv6SubnetMask,
			int maxIPCacheSize,
			int maxBlockedIPCacheSize,
			String relevantPaths,
			String nonRelevantPaths,
			String alwaysAllowedIPs,
			boolean alwaysAllowPrivateIPs,
			String alwaysForbiddenIPs,
			String statusUri,
			String statusAllowedIPs,
			String collectorIntegration,
			boolean visitorCookieEnabled,
			String visitorCookieName,
			boolean authTrackingEnabled,
			String authTrackingMode,
			String authCookieName,
			String authLoginPaths,
			int authSessionTtlSeconds,
			int maxAuthCacheSize,
			String relevantAuthScope,
			int activeSampleThreshold,
			boolean dynamicMitigationEnabled,
			String mitigationUri,
			int dynamicBlocksActiveCount,
			long dynamicBlocksBlockedRequests,
			long dynamicRulesRevision,
			int dynamicRulesHashVersion,
			int mitigationMinPrefixV4,
			int mitigationMinPrefixV6,
			int mitigationMaxTtlSeconds,
			int mitigationMaxActiveBlocks,
			Instant lastUpdatedAt,
			int configHash,
			boolean isActive
	) {
		this(serverId, valveName, description, pipelineOrder, monitorMode, simulationMode,
				serverWideBlocking, httpStatusCode, allowedRequestsPerSlot, slotLength, numberOfSlots,
				shareOfRetainedFormerRequests, ipv4SubnetMask, ipv6SubnetMask, maxIPCacheSize,
				maxBlockedIPCacheSize, relevantPaths, nonRelevantPaths, alwaysAllowedIPs,
				alwaysAllowPrivateIPs, alwaysForbiddenIPs, statusUri, statusAllowedIPs, collectorIntegration,
				visitorCookieEnabled, visitorCookieName, authTrackingEnabled, authTrackingMode,
				authCookieName, authLoginPaths, authSessionTtlSeconds, maxAuthCacheSize,
				relevantAuthScope, activeSampleThreshold,
				dynamicMitigationEnabled, mitigationUri, dynamicBlocksActiveCount,
				dynamicBlocksBlockedRequests, dynamicRulesRevision, dynamicRulesHashVersion,
				mitigationMinPrefixV4, mitigationMinPrefixV6, mitigationMaxTtlSeconds, mitigationMaxActiveBlocks,
				0, 0L, 0L, 0L,
				lastUpdatedAt, configHash, isActive);
	}

	/**
	 * Backwards-compatible constructor without alwaysAllowPrivateIPs.
	 */
	public MonitoredValve(
			String serverId,
			String valveName,
			String description,
			int pipelineOrder,
			String monitorMode,
			boolean simulationMode,
			boolean serverWideBlocking,
			int httpStatusCode,
			int allowedRequestsPerSlot,
			int slotLength,
			int numberOfSlots,
			float shareOfRetainedFormerRequests,
			int ipv4SubnetMask,
			int ipv6SubnetMask,
			int maxIPCacheSize,
			int maxBlockedIPCacheSize,
			String relevantPaths,
			String nonRelevantPaths,
			String alwaysAllowedIPs,
			String alwaysForbiddenIPs,
			String statusUri,
			String statusAllowedIPs,
			String collectorIntegration,
			boolean visitorCookieEnabled,
			String visitorCookieName,
			boolean authTrackingEnabled,
			String authTrackingMode,
			String authCookieName,
			String authLoginPaths,
			int authSessionTtlSeconds,
			int maxAuthCacheSize,
			String relevantAuthScope,
			int activeSampleThreshold,
			boolean dynamicMitigationEnabled,
			String mitigationUri,
			int dynamicBlocksActiveCount,
			long dynamicBlocksBlockedRequests,
			long dynamicRulesRevision,
			int dynamicRulesHashVersion,
			int mitigationMinPrefixV4,
			int mitigationMinPrefixV6,
			int mitigationMaxTtlSeconds,
			int mitigationMaxActiveBlocks,
			Instant lastUpdatedAt,
			int configHash,
			boolean isActive
	) {
		this(serverId, valveName, description, pipelineOrder, monitorMode, simulationMode,
				serverWideBlocking, httpStatusCode, allowedRequestsPerSlot, slotLength, numberOfSlots,
				shareOfRetainedFormerRequests, ipv4SubnetMask, ipv6SubnetMask, maxIPCacheSize,
				maxBlockedIPCacheSize, relevantPaths, nonRelevantPaths, alwaysAllowedIPs,
				false, alwaysForbiddenIPs, statusUri, statusAllowedIPs, collectorIntegration,
				visitorCookieEnabled, visitorCookieName, authTrackingEnabled, authTrackingMode,
				authCookieName, authLoginPaths, authSessionTtlSeconds, maxAuthCacheSize,
				relevantAuthScope, activeSampleThreshold,
				dynamicMitigationEnabled, mitigationUri, dynamicBlocksActiveCount,
				dynamicBlocksBlockedRequests, dynamicRulesRevision, dynamicRulesHashVersion,
				mitigationMinPrefixV4, mitigationMinPrefixV6, mitigationMaxTtlSeconds, mitigationMaxActiveBlocks,
				0, 0L, 0L, 0L,
				lastUpdatedAt, configHash, isActive);
	}

	/**
	 * Backwards-compatible constructor without dynamicRulesHashVersion.
	 */
	public MonitoredValve(
			String serverId,
			String valveName,
			String description,
			int pipelineOrder,
			String monitorMode,
			boolean simulationMode,
			boolean serverWideBlocking,
			int httpStatusCode,
			int allowedRequestsPerSlot,
			int slotLength,
			int numberOfSlots,
			float shareOfRetainedFormerRequests,
			int ipv4SubnetMask,
			int ipv6SubnetMask,
			int maxIPCacheSize,
			int maxBlockedIPCacheSize,
			String relevantPaths,
			String nonRelevantPaths,
			String alwaysAllowedIPs,
			String alwaysForbiddenIPs,
			String statusUri,
			String statusAllowedIPs,
			String collectorIntegration,
			boolean visitorCookieEnabled,
			String visitorCookieName,
			boolean authTrackingEnabled,
			String authTrackingMode,
			String authCookieName,
			String authLoginPaths,
			int authSessionTtlSeconds,
			int maxAuthCacheSize,
			String relevantAuthScope,
			int activeSampleThreshold,
			boolean dynamicMitigationEnabled,
			String mitigationUri,
			int dynamicBlocksActiveCount,
			long dynamicBlocksBlockedRequests,
			long dynamicRulesRevision,
			int mitigationMinPrefixV4,
			int mitigationMinPrefixV6,
			int mitigationMaxTtlSeconds,
			int mitigationMaxActiveBlocks,
			Instant lastUpdatedAt,
			int configHash,
			boolean isActive
	) {
		this(serverId, valveName, description, pipelineOrder, monitorMode, simulationMode,
				serverWideBlocking, httpStatusCode, allowedRequestsPerSlot, slotLength, numberOfSlots,
				shareOfRetainedFormerRequests, ipv4SubnetMask, ipv6SubnetMask, maxIPCacheSize,
				maxBlockedIPCacheSize, relevantPaths, nonRelevantPaths, alwaysAllowedIPs,
				alwaysForbiddenIPs, statusUri, statusAllowedIPs, collectorIntegration,
				visitorCookieEnabled, visitorCookieName, authTrackingEnabled, authTrackingMode,
				authCookieName, authLoginPaths, authSessionTtlSeconds, maxAuthCacheSize,
				relevantAuthScope, activeSampleThreshold,
				dynamicMitigationEnabled, mitigationUri, dynamicBlocksActiveCount,
				dynamicBlocksBlockedRequests, dynamicRulesRevision, 1,
				mitigationMinPrefixV4, mitigationMinPrefixV6, mitigationMaxTtlSeconds, mitigationMaxActiveBlocks,
				lastUpdatedAt, configHash, isActive);
	}

	/**
	 * Backwards-compatible constructor without mitigation guardrail fields.
	 */
	public MonitoredValve(
			String serverId,
			String valveName,
			String description,
			int pipelineOrder,
			String monitorMode,
			boolean simulationMode,
			boolean serverWideBlocking,
			int httpStatusCode,
			int allowedRequestsPerSlot,
			int slotLength,
			int numberOfSlots,
			float shareOfRetainedFormerRequests,
			int ipv4SubnetMask,
			int ipv6SubnetMask,
			int maxIPCacheSize,
			int maxBlockedIPCacheSize,
			String relevantPaths,
			String nonRelevantPaths,
			String alwaysAllowedIPs,
			String alwaysForbiddenIPs,
			String statusUri,
			String statusAllowedIPs,
			String collectorIntegration,
			boolean visitorCookieEnabled,
			String visitorCookieName,
			boolean authTrackingEnabled,
			String authTrackingMode,
			String authCookieName,
			String authLoginPaths,
			int authSessionTtlSeconds,
			int maxAuthCacheSize,
			String relevantAuthScope,
			int activeSampleThreshold,
			boolean dynamicMitigationEnabled,
			String mitigationUri,
			int dynamicBlocksActiveCount,
			long dynamicBlocksBlockedRequests,
			long dynamicRulesRevision,
			Instant lastUpdatedAt,
			int configHash,
			boolean isActive
	) {
		this(serverId, valveName, description, pipelineOrder, monitorMode, simulationMode,
				serverWideBlocking, httpStatusCode, allowedRequestsPerSlot, slotLength, numberOfSlots,
				shareOfRetainedFormerRequests, ipv4SubnetMask, ipv6SubnetMask, maxIPCacheSize,
				maxBlockedIPCacheSize, relevantPaths, nonRelevantPaths, alwaysAllowedIPs,
				alwaysForbiddenIPs, statusUri, statusAllowedIPs, collectorIntegration,
				visitorCookieEnabled, visitorCookieName, authTrackingEnabled, authTrackingMode,
				authCookieName, authLoginPaths, authSessionTtlSeconds, maxAuthCacheSize,
				relevantAuthScope, activeSampleThreshold,
				dynamicMitigationEnabled, mitigationUri, dynamicBlocksActiveCount,
				dynamicBlocksBlockedRequests, dynamicRulesRevision,
				16, 32, 86400, 5000,
				lastUpdatedAt, configHash, isActive);
	}
	/**
	 * Backwards-compatible constructor without dynamic mitigation fields.
	 */
	public MonitoredValve(
			String serverId,
			String valveName,
			String description,
			int pipelineOrder,
			String monitorMode,
			boolean simulationMode,
			boolean serverWideBlocking,
			int httpStatusCode,
			int allowedRequestsPerSlot,
			int slotLength,
			int numberOfSlots,
			float shareOfRetainedFormerRequests,
			int ipv4SubnetMask,
			int ipv6SubnetMask,
			int maxIPCacheSize,
			int maxBlockedIPCacheSize,
			String relevantPaths,
			String nonRelevantPaths,
			String alwaysAllowedIPs,
			String alwaysForbiddenIPs,
			String statusUri,
			String statusAllowedIPs,
			String collectorIntegration,
			boolean visitorCookieEnabled,
			String visitorCookieName,
			boolean authTrackingEnabled,
			String authTrackingMode,
			String authCookieName,
			String authLoginPaths,
			int authSessionTtlSeconds,
			int maxAuthCacheSize,
			String relevantAuthScope,
			int activeSampleThreshold,
			Instant lastUpdatedAt,
			int configHash,
			boolean isActive
	) {
		this(serverId, valveName, description, pipelineOrder, monitorMode, simulationMode,
				serverWideBlocking, httpStatusCode, allowedRequestsPerSlot, slotLength, numberOfSlots,
				shareOfRetainedFormerRequests, ipv4SubnetMask, ipv6SubnetMask, maxIPCacheSize,
				maxBlockedIPCacheSize, relevantPaths, nonRelevantPaths, alwaysAllowedIPs,
				alwaysForbiddenIPs, statusUri, statusAllowedIPs, collectorIntegration,
				visitorCookieEnabled, visitorCookieName,
				authTrackingEnabled, authTrackingMode, authCookieName, authLoginPaths,
				authSessionTtlSeconds, maxAuthCacheSize, relevantAuthScope, activeSampleThreshold,
				false, null, 0, 0L, 0L,
				lastUpdatedAt, configHash, isActive);
	}
	/**
	 * Backwards-compatible constructor without activeSampleThreshold.
	 */
	public MonitoredValve(
			String serverId,
			String valveName,
			String description,
			int pipelineOrder,
			String monitorMode,
			boolean simulationMode,
			boolean serverWideBlocking,
			int httpStatusCode,
			int allowedRequestsPerSlot,
			int slotLength,
			int numberOfSlots,
			float shareOfRetainedFormerRequests,
			int ipv4SubnetMask,
			int ipv6SubnetMask,
			int maxIPCacheSize,
			int maxBlockedIPCacheSize,
			String relevantPaths,
			String nonRelevantPaths,
			String alwaysAllowedIPs,
			String alwaysForbiddenIPs,
			String statusUri,
			String statusAllowedIPs,
			String collectorIntegration,
			boolean visitorCookieEnabled,
			String visitorCookieName,
			boolean authTrackingEnabled,
			String authTrackingMode,
			String authCookieName,
			String authLoginPaths,
			int authSessionTtlSeconds,
			int maxAuthCacheSize,
			String relevantAuthScope,
			Instant lastUpdatedAt,
			int configHash,
			boolean isActive
	) {
		this(serverId, valveName, description, pipelineOrder, monitorMode, simulationMode,
				serverWideBlocking, httpStatusCode, allowedRequestsPerSlot, slotLength, numberOfSlots,
				shareOfRetainedFormerRequests, ipv4SubnetMask, ipv6SubnetMask, maxIPCacheSize,
				maxBlockedIPCacheSize, relevantPaths, nonRelevantPaths, alwaysAllowedIPs,
				alwaysForbiddenIPs, statusUri, statusAllowedIPs, collectorIntegration,
				visitorCookieEnabled, visitorCookieName,
				authTrackingEnabled, authTrackingMode, authCookieName, authLoginPaths,
				authSessionTtlSeconds, maxAuthCacheSize, relevantAuthScope, 0,
				lastUpdatedAt, configHash, isActive);
	}

	/**
	 * Backwards-compatible constructor without relevantAuthScope.
	 */
	public MonitoredValve(
			String serverId,
			String valveName,
			String description,
			int pipelineOrder,
			String monitorMode,
			boolean simulationMode,
			boolean serverWideBlocking,
			int httpStatusCode,
			int allowedRequestsPerSlot,
			int slotLength,
			int numberOfSlots,
			float shareOfRetainedFormerRequests,
			int ipv4SubnetMask,
			int ipv6SubnetMask,
			int maxIPCacheSize,
			int maxBlockedIPCacheSize,
			String relevantPaths,
			String nonRelevantPaths,
			String alwaysAllowedIPs,
			String alwaysForbiddenIPs,
			String statusUri,
			String statusAllowedIPs,
			String collectorIntegration,
			boolean visitorCookieEnabled,
			String visitorCookieName,
			boolean authTrackingEnabled,
			String authTrackingMode,
			String authCookieName,
			String authLoginPaths,
			int authSessionTtlSeconds,
			int maxAuthCacheSize,
			Instant lastUpdatedAt,
			int configHash,
			boolean isActive
	) {
		this(serverId, valveName, description, pipelineOrder, monitorMode, simulationMode,
				serverWideBlocking, httpStatusCode, allowedRequestsPerSlot, slotLength, numberOfSlots,
				shareOfRetainedFormerRequests, ipv4SubnetMask, ipv6SubnetMask, maxIPCacheSize,
				maxBlockedIPCacheSize, relevantPaths, nonRelevantPaths, alwaysAllowedIPs,
				alwaysForbiddenIPs, statusUri, statusAllowedIPs, collectorIntegration,
				visitorCookieEnabled, visitorCookieName,
				authTrackingEnabled, authTrackingMode, authCookieName, authLoginPaths,
				authSessionTtlSeconds, maxAuthCacheSize, "ALL",
				lastUpdatedAt, configHash, isActive);
	}

	/**
	 * Backwards-compatible constructor without authTracking fields.
	 */
	public MonitoredValve(
			String serverId,
			String valveName,
			String description,
			int pipelineOrder,
			String monitorMode,
			boolean simulationMode,
			boolean serverWideBlocking,
			int httpStatusCode,
			int allowedRequestsPerSlot,
			int slotLength,
			int numberOfSlots,
			float shareOfRetainedFormerRequests,
			int ipv4SubnetMask,
			int ipv6SubnetMask,
			int maxIPCacheSize,
			int maxBlockedIPCacheSize,
			String relevantPaths,
			String nonRelevantPaths,
			String alwaysAllowedIPs,
			String alwaysForbiddenIPs,
			String statusUri,
			String statusAllowedIPs,
			String collectorIntegration,
			boolean visitorCookieEnabled,
			String visitorCookieName,
			Instant lastUpdatedAt,
			int configHash,
			boolean isActive
	) {
		this(serverId, valveName, description, pipelineOrder, monitorMode, simulationMode,
				serverWideBlocking, httpStatusCode, allowedRequestsPerSlot, slotLength, numberOfSlots,
				shareOfRetainedFormerRequests, ipv4SubnetMask, ipv6SubnetMask, maxIPCacheSize,
				maxBlockedIPCacheSize, relevantPaths, nonRelevantPaths, alwaysAllowedIPs,
				alwaysForbiddenIPs, statusUri, statusAllowedIPs, collectorIntegration,
				visitorCookieEnabled, visitorCookieName,
				false, "OFF", null, null, 900, 50000,
				lastUpdatedAt, configHash, isActive);
	}

	/**
	 * Backwards-compatible constructor defaulting isActive to true.
	 */
	public MonitoredValve(
			String serverId,
			String valveName,
			String description,
			int pipelineOrder,
			String monitorMode,
			boolean simulationMode,
			boolean serverWideBlocking,
			int httpStatusCode,
			int allowedRequestsPerSlot,
			int slotLength,
			int numberOfSlots,
			float shareOfRetainedFormerRequests,
			int ipv4SubnetMask,
			int ipv6SubnetMask,
			int maxIPCacheSize,
			int maxBlockedIPCacheSize,
			String relevantPaths,
			String nonRelevantPaths,
			String alwaysAllowedIPs,
			String alwaysForbiddenIPs,
			String statusUri,
			String statusAllowedIPs,
			String collectorIntegration,
			boolean visitorCookieEnabled,
			String visitorCookieName,
			Instant lastUpdatedAt,
			int configHash
	) {
		this(serverId, valveName, description, pipelineOrder, monitorMode, simulationMode,
				serverWideBlocking, httpStatusCode, allowedRequestsPerSlot, slotLength, numberOfSlots,
				shareOfRetainedFormerRequests, ipv4SubnetMask, ipv6SubnetMask, maxIPCacheSize,
				maxBlockedIPCacheSize, relevantPaths, nonRelevantPaths, alwaysAllowedIPs,
				alwaysForbiddenIPs, statusUri, statusAllowedIPs, collectorIntegration,
				visitorCookieEnabled, visitorCookieName, lastUpdatedAt, configHash, true);
	}

	/**
	 * Backwards-compatible constructor defaulting visitorCookieEnabled to false, visitorCookieName to "_adv", and isActive to true.
	 */
	public MonitoredValve(
			String serverId,
			String valveName,
			String description,
			int pipelineOrder,
			String monitorMode,
			boolean simulationMode,
			boolean serverWideBlocking,
			int httpStatusCode,
			int allowedRequestsPerSlot,
			int slotLength,
			int numberOfSlots,
			float shareOfRetainedFormerRequests,
			int ipv4SubnetMask,
			int ipv6SubnetMask,
			int maxIPCacheSize,
			int maxBlockedIPCacheSize,
			String relevantPaths,
			String nonRelevantPaths,
			String alwaysAllowedIPs,
			String alwaysForbiddenIPs,
			String statusUri,
			String statusAllowedIPs,
			String collectorIntegration,
			Instant lastUpdatedAt,
			int configHash
	) {
		this(serverId, valveName, description, pipelineOrder, monitorMode, simulationMode,
				serverWideBlocking, httpStatusCode, allowedRequestsPerSlot, slotLength, numberOfSlots,
				shareOfRetainedFormerRequests, ipv4SubnetMask, ipv6SubnetMask, maxIPCacheSize,
				maxBlockedIPCacheSize, relevantPaths, nonRelevantPaths, alwaysAllowedIPs,
				alwaysForbiddenIPs, statusUri, statusAllowedIPs, collectorIntegration,
				false, "_adv", lastUpdatedAt, configHash, true);
	}

	/**
	 * Backwards-compatible constructor defaulting collectorIntegration to "auto", visitor cookie tracking to false, and isActive to true.
	 */
	public MonitoredValve(
			String serverId,
			String valveName,
			String description,
			int pipelineOrder,
			String monitorMode,
			boolean simulationMode,
			boolean serverWideBlocking,
			int httpStatusCode,
			int allowedRequestsPerSlot,
			int slotLength,
			int numberOfSlots,
			float shareOfRetainedFormerRequests,
			int ipv4SubnetMask,
			int ipv6SubnetMask,
			int maxIPCacheSize,
			int maxBlockedIPCacheSize,
			String relevantPaths,
			String nonRelevantPaths,
			String alwaysAllowedIPs,
			String alwaysForbiddenIPs,
			String statusUri,
			String statusAllowedIPs,
			Instant lastUpdatedAt,
			int configHash
	) {
		this(serverId, valveName, description, pipelineOrder, monitorMode, simulationMode,
				serverWideBlocking, httpStatusCode, allowedRequestsPerSlot, slotLength, numberOfSlots,
				shareOfRetainedFormerRequests, ipv4SubnetMask, ipv6SubnetMask, maxIPCacheSize,
				maxBlockedIPCacheSize, relevantPaths, nonRelevantPaths, alwaysAllowedIPs,
				alwaysForbiddenIPs, statusUri, statusAllowedIPs, "auto",
				false, "_adv", lastUpdatedAt, configHash, true);
	}

	public boolean isBlocking() {
		return !"MARKING".equalsIgnoreCase(monitorMode);
	}

	public String formattedDecay() {
		return Math.round(shareOfRetainedFormerRequests * 100) + "%";
	}

	public String formattedWindow() {
		return (slotLength * numberOfSlots) + "s (" + numberOfSlots + " x " + slotLength + "s)";
	}

	public String counterScope() {
		return counterScope != null && !counterScope.isBlank()
				? counterScope.trim().toUpperCase(java.util.Locale.ROOT)
				: "CLIENT";
	}

	public boolean isGlobalCounterScope() {
		return "GLOBAL".equalsIgnoreCase(counterScope());
	}

	public String formattedSubnetMasks() {
		if (isGlobalCounterScope()) {
			return "GLOBAL (Single Counter)";
		}
		return "/" + ipv4SubnetMask + " (IPv4) &bull; /" + ipv6SubnetMask + " (IPv6)";
	}

	public String collectorIntegration() {
		return collectorIntegration != null && !collectorIntegration.isBlank() ? collectorIntegration : "auto";
	}

	public String collectorIntegrationBadgeClass() {
		String mode = collectorIntegration().toLowerCase();
		return switch (mode) {
			case "true" -> "badge-success";
			case "false" -> "badge-secondary";
			default -> "badge-info";
		};
	}

	public String collectorIntegrationLabel() {
		String mode = collectorIntegration().toLowerCase();
		return switch (mode) {
			case "true" -> "ALWAYS ON";
			case "false" -> "DISABLED";
			default -> "AUTO";
		};
	}

	public String visitorCookieName() {
		return visitorCookieName != null && !visitorCookieName.isBlank() ? visitorCookieName : "_adv";
	}

	public String visitorCookieBadgeClass() {
		return visitorCookieEnabled ? "badge-success" : "badge-secondary";
	}

	public String visitorCookieLabel() {
		return visitorCookieEnabled ? "ACTIVE (" + visitorCookieName() + ")" : "OFF";
	}

	public String authTrackingMode() {
		return authTrackingMode != null && !authTrackingMode.isBlank() ? authTrackingMode : "OFF";
	}

	public String authTrackingBadgeClass() {
		return authTrackingEnabled ? "badge-success" : "badge-secondary";
	}

	public String authTrackingLabel() {
		if (!authTrackingEnabled) {
			return "OFF";
		}
		if (authCookieName != null && !authCookieName.isBlank()) {
			return authTrackingMode() + " (" + authCookieName + ")";
		}
		return authTrackingMode();
	}

	public String relevantAuthScope() {
		return relevantAuthScope != null && !relevantAuthScope.isBlank() ? relevantAuthScope : "ALL";
	}

	public String relevantAuthScopeBadgeClass() {
		String scope = relevantAuthScope().toUpperCase();
		return switch (scope) {
			case "AUTHENTICATED_ONLY" -> "badge-success";
			case "UNAUTHENTICATED_ONLY" -> "badge-warning";
			default -> "badge-secondary";
		};
	}

	public boolean isUnauthenticatedOnly() {
		return "UNAUTHENTICATED_ONLY".equalsIgnoreCase(relevantAuthScope());
	}

	public boolean isAuthenticatedOnly() {
		return "AUTHENTICATED_ONLY".equalsIgnoreCase(relevantAuthScope());
	}

	public String relevantAuthScopeLabel() {
		String scope = relevantAuthScope().toUpperCase();
		return switch (scope) {
			case "AUTHENTICATED_ONLY" -> "AUTH ONLY";
			case "UNAUTHENTICATED_ONLY" -> "ANON ONLY";
			default -> "ALL";
		};
	}

	public String relevantAuthScopeTooltip() {
		String scope = relevantAuthScope().toUpperCase();
		return switch (scope) {
			case "AUTHENTICATED_ONLY" -> "Valve scope is AUTHENTICATED_ONLY: Evaluates only authenticated requests; unauthenticated requests bypass this valve.";
			case "UNAUTHENTICATED_ONLY" -> "Valve scope is UNAUTHENTICATED_ONLY: Evaluates only unauthenticated requests; authenticated sessions bypass this valve.";
			default -> "Valve scope is ALL: Evaluates all incoming requests regardless of authentication state.";
		};
	}

	public boolean hasPathFilters() {
		return (relevantPaths != null && !relevantPaths.isBlank())
				|| (nonRelevantPaths != null && !nonRelevantPaths.isBlank());
	}

	public boolean hasIpLists() {
		return (alwaysAllowedIPs != null && !alwaysAllowedIPs.isBlank())
				|| alwaysAllowPrivateIPs
				|| (alwaysForbiddenIPs != null && !alwaysForbiddenIPs.isBlank())
				|| dynamicMitigationEnabled
				|| (mitigationBypassIPs != null && !mitigationBypassIPs.isBlank());
	}

	/**
	 * @return true if this valve is designated as a Honeypot trap (name contains "HONEYPOT")
	 */
	public boolean isHoneypot() {
		return valveName != null && valveName.toUpperCase().contains("HONEYPOT");
	}

	public int dynamicRulesHashVersionOrDefault() {
		return dynamicRulesHashVersion > 0 ? dynamicRulesHashVersion : 1;
	}
}
