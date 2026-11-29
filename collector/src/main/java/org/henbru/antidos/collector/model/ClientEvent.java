package org.henbru.antidos.collector.model;

import java.time.Instant;

import org.henbru.antidos.collector.util.IpNetworkUtil;

/**
 * Details of an individual client IP or subnet event recorded during a slot (status: BLOCKED or ACTIVE).
 */
public record ClientEvent(
		Long id,
		String serverId,
		String valveName,
		long slotKey,
		Instant slotTime,
		String clientKey,
		int ipVersion,
		int cidrPrefix,
		Long ipV4Start,
		Long ipV4End,
		String ipV6Start,
		String ipV6End,
		String subnetGroup,
		int requestCount,
		int retainedCount,
		boolean locked,
		String status,
		boolean completed,
		Instant lastUpdatedAt,
		Long asn,
		String asOrg,
		String countryCode,
		ClientType clientType,
		EnrichmentStatus enrichmentStatus,
		Long entityId,
		int distinctClients,
		Integer distinctUserAgents,
		Integer returningCount,
		Integer authenticatedCount,
		Integer uaMismatchCount,
		String sampleMethod,
		String sampleUri,
		String sampleUserAgent,
		Boolean sampleAuthenticated,
		Boolean sampleReturningVisitor
) {

	public static final String STATUS_BLOCKED = "BLOCKED";
	public static final String STATUS_MARKED = "MARKED";
	public static final String STATUS_ACTIVE = "ACTIVE";

	/**
	 * Backward-compatible constructor defaulting sampleReturningVisitor to null.
	 */
	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int ipVersion,
			int cidrPrefix,
			Long ipV4Start,
			Long ipV4End,
			String ipV6Start,
			String ipV6End,
			String subnetGroup,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus,
			Long entityId,
			int distinctClients,
			Integer distinctUserAgents,
			Integer returningCount,
			Integer authenticatedCount,
			Integer uaMismatchCount,
			String sampleMethod,
			String sampleUri,
			String sampleUserAgent,
			Boolean sampleAuthenticated
	) {
		this(
				id, serverId, valveName, slotKey, slotTime, clientKey, ipVersion, cidrPrefix,
				ipV4Start, ipV4End, ipV6Start, ipV6End, subnetGroup, requestCount, retainedCount,
				locked, status, completed, lastUpdatedAt, asn, asOrg, countryCode, clientType,
				enrichmentStatus, entityId, distinctClients, distinctUserAgents, returningCount,
				authenticatedCount, uaMismatchCount, sampleMethod, sampleUri, sampleUserAgent,
				sampleAuthenticated, null
		);
	}

	/**
	 * Backward-compatible constructor defaulting uaMismatchCount to null.
	 */
	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int ipVersion,
			int cidrPrefix,
			Long ipV4Start,
			Long ipV4End,
			String ipV6Start,
			String ipV6End,
			String subnetGroup,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus,
			Long entityId,
			int distinctClients,
			Integer distinctUserAgents,
			Integer returningCount,
			Integer authenticatedCount,
			String sampleMethod,
			String sampleUri,
			String sampleUserAgent,
			Boolean sampleAuthenticated
	) {
		this(
				id, serverId, valveName, slotKey, slotTime, clientKey, ipVersion, cidrPrefix,
				ipV4Start, ipV4End, ipV6Start, ipV6End, subnetGroup, requestCount, retainedCount,
				locked, status, completed, lastUpdatedAt, asn, asOrg, countryCode, clientType,
				enrichmentStatus, entityId, distinctClients, distinctUserAgents, returningCount,
				authenticatedCount, null, sampleMethod, sampleUri, sampleUserAgent, sampleAuthenticated
		);
	}

	/**
	 * Backward-compatible constructor defaulting sampleAuthenticated to null.
	 */
	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int ipVersion,
			int cidrPrefix,
			Long ipV4Start,
			Long ipV4End,
			String ipV6Start,
			String ipV6End,
			String subnetGroup,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus,
			Long entityId,
			int distinctClients,
			Integer distinctUserAgents,
			Integer returningCount,
			Integer authenticatedCount,
			String sampleMethod,
			String sampleUri,
			String sampleUserAgent
	) {
		this(
				id, serverId, valveName, slotKey, slotTime, clientKey, ipVersion, cidrPrefix,
				ipV4Start, ipV4End, ipV6Start, ipV6End, subnetGroup, requestCount, retainedCount,
				locked, status, completed, lastUpdatedAt, asn, asOrg, countryCode, clientType,
				enrichmentStatus, entityId, distinctClients, distinctUserAgents, returningCount,
				authenticatedCount, sampleMethod, sampleUri, sampleUserAgent, null
		);
	}

	/**
	 * Backward-compatible constructor defaulting distinctUserAgents to null.
	 */
	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int ipVersion,
			int cidrPrefix,
			Long ipV4Start,
			Long ipV4End,
			String ipV6Start,
			String ipV6End,
			String subnetGroup,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus,
			Long entityId,
			int distinctClients,
			Integer returningCount,
			Integer authenticatedCount,
			String sampleMethod,
			String sampleUri,
			String sampleUserAgent
	) {
		this(
				id, serverId, valveName, slotKey, slotTime, clientKey, ipVersion, cidrPrefix,
				ipV4Start, ipV4End, ipV6Start, ipV6End, subnetGroup, requestCount, retainedCount,
				locked, status, completed, lastUpdatedAt, asn, asOrg, countryCode, clientType,
				enrichmentStatus, entityId, distinctClients, null, returningCount, authenticatedCount,
				sampleMethod, sampleUri, sampleUserAgent
		);
	}

	/**
	 * Backward-compatible constructor defaulting sample fields and distinctUserAgents to null.
	 */
	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int ipVersion,
			int cidrPrefix,
			Long ipV4Start,
			Long ipV4End,
			String ipV6Start,
			String ipV6End,
			String subnetGroup,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus,
			Long entityId,
			int distinctClients,
			Integer returningCount,
			Integer authenticatedCount
	) {
		this(
				id, serverId, valveName, slotKey, slotTime, clientKey, ipVersion, cidrPrefix,
				ipV4Start, ipV4End, ipV6Start, ipV6End, subnetGroup, requestCount, retainedCount,
				locked, status, completed, lastUpdatedAt, asn, asOrg, countryCode, clientType,
				enrichmentStatus, entityId, distinctClients, null, returningCount, authenticatedCount,
				null, null, null
		);
	}

	/**
	 * Backward-compatible constructor defaulting returningCount and authenticatedCount to null.
	 */
	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int ipVersion,
			int cidrPrefix,
			Long ipV4Start,
			Long ipV4End,
			String ipV6Start,
			String ipV6End,
			String subnetGroup,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus,
			Long entityId,
			int distinctClients
	) {
		this(
				id, serverId, valveName, slotKey, slotTime, clientKey, ipVersion, cidrPrefix,
				ipV4Start, ipV4End, ipV6Start, ipV6End, subnetGroup, requestCount, retainedCount,
				locked, status, completed, lastUpdatedAt, asn, asOrg, countryCode, clientType,
				enrichmentStatus, entityId, distinctClients, null, null
		);
	}

	/**
	 * Backward-compatible constructor defaulting distinctClients to 1.
	 */
	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int ipVersion,
			int cidrPrefix,
			Long ipV4Start,
			Long ipV4End,
			String ipV6Start,
			String ipV6End,
			String subnetGroup,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus,
			Long entityId
	) {
		this(
				id, serverId, valveName, slotKey, slotTime, clientKey, ipVersion, cidrPrefix,
				ipV4Start, ipV4End, ipV6Start, ipV6End, subnetGroup, requestCount, retainedCount,
				locked, status, completed, lastUpdatedAt, asn, asOrg, countryCode, clientType,
				enrichmentStatus, entityId, 1, null, null
		);
	}

	/**
	 * Convenience constructor defaulting status to BLOCKED.
	 */
	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int ipVersion,
			int cidrPrefix,
			Long ipV4Start,
			Long ipV4End,
			String ipV6Start,
			String ipV6End,
			String subnetGroup,
			int requestCount,
			int retainedCount,
			boolean locked,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus,
			Long entityId
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				ipVersion,
				cidrPrefix,
				ipV4Start,
				ipV4End,
				ipV6Start,
				ipV6End,
				subnetGroup,
				requestCount,
				retainedCount,
				locked,
				locked ? STATUS_BLOCKED : STATUS_ACTIVE,
				completed,
				lastUpdatedAt,
				asn,
				asOrg,
				countryCode,
				clientType,
				enrichmentStatus,
				entityId
		);
	}

	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int ipVersion,
			int cidrPrefix,
			Long ipV4Start,
			Long ipV4End,
			String ipV6Start,
			String ipV6End,
			String subnetGroup,
			int requestCount,
			int retainedCount,
			boolean locked,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				ipVersion,
				cidrPrefix,
				ipV4Start,
				ipV4End,
				ipV6Start,
				ipV6End,
				subnetGroup,
				requestCount,
				retainedCount,
				locked,
				locked ? STATUS_BLOCKED : STATUS_ACTIVE,
				completed,
				lastUpdatedAt,
				asn,
				asOrg,
				countryCode,
				clientType,
				enrichmentStatus,
				null
		);
	}

	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int ipVersion,
			int cidrPrefix,
			Long ipV4Start,
			Long ipV4End,
			String ipV6Start,
			String ipV6End,
			String subnetGroup,
			int requestCount,
			int retainedCount,
			boolean locked,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus,
			Integer returningCount,
			Integer authenticatedCount
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				ipVersion,
				cidrPrefix,
				ipV4Start,
				ipV4End,
				ipV6Start,
				ipV6End,
				subnetGroup,
				requestCount,
				retainedCount,
				locked,
				locked ? STATUS_BLOCKED : STATUS_ACTIVE,
				completed,
				lastUpdatedAt,
				asn,
				asOrg,
				countryCode,
				clientType,
				enrichmentStatus,
				null,
				1,
				returningCount,
				authenticatedCount
		);
	}

	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int ipVersion,
			int cidrPrefix,
			Long ipV4Start,
			Long ipV4End,
			String ipV6Start,
			String ipV6End,
			String subnetGroup,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				ipVersion,
				cidrPrefix,
				ipV4Start,
				ipV4End,
				ipV6Start,
				ipV6End,
				subnetGroup,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				asn,
				asOrg,
				countryCode,
				clientType,
				enrichmentStatus,
				null
		);
	}

	/**
	 * Convenience constructor with automatic network parsing, explicit status, distinct client count,
	 * returning visitor count, and authenticated request count.
	 */
	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			int distinctClients,
			Integer returningCount,
			Integer authenticatedCount
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				distinctClients,
				returningCount,
				authenticatedCount,
				null,
				null,
				null
		);
	}

	/**
	 * Convenience constructor with automatic network parsing, explicit status, distinct client count,
	 * distinct user agents count, returning visitor count, authenticated request count, and request sample.
	 */
	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			int distinctClients,
			Integer distinctUserAgents,
			Integer returningCount,
			Integer authenticatedCount,
			Integer uaMismatchCount,
			String sampleMethod,
			String sampleUri,
			String sampleUserAgent,
			Boolean sampleAuthenticated,
			Boolean sampleReturningVisitor
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				IpNetworkUtil.parse(clientKey),
				requestCount,
				retainedCount,
				locked,
				status != null ? status : (locked ? STATUS_BLOCKED : STATUS_ACTIVE),
				completed,
				lastUpdatedAt,
				null,
				IpNetworkUtil.isSyntheticUaKey(clientKey)
						? "Dynamic User-Agent Rule"
						: (IpNetworkUtil.isSyntheticGlobalKey(clientKey) ? "Global Server Rate Cap" : null),
				null,
				ClientType.UNKNOWN,
				IpNetworkUtil.isSyntheticCounterKey(clientKey) ? EnrichmentStatus.ENRICHED : EnrichmentStatus.PENDING,
				null,
				Math.max(1, distinctClients),
				distinctUserAgents,
				returningCount,
				authenticatedCount,
				uaMismatchCount,
				sampleMethod,
				sampleUri,
				sampleUserAgent,
				sampleAuthenticated,
				sampleReturningVisitor
		);
	}

	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			int distinctClients,
			Integer distinctUserAgents,
			Integer returningCount,
			Integer authenticatedCount,
			Integer uaMismatchCount,
			String sampleMethod,
			String sampleUri,
			String sampleUserAgent,
			Boolean sampleAuthenticated
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				distinctClients,
				distinctUserAgents,
				returningCount,
				authenticatedCount,
				uaMismatchCount,
				sampleMethod,
				sampleUri,
				sampleUserAgent,
				sampleAuthenticated,
				null
		);
	}

	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			int distinctClients,
			Integer distinctUserAgents,
			Integer returningCount,
			Integer authenticatedCount,
			String sampleMethod,
			String sampleUri,
			String sampleUserAgent,
			Boolean sampleAuthenticated
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				distinctClients,
				distinctUserAgents,
				returningCount,
				authenticatedCount,
				null,
				sampleMethod,
				sampleUri,
				sampleUserAgent,
				sampleAuthenticated
		);
	}

	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			int distinctClients,
			Integer distinctUserAgents,
			Integer returningCount,
			Integer authenticatedCount,
			String sampleMethod,
			String sampleUri,
			String sampleUserAgent
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				distinctClients,
				distinctUserAgents,
				returningCount,
				authenticatedCount,
				sampleMethod,
				sampleUri,
				sampleUserAgent,
				null
		);
	}

	/**
	 * Convenience constructor with automatic network parsing, explicit status, distinct client count,
	 * distinct user agents count, returning visitor count, and authenticated request count.
	 */
	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			int distinctClients,
			Integer distinctUserAgents,
			Integer returningCount,
			Integer authenticatedCount
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				distinctClients,
				distinctUserAgents,
				returningCount,
				authenticatedCount,
				null,
				null,
				null
		);
	}

	/**
	 * Convenience constructor with automatic network parsing, explicit status, distinct client count,
	 * returning visitor count, authenticated request count, and request sample.
	 */
	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			int distinctClients,
			Integer returningCount,
			Integer authenticatedCount,
			String sampleMethod,
			String sampleUri,
			String sampleUserAgent
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				distinctClients,
				null,
				returningCount,
				authenticatedCount,
				sampleMethod,
				sampleUri,
				sampleUserAgent
		);
	}

	/**
	 * Convenience constructor with automatic network parsing, explicit status, and distinct client count.
	 */
	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			int distinctClients
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				distinctClients,
				null,
				null
		);
	}

	/**
	 * Convenience constructor with automatic network parsing and explicit status.
	 */
	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				1
		);
	}

	/**
	 * Convenience constructor with automatic network parsing defaulting status to BLOCKED.
	 */
	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			int requestCount,
			int retainedCount,
			boolean locked,
			boolean completed,
			Instant lastUpdatedAt
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				requestCount,
				retainedCount,
				locked,
				locked ? STATUS_BLOCKED : STATUS_ACTIVE,
				completed,
				lastUpdatedAt,
				1
		);
	}

	/**
	 * Internal constructor using pre-parsed IpNetworkInfo with distinct client count,
	 * returning visitor count, and authenticated request count.
	 */
	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			IpNetworkInfo net,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus,
			Long entityId,
			int distinctClients,
			Integer returningCount,
			Integer authenticatedCount
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				net,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				asn,
				asOrg,
				countryCode,
				clientType,
				enrichmentStatus,
				entityId,
				distinctClients,
				returningCount,
				authenticatedCount,
				null,
				null,
				null
		);
	}

	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			IpNetworkInfo net,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus,
			Long entityId,
			int distinctClients,
			Integer distinctUserAgents,
			Integer returningCount,
			Integer authenticatedCount,
			Integer uaMismatchCount,
			String sampleMethod,
			String sampleUri,
			String sampleUserAgent,
			Boolean sampleAuthenticated,
			Boolean sampleReturningVisitor
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				net.version(),
				net.prefix(),
				net.v4Start(),
				net.v4End(),
				net.v6Start(),
				net.v6End(),
				net.subnetGroup(),
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				asn,
				asOrg,
				countryCode,
				clientType,
				enrichmentStatus,
				entityId,
				Math.max(1, distinctClients),
				distinctUserAgents,
				returningCount,
				authenticatedCount,
				uaMismatchCount,
				sampleMethod,
				sampleUri,
				sampleUserAgent,
				sampleAuthenticated,
				sampleReturningVisitor
		);
	}

	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			IpNetworkInfo net,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus,
			Long entityId,
			int distinctClients,
			Integer distinctUserAgents,
			Integer returningCount,
			Integer authenticatedCount,
			Integer uaMismatchCount,
			String sampleMethod,
			String sampleUri,
			String sampleUserAgent,
			Boolean sampleAuthenticated
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				net,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				asn,
				asOrg,
				countryCode,
				clientType,
				enrichmentStatus,
				entityId,
				distinctClients,
				distinctUserAgents,
				returningCount,
				authenticatedCount,
				uaMismatchCount,
				sampleMethod,
				sampleUri,
				sampleUserAgent,
				sampleAuthenticated,
				null
		);
	}

	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			IpNetworkInfo net,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus,
			Long entityId,
			int distinctClients,
			Integer distinctUserAgents,
			Integer returningCount,
			Integer authenticatedCount,
			String sampleMethod,
			String sampleUri,
			String sampleUserAgent,
			Boolean sampleAuthenticated
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				net,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				asn,
				asOrg,
				countryCode,
				clientType,
				enrichmentStatus,
				entityId,
				distinctClients,
				distinctUserAgents,
				returningCount,
				authenticatedCount,
				null,
				sampleMethod,
				sampleUri,
				sampleUserAgent,
				sampleAuthenticated
		);
	}

	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			IpNetworkInfo net,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus,
			Long entityId,
			int distinctClients,
			Integer distinctUserAgents,
			Integer returningCount,
			Integer authenticatedCount,
			String sampleMethod,
			String sampleUri,
			String sampleUserAgent
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				net,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				asn,
				asOrg,
				countryCode,
				clientType,
				enrichmentStatus,
				entityId,
				distinctClients,
				distinctUserAgents,
				returningCount,
				authenticatedCount,
				sampleMethod,
				sampleUri,
				sampleUserAgent,
				null
		);
	}

	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			IpNetworkInfo net,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus,
			Long entityId,
			int distinctClients,
			Integer returningCount,
			Integer authenticatedCount,
			String sampleMethod,
			String sampleUri,
			String sampleUserAgent
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				net,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				asn,
				asOrg,
				countryCode,
				clientType,
				enrichmentStatus,
				entityId,
				distinctClients,
				null,
				returningCount,
				authenticatedCount,
				sampleMethod,
				sampleUri,
				sampleUserAgent
		);
	}

	/**
	 * Internal constructor using pre-parsed IpNetworkInfo with distinct client count.
	 */
	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			IpNetworkInfo net,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus,
			Long entityId,
			int distinctClients
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				net,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				asn,
				asOrg,
				countryCode,
				clientType,
				enrichmentStatus,
				entityId,
				distinctClients,
				null,
				null
		);
	}

	/**
	 * Internal constructor using pre-parsed IpNetworkInfo defaulting distinct clients to 1.
	 */
	public ClientEvent(
			Long id,
			String serverId,
			String valveName,
			long slotKey,
			Instant slotTime,
			String clientKey,
			IpNetworkInfo net,
			int requestCount,
			int retainedCount,
			boolean locked,
			String status,
			boolean completed,
			Instant lastUpdatedAt,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			EnrichmentStatus enrichmentStatus,
			Long entityId
	) {
		this(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				net,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				asn,
				asOrg,
				countryCode,
				clientType,
				enrichmentStatus,
				entityId,
				1
		);
	}


	public int totalEffectiveCount() {
		return requestCount + retainedCount;
	}

	public ClientEvent withEntityId(Long newEntityId) {
		return new ClientEvent(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				ipVersion,
				cidrPrefix,
				ipV4Start,
				ipV4End,
				ipV6Start,
				ipV6End,
				subnetGroup,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				asn,
				asOrg,
				countryCode,
				clientType,
				enrichmentStatus,
				newEntityId,
				distinctClients,
				distinctUserAgents,
				returningCount,
				authenticatedCount,
				uaMismatchCount,
				sampleMethod,
				sampleUri,
				sampleUserAgent,
				sampleAuthenticated,
				sampleReturningVisitor
		);
	}

	public ClientEvent withUaMismatchCount(Integer count) {
		return new ClientEvent(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				ipVersion,
				cidrPrefix,
				ipV4Start,
				ipV4End,
				ipV6Start,
				ipV6End,
				subnetGroup,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				asn,
				asOrg,
				countryCode,
				clientType,
				enrichmentStatus,
				entityId,
				distinctClients,
				distinctUserAgents,
				returningCount,
				authenticatedCount,
				count,
				sampleMethod,
				sampleUri,
				sampleUserAgent,
				sampleAuthenticated,
				sampleReturningVisitor
		);
	}

	public ClientEvent withEnrichment(IpEnrichmentResult result) {
		return new ClientEvent(
				id,
				serverId,
				valveName,
				slotKey,
				slotTime,
				clientKey,
				ipVersion,
				cidrPrefix,
				ipV4Start,
				ipV4End,
				ipV6Start,
				ipV6End,
				subnetGroup,
				requestCount,
				retainedCount,
				locked,
				status,
				completed,
				lastUpdatedAt,
				result.asn(),
				result.asOrg(),
				result.countryCode(),
				result.clientType(),
				EnrichmentStatus.ENRICHED,
				entityId,
				distinctClients,
				distinctUserAgents,
				returningCount,
				authenticatedCount,
				uaMismatchCount,
				sampleMethod,
				sampleUri,
				sampleUserAgent,
				sampleAuthenticated,
				sampleReturningVisitor
		);
	}

	public boolean hasSample() {
		return sampleUri != null && !sampleUri.isBlank();
	}

	public boolean isSampleAuthenticated() {
		return Boolean.TRUE.equals(sampleAuthenticated);
	}

	public boolean isSampleReturningVisitor() {
		return Boolean.TRUE.equals(sampleReturningVisitor);
	}

	public String formattedSample() {
		if (!hasSample()) {
			return null;
		}
		return (sampleMethod != null && !sampleMethod.isBlank() ? sampleMethod.trim() + " " : "") + sampleUri.trim();
	}

	/**
	 * Builds the pre-filled Markdown body for an operator note created from this incident sample.
	 * The sampled request line and User-Agent are attacker-controlled, so every value is embedded as
	 * an inline code span that cannot be terminated by backticks inside the value.
	 */
	public String noteSeedMarkdown() {
		if (!hasSample()) {
			return "";
		}
		return "### Blocked Incident Sample\n"
				+ "- **Offending Request:** " + org.henbru.antidos.collector.annotation.MarkdownEscape.codeSpan(formattedSample()) + "\n"
				+ "- **User-Agent:** " + (sampleUserAgent != null
						? org.henbru.antidos.collector.annotation.MarkdownEscape.codeSpan(sampleUserAgent)
						: "`none`") + "\n"
				+ "- **Server / Valve:** " + org.henbru.antidos.collector.annotation.MarkdownEscape.codeSpan(serverId)
				+ " (" + org.henbru.antidos.collector.annotation.MarkdownEscape.codeSpan(valveName) + ")\n"
				+ "- **Client IP:** " + org.henbru.antidos.collector.annotation.MarkdownEscape.codeSpan(clientKey);
	}

	public Double returningRatio() {
		return (returningCount != null && requestCount > 0)
				? (returningCount * 100.0 / requestCount)
				: null;
	}

	public Double authenticatedRatio() {
		return (authenticatedCount != null && requestCount > 0)
				? (authenticatedCount * 100.0 / requestCount)
				: null;
	}

	public boolean isReturningTracked() {
		return returningCount != null;
	}

	public boolean isAuthenticatedTracked() {
		return authenticatedCount != null;
	}

	public boolean isUaMismatch() {
		return uaMismatchCount != null && uaMismatchCount > 0;
	}

	public boolean isBlocked() {
		return STATUS_BLOCKED.equalsIgnoreCase(status);
	}

	public boolean isMarked() {
		return STATUS_MARKED.equalsIgnoreCase(status);
	}

	public boolean isActive() {
		return STATUS_ACTIVE.equalsIgnoreCase(status);
	}

	/**
	 * @return true if this event originated from a Honeypot trap valve
	 */
	public boolean isHoneypot() {
		return valveName != null && valveName.toUpperCase().contains("HONEYPOT");
	}
}
