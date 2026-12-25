package org.henbru.antidos.collector.advisor;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import org.henbru.antidos.collector.model.ClientType;
import org.henbru.antidos.collector.model.MonitoredValve;
import org.henbru.antidos.collector.storage.MonitoredValveRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Service evaluating fleet telemetry and incident data against expert operational rules
 * to detect rate-limiting false positives, search engine collateral damage, unwhitelisted
 * internal subnets, and opportunities for edge defense offloading.
 */
@Service
public class AdvisorService {

	private static final Logger log = LoggerFactory.getLogger(AdvisorService.class);

	private final JdbcTemplate jdbcTemplate;
	private final MonitoredValveRepository monitoredValveRepository;
	private final boolean isPostgres;

	@Autowired
	public AdvisorService(
			JdbcTemplate jdbcTemplate,
			@Autowired(required = false) MonitoredValveRepository monitoredValveRepository) {
		this.jdbcTemplate = jdbcTemplate;
		this.monitoredValveRepository = monitoredValveRepository;
		this.isPostgres = checkIsPostgres(jdbcTemplate);
	}

	private static boolean checkIsPostgres(JdbcTemplate jdbcTemplate) {
		try {
			if (jdbcTemplate != null && jdbcTemplate.getDataSource() != null) {
				try (java.sql.Connection conn = jdbcTemplate.getDataSource().getConnection()) {
					String productName = conn.getMetaData().getDatabaseProductName();
					return productName != null && productName.toLowerCase().contains("postgres");
				}
			}
		} catch (Exception ignored) {
		}
		return false;
	}

	private String buildServerValveGroupBy(String additionalColumns) {
		if (isPostgres) {
			return "r.server_id, r.valve_name, " + additionalColumns;
		}
		return "COALESCE(r.server_id, ''), COALESCE(r.valve_name, ''), r.server_id, r.valve_name, " + additionalColumns;
	}

	public AdvisorReport generateReport(int hours, List<String> servers, List<String> valves) {
		return generateReport(hours, Instant.now(), servers, valves);
	}

	public AdvisorReport generateReport(int hours, Instant referenceTime, List<String> servers, List<String> valves) {
		int safeHours = hours > 0 ? hours : 24;
		Instant anchor = referenceTime != null ? referenceTime : Instant.now();
		Instant cutoff = anchor.minus(safeHours, ChronoUnit.HOURS);
		Timestamp cutoffTs = Timestamp.from(cutoff);
		Timestamp anchorTs = Timestamp.from(anchor);

		List<AdvisorFinding> findings = new ArrayList<>();
		Set<String> recommendedSubnets = new LinkedHashSet<>();

		try {
			// 1. Evaluate Authenticated User Collateral Blocks (Critical False Positives)
			evaluateBlockedAuthenticatedUsers(cutoffTs, anchorTs, servers, valves, findings);

			// 2. Evaluate Search Engine Collateral Blocks (Googlebot, Bingbot, Applebot)
			evaluateSearchEngineCollateral(cutoffTs, anchorTs, servers, valves, findings, recommendedSubnets);

			// 3. Evaluate Internal / Private Infrastructure Blocks (RFC 1918)
			evaluateInternalInfrastructure(cutoffTs, anchorTs, servers, valves, findings, recommendedSubnets);

			// 4. Evaluate High-Returning Residential / NAT Clusters (Potential False Positives)
			evaluateResidentialNatRisks(cutoffTs, anchorTs, servers, valves, findings);

			// 5. Evaluate Massive Datacenter Scraping Waves (Offloading Candidates)
			evaluateDatacenterScraping(cutoffTs, anchorTs, servers, valves, findings);

			// 6. Evaluate Horizontal Stealth Carpet Attacks (Unblocked Distributed Waves)
			evaluateStealthCarpetAttacks(cutoffTs, anchorTs, servers, valves, findings);

			// 7. Evaluate Chameleon User-Agent Rotating Scrapers / Bots
			evaluateChameleonScrapers(cutoffTs, anchorTs, servers, valves, findings);

			// 8. Evaluate Missing Forensic Active Sampling Configuration
			evaluateMissingActiveSampling(servers, valves, findings);

			// 9. Evaluate Unmitigated Server Resource Pressure (CPU / Threads / GC vs Low Block Rate)
			evaluateUnmitigatedResourcePressure(cutoffTs, anchorTs, servers, findings);
		} catch (Exception e) {
			log.error("Error evaluating advisor diagnostics: {}", e.getMessage(), e);
		}

		// Sort findings by severity: CRITICAL first, prioritizing server-wide resource saturation within equal severity
		findings.sort((a, b) -> {
			int sevComp = a.severity().compareTo(b.severity());
			if (sevComp != 0) {
				return sevComp;
			}
			boolean aRes = a.category() == AdvisorCategory.RESOURCE_PRESSURE;
			boolean bRes = b.category() == AdvisorCategory.RESOURCE_PRESSURE;
			if (aRes != bRes) {
				return aRes ? -1 : 1;
			}
			int blkComp = Long.compare(b.blockedRequests(), a.blockedRequests());
			if (blkComp != 0) {
				return blkComp;
			}
			return Long.compare(b.totalRequests(), a.totalRequests());
		});

		int criticalCount = 0;
		int warningCount = 0;
		int infoCount = 0;
		for (AdvisorFinding f : findings) {
			switch (f.severity()) {
				case CRITICAL -> criticalCount++;
				case WARNING -> warningCount++;
				case INFO -> infoCount++;
			}
		}

		String consolidatedRegex = buildConsolidatedRegex(recommendedSubnets);
		String consolidatedSnippet = buildConsolidatedServerXmlSnippet(consolidatedRegex);

		return new AdvisorReport(
				Instant.now(),
				safeHours,
				findings,
				criticalCount,
				warningCount,
				infoCount,
				recommendedSubnets,
				consolidatedRegex,
				consolidatedSnippet
		);
	}

	private void evaluateBlockedAuthenticatedUsers(
			Timestamp cutoff,
			Timestamp anchor,
			List<String> servers,
			List<String> valves,
			List<AdvisorFinding> findings) {

		StringBuilder sql = new StringBuilder("""
				SELECT 
				    r.server_id,
				    r.valve_name,
				    r.subnet_group,
				    COALESCE(r.as_org, 'Authenticated Clients') AS entity_name,
				    COALESCE(r.country_code, 'XX') AS country_code,
				    r.client_type,
				    SUM(r.total_requests) AS total_req,
				    SUM(r.blocked_requests) AS blocked_req,
				    SUM(r.authenticated_requests) AS auth_req,
				    MAX(r.max_requests_per_client) AS peak_req
				FROM client_subnet_rollups r
				WHERE r.authenticated_requests > 0
				  AND r.blocked_requests > 0
				  AND r.bucket_start >= ? AND r.bucket_start < ?
				""");

		List<Object> params = new ArrayList<>();
		params.add(cutoff);
		params.add(anchor);
		appendFilterClauses(sql, params, servers, valves);
		sql.append(" GROUP BY ").append(buildServerValveGroupBy("r.subnet_group, r.as_org, r.country_code, r.client_type")).append(" ORDER BY blocked_req DESC LIMIT 10");

		jdbcTemplate.query(sql.toString(), rs -> {
			String serverId = rs.getString("server_id");
			String valveName = rs.getString("valve_name");
			String subnetGroup = rs.getString("subnet_group");
			String entityName = rs.getString("entity_name");
			String country = rs.getString("country_code");
			ClientType clientType = ClientType.valueOf(rs.getString("client_type"));
			long totalReq = rs.getLong("total_req");
			long blockedReq = rs.getLong("blocked_req");
			long authReq = rs.getLong("auth_req");
			int peakReq = rs.getInt("peak_req");

			long effectiveTotalReq = resolveServerSubnetTotalRequests(cutoff, anchor, serverId, subnetGroup, totalReq);
			double blockPct = computeBlockPct(blockedReq, effectiveTotalReq);

			ValveConfigInfo valveInfo = resolveValveConfig(serverId, valveName);

			String explanation = String.format(
					"Subnet %s (%s, %s) experienced %d blocked requests (%s) on valve '%s' on node '%s', " +
					"despite carrying valid authentication credentials (%d authenticated requests recorded). " +
					"Blocking verified authenticated users represents a critical false-positive that disrupts legitimate operations or customers.",
					subnetGroup, entityName, country, blockedReq,
					formatBlockRateContext(blockedReq, totalReq, effectiveTotalReq, blockPct, valveName),
					valveName, serverId, authReq);

			String recommendation = String.format(
					"To protect authenticated users from aggressive rate limiting:\n" +
					"1) Verify that 'authCookieName' or 'relevantAuthScope' is configured on valve '%s' to grant authenticated requests higher capacity headroom or separate limits.\n" +
					"2) If this subnet belongs to a trusted corporate office, partner API, or VPN gateway, consider whitelisting it in 'alwaysAllowedIPs=\"%s\"'.\n" +
					"3) Increase 'allowedRequestsPerSlot' if users legitimately execute high-frequency automated batch operations.",
					valveName, mergeWithExistingRegex(valveInfo.alwaysAllowedIps, cidrToRegex(subnetGroup)));

			String id = "auth-" + sanitizeId(serverId + "-" + valveName + "-" + subnetGroup);
			String title = String.format("Authenticated Users Blocked in %s (%s)", subnetGroup, entityName);

			findings.add(new AdvisorFinding(
					id,
					AdvisorCategory.AUTHENTICATED_COLLATERAL,
					AdvisorSeverity.CRITICAL,
					title,
					serverId,
					valveName,
					subnetGroup,
					entityName + " (" + country + ")",
					clientType,
					effectiveTotalReq,
					blockedReq,
					blockPct,
					peakReq,
					valveInfo.allowedRequestsPerSlot,
					valveInfo.slotLength,
					valveInfo.alwaysAllowedIps,
					explanation,
					recommendation,
					null,
					null
			));
		}, params.toArray());
	}

	private void evaluateSearchEngineCollateral(
			Timestamp cutoff,
			Timestamp anchor,
			List<String> servers,
			List<String> valves,
			List<AdvisorFinding> findings,
			Set<String> recommendedSubnets) {

		StringBuilder sql = new StringBuilder("""
				SELECT 
				    r.server_id,
				    r.valve_name,
				    r.subnet_group,
				    COALESCE(r.as_org, 'Search Engine Crawler') AS entity_name,
				    r.client_type,
				    SUM(r.total_requests) AS total_req,
				    SUM(r.blocked_requests) AS blocked_req,
				    MAX(r.max_requests_per_client) AS peak_req
				FROM client_subnet_rollups r
				WHERE r.client_type = 'SEARCH_ENGINE'
				  AND r.blocked_requests > 0
				  AND r.bucket_start >= ? AND r.bucket_start < ?
				""");

		List<Object> params = new ArrayList<>();
		params.add(cutoff);
		params.add(anchor);
		appendFilterClauses(sql, params, servers, valves);
		sql.append(" GROUP BY ").append(buildServerValveGroupBy("r.subnet_group, r.as_org, r.client_type")).append(" ORDER BY blocked_req DESC LIMIT 20");

		jdbcTemplate.query(sql.toString(), rs -> {
			String serverId = rs.getString("server_id");
			String valveName = rs.getString("valve_name");
			String subnetGroup = rs.getString("subnet_group");
			String entityName = rs.getString("entity_name");
			ClientType clientType = ClientType.valueOf(rs.getString("client_type"));
			long totalReq = rs.getLong("total_req");
			long blockedReq = rs.getLong("blocked_req");
			int peakReq = rs.getInt("peak_req");

			long effectiveTotalReq = resolveServerSubnetTotalRequests(cutoff, anchor, serverId, subnetGroup, totalReq);
			double blockPct = computeBlockPct(blockedReq, effectiveTotalReq);

			ValveConfigInfo valveInfo = resolveValveConfig(serverId, valveName);
			String subnetRegex = cidrToRegex(subnetGroup);
			recommendedSubnets.add(subnetGroup);

			String suggestedRegex = mergeWithExistingRegex(valveInfo.alwaysAllowedIps, subnetRegex);
			String suggestedXml = String.format("""
					<!-- Update Valve '%s' in server.xml on %s to exempt verified search engine crawlers: -->
					<Valve className="org.henbru.antidos.AntiDoSValve"
					       monitorName="%s"
					       alwaysAllowedIPs="%s" />""",
					valveName, serverId, valveName, suggestedRegex);

			String explanation = String.format(
					"Verified search engine crawler '%s' in subnet %s was blocked %d times (%s) by valve '%s' on node '%s'. " +
					"The crawler generated up to %d requests per client in a single slot, exceeding the configured limit of %s req / %ss.",
					entityName, subnetGroup, blockedReq,
					formatBlockRateContext(blockedReq, totalReq, effectiveTotalReq, blockPct, valveName),
					valveName, serverId,
					peakReq, formatLimit(valveInfo.allowedRequestsPerSlot), formatSlotLength(valveInfo.slotLength));

			String recommendation = String.format(
					"Search engine crawlers should not be rate-limited by strict human-oriented thresholds, as dropped requests result in HTTP 429 and indexing dropouts. " +
					"Whitelist subnet '%s' by updating 'alwaysAllowedIPs=\"%s\"' on valve '%s', or grant crawler paths higher limits.",
					subnetGroup, suggestedRegex, valveName);

			String id = "se-" + sanitizeId(serverId + "-" + valveName + "-" + subnetGroup);
			String title = String.format("%s Crawlers Blocked by '%s' on %s", entityName, valveName, serverId);

			findings.add(new AdvisorFinding(
					id,
					AdvisorCategory.SEARCH_ENGINE_COLLATERAL,
					AdvisorSeverity.CRITICAL,
					title,
					serverId,
					valveName,
					subnetGroup,
					entityName,
					clientType,
					effectiveTotalReq,
					blockedReq,
					blockPct,
					peakReq,
					valveInfo.allowedRequestsPerSlot,
					valveInfo.slotLength,
					valveInfo.alwaysAllowedIps,
					explanation,
					recommendation,
					suggestedXml,
					suggestedRegex
			));
		}, params.toArray());
	}

	private void evaluateInternalInfrastructure(
			Timestamp cutoff,
			Timestamp anchor,
			List<String> servers,
			List<String> valves,
			List<AdvisorFinding> findings,
			Set<String> recommendedSubnets) {

		StringBuilder sql = new StringBuilder("""
				SELECT 
				    r.server_id,
				    r.valve_name,
				    r.subnet_group,
				    COALESCE(r.as_org, 'Private Network (RFC 1918)') AS entity_name,
				    r.client_type,
				    SUM(r.total_requests) AS total_req,
				    SUM(r.blocked_requests) AS blocked_req,
				    MAX(r.max_requests_per_client) AS peak_req
				FROM client_subnet_rollups r
				WHERE r.client_type = 'PRIVATE_NETWORK'
				  AND r.blocked_requests > 0
				  AND r.bucket_start >= ? AND r.bucket_start < ?
				""");

		List<Object> params = new ArrayList<>();
		params.add(cutoff);
		params.add(anchor);
		appendFilterClauses(sql, params, servers, valves);
		sql.append(" GROUP BY ").append(buildServerValveGroupBy("r.subnet_group, r.as_org, r.client_type")).append(" ORDER BY blocked_req DESC LIMIT 20");

		jdbcTemplate.query(sql.toString(), rs -> {
			String serverId = rs.getString("server_id");
			String valveName = rs.getString("valve_name");
			String subnetGroup = rs.getString("subnet_group");
			String entityName = rs.getString("entity_name");
			ClientType clientType = ClientType.valueOf(rs.getString("client_type"));
			long totalReq = rs.getLong("total_req");
			long blockedReq = rs.getLong("blocked_req");
			int peakReq = rs.getInt("peak_req");

			long effectiveTotalReq = resolveServerSubnetTotalRequests(cutoff, anchor, serverId, subnetGroup, totalReq);
			double blockPct = computeBlockPct(blockedReq, effectiveTotalReq);

			ValveConfigInfo valveInfo = resolveValveConfig(serverId, valveName);
			String subnetRegex = cidrToRegex(subnetGroup);
			recommendedSubnets.add(subnetGroup);

			AdvisorSeverity severity = (blockedReq >= 500 || blockPct >= 50.0) ? AdvisorSeverity.CRITICAL : AdvisorSeverity.WARNING;
			String suggestedRegex = mergeWithExistingRegex(valveInfo.alwaysAllowedIps, subnetRegex);
			String suggestedXml = String.format("""
					<!-- Whitelist internal subnet '%s' on Valve '%s' in server.xml on %s: -->
					<Valve className="org.henbru.antidos.AntiDoSValve"
					       monitorName="%s"
					       alwaysAllowedIPs="%s" />""",
					subnetGroup, valveName, serverId, valveName, suggestedRegex);

			String explanation = String.format(
					"Internal infrastructure or intranet clients in subnet %s were blocked %d times (%s) by valve '%s' on node '%s' (peak %d req/client vs. limit %s). " +
					"This typically happens when internal services/users access public endpoints without whitelisting, or when a reverse proxy / ingress controller IP is evaluated because RemoteIpValve is missing.",
					subnetGroup, blockedReq,
					formatBlockRateContext(blockedReq, totalReq, effectiveTotalReq, blockPct, valveName),
					valveName, serverId, peakReq, formatLimit(valveInfo.allowedRequestsPerSlot));

			String recommendation = String.format(
					"1) If this subnet represents trusted corporate, campus, or service networks: Whitelist the subnet in 'alwaysAllowedIPs=\"%s\"' on valve '%s'.\n" +
					"2) If traffic passes through an internal reverse proxy (Nginx, HAProxy, AWS ALB): Ensure Tomcat's RemoteIpValve is placed before AntiDoSValve with remoteIpHeader=\"x-forwarded-for\" so actual client IPs are seen.",
					suggestedRegex, valveName);

			String id = "priv-" + sanitizeId(serverId + "-" + valveName + "-" + subnetGroup);
			String title = String.format("Internal RFC 1918 Network (%s) Blocked by '%s' on %s", subnetGroup, valveName, serverId);

			findings.add(new AdvisorFinding(
					id,
					AdvisorCategory.INTERNAL_INFRASTRUCTURE,
					severity,
					title,
					serverId,
					valveName,
					subnetGroup,
					entityName,
					clientType,
					effectiveTotalReq,
					blockedReq,
					blockPct,
					peakReq,
					valveInfo.allowedRequestsPerSlot,
					valveInfo.slotLength,
					valveInfo.alwaysAllowedIps,
					explanation,
					recommendation,
					suggestedXml,
					suggestedRegex
			));
		}, params.toArray());
	}

	private void evaluateResidentialNatRisks(
			Timestamp cutoff,
			Timestamp anchor,
			List<String> servers,
			List<String> valves,
			List<AdvisorFinding> findings) {

		StringBuilder sql = new StringBuilder("""
				SELECT 
				    r.server_id,
				    r.valve_name,
				    r.subnet_group,
				    COALESCE(r.as_org, 'Residential ISP') AS entity_name,
				    COALESCE(r.country_code, 'XX') AS country_code,
				    r.client_type,
				    SUM(r.total_requests) AS total_req,
				    SUM(r.blocked_requests) AS blocked_req,
				    MAX(r.distinct_clients) AS max_clients,
				    MAX(r.max_requests_per_client) AS peak_req,
				    ROUND(SUM(r.returning_requests) * 100.0 / NULLIF(SUM(r.returning_tracked_requests), 0), 1) AS ret_pct
				FROM client_subnet_rollups r
				WHERE r.client_type IN ('RESIDENTIAL', 'PRIVACY_RELAY', 'UNKNOWN')
				  AND r.blocked_requests >= 50
				  AND r.bucket_start >= ? AND r.bucket_start < ?
				""");

		List<Object> params = new ArrayList<>();
		params.add(cutoff);
		params.add(anchor);
		appendFilterClauses(sql, params, servers, valves);
		sql.append(" GROUP BY ").append(buildServerValveGroupBy("r.subnet_group, r.as_org, r.country_code, r.client_type"))
				.append(" HAVING ret_pct >= 75.0 ORDER BY blocked_req DESC LIMIT 10");

		jdbcTemplate.query(sql.toString(), rs -> {
			String serverId = rs.getString("server_id");
			String valveName = rs.getString("valve_name");
			String subnetGroup = rs.getString("subnet_group");
			String entityName = rs.getString("entity_name");
			String country = rs.getString("country_code");
			ClientType clientType = ClientType.valueOf(rs.getString("client_type"));
			long totalReq = rs.getLong("total_req");
			long blockedReq = rs.getLong("blocked_req");
			int maxClients = rs.getInt("max_clients");
			int peakReq = rs.getInt("peak_req");
			double retPct = rs.getDouble("ret_pct");

			long effectiveTotalReq = resolveServerSubnetTotalRequests(cutoff, anchor, serverId, subnetGroup, totalReq);
			double blockPct = computeBlockPct(blockedReq, effectiveTotalReq);

			ValveConfigInfo valveInfo = resolveValveConfig(serverId, valveName);

			String explanation = String.format(
					"Subnet %s (%s, %s) had %d blocked requests (%s) on valve '%s', despite having a very high returning visitor ratio (%.1f%% returning cookies) and %d distinct client(s). " +
					"This indicates legitimate returning users or a shared Carrier-Grade NAT (CGNAT) / university / corporate network where multiple users share an external IP.",
					subnetGroup, entityName, country, blockedReq,
					formatBlockRateContext(blockedReq, totalReq, effectiveTotalReq, blockPct, valveName),
					valveName, retPct, maxClients);

			String recommendation = String.format(
					"To avoid false-positive lockouts for legitimate returning users:\n" +
					"1) Enable visitor cookie tracking: set visitorCookieEnabled=\"true\" on valve '%s' so returning users receive higher request headroom.\n" +
					"2) If this is an IP-level valve (/32) and users share an IP, consider switching to subnet aggregation (ipv4SubnetMask=\"24\") with increased allowedRequestsPerSlot.",
					valveName);

			String suggestedXml = String.format("""
					<!-- Enable visitor cookie tracking on Valve '%s' in server.xml: -->
					<Valve className="org.henbru.antidos.AntiDoSValve"
					       monitorName="%s"
					       visitorCookieEnabled="true"
					       visitorCookieName="_adv" />""",
					valveName, valveName);

			String id = "nat-" + sanitizeId(serverId + "-" + valveName + "-" + subnetGroup);
			String title = String.format("Potential NAT / Returning User False-Positive (%s, %s)", subnetGroup, entityName);

			findings.add(new AdvisorFinding(
					id,
					AdvisorCategory.RESIDENTIAL_TUNING,
					AdvisorSeverity.WARNING,
					title,
					serverId,
					valveName,
					subnetGroup,
					entityName + " (" + country + ")",
					clientType,
					effectiveTotalReq,
					blockedReq,
					blockPct,
					peakReq,
					valveInfo.allowedRequestsPerSlot,
					valveInfo.slotLength,
					valveInfo.alwaysAllowedIps,
					explanation,
					recommendation,
					suggestedXml,
					null
			));
		}, params.toArray());
	}

	private long resolveServerSubnetTotalRequests(
			Timestamp cutoff,
			Timestamp anchor,
			String serverId,
			String subnetGroup,
			long fallbackValveTotal) {
		try {
			Long maxValveTotal = jdbcTemplate.queryForObject("""
					SELECT MAX(valve_total)
					FROM (
					    SELECT SUM(total_requests) AS valve_total
					    FROM client_subnet_rollups
					    WHERE server_id = ?
					      AND subnet_group = ?
					      AND bucket_start >= ? AND bucket_start < ?
					    GROUP BY valve_name
					) t
					""", Long.class, serverId, subnetGroup, cutoff, anchor);
			return maxValveTotal != null ? Math.max(fallbackValveTotal, maxValveTotal) : fallbackValveTotal;
		} catch (Exception e) {
			return fallbackValveTotal;
		}
	}

	private static double computeBlockPct(long blockedReq, long effectiveTotalReq) {
		double pct = effectiveTotalReq > 0 ? (double) blockedReq / effectiveTotalReq * 100.0 : 100.0;
		return Math.round(pct * 10.0) / 10.0;
	}

	private static String formatBlockRateContext(
			long blockedReq,
			long valveTotalReq,
			long serverTotalReq,
			double serverBlockPct,
			String valveName) {
		if (serverTotalReq > valveTotalReq) {
			double valvePct = computeBlockPct(blockedReq, valveTotalReq);
			return String.format(
					Locale.ROOT,
					"%.1f%% of %d server-wide subnet requests; %.1f%% of %d requests logged on valve '%s'",
					serverBlockPct, serverTotalReq, valvePct, valveTotalReq, valveName);
		}
		return String.format(Locale.ROOT, "%.1f%% of %d requests", serverBlockPct, valveTotalReq);
	}

	private void evaluateDatacenterScraping(
			Timestamp cutoff,
			Timestamp anchor,
			List<String> servers,
			List<String> valves,
			List<AdvisorFinding> findings) {

		StringBuilder sql = new StringBuilder("""
				SELECT 
				    r.server_id,
				    r.valve_name,
				    COALESCE(r.asn, 0) AS asn,
				    COALESCE(r.as_org, 'Datacenter / Cloud') AS entity_name,
				    COUNT(DISTINCT r.subnet_group) AS subnets,
				    SUM(r.total_requests) AS total_req,
				    SUM(r.blocked_requests) AS blocked_req
				FROM client_subnet_rollups r
				WHERE r.client_type = 'DATACENTER'
				  AND r.blocked_requests >= 5000
				  AND r.bucket_start >= ? AND r.bucket_start < ?
				""");

		List<Object> params = new ArrayList<>();
		params.add(cutoff);
		params.add(anchor);
		appendFilterClauses(sql, params, servers, valves);
		sql.append(" GROUP BY ").append(buildServerValveGroupBy("r.asn, r.as_org")).append(" ORDER BY blocked_req DESC LIMIT 5");

		jdbcTemplate.query(sql.toString(), rs -> {
			String serverId = rs.getString("server_id");
			String valveName = rs.getString("valve_name");
			long asn = rs.getLong("asn");
			String entityName = rs.getString("entity_name");
			int subnets = rs.getInt("subnets");
			long totalReq = rs.getLong("total_req");
			long blockedReq = rs.getLong("blocked_req");

			double blockPct = totalReq > 0 ? (double) blockedReq / totalReq * 100.0 : 100.0;
			blockPct = Math.round(blockPct * 10.0) / 10.0;

			ValveConfigInfo valveInfo = resolveValveConfig(serverId, valveName);

			String explanation = String.format(
					"AntiDoSValve successfully blocked %d requests (%.1f%%) originating from %d distinct subnets in %s (ASN %d) on valve '%s'. " +
					"The Valve is actively mitigating this cloud scraping/scanning wave.",
					blockedReq, blockPct, subnets, entityName, asn, valveName);

			String recommendation = String.format(
					"The Anti-DoS Valve is working as intended. However, processing tens of thousands of malicious requests in Tomcat threads consumes CPU and socket resources. " +
					"Consider offloading ASN %d or its primary CIDR blocks to an upstream firewall (iptables, nftables, AWS WAF, or Cloudflare edge rule) during sustained attacks.",
					asn);

			String iptablesRule = asn > 0 ? "# Block ASN " + asn + " (" + entityName + ") at edge or via iptables" : "";

			String id = "dc-" + sanitizeId(serverId + "-" + valveName + "-asn" + asn);
			String title = String.format("High-Volume Cloud Scraping from %s (ASN %d, %d subnets)", entityName, asn, subnets);

			findings.add(new AdvisorFinding(
					id,
					AdvisorCategory.DATACENTER_OFFLOAD,
					AdvisorSeverity.INFO,
					title,
					serverId,
					valveName,
					"ASN " + asn + " (" + subnets + " subnets)",
					entityName,
					ClientType.DATACENTER,
					totalReq,
					blockedReq,
					blockPct,
					0,
					valveInfo.allowedRequestsPerSlot,
					valveInfo.slotLength,
					valveInfo.alwaysAllowedIps,
					explanation,
					recommendation,
					null,
					iptablesRule
			));
		}, params.toArray());
	}

	private void evaluateStealthCarpetAttacks(
			Timestamp cutoff,
			Timestamp anchor,
			List<String> servers,
			List<String> valves,
			List<AdvisorFinding> findings) {

		StringBuilder sql = new StringBuilder("""
				SELECT 
				    r.server_id,
				    r.valve_name,
				    COALESCE(r.asn, 0) AS asn,
				    COALESCE(r.as_org, 'Unknown ASN') AS entity_name,
				    COALESCE(r.country_code, 'XX') AS country_code,
				    COUNT(DISTINCT r.subnet_group) AS subnets,
				    SUM(r.distinct_clients) AS estimated_bots,
				    SUM(r.total_requests) AS total_req,
				    SUM(r.blocked_requests) AS blocked_req,
				    SUM(r.authenticated_requests) AS auth_req,
				    SUM(r.returning_requests) AS ret_req,
				    SUM(r.returning_tracked_requests) AS ret_tracked
				FROM client_subnet_rollups r
				WHERE r.client_type NOT IN ('SEARCH_ENGINE', 'PRIVATE_NETWORK', 'INTERNAL_NETWORK')
				  AND r.asn IS NOT NULL AND r.asn > 0
				  AND r.bucket_start >= ? AND r.bucket_start < ?
				""");

		List<Object> params = new ArrayList<>();
		params.add(cutoff);
		params.add(anchor);
		appendFilterClauses(sql, params, servers, valves);
		sql.append(" GROUP BY ").append(buildServerValveGroupBy("r.asn, r.as_org, r.country_code"))
				.append(" HAVING SUM(r.total_requests) >= 5000 ")
				.append("    AND COUNT(DISTINCT r.subnet_group) >= 3 ")
				.append("    AND (SUM(r.blocked_requests) * 100.0 / SUM(r.total_requests)) < 2.0 ")
				.append("    AND (SUM(r.authenticated_requests) * 100.0 / SUM(r.total_requests)) < 1.0 ")
				.append(" ORDER BY total_req DESC LIMIT 10");

		jdbcTemplate.query(sql.toString(), rs -> {
			String serverId = rs.getString("server_id");
			String valveName = rs.getString("valve_name");
			long asn = rs.getLong("asn");
			String entityName = rs.getString("entity_name");
			String country = rs.getString("country_code");
			int subnets = rs.getInt("subnets");
			long totalReq = rs.getLong("total_req");
			long blockedReq = rs.getLong("blocked_req");
			long retReq = rs.getLong("ret_req");
			long retTracked = rs.getLong("ret_tracked");

			double retPct = retTracked > 0 ? (double) retReq / retTracked * 100.0 : 0.0;
			if (retPct >= 20.0) {
				return; // Skip if legitimate returning traffic
			}

			double blockPct = totalReq > 0 ? (double) blockedReq / totalReq * 100.0 : 0.0;
			blockPct = Math.round(blockPct * 10.0) / 10.0;

			ValveConfigInfo valveInfo = resolveValveConfig(serverId, valveName);
			AdvisorSeverity severity = (totalReq >= 50000) ? AdvisorSeverity.CRITICAL : AdvisorSeverity.WARNING;

			boolean isAnonOnly = "UNAUTHENTICATED_ONLY".equalsIgnoreCase(valveInfo.relevantAuthScope());
			String authText = isAnonOnly
					? "Traffic had 0% authenticated sessions (expected: valve scope is UNAUTHENTICATED_ONLY; authenticated sessions bypass this valve)"
					: "Traffic had virtually 0% authenticated sessions";

			String explanation = String.format(
					"Autonomous System %s (ASN %d, %s) generated %s requests across %d distinct /24 subnets on valve '%s' on node '%s', " +
					"yet only %d requests (%.1f%%) were blocked. " +
					"%s and %.1f%% returning visitors. " +
					"The source is horizontally distributing traffic across multiple IP blocks to evade individual rate-limit thresholds.",
					entityName, asn, country, String.format("%,d", totalReq), subnets, valveName, serverId, blockedReq, blockPct, authText, retPct);

			String recommendation = String.format(
					"This horizontal carpet attack evades local single-client rate limits. Recommended actions:\n" +
					"1) Block or challenge ASN %d (%s) or its primary CIDR blocks upstream at your edge firewall (iptables, AWS WAF, Cloudflare WAF).\n" +
					"2) If this valve uses IP-level tracking (/32), configure a subnet-level valve (ipv4SubnetMask=\"24\") or tighten 'allowedRequestsPerSlot'.\n" +
					"3) Set 'activeSampleThreshold=\"50\"' on valve '%s' to automatically capture forensic URI and User-Agent samples of active unblocked subnets.",
					asn, entityName, valveName);

			String iptablesRule = asn > 0 ? String.format("# Drop ASN %d (%s) at edge or firewall:\n# iptables -I INPUT -m set --match-set asn_%d src -j DROP\n# Distinct /24 subnets observed: %d", asn, entityName, asn, subnets) : "";
			String id = "carpet-" + sanitizeId(serverId + "-" + valveName + "-asn" + asn);
			String title = String.format("Unblocked Stealth Carpet Attack from %s (ASN %d, %d subnets)", entityName, asn, subnets);

			findings.add(new AdvisorFinding(
					id,
					AdvisorCategory.STEALTH_CARPET_ATTACK,
					severity,
					title,
					serverId,
					valveName,
					"ASN " + asn + " (" + subnets + " subnets)",
					entityName + " (" + country + ")",
					ClientType.DATACENTER,
					totalReq,
					blockedReq,
					blockPct,
					0,
					valveInfo.allowedRequestsPerSlot,
					valveInfo.slotLength,
					valveInfo.alwaysAllowedIps,
					explanation,
					recommendation,
					null,
					iptablesRule
			));
		}, params.toArray());
	}

	private void evaluateChameleonScrapers(
			Timestamp cutoff,
			Timestamp anchor,
			List<String> servers,
			List<String> valves,
			List<AdvisorFinding> findings) {

		StringBuilder sql = new StringBuilder("""
				SELECT 
				    r.server_id,
				    r.valve_name,
				    r.subnet_group,
				    COALESCE(r.as_org, 'Unknown Org') AS entity_name,
				    COALESCE(r.country_code, 'XX') AS country_code,
				    r.client_type,
				    SUM(r.total_requests) AS total_req,
				    SUM(r.blocked_requests) AS blocked_req,
				    MAX(r.distinct_clients) AS max_clients,
				    MAX(r.distinct_user_agents) AS max_uas,
				    SUM(r.authenticated_requests) AS auth_req,
				    SUM(r.returning_requests) AS ret_req,
				    SUM(r.returning_tracked_requests) AS ret_tracked
				FROM client_subnet_rollups r
				WHERE r.client_type NOT IN ('SEARCH_ENGINE', 'PRIVATE_NETWORK', 'INTERNAL_NETWORK')
				  AND r.distinct_user_agents >= 5
				  AND r.bucket_start >= ? AND r.bucket_start < ?
				""");

		List<Object> params = new ArrayList<>();
		params.add(cutoff);
		params.add(anchor);
		appendFilterClauses(sql, params, servers, valves);
		sql.append(" GROUP BY ").append(buildServerValveGroupBy("r.subnet_group, r.as_org, r.country_code, r.client_type"))
				.append(" HAVING SUM(r.total_requests) >= 300 ")
				.append("    AND (SUM(r.authenticated_requests) * 100.0 / SUM(r.total_requests)) < 5.0 ")
				.append(" ORDER BY max_uas DESC, total_req DESC LIMIT 10");

		jdbcTemplate.query(sql.toString(), rs -> {
			String serverId = rs.getString("server_id");
			String valveName = rs.getString("valve_name");
			String subnetGroup = rs.getString("subnet_group");
			String entityName = rs.getString("entity_name");
			String country = rs.getString("country_code");
			ClientType clientType = ClientType.valueOf(rs.getString("client_type"));
			long totalReq = rs.getLong("total_req");
			long blockedReq = rs.getLong("blocked_req");
			int maxClients = rs.getInt("max_clients");
			int maxUas = rs.getInt("max_uas");
			long retReq = rs.getLong("ret_req");
			long retTracked = rs.getLong("ret_tracked");

			double retPct = retTracked > 0 ? (double) retReq / retTracked * 100.0 : 0.0;
			if (retPct >= 20.0) {
				return; // Legitimate returning user / NAT pool
			}
			double uaRatio = maxClients > 0 ? (double) maxUas / maxClients : maxUas;
			if (uaRatio < 2.0 && maxUas < 8) {
				return; // Normal 1:1 client-to-UA ratio
			}

			double blockPct = totalReq > 0 ? (double) blockedReq / totalReq * 100.0 : 0.0;
			blockPct = Math.round(blockPct * 10.0) / 10.0;

			ValveConfigInfo valveInfo = resolveValveConfig(serverId, valveName);

			String explanation = String.format(
					"Subnet %s (%s, %s) generated %s requests on valve '%s' on node '%s' using at least %d distinct User-Agent signatures across %d client IP(s), " +
					"with 0%% authenticated sessions and %.1f%% returning visitors. " +
					"Unlike legitimate corporate NAT gateways, rotating User-Agent strings without session continuity strongly indicates an automated crawler or vulnerability scanner masking its identity.",
					subnetGroup, entityName, country, String.format("%,d", totalReq), valveName, serverId, maxUas, maxClients, retPct);

			String recommendation = String.format(
					"Do NOT whitelist this subnet. Recommended actions:\n" +
					"1) Inspect captured sample URIs and User-Agents in Client Events for subnet '%s' to identify targeted endpoints.\n" +
					"2) If requests target login or sensitive forms, enforce CAPTCHA or WAF managed bot challenge.\n" +
					"3) Consider temporarily blocking subnet '%s' via 'alwaysForbiddenIPs=\"%s\"' on valve '%s'.",
					subnetGroup, subnetGroup, cidrToRegex(subnetGroup), valveName);

			String id = "cham-" + sanitizeId(serverId + "-" + valveName + "-" + subnetGroup);
			String title = String.format("User-Agent Rotating Scraper / Chameleon in %s (%s)", subnetGroup, entityName);

			findings.add(new AdvisorFinding(
					id,
					AdvisorCategory.CHAMELEON_BOT,
					AdvisorSeverity.WARNING,
					title,
					serverId,
					valveName,
					subnetGroup,
					entityName + " (" + country + ")",
					clientType,
					totalReq,
					blockedReq,
					blockPct,
					0,
					valveInfo.allowedRequestsPerSlot,
					valveInfo.slotLength,
					valveInfo.alwaysAllowedIps,
					explanation,
					recommendation,
					null,
					null
			));
		}, params.toArray());
	}

	private void evaluateMissingActiveSampling(
			List<String> servers,
			List<String> valves,
			List<AdvisorFinding> findings) {

		if (monitoredValveRepository == null) {
			return;
		}

		List<MonitoredValve> allValves = monitoredValveRepository.findAll();
		for (MonitoredValve v : allValves) {
			if (!v.isActive()) {
				continue;
			}
			if (servers != null && !servers.isEmpty() && !servers.contains(v.serverId())) {
				continue;
			}
			if (valves != null && !valves.isEmpty() && !valves.contains(v.valveName())) {
				continue;
			}
			if ("OFF".equalsIgnoreCase(v.collectorIntegration())) {
				continue;
			}

			// Subnet-aggregated valves lacking active forensic sampling
			if (!v.isGlobalCounterScope() && v.ipv4SubnetMask() <= 24 && v.activeSampleThreshold() <= 0) {
				String id = "samp-" + sanitizeId(v.serverId() + "-" + v.valveName());
				String title = String.format("Forensic Active Sampling Inactive on '%s' (%s)", v.valveName(), v.serverId());
				String explanation = String.format(
						"Valve '%s' on node '%s' operates with subnet aggregation (/%d) but 'activeSampleThreshold' is set to 0. " +
						"When distributed or horizontal scraping attacks stay below the blocking limit (%s req / %ss), no request URI, HTTP method, or User-Agent forensic samples are captured for incident response.",
						v.valveName(), v.serverId(), v.ipv4SubnetMask(), formatLimit(v.allowedRequestsPerSlot()), formatSlotLength(v.slotLength()));

				String recommendation = String.format(
						"Configure 'activeSampleThreshold=\"50\"' on valve '%s' in server.xml. " +
						"The Valve will then record a single forensic sample (URI, method, User-Agent) when an active subnet hits 50 requests per slot, providing immediate visibility into targeted endpoints during stealth incidents.",
						v.valveName());

				String suggestedXml = String.format("""
						<!-- Enable active forensic sampling on Valve '%s' in server.xml: -->
						<Valve className="org.henbru.antidos.AntiDoSValve"
						       monitorName="%s"
						       activeSampleThreshold="50" />""",
						v.valveName(), v.valveName());

				findings.add(new AdvisorFinding(
						id,
						AdvisorCategory.SAMPLING_TUNING,
						AdvisorSeverity.INFO,
						title,
						v.serverId(),
						v.valveName(),
						"Subnet Mask /" + v.ipv4SubnetMask(),
						"Valve Configuration",
						ClientType.UNKNOWN,
						0,
						0,
						0.0,
						0,
						v.allowedRequestsPerSlot(),
						v.slotLength(),
						v.alwaysAllowedIPs(),
						explanation,
						recommendation,
						suggestedXml,
						null
				));
			}

			// Undersized ring buffers (< 3 slots) risk overwriting finalized slots before Collector can poll slot=previous
			if (v.numberOfSlots() > 0 && v.numberOfSlots() < 3) {
				String id = "slots-" + sanitizeId(v.serverId() + "-" + v.valveName());
				String title = String.format("Undersized Slot Ring Buffer (numberOfSlots=%d) on '%s' (%s)",
						v.numberOfSlots(), v.valveName(), v.serverId());
				String explanation = String.format(
						"Valve '%s' on node '%s' is configured with numberOfSlots=\"%d\" (slotLength=%ds). " +
						"With fewer than 3 slots in the in-memory ring buffer, finalized slots are immediately overwritten as soon as new requests arrive in the next interval—often before the Collector poller can fetch slot=previous. " +
						"This leads to missing slot snapshots and under-reported blocked requests and deterrence hit counts.",
						v.valveName(), v.serverId(), v.numberOfSlots(), v.slotLength());

				String recommendation = String.format(
						"Increase 'numberOfSlots' to at least 10 on valve '%s' in server.xml so finalized slots stay buffered in memory across polling and catch-up cycles.",
						v.valveName());

				String suggestedXml = String.format("""
						<!-- Increase slot ring buffer depth on Valve '%s' in server.xml: -->
						<Valve className="org.henbru.antidos.AntiDoSValve"
						       monitorName="%s"
						       numberOfSlots="10" />""",
						v.valveName(), v.valveName());

				findings.add(new AdvisorFinding(
						id,
						AdvisorCategory.SLOT_BUFFER_TUNING,
						AdvisorSeverity.WARNING,
						title,
						v.serverId(),
						v.valveName(),
						"numberOfSlots=" + v.numberOfSlots() + " (" + v.slotLength() + "s)",
						"Valve Configuration",
						ClientType.UNKNOWN,
						0,
						0,
						0.0,
						0,
						v.allowedRequestsPerSlot(),
						v.slotLength(),
						v.alwaysAllowedIPs(),
						explanation,
						recommendation,
						suggestedXml,
						null
				));
			}
		}
	}

	private static final class ResourcePressureAcc {
		int strainedBuckets;
		double peakAvgCpu;
		double peakMaxCpu;
		double peakThreadPct;
		int peakBusyThreads;
		int maxThreads;
		double peakGcPct;
		Instant peakBucketStart;
		double bestScore = -1.0;
	}

	private void evaluateUnmitigatedResourcePressure(
			Timestamp cutoffTs,
			Timestamp anchorTs,
			List<String> servers,
			List<AdvisorFinding> findings
	) {
		try {
			StringBuilder sql = new StringBuilder("""
					SELECT
					    server_id,
					    bucket_start,
					    cpu_samples,
					    sum_process_cpu_pct,
					    max_process_cpu_pct,
					    max_busy_threads,
					    last_max_threads,
					    gc_time_delta_ms,
					    gc_elapsed_ms
					FROM server_resource_rollups
					WHERE bucket_start >= ? AND bucket_start < ?
					""");
			List<Object> params = new ArrayList<>();
			params.add(cutoffTs);
			params.add(anchorTs);
			if (servers != null && !servers.isEmpty()) {
				sql.append(" AND server_id IN (");
				for (int i = 0; i < servers.size(); i++) {
					if (i > 0) sql.append(", ");
					sql.append("?");
					params.add(servers.get(i));
				}
				sql.append(")");
			}
			sql.append(" ORDER BY bucket_start ASC");

			Map<String, ResourcePressureAcc> accByServer = new LinkedHashMap<>();
			jdbcTemplate.query(sql.toString(), rs -> {
				String serverId = rs.getString("server_id");
				if (serverId == null) {
					return;
				}
				ResourcePressureAcc acc = accByServer.computeIfAbsent(serverId, k -> new ResourcePressureAcc());
				int cpuSamples = rs.getInt("cpu_samples");
				double sumCpu = rs.getDouble("sum_process_cpu_pct");
				double avgCpu = cpuSamples > 0 ? (sumCpu / cpuSamples) : 0.0;
				double maxCpu = rs.getObject("max_process_cpu_pct") != null ? rs.getDouble("max_process_cpu_pct") : 0.0;
				int busyThreads = rs.getInt("max_busy_threads");
				int maxThreads = rs.getInt("last_max_threads");
				double threadPct = maxThreads > 0 ? (busyThreads * 100.0 / maxThreads) : 0.0;
				long gcDelta = rs.getLong("gc_time_delta_ms");
				long gcElapsed = rs.getLong("gc_elapsed_ms");
				double gcPct = gcElapsed > 0 ? (gcDelta * 100.0 / gcElapsed) : 0.0;

				if (avgCpu >= 70.0 || threadPct >= 80.0 || gcPct >= 10.0) {
					acc.strainedBuckets++;
				}
				acc.peakAvgCpu = Math.max(acc.peakAvgCpu, avgCpu);
				acc.peakMaxCpu = Math.max(acc.peakMaxCpu, maxCpu);
				acc.peakThreadPct = Math.max(acc.peakThreadPct, threadPct);
				acc.peakBusyThreads = Math.max(acc.peakBusyThreads, busyThreads);
				acc.maxThreads = Math.max(acc.maxThreads, maxThreads);
				acc.peakGcPct = Math.max(acc.peakGcPct, gcPct);

				double score = threadPct * 2.0 + gcPct * 3.0 + avgCpu;
				if (acc.peakBucketStart == null || score > acc.bestScore) {
					acc.bestScore = score;
					Timestamp bTs = rs.getTimestamp("bucket_start");
					if (bTs != null) {
						acc.peakBucketStart = bTs.toInstant();
					}
				}
			}, params.toArray());

			Set<String> pureMitigationKeys = loadPureMitigationValveKeys(servers);

			for (Map.Entry<String, ResourcePressureAcc> entry : accByServer.entrySet()) {
				String serverId = entry.getKey();
				ResourcePressureAcc acc = entry.getValue();
				if (acc.strainedBuckets < 2) {
					continue;
				}

				long[] trafficTotals = resolveServerTrafficTotals(serverId, cutoffTs, anchorTs, pureMitigationKeys);
				long totalReqs = trafficTotals[0];
				long blockedReqs = trafficTotals[1];

				double blockRatioPct = totalReqs > 0
						? Math.round((Math.min(blockedReqs, totalReqs) * 1000.0) / totalReqs) / 10.0
						: 0.0;
				boolean severeSaturation = acc.peakThreadPct >= 85.0 || acc.peakGcPct >= 20.0 || acc.peakAvgCpu >= 85.0;
				if (blockRatioPct >= 5.0 && !severeSaturation) {
					continue;
				}

				AdvisorSeverity severity = (acc.peakThreadPct >= 95.0 || acc.peakGcPct >= 20.0 || acc.peakAvgCpu >= 85.0)
						? AdvisorSeverity.CRITICAL : AdvisorSeverity.WARNING;

				String peakAt = acc.peakBucketStart != null ? acc.peakBucketStart.toString() : "N/A";
				String id = "resource-pressure-" + sanitizeId(serverId);
				String title;
				String explanation;
				if (blockRatioPct < 5.0) {
					title = String.format(Locale.US,
							"Unmitigated Resource Pressure on '%s' (%d strained buckets, peak at %s, %.1f%% blocked)",
							serverId, acc.strainedBuckets, peakAt, blockRatioPct);
					explanation = String.format(Locale.US,
							"Node '%s' experienced %d time buckets of high JVM/Tomcat pressure peaking at %s " +
							"(Peak Sustained CPU: %.1f%% [1s max: %.1f%%], Peak Busy Threads: %d/%d [%.1f%%], Peak GC Overhead: %.1f%%) " +
							"while only %.1f%% of requests were rate-limit blocked (%d of %d requests). " +
							"This pattern typically indicates expensive application endpoints (such as search or catalog queries) or low-frequency distributed scraping operating below current Valve thresholds.",
							serverId, acc.strainedBuckets, peakAt, acc.peakAvgCpu, acc.peakMaxCpu,
							acc.peakBusyThreads, acc.maxThreads, acc.peakThreadPct, acc.peakGcPct,
							blockRatioPct, blockedReqs, totalReqs);
				} else {
					title = String.format(Locale.US,
							"Severe Resource Saturation on '%s' Despite Active Blocking (%d strained buckets, peak at %s, %.1f%% blocked)",
							serverId, acc.strainedBuckets, peakAt, blockRatioPct);
					explanation = String.format(Locale.US,
							"Node '%s' experienced %d time buckets of severe JVM/Tomcat saturation peaking at %s " +
							"(Peak Sustained CPU: %.1f%% [1s max: %.1f%%], Peak Busy Threads: %d/%d [%.1f%%], Peak GC Overhead: %.1f%%) " +
							"while %.1f%% of requests were rate-limit blocked (%d of %d requests). " +
							"Unblocked requests reaching the application caused connector thread-pool exhaustion or GC stalls.",
							serverId, acc.strainedBuckets, peakAt, acc.peakAvgCpu, acc.peakMaxCpu,
							acc.peakBusyThreads, acc.maxThreads, acc.peakThreadPct, acc.peakGcPct,
							blockRatioPct, blockedReqs, totalReqs);
				}

				String recommendation = String.format(
						"Inspect top target endpoints for '%s' in the Endpoints tab (/analytics?tab=endpoints&servers=%s) and consider adding a tighter path-specific Valve (e.g. targeting /api/v1/search or /catalog/details) or enabling activeSampleThreshold to capture sub-limit scrapers.",
						serverId, serverId);

				findings.add(new AdvisorFinding(
						id,
						AdvisorCategory.RESOURCE_PRESSURE,
						severity,
						title,
						serverId,
						"Host / JVM",
						String.format(Locale.US, "Peak %s | CPU %.0f%% | Threads %.0f%% | GC %.1f%%",
								peakAt, acc.peakAvgCpu, acc.peakThreadPct, acc.peakGcPct),
						"Host Resource Telemetry",
						ClientType.UNKNOWN,
						totalReqs,
						blockedReqs,
						blockRatioPct,
						acc.strainedBuckets,
						null,
						null,
						null,
						explanation,
						recommendation,
						null,
						null
				));
			}
		} catch (Exception e) {
			log.debug("Skipping unmitigated resource pressure check: {}", e.getMessage());
		}
	}

	private long[] resolveServerTrafficTotals(
			String serverId,
			Timestamp cutoffTs,
			Timestamp anchorTs,
			Set<String> pureMitigationKeys
	) {
		long slotTotalReqs = 0L;
		long slotBlockedCounters = 0L;
		Timestamp earliestSlotTs = null;
		boolean hasSlotRows = false;

		try {
			Map<String, Long> slotReqsByValve = new LinkedHashMap<>();
			List<Timestamp> minSlotHold = new ArrayList<>(1);
			jdbcTemplate.query(
					"SELECT valve_name, COALESCE(SUM(total_requests), 0) AS tot_reqs, "
							+ "COALESCE(SUM(blocked_counters), 0) AS blk_cnt, MIN(start_time) AS min_ts "
							+ "FROM slot_snapshots WHERE server_id = ? AND start_time >= ? AND start_time < ? "
							+ "GROUP BY valve_name",
					rs -> {
						String valveName = rs.getString("valve_name");
						slotReqsByValve.merge(valveName != null ? valveName : "", rs.getLong("tot_reqs"), Long::sum);
						Timestamp mTs = rs.getTimestamp("min_ts");
						if (mTs != null && (minSlotHold.isEmpty() || mTs.before(minSlotHold.getFirst()))) {
							minSlotHold.clear();
							minSlotHold.add(mTs);
						}
					}, serverId, cutoffTs, anchorTs);

			if (!slotReqsByValve.isEmpty()) {
				hasSlotRows = true;
				slotTotalReqs = deduplicateServerValves(serverId, slotReqsByValve, pureMitigationKeys);
				earliestSlotTs = minSlotHold.isEmpty() ? null : minSlotHold.getFirst();
				Long blkObj = jdbcTemplate.queryForObject(
						"SELECT COALESCE(SUM(blocked_counters), 0) FROM slot_snapshots WHERE server_id = ? AND start_time >= ? AND start_time < ?",
						Long.class, serverId, cutoffTs, anchorTs);
				slotBlockedCounters = blkObj != null ? blkObj : 0L;
			}
		} catch (Exception ignored) {
		}

		long eventBlockedReqs = 0L;
		try {
			Long blockedEvObj = jdbcTemplate.queryForObject(
					"SELECT COALESCE(SUM(request_count), 0) FROM client_events WHERE server_id = ? AND status = 'BLOCKED' AND slot_time >= ? AND slot_time < ?",
					Long.class, serverId, cutoffTs, anchorTs);
			eventBlockedReqs = blockedEvObj != null ? blockedEvObj : 0L;
		} catch (Exception ignored) {
		}

		long totalReqs = slotTotalReqs;
		long blockedReqs = Math.max(eventBlockedReqs, slotBlockedCounters);

		boolean needsRollupFallback = !hasSlotRows
				|| earliestSlotTs == null
				|| cutoffTs.toInstant().isBefore(earliestSlotTs.toInstant().minus(1, ChronoUnit.HOURS));
		if (needsRollupFallback) {
			try {
				Map<String, Long> rollupReqsByValve = new LinkedHashMap<>();
				long[] rollupBlkHold = {0L};
				jdbcTemplate.query(
						"SELECT valve_name, COALESCE(SUM(total_requests), 0) AS tot_reqs, "
								+ "COALESCE(SUM(blocked_requests), 0) AS blk_reqs "
								+ "FROM client_subnet_rollups WHERE server_id = ? AND bucket_start >= ? AND bucket_start < ? "
								+ "GROUP BY valve_name",
						rs -> {
							String valveName = rs.getString("valve_name");
							rollupReqsByValve.merge(valveName != null ? valveName : "", rs.getLong("tot_reqs"), Long::sum);
							rollupBlkHold[0] += rs.getLong("blk_reqs");
						}, serverId, cutoffTs, anchorTs);
				if (!rollupReqsByValve.isEmpty()) {
					long rollupTotalReqs = deduplicateServerValves(serverId, rollupReqsByValve, pureMitigationKeys);
					totalReqs = Math.max(totalReqs, rollupTotalReqs);
					blockedReqs = Math.max(blockedReqs, rollupBlkHold[0]);
				}
			} catch (Exception ignored) {
			}
		}

		return new long[] {totalReqs, blockedReqs};
	}

	private Set<String> loadPureMitigationValveKeys(List<String> servers) {
		Set<String> keys = new HashSet<>();
		if (monitoredValveRepository != null) {
			try {
				for (MonitoredValve v : monitoredValveRepository.findAll()) {
					if (servers != null && !servers.isEmpty() && !servers.contains(v.serverId())) {
						continue;
					}
					if (v.dynamicMitigationEnabled()
							&& (v.relevantPaths() == null || v.relevantPaths().trim().isEmpty())) {
						keys.add(v.serverId() + "\u0000" + v.valveName());
					}
				}
				return keys;
			} catch (Exception ignored) {
			}
		}
		try {
			StringBuilder sql = new StringBuilder(
					"SELECT server_id, valve_name FROM monitored_valves "
							+ "WHERE dynamic_mitigation_enabled = TRUE "
							+ "AND (relevant_paths IS NULL OR TRIM(relevant_paths) = '') ");
			List<Object> params = new ArrayList<>();
			if (servers != null && !servers.isEmpty()) {
				sql.append(" AND server_id IN (");
				for (int i = 0; i < servers.size(); i++) {
					if (i > 0) sql.append(", ");
					sql.append("?");
					params.add(servers.get(i));
				}
				sql.append(")");
			}
			jdbcTemplate.query(sql.toString(), rs -> {
				String s = rs.getString("server_id");
				String v = rs.getString("valve_name");
				if (s != null && v != null) {
					keys.add(s + "\u0000" + v);
				}
			}, params.toArray());
		} catch (Exception ignored) {
		}
		return keys;
	}

	private static long deduplicateServerValves(
			String serverId,
			Map<String, Long> reqsByValve,
			Set<String> pureMitigationKeys
	) {
		long maxRegular = 0L;
		long sumPureMitigation = 0L;
		for (Map.Entry<String, Long> e : reqsByValve.entrySet()) {
			long reqs = e.getValue();
			if (pureMitigationKeys.contains(serverId + "\u0000" + e.getKey())) {
				sumPureMitigation += reqs;
			} else {
				maxRegular = Math.max(maxRegular, reqs);
			}
		}
		return maxRegular + sumPureMitigation;
	}

	private void appendFilterClauses(StringBuilder sql, List<Object> params, List<String> servers, List<String> valves) {
		if (servers != null && !servers.isEmpty()) {
			sql.append(" AND r.server_id IN (");
			for (int i = 0; i < servers.size(); i++) {
				if (i > 0) sql.append(", ");
				sql.append("?");
				params.add(servers.get(i));
			}
			sql.append(")");
		}
		if (valves != null && !valves.isEmpty()) {
			sql.append(" AND r.valve_name IN (");
			for (int i = 0; i < valves.size(); i++) {
				if (i > 0) sql.append(", ");
				sql.append("?");
				params.add(valves.get(i));
			}
			sql.append(")");
		}
	}

	public static String cidrToRegex(String cidr) {
		if (cidr == null || cidr.isBlank()) {
			return "";
		}
		cidr = cidr.trim();
		if (!cidr.contains("/")) {
			return cidr.replace(".", "\\.");
		}
		String[] parts = cidr.split("/");
		String ip = parts[0];
		int prefix;
		try {
			prefix = Integer.parseInt(parts[1]);
		} catch (NumberFormatException e) {
			prefix = 24;
		}

		if (ip.contains(".")) {
			String[] octets = ip.split("\\.");
			if (prefix <= 8 && octets.length >= 1) {
				return octets[0] + "\\..*";
			} else if (prefix <= 16 && octets.length >= 2) {
				return octets[0] + "\\." + octets[1] + "\\..*";
			} else if (prefix <= 24 && octets.length >= 3) {
				return octets[0] + "\\." + octets[1] + "\\." + octets[2] + "\\..*";
			} else if (octets.length >= 4) {
				return octets[0] + "\\." + octets[1] + "\\." + octets[2] + "\\." + octets[3];
			}
		} else if (ip.contains(":")) {
			int colonCount = prefix / 16;
			String[] hextets = ip.split(":");
			StringBuilder sb = new StringBuilder();
			for (int i = 0; i < Math.min(colonCount, hextets.length); i++) {
				if (!hextets[i].isEmpty()) {
					if (sb.length() > 0) sb.append(":");
					sb.append(hextets[i]);
				}
			}
			return sb.length() > 0 ? sb.append(":.*").toString() : ip + ".*";
		}
		return Pattern.quote(ip) + ".*";
	}

	public static String mergeWithExistingRegex(String existing, String newSubnetRegex) {
		if (existing == null || existing.isBlank()) {
			return newSubnetRegex;
		}
		existing = existing.trim();
		if (existing.contains(newSubnetRegex)) {
			return existing;
		}
		return existing + "|" + newSubnetRegex;
	}

	private String buildConsolidatedRegex(Set<String> subnets) {
		if (subnets == null || subnets.isEmpty()) {
			return "";
		}
		List<String> regexes = new ArrayList<>();
		for (String s : subnets) {
			String r = cidrToRegex(s);
			if (!r.isBlank() && !regexes.contains(r)) {
				regexes.add(r);
			}
		}
		return String.join("|", regexes);
	}

	private String buildConsolidatedServerXmlSnippet(String consolidatedRegex) {
		if (consolidatedRegex == null || consolidatedRegex.isBlank()) {
			return "<!-- No unwhitelisted internal subnets or blocked search engines detected. -->";
		}
		return String.format("""
				<!-- Consolidated AntiDoSValve alwaysAllowedIPs configuration: -->
				<Valve className="org.henbru.antidos.AntiDoSValve"
				       monitorName="PRIMARY-LIMITER"
				       alwaysAllowedIPs="%s" />""",
				consolidatedRegex);
	}

	private ValveConfigInfo resolveValveConfig(String serverId, String valveName) {
		if (monitoredValveRepository != null) {
			try {
				Optional<MonitoredValve> opt = monitoredValveRepository.findByServerIdAndValveName(serverId, valveName);
				if (opt.isPresent()) {
					MonitoredValve v = opt.get();
					return new ValveConfigInfo(
							v.allowedRequestsPerSlot() >= 0 ? v.allowedRequestsPerSlot() : null,
							v.slotLength() > 0 ? v.slotLength() : null,
							v.alwaysAllowedIPs(),
							v.relevantAuthScope()
					);
				}
			} catch (Exception e) {
				log.debug("Could not resolve valve config for {}/{}: {}", serverId, valveName, e.getMessage());
			}
		}
		return new ValveConfigInfo(null, null, null, "ALL");
	}

	private static String sanitizeId(String s) {
		return s.replaceAll("[^a-zA-Z0-9_-]", "-").toLowerCase();
	}

	private static String formatLimit(Integer limit) {
		return limit != null ? String.valueOf(limit) : "N/A";
	}

	private static String formatSlotLength(Integer slotLength) {
		return slotLength != null ? String.valueOf(slotLength) : "N/A";
	}

	private record ValveConfigInfo(Integer allowedRequestsPerSlot, Integer slotLength, String alwaysAllowedIps, String relevantAuthScope) {}
}
