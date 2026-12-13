package org.henbru.antidos.collector.storage;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

import org.henbru.antidos.collector.model.MitigationAuditEntry;
import org.henbru.antidos.collector.model.MitigationRule;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

/**
 * JDBC repository for persistent dynamic CIDR mitigation rules and audit history.
 */
@Repository
public class MitigationRuleRepository {

	private final JdbcTemplate jdbcTemplate;

	public MitigationRuleRepository(JdbcTemplate jdbcTemplate) {
		this.jdbcTemplate = jdbcTemplate;
	}

	public static final RowMapper<MitigationRule> RULE_MAPPER = (rs, rowNum) -> new MitigationRule(
			rs.getLong("id"),
			rs.getString("cidr"),
			rs.getInt("ip_version"),
			rs.getInt("prefix_length"),
			rs.getString("target_scope"),
			rs.getString("status"),
			rs.getString("source"),
			rs.getString("batch_id"),
			rs.getString("reason"),
			rs.getObject("asn") != null ? rs.getLong("asn") : null,
			rs.getString("asn_organization"),
			toInstant(rs.getTimestamp("created_at")),
			toInstant(rs.getTimestamp("updated_at")),
			toInstant(rs.getTimestamp("expires_at")),
			toInstant(rs.getTimestamp("revoked_at")),
			rs.getString("revoked_reason"),
			rs.getLong("total_blocked_hits"),
			rs.getInt("peak_distinct_ips"),
			toInstant(rs.getTimestamp("last_hit_at")),
			rs.getString("deterrence_state") != null ? rs.getString("deterrence_state") : MitigationRule.DETERRENCE_OBSERVING
	);

	public static final RowMapper<MitigationAuditEntry> AUDIT_MAPPER = (rs, rowNum) -> new MitigationAuditEntry(
			rs.getLong("id"),
			rs.getObject("rule_id") != null ? rs.getLong("rule_id") : null,
			rs.getString("cidr"),
			rs.getString("batch_id"),
			rs.getString("action"),
			rs.getString("actor"),
			rs.getObject("ttl_seconds") != null ? rs.getInt("ttl_seconds") : null,
			rs.getString("details"),
			toInstant(rs.getTimestamp("created_at")),
			getTargetTypeSafe(rs)
	);

	private static String getTargetTypeSafe(java.sql.ResultSet rs) {
		try {
			String tt = rs.getString("target_type");
			return tt != null && !tt.isBlank() ? tt.trim().toUpperCase() : MitigationAuditEntry.TARGET_CIDR;
		} catch (java.sql.SQLException ignored) {
			return MitigationAuditEntry.TARGET_CIDR;
		}
	}

	private static Instant toInstant(Timestamp ts) {
		return ts != null ? ts.toInstant() : null;
	}

	public MitigationRule upsertRule(MitigationRule r) {
		String sql = """
				INSERT INTO mitigation_rules (
				    cidr, ip_version, prefix_length, target_scope, status, source, batch_id,
				    reason, asn, asn_organization, created_at, updated_at, expires_at,
				    revoked_at, revoked_reason, total_blocked_hits, peak_distinct_ips, last_hit_at, deterrence_state
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (cidr, target_scope) DO UPDATE SET
				    status = EXCLUDED.status,
				    source = EXCLUDED.source,
				    batch_id = COALESCE(EXCLUDED.batch_id, mitigation_rules.batch_id),
				    reason = EXCLUDED.reason,
				    asn = COALESCE(EXCLUDED.asn, mitigation_rules.asn),
				    asn_organization = COALESCE(EXCLUDED.asn_organization, mitigation_rules.asn_organization),
				    updated_at = EXCLUDED.updated_at,
				    expires_at = EXCLUDED.expires_at,
				    revoked_at = EXCLUDED.revoked_at,
				    revoked_reason = EXCLUDED.revoked_reason,
				    created_at = EXCLUDED.created_at,
				    total_blocked_hits = EXCLUDED.total_blocked_hits,
				    peak_distinct_ips = EXCLUDED.peak_distinct_ips,
				    last_hit_at = EXCLUDED.last_hit_at,
				    deterrence_state = EXCLUDED.deterrence_state
				""";

		Instant now = r.updatedAt() != null ? r.updatedAt() : Instant.now();
		Instant created = r.createdAt() != null ? r.createdAt() : now;

		StorageRetryUtil.executeWithRetry("MitigationRuleRepository.upsertRule", () -> {
			jdbcTemplate.update(sql,
					r.cidr(),
					r.ipVersion(),
					r.prefixLength(),
					r.targetScope() != null ? r.targetScope() : "ALL",
					r.status() != null ? r.status() : MitigationRule.STATUS_ACTIVE,
					r.source() != null ? r.source() : MitigationRule.SOURCE_MANUAL,
					r.batchId(),
					r.reason(),
					r.asn(),
					r.asnOrganization(),
					Timestamp.from(created),
					Timestamp.from(now),
					Timestamp.from(r.expiresAt()),
					r.revokedAt() != null ? Timestamp.from(r.revokedAt()) : null,
					r.revokedReason(),
					r.totalBlockedHits(),
					r.peakDistinctIps(),
					r.lastHitAt() != null ? Timestamp.from(r.lastHitAt()) : null,
					r.deterrenceState() != null ? r.deterrenceState() : MitigationRule.DETERRENCE_OBSERVING
			);
			return null;
		});

		return findByCidrAndScope(r.cidr(), r.targetScope() != null ? r.targetScope() : "ALL").orElse(r);
	}

	public Optional<MitigationRule> findById(long id) {
		List<MitigationRule> list = jdbcTemplate.query(
				"SELECT * FROM mitigation_rules WHERE id = ?", RULE_MAPPER, id);
		return list.isEmpty() ? Optional.empty() : Optional.of(list.getFirst());
	}

	public Optional<MitigationRule> findByCidrAndScope(String cidr, String targetScope) {
		List<MitigationRule> list = jdbcTemplate.query(
				"SELECT * FROM mitigation_rules WHERE cidr = ? AND target_scope = ?",
				RULE_MAPPER, cidr, targetScope);
		return list.isEmpty() ? Optional.empty() : Optional.of(list.getFirst());
	}

	public List<MitigationRule> findActiveRules(Instant now) {
		return jdbcTemplate.query(
				"SELECT * FROM mitigation_rules WHERE status = 'ACTIVE' AND expires_at > ? ORDER BY expires_at ASC, cidr ASC",
				RULE_MAPPER, Timestamp.from(now));
	}

	public List<MitigationRule> findRecentRules(int limit) {
		return jdbcTemplate.query(
				"SELECT * FROM mitigation_rules ORDER BY updated_at DESC, id DESC LIMIT ?",
				RULE_MAPPER, Math.max(1, limit));
	}

	public List<MitigationRule> findByBatchId(String batchId) {
		return jdbcTemplate.query(
				"SELECT * FROM mitigation_rules WHERE batch_id = ? ORDER BY cidr ASC",
				RULE_MAPPER, batchId);
	}

	public int expireElapsedRules(Instant now) {
		return StorageRetryUtil.executeWithRetry("MitigationRuleRepository.expireElapsedRules", () -> jdbcTemplate.update(
				"UPDATE mitigation_rules SET status = 'EXPIRED', updated_at = ? WHERE status = 'ACTIVE' AND expires_at <= ?",
				Timestamp.from(now), Timestamp.from(now)));
	}

	/**
	 * Finds active autonomous rules that have never blocked a single request since activation and whose
	 * observation phase has elapsed. These are the safest candidates to release early when the auto-rule
	 * capacity is exhausted. Oldest rules are returned first.
	 */
	public List<MitigationRule> findUnusedAutoRules(Instant now, Instant activatedBefore, int limit) {
		return jdbcTemplate.query("""
				SELECT * FROM mitigation_rules
				WHERE status = 'ACTIVE'
				  AND expires_at > ?
				  AND source IN ('AUTO_CARPET', 'AUTO_RULE')
				  AND COALESCE(total_blocked_hits, 0) = 0
				  AND last_hit_at IS NULL
				  AND created_at <= ?
				  AND (deterrence_state IS NULL OR deterrence_state <> 'PERSISTENT')
				ORDER BY created_at ASC, id ASC
				LIMIT ?
				""", RULE_MAPPER, Timestamp.from(now), Timestamp.from(activatedBefore), Math.max(1, limit));
	}

	/**
	 * Revokes the given rules in bulk (chunked to respect SQLite's bound-parameter limit).
	 */
	public int revokeRulesByIds(List<Long> ids, Instant now, String reason) {
		if (ids == null || ids.isEmpty()) {
			return 0;
		}
		int total = 0;
		final int chunkSize = 500;
		for (int start = 0; start < ids.size(); start += chunkSize) {
			List<Long> chunk = ids.subList(start, Math.min(ids.size(), start + chunkSize));
			String placeholders = String.join(",", java.util.Collections.nCopies(chunk.size(), "?"));
			List<Object> params = new java.util.ArrayList<>(chunk.size() + 3);
			params.add(Timestamp.from(now));
			params.add(reason);
			params.add(Timestamp.from(now));
			params.addAll(chunk);
			String sql = "UPDATE mitigation_rules SET status = 'REVOKED', revoked_at = ?, revoked_reason = ?, updated_at = ? "
					+ "WHERE status = 'ACTIVE' AND id IN (" + placeholders + ")";
			total += StorageRetryUtil.executeWithRetry("MitigationRuleRepository.revokeRulesByIds",
					() -> jdbcTemplate.update(sql, params.toArray()));
		}
		return total;
	}

	public int revokeAllActive(Instant now, String reason) {
		String sql = """
				UPDATE mitigation_rules
				SET status = 'REVOKED',
				    revoked_at = ?,
				    revoked_reason = ?,
				    updated_at = ?
				WHERE status = 'ACTIVE' AND expires_at > ?
				""";
		return StorageRetryUtil.executeWithRetry("MitigationRuleRepository.revokeAllActive", () ->
				jdbcTemplate.update(sql,
						Timestamp.from(now),
						reason,
						Timestamp.from(now),
						Timestamp.from(now)
				)
		);
	}

	public void updateDeterrenceTelemetry(long id, long totalBlockedHits, int peakDistinctIps, Instant lastHitAt, String deterrenceState, Instant now) {
		StorageRetryUtil.executeWithRetry("MitigationRuleRepository.updateDeterrenceTelemetry", () -> {
			jdbcTemplate.update(
					"UPDATE mitigation_rules SET total_blocked_hits = ?, peak_distinct_ips = ?, last_hit_at = COALESCE(?, last_hit_at), deterrence_state = ?, updated_at = ? WHERE id = ?",
					totalBlockedHits,
					peakDistinctIps,
					lastHitAt != null ? Timestamp.from(lastHitAt) : null,
					deterrenceState,
					Timestamp.from(now),
					id
			);
			return null;
		});
	}

	public record DeterrenceUpdate(
			long id,
			long totalBlockedHits,
			int peakDistinctIps,
			Instant lastHitAt,
			String deterrenceState
	) {}

	public void batchUpdateDeterrenceTelemetry(List<DeterrenceUpdate> updates, Instant now) {
		if (updates == null || updates.isEmpty()) {
			return;
		}
		String sql = "UPDATE mitigation_rules SET total_blocked_hits = ?, peak_distinct_ips = ?, last_hit_at = COALESCE(?, last_hit_at), deterrence_state = ?, updated_at = ? WHERE id = ?";
		Timestamp nowTs = Timestamp.from(now);
		StorageRetryUtil.executeWithRetry("MitigationRuleRepository.batchUpdateDeterrenceTelemetry", () -> {
			jdbcTemplate.batchUpdate(sql, updates, 500, (ps, u) -> {
				ps.setLong(1, u.totalBlockedHits());
				ps.setInt(2, u.peakDistinctIps());
				ps.setTimestamp(3, u.lastHitAt() != null ? Timestamp.from(u.lastHitAt()) : null);
				ps.setString(4, u.deterrenceState());
				ps.setTimestamp(5, nowTs);
				ps.setLong(6, u.id());
			});
			return null;
		});
	}

	public void insertAuditEntry(MitigationAuditEntry entry) {
		String sql = """
				INSERT INTO mitigation_audit_log (
				    rule_id, cidr, batch_id, action, actor, ttl_seconds, details, created_at, target_type
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
				""";
		Instant created = entry.createdAt() != null ? entry.createdAt() : Instant.now();
		StorageRetryUtil.executeWithRetry("MitigationRuleRepository.insertAuditEntry", () -> {
			jdbcTemplate.update(sql,
					entry.ruleId(),
					entry.cidr(),
					entry.batchId(),
					entry.action(),
					entry.actor() != null ? entry.actor() : "ADMIN",
					entry.ttlSeconds(),
					entry.details(),
					Timestamp.from(created),
					entry.targetTypeOrDefault()
			);
			return null;
		});
	}

	public List<MitigationAuditEntry> findRecentAuditEntries(int limit) {
		return jdbcTemplate.query(
				"SELECT * FROM mitigation_audit_log ORDER BY created_at DESC, id DESC LIMIT ?",
				AUDIT_MAPPER, Math.max(1, limit));
	}

	public long findLatestAlertAuditId() {
		Long max = jdbcTemplate.queryForObject(
				"SELECT COALESCE(MAX(id), 0) FROM mitigation_audit_log WHERE action IN ('AUTO_BLOCK', 'AUTO_EXTEND', 'AUTO_CIRCUIT_BREAKER')",
				Long.class);
		return max != null ? max : 0L;
	}

	public List<MitigationAuditEntry> findAlertEntriesSince(long sinceId, int limit) {
		return jdbcTemplate.query(
				"""
				SELECT * FROM mitigation_audit_log
				WHERE id > ?
				  AND action IN ('AUTO_BLOCK', 'AUTO_EXTEND', 'AUTO_CIRCUIT_BREAKER')
				ORDER BY id ASC
				LIMIT ?
				""",
				AUDIT_MAPPER, sinceId, Math.max(1, limit));
	}

	public List<MitigationRule> findRulesCreatedBetween(Instant start, Instant end) {
		return jdbcTemplate.query("""
				SELECT id, cidr, ip_version, prefix_length, target_scope, status, source, batch_id, reason,
				       asn, asn_organization, created_at, updated_at, expires_at, revoked_at, revoked_reason,
				       total_blocked_hits, peak_distinct_ips, last_hit_at, deterrence_state
				FROM mitigation_rules
				WHERE created_at >= ? AND created_at < ?
				ORDER BY total_blocked_hits DESC, created_at DESC
				""", RULE_MAPPER, Timestamp.from(start), Timestamp.from(end));
	}

	public List<MitigationAuditEntry> findAuditEntriesBetween(Instant start, Instant end) {
		return jdbcTemplate.query("""
				SELECT * FROM mitigation_audit_log
				WHERE created_at >= ? AND created_at < ?
				ORDER BY created_at ASC, id ASC
				""", AUDIT_MAPPER, Timestamp.from(start), Timestamp.from(end));
	}

	public int countRecentBlockActionsByActorPrefix(String actorPrefix, Instant since) {
		Integer auditCount = jdbcTemplate.queryForObject(
				"""
				SELECT COUNT(*) FROM mitigation_audit_log
				WHERE actor LIKE ?
				  AND action IN ('CREATE', 'EXTEND', 'BATCH_CREATE', 'AUTO_BLOCK')
				  AND created_at >= ?
				""",
				Integer.class, actorPrefix + "%", Timestamp.from(since));
		return auditCount != null ? auditCount : 0;
	}

	public int countRecentRulesBySource(String source, Instant since) {
		Integer ruleCount = jdbcTemplate.queryForObject(
				"""
				SELECT COUNT(*) FROM mitigation_rules
				WHERE source = ?
				  AND updated_at >= ?
				""",
				Integer.class, source, Timestamp.from(since));
		return ruleCount != null ? ruleCount : 0;
	}

	public Set<String> findRecentlyExpiredOrRevokedCidrs(Collection<String> cidrs, Instant since) {
		if (cidrs == null || cidrs.isEmpty() || since == null) {
			return Set.of();
		}
		List<String> list = new ArrayList<>(cidrs);
		Set<String> result = new HashSet<>();
		Timestamp sinceTs = Timestamp.from(since);
		for (int from = 0; from < list.size(); from += 400) {
			List<String> chunk = list.subList(from, Math.min(from + 400, list.size()));
			String placeholders = String.join(",", Collections.nCopies(chunk.size(), "?"));
			String sql = "SELECT cidr FROM mitigation_rules WHERE status IN ('EXPIRED', 'REVOKED') AND updated_at >= ? AND cidr IN ("
					+ placeholders + ")";
			Object[] args = new Object[chunk.size() + 1];
			args[0] = sinceTs;
			for (int i = 0; i < chunk.size(); i++) {
				args[i + 1] = chunk.get(i);
			}
			jdbcTemplate.query(sql, rs -> {
				String cidr = rs.getString("cidr");
				if (cidr != null) {
					result.add(cidr.toLowerCase(Locale.ROOT));
				}
			}, args);
		}
		return result;
	}

	public List<MitigationRule> findHistoricalRulesFiltered(String search, String status, int offset, int limit) {
		StringBuilder sql = new StringBuilder("SELECT * FROM mitigation_rules WHERE status IN ('EXPIRED', 'REVOKED')");
		List<Object> params = new java.util.ArrayList<>();

		if (status != null && !status.isBlank() && !"ALL".equalsIgnoreCase(status)) {
			sql.append(" AND status = ?");
			params.add(status.trim().toUpperCase());
		}

		if (search != null && !search.isBlank()) {
			String term = "%" + search.trim().toLowerCase() + "%";
			sql.append(" AND (LOWER(cidr) LIKE ? OR LOWER(COALESCE(asn_organization, '')) LIKE ? OR LOWER(COALESCE(batch_id, '')) LIKE ? OR LOWER(COALESCE(reason, '')) LIKE ? OR CAST(asn AS TEXT) LIKE ?)");
			params.add(term);
			params.add(term);
			params.add(term);
			params.add(term);
			params.add("%" + search.trim() + "%");
		}

		sql.append(" ORDER BY updated_at DESC, id DESC LIMIT ? OFFSET ?");
		params.add(Math.max(1, limit));
		params.add(Math.max(0, offset));

		return jdbcTemplate.query(sql.toString(), RULE_MAPPER, params.toArray());
	}

	public long countHistoricalRulesFiltered(String search, String status) {
		StringBuilder sql = new StringBuilder("SELECT COUNT(*) FROM mitigation_rules WHERE status IN ('EXPIRED', 'REVOKED')");
		List<Object> params = new java.util.ArrayList<>();

		if (status != null && !status.isBlank() && !"ALL".equalsIgnoreCase(status)) {
			sql.append(" AND status = ?");
			params.add(status.trim().toUpperCase());
		}

		if (search != null && !search.isBlank()) {
			String term = "%" + search.trim().toLowerCase() + "%";
			sql.append(" AND (LOWER(cidr) LIKE ? OR LOWER(COALESCE(asn_organization, '')) LIKE ? OR LOWER(COALESCE(batch_id, '')) LIKE ? OR LOWER(COALESCE(reason, '')) LIKE ? OR CAST(asn AS TEXT) LIKE ?)");
			params.add(term);
			params.add(term);
			params.add(term);
			params.add(term);
			params.add("%" + search.trim() + "%");
		}

		Long count = jdbcTemplate.queryForObject(sql.toString(), Long.class, params.toArray());
		return count != null ? count : 0L;
	}

	public List<MitigationAuditEntry> findAuditEntriesFiltered(String search, String action, String actor, int offset, int limit) {
		return findAuditEntriesFiltered(search, action, actor, "ALL", offset, limit);
	}

	public List<MitigationAuditEntry> findAuditEntriesFiltered(String search, String action, String actor, String targetType, int offset, int limit) {
		StringBuilder sql = new StringBuilder("SELECT * FROM mitigation_audit_log WHERE 1=1");
		List<Object> params = new java.util.ArrayList<>();
		appendAuditFilters(sql, params, search, action, actor, targetType);

		sql.append(" ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?");
		params.add(Math.max(1, limit));
		params.add(Math.max(0, offset));

		return jdbcTemplate.query(sql.toString(), AUDIT_MAPPER, params.toArray());
	}

	public long countAuditEntriesFiltered(String search, String action, String actor) {
		return countAuditEntriesFiltered(search, action, actor, "ALL");
	}

	public long countAuditEntriesFiltered(String search, String action, String actor, String targetType) {
		StringBuilder sql = new StringBuilder("SELECT COUNT(*) FROM mitigation_audit_log WHERE 1=1");
		List<Object> params = new java.util.ArrayList<>();
		appendAuditFilters(sql, params, search, action, actor, targetType);

		Long count = jdbcTemplate.queryForObject(sql.toString(), Long.class, params.toArray());
		return count != null ? count : 0L;
	}

	private void appendAuditFilters(StringBuilder sql, List<Object> params, String search, String action, String actor, String targetType) {
		if (targetType != null && !targetType.isBlank() && !"ALL".equalsIgnoreCase(targetType)) {
			String normalizedTarget = targetType.trim().toUpperCase();
			if (MitigationAuditEntry.TARGET_USER_AGENT.equals(normalizedTarget) || "UA".equals(normalizedTarget)) {
				sql.append(" AND UPPER(COALESCE(target_type, 'CIDR')) = ?");
				params.add(MitigationAuditEntry.TARGET_USER_AGENT);
			} else if (MitigationAuditEntry.TARGET_CIDR.equals(normalizedTarget)) {
				sql.append(" AND UPPER(COALESCE(target_type, 'CIDR')) = ?");
				params.add(MitigationAuditEntry.TARGET_CIDR);
			}
		}

		if (action != null && !action.isBlank() && !"ALL".equalsIgnoreCase(action)) {
			if ("SIMULATION".equalsIgnoreCase(action) || "DRY_RUN_SIMULATION".equalsIgnoreCase(action)) {
				sql.append(" AND action IN ('AUTO_WOULD_BLOCK', 'AUTO_WOULD_EXTEND', 'UA_AUTO_WOULD_BLOCK')");
			} else {
				sql.append(" AND action = ?");
				params.add(action.trim().toUpperCase());
			}
		}

		if (actor != null && !actor.isBlank() && !"ALL".equalsIgnoreCase(actor)) {
			if ("AUTO_ENGINE".equalsIgnoreCase(actor.trim()) || "AUTO_MITIGATION".equalsIgnoreCase(actor.trim())) {
				sql.append(" AND actor IN ('AUTO_ENGINE', 'AUTO_MITIGATION', 'AUTO_UA_ENGINE')");
			} else {
				sql.append(" AND actor = ?");
				params.add(actor.trim().toUpperCase());
			}
		}

		if (search != null && !search.isBlank()) {
			String term = "%" + search.trim().toLowerCase() + "%";
			sql.append(" AND (LOWER(COALESCE(cidr, '')) LIKE ? OR LOWER(COALESCE(batch_id, '')) LIKE ? OR LOWER(COALESCE(details, '')) LIKE ? OR LOWER(COALESCE(actor, '')) LIKE ?)");
			params.add(term);
			params.add(term);
			params.add(term);
			params.add(term);
		}
	}

	/**
	 * Deletes expired and revoked mitigation rules whose last update timestamp precedes the retention cutoff.
	 * Active rules are never pruned.
	 */
	public int deleteHistoricalRulesOlderThan(Instant cutoff) {
		if (cutoff == null) {
			return 0;
		}
		return StorageRetryUtil.executeWithRetry("MitigationRuleRepository.deleteHistoricalRulesOlderThan", () ->
				jdbcTemplate.update(
						"DELETE FROM mitigation_rules WHERE status IN ('EXPIRED', 'REVOKED') AND updated_at < ?",
						Timestamp.from(cutoff)));
	}

	/**
	 * Deletes mitigation audit log entries created before the retention cutoff.
	 */
	public int deleteAuditEntriesOlderThan(Instant cutoff) {
		if (cutoff == null) {
			return 0;
		}
		return StorageRetryUtil.executeWithRetry("MitigationRuleRepository.deleteAuditEntriesOlderThan", () ->
				jdbcTemplate.update(
						"DELETE FROM mitigation_audit_log WHERE created_at < ?",
						Timestamp.from(cutoff)));
	}

	/**
	 * Finds all CIDR mitigation rules whose lifetime overlaps the requested time window.
	 */
	public List<MitigationRule> findRulesOverlappingWindow(Instant windowStart, Instant windowEnd, int limit) {
		return jdbcTemplate.query("""
				SELECT * FROM mitigation_rules
				WHERE created_at <= ?
				  AND COALESCE(revoked_at, expires_at) >= ?
				ORDER BY created_at DESC, id DESC
				LIMIT ?
				""", RULE_MAPPER, Timestamp.from(windowEnd), Timestamp.from(windowStart), Math.max(1, limit));
	}

	/**
	 * Finds all mitigation audit log entries created within the given time window.
	 */
	public List<MitigationAuditEntry> findAuditEntriesInWindow(Instant windowStart, Instant windowEnd, int limit) {
		return jdbcTemplate.query("""
				SELECT * FROM mitigation_audit_log
				WHERE created_at >= ? AND created_at <= ?
				ORDER BY created_at DESC, id DESC
				LIMIT ?
				""", AUDIT_MAPPER, Timestamp.from(windowStart), Timestamp.from(windowEnd), Math.max(1, limit));
	}
}
