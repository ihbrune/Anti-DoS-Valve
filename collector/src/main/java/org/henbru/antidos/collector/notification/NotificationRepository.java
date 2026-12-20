package org.henbru.antidos.collector.notification;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import javax.sql.DataSource;

import org.henbru.antidos.collector.notification.NotificationModels.DeliveryMode;
import org.henbru.antidos.collector.notification.NotificationModels.Format;
import org.henbru.antidos.collector.notification.NotificationModels.NotificationDeliveryLog;
import org.henbru.antidos.collector.notification.NotificationModels.NotificationRule;
import org.henbru.antidos.collector.notification.NotificationModels.NotificationState;
import org.henbru.antidos.collector.notification.NotificationModels.NotificationTarget;
import org.henbru.antidos.collector.notification.NotificationModels.ServerFilterMode;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Repository;

/**
 * JDBC repository for webhook notification targets, rules, persistent anti-fatigue state,
 * and delivery/test logs across SQLite and PostgreSQL.
 */
@Repository
public class NotificationRepository {

	private final JdbcTemplate jdbcTemplate;
	private final boolean isSqlite;

	public NotificationRepository(JdbcTemplate jdbcTemplate) {
		this.jdbcTemplate = jdbcTemplate;
		this.isSqlite = detectSqlite(jdbcTemplate.getDataSource());
	}

	private static boolean detectSqlite(DataSource ds) {
		if (ds == null) {
			return true;
		}
		try (var conn = ds.getConnection()) {
			String name = conn.getMetaData().getDatabaseProductName();
			return name != null && name.toLowerCase().contains("sqlite");
		} catch (Exception e) {
			return true;
		}
	}

	// =========================================================================
	// Targets
	// =========================================================================

	public List<NotificationTarget> findAllTargets() {
		return jdbcTemplate.query(
				"SELECT id, name, webhook_url, format, enabled, description, created_by, created_at, updated_at " +
						"FROM notification_targets ORDER BY name ASC",
				this::mapTarget);
	}

	public Optional<NotificationTarget> findTargetById(long id) {
		List<NotificationTarget> list = jdbcTemplate.query(
				"SELECT id, name, webhook_url, format, enabled, description, created_by, created_at, updated_at " +
						"FROM notification_targets WHERE id = ?",
				this::mapTarget, id);
		return list.isEmpty() ? Optional.empty() : Optional.of(list.get(0));
	}

	public long countTargets() {
		Long count = jdbcTemplate.queryForObject("SELECT COUNT(*) FROM notification_targets", Long.class);
		return count != null ? count : 0L;
	}

	public NotificationTarget createTarget(NotificationTarget target) {
		Instant now = Instant.now();
		KeyHolder keyHolder = new GeneratedKeyHolder();
		jdbcTemplate.update(conn -> {
			PreparedStatement ps = conn.prepareStatement(
					"INSERT INTO notification_targets (name, webhook_url, format, enabled, description, created_by, created_at, updated_at) " +
							"VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
					Statement.RETURN_GENERATED_KEYS);
			ps.setString(1, target.name());
			ps.setString(2, target.webhookUrl());
			ps.setString(3, target.format().name());
			setBool(ps, 4, target.enabled());
			ps.setString(5, target.description());
			ps.setString(6, target.createdBy());
			ps.setTimestamp(7, Timestamp.from(now));
			ps.setTimestamp(8, Timestamp.from(now));
			return ps;
		}, keyHolder);
		long id = extractId(keyHolder);
		return findTargetById(id).orElse(new NotificationTarget(
				id, target.name(), target.webhookUrl(), target.format(), target.enabled(),
				target.description(), target.createdBy(), now, now));
	}

	public void updateTarget(NotificationTarget target) {
		Instant now = Instant.now();
		jdbcTemplate.update(conn -> {
			PreparedStatement ps = conn.prepareStatement(
					"UPDATE notification_targets SET name = ?, webhook_url = ?, format = ?, enabled = ?, description = ?, updated_at = ? WHERE id = ?");
			ps.setString(1, target.name());
			ps.setString(2, target.webhookUrl());
			ps.setString(3, target.format().name());
			setBool(ps, 4, target.enabled());
			ps.setString(5, target.description());
			ps.setTimestamp(6, Timestamp.from(now));
			ps.setLong(7, target.id());
			return ps;
		});
	}

	public void deleteTarget(long id) {
		// Delete child rules explicitly in case SQLite foreign_keys PRAGMA is off.
		jdbcTemplate.update("DELETE FROM notification_state WHERE rule_id IN (SELECT id FROM notification_rules WHERE target_id = ?)", id);
		jdbcTemplate.update("DELETE FROM notification_rules WHERE target_id = ?", id);
		jdbcTemplate.update("DELETE FROM notification_targets WHERE id = ?", id);
	}

	// =========================================================================
	// Rules
	// =========================================================================

	public List<NotificationRule> findAllRules() {
		return jdbcTemplate.query(
				"SELECT id, target_id, name, enabled, event_types, server_filter_mode, servers, delivery_mode, " +
						"cooldown_minutes, digest_interval_minutes, heartbeat_interval_minutes, " +
						"down_failure_threshold, down_realert_minutes, quiet_hours_start, quiet_hours_end, " +
						"muted_until, created_by, created_at, updated_at " +
						"FROM notification_rules ORDER BY name ASC",
				this::mapRule);
	}

	public List<NotificationRule> findEnabledRules() {
		String sql = "SELECT r.id, r.target_id, r.name, r.enabled, r.event_types, r.server_filter_mode, r.servers, r.delivery_mode, " +
				"r.cooldown_minutes, r.digest_interval_minutes, r.heartbeat_interval_minutes, " +
				"r.down_failure_threshold, r.down_realert_minutes, r.quiet_hours_start, r.quiet_hours_end, " +
				"r.muted_until, r.created_by, r.created_at, r.updated_at " +
				"FROM notification_rules r " +
				"JOIN notification_targets t ON t.id = r.target_id " +
				"WHERE r.enabled = " + (isSqlite ? "1" : "TRUE") + " AND t.enabled = " + (isSqlite ? "1" : "TRUE") + " " +
				"ORDER BY r.id ASC";
		return jdbcTemplate.query(sql, this::mapRule);
	}

	public Optional<NotificationRule> findRuleById(long id) {
		List<NotificationRule> list = jdbcTemplate.query(
				"SELECT id, target_id, name, enabled, event_types, server_filter_mode, servers, delivery_mode, " +
						"cooldown_minutes, digest_interval_minutes, heartbeat_interval_minutes, " +
						"down_failure_threshold, down_realert_minutes, quiet_hours_start, quiet_hours_end, " +
						"muted_until, created_by, created_at, updated_at " +
						"FROM notification_rules WHERE id = ?",
				this::mapRule, id);
		return list.isEmpty() ? Optional.empty() : Optional.of(list.get(0));
	}

	public NotificationRule createRule(NotificationRule rule) {
		Instant now = Instant.now();
		KeyHolder keyHolder = new GeneratedKeyHolder();
		jdbcTemplate.update(conn -> {
			PreparedStatement ps = conn.prepareStatement(
					"INSERT INTO notification_rules (target_id, name, enabled, event_types, server_filter_mode, servers, " +
							"delivery_mode, cooldown_minutes, digest_interval_minutes, heartbeat_interval_minutes, " +
							"down_failure_threshold, down_realert_minutes, quiet_hours_start, quiet_hours_end, " +
							"muted_until, created_by, created_at, updated_at) " +
							"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
					Statement.RETURN_GENERATED_KEYS);
			bindRule(ps, rule, now, false);
			return ps;
		}, keyHolder);
		long id = extractId(keyHolder);
		return findRuleById(id).orElse(rule);
	}

	public void updateRule(NotificationRule rule) {
		Instant now = Instant.now();
		jdbcTemplate.update(conn -> {
			PreparedStatement ps = conn.prepareStatement(
					"UPDATE notification_rules SET target_id = ?, name = ?, enabled = ?, event_types = ?, " +
							"server_filter_mode = ?, servers = ?, delivery_mode = ?, cooldown_minutes = ?, " +
							"digest_interval_minutes = ?, heartbeat_interval_minutes = ?, down_failure_threshold = ?, " +
							"down_realert_minutes = ?, quiet_hours_start = ?, quiet_hours_end = ?, muted_until = ?, " +
							"updated_at = ? WHERE id = ?");
			ps.setLong(1, rule.targetId());
			ps.setString(2, rule.name());
			setBool(ps, 3, rule.enabled());
			ps.setString(4, rule.eventTypesCsv());
			ps.setString(5, rule.serverFilterMode().name());
			ps.setString(6, rule.serversCsv());
			ps.setString(7, rule.deliveryMode().name());
			ps.setInt(8, Math.max(0, rule.cooldownMinutes()));
			ps.setInt(9, Math.max(1, rule.digestIntervalMinutes()));
			ps.setInt(10, Math.max(0, rule.heartbeatIntervalMinutes()));
			ps.setInt(11, Math.max(1, rule.downFailureThreshold()));
			ps.setInt(12, Math.max(0, rule.downRealertMinutes()));
			ps.setString(13, blankToNull(rule.quietHoursStart()));
			ps.setString(14, blankToNull(rule.quietHoursEnd()));
			setTimestamp(ps, 15, rule.mutedUntil());
			ps.setTimestamp(16, Timestamp.from(now));
			ps.setLong(17, rule.id());
			return ps;
		});
	}

	public void setRuleMutedUntil(long ruleId, Instant mutedUntil) {
		jdbcTemplate.update(conn -> {
			PreparedStatement ps = conn.prepareStatement(
					"UPDATE notification_rules SET muted_until = ?, updated_at = ? WHERE id = ?");
			setTimestamp(ps, 1, mutedUntil);
			ps.setTimestamp(2, Timestamp.from(Instant.now()));
			ps.setLong(3, ruleId);
			return ps;
		});
	}

	public void setRuleEnabled(long ruleId, boolean enabled) {
		jdbcTemplate.update(conn -> {
			PreparedStatement ps = conn.prepareStatement(
					"UPDATE notification_rules SET enabled = ?, updated_at = ? WHERE id = ?");
			setBool(ps, 1, enabled);
			ps.setTimestamp(2, Timestamp.from(Instant.now()));
			ps.setLong(3, ruleId);
			return ps;
		});
	}

	public void deleteRule(long id) {
		jdbcTemplate.update("DELETE FROM notification_state WHERE rule_id = ?", id);
		jdbcTemplate.update("DELETE FROM notification_rules WHERE id = ?", id);
	}

	// =========================================================================
	// Persistent State
	// =========================================================================

	public Optional<NotificationState> findState(String stateKey) {
		List<NotificationState> list = jdbcTemplate.query(
				"SELECT state_key, rule_id, last_sent_at, consecutive_failures, is_down, down_alerted_at, pending_payload, updated_at " +
						"FROM notification_state WHERE state_key = ?",
				this::mapState, stateKey);
		return list.isEmpty() ? Optional.empty() : Optional.of(list.get(0));
	}

	public List<NotificationState> findStatesByRuleId(long ruleId) {
		return jdbcTemplate.query(
				"SELECT state_key, rule_id, last_sent_at, consecutive_failures, is_down, down_alerted_at, pending_payload, updated_at " +
						"FROM notification_state WHERE rule_id = ?",
				this::mapState, ruleId);
	}

	public void upsertState(NotificationState state) {
		Instant now = state.updatedAt() != null ? state.updatedAt() : Instant.now();
		String sql = "INSERT INTO notification_state (state_key, rule_id, last_sent_at, consecutive_failures, is_down, down_alerted_at, pending_payload, updated_at) " +
				"VALUES (?, ?, ?, ?, ?, ?, ?, ?) " +
				"ON CONFLICT (state_key) DO UPDATE SET " +
				"rule_id = EXCLUDED.rule_id, " +
				"last_sent_at = EXCLUDED.last_sent_at, " +
				"consecutive_failures = EXCLUDED.consecutive_failures, " +
				"is_down = EXCLUDED.is_down, " +
				"down_alerted_at = EXCLUDED.down_alerted_at, " +
				"pending_payload = EXCLUDED.pending_payload, " +
				"updated_at = EXCLUDED.updated_at";
		jdbcTemplate.update(conn -> {
			PreparedStatement ps = conn.prepareStatement(sql);
			ps.setString(1, state.stateKey());
			if (state.ruleId() != null) {
				ps.setLong(2, state.ruleId());
			} else {
				ps.setNull(2, Types.BIGINT);
			}
			setTimestamp(ps, 3, state.lastSentAt());
			ps.setInt(4, state.consecutiveFailures());
			setBool(ps, 5, state.isDown());
			setTimestamp(ps, 6, state.downAlertedAt());
			ps.setString(7, state.pendingPayload());
			ps.setTimestamp(8, Timestamp.from(now));
			return ps;
		});
	}

	// =========================================================================
	// Delivery Log & Queued Operator Tests
	// =========================================================================

	public NotificationDeliveryLog insertDeliveryLog(
			Long targetId,
			Long ruleId,
			String eventType,
			String status,
			Integer httpStatus,
			String targetLabel,
			String summary,
			String errorMessage,
			String requestedBy,
			Instant processedAt) {
		Instant now = Instant.now();
		KeyHolder keyHolder = new GeneratedKeyHolder();
		jdbcTemplate.update(conn -> {
			PreparedStatement ps = conn.prepareStatement(
					"INSERT INTO notification_delivery_log (target_id, rule_id, event_type, status, http_status, target_label, " +
							"summary, error_message, requested_by, created_at, processed_at) " +
							"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
					Statement.RETURN_GENERATED_KEYS);
			setLongNullable(ps, 1, targetId);
			setLongNullable(ps, 2, ruleId);
			ps.setString(3, eventType);
			ps.setString(4, status);
			if (httpStatus != null) {
				ps.setInt(5, httpStatus);
			} else {
				ps.setNull(5, Types.INTEGER);
			}
			ps.setString(6, targetLabel);
			ps.setString(7, summary);
			ps.setString(8, errorMessage);
			ps.setString(9, requestedBy);
			ps.setTimestamp(10, Timestamp.from(now));
			setTimestamp(ps, 11, processedAt);
			return ps;
		}, keyHolder);
		long id = extractId(keyHolder);
		return new NotificationDeliveryLog(id, targetId, ruleId, eventType, status, httpStatus,
				targetLabel, summary, errorMessage, requestedBy, now, processedAt);
	}

	public List<NotificationDeliveryLog> findRecentDeliveryLogs(int limit) {
		int safeLimit = Math.max(1, Math.min(limit, 200));
		return jdbcTemplate.query(
				"SELECT id, target_id, rule_id, event_type, status, http_status, target_label, summary, error_message, " +
						"requested_by, created_at, processed_at FROM notification_delivery_log " +
						"ORDER BY created_at DESC, id DESC LIMIT ?",
				this::mapDeliveryLog, safeLimit);
	}

	public List<NotificationDeliveryLog> findQueuedTestRequests(int limit) {
		int safeLimit = Math.max(1, Math.min(limit, 20));
		return jdbcTemplate.query(
				"SELECT id, target_id, rule_id, event_type, status, http_status, target_label, summary, error_message, " +
						"requested_by, created_at, processed_at FROM notification_delivery_log " +
						"WHERE status = 'QUEUED' AND event_type = 'TEST' ORDER BY id ASC LIMIT ?",
				this::mapDeliveryLog, safeLimit);
	}

	public void updateDeliveryLogResult(long id, String status, Integer httpStatus, String summary, String errorMessage) {
		Instant now = Instant.now();
		jdbcTemplate.update(conn -> {
			PreparedStatement ps = conn.prepareStatement(
					"UPDATE notification_delivery_log SET status = ?, http_status = ?, summary = ?, error_message = ?, processed_at = ? WHERE id = ?");
			ps.setString(1, status);
			if (httpStatus != null) {
				ps.setInt(2, httpStatus);
			} else {
				ps.setNull(2, Types.INTEGER);
			}
			ps.setString(3, summary);
			ps.setString(4, errorMessage);
			ps.setTimestamp(5, Timestamp.from(now));
			ps.setLong(6, id);
			return ps;
		});
	}

	public int deleteDeliveryLogsOlderThan(Instant cutoff) {
		return jdbcTemplate.update("DELETE FROM notification_delivery_log WHERE created_at < ?", Timestamp.from(cutoff));
	}

	// =========================================================================
	// Row Mappers & Helpers
	// =========================================================================

	private void bindRule(PreparedStatement ps, NotificationRule rule, Instant now, boolean unused) throws SQLException {
		ps.setLong(1, rule.targetId());
		ps.setString(2, rule.name());
		setBool(ps, 3, rule.enabled());
		ps.setString(4, rule.eventTypesCsv());
		ps.setString(5, rule.serverFilterMode().name());
		ps.setString(6, rule.serversCsv());
		ps.setString(7, rule.deliveryMode().name());
		ps.setInt(8, Math.max(0, rule.cooldownMinutes()));
		ps.setInt(9, Math.max(1, rule.digestIntervalMinutes()));
		ps.setInt(10, Math.max(0, rule.heartbeatIntervalMinutes()));
		ps.setInt(11, Math.max(1, rule.downFailureThreshold()));
		ps.setInt(12, Math.max(0, rule.downRealertMinutes()));
		ps.setString(13, blankToNull(rule.quietHoursStart()));
		ps.setString(14, blankToNull(rule.quietHoursEnd()));
		setTimestamp(ps, 15, rule.mutedUntil());
		ps.setString(16, rule.createdBy());
		ps.setTimestamp(17, Timestamp.from(now));
		ps.setTimestamp(18, Timestamp.from(now));
	}

	private NotificationTarget mapTarget(ResultSet rs, int rowNum) throws SQLException {
		return new NotificationTarget(
				rs.getLong("id"),
				rs.getString("name"),
				rs.getString("webhook_url"),
				Format.fromString(rs.getString("format")),
				readBool(rs, "enabled"),
				rs.getString("description"),
				rs.getString("created_by"),
				readInstant(rs, "created_at"),
				readInstant(rs, "updated_at")
		);
	}

	private NotificationRule mapRule(ResultSet rs, int rowNum) throws SQLException {
		return new NotificationRule(
				rs.getLong("id"),
				rs.getLong("target_id"),
				rs.getString("name"),
				readBool(rs, "enabled"),
				NotificationModels.parseEventTypesCsv(rs.getString("event_types")),
				ServerFilterMode.fromString(rs.getString("server_filter_mode")),
				NotificationModels.parseCsvStrings(rs.getString("servers")),
				DeliveryMode.fromString(rs.getString("delivery_mode")),
				rs.getInt("cooldown_minutes"),
				rs.getInt("digest_interval_minutes"),
				rs.getInt("heartbeat_interval_minutes"),
				rs.getInt("down_failure_threshold"),
				rs.getInt("down_realert_minutes"),
				rs.getString("quiet_hours_start"),
				rs.getString("quiet_hours_end"),
				readInstant(rs, "muted_until"),
				rs.getString("created_by"),
				readInstant(rs, "created_at"),
				readInstant(rs, "updated_at")
		);
	}

	private NotificationState mapState(ResultSet rs, int rowNum) throws SQLException {
		long ruleIdVal = rs.getLong("rule_id");
		Long ruleId = rs.wasNull() ? null : ruleIdVal;
		return new NotificationState(
				rs.getString("state_key"),
				ruleId,
				readInstant(rs, "last_sent_at"),
				rs.getInt("consecutive_failures"),
				readBool(rs, "is_down"),
				readInstant(rs, "down_alerted_at"),
				rs.getString("pending_payload"),
				readInstant(rs, "updated_at")
		);
	}

	private NotificationDeliveryLog mapDeliveryLog(ResultSet rs, int rowNum) throws SQLException {
		long targetIdVal = rs.getLong("target_id");
		Long targetId = rs.wasNull() ? null : targetIdVal;
		long ruleIdVal = rs.getLong("rule_id");
		Long ruleId = rs.wasNull() ? null : ruleIdVal;
		int httpVal = rs.getInt("http_status");
		Integer httpStatus = rs.wasNull() ? null : httpVal;
		return new NotificationDeliveryLog(
				rs.getLong("id"),
				targetId,
				ruleId,
				rs.getString("event_type"),
				rs.getString("status"),
				httpStatus,
				rs.getString("target_label"),
				rs.getString("summary"),
				rs.getString("error_message"),
				rs.getString("requested_by"),
				readInstant(rs, "created_at"),
				readInstant(rs, "processed_at")
		);
	}

	private void setBool(PreparedStatement ps, int idx, boolean value) throws SQLException {
		if (isSqlite) {
			ps.setInt(idx, value ? 1 : 0);
		} else {
			ps.setBoolean(idx, value);
		}
	}

	private boolean readBool(ResultSet rs, String col) throws SQLException {
		if (isSqlite) {
			return rs.getInt(col) != 0;
		}
		return rs.getBoolean(col);
	}

	private void setTimestamp(PreparedStatement ps, int idx, Instant value) throws SQLException {
		if (value != null) {
			ps.setTimestamp(idx, Timestamp.from(value));
		} else {
			ps.setNull(idx, Types.TIMESTAMP);
		}
	}

	private void setLongNullable(PreparedStatement ps, int idx, Long value) throws SQLException {
		if (value != null) {
			ps.setLong(idx, value);
		} else {
			ps.setNull(idx, Types.BIGINT);
		}
	}

	private Instant readInstant(ResultSet rs, String col) throws SQLException {
		Timestamp ts = rs.getTimestamp(col);
		return ts != null ? ts.toInstant() : null;
	}

	private long extractId(KeyHolder keyHolder) {
		var keys = keyHolder.getKeys();
		if (keys != null && !keys.isEmpty()) {
			Object idObj = keys.get("id");
			if (idObj == null) {
				idObj = keys.values().iterator().next();
			}
			if (idObj instanceof Number n) {
				return n.longValue();
			}
		}
		Number key = keyHolder.getKey();
		return key != null ? key.longValue() : -1L;
	}

	private static String blankToNull(String s) {
		return (s == null || s.isBlank()) ? null : s.trim();
	}
}
