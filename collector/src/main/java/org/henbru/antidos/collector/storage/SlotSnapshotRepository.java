package org.henbru.antidos.collector.storage;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import org.henbru.antidos.collector.model.SlotSnapshot;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.lang.NonNull;
import org.springframework.stereotype.Repository;

/**
 * JDBC repository for storing and querying slot telemetry snapshots.
 */
@Repository
public class SlotSnapshotRepository {

	private final JdbcTemplate jdbcTemplate;

	public SlotSnapshotRepository(JdbcTemplate jdbcTemplate) {
		this.jdbcTemplate = jdbcTemplate;
	}

	@NonNull
	private static final RowMapper<SlotSnapshot> ROW_MAPPER = (rs, rowNum) -> {
		int markedCounters = 0;
		try {
			markedCounters = rs.getInt("marked_counters");
		} catch (java.sql.SQLException ignored) {
		}
		return new SlotSnapshot(
				rs.getLong("id"),
				rs.getString("server_id"),
				rs.getString("valve_name"),
				rs.getLong("slot_key"),
				rs.getTimestamp("start_time").toInstant(),
				rs.getTimestamp("end_time").toInstant(),
				rs.getLong("total_requests"),
				rs.getInt("active_counters"),
				rs.getInt("blocked_counters"),
				markedCounters,
				rs.getBoolean("is_completed"),
				rs.getTimestamp("last_polled_at").toInstant()
		);
	};

	public void upsert(SlotSnapshot s) {
		String sql = """
				INSERT INTO slot_snapshots (server_id, valve_name, slot_key, start_time, end_time, total_requests, active_counters, blocked_counters, marked_counters, is_completed, last_polled_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (server_id, valve_name, slot_key) DO UPDATE SET
				    start_time = EXCLUDED.start_time,
				    end_time = EXCLUDED.end_time,
				    total_requests = EXCLUDED.total_requests,
				    active_counters = EXCLUDED.active_counters,
				    blocked_counters = EXCLUDED.blocked_counters,
				    marked_counters = EXCLUDED.marked_counters,
				    is_completed = EXCLUDED.is_completed,
				    last_polled_at = EXCLUDED.last_polled_at
				""";

		StorageRetryUtil.executeWithRetry("SlotSnapshotRepository.upsert", () -> {
			jdbcTemplate.update(sql,
					s.serverId(),
					s.valveName(),
					s.slotKey(),
					Timestamp.from(s.startTime()),
					Timestamp.from(s.endTime()),
					s.totalRequests(),
					s.activeCounters(),
					s.blockedCounters(),
					s.markedCounters(),
					s.completed(),
					Timestamp.from(s.lastPolledAt())
			);
		});
	}

	public void batchUpsert(List<SlotSnapshot> snapshots) {
		if (snapshots == null || snapshots.isEmpty()) {
			return;
		}

		String sql = """
				INSERT INTO slot_snapshots (server_id, valve_name, slot_key, start_time, end_time, total_requests, active_counters, blocked_counters, marked_counters, is_completed, last_polled_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (server_id, valve_name, slot_key) DO UPDATE SET
				    start_time = EXCLUDED.start_time,
				    end_time = EXCLUDED.end_time,
				    total_requests = EXCLUDED.total_requests,
				    active_counters = EXCLUDED.active_counters,
				    blocked_counters = EXCLUDED.blocked_counters,
				    marked_counters = EXCLUDED.marked_counters,
				    is_completed = EXCLUDED.is_completed,
				    last_polled_at = EXCLUDED.last_polled_at
				""";

		StorageRetryUtil.executeWithRetry("SlotSnapshotRepository.batchUpsert", () -> {
			jdbcTemplate.batchUpdate(sql, new org.springframework.jdbc.core.BatchPreparedStatementSetter() {
				@Override
				public void setValues(@NonNull java.sql.PreparedStatement ps, int i) throws java.sql.SQLException {
					SlotSnapshot s = snapshots.get(i);
					ps.setString(1, s.serverId());
					ps.setString(2, s.valveName());
					ps.setLong(3, s.slotKey());
					ps.setTimestamp(4, Timestamp.from(s.startTime()));
					ps.setTimestamp(5, Timestamp.from(s.endTime()));
					ps.setLong(6, s.totalRequests());
					ps.setInt(7, s.activeCounters());
					ps.setInt(8, s.blockedCounters());
					ps.setInt(9, s.markedCounters());
					ps.setBoolean(10, s.completed());
					ps.setTimestamp(11, Timestamp.from(s.lastPolledAt()));
				}

				@Override
				public int getBatchSize() {
					return snapshots.size();
				}
			});
		});
	}

	public Optional<Long> findLatestSlotKey(String serverId, String valveName) {
		List<Long> keys = jdbcTemplate.query(
				"SELECT MAX(slot_key) FROM slot_snapshots WHERE server_id = ? AND valve_name = ?",
				(rs, rowNum) -> rs.getLong(1), serverId, valveName);
		if (keys.isEmpty() || keys.getFirst() == 0) {
			return Optional.empty();
		}
		return Optional.of(keys.getFirst());
	}

	public Optional<Long> findLatestCompletedSlotKey(String serverId, String valveName) {
		List<Long> keys = jdbcTemplate.query(
				"SELECT MAX(slot_key) FROM slot_snapshots WHERE server_id = ? AND valve_name = ? AND is_completed = ?",
				(rs, rowNum) -> {
					long val = rs.getLong(1);
					return rs.wasNull() ? null : val;
				}, serverId, valveName, true);
		if (keys.isEmpty() || keys.getFirst() == null) {
			return Optional.empty();
		}
		return Optional.of(keys.getFirst());
	}

	public List<SlotSnapshot> findRecent(String serverId, String valveName, int limit) {
		if (valveName != null && !valveName.isBlank()) {
			return jdbcTemplate.query(
					"SELECT * FROM slot_snapshots WHERE server_id = ? AND valve_name = ? ORDER BY start_time DESC, slot_key DESC LIMIT ?",
					ROW_MAPPER, serverId, valveName, limit);
		}
		if (serverId != null && !serverId.isBlank()) {
			return jdbcTemplate.query(
					"SELECT * FROM slot_snapshots WHERE server_id = ? ORDER BY start_time DESC, slot_key DESC LIMIT ?",
					ROW_MAPPER, serverId, limit);
		}
		return findRecentFleet(limit);
	}

	public List<SlotSnapshot> findRecentFleet(int limit) {
		return jdbcTemplate.query(
				"SELECT * FROM slot_snapshots ORDER BY start_time DESC LIMIT ?",
				ROW_MAPPER, limit);
	}

	public long sumRequestsSince(Instant since) {
		String sql = """
				WITH per_valve AS (
				    SELECT
				        s.server_id,
				        s.valve_name,
				        SUM(s.total_requests) AS valve_requests,
				        CASE
				            WHEN EXISTS (
				                SELECT 1 FROM monitored_valves mv
				                WHERE mv.server_id = s.server_id
				                  AND mv.valve_name = s.valve_name
				                  AND mv.dynamic_mitigation_enabled = TRUE
				                  AND (mv.relevant_paths IS NULL OR TRIM(mv.relevant_paths) = '')
				            ) THEN 1
				            ELSE 0
				        END AS is_pure_mitigation
				    FROM slot_snapshots s
				    WHERE s.start_time >= ?
				    GROUP BY s.server_id, s.valve_name
				),
				per_server AS (
				    SELECT
				        server_id,
				        COALESCE(MAX(CASE WHEN is_pure_mitigation = 0 THEN valve_requests END), 0)
				        + COALESCE(SUM(CASE WHEN is_pure_mitigation = 1 THEN valve_requests ELSE 0 END), 0) AS server_requests
				    FROM per_valve
				    GROUP BY server_id
				)
				SELECT COALESCE(SUM(server_requests), 0) FROM per_server
				""";
		Long sum = jdbcTemplate.queryForObject(sql, Long.class, Timestamp.from(since));
		return sum != null ? sum : 0L;
	}

	public long sumBlockedRequestsSince(Instant since) {
		Timestamp ts = Timestamp.from(since);
		Long eventSum = jdbcTemplate.queryForObject(
				"SELECT COALESCE(SUM(request_count), 0) FROM client_events WHERE status = 'BLOCKED' AND slot_time >= ?",
				Long.class, ts);
		Long counterSum = jdbcTemplate.queryForObject(
				"SELECT COALESCE(SUM(blocked_counters), 0) FROM slot_snapshots WHERE start_time >= ?",
				Long.class, ts);
		return Math.max(eventSum != null ? eventSum : 0L, counterSum != null ? counterSum : 0L);
	}

	public long sumMarkedRequestsSince(Instant since) {
		Timestamp ts = Timestamp.from(since);
		Long eventSum = jdbcTemplate.queryForObject(
				"SELECT COALESCE(SUM(request_count), 0) FROM client_events WHERE status = 'MARKED' AND slot_time >= ?",
				Long.class, ts);
		Long counterSum = jdbcTemplate.queryForObject(
				"SELECT COALESCE(SUM(marked_counters), 0) FROM slot_snapshots WHERE start_time >= ?",
				Long.class, ts);
		return Math.max(eventSum != null ? eventSum : 0L, counterSum != null ? counterSum : 0L);
	}

	public int countDistinctValves() {
		Integer count = jdbcTemplate.queryForObject(
				"SELECT COUNT(DISTINCT server_id || '#' || valve_name) FROM slot_snapshots",
				Integer.class);
		return count != null ? count : 0;
	}

	public List<String> findDistinctValvesForServer(String serverId) {
		if (serverId == null || serverId.isBlank()) {
			return List.of();
		}
		return jdbcTemplate.query(
				"SELECT DISTINCT valve_name FROM slot_snapshots WHERE server_id = ? ORDER BY valve_name",
				(rs, rowNum) -> rs.getString(1), serverId);
	}

	public int deleteOlderThan(Instant cutoff) {
		return jdbcTemplate.update(
				"DELETE FROM slot_snapshots WHERE start_time < ?",
				Timestamp.from(cutoff));
	}

	public int deleteByServerIdAndValveName(String serverId, String valveName) {
		return jdbcTemplate.update(
				"DELETE FROM slot_snapshots WHERE server_id = ? AND valve_name = ?",
				serverId, valveName);
	}

	public long[] querySlotAndBlockedCounts(String serverId, String valveName, Instant since24h, Instant since7d) {
		try {
			List<long[]> rows = jdbcTemplate.query("""
					SELECT COUNT(*) AS tot,
					       SUM(CASE WHEN blocked_counters > 0 THEN 1 ELSE 0 END) AS blk_all,
					       SUM(CASE WHEN start_time >= ? AND blocked_counters > 0 THEN 1 ELSE 0 END) AS blk_7d,
					       SUM(CASE WHEN start_time >= ? AND blocked_counters > 0 THEN 1 ELSE 0 END) AS blk_24h
					FROM slot_snapshots
					WHERE server_id = ? AND valve_name = ?
					""",
					(rs, rowNum) -> new long[] {
							rs.getLong("tot"),
							rs.getLong("blk_all"),
							rs.getLong("blk_7d"),
							rs.getLong("blk_24h")
					},
					Timestamp.from(since7d), Timestamp.from(since24h), serverId, valveName);
			return rows.isEmpty() ? new long[] { 0L, 0L, 0L, 0L } : rows.getFirst();
		} catch (Exception e) {
			return new long[] { 0L, 0L, 0L, 0L };
		}
	}

	public long[] queryPeakSlot(String serverId, String valveName, Instant since) {
		try {
			String sql = since != null
					? "SELECT total_requests, start_time FROM slot_snapshots WHERE server_id = ? AND valve_name = ? AND start_time >= ? ORDER BY total_requests DESC, start_time DESC LIMIT 1"
					: "SELECT total_requests, start_time FROM slot_snapshots WHERE server_id = ? AND valve_name = ? ORDER BY total_requests DESC, start_time DESC LIMIT 1";
			Object[] args = since != null
					? new Object[] { serverId, valveName, Timestamp.from(since) }
					: new Object[] { serverId, valveName };
			List<long[]> rows = jdbcTemplate.query(sql, (rs, rowNum) -> {
				Timestamp ts = rs.getTimestamp("start_time");
				return new long[] { rs.getLong("total_requests"), ts != null ? ts.getTime() : 0L };
			}, args);
			return rows.isEmpty() ? new long[] { 0L, 0L } : rows.getFirst();
		} catch (Exception e) {
			return new long[] { 0L, 0L };
		}
	}

	public record GlobalValveHistoryPoint(long bucketStartMs, long maxRequests, long blockedSlots) {}

	/**
	 * Queries snapshot count, earliest/latest start timestamps, and blocked-slot counts
	 * within the capped history window ({@code sinceCap}).
	 *
	 * @return array {@code [totalSlots, minStartMs, maxStartMs, blockedInCap, blockedIn24h]}
	 */
	public long[] queryGlobalValveCoverage(String serverId, String valveName, Instant since24h, Instant sinceCap) {
		try {
			List<long[]> rows = jdbcTemplate.query("""
					SELECT COUNT(*) AS tot,
					       MIN(start_time) AS min_ts,
					       MAX(start_time) AS max_ts,
					       SUM(CASE WHEN blocked_counters > 0 THEN 1 ELSE 0 END) AS blk_cap,
					       SUM(CASE WHEN start_time >= ? AND blocked_counters > 0 THEN 1 ELSE 0 END) AS blk_24h
					FROM slot_snapshots
					WHERE server_id = ? AND valve_name = ? AND start_time >= ?
					""",
					(rs, rowNum) -> {
						Timestamp minTs = rs.getTimestamp("min_ts");
						Timestamp maxTs = rs.getTimestamp("max_ts");
						return new long[] {
								rs.getLong("tot"),
								minTs != null ? minTs.getTime() : 0L,
								maxTs != null ? maxTs.getTime() : 0L,
								rs.getLong("blk_cap"),
								rs.getLong("blk_24h")
						};
					},
					Timestamp.from(since24h), serverId, valveName, Timestamp.from(sinceCap));
			return rows.isEmpty() ? new long[] { 0L, 0L, 0L, 0L, 0L } : rows.getFirst();
		} catch (Exception e) {
			return new long[] { 0L, 0L, 0L, 0L, 0L };
		}
	}

	/**
	 * Builds a peak-preserving time series ({@code MAX(total_requests)} and blocked-slot count
	 * per bucket) from {@code slot_snapshots} starting at {@code since}.
	 */
	public List<GlobalValveHistoryPoint> queryPeakHistorySeries(
			String serverId, String valveName, Instant since, int bucketMinutes) {
		long bucketMs = Math.max(1, bucketMinutes) * 60_000L;
		java.util.TreeMap<Long, long[]> buckets = new java.util.TreeMap<>();
		try {
			jdbcTemplate.query(
					"SELECT start_time, total_requests, blocked_counters FROM slot_snapshots "
							+ "WHERE server_id = ? AND valve_name = ? AND start_time >= ? ORDER BY start_time ASC",
					rs -> {
						Timestamp ts = rs.getTimestamp("start_time");
						if (ts == null) {
							return;
						}
						long aligned = (ts.getTime() / bucketMs) * bucketMs;
						long reqs = rs.getLong("total_requests");
						int blocked = rs.getInt("blocked_counters");
						long[] acc = buckets.computeIfAbsent(aligned, k -> new long[] { 0L, 0L });
						if (reqs > acc[0]) {
							acc[0] = reqs;
						}
						if (blocked > 0) {
							acc[1] += 1L;
						}
					},
					serverId, valveName, Timestamp.from(since));
		} catch (Exception e) {
			return List.of();
		}
		List<GlobalValveHistoryPoint> points = new java.util.ArrayList<>(buckets.size());
		for (var entry : buckets.entrySet()) {
			points.add(new GlobalValveHistoryPoint(entry.getKey(), entry.getValue()[0], entry.getValue()[1]));
		}
		return points;
	}
}

