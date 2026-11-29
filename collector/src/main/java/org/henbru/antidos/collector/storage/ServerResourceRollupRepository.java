package org.henbru.antidos.collector.storage;

import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import org.henbru.antidos.collector.model.ServerResourceRollup;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.BatchPreparedStatementSetter;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.lang.NonNull;
import org.springframework.stereotype.Repository;

/**
 * JDBC repository for persisting and querying time-bucketed JVM and Tomcat
 * host resource utilization rollups across SQLite and PostgreSQL.
 */
@Repository
public class ServerResourceRollupRepository {

	private static final Logger log = LoggerFactory.getLogger(ServerResourceRollupRepository.class);

	private final JdbcTemplate jdbcTemplate;

	public ServerResourceRollupRepository(JdbcTemplate jdbcTemplate) {
		this.jdbcTemplate = jdbcTemplate;
	}

	@NonNull
	private static final RowMapper<ServerResourceRollup> ROW_MAPPER = (rs, rowNum) -> new ServerResourceRollup(
			rs.getLong("id"),
			rs.getTimestamp("bucket_start").toInstant(),
			rs.getInt("bucket_minutes"),
			rs.getString("server_id"),
			rs.getInt("sample_count"),
			rs.getInt("cpu_samples"),
			getNullableDouble(rs, "min_process_cpu_pct"),
			rs.getDouble("sum_process_cpu_pct"),
			getNullableDouble(rs, "max_process_cpu_pct"),
			rs.getInt("sys_cpu_samples"),
			getNullableDouble(rs, "min_system_cpu_pct"),
			rs.getDouble("sum_system_cpu_pct"),
			getNullableDouble(rs, "max_system_cpu_pct"),
			rs.getInt("load_samples"),
			getNullableDouble(rs, "min_system_load_avg"),
			rs.getDouble("sum_system_load_avg"),
			getNullableDouble(rs, "max_system_load_avg"),
			rs.getInt("heap_samples"),
			getNullableDouble(rs, "min_heap_used_pct"),
			rs.getDouble("sum_heap_used_pct"),
			getNullableDouble(rs, "max_heap_used_pct"),
			getNullableLong(rs, "min_heap_used_bytes"),
			getNullableLong(rs, "max_heap_used_bytes"),
			getNullableLong(rs, "last_heap_max_bytes"),
			rs.getInt("thread_samples"),
			getNullableInt(rs, "min_busy_threads"),
			rs.getLong("sum_busy_threads"),
			getNullableInt(rs, "max_busy_threads"),
			getNullableInt(rs, "last_max_threads"),
			rs.getLong("gc_count_delta"),
			rs.getLong("gc_time_delta_ms"),
			rs.getLong("gc_elapsed_ms"),
			rs.getInt("latency_samples"),
			getNullableLong(rs, "min_response_time_ms"),
			rs.getLong("sum_response_time_ms"),
			getNullableLong(rs, "max_response_time_ms"),
			rs.getTimestamp("updated_at") != null ? rs.getTimestamp("updated_at").toInstant() : null
	);

	private static Double getNullableDouble(java.sql.ResultSet rs, String col) throws SQLException {
		Object obj = rs.getObject(col);
		return obj instanceof Number n ? n.doubleValue() : null;
	}

	private static Long getNullableLong(java.sql.ResultSet rs, String col) throws SQLException {
		Object obj = rs.getObject(col);
		return obj instanceof Number n ? n.longValue() : null;
	}

	private static Integer getNullableInt(java.sql.ResultSet rs, String col) throws SQLException {
		Object obj = rs.getObject(col);
		return obj instanceof Number n ? n.intValue() : null;
	}

	private static String minMergeExpr(String col) {
		return "CASE WHEN EXCLUDED." + col + " IS NULL THEN server_resource_rollups." + col
				+ " WHEN server_resource_rollups." + col + " IS NULL THEN EXCLUDED." + col
				+ " WHEN EXCLUDED." + col + " < server_resource_rollups." + col + " THEN EXCLUDED." + col
				+ " ELSE server_resource_rollups." + col + " END";
	}

	private static String maxMergeExpr(String col) {
		return "CASE WHEN EXCLUDED." + col + " IS NULL THEN server_resource_rollups." + col
				+ " WHEN server_resource_rollups." + col + " IS NULL THEN EXCLUDED." + col
				+ " WHEN EXCLUDED." + col + " > server_resource_rollups." + col + " THEN EXCLUDED." + col
				+ " ELSE server_resource_rollups." + col + " END";
	}

	/**
	 * Atomically merges one or more resource samples into the target time bucket.
	 * Uses ANSI-compatible CASE expressions so both SQLite and PostgreSQL merge
	 * nullable min/max envelopes cleanly on conflict.
	 */
	public void recordSample(ServerResourceRollup r) {
		if (r == null || r.bucketStart() == null || r.serverId() == null) {
			return;
		}
		String sql = "INSERT INTO server_resource_rollups ("
				+ "bucket_start, bucket_minutes, server_id, sample_count, "
				+ "cpu_samples, min_process_cpu_pct, sum_process_cpu_pct, max_process_cpu_pct, "
				+ "sys_cpu_samples, min_system_cpu_pct, sum_system_cpu_pct, max_system_cpu_pct, "
				+ "load_samples, min_system_load_avg, sum_system_load_avg, max_system_load_avg, "
				+ "heap_samples, min_heap_used_pct, sum_heap_used_pct, max_heap_used_pct, "
				+ "min_heap_used_bytes, max_heap_used_bytes, last_heap_max_bytes, "
				+ "thread_samples, min_busy_threads, sum_busy_threads, max_busy_threads, last_max_threads, "
				+ "gc_count_delta, gc_time_delta_ms, gc_elapsed_ms, "
				+ "latency_samples, min_response_time_ms, sum_response_time_ms, max_response_time_ms, "
				+ "updated_at"
				+ ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
				+ "ON CONFLICT (bucket_start, server_id) DO UPDATE SET "
				+ "bucket_minutes = EXCLUDED.bucket_minutes, "
				+ "sample_count = server_resource_rollups.sample_count + EXCLUDED.sample_count, "
				+ "cpu_samples = server_resource_rollups.cpu_samples + EXCLUDED.cpu_samples, "
				+ "min_process_cpu_pct = " + minMergeExpr("min_process_cpu_pct") + ", "
				+ "sum_process_cpu_pct = server_resource_rollups.sum_process_cpu_pct + EXCLUDED.sum_process_cpu_pct, "
				+ "max_process_cpu_pct = " + maxMergeExpr("max_process_cpu_pct") + ", "
				+ "sys_cpu_samples = server_resource_rollups.sys_cpu_samples + EXCLUDED.sys_cpu_samples, "
				+ "min_system_cpu_pct = " + minMergeExpr("min_system_cpu_pct") + ", "
				+ "sum_system_cpu_pct = server_resource_rollups.sum_system_cpu_pct + EXCLUDED.sum_system_cpu_pct, "
				+ "max_system_cpu_pct = " + maxMergeExpr("max_system_cpu_pct") + ", "
				+ "load_samples = server_resource_rollups.load_samples + EXCLUDED.load_samples, "
				+ "min_system_load_avg = " + minMergeExpr("min_system_load_avg") + ", "
				+ "sum_system_load_avg = server_resource_rollups.sum_system_load_avg + EXCLUDED.sum_system_load_avg, "
				+ "max_system_load_avg = " + maxMergeExpr("max_system_load_avg") + ", "
				+ "heap_samples = server_resource_rollups.heap_samples + EXCLUDED.heap_samples, "
				+ "min_heap_used_pct = " + minMergeExpr("min_heap_used_pct") + ", "
				+ "sum_heap_used_pct = server_resource_rollups.sum_heap_used_pct + EXCLUDED.sum_heap_used_pct, "
				+ "max_heap_used_pct = " + maxMergeExpr("max_heap_used_pct") + ", "
				+ "min_heap_used_bytes = " + minMergeExpr("min_heap_used_bytes") + ", "
				+ "max_heap_used_bytes = " + maxMergeExpr("max_heap_used_bytes") + ", "
				+ "last_heap_max_bytes = COALESCE(EXCLUDED.last_heap_max_bytes, server_resource_rollups.last_heap_max_bytes), "
				+ "thread_samples = server_resource_rollups.thread_samples + EXCLUDED.thread_samples, "
				+ "min_busy_threads = " + minMergeExpr("min_busy_threads") + ", "
				+ "sum_busy_threads = server_resource_rollups.sum_busy_threads + EXCLUDED.sum_busy_threads, "
				+ "max_busy_threads = " + maxMergeExpr("max_busy_threads") + ", "
				+ "last_max_threads = COALESCE(EXCLUDED.last_max_threads, server_resource_rollups.last_max_threads), "
				+ "gc_count_delta = server_resource_rollups.gc_count_delta + EXCLUDED.gc_count_delta, "
				+ "gc_time_delta_ms = server_resource_rollups.gc_time_delta_ms + EXCLUDED.gc_time_delta_ms, "
				+ "gc_elapsed_ms = server_resource_rollups.gc_elapsed_ms + EXCLUDED.gc_elapsed_ms, "
				+ "latency_samples = server_resource_rollups.latency_samples + EXCLUDED.latency_samples, "
				+ "min_response_time_ms = " + minMergeExpr("min_response_time_ms") + ", "
				+ "sum_response_time_ms = server_resource_rollups.sum_response_time_ms + EXCLUDED.sum_response_time_ms, "
				+ "max_response_time_ms = " + maxMergeExpr("max_response_time_ms") + ", "
				+ "updated_at = EXCLUDED.updated_at";

		StorageRetryUtil.executeWithRetry("ServerResourceRollupRepository.recordSample", () -> {
			jdbcTemplate.update(sql, ps -> bindRollupValues(ps, r));
			return null;
		});
	}

	/**
	 * Replaces pre-aggregated resource rollup buckets in batches (used for demo seeding and tests).
	 */
	public void batchUpsert(List<ServerResourceRollup> rollups) {
		if (rollups == null || rollups.isEmpty()) {
			return;
		}
		String sql = """
				INSERT INTO server_resource_rollups (
				    bucket_start, bucket_minutes, server_id, sample_count,
				    cpu_samples, min_process_cpu_pct, sum_process_cpu_pct, max_process_cpu_pct,
				    sys_cpu_samples, min_system_cpu_pct, sum_system_cpu_pct, max_system_cpu_pct,
				    load_samples, min_system_load_avg, sum_system_load_avg, max_system_load_avg,
				    heap_samples, min_heap_used_pct, sum_heap_used_pct, max_heap_used_pct,
				    min_heap_used_bytes, max_heap_used_bytes, last_heap_max_bytes,
				    thread_samples, min_busy_threads, sum_busy_threads, max_busy_threads, last_max_threads,
				    gc_count_delta, gc_time_delta_ms, gc_elapsed_ms,
				    latency_samples, min_response_time_ms, sum_response_time_ms, max_response_time_ms,
				    updated_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (bucket_start, server_id) DO UPDATE SET
				    bucket_minutes = EXCLUDED.bucket_minutes,
				    sample_count = EXCLUDED.sample_count,
				    cpu_samples = EXCLUDED.cpu_samples,
				    min_process_cpu_pct = EXCLUDED.min_process_cpu_pct,
				    sum_process_cpu_pct = EXCLUDED.sum_process_cpu_pct,
				    max_process_cpu_pct = EXCLUDED.max_process_cpu_pct,
				    sys_cpu_samples = EXCLUDED.sys_cpu_samples,
				    min_system_cpu_pct = EXCLUDED.min_system_cpu_pct,
				    sum_system_cpu_pct = EXCLUDED.sum_system_cpu_pct,
				    max_system_cpu_pct = EXCLUDED.max_system_cpu_pct,
				    load_samples = EXCLUDED.load_samples,
				    min_system_load_avg = EXCLUDED.min_system_load_avg,
				    sum_system_load_avg = EXCLUDED.sum_system_load_avg,
				    max_system_load_avg = EXCLUDED.max_system_load_avg,
				    heap_samples = EXCLUDED.heap_samples,
				    min_heap_used_pct = EXCLUDED.min_heap_used_pct,
				    sum_heap_used_pct = EXCLUDED.sum_heap_used_pct,
				    max_heap_used_pct = EXCLUDED.max_heap_used_pct,
				    min_heap_used_bytes = EXCLUDED.min_heap_used_bytes,
				    max_heap_used_bytes = EXCLUDED.max_heap_used_bytes,
				    last_heap_max_bytes = EXCLUDED.last_heap_max_bytes,
				    thread_samples = EXCLUDED.thread_samples,
				    min_busy_threads = EXCLUDED.min_busy_threads,
				    sum_busy_threads = EXCLUDED.sum_busy_threads,
				    max_busy_threads = EXCLUDED.max_busy_threads,
				    last_max_threads = EXCLUDED.last_max_threads,
				    gc_count_delta = EXCLUDED.gc_count_delta,
				    gc_time_delta_ms = EXCLUDED.gc_time_delta_ms,
				    gc_elapsed_ms = EXCLUDED.gc_elapsed_ms,
				    latency_samples = EXCLUDED.latency_samples,
				    min_response_time_ms = EXCLUDED.min_response_time_ms,
				    sum_response_time_ms = EXCLUDED.sum_response_time_ms,
				    max_response_time_ms = EXCLUDED.max_response_time_ms,
				    updated_at = EXCLUDED.updated_at
				""";

		int batchChunkSize = 500;
		for (int from = 0; from < rollups.size(); from += batchChunkSize) {
			int to = Math.min(from + batchChunkSize, rollups.size());
			List<ServerResourceRollup> chunk = rollups.subList(from, to);
			StorageRetryUtil.executeWithRetry("ServerResourceRollupRepository.batchUpsert", () -> {
				jdbcTemplate.batchUpdate(sql, new BatchPreparedStatementSetter() {
					@Override
					public void setValues(@NonNull PreparedStatement ps, int i) throws SQLException {
						bindRollupValues(ps, chunk.get(i));
					}

					@Override
					public int getBatchSize() {
						return chunk.size();
					}
				});
				return null;
			});
		}
	}

	private static void bindRollupValues(PreparedStatement ps, ServerResourceRollup r) throws SQLException {
		ps.setTimestamp(1, Timestamp.from(r.bucketStart()));
		ps.setInt(2, r.bucketMinutes());
		ps.setString(3, r.serverId());
		ps.setInt(4, r.sampleCount());

		ps.setInt(5, r.cpuSamples());
		setNullableDouble(ps, 6, r.minProcessCpuPct());
		ps.setDouble(7, r.sumProcessCpuPct());
		setNullableDouble(ps, 8, r.maxProcessCpuPct());

		ps.setInt(9, r.sysCpuSamples());
		setNullableDouble(ps, 10, r.minSystemCpuPct());
		ps.setDouble(11, r.sumSystemCpuPct());
		setNullableDouble(ps, 12, r.maxSystemCpuPct());

		ps.setInt(13, r.loadSamples());
		setNullableDouble(ps, 14, r.minSystemLoadAvg());
		ps.setDouble(15, r.sumSystemLoadAvg());
		setNullableDouble(ps, 16, r.maxSystemLoadAvg());

		ps.setInt(17, r.heapSamples());
		setNullableDouble(ps, 18, r.minHeapUsedPct());
		ps.setDouble(19, r.sumHeapUsedPct());
		setNullableDouble(ps, 20, r.maxHeapUsedPct());
		setNullableLong(ps, 21, r.minHeapUsedBytes());
		setNullableLong(ps, 22, r.maxHeapUsedBytes());
		setNullableLong(ps, 23, r.lastHeapMaxBytes());

		ps.setInt(24, r.threadSamples());
		setNullableInt(ps, 25, r.minBusyThreads());
		ps.setLong(26, r.sumBusyThreads());
		setNullableInt(ps, 27, r.maxBusyThreads());
		setNullableInt(ps, 28, r.lastMaxThreads());

		ps.setLong(29, r.gcCountDelta());
		ps.setLong(30, r.gcTimeDeltaMs());
		ps.setLong(31, r.gcElapsedMs());

		ps.setInt(32, r.latencySamples());
		setNullableLong(ps, 33, r.minResponseTimeMs());
		ps.setLong(34, r.sumResponseTimeMs());
		setNullableLong(ps, 35, r.maxResponseTimeMs());

		ps.setTimestamp(36, Timestamp.from(r.updatedAt() != null ? r.updatedAt() : Instant.now()));
	}

	private static void setNullableDouble(PreparedStatement ps, int idx, Double val) throws SQLException {
		if (val != null) {
			ps.setDouble(idx, val);
		} else {
			ps.setNull(idx, Types.REAL);
		}
	}

	private static void setNullableLong(PreparedStatement ps, int idx, Long val) throws SQLException {
		if (val != null) {
			ps.setLong(idx, val);
		} else {
			ps.setNull(idx, Types.BIGINT);
		}
	}

	private static void setNullableInt(PreparedStatement ps, int idx, Integer val) throws SQLException {
		if (val != null) {
			ps.setInt(idx, val);
		} else {
			ps.setNull(idx, Types.INTEGER);
		}
	}

	public List<ServerResourceRollup> findByWindow(List<String> servers, Instant from, Instant to) {
		StringBuilder sql = new StringBuilder("SELECT * FROM server_resource_rollups WHERE 1=1 ");
		List<Object> params = new ArrayList<>();
		if (from != null) {
			sql.append("AND bucket_start >= ? ");
			params.add(Timestamp.from(from));
		}
		if (to != null) {
			sql.append("AND bucket_start < ? ");
			params.add(Timestamp.from(to));
		}
		if (servers != null && !servers.isEmpty()) {
			String placeholders = String.join(", ", Collections.nCopies(servers.size(), "?"));
			sql.append("AND server_id IN (").append(placeholders).append(") ");
			params.addAll(servers);
		}
		sql.append("ORDER BY bucket_start ASC, server_id ASC");
		try {
			return jdbcTemplate.query(Objects.requireNonNull(sql.toString()), ROW_MAPPER, params.toArray());
		} catch (DataAccessException e) {
			if (isMissingTableError(e)) {
				log.debug("Table server_resource_rollups not present (pre-V44 snapshot): {}", e.getMessage());
				return List.of();
			}
			throw e;
		}
	}

	public Optional<Instant> findLatestBucketStart(List<String> servers) {
		StringBuilder sql = new StringBuilder("SELECT MAX(bucket_start) FROM server_resource_rollups WHERE 1=1 ");
		List<Object> params = new ArrayList<>();
		if (servers != null && !servers.isEmpty()) {
			String placeholders = String.join(", ", Collections.nCopies(servers.size(), "?"));
			sql.append("AND server_id IN (").append(placeholders).append(") ");
			params.addAll(servers);
		}
		try {
			Timestamp ts = jdbcTemplate.query(Objects.requireNonNull(sql.toString()),
					rs -> rs.next() ? rs.getTimestamp(1) : null, params.toArray());
			return ts != null ? Optional.of(ts.toInstant()) : Optional.empty();
		} catch (DataAccessException e) {
			if (isMissingTableError(e)) {
				log.debug("Table server_resource_rollups not present (pre-V44 snapshot): {}", e.getMessage());
				return Optional.empty();
			}
			throw e;
		}
	}

	public int deleteOlderThan(Instant cutoff) {
		if (cutoff == null) {
			return 0;
		}
		try {
			return StorageRetryUtil.executeWithRetry("ServerResourceRollupRepository.deleteOlderThan",
					() -> jdbcTemplate.update("DELETE FROM server_resource_rollups WHERE bucket_start < ?", Timestamp.from(cutoff)));
		} catch (DataAccessException e) {
			if (isMissingTableError(e)) {
				log.debug("Table server_resource_rollups not present (pre-V44 snapshot): {}", e.getMessage());
				return 0;
			}
			throw e;
		}
	}

	public int deleteByServerId(String serverId) {
		if (serverId == null || serverId.isBlank()) {
			return 0;
		}
		try {
			return StorageRetryUtil.executeWithRetry("ServerResourceRollupRepository.deleteByServerId",
					() -> jdbcTemplate.update("DELETE FROM server_resource_rollups WHERE server_id = ?", serverId));
		} catch (DataAccessException e) {
			if (isMissingTableError(e)) {
				log.debug("Table server_resource_rollups not present (pre-V44 snapshot): {}", e.getMessage());
				return 0;
			}
			throw e;
		}
	}

	private static boolean isMissingTableError(Throwable t) {
		Throwable cur = t;
		while (cur != null) {
			String msg = cur.getMessage();
			if (msg != null) {
				String lower = msg.toLowerCase(java.util.Locale.ROOT);
				if (lower.contains("no such table")
						|| (lower.contains("server_resource_rollups") && lower.contains("does not exist"))) {
					return true;
				}
			}
			cur = cur.getCause();
		}
		return false;
	}
}
