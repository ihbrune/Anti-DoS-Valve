package org.henbru.antidos.collector.storage;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.temporal.ChronoField;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TimeZone;
import org.henbru.antidos.collector.model.ClientSubnetRollup;
import org.henbru.antidos.collector.model.ClientType;
import org.springframework.jdbc.core.BatchPreparedStatementSetter;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.lang.NonNull;
import org.springframework.stereotype.Repository;

/**
 * JDBC repository for managing aggregated subnet time-bucket rollups.
 */
@Repository
public class SubnetRollupRepository {

	private static final DateTimeFormatter SQLITE_UTC_TS_FORMATTER = new DateTimeFormatterBuilder()
			.appendPattern("yyyy-MM-dd HH:mm:ss")
			.optionalStart()
			.appendFraction(ChronoField.NANO_OF_SECOND, 0, 9, true)
			.optionalEnd()
			.toFormatter(Locale.ROOT);

	private final JdbcTemplate jdbcTemplate;
	private final boolean isPostgres;
	@NonNull
	private final RowMapper<ClientSubnetRollup> rowMapper;

	public SubnetRollupRepository(JdbcTemplate jdbcTemplate) {
		this.jdbcTemplate = jdbcTemplate;
		this.isPostgres = checkIsPostgres(jdbcTemplate);
		this.rowMapper = (rs, rowNum) -> mapRow(rs, this.isPostgres);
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

	private static ClientSubnetRollup mapRow(ResultSet rs, boolean isPostgres) throws SQLException {
		Long asn = rs.getObject("asn") != null ? rs.getLong("asn") : null;
		String rawClientType = rs.getString("client_type");
		ClientType clientType = rawClientType != null ? ClientType.valueOf(rawClientType) : ClientType.UNKNOWN;

		long markedRequests = 0L;
		try {
			markedRequests = rs.getLong("marked_requests");
		} catch (SQLException ignored) {
		}

		long returningRequests = 0L;
		try {
			returningRequests = rs.getLong("returning_requests");
		} catch (SQLException ignored) {
		}

		long returningTrackedRequests = 0L;
		try {
			returningTrackedRequests = rs.getLong("returning_tracked_requests");
		} catch (SQLException ignored) {
		}

		long authenticatedRequests = 0L;
		try {
			authenticatedRequests = rs.getLong("authenticated_requests");
		} catch (SQLException ignored) {
		}

		long authenticatedTrackedRequests = 0L;
		try {
			authenticatedTrackedRequests = rs.getLong("authenticated_tracked_requests");
		} catch (SQLException ignored) {
		}

		int distinctUas = 0;
		try {
			distinctUas = rs.getInt("distinct_user_agents");
		} catch (SQLException ignored) {
		}

		long uaMismatchRequests = 0L;
		try {
			uaMismatchRequests = rs.getLong("ua_mismatch_requests");
		} catch (SQLException ignored) {
		}

		return new ClientSubnetRollup(
				rs.getLong("id"),
				rs.getTimestamp("bucket_start").toInstant(),
				rs.getTimestamp("bucket_end").toInstant(),
				rs.getInt("bucket_minutes"),
				rs.getString("server_id"),
				rs.getString("valve_name"),
				rs.getString("subnet_group"),
				rs.getLong("total_requests"),
				rs.getLong("active_requests"),
				rs.getLong("blocked_requests"),
				markedRequests,
				rs.getInt("distinct_clients"),
				distinctUas,
				rs.getInt("min_requests_per_client"),
				rs.getInt("max_requests_per_client"),
				rs.getInt("slots_active_count"),
				asn,
				rs.getString("as_org"),
				rs.getString("country_code"),
				clientType,
				parseCreatedAtInstant(rs, "created_at", isPostgres),
				returningRequests,
				returningTrackedRequests,
				authenticatedRequests,
				authenticatedTrackedRequests,
				uaMismatchRequests
		);
	}

	/**
	 * Parses {@code created_at} as UTC, guarding against SQLite {@code CURRENT_TIMESTAMP}
	 * strings ({@code yyyy-MM-dd HH:mm:ss}) otherwise interpreted in the JVM default timezone.
	 */
	private static Instant parseCreatedAtInstant(ResultSet rs, String column, boolean isPostgres) throws SQLException {
		if (isPostgres) {
			Timestamp ts = rs.getTimestamp(column);
			return ts != null ? ts.toInstant() : Instant.EPOCH;
		}
		Object raw = rs.getObject(column);
		if (raw == null) {
			return Instant.EPOCH;
		}
		if (raw instanceof Number n) {
			return Instant.ofEpochMilli(n.longValue());
		}
		if (raw instanceof Timestamp ts) {
			return ts.toInstant();
		}
		String s = String.valueOf(raw).trim();
		if (s.isEmpty()) {
			return Instant.EPOCH;
		}
		if (isSignedInteger(s)) {
			try {
				return Instant.ofEpochMilli(Long.parseLong(s));
			} catch (NumberFormatException ignored) {
			}
		}
		if (s.indexOf('T') >= 0) {
			try {
				return Instant.parse(s);
			} catch (Exception ignored) {
			}
		}
		try {
			return LocalDateTime.parse(s, SQLITE_UTC_TS_FORMATTER).toInstant(ZoneOffset.UTC);
		} catch (Exception ignored) {
		}
		Timestamp ts = rs.getTimestamp(column, Calendar.getInstance(TimeZone.getTimeZone("UTC")));
		return ts != null ? ts.toInstant() : Instant.EPOCH;
	}

	private static boolean isSignedInteger(String s) {
		int start = (s.charAt(0) == '-') ? 1 : 0;
		if (start >= s.length()) {
			return false;
		}
		for (int i = start; i < s.length(); i++) {
			if (!Character.isDigit(s.charAt(i))) {
				return false;
			}
		}
		return true;
	}

	public void batchUpsert(List<ClientSubnetRollup> rollups) {
		if (rollups == null || rollups.isEmpty()) {
			return;
		}

		String sql = """
				INSERT INTO client_subnet_rollups (
				    bucket_start, bucket_end, bucket_minutes, server_id, valve_name, subnet_group,
				    total_requests, active_requests, blocked_requests, marked_requests, distinct_clients,
				    distinct_user_agents, min_requests_per_client, max_requests_per_client, slots_active_count,
				    asn, as_org, country_code, client_type,
				    returning_requests, returning_tracked_requests,
				    authenticated_requests, authenticated_tracked_requests,
				    ua_mismatch_requests
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (bucket_start, server_id, valve_name, subnet_group) DO UPDATE SET
				    bucket_end = EXCLUDED.bucket_end,
				    bucket_minutes = EXCLUDED.bucket_minutes,
				    total_requests = EXCLUDED.total_requests,
				    active_requests = EXCLUDED.active_requests,
				    blocked_requests = EXCLUDED.blocked_requests,
				    marked_requests = EXCLUDED.marked_requests,
				    distinct_clients = EXCLUDED.distinct_clients,
				    distinct_user_agents = EXCLUDED.distinct_user_agents,
				    min_requests_per_client = EXCLUDED.min_requests_per_client,
				    max_requests_per_client = EXCLUDED.max_requests_per_client,
				    slots_active_count = EXCLUDED.slots_active_count,
				    asn = COALESCE(EXCLUDED.asn, client_subnet_rollups.asn),
				    as_org = COALESCE(EXCLUDED.as_org, client_subnet_rollups.as_org),
				    country_code = COALESCE(EXCLUDED.country_code, client_subnet_rollups.country_code),
				    client_type = EXCLUDED.client_type,
				    returning_requests = EXCLUDED.returning_requests,
				    returning_tracked_requests = EXCLUDED.returning_tracked_requests,
				    authenticated_requests = EXCLUDED.authenticated_requests,
				    authenticated_tracked_requests = EXCLUDED.authenticated_tracked_requests,
				    ua_mismatch_requests = EXCLUDED.ua_mismatch_requests
				""";

		jdbcTemplate.batchUpdate(sql, new BatchPreparedStatementSetter() {
			@Override
			public void setValues(@NonNull PreparedStatement ps, int i) throws SQLException {
				ClientSubnetRollup r = rollups.get(i);
				ps.setTimestamp(1, Timestamp.from(r.bucketStart()));
				ps.setTimestamp(2, Timestamp.from(r.bucketEnd()));
				ps.setInt(3, r.bucketMinutes());
				ps.setString(4, r.serverId());
				ps.setString(5, r.valveName());
				ps.setString(6, r.subnetGroup());
				ps.setLong(7, r.totalRequests());
				ps.setLong(8, r.activeRequests());
				ps.setLong(9, r.blockedRequests());
				ps.setLong(10, r.markedRequests());
				ps.setInt(11, r.distinctClients());
				ps.setInt(12, r.distinctUserAgents());
				ps.setInt(13, r.minRequestsPerClient());
				ps.setInt(14, r.maxRequestsPerClient());
				ps.setInt(15, r.slotsActiveCount());

				if (r.asn() != null) {
					ps.setLong(16, r.asn());
				} else {
					ps.setNull(16, Types.BIGINT);
				}
				ps.setString(17, r.asOrg());
				ps.setString(18, r.countryCode());
				ps.setString(19, r.clientType() != null ? r.clientType().name() : ClientType.UNKNOWN.name());
				ps.setLong(20, r.returningRequests());
				ps.setLong(21, r.returningTrackedRequests());
				ps.setLong(22, r.authenticatedRequests());
				ps.setLong(23, r.authenticatedTrackedRequests());
				ps.setLong(24, r.uaMismatchRequests());
			}

			@Override
			public int getBatchSize() {
				return rollups.size();
			}
		});
	}

	public List<ClientSubnetRollup> findRollupsFiltered(
			List<String> servers,
			List<String> valves,
			Instant from,
			Instant to,
			String subnetQuery,
			Long asn,
			String asOrg,
			List<String> clientTypes,
			int limit,
			int offset
	) {
		return findRollupsFiltered(servers, valves, from, to, subnetQuery, asn, asOrg, clientTypes, "RECENT", limit, offset);
	}

	public List<ClientSubnetRollup> findRollupsFiltered(
			List<String> servers,
			List<String> valves,
			Instant from,
			Instant to,
			String subnetQuery,
			Long asn,
			String asOrg,
			List<String> clientTypes,
			String sortBy,
			int limit,
			int offset
	) {
		StringBuilder sql = new StringBuilder("SELECT * FROM client_subnet_rollups WHERE 1=1 ");
		List<Object> params = new ArrayList<>();

		appendFilterConditions(sql, params, servers, valves, from, to, subnetQuery, asn, asOrg, clientTypes);

		String normalizedSort = sortBy != null ? sortBy.trim().toUpperCase(Locale.ROOT) : "RECENT";
		String orderBy = switch (normalizedSort) {
			case "REQUESTS" -> " ORDER BY total_requests DESC, bucket_start DESC";
			case "BLOCKED" -> " ORDER BY blocked_requests DESC, total_requests DESC, bucket_start DESC";
			default -> " ORDER BY bucket_start DESC, total_requests DESC";
		};
		sql.append(orderBy).append(" LIMIT ? OFFSET ?");
		params.add(limit);
		params.add(offset);

		return jdbcTemplate.query(Objects.requireNonNull(sql.toString()), rowMapper, params.toArray());
	}

	public List<ClientSubnetRollup> findRollupsFiltered(
			List<String> servers,
			List<String> valves,
			Instant from,
			Instant to,
			String subnetQuery,
			Long asn,
			List<String> clientTypes,
			int limit,
			int offset
	) {
		return findRollupsFiltered(servers, valves, from, to, subnetQuery, asn, null, clientTypes, "RECENT", limit, offset);
	}

	public List<ClientSubnetRollup> findRollupsFiltered(
			List<String> servers,
			List<String> valves,
			Instant from,
			Instant to,
			String subnetQuery,
			Long asn,
			List<String> clientTypes,
			String sortBy,
			int limit,
			int offset
	) {
		return findRollupsFiltered(servers, valves, from, to, subnetQuery, asn, null, clientTypes, sortBy, limit, offset);
	}

	public long countRollupsFiltered(
			List<String> servers,
			List<String> valves,
			Instant from,
			Instant to,
			String subnetQuery,
			Long asn,
			String asOrg,
			List<String> clientTypes
	) {
		StringBuilder sql = new StringBuilder("SELECT COUNT(*) FROM client_subnet_rollups WHERE 1=1 ");
		List<Object> params = new ArrayList<>();

		appendFilterConditions(sql, params, servers, valves, from, to, subnetQuery, asn, asOrg, clientTypes);

		Long count = jdbcTemplate.queryForObject(Objects.requireNonNull(sql.toString()), Long.class, params.toArray());
		return count != null ? count : 0L;
	}

	public long countRollupsFiltered(
			List<String> servers,
			List<String> valves,
			Instant from,
			Instant to,
			String subnetQuery,
			Long asn,
			List<String> clientTypes
	) {
		return countRollupsFiltered(servers, valves, from, to, subnetQuery, asn, null, clientTypes);
	}

	public Optional<Instant> findLatestBucketEnd(String serverId, String valveName) {
		String sql = "SELECT MAX(bucket_end) FROM client_subnet_rollups WHERE server_id = ? AND valve_name = ?";
		Timestamp ts = jdbcTemplate.queryForObject(sql, Timestamp.class, serverId, valveName);
		return ts != null ? Optional.of(ts.toInstant()) : Optional.empty();
	}

	public Optional<Instant> findLatestBucketEnd() {
		String sql = "SELECT MAX(bucket_end) FROM client_subnet_rollups";
		Timestamp ts = jdbcTemplate.queryForObject(sql, Timestamp.class);
		return ts != null ? Optional.of(ts.toInstant()) : Optional.empty();
	}

	public Optional<Instant> findEarliestBucketStart() {
		String sql = "SELECT MIN(bucket_start) FROM client_subnet_rollups";
		Timestamp ts = jdbcTemplate.queryForObject(sql, Timestamp.class);
		return ts != null ? Optional.of(ts.toInstant()) : Optional.empty();
	}

	public List<org.henbru.antidos.collector.model.TimelinePoint> findTimeline(
			List<String> servers,
			List<String> valves,
			Instant from,
			Instant to
	) {
		StringBuilder sql = new StringBuilder("""
				SELECT
				    bucket_start,
				    SUM(total_requests) AS total_reqs,
				    SUM(active_requests) AS active_reqs,
				    SUM(blocked_requests) AS blocked_reqs,
				    SUM(COALESCE(marked_requests, 0)) AS marked_reqs
				FROM client_subnet_rollups
				WHERE 1=1
				""");
		List<Object> params = new ArrayList<>();
		appendFilterConditions(sql, params, servers, valves, from, to, null, null, null);
		sql.append(" GROUP BY bucket_start ORDER BY bucket_start ASC");

		return jdbcTemplate.query(Objects.requireNonNull(sql.toString()), (rs, rowNum) -> new org.henbru.antidos.collector.model.TimelinePoint(
				rs.getTimestamp("bucket_start").toInstant(),
				rs.getLong("total_reqs"),
				rs.getLong("active_reqs"),
				rs.getLong("blocked_reqs"),
				rs.getLong("marked_reqs")
		), params.toArray());
	}

	public record RollupBucketAggregate(
			Instant bucketStart,
			long totalRequests,
			long activeRequests,
			long blockedRequests,
			long markedRequests,
			int distinctSubnets
	) {}

	/**
	 * Aggregates the filtered rollups per hourly bucket (summing across subnets, servers and valves).
	 * Each returned row is one stored bucket; callers may roll buckets up to days.
	 */
	public List<RollupBucketAggregate> findAggregatedBuckets(
			List<String> servers,
			List<String> valves,
			Instant from,
			Instant to,
			String subnetQuery,
			Long asn,
			List<String> clientTypes
	) {
		StringBuilder sql = new StringBuilder("""
				SELECT
				    bucket_start,
				    SUM(total_requests) AS total_reqs,
				    SUM(active_requests) AS active_reqs,
				    SUM(blocked_requests) AS blocked_reqs,
				    SUM(COALESCE(marked_requests, 0)) AS marked_reqs,
				    COUNT(DISTINCT subnet_group) AS subnets_cnt
				FROM client_subnet_rollups
				WHERE 1=1
				""");
		List<Object> params = new ArrayList<>();
		appendFilterConditions(sql, params, servers, valves, from, to, subnetQuery, asn, null, clientTypes);
		sql.append(" GROUP BY bucket_start ORDER BY bucket_start ASC");

		return jdbcTemplate.query(Objects.requireNonNull(sql.toString()), (rs, rowNum) -> new RollupBucketAggregate(
				rs.getTimestamp("bucket_start").toInstant(),
				rs.getLong("total_reqs"),
				rs.getLong("active_reqs"),
				rs.getLong("blocked_reqs"),
				rs.getLong("marked_reqs"),
				rs.getInt("subnets_cnt")
		), params.toArray());
	}

	/** Number of distinct /24 or /64 subnet groups with any rollup in the filtered window. */
	public long countDistinctSubnets(
			List<String> servers,
			List<String> valves,
			Instant from,
			Instant to,
			String subnetQuery,
			Long asn,
			List<String> clientTypes
	) {
		StringBuilder sql = new StringBuilder(
				"SELECT COUNT(DISTINCT subnet_group) FROM client_subnet_rollups WHERE 1=1 ");
		List<Object> params = new ArrayList<>();
		appendFilterConditions(sql, params, servers, valves, from, to, subnetQuery, asn, null, clientTypes);
		Long count = jdbcTemplate.queryForObject(Objects.requireNonNull(sql.toString()), Long.class, params.toArray());
		return count != null ? count : 0L;
	}

	public record RollupGroupAggregate(
			String key,
			String label,
			long totalRequests,
			long blockedRequests,
			long markedRequests,
			int distinctSubnets
	) {}

	/**
	 * Top contributors of the filtered window grouped by {@code ASN}, {@code SUBNET} or {@code CLIENT_TYPE},
	 * ordered by total requests.
	 */
	public List<RollupGroupAggregate> findTopGroups(
			String dimension,
			List<String> servers,
			List<String> valves,
			Instant from,
			Instant to,
			String subnetQuery,
			Long asn,
			List<String> clientTypes,
			int limit
	) {
		String groupExpr = switch (dimension == null ? "" : dimension.toUpperCase(java.util.Locale.ROOT)) {
			case "ASN" -> "asn";
			case "SUBNET" -> "subnet_group";
			case "CLIENT_TYPE" -> "client_type";
			case "VALVE" -> "valve_name";
			default -> throw new IllegalArgumentException("Unsupported group dimension: " + dimension);
		};
		String labelExpr = "ASN".equalsIgnoreCase(dimension) ? "MAX(as_org)" : "NULL";
		StringBuilder sql = new StringBuilder("SELECT " + groupExpr + " AS grp, " + labelExpr + " AS label, "
				+ "SUM(total_requests) AS total_reqs, SUM(blocked_requests) AS blocked_reqs, "
				+ "SUM(COALESCE(marked_requests, 0)) AS marked_reqs, COUNT(DISTINCT subnet_group) AS subnets_cnt "
				+ "FROM client_subnet_rollups WHERE 1=1 ");
		List<Object> params = new ArrayList<>();
		appendFilterConditions(sql, params, servers, valves, from, to, subnetQuery, asn, null, clientTypes);
		sql.append(" GROUP BY ").append(groupExpr).append(" ORDER BY SUM(total_requests) DESC LIMIT ?");
		params.add(Math.max(1, limit));

		List<RollupGroupAggregate> rows = jdbcTemplate.query(Objects.requireNonNull(sql.toString()), (rs, rowNum) -> {
			String key = rs.getString("grp");
			return new RollupGroupAggregate(
					key != null ? key : "unknown",
					rs.getString("label"),
					rs.getLong("total_reqs"),
					rs.getLong("blocked_reqs"),
					rs.getLong("marked_reqs"),
					rs.getInt("subnets_cnt")
			);
		}, params.toArray());

		if (!"ASN".equalsIgnoreCase(dimension) || rows.isEmpty()) {
			return rows;
		}
		List<Long> topAsns = new ArrayList<>();
		for (RollupGroupAggregate r : rows) {
			if (r.key() != null && r.key().chars().allMatch(Character::isDigit) && !r.key().isEmpty()) {
				try {
					topAsns.add(Long.parseLong(r.key()));
				} catch (NumberFormatException ignored) {
				}
			}
		}
		if (topAsns.isEmpty()) {
			return rows;
		}
		Map<Long, String> resolvedLabels = resolveAsnOrgLabels(
				topAsns, servers, valves, from, to, false, subnetQuery, clientTypes);
		List<RollupGroupAggregate> enriched = new ArrayList<>(rows.size());
		for (RollupGroupAggregate r : rows) {
			String resolved = r.label();
			if (r.key() != null && r.key().chars().allMatch(Character::isDigit) && !r.key().isEmpty()) {
				try {
					resolved = resolvedLabels.getOrDefault(Long.parseLong(r.key()), r.label());
				} catch (NumberFormatException ignored) {
				}
			}
			enriched.add(new RollupGroupAggregate(
					r.key(), resolved, r.totalRequests(), r.blockedRequests(), r.markedRequests(), r.distinctSubnets()));
		}
		return enriched;
	}

	/**
	 * Resolves volume-dominant (and mixed-role) {@code as_org} labels per ASN so that
	 * shared cloud/hosting ASNs containing verified crawlers are not mislabeled alphabetically.
	 */
	public Map<Long, String> resolveAsnOrgLabels(
			List<Long> asns,
			List<String> servers,
			List<String> valves,
			Instant from,
			Instant to,
			boolean inclusiveEnd,
			String subnetQuery,
			List<String> clientTypes
	) {
		StringBuilder sql = new StringBuilder(
				"SELECT asn, as_org, COALESCE(SUM(total_requests), 0) AS reqs "
				+ "FROM client_subnet_rollups WHERE asn IS NOT NULL AND as_org IS NOT NULL AND TRIM(as_org) <> '' ");
		List<Object> params = new ArrayList<>();
		if (asns != null && !asns.isEmpty()) {
			sql.append(" AND asn IN (");
			for (int i = 0; i < asns.size(); i++) {
				if (i > 0) sql.append(',');
				sql.append('?');
				params.add(asns.get(i));
			}
			sql.append(')');
		}
		if (from != null) {
			sql.append(" AND bucket_start >= ?");
			params.add(Timestamp.from(from));
		}
		if (to != null) {
			sql.append(inclusiveEnd ? " AND bucket_start <= ?" : " AND bucket_start < ?");
			params.add(Timestamp.from(to));
		}
		appendFilterConditions(sql, params, servers, valves, null, null, subnetQuery, null, null, clientTypes);
		sql.append(" GROUP BY asn, as_org ORDER BY asn ASC, reqs DESC");

		Map<Long, Map<String, Long>> perAsn = new LinkedHashMap<>();
		jdbcTemplate.query(Objects.requireNonNull(sql.toString()), rs -> {
			long asnVal = rs.getLong("asn");
			String org = rs.getString("as_org");
			long reqs = rs.getLong("reqs");
			if (org != null && !org.isBlank()) {
				perAsn.computeIfAbsent(asnVal, k -> new LinkedHashMap<>()).merge(org.trim(), reqs, Long::sum);
			}
		}, params.toArray());

		Map<Long, String> result = new LinkedHashMap<>();
		for (Map.Entry<Long, Map<String, Long>> entry : perAsn.entrySet()) {
			String formatted = formatMixedAsnLabel(entry.getValue());
			if (formatted != null) {
				result.put(entry.getKey(), formatted);
			}
		}
		return result;
	}

	/**
	 * Formats an ASN's organization label using the highest-volume {@code as_org} as primary name
	 * and appending up to 3 secondary names when multiple roles (e.g. datacenter + crawlers) share the ASN.
	 */
	public static String formatMixedAsnLabel(Map<String, Long> orgRequestCounts) {
		if (orgRequestCounts == null || orgRequestCounts.isEmpty()) {
			return null;
		}
		List<Map.Entry<String, Long>> sorted = new ArrayList<>(orgRequestCounts.entrySet());
		sorted.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));
		String primary = sorted.get(0).getKey();
		if (sorted.size() == 1) {
			return primary;
		}
		int maxOthers = 3;
		List<String> others = new ArrayList<>();
		for (int i = 1; i < sorted.size() && others.size() < maxOthers; i++) {
			others.add(sorted.get(i).getKey());
		}
		int remaining = sorted.size() - 1 - others.size();
		StringBuilder sb = new StringBuilder(primary).append(" (mixed: ").append(String.join(", ", others));
		if (remaining > 0) {
			sb.append(", +").append(remaining).append(" more");
		}
		sb.append(')');
		return sb.toString();
	}

	public record RawCompositionRow(
			ClientType clientType,
			long totalRequests,
			long blockedRequests,
			long markedRequests,
			int subnetCount
	) {
		public RawCompositionRow(
				ClientType clientType,
				long totalRequests,
				long blockedRequests,
				int subnetCount
		) {
			this(clientType, totalRequests, blockedRequests, 0L, subnetCount);
		}
	}

	public List<RawCompositionRow> findTrafficComposition(
			List<String> servers,
			List<String> valves,
			Instant from,
			Instant to
	) {
		StringBuilder sql = new StringBuilder("""
				SELECT
				    client_type,
				    SUM(total_requests) AS total_reqs,
				    SUM(blocked_requests) AS blocked_reqs,
				    SUM(COALESCE(marked_requests, 0)) AS marked_reqs,
				    COUNT(DISTINCT subnet_group) AS subnets_cnt
				FROM client_subnet_rollups
				WHERE 1=1
				""");
		List<Object> params = new ArrayList<>();
		appendFilterConditions(sql, params, servers, valves, from, to, null, null, null);
		sql.append(" GROUP BY client_type ORDER BY SUM(total_requests) DESC");

		return jdbcTemplate.query(Objects.requireNonNull(sql.toString()), (rs, rowNum) -> {
			String rawType = rs.getString("client_type");
			ClientType type = rawType != null ? ClientType.valueOf(rawType) : ClientType.UNKNOWN;
			return new RawCompositionRow(
					type,
					rs.getLong("total_reqs"),
					rs.getLong("blocked_reqs"),
					rs.getLong("marked_reqs"),
					rs.getInt("subnets_cnt")
			);
		}, params.toArray());
	}

	public record RawScatterCluster(
			String subnetGroup,
			long totalRequests,
			long activeRequests,
			long blockedRequests,
			long markedRequests,
			int distinctClients,
			int distinctUserAgents,
			Long asn,
			String asOrg,
			String countryCode,
			ClientType clientType,
			long returningRequests,
			long returningTrackedRequests,
			long authenticatedRequests,
			long authenticatedTrackedRequests
	) {
		public RawScatterCluster(
				String subnetGroup,
				long totalRequests,
				long activeRequests,
				long blockedRequests,
				long markedRequests,
				int distinctClients,
				int distinctUserAgents,
				Long asn,
				String asOrg,
				String countryCode,
				ClientType clientType,
				long returningRequests,
				long returningTrackedRequests
		) {
			this(subnetGroup, totalRequests, activeRequests, blockedRequests, markedRequests,
					distinctClients, distinctUserAgents, asn, asOrg, countryCode, clientType,
					returningRequests, returningTrackedRequests, 0L, 0L);
		}

		public RawScatterCluster(
				String subnetGroup,
				long totalRequests,
				long activeRequests,
				long blockedRequests,
				int distinctClients,
				Long asn,
				String asOrg,
				String countryCode,
				ClientType clientType
		) {
			this(subnetGroup, totalRequests, activeRequests, blockedRequests, 0L,
					distinctClients, 0, asn, asOrg, countryCode, clientType, 0L, 0L, 0L, 0L);
		}

		public Double returningRatio() {
			return returningTrackedRequests > 0
					? Math.round((returningRequests * 1000.0) / returningTrackedRequests) / 10.0
					: null;
		}

		public Double authenticatedRatio() {
			return authenticatedTrackedRequests > 0
					? Math.round((authenticatedRequests * 1000.0) / authenticatedTrackedRequests) / 10.0
					: null;
		}
	}

	public List<RawScatterCluster> findScatterClusters(
			List<String> servers,
			List<String> valves,
			Instant from,
			Instant to,
			int limit
	) {
		return findScatterClusters(servers, valves, from, to, "SUBNET", "ALL", "ALL", limit);
	}

	public List<RawScatterCluster> findScatterClusters(
			List<String> servers,
			List<String> valves,
			Instant from,
			Instant to,
			String groupBy,
			String trafficFilter,
			String authFilter,
			int limit
	) {
		boolean isAsn = "ASN".equalsIgnoreCase(groupBy);
		StringBuilder sql = new StringBuilder();
		List<Object> params = new ArrayList<>();

		if (isAsn) {
			sql.append("""
					SELECT
					    COALESCE('AS' || asn, 'AS-UNKNOWN') AS subnet_group,
					    SUM(total_requests) AS total_reqs,
					    SUM(active_requests) AS active_reqs,
					    SUM(blocked_requests) AS blocked_reqs,
					    SUM(COALESCE(marked_requests, 0)) AS marked_reqs,
					    SUM(distinct_clients) AS max_distinct_clients,
					    MAX(COALESCE(distinct_user_agents, 0)) AS max_distinct_uas,
					    asn,
					    MAX(as_org) AS as_org,
					    MAX(country_code) AS country_code,
					    MAX(client_type) AS client_type,
					    SUM(COALESCE(returning_requests, 0)) AS returning_reqs,
					    SUM(COALESCE(returning_tracked_requests, 0)) AS returning_tracked_reqs,
					    SUM(COALESCE(authenticated_requests, 0)) AS authenticated_reqs,
					    SUM(COALESCE(authenticated_tracked_requests, 0)) AS authenticated_tracked_reqs
					FROM (
					    SELECT
					        subnet_group,
					        asn,
					        MAX(as_org) AS as_org,
					        MAX(country_code) AS country_code,
					        MAX(client_type) AS client_type,
					        SUM(total_requests) AS total_requests,
					        SUM(active_requests) AS active_requests,
					        SUM(blocked_requests) AS blocked_requests,
					        SUM(COALESCE(marked_requests, 0)) AS marked_requests,
					        MAX(distinct_clients) AS distinct_clients,
					        MAX(COALESCE(distinct_user_agents, 0)) AS distinct_user_agents,
					        SUM(COALESCE(returning_requests, 0)) AS returning_requests,
					        SUM(COALESCE(returning_tracked_requests, 0)) AS returning_tracked_requests,
					        SUM(COALESCE(authenticated_requests, 0)) AS authenticated_requests,
					        SUM(COALESCE(authenticated_tracked_requests, 0)) AS authenticated_tracked_requests
					    FROM client_subnet_rollups
					    WHERE 1=1 AND asn IS NOT NULL AND asn > 0
					""");
			appendFilterConditions(sql, params, servers, valves, from, to, null, null, null);
			appendTrafficFilterCondition(sql, trafficFilter);
			sql.append("""
					    GROUP BY subnet_group, asn
					) sub
					GROUP BY asn
					HAVING SUM(total_requests) > 0
					""");
			appendAuthFilterHaving(sql, authFilter);
			sql.append(" ORDER BY SUM(blocked_requests) DESC, SUM(COALESCE(marked_requests, 0)) DESC, SUM(total_requests) DESC LIMIT ?");
			params.add(limit);
		} else {
			sql.append("""
					SELECT
					    subnet_group,
					    SUM(total_requests) AS total_reqs,
					    SUM(active_requests) AS active_reqs,
					    SUM(blocked_requests) AS blocked_reqs,
					    SUM(COALESCE(marked_requests, 0)) AS marked_reqs,
					    MAX(distinct_clients) AS max_distinct_clients,
					    MAX(COALESCE(distinct_user_agents, 0)) AS max_distinct_uas,
					    MAX(asn) AS asn,
					    MAX(as_org) AS as_org,
					    MAX(country_code) AS country_code,
					    MAX(client_type) AS client_type,
					    SUM(COALESCE(returning_requests, 0)) AS returning_reqs,
					    SUM(COALESCE(returning_tracked_requests, 0)) AS returning_tracked_reqs,
					    SUM(COALESCE(authenticated_requests, 0)) AS authenticated_reqs,
					    SUM(COALESCE(authenticated_tracked_requests, 0)) AS authenticated_tracked_reqs
					FROM client_subnet_rollups
					WHERE 1=1
					""");
			appendFilterConditions(sql, params, servers, valves, from, to, null, null, null);
			appendTrafficFilterCondition(sql, trafficFilter);
			sql.append(" GROUP BY subnet_group HAVING SUM(total_requests) > 0");
			appendAuthFilterHaving(sql, authFilter);
			sql.append(" ORDER BY SUM(blocked_requests) DESC, SUM(COALESCE(marked_requests, 0)) DESC, SUM(total_requests) DESC LIMIT ?");
			params.add(limit);
		}

		return jdbcTemplate.query(Objects.requireNonNull(sql.toString()), (rs, rowNum) -> {
			Long asnVal = rs.getObject("asn") != null ? rs.getLong("asn") : null;
			String rawType = rs.getString("client_type");
			ClientType type = rawType != null ? ClientType.valueOf(rawType) : ClientType.UNKNOWN;
			return new RawScatterCluster(
					rs.getString("subnet_group"),
					rs.getLong("total_reqs"),
					rs.getLong("active_reqs"),
					rs.getLong("blocked_reqs"),
					rs.getLong("marked_reqs"),
					rs.getInt("max_distinct_clients"),
					rs.getInt("max_distinct_uas"),
					asnVal,
					rs.getString("as_org"),
					rs.getString("country_code"),
					type,
					rs.getLong("returning_reqs"),
					rs.getLong("returning_tracked_reqs"),
					rs.getLong("authenticated_reqs"),
					rs.getLong("authenticated_tracked_reqs")
			);
		}, params.toArray());
	}

	public int deleteOlderThan(Instant cutoff) {
		String sql = "DELETE FROM client_subnet_rollups WHERE bucket_start < ?";
		return jdbcTemplate.update(sql, Timestamp.from(cutoff));
	}

	/**
	 * Deletes low-activity, benign subnet rollups older than the specified cutoff.
	 * Only purges records that have zero security incidents (blocked = 0 and marked = 0)
	 * and total request counts <= maxRequests.
	 *
	 * @param cutoff      Threshold timestamp before which eligible rollups are deleted
	 * @param maxRequests Maximum total_requests threshold (inclusive, e.g. 5)
	 * @return Number of deleted rollup rows
	 */
	public int deleteLowActivityOlderThan(Instant cutoff, long maxRequests) {
		String sql = "DELETE FROM client_subnet_rollups WHERE bucket_start < ? AND blocked_requests = 0 AND COALESCE(marked_requests, 0) = 0 AND total_requests <= ?";
		return jdbcTemplate.update(sql, Timestamp.from(cutoff), maxRequests);
	}

	private void appendFilterConditions(
			StringBuilder sql,
			List<Object> params,
			List<String> servers,
			List<String> valves,
			Instant from,
			Instant to,
			String subnetQuery,
			Long asn,
			List<String> clientTypes
	) {
		appendFilterConditions(sql, params, servers, valves, from, to, subnetQuery, asn, null, clientTypes);
	}

	private void appendFilterConditions(
			StringBuilder sql,
			List<Object> params,
			List<String> servers,
			List<String> valves,
			Instant from,
			Instant to,
			String subnetQuery,
			Long asn,
			String asOrg,
			List<String> clientTypes
	) {
		if (servers != null && !servers.isEmpty()) {
			sql.append(" AND server_id IN (")
					.append(String.join(",", Collections.nCopies(servers.size(), "?")))
					.append(")");
			params.addAll(servers);
		}
		if (valves != null && !valves.isEmpty()) {
			sql.append(" AND valve_name IN (")
					.append(String.join(",", Collections.nCopies(valves.size(), "?")))
					.append(")");
			params.addAll(valves);
		}
		if (from != null) {
			sql.append(" AND bucket_start >= ?");
			params.add(Timestamp.from(from));
		}
		if (to != null) {
			sql.append(" AND bucket_start < ?");
			params.add(Timestamp.from(to));
		}
		if (subnetQuery != null && !subnetQuery.trim().isEmpty()) {
			sql.append(" AND (subnet_group LIKE ? OR LOWER(as_org) LIKE LOWER(?))");
			params.add("%" + subnetQuery.trim() + "%");
			params.add("%" + subnetQuery.trim() + "%");
		}
		if (asn != null) {
			sql.append(" AND asn = ?");
			params.add(asn);
		} else if (asOrg != null && !asOrg.isBlank()) {
			sql.append(" AND LOWER(as_org) LIKE LOWER(?)");
			params.add("%" + asOrg.trim() + "%");
		}
		if (clientTypes != null && !clientTypes.isEmpty()) {
			sql.append(" AND client_type IN (")
					.append(String.join(",", Collections.nCopies(clientTypes.size(), "?")))
					.append(")");
			params.addAll(clientTypes);
		}
	}

	private void appendTrafficFilterCondition(StringBuilder sql, String trafficFilter) {
		if (trafficFilter == null || trafficFilter.isBlank() || "ALL".equalsIgnoreCase(trafficFilter.trim())) {
			return;
		}
		String normalized = trafficFilter.trim().toUpperCase();
		switch (normalized) {
			case "EXCLUDE_BOTS" -> sql.append(" AND client_type NOT IN ('SEARCH_ENGINE', 'AI_CRAWLER')");
			case "RESIDENTIAL_ONLY" -> sql.append(" AND client_type = 'RESIDENTIAL'");
			case "DATACENTER_ONLY" -> sql.append(" AND client_type = 'DATACENTER'");
			case "VERIFIED_BOTS_ONLY" -> sql.append(" AND client_type IN ('SEARCH_ENGINE', 'AI_CRAWLER')");
		}
	}

	private void appendAuthFilterHaving(StringBuilder sql, String authFilter) {
		if (authFilter == null || authFilter.isBlank() || "ALL".equalsIgnoreCase(authFilter.trim())) {
			return;
		}
		String normalized = authFilter.trim().toUpperCase();
		if ("NO_LOGINS".equals(normalized) || "NO_LOGINS_ONLY".equals(normalized) || "ZERO_LOGINS".equals(normalized)) {
			sql.append(" AND SUM(COALESCE(authenticated_requests, 0)) = 0");
		} else if ("WITH_LOGINS".equals(normalized) || "LOGINS_ONLY".equals(normalized)) {
			sql.append(" AND SUM(COALESCE(authenticated_requests, 0)) > 0");
		}
	}

	public List<org.henbru.antidos.collector.model.AsnHourlyPoint> findAsnHourlyPoints(long asn, Instant from, Instant to) {
		String serverAgg = isPostgres ? "STRING_AGG(DISTINCT server_id, ',')" : "GROUP_CONCAT(DISTINCT server_id)";
		String sql = """
				SELECT
				    bucket_start,
				    COUNT(DISTINCT subnet_group) AS subnets,
				    SUM(total_requests) AS total_reqs,
				    SUM(blocked_requests) AS blocked_reqs,
				    SUM(COALESCE(marked_requests, 0)) AS marked_reqs,
				    SUM(COALESCE(returning_requests, 0)) AS ret_reqs,
				    SUM(COALESCE(authenticated_requests, 0)) AS auth_reqs,
				    SUM(COALESCE(distinct_clients, 1)) AS distinct_clients,
				""" + "    " + serverAgg + """
				     AS servers
				FROM client_subnet_rollups
				WHERE asn = ? AND bucket_start >= ? AND bucket_start <= ?
				GROUP BY bucket_start
				ORDER BY bucket_start DESC
				""";

		java.time.format.DateTimeFormatter dtf = java.time.format.DateTimeFormatter.ofPattern("dd.MM. HH:mm")
				.withZone(java.time.ZoneId.systemDefault());

		return jdbcTemplate.query(sql, (rs, rowNum) -> {
			Instant bStart = rs.getTimestamp("bucket_start").toInstant();
			long totalReqs = rs.getLong("total_reqs");
			int subnets = rs.getInt("subnets");
			long blockedReqs = rs.getLong("blocked_reqs");
			long markedReqs = rs.getLong("marked_reqs");
			long retReqs = rs.getLong("ret_reqs");
			long authReqs = rs.getLong("auth_reqs");
			long distinctClients = rs.getLong("distinct_clients");
			String serversStr = rs.getString("servers");
			List<String> serverList = (serversStr != null && !serversStr.isBlank())
					? List.of(serversStr.split(","))
					: List.of();

			double retPct = totalReqs > 0 ? (retReqs * 100.0 / totalReqs) : 0.0;
			double blockPct = totalReqs > 0 ? (blockedReqs * 100.0 / totalReqs) : 0.0;

			return new org.henbru.antidos.collector.model.AsnHourlyPoint(
					bStart,
					dtf.format(bStart),
					totalReqs,
					subnets,
					retReqs,
					Math.round(retPct * 10.0) / 10.0,
					authReqs,
					blockedReqs,
					Math.round(blockPct * 10.0) / 10.0,
					markedReqs,
					distinctClients,
					serverList
			);
		}, asn, Timestamp.from(from), Timestamp.from(to));
	}

	public List<org.henbru.antidos.collector.model.AsnSubnetSummary> findAsnTopSubnets(long asn, Instant from, Instant to, int limit) {
		String sql = """
				SELECT
				    subnet_group,
				    MAX(country_code) AS country_code,
				    MAX(client_type) AS client_type,
				    SUM(total_requests) AS sub_total,
				    SUM(blocked_requests) AS sub_blocked,
				    SUM(COALESCE(marked_requests, 0)) AS sub_marked,
				    SUM(COALESCE(returning_requests, 0)) AS sub_returning,
				    SUM(COALESCE(authenticated_requests, 0)) AS sub_auth,
				    SUM(COALESCE(distinct_clients, 1)) AS sub_clients
				FROM client_subnet_rollups
				WHERE asn = ? AND bucket_start >= ? AND bucket_start <= ?
				GROUP BY subnet_group
				ORDER BY sub_total DESC
				LIMIT ?
				""";

		return jdbcTemplate.query(sql, (rs, rowNum) -> {
			long total = rs.getLong("sub_total");
			long ret = rs.getLong("sub_returning");
			double retPct = total > 0 ? (ret * 100.0 / total) : 0.0;
			String rawType = rs.getString("client_type");
			ClientType ct = rawType != null ? ClientType.valueOf(rawType) : ClientType.UNKNOWN;

			return new org.henbru.antidos.collector.model.AsnSubnetSummary(
					rs.getString("subnet_group"),
					total,
					rs.getLong("sub_blocked"),
					rs.getLong("sub_marked"),
					ret,
					Math.round(retPct * 10.0) / 10.0,
					rs.getLong("sub_auth"),
					rs.getLong("sub_clients"),
					rs.getString("country_code"),
					ct
			);
		}, asn, Timestamp.from(from), Timestamp.from(to), Math.max(1, limit));
	}

	public record AsnMeta(String asOrg, String countryCode, ClientType clientType) {}

	public AsnMeta findAsnMeta(long asn) {
		String sql = """
				SELECT
				    MAX(as_org) AS as_org,
				    MAX(country_code) AS country_code,
				    MAX(client_type) AS client_type
				FROM client_subnet_rollups
				WHERE asn = ?
				""";
		try {
			return jdbcTemplate.queryForObject(sql, (rs, rowNum) -> {
				String rawType = rs.getString("client_type");
				ClientType ct = rawType != null ? ClientType.valueOf(rawType) : ClientType.UNKNOWN;
				return new AsnMeta(rs.getString("as_org"), rs.getString("country_code"), ct);
			}, asn);
		} catch (Exception e) {
			return new AsnMeta("Unknown ASN", null, ClientType.UNKNOWN);
		}
	}
}
