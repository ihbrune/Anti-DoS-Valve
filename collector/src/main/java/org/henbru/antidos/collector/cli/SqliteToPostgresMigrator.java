package org.henbru.antidos.collector.cli;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Collectors;
import org.flywaydb.core.Flyway;
import org.sqlite.SQLiteConfig;

/**
 * Standalone CLI migrator that transfers data from a local SQLite collector database
 * into a PostgreSQL collector database, supporting both initial full migrations and
 * idempotent delta synchronizations based on natural unique keys.
 */
public class SqliteToPostgresMigrator {

	public enum MigrationMode {
		FULL,
		DELTA;

		public static MigrationMode fromString(String value) {
			if (value == null || value.isBlank()) {
				return FULL;
			}
			return switch (value.trim().toLowerCase(Locale.ROOT)) {
				case "full" -> FULL;
				case "delta" -> DELTA;
				default -> throw new IllegalArgumentException(
						"Unknown migration mode '" + value + "'. Valid values: full, delta");
			};
		}
	}

	public enum MigrationScope {
		ALL,
		KNOWLEDGE;

		public static MigrationScope fromString(String value) {
			if (value == null || value.isBlank()) {
				return ALL;
			}
			return switch (value.trim().toLowerCase(Locale.ROOT)) {
				case "all" -> ALL;
				case "knowledge", "config" -> KNOWLEDGE;
				default -> throw new IllegalArgumentException(
						"Unknown migration scope '" + value + "'. Valid values: all, knowledge");
			};
		}
	}

	public record MigrationConfig(
			String source,
			String targetUrl,
			String targetUser,
			String targetPassword,
			MigrationMode mode,
			MigrationScope scope,
			boolean truncate,
			boolean skipEvents,
			boolean dryRun,
			int batchSize) {

		public MigrationConfig {
			if (batchSize < 1 || batchSize > 10_000) {
				throw new IllegalArgumentException("--batch-size must be between 1 and 10000.");
			}
		}
	}

	public record TableResult(
			String tableName,
			long sourceRows,
			long migratedRows,
			String status,
			String detail) {
	}

	public record MigrationReport(
			MigrationMode mode,
			MigrationScope scope,
			boolean dryRun,
			List<TableResult> tableResults,
			long totalMigratedRows,
			long elapsedMillis) {
	}

	record ColumnMeta(
			String name,
			String pgTypeName,
			int jdbcType,
			boolean nullable,
			boolean isSerialNextVal) {
	}

	record ForeignKeyMeta(
			String fkColumn,
			String pkTable,
			String pkColumn) {
	}

	record TableMeta(
			String name,
			List<ColumnMeta> columns,
			List<String> primaryKeyColumns,
			List<List<String>> uniqueConstraints,
			List<ForeignKeyMeta> foreignKeys) {
	}

	static final Set<String> KNOWLEDGE_TABLES = Set.of(
			"system_settings",
			"monitored_valves",
			"network_annotations",
			"daily_reports",
			"daily_report_notes",
			"mitigation_rules",
			"mitigation_ua_rules",
			"crawler_feeds",
			"intel_source",
			"asn_info");

	static final Set<String> EVENT_LOG_TABLES = Set.of(
			"client_events",
			"poll_event_log");

	private static final Set<String> IGNORED_TABLES = Set.of(
			"flyway_schema_history");

	public interface MigrationProgressListener {
		MigrationProgressListener NOOP = new MigrationProgressListener() {};

		default void onPhase(String message) {}

		default void onTableStart(int index, int totalTables, String tableName, long sourceRows) {}

		default void onTableProgress(String tableName, long processedRows, long totalRows, long elapsedMs) {}

		default void onTableComplete(TableResult result, long elapsedMs) {}
	}

	public MigrationReport migrate(MigrationConfig config) throws SQLException {
		return migrate(config, MigrationProgressListener.NOOP);
	}

	public MigrationReport migrate(MigrationConfig config, MigrationProgressListener progress) throws SQLException {
		MigrationProgressListener listener = progress != null ? progress : MigrationProgressListener.NOOP;
		long startedAt = System.currentTimeMillis();
		String sourceJdbcUrl = resolveSqliteJdbcUrl(config.source());
		validateTargetUrl(config.targetUrl());

		if (!config.dryRun()) {
			listener.onPhase("Initializing target PostgreSQL schema via Flyway...");
			ensurePostgresSchemaWithFlyway(config);
		}

		SQLiteConfig sqliteConfig = new SQLiteConfig();
		sqliteConfig.setReadOnly(true);
		sqliteConfig.setBusyTimeout(60_000);

		Properties pgProps = new Properties();
		if (config.targetUser() != null && !config.targetUser().isBlank()) {
			pgProps.setProperty("user", config.targetUser());
		}
		if (config.targetPassword() != null) {
			pgProps.setProperty("password", config.targetPassword());
		}
		if (!config.targetUrl().contains("reWriteBatchedInserts")) {
			pgProps.setProperty("reWriteBatchedInserts", "true");
		}

		listener.onPhase("Connecting to SQLite and PostgreSQL databases...");
		try (Connection sqliteConn = DriverManager.getConnection(sourceJdbcUrl, sqliteConfig.toProperties());
				Connection pgConn = DriverManager.getConnection(config.targetUrl(), pgProps)) {

			if (!hasFlywayHistory(pgConn)) {
				if (config.dryRun()) {
					throw new IllegalStateException(
							"Target PostgreSQL database is not initialized yet. Run without --dry-run to initialize schema via Flyway first.");
				}
			}

			listener.onPhase("Discovering tables and foreign-key dependencies...");
			List<String> orderedTables = discoverTopologicallySortedTables(pgConn);
			Set<String> sqliteTables = listSqliteTables(sqliteConn);

			if (config.mode() == MigrationMode.FULL && !config.dryRun() && !config.truncate()) {
				listener.onPhase("Checking that target PostgreSQL tables are empty...");
				ensureTargetTablesEmpty(pgConn, orderedTables, sqliteTables, config);
			}

			if (config.mode() == MigrationMode.FULL && config.truncate() && !config.dryRun()) {
				listener.onPhase("Truncating target PostgreSQL tables...");
				truncateTargetTables(pgConn, orderedTables);
			}

			List<String> candidateTables = orderedTables.stream()
					.filter(t -> !IGNORED_TABLES.contains(t))
					.toList();
			int totalTables = candidateTables.size();
			List<TableResult> results = new ArrayList<>();
			long totalMigrated = 0;

			for (int idx = 0; idx < totalTables; idx++) {
				String tableName = candidateTables.get(idx);
				int tableIndex = idx + 1;

				if (!sqliteTables.contains(tableName)) {
					TableResult skipped = new TableResult(tableName, 0, 0, "SKIPPED", "not present in source SQLite");
					results.add(skipped);
					listener.onTableComplete(skipped, 0);
					continue;
				}
				if (config.scope() == MigrationScope.KNOWLEDGE && !KNOWLEDGE_TABLES.contains(tableName)) {
					TableResult skipped = new TableResult(tableName, 0, 0, "SKIPPED", "excluded by --scope knowledge");
					results.add(skipped);
					listener.onTableComplete(skipped, 0);
					continue;
				}
				if (config.skipEvents() && EVENT_LOG_TABLES.contains(tableName)) {
					TableResult skipped = new TableResult(tableName, 0, 0, "SKIPPED", "excluded by --skip-events");
					results.add(skipped);
					listener.onTableComplete(skipped, 0);
					continue;
				}

				long tableStart = System.currentTimeMillis();
				TableMeta pgMeta = loadPostgresTableMeta(pgConn, tableName);
				Set<String> sqliteCols = listSqliteColumns(sqliteConn, tableName);
				long sourceCount = countRows(sqliteConn, tableName);
				listener.onTableStart(tableIndex, totalTables, tableName, sourceCount);

				TableResult result = config.mode() == MigrationMode.FULL
						? migrateTableFull(sqliteConn, pgConn, pgMeta, sqliteCols, sqliteTables, sourceCount, config, listener)
						: migrateTableDelta(sqliteConn, pgConn, pgMeta, sqliteCols, sqliteTables, sourceCount, config, listener);
				results.add(result);
				totalMigrated += result.migratedRows();
				listener.onTableComplete(result, System.currentTimeMillis() - tableStart);
			}

			long elapsed = System.currentTimeMillis() - startedAt;
			return new MigrationReport(
					config.mode(),
					config.scope(),
					config.dryRun(),
					results,
					totalMigrated,
					elapsed);
		}
	}

	private void ensurePostgresSchemaWithFlyway(MigrationConfig config) {
		Flyway flyway = Flyway.configure()
				.dataSource(config.targetUrl(), config.targetUser(), config.targetPassword())
				.locations("classpath:db/migration/postgresql")
				.baselineOnMigrate(true)
				.load();
		flyway.migrate();
	}

	static String resolveSqliteJdbcUrl(String source) {
		if (source == null || source.isBlank()) {
			throw new IllegalArgumentException("Missing required option --source <sqlite-db-path>");
		}
		String trimmed = source.trim();
		if (trimmed.startsWith("jdbc:sqlite:")) {
			return trimmed;
		}
		Path path = Path.of(trimmed);
		if (!Files.exists(path)) {
			throw new IllegalArgumentException("Source SQLite database file does not exist: " + path.toAbsolutePath());
		}
		return "jdbc:sqlite:" + path.toAbsolutePath();
	}

	static void validateTargetUrl(String targetUrl) {
		if (targetUrl == null || targetUrl.isBlank()) {
			throw new IllegalArgumentException("Missing required option --target <postgresql-jdbc-url>");
		}
		if (!targetUrl.trim().startsWith("jdbc:postgresql:")) {
			throw new IllegalArgumentException(
					"Target URL must be a PostgreSQL JDBC URL (jdbc:postgresql://...): " + targetUrl);
		}
	}

	private boolean hasFlywayHistory(Connection pgConn) throws SQLException {
		DatabaseMetaData meta = pgConn.getMetaData();
		try (ResultSet rs = meta.getTables(null, "public", "flyway_schema_history", new String[]{"TABLE"})) {
			return rs.next();
		}
	}

	private void ensureTargetTablesEmpty(
			Connection pgConn,
			List<String> orderedTables,
			Set<String> sqliteTables,
			MigrationConfig config) throws SQLException {
		List<String> nonEmpty = new ArrayList<>();
		for (String table : orderedTables) {
			if (IGNORED_TABLES.contains(table) || !sqliteTables.contains(table)) {
				continue;
			}
			if (config.scope() == MigrationScope.KNOWLEDGE && !KNOWLEDGE_TABLES.contains(table)) {
				continue;
			}
			if (config.skipEvents() && EVENT_LOG_TABLES.contains(table)) {
				continue;
			}
			if (hasAnyRow(pgConn, table)) {
				nonEmpty.add(table);
			}
		}
		if (!nonEmpty.isEmpty()) {
			throw new IllegalStateException(
					"Target PostgreSQL database already contains data in tables: " + String.join(", ", nonEmpty)
							+ ". Use --truncate to wipe target tables before a full migration, or use --mode delta to upsert.");
		}
	}

	private void truncateTargetTables(Connection pgConn, List<String> orderedTables) throws SQLException {
		List<String> toTruncate = orderedTables.stream()
				.filter(t -> !IGNORED_TABLES.contains(t))
				.map(SqliteToPostgresMigrator::quoteIdentifier)
				.toList();
		if (toTruncate.isEmpty()) {
			return;
		}
		String sql = "TRUNCATE TABLE " + String.join(", ", toTruncate) + " RESTART IDENTITY CASCADE";
		try (Statement stmt = pgConn.createStatement()) {
			stmt.execute(sql);
		}
	}

	private TableResult migrateTableFull(
			Connection sqliteConn,
			Connection pgConn,
			TableMeta pgMeta,
			Set<String> sqliteCols,
			Set<String> sqliteTables,
			long sourceCount,
			MigrationConfig config,
			MigrationProgressListener listener) throws SQLException {
		List<ColumnMeta> sharedCols = pgMeta.columns().stream()
				.filter(c -> sqliteCols.contains(c.name()))
				.toList();

		if (sharedCols.isEmpty()) {
			return new TableResult(pgMeta.name(), sourceCount, 0, "SKIPPED", "no matching columns");
		}
		if (config.dryRun() || sourceCount == 0) {
			String status = config.dryRun() ? "DRY_RUN" : "OK";
			return new TableResult(pgMeta.name(), sourceCount, 0, status, "full insert");
		}

		String colList = sharedCols.stream()
				.map(c -> quoteIdentifier(c.name()))
				.collect(Collectors.joining(", "));
		String placeholders = String.join(", ", Collections.nCopies(sharedCols.size(), "?"));
		String selectSql = buildSqliteSelectSql(pgMeta.name(), sharedCols, pgMeta, sqliteTables, sqliteCols);
		String insertSql = "INSERT INTO " + quoteIdentifier(pgMeta.name())
				+ " (" + colList + ") VALUES (" + placeholders + ")";

		long migrated = executeBatchCopy(
				sqliteConn, pgConn, pgMeta.name(), selectSql, insertSql,
				sharedCols, config.batchSize(), sourceCount, listener);
		resetSequences(pgConn, pgMeta);
		long skippedOrphans = Math.max(0L, sourceCount - migrated);
		String detail = skippedOrphans > 0
				? "full insert (skipped " + skippedOrphans + " orphan rows)"
				: "full insert";
		return new TableResult(pgMeta.name(), sourceCount, migrated, "OK", detail);
	}

	private TableResult migrateTableDelta(
			Connection sqliteConn,
			Connection pgConn,
			TableMeta pgMeta,
			Set<String> sqliteCols,
			Set<String> sqliteTables,
			long sourceCount,
			MigrationConfig config,
			MigrationProgressListener listener) throws SQLException {
		ConflictStrategy strategy = resolveDeltaConflictStrategy(pgMeta, sqliteCols);
		if (strategy == null) {
			return new TableResult(
					pgMeta.name(),
					sourceCount,
					0,
					"SKIPPED",
					"no natural unique key for safe delta upsert");
		}

		List<ColumnMeta> insertCols = pgMeta.columns().stream()
				.filter(c -> sqliteCols.contains(c.name()))
				.filter(c -> !(strategy.omitSurrogateSerial() && c.isSerialNextVal()))
				.toList();

		if (insertCols.isEmpty()) {
			return new TableResult(pgMeta.name(), sourceCount, 0, "SKIPPED", "no matching columns");
		}

		String conflictColsFormatted = strategy.conflictColumns().stream()
				.map(SqliteToPostgresMigrator::quoteIdentifier)
				.collect(Collectors.joining(", "));

		if (config.dryRun() || sourceCount == 0) {
			String status = config.dryRun() ? "DRY_RUN" : "OK";
			return new TableResult(
					pgMeta.name(),
					sourceCount,
					0,
					status,
					"upsert on (" + String.join(", ", strategy.conflictColumns()) + ")");
		}

		String selectCols = insertCols.stream()
				.map(c -> quoteIdentifier(c.name()))
				.collect(Collectors.joining(", "));
		String placeholders = String.join(", ", Collections.nCopies(insertCols.size(), "?"));

		Set<String> conflictSet = new HashSet<>(strategy.conflictColumns());
		List<ColumnMeta> updateCols = insertCols.stream()
				.filter(c -> !conflictSet.contains(c.name()))
				.toList();

		StringBuilder upsertSql = new StringBuilder();
		upsertSql.append("INSERT INTO ").append(quoteIdentifier(pgMeta.name()))
				.append(" (").append(selectCols).append(") VALUES (").append(placeholders).append(")")
				.append(" ON CONFLICT (").append(conflictColsFormatted).append(")");

		if (updateCols.isEmpty()) {
			upsertSql.append(" DO NOTHING");
		} else {
			upsertSql.append(" DO UPDATE SET ");
			upsertSql.append(updateCols.stream()
					.map(c -> quoteIdentifier(c.name()) + " = EXCLUDED." + quoteIdentifier(c.name()))
					.collect(Collectors.joining(", ")));

			boolean hasUpdatedAt = insertCols.stream().anyMatch(c -> "updated_at".equals(c.name()));
			if (hasUpdatedAt) {
				String qualifiedTable = quoteIdentifier(pgMeta.name());
				upsertSql.append(" WHERE ").append(qualifiedTable).append(".\"updated_at\" IS NULL OR EXCLUDED.\"updated_at\" >= ")
						.append(qualifiedTable).append(".\"updated_at\"");
			}
		}

		String selectSql = buildSqliteSelectSql(pgMeta.name(), insertCols, pgMeta, sqliteTables, sqliteCols);
		long migrated = executeBatchCopy(
				sqliteConn, pgConn, pgMeta.name(), selectSql, upsertSql.toString(),
				insertCols, config.batchSize(), sourceCount, listener);
		resetSequences(pgConn, pgMeta);
		long skippedOrphans = Math.max(0L, sourceCount - migrated);
		String baseDetail = "upsert on (" + String.join(", ", strategy.conflictColumns()) + ")";
		String detail = skippedOrphans > 0
				? baseDetail + " (skipped " + skippedOrphans + " orphan rows)"
				: baseDetail;
		return new TableResult(
				pgMeta.name(),
				sourceCount,
				migrated,
				"OK",
				detail);
	}

	static String buildSqliteSelectSql(
			String tableName,
			List<ColumnMeta> cols,
			TableMeta pgMeta,
			Set<String> sqliteTables,
			Set<String> sqliteCols) {
		String colList = cols.stream()
				.map(c -> "t." + quoteIdentifier(c.name()))
				.collect(Collectors.joining(", "));
		StringBuilder sql = new StringBuilder();
		sql.append("SELECT ").append(colList).append(" FROM ").append(quoteIdentifier(tableName)).append(" t");

		List<String> fkPredicates = new ArrayList<>();
		if (pgMeta.foreignKeys() != null) {
			for (ForeignKeyMeta fk : pgMeta.foreignKeys()) {
				if (sqliteCols.contains(fk.fkColumn()) && sqliteTables.contains(fk.pkTable())) {
					String fkRef = "t." + quoteIdentifier(fk.fkColumn());
					fkPredicates.add("(" + fkRef + " IS NULL OR EXISTS (SELECT 1 FROM "
							+ quoteIdentifier(fk.pkTable()) + " p WHERE p."
							+ quoteIdentifier(fk.pkColumn()) + " = " + fkRef + "))");
				}
			}
		}
		if (!fkPredicates.isEmpty()) {
			sql.append(" WHERE ").append(String.join(" AND ", fkPredicates));
		}
		return sql.toString();
	}

	record ConflictStrategy(List<String> conflictColumns, boolean omitSurrogateSerial) {
	}

	static ConflictStrategy resolveDeltaConflictStrategy(TableMeta pgMeta, Set<String> sqliteCols) {
		for (List<String> uniqueCols : pgMeta.uniqueConstraints()) {
			if (!uniqueCols.isEmpty() && sqliteCols.containsAll(uniqueCols)) {
				boolean hasSurrogatePk = pgMeta.primaryKeyColumns().size() == 1
						&& pgMeta.columns().stream().anyMatch(
								c -> c.name().equals(pgMeta.primaryKeyColumns().get(0)) && c.isSerialNextVal());
				return new ConflictStrategy(uniqueCols, hasSurrogatePk);
			}
		}

		if (!pgMeta.primaryKeyColumns().isEmpty() && sqliteCols.containsAll(pgMeta.primaryKeyColumns())) {
			boolean pkIsSurrogate = pgMeta.primaryKeyColumns().size() == 1
					&& pgMeta.columns().stream().anyMatch(
							c -> c.name().equals(pgMeta.primaryKeyColumns().get(0)) && c.isSerialNextVal());
			if (!pkIsSurrogate) {
				return new ConflictStrategy(pgMeta.primaryKeyColumns(), false);
			}
		}

		return null;
	}

	private long executeBatchCopy(
			Connection sqliteConn,
			Connection pgConn,
			String tableName,
			String selectSql,
			String insertSql,
			List<ColumnMeta> columns,
			int batchSize,
			long totalRows,
			MigrationProgressListener listener) throws SQLException {
		boolean previousAutoCommit = pgConn.getAutoCommit();
		pgConn.setAutoCommit(false);
		long count = 0;
		long copyStart = System.currentTimeMillis();
		long lastProgressReport = copyStart;
		try (Statement selectStmt = sqliteConn.createStatement();
				ResultSet rs = selectStmt.executeQuery(selectSql);
				PreparedStatement insertPs = pgConn.prepareStatement(insertSql)) {
			int pending = 0;
			while (rs.next()) {
				for (int i = 0; i < columns.size(); i++) {
					Object val = rs.getObject(i + 1);
					bindParameter(insertPs, i + 1, val, columns.get(i));
				}
				insertPs.addBatch();
				pending++;
				count++;
				if (pending >= batchSize) {
					insertPs.executeBatch();
					pending = 0;
					long now = System.currentTimeMillis();
					if (now - lastProgressReport >= 2_000) {
						listener.onTableProgress(tableName, count, totalRows, now - copyStart);
						lastProgressReport = now;
					}
				}
			}
			if (pending > 0) {
				insertPs.executeBatch();
			}
			pgConn.commit();
			return count;
		} catch (SQLException e) {
			try {
				pgConn.rollback();
			} catch (SQLException rollbackEx) {
				e.addSuppressed(rollbackEx);
			}
			throw e;
		} finally {
			pgConn.setAutoCommit(previousAutoCommit);
		}
	}

	static void bindParameter(PreparedStatement ps, int index, Object rawValue, ColumnMeta col) throws SQLException {
		if (rawValue == null) {
			ps.setNull(index, col.jdbcType());
			return;
		}

		String pgType = col.pgTypeName().toLowerCase(Locale.ROOT);
		if ("bool".equals(pgType) || "boolean".equals(pgType)
				|| col.jdbcType() == Types.BOOLEAN || col.jdbcType() == Types.BIT) {
			ps.setBoolean(index, toBoolean(rawValue));
			return;
		}

		if (pgType.contains("timestamp")
				|| col.jdbcType() == Types.TIMESTAMP
				|| col.jdbcType() == Types.TIMESTAMP_WITH_TIMEZONE) {
			ps.setTimestamp(index, toTimestamp(rawValue));
			return;
		}

		if ("int2".equals(pgType) || col.jdbcType() == Types.SMALLINT) {
			ps.setShort(index, toNumber(rawValue).shortValue());
			return;
		}

		if ("int4".equals(pgType) || col.jdbcType() == Types.INTEGER) {
			ps.setInt(index, toNumber(rawValue).intValue());
			return;
		}

		if ("int8".equals(pgType) || col.jdbcType() == Types.BIGINT) {
			ps.setLong(index, toNumber(rawValue).longValue());
			return;
		}

		if ("float4".equals(pgType) || col.jdbcType() == Types.REAL) {
			ps.setFloat(index, toNumber(rawValue).floatValue());
			return;
		}

		if ("float8".equals(pgType) || col.jdbcType() == Types.DOUBLE || col.jdbcType() == Types.FLOAT) {
			ps.setDouble(index, toNumber(rawValue).doubleValue());
			return;
		}

		if (rawValue instanceof byte[] bytes) {
			ps.setBytes(index, bytes);
			return;
		}

		ps.setString(index, rawValue.toString());
	}

	static boolean toBoolean(Object rawValue) {
		if (rawValue instanceof Boolean b) {
			return b;
		}
		if (rawValue instanceof Number n) {
			return n.longValue() != 0L;
		}
		String s = rawValue.toString().trim().toLowerCase(Locale.ROOT);
		return "1".equals(s) || "true".equals(s) || "t".equals(s) || "yes".equals(s);
	}

	static Timestamp toTimestamp(Object rawValue) {
		if (rawValue instanceof Timestamp ts) {
			return ts;
		}
		if (rawValue instanceof Number n) {
			return new Timestamp(n.longValue());
		}
		String s = rawValue.toString().trim();
		if (s.matches("-?\\d+")) {
			return new Timestamp(Long.parseLong(s));
		}
		try {
			return Timestamp.from(Instant.parse(s));
		} catch (Exception ignored) {
		}
		String normalized = s.contains("T") ? s : s.replace(' ', 'T');
		return Timestamp.valueOf(LocalDateTime.parse(normalized));
	}

	private static Number toNumber(Object rawValue) {
		if (rawValue instanceof Number n) {
			return n;
		}
		if (rawValue instanceof Boolean b) {
			return b ? 1 : 0;
		}
		String s = rawValue.toString().trim();
		if (s.contains(".")) {
			return Double.parseDouble(s);
		}
		return Long.parseLong(s);
	}

	private void resetSequences(Connection pgConn, TableMeta pgMeta) throws SQLException {
		for (ColumnMeta col : pgMeta.columns()) {
			if (!col.isSerialNextVal()) {
				continue;
			}
			String seqSql = "SELECT setval(pg_get_serial_sequence(?, ?), "
					+ "COALESCE((SELECT MAX(" + quoteIdentifier(col.name()) + ") FROM " + quoteIdentifier(pgMeta.name()) + "), 1), "
					+ "EXISTS (SELECT 1 FROM " + quoteIdentifier(pgMeta.name()) + "))";
			try (PreparedStatement ps = pgConn.prepareStatement(seqSql)) {
				ps.setString(1, "public." + pgMeta.name());
				ps.setString(2, col.name());
				ps.execute();
			}
		}
	}

	private List<String> discoverTopologicallySortedTables(Connection pgConn) throws SQLException {
		DatabaseMetaData meta = pgConn.getMetaData();
		List<String> allTables = new ArrayList<>();
		try (ResultSet rs = meta.getTables(null, "public", "%", new String[]{"TABLE"})) {
			while (rs.next()) {
				String name = rs.getString("TABLE_NAME");
				if (name != null && !IGNORED_TABLES.contains(name)) {
					allTables.add(name);
				}
			}
		}
		Collections.sort(allTables);

		Map<String, Set<String>> dependencies = new HashMap<>();
		Map<String, Set<String>> dependents = new HashMap<>();
		for (String t : allTables) {
			dependencies.put(t, new LinkedHashSet<>());
			dependents.put(t, new LinkedHashSet<>());
		}

		for (String table : allTables) {
			try (ResultSet fkRs = meta.getImportedKeys(null, "public", table)) {
				while (fkRs.next()) {
					String parent = fkRs.getString("PKTABLE_NAME");
					if (parent != null && !parent.equals(table) && dependencies.containsKey(parent)) {
						dependencies.get(table).add(parent);
						dependents.get(parent).add(table);
					}
				}
			}
		}

		Deque<String> queue = new ArrayDeque<>();
		Map<String, Integer> inDegree = new HashMap<>();
		for (String t : allTables) {
			int deg = dependencies.get(t).size();
			inDegree.put(t, deg);
			if (deg == 0) {
				queue.add(t);
			}
		}

		List<String> sorted = new ArrayList<>(allTables.size());
		while (!queue.isEmpty()) {
			String current = queue.poll();
			sorted.add(current);
			for (String child : dependents.get(current)) {
				int nextDeg = inDegree.get(child) - 1;
				inDegree.put(child, nextDeg);
				if (nextDeg == 0) {
					queue.add(child);
				}
			}
		}

		if (sorted.size() < allTables.size()) {
			for (String t : allTables) {
				if (!sorted.contains(t)) {
					sorted.add(t);
				}
			}
		}
		return sorted;
	}

	private TableMeta loadPostgresTableMeta(Connection pgConn, String tableName) throws SQLException {
		List<ColumnMeta> columns = new ArrayList<>();
		String colSql = """
				SELECT column_name, udt_name, is_nullable, column_default
				FROM information_schema.columns
				WHERE table_schema = 'public' AND table_name = ?
				ORDER BY ordinal_position
				""";

		Map<String, Integer> jdbcTypes = new HashMap<>();
		try (ResultSet rs = pgConn.getMetaData().getColumns(null, "public", tableName, "%")) {
			while (rs.next()) {
				jdbcTypes.put(rs.getString("COLUMN_NAME"), rs.getInt("DATA_TYPE"));
			}
		}

		try (PreparedStatement ps = pgConn.prepareStatement(colSql)) {
			ps.setString(1, tableName);
			try (ResultSet rs = ps.executeQuery()) {
				while (rs.next()) {
					String colName = rs.getString("column_name");
					String udtName = rs.getString("udt_name");
					boolean nullable = "YES".equalsIgnoreCase(rs.getString("is_nullable"));
					String colDefault = rs.getString("column_default");
					boolean isSerial = colDefault != null && colDefault.toLowerCase(Locale.ROOT).startsWith("nextval(");
					int jdbcType = jdbcTypes.getOrDefault(colName, Types.VARCHAR);
					columns.add(new ColumnMeta(colName, udtName, jdbcType, nullable, isSerial));
				}
			}
		}

		List<String> pkCols = new ArrayList<>();
		List<List<String>> uniqueConstraints = new ArrayList<>();

		String constraintSql = """
				SELECT c.conname, c.contype, a.attname
				FROM pg_constraint c
				JOIN pg_class t ON c.conrelid = t.oid
				JOIN pg_namespace n ON t.relnamespace = n.oid
				JOIN unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord) ON true
				JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = k.attnum
				WHERE n.nspname = 'public' AND t.relname = ? AND c.contype IN ('p', 'u')
				ORDER BY c.conname, k.ord
				""";
		Map<String, List<String>> uniqueByName = new LinkedHashMap<>();
		try (PreparedStatement ps = pgConn.prepareStatement(constraintSql)) {
			ps.setString(1, tableName);
			try (ResultSet rs = ps.executeQuery()) {
				while (rs.next()) {
					String conName = rs.getString("conname");
					String conType = rs.getString("contype");
					String attName = rs.getString("attname");
					if ("p".equals(conType)) {
						pkCols.add(attName);
					} else {
						uniqueByName.computeIfAbsent(conName, k -> new ArrayList<>()).add(attName);
					}
				}
			}
		}
		uniqueConstraints.addAll(uniqueByName.values());

		List<ForeignKeyMeta> foreignKeys = new ArrayList<>();
		try (ResultSet fkRs = pgConn.getMetaData().getImportedKeys(null, "public", tableName)) {
			while (fkRs.next()) {
				String fkCol = fkRs.getString("FKCOLUMN_NAME");
				String pkTable = fkRs.getString("PKTABLE_NAME");
				String pkCol = fkRs.getString("PKCOLUMN_NAME");
				if (fkCol != null && pkTable != null && pkCol != null && !pkTable.equals(tableName)) {
					foreignKeys.add(new ForeignKeyMeta(fkCol, pkTable, pkCol));
				}
			}
		}

		return new TableMeta(tableName, columns, pkCols, uniqueConstraints, foreignKeys);
	}

	private Set<String> listSqliteTables(Connection sqliteConn) throws SQLException {
		Set<String> tables = new LinkedHashSet<>();
		String sql = "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'";
		try (Statement stmt = sqliteConn.createStatement();
				ResultSet rs = stmt.executeQuery(sql)) {
			while (rs.next()) {
				tables.add(rs.getString("name"));
			}
		}
		return tables;
	}

	private Set<String> listSqliteColumns(Connection sqliteConn, String tableName) throws SQLException {
		Set<String> cols = new LinkedHashSet<>();
		String sql = "PRAGMA table_info(" + quoteIdentifier(tableName) + ")";
		try (Statement stmt = sqliteConn.createStatement();
				ResultSet rs = stmt.executeQuery(sql)) {
			while (rs.next()) {
				cols.add(rs.getString("name"));
			}
		}
		return cols;
	}

	private boolean hasAnyRow(Connection conn, String tableName) throws SQLException {
		String sql = "SELECT 1 FROM " + quoteIdentifier(tableName) + " LIMIT 1";
		try (Statement stmt = conn.createStatement();
				ResultSet rs = stmt.executeQuery(sql)) {
			return rs.next();
		}
	}

	private long countRows(Connection conn, String tableName) throws SQLException {
		String sql = "SELECT COUNT(*) FROM " + quoteIdentifier(tableName);
		try (Statement stmt = conn.createStatement();
				ResultSet rs = stmt.executeQuery(sql)) {
			return rs.next() ? rs.getLong(1) : 0L;
		}
	}

	private static String quoteIdentifier(String identifier) {
		return "\"" + identifier.replace("\"", "\"\"") + "\"";
	}
}
