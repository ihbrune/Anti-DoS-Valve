package org.henbru.antidos.collector.cli;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.flywaydb.core.Flyway;
import org.henbru.antidos.collector.cli.SqliteToPostgresMigrator.ColumnMeta;
import org.henbru.antidos.collector.cli.SqliteToPostgresMigrator.ConflictStrategy;
import org.henbru.antidos.collector.cli.SqliteToPostgresMigrator.ForeignKeyMeta;
import org.henbru.antidos.collector.cli.SqliteToPostgresMigrator.MigrationConfig;
import org.henbru.antidos.collector.cli.SqliteToPostgresMigrator.MigrationMode;
import org.henbru.antidos.collector.cli.SqliteToPostgresMigrator.MigrationReport;
import org.henbru.antidos.collector.cli.SqliteToPostgresMigrator.MigrationScope;
import org.henbru.antidos.collector.cli.SqliteToPostgresMigrator.TableMeta;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.utility.DockerImageName;

class SqliteToPostgresMigratorTest {

	@TempDir
	Path tempDir;

	@Test
	void convertsBooleansAndTimestampsAcrossSqliteFormats() {
		assertTrue(SqliteToPostgresMigrator.toBoolean(1));
		assertTrue(SqliteToPostgresMigrator.toBoolean(1L));
		assertTrue(SqliteToPostgresMigrator.toBoolean("true"));
		assertFalse(SqliteToPostgresMigrator.toBoolean(0));
		assertFalse(SqliteToPostgresMigrator.toBoolean("false"));

		long epochMs = 1764936000000L;
		assertEquals(new Timestamp(epochMs), SqliteToPostgresMigrator.toTimestamp(epochMs));
		assertEquals(new Timestamp(epochMs), SqliteToPostgresMigrator.toTimestamp(Long.toString(epochMs)));
		assertEquals(
				Timestamp.from(Instant.parse("2026-12-05T12:00:00Z")),
				SqliteToPostgresMigrator.toTimestamp("2026-12-05T12:00:00Z"));
		assertNotNull(SqliteToPostgresMigrator.toTimestamp("2026-12-05 12:00:00"));
	}

	@Test
	void bindsConvertedValuesToPreparedStatement() throws Exception {
		PreparedStatement ps = mock(PreparedStatement.class);

		SqliteToPostgresMigrator.bindParameter(
				ps, 1, 1, new ColumnMeta("is_online", "bool", Types.BOOLEAN, false, false));
		verify(ps).setBoolean(1, true);

		SqliteToPostgresMigrator.bindParameter(
				ps, 2, 1764936000000L, new ColumnMeta("created_at", "timestamptz", Types.TIMESTAMP, false, false));
		verify(ps).setTimestamp(2, new Timestamp(1764936000000L));

		SqliteToPostgresMigrator.bindParameter(
				ps, 3, null, new ColumnMeta("last_error", "text", Types.VARCHAR, true, false));
		verify(ps).setNull(3, Types.VARCHAR);
	}

	@Test
	void resolvesDeltaConflictStrategySafely() {
		TableMeta annotationsMeta = new TableMeta(
				"network_annotations",
				List.of(
						new ColumnMeta("id", "int8", Types.BIGINT, false, true),
						new ColumnMeta("target_type", "varchar", Types.VARCHAR, false, false),
						new ColumnMeta("target_key", "varchar", Types.VARCHAR, false, false),
						new ColumnMeta("note_markdown", "text", Types.VARCHAR, false, false)),
				List.of("id"),
				List.of(List.of("target_type", "target_key")),
				List.of());

		ConflictStrategy annotStrategy = SqliteToPostgresMigrator.resolveDeltaConflictStrategy(
				annotationsMeta, Set.of("id", "target_type", "target_key", "note_markdown"));
		assertNotNull(annotStrategy);
		assertEquals(List.of("target_type", "target_key"), annotStrategy.conflictColumns());
		assertTrue(annotStrategy.omitSurrogateSerial());

		TableMeta settingsMeta = new TableMeta(
				"system_settings",
				List.of(
						new ColumnMeta("setting_key", "varchar", Types.VARCHAR, false, false),
						new ColumnMeta("setting_value", "text", Types.VARCHAR, true, false)),
				List.of("setting_key"),
				List.of(),
				List.of());

		ConflictStrategy settingsStrategy = SqliteToPostgresMigrator.resolveDeltaConflictStrategy(
				settingsMeta, Set.of("setting_key", "setting_value"));
		assertNotNull(settingsStrategy);
		assertEquals(List.of("setting_key"), settingsStrategy.conflictColumns());
		assertFalse(settingsStrategy.omitSurrogateSerial());

		TableMeta auditLogMeta = new TableMeta(
				"mitigation_audit_log",
				List.of(
						new ColumnMeta("id", "int8", Types.BIGINT, false, true),
						new ColumnMeta("action", "varchar", Types.VARCHAR, false, false)),
				List.of("id"),
				List.of(),
				List.of());
		assertNull(SqliteToPostgresMigrator.resolveDeltaConflictStrategy(auditLogMeta, Set.of("id", "action")));
	}

	@Test
	void buildsSqliteSelectWithOrphanForeignKeyFilter() {
		List<ColumnMeta> cols = List.of(
				new ColumnMeta("entity_id", "int8", Types.BIGINT, false, false),
				new ColumnMeta("range_id", "int8", Types.BIGINT, false, false));
		TableMeta matchMeta = new TableMeta(
				"network_entity_match",
				cols,
				List.of("entity_id", "range_id"),
				List.of(),
				List.of(
						new ForeignKeyMeta("entity_id", "network_entity", "id"),
						new ForeignKeyMeta("range_id", "intel_range", "id")));

		String sql = SqliteToPostgresMigrator.buildSqliteSelectSql(
				"network_entity_match",
				cols,
				matchMeta,
				Set.of("network_entity_match", "network_entity", "intel_range"),
				Set.of("entity_id", "range_id"));

		assertTrue(sql.contains("EXISTS (SELECT 1 FROM \"network_entity\" p WHERE p.\"id\" = t.\"entity_id\")"));
		assertTrue(sql.contains("EXISTS (SELECT 1 FROM \"intel_range\" p WHERE p.\"id\" = t.\"range_id\")"));
	}

	@Test
	void validatesSourceAndTargetInputs() {
		assertThrows(IllegalArgumentException.class,
				() -> SqliteToPostgresMigrator.resolveSqliteJdbcUrl(""));
		assertThrows(IllegalArgumentException.class,
				() -> SqliteToPostgresMigrator.resolveSqliteJdbcUrl(tempDir.resolve("missing.db").toString()));
		assertEquals("jdbc:sqlite:/tmp/test.db",
				SqliteToPostgresMigrator.resolveSqliteJdbcUrl("jdbc:sqlite:/tmp/test.db"));

		assertThrows(IllegalArgumentException.class,
				() -> SqliteToPostgresMigrator.validateTargetUrl("jdbc:sqlite:target.db"));
		assertDoesNotThrow(
				() -> SqliteToPostgresMigrator.validateTargetUrl("jdbc:postgresql://localhost:5432/antidos_collector"));
	}

	@Test
	void fullAndDeltaMigrationEndToEndWithPostgresContainer() throws Exception {
		Assumptions.assumeTrue(isDockerAvailable(), "Docker daemon not reachable; skipping PostgreSQL migration IT");

		Path sqlitePath = tempDir.resolve("source-collector.db");
		String sqliteUrl = "jdbc:sqlite:" + sqlitePath.toAbsolutePath();

		Flyway.configure()
				.dataSource(sqliteUrl, null, null)
				.locations("classpath:db/migration/sqlite")
				.load()
				.migrate();

		long slotEpochMs = 1764936000000L;
		try (Connection sqlite = DriverManager.getConnection(sqliteUrl);
				Statement stmt = sqlite.createStatement()) {
			stmt.execute("""
					INSERT INTO system_settings (setting_key, setting_value, updated_at)
					VALUES ('retention.days', '45', 1764936000000)
					""");
			stmt.execute("""
					INSERT INTO network_annotations
					  (target_type, target_key, asn, verdict, note_markdown, created_at, updated_at)
					VALUES
					  ('ASN', 'AS64512', 64512, 'SUSPICIOUS', 'Initial desktop note', 1764936000000, 1764936000000)
					""");
			stmt.execute("""
					INSERT INTO daily_reports
					  (report_date, status, total_requests, total_blocked, peak_requests_per_sec, peak_blocked_per_sec, report_markdown)
					VALUES
					  ('2026-12-04', 'NORMAL', 10000, 50, 12.5, 0.5, '# Report 2026-12-04')
					""");
			stmt.execute("""
					INSERT INTO slot_snapshots
					  (server_id, valve_name, slot_key, start_time, end_time, total_requests, active_counters, blocked_counters, is_completed, last_polled_at)
					VALUES
					  ('edge-1', 'default', 100, %d, %d, 500, 20, 2, 1, %d)
					""".formatted(slotEpochMs, slotEpochMs + 60_000, slotEpochMs + 60_000));
		}

		try (GenericContainer<?> postgres = new GenericContainer<>(DockerImageName.parse("postgres:16-alpine"))
				.withEnv("POSTGRES_DB", "antidos_collector")
				.withEnv("POSTGRES_USER", "antidos")
				.withEnv("POSTGRES_PASSWORD", "secret")
				.withExposedPorts(5432)) {
			postgres.start();
			String pgUrl = "jdbc:postgresql://" + postgres.getHost() + ":" + postgres.getMappedPort(5432) + "/antidos_collector";

			SqliteToPostgresMigrator migrator = new SqliteToPostgresMigrator();
			MigrationReport fullReport = migrator.migrate(new MigrationConfig(
					sqlitePath.toString(),
					pgUrl,
					"antidos",
					"secret",
					MigrationMode.FULL,
					MigrationScope.ALL,
					false,
					false,
					false,
					500));
			assertTrue(fullReport.totalMigratedRows() >= 4);

			try (Connection pg = DriverManager.getConnection(pgUrl, "antidos", "secret");
					Statement pgStmt = pg.createStatement()) {
				try (ResultSet rs = pgStmt.executeQuery("SELECT is_completed, start_time FROM slot_snapshots WHERE server_id = 'edge-1'")) {
					assertTrue(rs.next());
					assertTrue(rs.getBoolean("is_completed"));
					assertEquals(slotEpochMs, rs.getTimestamp("start_time").getTime());
				}

				// Verify sequence was reset so a new PG insert gets id = 2 without collision
				pgStmt.execute("""
						INSERT INTO network_annotations
						  (target_type, target_key, asn, verdict, note_markdown)
						VALUES
						  ('ASN', 'AS64513', 64513, 'LEGITIMATE', 'Created directly on PG server')
						""");
			}

			// Now update existing annotation in SQLite (newer updated_at) and add a new one (id=2 in SQLite!)
			try (Connection sqlite = DriverManager.getConnection(sqliteUrl);
					Statement stmt = sqlite.createStatement()) {
				stmt.execute("""
						UPDATE network_annotations
						SET note_markdown = 'Updated desktop note', updated_at = 1764939600000
						WHERE target_type = 'ASN' AND target_key = 'AS64512'
						""");
				stmt.execute("""
						INSERT INTO network_annotations
						  (target_type, target_key, asn, verdict, note_markdown, created_at, updated_at)
						VALUES
						  ('SUBNET', '198.51.100.0/24', NULL, 'MALICIOUS', 'Added on desktop during cutover', 1764939600000, 1764939600000)
						""");
			}

			MigrationReport deltaReport = migrator.migrate(new MigrationConfig(
					sqlitePath.toString(),
					pgUrl,
					"antidos",
					"secret",
					MigrationMode.DELTA,
					MigrationScope.KNOWLEDGE,
					false,
					false,
					false,
					500));
			assertTrue(deltaReport.totalMigratedRows() >= 3);

			try (Connection pg = DriverManager.getConnection(pgUrl, "antidos", "secret");
					PreparedStatement ps = pg.prepareStatement(
							"SELECT verdict, note_markdown FROM network_annotations WHERE target_type = ? AND target_key = ?")) {
				// PG-native annotation AS64513 must NOT be overwritten despite id=2 in SQLite
				ps.setString(1, "ASN");
				ps.setString(2, "AS64513");
				try (ResultSet rs = ps.executeQuery()) {
					assertTrue(rs.next());
					assertEquals("LEGITIMATE", rs.getString("verdict"));
					assertEquals("Created directly on PG server", rs.getString("note_markdown"));
				}

				// Updated desktop annotation AS64512 should be updated in PG
				ps.setString(1, "ASN");
				ps.setString(2, "AS64512");
				try (ResultSet rs = ps.executeQuery()) {
					assertTrue(rs.next());
					assertEquals("Updated desktop note", rs.getString("note_markdown"));
				}

				// New desktop annotation 198.51.100.0/24 should be inserted with fresh id
				ps.setString(1, "SUBNET");
				ps.setString(2, "198.51.100.0/24");
				try (ResultSet rs = ps.executeQuery()) {
					assertTrue(rs.next());
					assertEquals("MALICIOUS", rs.getString("verdict"));
				}
			}
		}
	}

	private static boolean isDockerAvailable() {
		try {
			return DockerClientFactory.instance().isDockerAvailable();
		} catch (Throwable ignored) {
			return false;
		}
	}
}
