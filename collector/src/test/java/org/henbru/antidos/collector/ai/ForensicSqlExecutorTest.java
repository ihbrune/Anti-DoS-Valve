package org.henbru.antidos.collector.ai;

import static org.junit.jupiter.api.Assertions.*;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.List;
import javax.sql.DataSource;
import org.henbru.antidos.collector.config.CollectorMode;
import org.henbru.antidos.collector.config.CollectorProperties;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.sqlite.SQLiteDataSource;

class ForensicSqlExecutorTest {

	@TempDir
	Path tempDir;

	private DataSource dataSource;
	private CollectorProperties properties;
	private ForensicSqlExecutor executor;

	@BeforeEach
	void setUp() throws Exception {
		SQLiteDataSource ds = new SQLiteDataSource();
		ds.setUrl("jdbc:sqlite:" + tempDir.resolve("sql-executor-test.db").toAbsolutePath());
		try (Connection conn = ds.getConnection(); Statement st = conn.createStatement()) {
			st.execute("CREATE TABLE test_events (id INTEGER PRIMARY KEY, uri TEXT, asn INTEGER)");
			st.execute("INSERT INTO test_events (id, uri, asn) VALUES (1, '/portal/course/catalog;jsessionid=abc', 64512)");
			st.execute("INSERT INTO test_events (id, uri, asn) VALUES (2, '/api/v1/search', 64513)");
			st.execute("INSERT INTO test_events (id, uri, asn) VALUES (3, '" + "x".repeat(600) + "', 64514)");
		}
		this.dataSource = ds;
		this.properties = new CollectorProperties();
		this.properties.setMode(CollectorMode.FULL);
		this.executor = new ForensicSqlExecutor(ds, properties);
	}

	@AfterEach
	void tearDown() {
		this.executor.shutdownWatchdog();
	}

	@Test
	void validatesPermittedReadOnlyQueriesAndStripsSingleTrailingSemicolon() {
		assertEquals("SELECT COUNT(*) FROM test_events",
				ForensicSqlExecutor.validateReadOnlyQuery("  SELECT COUNT(*) FROM test_events ; "));
		assertEquals("-- lead comment\nWITH c AS (SELECT * FROM test_events) SELECT * FROM c",
				ForensicSqlExecutor.validateReadOnlyQuery("-- lead comment\nWITH c AS (SELECT * FROM test_events) SELECT * FROM c;"));
		assertEquals("SELECT * FROM test_events WHERE uri LIKE '%jsessionid;DROP TABLE%'",
				ForensicSqlExecutor.validateReadOnlyQuery("SELECT * FROM test_events WHERE uri LIKE '%jsessionid;DROP TABLE%';"));
		assertEquals("EXPLAIN QUERY PLAN SELECT * FROM test_events",
				ForensicSqlExecutor.validateReadOnlyQuery("EXPLAIN QUERY PLAN SELECT * FROM test_events"));
	}

	@Test
	void rejectsMutatingAdminAndChainedQueries() {
		assertThrows(IllegalArgumentException.class,
				() -> ForensicSqlExecutor.validateReadOnlyQuery("DELETE FROM test_events"));
		assertThrows(IllegalArgumentException.class,
				() -> ForensicSqlExecutor.validateReadOnlyQuery("DROP TABLE test_events"));
		assertThrows(IllegalArgumentException.class,
				() -> ForensicSqlExecutor.validateReadOnlyQuery("INSERT INTO test_events VALUES (4, '/', 64515)"));
		assertThrows(IllegalArgumentException.class,
				() -> ForensicSqlExecutor.validateReadOnlyQuery("UPDATE test_events SET asn = 1"));
		assertThrows(IllegalArgumentException.class,
				() -> ForensicSqlExecutor.validateReadOnlyQuery("PRAGMA table_info(test_events)"));
		assertThrows(IllegalArgumentException.class,
				() -> ForensicSqlExecutor.validateReadOnlyQuery("ATTACH DATABASE ':memory:' AS extra"));
		assertThrows(IllegalArgumentException.class,
				() -> ForensicSqlExecutor.validateReadOnlyQuery("VACUUM"));
		assertThrows(IllegalArgumentException.class,
				() -> ForensicSqlExecutor.validateReadOnlyQuery("SELECT * INTO backup_events FROM test_events"));
		assertThrows(IllegalArgumentException.class,
				() -> ForensicSqlExecutor.validateReadOnlyQuery("SELECT 1; DROP TABLE test_events"));
		assertThrows(IllegalArgumentException.class,
				() -> ForensicSqlExecutor.validateReadOnlyQuery("EXPLAIN ANALYZE SELECT * FROM test_events"));
		assertThrows(IllegalArgumentException.class,
				() -> ForensicSqlExecutor.validateReadOnlyQuery("SELECT 'unclosed"));
		assertThrows(IllegalArgumentException.class,
				() -> ForensicSqlExecutor.validateReadOnlyQuery("/* unclosed SELECT 1"));
	}

	@Test
	void failedQueriesListRealColumnsAndSuggestSnakeCaseForCamelCaseNames() throws Exception {
		try (Connection conn = dataSource.getConnection(); Statement st = conn.createStatement()) {
			st.execute("CREATE TABLE rollup_like (subnet_group TEXT, total_requests INTEGER)");
		}

		IllegalArgumentException columnError = assertThrows(IllegalArgumentException.class,
				() -> executor.executeQuery("SELECT subnetGroup, SUM(totalRequests) FROM rollup_like GROUP BY subnetGroup", 5));
		assertTrue(columnError.getMessage().contains("Did you mean 'subnet_group'?"), columnError.getMessage());
		assertTrue(columnError.getMessage().contains("Columns of rollup_like: subnet_group, total_requests."),
				columnError.getMessage());
		assertTrue(columnError.getMessage().contains("snake_case"), columnError.getMessage());

		IllegalArgumentException plainColumn = assertThrows(IllegalArgumentException.class,
				() -> executor.executeQuery("SELECT nonexistent FROM test_events", 5));
		assertTrue(plainColumn.getMessage().contains("Columns of test_events: id, uri, asn."), plainColumn.getMessage());
		assertFalse(plainColumn.getMessage().contains("Did you mean"), plainColumn.getMessage());

		IllegalArgumentException tableError = assertThrows(IllegalArgumentException.class,
				() -> executor.executeQuery("SELECT * FROM test_event", 5));
		assertTrue(tableError.getMessage().contains("Did you mean: test_events?"), tableError.getMessage());
		assertTrue(tableError.getMessage().contains("Available tables: "), tableError.getMessage());

		// Unrelated failures get no hint
		IllegalArgumentException syntax = assertThrows(IllegalArgumentException.class,
				() -> executor.executeQuery("SELECT FROM WHERE", 5));
		assertFalse(syntax.getMessage().contains("Hint:"), syntax.getMessage());
	}

	@Test
	void enforcesRoleRestrictionInsideExecutorAsDefenseInDepth() {
		properties.getMcp().setSqlAllowedRoles(List.of(
				org.henbru.antidos.collector.config.CollectorTokenRole.ADMIN));
		try {
			org.henbru.antidos.collector.security.CollectorAuthContext.set(
					new org.henbru.antidos.collector.security.CollectorAuthContext.AuthPrincipal(
							"triage-bot", org.henbru.antidos.collector.config.CollectorTokenRole.AI_AGENT, true, false));
			IllegalStateException denied = assertThrows(IllegalStateException.class,
					() -> executor.executeQuery("SELECT COUNT(*) FROM test_events", 5));
			assertTrue(denied.getMessage().contains("sql-allowed-roles"), denied.getMessage());

			org.henbru.antidos.collector.security.CollectorAuthContext.set(
					new org.henbru.antidos.collector.security.CollectorAuthContext.AuthPrincipal(
							"soc-admin", org.henbru.antidos.collector.config.CollectorTokenRole.ADMIN, true, false));
			assertEquals(1, executor.executeQuery("SELECT COUNT(*) AS cnt FROM test_events", 5).rowCount());
		} finally {
			org.henbru.antidos.collector.security.CollectorAuthContext.clear();
		}
	}

	@Test
	void rejectsPragmaTableFunctionsInEverySpellingToProtectDatabasePath() {
		String[] attempts = {
				"SELECT file FROM pragma_database_list",
				"SELECT * FROM pragma_database_list()",
				"SELECT * FROM PRAGMA_DATABASE_LIST",
				"SELECT * FROM \"pragma_database_list\"",
				"SELECT * FROM `pragma_database_list`",
				"SELECT * FROM main.pragma_table_info('test_events')",
				"SELECT * FROM pragma_compile_options",
				"SELECT * FROM /* x */ pragma_module_list"
		};
		for (String sql : attempts) {
			IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
					() -> ForensicSqlExecutor.validateReadOnlyQuery(sql), sql);
			assertTrue(ex.getMessage().toLowerCase().contains("pragma"), sql + " -> " + ex.getMessage());
		}
	}

	@Test
	void rejectsServerConfigurationCatalogsAndSettingFunctions() {
		String[] attempts = {
				"SELECT * FROM pg_settings",
				"SELECT * FROM pg_catalog.pg_settings",
				"SELECT * FROM \"pg_file_settings\"",
				"SELECT usename FROM pg_shadow",
				"SELECT * FROM pg_stat_activity",
				"SELECT current_setting('data_directory')",
				"SELECT \"current_setting\"('hba_file')"
		};
		for (String sql : attempts) {
			assertThrows(IllegalArgumentException.class,
					() -> ForensicSqlExecutor.validateReadOnlyQuery(sql), sql);
		}
	}

	@Test
	void rejectsRecursiveCommonTableExpressionsButAllowsPlainCtes() {
		assertThrows(IllegalArgumentException.class, () -> ForensicSqlExecutor.validateReadOnlyQuery(
				"WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r) SELECT count(*) FROM r"));
		assertThrows(IllegalArgumentException.class, () -> ForensicSqlExecutor.validateReadOnlyQuery(
				"WITH recursive r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r) SELECT x FROM r"));
		assertEquals("WITH c AS (SELECT * FROM test_events) SELECT * FROM c",
				ForensicSqlExecutor.validateReadOnlyQuery("WITH c AS (SELECT * FROM test_events) SELECT * FROM c"));
	}

	@Test
	void stillAllowsSchemaIntrospectionAndLiteralsMentioningForbiddenNames() {
		assertEquals("SELECT name FROM sqlite_master WHERE type = 'table'",
				ForensicSqlExecutor.validateReadOnlyQuery("SELECT name FROM sqlite_master WHERE type = 'table'"));
		assertEquals("SELECT * FROM test_events WHERE uri = 'pragma_database_list pg_settings RECURSIVE'",
				ForensicSqlExecutor.validateReadOnlyQuery(
						"SELECT * FROM test_events WHERE uri = 'pragma_database_list pg_settings RECURSIVE'"));
	}

	@Test
	void enforcesRowTruncationCellTruncationAndRestoresSqliteQueryOnly() throws Exception {
		properties.getMcp().setSqlMaxRows(2);
		properties.getMcp().setSqlMaxCellChars(100);

		ForensicSqlExecutor.SqlQueryResult result = executor.executeQuery(
				"SELECT id, uri, asn FROM test_events ORDER BY id ASC", 10);

		assertEquals("SQLITE", result.dialect());
		assertEquals(2, result.appliedLimit());
		assertEquals(2, result.rowCount());
		assertTrue(result.truncated());
		assertEquals(List.of("id", "uri", "asn"), result.columns());
		assertEquals(64512, ((Number) result.rows().get(0).get("asn")).intValue());

		ForensicSqlExecutor.SqlQueryResult longCellResult = executor.executeQuery(
				"SELECT uri FROM test_events WHERE id = 3", 5);
		String truncatedUri = String.valueOf(longCellResult.rows().get(0).get("uri"));
		assertTrue(truncatedUri.endsWith("... [truncated]"));
		assertTrue(truncatedUri.length() < 130);

		// Verify connection state is restored cleanly (PRAGMA query_only back to 0)
		try (Connection conn = dataSource.getConnection();
			 Statement st = conn.createStatement();
			 ResultSet rs = st.executeQuery("PRAGMA query_only")) {
			assertTrue(rs.next());
			assertEquals(0, rs.getInt(1));
		}
	}

	@Test
	void rejectsExecutionWhenSqlToolDisabledOrDemoModeWithoutOptIn() {
		properties.getMcp().setSqlToolEnabled(false);
		assertThrows(IllegalStateException.class,
				() -> executor.executeQuery("SELECT COUNT(*) FROM test_events", 10));

		properties.getMcp().setSqlToolEnabled(true);
		properties.setDemoMode(true);
		assertThrows(IllegalStateException.class,
				() -> executor.executeQuery("SELECT COUNT(*) FROM test_events", 10));

		properties.getMcp().setSqlAllowedInDemoMode(true);
		ForensicSqlExecutor.SqlQueryResult res = executor.executeQuery("SELECT COUNT(*) AS cnt FROM test_events", 10);
		assertEquals(3, ((Number) res.rows().get(0).get("cnt")).intValue());
	}

	@Test
	void rejectsValidatorBypassAttemptsAndDangerousFunctions() {
		List<String> maliciousInputs = List.of(
				"SELECT $q$ ' $q$ AS a; DELETE FROM test_events; -- '",
				"SELECT $$hello$$",
				"SELECT E'\\'' AS a; DELETE FROM test_events; -- '",
				"SELECT 'foo\\' AS a; DELETE FROM test_events",
				"/* outer /* inner */ ; DROP TABLE test_events */ SELECT 1",
				"/* unclosed /* inner */",
				"SELECT [id] FROM test_events",
				"SELECT\u00A0*\u00A0FROM\u00A0test_events; DELETE FROM test_events",
				"WITH d AS (DELETE FROM test_events RETURNING *) SELECT * FROM d",
				"SELECT * FROM test_events FOR UPDATE",
				"SELECT setval('client_events_id_seq', 1)",
				"SELECT pg_catalog.setval('client_events_id_seq', 1)",
				"SELECT \"setval\"('client_events_id_seq', 1)",
				"SELECT pg_advisory_lock(42)",
				"SELECT set_config('statement_timeout', '0', false)",
				"SELECT pg_terminate_backend(1)",
				"SELECT lo_unlink(1)",
				"SELECT pg_sleep(5)",
				"SELECT zeroblob(1000000)",
				"SELECT randomblob(1000000)",
				"SELECT printf('%.*c', 1000000, 'x')",
				"SELECT repeat('x', 1000000)",
				"SELECT * FROM system_settings",
				"SELECT setting_value FROM \"system_settings\"",
				"SELECT * FROM `system_settings`",
				"SELECT * FROM public.system_settings",
				"SELECT * FROM flyway_schema_history"
		);
		for (String sql : maliciousInputs) {
			assertThrows(IllegalArgumentException.class,
					() -> ForensicSqlExecutor.validateReadOnlyQuery(sql),
					"Expected validator rejection for: " + sql);
		}
		// SUBSTRING(... FROM ... FOR ...) remains permitted
		assertDoesNotThrow(() -> ForensicSqlExecutor.validateReadOnlyQuery(
				"SELECT SUBSTRING(uri FROM 1 FOR 3) FROM test_events"));
	}

	@Test
	void enforcesSqliteQueryOnlyAsSecondLineOfDefenseEvenWhenValidatorBypassed() throws Exception {
		// FULL mode
		assertThrows(IllegalArgumentException.class,
				() -> executor.executeValidatedQuery("DELETE FROM test_events", 10));
		// Runtime-switched VIEWER mode (without Hikari connection-init-sql)
		properties.setMode(CollectorMode.VIEWER);
		assertThrows(IllegalArgumentException.class,
				() -> executor.executeValidatedQuery("DELETE FROM test_events", 10));

		try (Connection conn = dataSource.getConnection();
			 Statement st = conn.createStatement();
			 ResultSet rs = st.executeQuery("SELECT COUNT(*) FROM test_events")) {
			assertTrue(rs.next());
			assertEquals(3, rs.getInt(1));
		}
	}

	@Test
	void enforcesHardTimeoutWatchdogOnCpuBoundSqliteQueries() {
		properties.getMcp().setSqlQueryTimeoutSeconds(1);
		long t0 = System.nanoTime();
		IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
				() -> executor.executeValidatedQuery(
						"WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r LIMIT 500000000) SELECT count(*) FROM r",
						5));
		long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
		assertTrue(ex.getMessage().toLowerCase().contains("timed out"), "Unexpected message: " + ex.getMessage());
		assertTrue(elapsedMs < 5000, "Timeout watchdog took too long: " + elapsedMs + "ms");
	}

	@Test
	void enforcesSqliteLengthLimitAndResultByteBudget() throws Exception {
		// SQLITE_LIMIT_LENGTH blocks huge zeroblob before heap allocation
		assertThrows(IllegalArgumentException.class,
				() -> executor.executeValidatedQuery("SELECT zeroblob(50000000) AS b", 5));

		// Result byte budget caps cumulative rows cleanly
		try (Connection conn = dataSource.getConnection(); Statement st = conn.createStatement()) {
			String payload = "a".repeat(20_000);
			for (int id = 10; id < 20; id++) {
				st.execute("INSERT INTO test_events (id, uri, asn) VALUES (" + id + ", '" + payload + "', 64520)");
			}
		}
		properties.getMcp().setSqlMaxCellChars(8000);
		properties.getMcp().setSqlMaxResultBytes(65_536);

		ForensicSqlExecutor.SqlQueryResult bounded = executor.executeQuery(
				"SELECT id, uri FROM test_events WHERE id >= 10 ORDER BY id ASC", 50);
		assertTrue(bounded.truncated());
		assertTrue(bounded.rowCount() < 10);
		assertTrue(bounded.rowCount() >= 1);
	}

	@Test
	void preventsHikariPoolPoisoningAfterNormalAndTimedOutQueries() throws Exception {
		HikariConfig cfg = new HikariConfig();
		cfg.setJdbcUrl("jdbc:sqlite:" + tempDir.resolve("hikari-pool-test.db").toAbsolutePath());
		cfg.setMaximumPoolSize(1);
		try (HikariDataSource hikari = new HikariDataSource(cfg)) {
			try (Connection c = hikari.getConnection(); Statement st = c.createStatement()) {
				st.execute("CREATE TABLE test_events (id INTEGER PRIMARY KEY, uri TEXT, asn INTEGER)");
				st.execute("INSERT INTO test_events (id, uri, asn) VALUES (1, '/ok', 64512)");
			}

			CollectorProperties p = new CollectorProperties();
			p.setMode(CollectorMode.FULL);
			p.getMcp().setSqlQueryTimeoutSeconds(1);
			p.getMcp().getDatasource().setIsolatedPoolEnabled(false);
			ForensicSqlExecutor pooledExec = new ForensicSqlExecutor(hikari, p);
			try {
				ForensicSqlExecutor.SqlQueryResult ok = pooledExec.executeQuery("SELECT COUNT(*) AS cnt FROM test_events", 5);
				assertEquals(1, ((Number) ok.rows().get(0).get("cnt")).intValue());

				assertThrows(IllegalArgumentException.class, () -> pooledExec.executeValidatedQuery(
						"WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r LIMIT 500000000) SELECT count(*) FROM r",
						5));

				// The single pooled connection must remain writable for Collector ingestion
				try (Connection c = hikari.getConnection(); Statement st = c.createStatement()) {
					st.execute("INSERT INTO test_events (id, uri, asn) VALUES (2, '/after-timeout', 64513)");
				}
			} finally {
				pooledExec.shutdownWatchdog();
			}
		}
	}

	@Test
	void usesIsolatedSqliteOpenReadOnlyPoolWhenBackedByHikariDataSource() throws Exception {
		HikariConfig cfg = new HikariConfig();
		cfg.setJdbcUrl("jdbc:sqlite:" + tempDir.resolve("hikari-isolated-test.db").toAbsolutePath());
		cfg.setMaximumPoolSize(2);
		try (HikariDataSource hikari = new HikariDataSource(cfg)) {
			try (Connection c = hikari.getConnection(); Statement st = c.createStatement()) {
				st.execute("CREATE TABLE test_events (id INTEGER PRIMARY KEY, uri TEXT, asn INTEGER)");
				st.execute("INSERT INTO test_events (id, uri, asn) VALUES (1, '/isolated', 64512)");
			}

			CollectorProperties p = new CollectorProperties();
			p.setMode(CollectorMode.FULL);
			ForensicSqlExecutor isolatedExec = new ForensicSqlExecutor(hikari, p);
			try {
				ForensicSqlExecutor.SqlQueryResult ok = isolatedExec.executeQuery("SELECT COUNT(*) AS cnt FROM test_events", 5);
				assertEquals(1, ((Number) ok.rows().get(0).get("cnt")).intValue());

				ForensicSqlExecutor.PoolDiagnostics diag = isolatedExec.getPoolDiagnostics();
				assertTrue(diag.isolatedPoolEnabled());
				assertTrue(diag.isolatedPoolActive());
				assertEquals("SQLITE_OPEN_READONLY", diag.poolMode());
				assertEquals(2, diag.maxPoolSize());

				assertThrows(IllegalArgumentException.class,
						() -> isolatedExec.executeValidatedQuery("DELETE FROM test_events", 5));
			} finally {
				isolatedExec.shutdownWatchdog();
			}
		}
	}

	@Test
	void rejectsPostgresXmlMappingUnicodeEscapesAndCatalogBypassFunctions() {
		String[] bypassQueries = {
				// PostgreSQL XML mapping functions (AUD-06)
				"SELECT query_to_xml('SELECT * FROM notification_targets', true, false, '')",
				"SELECT query_to_xml_and_xmlschema('SELECT * FROM system_settings', true, false, '')",
				"SELECT query_to_xmlschema('SELECT 1', true, false, '')",
				"SELECT table_to_xml('notification_targets', true, false, '')",
				"SELECT table_to_xml_and_xmlschema('system_settings', true, false, '')",
				"SELECT schema_to_xml('public', true, false, '')",
				"SELECT database_to_xml(true, false, '')",
				"SELECT cursor_to_xml('c', 10, true, false, '')",
				// PostgreSQL Unicode-escaped delimited identifiers & strings (AUD-06)
				"SELECT * FROM U&\"\\006eotification_targets\"",
				"SELECT * FROM u&\"\\0073ystem_settings\"",
				"SELECT * FROM U&\"!006eotification_targets\" UESCAPE '!'",
				"SELECT U&'\\0074est'",
				"SELECT \"foo\\bar\" FROM test_events",
				// Underlying catalog functions & memory-amplification / format aliases (MCP-SQL-03)
				"SELECT * FROM pg_stat_get_activity(NULL)",
				"SELECT * FROM pg_show_all_file_settings()",
				"SELECT * FROM pg_get_backend_memory_contexts()",
				"SELECT * FROM pg_stat_get_wal_senders()",
				"SELECT lpad('x', 1000000, 'x')",
				"SELECT rpad('x', 1000000, 'x')",
				"SELECT format('%s', 'hello')"
		};

		for (String sql : bypassQueries) {
			assertThrows(IllegalArgumentException.class,
					() -> ForensicSqlExecutor.validateReadOnlyQuery(sql),
					() -> "Expected sandbox bypass query to be rejected: " + sql);
		}
	}
}
