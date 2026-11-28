package org.henbru.antidos.collector.ai;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.List;
import javax.sql.DataSource;
import org.henbru.antidos.collector.config.CollectorMode;
import org.henbru.antidos.collector.config.CollectorProperties;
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
	void rejectsExecutionWhenSqlToolDisabled() {
		properties.getMcp().setSqlToolEnabled(false);
		assertThrows(IllegalStateException.class,
				() -> executor.executeQuery("SELECT COUNT(*) FROM test_events", 10));
	}
}
