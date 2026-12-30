package org.henbru.antidos.collector.ai;

import static org.junit.jupiter.api.Assertions.*;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import org.henbru.antidos.collector.config.CollectorMode;
import org.henbru.antidos.collector.config.CollectorProperties;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.utility.DockerImageName;

class ForensicSqlPostgresTest {

	@Test
	void enforcesReadOnlyTransactionRollbackAndPoolEvictionOnPostgresJdbc() throws Exception {
		List<String> callLog = new ArrayList<>();
		AtomicBoolean failRollback = new AtomicBoolean(false);
		AtomicBoolean evicted = new AtomicBoolean(false);

		Connection proxyConn = createPostgresProxyConnection(callLog, failRollback);
		HikariDataSource spyDataSource = new HikariDataSource() {
			@Override
			public Connection getConnection() {
				return proxyConn;
			}

			@Override
			public void evictConnection(Connection connection) {
				if (connection == proxyConn) {
					evicted.set(true);
				}
			}
		};

		CollectorProperties props = new CollectorProperties();
		props.setMode(CollectorMode.FULL);
		props.getMcp().getDatasource().setIsolatedPoolEnabled(false);
		props.getMcp().getDatasource().setUsername("antidos_readonly");
		ForensicSqlExecutor exec = new ForensicSqlExecutor(spyDataSource, props);
		try {
			assertTrue(exec.getPoolDiagnostics().dedicatedCredentialsConfigured());
			assertFalse(exec.getPoolDiagnostics().isolatedPoolActive());
			ForensicSqlExecutor.SqlQueryResult res = exec.executeQuery("SELECT 1 AS ok", 10);
			assertEquals("POSTGRESQL", res.dialect());
			assertEquals(1, res.rowCount());
			assertFalse(evicted.get());

			assertEquals(
					List.of(
							"setAutoCommit(false)",
							"setReadOnly(true)",
							"exec:SET TRANSACTION READ ONLY",
							"exec:SET LOCAL statement_timeout = 10000",
							"query:SELECT 1 AS ok",
							"rollback()",
							"setReadOnly(false)",
							"setAutoCommit(true)"
					),
					callLog);

			callLog.clear();
			failRollback.set(true);
			exec.executeQuery("SELECT 1 AS ok", 10);
			assertTrue(evicted.get(), "Failed rollback must evict connection from Hikari pool");
		} finally {
			exec.shutdownWatchdog();
			spyDataSource.close();
		}
	}

	@Test
	void realPostgresContainerBlocksMutationsAndSessionLeakage() throws Exception {
		Assumptions.assumeTrue(isDockerAvailable(), "Docker daemon not reachable; skipping real PostgreSQL test.");

		try (GenericContainer<?> postgres = new GenericContainer<>(DockerImageName.parse("postgres:16-alpine"))
				.withExposedPorts(5432)
				.withEnv("POSTGRES_DB", "antidos")
				.withEnv("POSTGRES_USER", "antidos")
				.withEnv("POSTGRES_PASSWORD", "antidos")) {
			postgres.start();
			String jdbcUrl = "jdbc:postgresql://" + postgres.getHost() + ":" + postgres.getMappedPort(5432) + "/antidos";
			HikariConfig cfg = new HikariConfig();
			cfg.setJdbcUrl(jdbcUrl);
			cfg.setUsername("antidos");
			cfg.setPassword("antidos");
			cfg.setMaximumPoolSize(2);

			try (HikariDataSource ds = new HikariDataSource(cfg)) {
				try (Connection c = ds.getConnection(); Statement st = c.createStatement()) {
					st.execute("CREATE TABLE pg_events (id SERIAL PRIMARY KEY, name TEXT)");
					st.execute("INSERT INTO pg_events (name) VALUES ('seed-1'), ('seed-2')");
				}

				CollectorProperties props = new CollectorProperties();
				props.setMode(CollectorMode.FULL);
				ForensicSqlExecutor exec = new ForensicSqlExecutor(ds, props);
				try {
					ForensicSqlExecutor.SqlQueryResult ok = exec.executeQuery("SELECT COUNT(*) AS cnt FROM pg_events", 5);
					assertEquals(2L, ((Number) ok.rows().get(0).get("cnt")).longValue());

					assertThrows(IllegalArgumentException.class,
							() -> exec.executeValidatedQuery("DELETE FROM pg_events", 5));
					assertThrows(IllegalArgumentException.class,
							() -> exec.executeValidatedQuery("INSERT INTO pg_events (name) VALUES ('bad')", 5));
					assertThrows(IllegalArgumentException.class,
							() -> exec.executeValidatedQuery("SELECT setval('pg_events_id_seq', 999)", 5));

					exec.executeValidatedQuery("SELECT set_config('work_mem', '64MB', true)", 5);
					ForensicSqlExecutor.SqlQueryResult workMem = exec.executeQuery("SELECT current_setting('work_mem') AS wm", 5);
					assertNotEquals("64MB", String.valueOf(workMem.rows().get(0).get("wm")));

					try (Connection c = ds.getConnection(); Statement st = c.createStatement()) {
						st.execute("INSERT INTO pg_events (name) VALUES ('ok-after-mcp')");
					}
				} finally {
					exec.shutdownWatchdog();
				}
			}
		}
	}

	private static boolean isDockerAvailable() {
		try {
			return DockerClientFactory.instance().isDockerAvailable();
		} catch (Throwable t) {
			return false;
		}
	}

	private static Connection createPostgresProxyConnection(List<String> callLog, AtomicBoolean failRollback) {
		DatabaseMetaData meta = (DatabaseMetaData) Proxy.newProxyInstance(
				ForensicSqlPostgresTest.class.getClassLoader(),
				new Class<?>[]{DatabaseMetaData.class},
				(proxy, method, args) -> switch (method.getName()) {
					case "getURL" -> "jdbc:postgresql://localhost:5432/antidos";
					case "getDatabaseProductName" -> "PostgreSQL";
					default -> null;
				});

		ResultSetMetaData rsMeta = (ResultSetMetaData) Proxy.newProxyInstance(
				ForensicSqlPostgresTest.class.getClassLoader(),
				new Class<?>[]{ResultSetMetaData.class},
				(proxy, method, args) -> switch (method.getName()) {
					case "getColumnCount" -> 1;
					case "getColumnLabel", "getColumnName" -> "ok";
					case "getColumnType" -> Types.INTEGER;
					default -> null;
				});

		AtomicBoolean nextRow = new AtomicBoolean(true);
		ResultSet rs = (ResultSet) Proxy.newProxyInstance(
				ForensicSqlPostgresTest.class.getClassLoader(),
				new Class<?>[]{ResultSet.class},
				(proxy, method, args) -> switch (method.getName()) {
					case "getMetaData" -> rsMeta;
					case "next" -> nextRow.getAndSet(false);
					case "getObject" -> 1;
					case "close" -> null;
					default -> null;
				});

		Statement stmt = (Statement) Proxy.newProxyInstance(
				ForensicSqlPostgresTest.class.getClassLoader(),
				new Class<?>[]{Statement.class},
				(proxy, method, args) -> switch (method.getName()) {
					case "execute" -> {
						callLog.add("exec:" + args[0]);
						yield false;
					}
					case "executeQuery" -> {
						nextRow.set(true);
						callLog.add("query:" + args[0]);
						yield rs;
					}
					case "setQueryTimeout", "setMaxRows", "close", "cancel" -> null;
					default -> null;
				});

		AtomicBoolean autoCommit = new AtomicBoolean(true);
		AtomicBoolean readOnly = new AtomicBoolean(false);
		return (Connection) Proxy.newProxyInstance(
				ForensicSqlPostgresTest.class.getClassLoader(),
				new Class<?>[]{Connection.class},
				(proxy, method, args) -> switch (method.getName()) {
					case "getMetaData" -> meta;
					case "getAutoCommit" -> autoCommit.get();
					case "setAutoCommit" -> {
						boolean v = (Boolean) args[0];
						autoCommit.set(v);
						callLog.add("setAutoCommit(" + v + ")");
						yield null;
					}
					case "isReadOnly" -> readOnly.get();
					case "setReadOnly" -> {
						boolean v = (Boolean) args[0];
						readOnly.set(v);
						callLog.add("setReadOnly(" + v + ")");
						yield null;
					}
					case "createStatement" -> stmt;
					case "rollback" -> {
						if (failRollback.get()) {
							throw new SQLException("Simulated rollback failure");
						}
						callLog.add("rollback()");
						yield null;
					}
					case "isWrapperFor" -> false;
					case "close" -> null;
					default -> null;
				});
	}

	@Test
	void exposesPostgresSqlTimeTipInSingleTableAndRuntimeEnvironment() {
		List<String> callLog = new ArrayList<>();
		Connection proxyConn = createPostgresProxyConnection(callLog, new AtomicBoolean(false));
		HikariDataSource spyDataSource = new HikariDataSource() {
			@Override
			public Connection getConnection() {
				return proxyConn;
			}
		};
		CollectorProperties props = new CollectorProperties();
		props.setMode(CollectorMode.FULL);
		props.getMcp().getDatasource().setIsolatedPoolEnabled(false);
		ForensicSqlExecutor exec = new ForensicSqlExecutor(spyDataSource, props);
		try {
			org.springframework.jdbc.core.JdbcTemplate jdbcTemplate =
					new org.springframework.jdbc.core.JdbcTemplate(spyDataSource);
			CollectorKnowledgeProvider provider = new CollectorKnowledgeProvider(
					new org.henbru.antidos.collector.docs.DocumentationService(),
					props,
					exec,
					jdbcTemplate,
					null, null, null, null,
					new com.fasterxml.jackson.databind.ObjectMapper().findAndRegisterModules());

			var tableInfo = provider.describeSingleTable("client_events");
			assertEquals("TIMESTAMPTZ", tableInfo.get("timestampStorage"));
			String sqlTimeTip = String.valueOf(tableInfo.get("sqlTimeTip"));
			assertTrue(sqlTimeTip.contains("TIMESTAMPTZ"));
			assertTrue(sqlTimeTip.contains("date_trunc('hour', slot_time)"));
			assertTrue(sqlTimeTip.contains("TRUE/FALSE"));

			String envJson = provider.readResource(CollectorKnowledgeProvider.URI_RUNTIME_ENV).text();
			assertTrue(envJson.contains("\"postgresSyntaxTip\""));
			assertTrue(envJson.contains("TRUE/FALSE"));
		} finally {
			exec.shutdownWatchdog();
			spyDataSource.close();
		}
	}
}
