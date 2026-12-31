package org.henbru.antidos.collector.ai;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import com.zaxxer.hikari.HikariPoolMXBean;
import jakarta.annotation.PreDestroy;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.sql.DataSource;
import org.henbru.antidos.collector.config.CollectorProperties;
import org.henbru.antidos.collector.security.CollectorAuthContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.sqlite.SQLiteConfig;
import org.sqlite.SQLiteConnection;
import org.sqlite.SQLiteDataSource;
import org.sqlite.SQLiteLimits;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * Guarded read-only SQL execution engine for forensic AI queries.
 * Enforces syntactic validation (single SELECT/WITH/EXPLAIN QUERY PLAN statement,
 * keyword and side-effect function denylists, no dollar-quoting/escape-strings/semicolon chaining),
 * JDBC connection-level read-only guards ({@code PRAGMA query_only=ON} + {@code SQLITE_LIMIT_LENGTH}
 * on SQLite, explicit {@code setAutoCommit(false)} + {@code SET TRANSACTION READ ONLY} + rollback
 * on PostgreSQL), active cancellation watchdog timeouts, byte-budget caps, and Hikari pool eviction
 * if connection state cannot be cleanly restored.
 */
@Service
public class ForensicSqlExecutor {

	private static final Set<String> FORBIDDEN_KEYWORDS = Set.of(
			"INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "REPLACE",
			"TRUNCATE", "ATTACH", "DETACH", "VACUUM", "REINDEX", "PRAGMA",
			"GRANT", "REVOKE", "COPY", "CALL", "MERGE", "INTO", "LOAD_EXTENSION",
			"DO", "SET", "RESET", "SHOW", "LISTEN", "NOTIFY", "UNLISTEN",
			"LOCK", "PREPARE", "EXECUTE", "DEALLOCATE", "DISCARD",
			"IMPORT", "EXPORT", "RETURNING", "SHARE", "NOWAIT", "RECURSIVE", "UESCAPE"
	);

	/**
	 * Identifier prefix of SQLite's pragma table-valued functions ({@code pragma_database_list},
	 * {@code pragma_table_info}, ...). They can be queried like tables, with or without parentheses,
	 * and would reveal the database file path and server configuration.
	 */
	private static final String FORBIDDEN_IDENTIFIER_PREFIX = "PRAGMA_";

	/**
	 * Server-configuration, credential, and internal administrative tables (including
	 * {@code system_settings}, which may store webhook secret URLs, and {@code flyway_schema_history})
	 * that are never needed for forensic analysis and would disclose secrets, file paths,
	 * authentication rules, or other sessions' queries.
	 */
	private static final Set<String> FORBIDDEN_RELATIONS = Set.of(
			"PG_SETTINGS", "PG_FILE_SETTINGS", "PG_HBA_FILE_RULES", "PG_IDENT_FILE_MAPPINGS",
			"PG_SHADOW", "PG_AUTHID", "PG_USER_MAPPINGS", "PG_STAT_ACTIVITY", "PG_STAT_SSL",
			"PG_STAT_GSSAPI", "PG_STAT_REPLICATION", "PG_CONFIG", "PG_BACKEND_MEMORY_CONTEXTS",
			"SYSTEM_SETTINGS", "FLYWAY_SCHEMA_HISTORY",
			"NOTIFICATION_TARGETS", "NOTIFICATION_RULES", "NOTIFICATION_STATE", "NOTIFICATION_DELIVERY_LOG"
	);

	private static final Set<String> FORBIDDEN_FUNCTIONS = Set.of(
			"SETVAL", "NEXTVAL", "CURRVAL", "LASTVAL", "SET_CONFIG",
			"PG_ADVISORY_LOCK", "PG_ADVISORY_XACT_LOCK",
			"PG_ADVISORY_LOCK_SHARED", "PG_ADVISORY_XACT_LOCK_SHARED",
			"PG_TRY_ADVISORY_LOCK", "PG_TRY_ADVISORY_XACT_LOCK",
			"PG_TRY_ADVISORY_LOCK_SHARED", "PG_TRY_ADVISORY_XACT_LOCK_SHARED",
			"PG_ADVISORY_UNLOCK", "PG_ADVISORY_UNLOCK_SHARED", "PG_ADVISORY_UNLOCK_ALL",
			"PG_TERMINATE_BACKEND", "PG_CANCEL_BACKEND", "PG_RELOAD_CONF",
			"PG_ROTATE_LOGFILE", "PG_LOG_BACKEND_MEMORY_CONTEXTS", "PG_PROMOTE",
			"PG_SLEEP", "PG_SLEEP_FOR", "PG_SLEEP_UNTIL",
			"PG_READ_FILE", "PG_READ_BINARY_FILE", "PG_LS_DIR", "PG_LS_LOGDIR",
			"PG_LS_WALDIR", "PG_LS_TMPDIR", "PG_LS_ARCHIVE_STATUSDIR", "PG_STAT_FILE",
			"LO_CREAT", "LO_CREATE", "LO_OPEN", "LO_WRITE", "LO_PUT",
			"LO_UNLINK", "LO_IMPORT", "LO_EXPORT", "LO_FROM_BYTEA", "LO_GET",
			"DBLINK", "DBLINK_EXEC", "DBLINK_CONNECT", "DBLINK_CONNECT_U",
			"ZEROBLOB", "RANDOMBLOB", "LOAD_EXTENSION", "FTS3_TOKENIZER",
			"PRINTF", "FORMAT", "REPEAT", "LPAD", "RPAD",
			"CURRENT_SETTING", "PG_SHOW_ALL_SETTINGS", "PG_SHOW_ALL_FILE_SETTINGS",
			"PG_CURRENT_LOGFILE", "PG_CONF_LOAD_TIME",
			"PG_STAT_GET_ACTIVITY", "PG_GET_BACKEND_MEMORY_CONTEXTS", "PG_STAT_GET_WAL_SENDERS",
			"QUERY_TO_XML", "QUERY_TO_XML_AND_XMLSCHEMA", "QUERY_TO_XMLSCHEMA",
			"TABLE_TO_XML", "TABLE_TO_XML_AND_XMLSCHEMA", "TABLE_TO_XMLSCHEMA",
			"SCHEMA_TO_XML", "SCHEMA_TO_XML_AND_XMLSCHEMA", "SCHEMA_TO_XMLSCHEMA",
			"DATABASE_TO_XML", "DATABASE_TO_XML_AND_XMLSCHEMA", "DATABASE_TO_XMLSCHEMA",
			"CURSOR_TO_XML", "CURSOR_TO_XMLSCHEMA"
	);

	private static final Pattern EPOCH_MILLIS_LITERAL_PATTERN = Pattern.compile("\\b([1-4]\\d{12})\\b");

	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record SqlQueryResult(
			String dialect,
			long executionTimeMs,
			List<String> columns,
			int rowCount,
			boolean truncated,
			int appliedLimit,
			List<Map<String, Object>> rows,
			String emptyResultHint,
			Map<String, String> detectedTimestampsUtc,
			String truncationHint
	) {
		public SqlQueryResult(
				String dialect,
				long executionTimeMs,
				List<String> columns,
				int rowCount,
				boolean truncated,
				int appliedLimit,
				List<Map<String, Object>> rows) {
			this(dialect, executionTimeMs, columns, rowCount, truncated, appliedLimit, rows, null, null, null);
		}

		public SqlQueryResult(
				String dialect,
				long executionTimeMs,
				List<String> columns,
				int rowCount,
				boolean truncated,
				int appliedLimit,
				List<Map<String, Object>> rows,
				String emptyResultHint) {
			this(dialect, executionTimeMs, columns, rowCount, truncated, appliedLimit, rows, emptyResultHint, null, null);
		}

		public SqlQueryResult withEmptyResultHint(String hint) {
			return new SqlQueryResult(
					dialect, executionTimeMs, columns, rowCount, truncated, appliedLimit, rows,
					hint, detectedTimestampsUtc, truncationHint);
		}

		public SqlQueryResult withHints(
				String emptyHint,
				Map<String, String> detectedTs,
				String truncHint) {
			return new SqlQueryResult(
					dialect, executionTimeMs, columns, rowCount, truncated, appliedLimit, rows,
					emptyHint, detectedTs, truncHint);
		}

		public SqlQueryResult withCappedRows(
				List<Map<String, Object>> cappedRows,
				String truncHint,
				Map<String, String> detectedTs,
				String emptyHint) {
			return new SqlQueryResult(
					dialect, executionTimeMs, columns, cappedRows.size(), true, appliedLimit, cappedRows,
					emptyHint, detectedTs, truncHint);
		}
	}

	/**
	 * Extracts distinct 13-digit epoch-millisecond literals ({@code 2001..2128}) from SQL text
	 * so LLM callers can immediately verify whether manual timestamp arithmetic landed on the
	 * intended UTC window.
	 */
	public static Map<String, String> extractEpochMillisLiterals(String sql) {
		if (sql == null || sql.isBlank()) {
			return null;
		}
		Matcher m = EPOCH_MILLIS_LITERAL_PATTERN.matcher(sql);
		Map<String, String> resolved = new LinkedHashMap<>();
		while (m.find() && resolved.size() < 8) {
			String raw = m.group(1);
			if (resolved.containsKey(raw)) {
				continue;
			}
			try {
				long epochMs = Long.parseLong(raw);
				if (epochMs >= 1_000_000_000_000L && epochMs <= 4_999_999_999_999L) {
					resolved.put(raw, Instant.ofEpochMilli(epochMs).toString());
				}
			} catch (NumberFormatException _) {
			}
		}
		return resolved.isEmpty() ? null : resolved;
	}

	public record PoolDiagnostics(
			boolean isolatedPoolEnabled,
			boolean isolatedPoolActive,
			boolean dedicatedCredentialsConfigured,
			String poolMode,
			int activeConnections,
			int idleConnections,
			int maxPoolSize
	) {}

	private static final Logger log = LoggerFactory.getLogger(ForensicSqlExecutor.class);

	private final DataSource dataSource;
	private final CollectorProperties properties;
	private final McpTelemetryService telemetryService;
	private final Object poolLock = new Object();
	private final ScheduledExecutorService watchdog = Executors.newSingleThreadScheduledExecutor(r -> {
		Thread t = new Thread(r, "mcp-sql-watchdog");
		t.setDaemon(true);
		return t;
	});
	private volatile String cachedDialect;
	private volatile HikariDataSource isolatedPool;
	private volatile boolean isolatedPoolFailed = false;

	public ForensicSqlExecutor(DataSource dataSource, CollectorProperties properties) {
		this(dataSource, properties, null);
	}

	@Autowired
	public ForensicSqlExecutor(
			DataSource dataSource,
			CollectorProperties properties,
			@Autowired(required = false) McpTelemetryService telemetryService) {
		this.dataSource = dataSource;
		this.properties = properties;
		this.telemetryService = telemetryService;
	}

	@PreDestroy
	void shutdownWatchdog() {
		watchdog.shutdownNow();
		closeIsolatedPool();
	}

	public PoolDiagnostics getPoolDiagnostics() {
		CollectorProperties.McpDatasourceConfig dsCfg = properties.getMcp().getDatasource();
		boolean hasCreds = dsCfg.getUsername() != null && !dsCfg.getUsername().isBlank();
		HikariDataSource pool = this.isolatedPool;
		if (pool != null && !pool.isClosed()) {
			int active = 0;
			int idle = 0;
			HikariPoolMXBean mx = pool.getHikariPoolMXBean();
			if (mx != null) {
				active = mx.getActiveConnections();
				idle = mx.getIdleConnections();
			}
			String mode = "SQLITE".equals(getDialect())
					? "SQLITE_OPEN_READONLY"
					: (hasCreds ? "POSTGRES_DEDICATED_RO_ROLE" : "POSTGRES_READONLY_POOL");
			return new PoolDiagnostics(
					dsCfg.isIsolatedPoolEnabled(), true, hasCreds, mode,
					active, idle, pool.getMaximumPoolSize());
		}
		int primaryMax = (dataSource instanceof HikariDataSource h) ? h.getMaximumPoolSize() : 0;
		return new PoolDiagnostics(
				dsCfg.isIsolatedPoolEnabled(), false, hasCreds,
				"PRIMARY_SHARED", 0, 0, primaryMax);
	}

	private void closeIsolatedPool() {
		synchronized (poolLock) {
			if (isolatedPool != null) {
				try {
					isolatedPool.close();
				} catch (Exception _) {
				}
				isolatedPool = null;
			}
		}
	}

	private DataSource resolveExecutionDataSource() {
		CollectorProperties.McpDatasourceConfig dsCfg = properties.getMcp().getDatasource();
		if (!dsCfg.isIsolatedPoolEnabled()) {
			closeIsolatedPool();
			return this.dataSource;
		}
		if (isolatedPoolFailed || !(this.dataSource instanceof HikariDataSource primaryHikari)) {
			return this.dataSource;
		}
		HikariDataSource existing = this.isolatedPool;
		if (existing != null && !existing.isClosed()) {
			return existing;
		}
		synchronized (poolLock) {
			if (this.isolatedPool != null && !this.isolatedPool.isClosed()) {
				return this.isolatedPool;
			}
			try {
				String rawUrl = (dsCfg.getUrl() != null && !dsCfg.getUrl().isBlank())
						? dsCfg.getUrl().trim()
						: primaryHikari.getJdbcUrl();
				if (rawUrl == null || rawUrl.isBlank()) {
					return this.dataSource;
				}
				if (rawUrl.toLowerCase(Locale.ROOT).startsWith("jdbc:sqlite:")) {
					String pathPart = rawUrl.substring("jdbc:sqlite:".length());
					int qIdx = pathPart.indexOf('?');
					if (qIdx >= 0) {
						pathPart = pathPart.substring(0, qIdx);
					}
					if (pathPart.isBlank() || ":memory:".equals(pathPart) || rawUrl.contains("mode=memory")) {
						return this.dataSource;
					}
					File dbFile = new File(pathPart);
					if (!dbFile.isFile()) {
						return this.dataSource;
					}
					SQLiteConfig sqCfg = new SQLiteConfig();
					sqCfg.setReadOnly(true);
					sqCfg.setBusyTimeout(60_000);
					SQLiteDataSource sqDs = new SQLiteDataSource(sqCfg);
					sqDs.setUrl("jdbc:sqlite:" + dbFile.getAbsolutePath());

					HikariConfig hc = new HikariConfig();
					hc.setPoolName("mcp-forensic-ro-pool");
					hc.setDataSource(sqDs);
					hc.setMaximumPoolSize(dsCfg.getMaxPoolSize());
					hc.setMinimumIdle(0);
					hc.setIdleTimeout(60_000L);
					hc.setReadOnly(true);
					this.isolatedPool = new HikariDataSource(hc);
					return this.isolatedPool;
				} else {
					boolean hasCustomUser = dsCfg.getUsername() != null && !dsCfg.getUsername().isBlank();
					HikariConfig hc = new HikariConfig();
					hc.setPoolName("mcp-forensic-ro-pool");
					hc.setJdbcUrl(rawUrl);
					hc.setUsername(hasCustomUser ? dsCfg.getUsername().trim() : primaryHikari.getUsername());
					hc.setPassword(hasCustomUser ? dsCfg.getPassword() : primaryHikari.getPassword());
					if (primaryHikari.getDriverClassName() != null) {
						hc.setDriverClassName(primaryHikari.getDriverClassName());
					}
					hc.setMaximumPoolSize(dsCfg.getMaxPoolSize());
					hc.setMinimumIdle(0);
					hc.setIdleTimeout(60_000L);
					hc.setReadOnly(true);
					hc.setAutoCommit(false);
					if ("POSTGRESQL".equals(getDialect())) {
						hc.setConnectionInitSql("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY;");
					}
					this.isolatedPool = new HikariDataSource(hc);
					return this.isolatedPool;
				}
			} catch (Exception e) {
				log.warn("Failed to initialize isolated MCP read-only datasource pool; falling back to primary datasource: {}", e.getMessage());
				this.isolatedPoolFailed = true;
				return this.dataSource;
			}
		}
	}

	public String getDialect() {
		String existing = this.cachedDialect;
		if (existing != null) {
			return existing;
		}
		String detected = detectDialect(dataSource);
		this.cachedDialect = detected;
		return detected;
	}

	private static String detectDialect(DataSource dataSource) {
		if (dataSource == null) {
			return "SQLITE";
		}
		try (Connection conn = dataSource.getConnection()) {
			String url = conn.getMetaData().getURL();
			if (url != null) {
				String lowerUrl = url.toLowerCase(Locale.ROOT);
				if (lowerUrl.startsWith("jdbc:sqlite:")) {
					return "SQLITE";
				}
				if (lowerUrl.startsWith("jdbc:postgresql:")) {
					return "POSTGRESQL";
				}
			}
			String product = conn.getMetaData().getDatabaseProductName();
			if (product != null) {
				String lowerProd = product.toLowerCase(Locale.ROOT);
				if (lowerProd.contains("sqlite")) {
					return "SQLITE";
				}
				if (lowerProd.contains("postgres")) {
					return "POSTGRESQL";
				}
			}
		} catch (Exception _) {
		}
		return "GENERIC";
	}

	/**
	 * Validates that {@code rawSql} is a single read-only query without mutating or administrative keywords,
	 * returning the normalized SQL statement with any optional trailing semicolon stripped.
	 */
	public static String validateReadOnlyQuery(String rawSql) {
		if (rawSql == null || rawSql.isBlank()) {
			throw new IllegalArgumentException("SQL query must not be empty.");
		}

		List<String> tokens = new ArrayList<>();
		int len = rawSql.length();
		int i = 0;
		boolean semicolonSeen = false;
		int firstSemicolonIndex = -1;

		while (i < len) {
			char c = rawSql.charAt(i);

			if (isSqlWhitespace(c)) {
				i++;
				continue;
			}

			// Line comment: -- ... \n
			if (c == '-' && i + 1 < len && rawSql.charAt(i + 1) == '-') {
				i += 2;
				while (i < len && rawSql.charAt(i) != '\n' && rawSql.charAt(i) != '\r') {
					i++;
				}
				continue;
			}

			// Block comment: /* ... */ (reject nested /* to prevent SQLite/PostgreSQL parser divergence)
			if (c == '/' && i + 1 < len && rawSql.charAt(i + 1) == '*') {
				i += 2;
				boolean closed = false;
				while (i + 1 < len) {
					if (rawSql.charAt(i) == '/' && rawSql.charAt(i + 1) == '*') {
						throw new IllegalArgumentException("Nested block comments are not permitted in forensic SQL queries.");
					}
					if (rawSql.charAt(i) == '*' && rawSql.charAt(i + 1) == '/') {
						i += 2;
						closed = true;
						break;
					}
					i++;
				}
				if (!closed) {
					throw new IllegalArgumentException("Unclosed block comment in SQL query.");
				}
				continue;
			}

			if (semicolonSeen) {
				throw new IllegalArgumentException(
						"Multiple SQL statements are forbidden; submit a single read-only SELECT or WITH query.");
			}

			if (c == ';') {
				semicolonSeen = true;
				firstSemicolonIndex = i;
				i++;
				continue;
			}

			if (c == '$') {
				throw new IllegalArgumentException(
						"Dollar-quoted strings or parameters ('$') are not permitted in forensic SQL queries.");
			}

			if (c == '[') {
				throw new IllegalArgumentException(
						"Bracketed identifiers ([...]) are not permitted; use standard SQL identifiers.");
			}

			if ((c == 'E' || c == 'e') && i + 1 < len && rawSql.charAt(i + 1) == '\'') {
				throw new IllegalArgumentException(
						"PostgreSQL escape string literals (E'...') are not permitted; use standard SQL single quotes.");
			}

			if ((c == 'U' || c == 'u') && i + 2 < len && rawSql.charAt(i + 1) == '&'
					&& (rawSql.charAt(i + 2) == '"' || rawSql.charAt(i + 2) == '\'')) {
				throw new IllegalArgumentException(
						"PostgreSQL Unicode-escaped identifiers or strings (U&\"...\" / U&'...') are not permitted in forensic SQL queries.");
			}

			// Single-quoted string literal
			if (c == '\'') {
				i++;
				boolean closed = false;
				while (i < len) {
					char sc = rawSql.charAt(i);
					if (sc == '\\') {
						throw new IllegalArgumentException(
								"Backslash escapes inside string literals are not permitted in forensic SQL queries; escape single quotes by doubling them ('').");
					}
					if (sc == '\'') {
						if (i + 1 < len && rawSql.charAt(i + 1) == '\'') {
							i += 2;
						} else {
							i++;
							closed = true;
							break;
						}
					} else {
						i++;
					}
				}
				if (!closed) {
					throw new IllegalArgumentException("Unclosed single-quoted string literal in SQL query.");
				}
				continue;
			}

			// Double-quoted or backtick identifier
			if (c == '"' || c == '`') {
				char quote = c;
				i++;
				StringBuilder ident = new StringBuilder();
				boolean closed = false;
				while (i < len) {
					char qc = rawSql.charAt(i);
					if (qc == '\\') {
						throw new IllegalArgumentException(
								"Backslash escapes inside quoted identifiers are not permitted in forensic SQL queries.");
					}
					if (qc == quote) {
						if (i + 1 < len && rawSql.charAt(i + 1) == quote) {
							ident.append(quote);
							i += 2;
						} else {
							i++;
							closed = true;
							break;
						}
					} else {
						ident.append(qc);
						i++;
					}
				}
				if (!closed) {
					throw new IllegalArgumentException("Unclosed quoted identifier in SQL query.");
				}
				String upperIdent = ident.toString().trim().toUpperCase(Locale.ROOT);
				rejectForbiddenIdentifier(upperIdent);
				if (peekNextNonCommentChar(rawSql, i) == '(') {
					if (FORBIDDEN_FUNCTIONS.contains(upperIdent)) {
						throw new IllegalArgumentException(
								"Forbidden SQL function '" + upperIdent + "' is not permitted in read-only forensic queries.");
					}
				}
				continue;
			}

			if (Character.isLetter(c) || c == '_') {
				int start = i;
				i++;
				while (i < len && (Character.isLetterOrDigit(rawSql.charAt(i))
						|| rawSql.charAt(i) == '_')) {
					i++;
				}
				String upperToken = rawSql.substring(start, i).toUpperCase(Locale.ROOT);
				rejectForbiddenIdentifier(upperToken);
				if (peekNextNonCommentChar(rawSql, i) == '(' && FORBIDDEN_FUNCTIONS.contains(upperToken)) {
					throw new IllegalArgumentException(
							"Forbidden SQL function '" + upperToken + "' is not permitted in read-only forensic queries.");
				}
				tokens.add(upperToken);
				continue;
			}

			i++;
		}

		if (tokens.isEmpty()) {
			throw new IllegalArgumentException("SQL query does not contain an executable SELECT statement.");
		}

		String first = tokens.getFirst();
		if (!"SELECT".equals(first) && !"WITH".equals(first) && !"EXPLAIN".equals(first)) {
			throw new IllegalArgumentException(
					"Only read-only SELECT, WITH, or EXPLAIN QUERY PLAN queries are permitted (found '" + first + "').");
		}

		if ("EXPLAIN".equals(first)) {
			if (tokens.contains("ANALYZE")) {
				throw new IllegalArgumentException("EXPLAIN ANALYZE is not permitted in read-only forensic queries.");
			}
			if (!tokens.contains("SELECT") && !tokens.contains("WITH")) {
				throw new IllegalArgumentException("EXPLAIN must target a SELECT or WITH query.");
			}
		}

		for (int idx = 0; idx < tokens.size(); idx++) {
			String token = tokens.get(idx);
			if (FORBIDDEN_KEYWORDS.contains(token)) {
				if ("RETURNING".equals(token) && idx > 0 && "AS".equals(tokens.get(idx - 1))) {
					throw new IllegalArgumentException(
							"Forbidden SQL keyword 'RETURNING' is not permitted in read-only forensic queries (it is also a reserved SQL keyword; use a different column alias such as 'AS ret').");
				}
				throw new IllegalArgumentException(
						"Forbidden SQL keyword '" + token + "' is not permitted in read-only forensic queries.");
			}
			if ("FOR".equals(token) && idx + 1 < tokens.size()) {
				String next = tokens.get(idx + 1);
				if ("UPDATE".equals(next) || "SHARE".equals(next) || "NO".equals(next) || "KEY".equals(next)) {
					throw new IllegalArgumentException(
							"Row-locking 'FOR " + next + "' clause is not permitted in read-only forensic queries.");
				}
			}
		}

		String cleaned = firstSemicolonIndex >= 0 ? rawSql.substring(0, firstSemicolonIndex) : rawSql;
		return cleaned.trim();
	}

	private static void rejectForbiddenIdentifier(String upperIdentifier) {
		if (upperIdentifier.startsWith(FORBIDDEN_IDENTIFIER_PREFIX)) {
			throw new IllegalArgumentException(
					"SQLite pragma functions ('" + upperIdentifier
							+ "') are not permitted in read-only forensic queries; use get_forensic_reference(topic=\"schema\") instead.");
		}
		if (FORBIDDEN_RELATIONS.contains(upperIdentifier)) {
			throw new IllegalArgumentException(
					"Server configuration catalog '" + upperIdentifier + "' is not permitted in read-only forensic queries.");
		}
	}

	private static boolean isSqlWhitespace(char c) {
		return Character.isWhitespace(c) || Character.isSpaceChar(c);
	}

	private static char peekNextNonCommentChar(String sql, int startIdx) {
		int len = sql.length();
		int i = startIdx;
		while (i < len) {
			char c = sql.charAt(i);
			if (isSqlWhitespace(c)) {
				i++;
				continue;
			}
			if (c == '-' && i + 1 < len && sql.charAt(i + 1) == '-') {
				i += 2;
				while (i < len && sql.charAt(i) != '\n' && sql.charAt(i) != '\r') {
					i++;
				}
				continue;
			}
			if (c == '/' && i + 1 < len && sql.charAt(i + 1) == '*') {
				i += 2;
				int depth = 1;
				while (i < len && depth > 0) {
					if (i + 1 < len && sql.charAt(i) == '/' && sql.charAt(i + 1) == '*') {
						depth++;
						i += 2;
					} else if (i + 1 < len && sql.charAt(i) == '*' && sql.charAt(i + 1) == '/') {
						depth--;
						i += 2;
					} else {
						i++;
					}
				}
				continue;
			}
			return c;
		}
		return '\0';
	}

	public SqlQueryResult executeQuery(String sql, Integer requestedLimit) {
		if (!properties.isMcpSqlToolEffectivelyEnabled()) {
			String reason = properties.isDemoMode() && !properties.getMcp().isSqlAllowedInDemoMode()
					? "Forensic SQL tool is disabled in demo mode unless collector.mcp.sql-allowed-in-demo-mode=true."
					: "Forensic SQL tool is disabled via configuration (collector.mcp.sql-tool-enabled=false).";
			throw new IllegalStateException(reason);
		}
		CollectorAuthContext.AuthPrincipal caller = CollectorAuthContext.get();
		if (caller != null && !properties.getMcp().isSqlAllowedForRole(caller.role())) {
			throw new IllegalStateException("Forensic SQL is not permitted for token role '" + caller.role()
					+ "' (collector.mcp.sql-allowed-roles).");
		}
		long startNanos = System.nanoTime();
		String actor = CollectorAuthContext.getEffectiveActor("loopback");
		try {
			String cleanSql = validateReadOnlyQuery(sql);
			SqlQueryResult res = executeValidatedQuery(cleanSql, requestedLimit);
			if (telemetryService != null) {
				telemetryService.recordSqlQuery(sql, actor, res.executionTimeMs(), res.rowCount(), res.truncated(), "OK");
			}
			return res;
		} catch (RuntimeException ex) {
			if (telemetryService != null) {
				long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
				String msg = ex.getMessage() != null ? ex.getMessage().toLowerCase(Locale.ROOT) : "";
				String outcome = msg.contains("timed out") ? "TIMEOUT" : "REJECTED";
				telemetryService.recordSqlQuery(sql, actor, elapsedMs, 0, false, outcome);
			}
			throw ex;
		}
	}

	/**
	 * Executes an already-validated SQL statement inside the DB-level read-only sandbox.
	 * Package-private so security tests can verify the database-level second line of defense directly.
	 */
	SqlQueryResult executeValidatedQuery(String cleanSql, Integer requestedLimit) {
		CollectorProperties.McpConfig mcpCfg = properties.getMcp();
		int maxRowsCap = mcpCfg.getSqlMaxRows();
		int effectiveLimit = requestedLimit == null
				? maxRowsCap
				: Math.max(1, Math.min(requestedLimit, maxRowsCap));
		int timeoutSeconds = mcpCfg.getSqlQueryTimeoutSeconds();
		int maxCellChars = mcpCfg.getSqlMaxCellChars();
		int maxResultBytes = mcpCfg.getSqlMaxResultBytes();

		String dialect = getDialect();
		boolean sqlite = "SQLITE".equals(dialect);

		long startNanos = System.nanoTime();
		long deadlineNanos = startNanos + TimeUnit.SECONDS.toNanos(timeoutSeconds);

		DataSource execDs = resolveExecutionDataSource();
		try (Connection conn = execDs.getConnection()) {
			boolean toggledSqliteQueryOnly = false;
			boolean changedSqliteLimit = false;
			int prevSqliteLimitLength = -1;
			boolean toggledAutoCommit = false;
			boolean previousAutoCommit = true;
			boolean toggledJdbcReadOnly = false;
			boolean previousReadOnly = false;
			boolean dirtyConnection = false;
			AtomicBoolean timedOut = new AtomicBoolean(false);

			try {
				if (sqlite) {
					if (!isSqliteQueryOnly(conn)) {
						try (Statement pragmaOn = conn.createStatement()) {
							pragmaOn.execute("PRAGMA query_only = ON");
						}
						toggledSqliteQueryOnly = true;
					}
					if (conn.isWrapperFor(SQLiteConnection.class)) {
						SQLiteConnection sqliteConn = conn.unwrap(SQLiteConnection.class);
						prevSqliteLimitLength = sqliteConn.getDatabase()
								.limit(SQLiteLimits.SQLITE_LIMIT_LENGTH.getId(), maxResultBytes);
						changedSqliteLimit = true;
					}
				} else {
					previousAutoCommit = conn.getAutoCommit();
					previousReadOnly = conn.isReadOnly();
					if (previousAutoCommit) {
						conn.setAutoCommit(false);
						toggledAutoCommit = true;
					}
					if (!previousReadOnly) {
						conn.setReadOnly(true);
						toggledJdbcReadOnly = true;
					}
					try (Statement txStmt = conn.createStatement()) {
						txStmt.execute("SET TRANSACTION READ ONLY");
						if ("POSTGRESQL".equals(dialect)) {
							txStmt.execute("SET LOCAL statement_timeout = " + (timeoutSeconds * 1000L));
						}
					}
				}

				try (Statement stmt = conn.createStatement()) {
					stmt.setQueryTimeout(timeoutSeconds);
					stmt.setMaxRows(effectiveLimit + 1);

					ScheduledFuture<?> watchdogFuture = watchdog.schedule(() -> {
						timedOut.set(true);
						try {
							stmt.cancel();
						} catch (SQLException _) {
						}
					}, timeoutSeconds, TimeUnit.SECONDS);

					try (ResultSet rs = stmt.executeQuery(cleanSql)) {
						ResultSetMetaData meta = rs.getMetaData();
						int colCount = meta.getColumnCount();
						List<String> columns = new ArrayList<>(colCount);
						int[] columnTypes = new int[colCount];
						for (int c = 1; c <= colCount; c++) {
							String label = meta.getColumnLabel(c);
							columns.add(label != null && !label.isBlank() ? label : meta.getColumnName(c));
							columnTypes[c - 1] = meta.getColumnType(c);
						}

						List<Map<String, Object>> rows = new ArrayList<>();
						boolean truncated = false;
						long cumulativeBytes = 0L;

						while (rs.next()) {
							if (timedOut.get() || System.nanoTime() > deadlineNanos) {
								timedOut.set(true);
								break;
							}
							if (rows.size() >= effectiveLimit) {
								truncated = true;
								break;
							}
							Map<String, Object> row = new LinkedHashMap<>();
							long rowBytes = 0L;
							for (int c = 1; c <= colCount; c++) {
								Object formattedVal = readCellValue(rs, c, columnTypes[c - 1], maxCellChars);
								row.put(columns.get(c - 1), formattedVal);
								rowBytes += estimatedCellBytes(formattedVal);
							}
							if (cumulativeBytes + rowBytes > maxResultBytes) {
								if (rows.isEmpty()) {
									throw new IllegalArgumentException(
											"SQL query result exceeded maximum byte budget (" + maxResultBytes + " bytes).");
								}
								truncated = true;
								break;
							}
							cumulativeBytes += rowBytes;
							rows.add(row);
						}

						if (timedOut.get()) {
							dirtyConnection = true;
							throw new IllegalArgumentException(
									"SQL query timed out after " + timeoutSeconds
											+ "s. Narrow the time window or query aggregated rollup tables.");
						}

						long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
						return new SqlQueryResult(
								dialect,
								elapsedMs,
								columns,
								rows.size(),
								truncated,
								effectiveLimit,
								rows);
					} finally {
						watchdogFuture.cancel(false);
					}
				} catch (SQLException e) {
					if (timedOut.get()) {
						dirtyConnection = true;
						throw new IllegalArgumentException(
								"SQL query timed out after " + timeoutSeconds
										+ "s. Narrow the time window or query aggregated rollup tables.",
								e);
					}
					throw e;
				}
			} finally {
				if (sqlite) {
					if (changedSqliteLimit && prevSqliteLimitLength >= 0) {
						try {
							if (conn.isWrapperFor(SQLiteConnection.class)) {
								conn.unwrap(SQLiteConnection.class).getDatabase()
										.limit(SQLiteLimits.SQLITE_LIMIT_LENGTH.getId(), prevSqliteLimitLength);
							}
						} catch (SQLException e) {
							dirtyConnection = true;
						}
					}
					if (toggledSqliteQueryOnly) {
						try (Statement pragmaOff = conn.createStatement()) {
							pragmaOff.execute("PRAGMA query_only = OFF");
						} catch (SQLException e) {
							dirtyConnection = true;
						}
						if (!dirtyConnection && isSqliteQueryOnly(conn)) {
							dirtyConnection = true;
						}
					}
				} else {
					try {
						conn.rollback();
					} catch (SQLException e) {
						dirtyConnection = true;
					}
					if (toggledJdbcReadOnly) {
						try {
							conn.setReadOnly(previousReadOnly);
						} catch (SQLException e) {
							dirtyConnection = true;
						}
					}
					if (toggledAutoCommit) {
						try {
							conn.setAutoCommit(previousAutoCommit);
						} catch (SQLException e) {
							dirtyConnection = true;
						}
					}
				}
				if (dirtyConnection) {
					evictConnectionIfPooled(execDs, conn);
				}
			}
		} catch (SQLException e) {
			throw new IllegalArgumentException(
					"SQL query execution failed: " + e.getMessage() + buildSchemaHint(cleanSql, e.getMessage()), e);
		}
	}

	private static final Pattern MISSING_COLUMN_PATTERN = Pattern.compile(
			"(?i)(?:no such column:\\s*([\\w.]+)|column \"([^\"]+)\" does not exist)");
	private static final Pattern MISSING_TABLE_PATTERN = Pattern.compile(
			"(?i)(?:no such table:\\s*([\\w.]+)|relation \"([^\"]+)\" does not exist)");
	private static final Pattern REFERENCED_TABLE_PATTERN = Pattern.compile(
			"(?i)\\b(?:from|join)\\s+\"?([a-z_][\\w]*)\"?");

	/**
	 * Builds a short, actionable hint for "no such column/table" failures: the real column names of the
	 * tables used in the query, a snake_case suggestion for camelCase identifiers copied from tool results,
	 * and similar table names. Returns an empty string when the failure is of another kind or the schema
	 * cannot be read.
	 */
	private String buildSchemaHint(String sql, String errorMessage) {
		if (errorMessage == null || dataSource == null) {
			return "";
		}
		String missingColumn = firstGroup(MISSING_COLUMN_PATTERN, errorMessage);
		String missingTable = firstGroup(MISSING_TABLE_PATTERN, errorMessage);
		if (missingColumn == null && missingTable == null) {
			return "";
		}
		try (Connection conn = dataSource.getConnection()) {
			DatabaseMetaData md = conn.getMetaData();
			List<String> tables = listQueryableTables(md);
			StringBuilder hint = new StringBuilder(" | Hint: ");
			if (missingTable != null) {
				String bare = stripQualifier(missingTable).toLowerCase(Locale.ROOT);
				String squashed = bare.replace("_", "");
				List<String> similar = tables.stream()
						.filter(t -> t.contains(bare) || bare.contains(t) || t.replace("_", "").equals(squashed))
						.limit(3)
						.toList();
				hint.append("table '").append(missingTable).append("' does not exist.");
				if (!similar.isEmpty()) {
					hint.append(" Did you mean: ").append(String.join(", ", similar)).append('?');
				}
				hint.append(" Available tables: ").append(String.join(", ", tables)).append('.');
				return hint.toString();
			}

			String bareColumn = stripQualifier(missingColumn);
			hint.append("column '").append(missingColumn).append("' does not exist.");
			String snake = toSnakeCase(bareColumn);
			Matcher m = REFERENCED_TABLE_PATTERN.matcher(sql == null ? "" : sql);
			List<String> used = new ArrayList<>();
			while (m.find() && used.size() < 3) {
				String t = m.group(1).toLowerCase(Locale.ROOT);
				if (tables.contains(t) && !used.contains(t)) {
					used.add(t);
				}
			}
			boolean suggested = false;
			for (String table : used) {
				List<String> columns = listColumns(md, table);
				if (!suggested && columns.stream().anyMatch(c -> c.equalsIgnoreCase(snake))
						&& !snake.equalsIgnoreCase(bareColumn)) {
					hint.append(" Did you mean '").append(snake).append("'?");
					suggested = true;
				}
				hint.append(" Columns of ").append(table).append(": ").append(String.join(", ", columns)).append('.');
			}
			hint.append(" SQL column names are snake_case; camelCase names such as subnetGroup or totalRequests"
					+ " only appear in tool results.");
			return hint.toString();
		} catch (Exception ex) {
			log.debug("Could not build SQL schema hint: {}", ex.getMessage());
			return "";
		}
	}

	private static String firstGroup(Pattern pattern, String text) {
		Matcher m = pattern.matcher(text);
		if (m.find()) {
			for (int g = 1; g <= m.groupCount(); g++) {
				if (m.group(g) != null) {
					return m.group(g);
				}
			}
		}
		return null;
	}

	private static String stripQualifier(String identifier) {
		int dot = identifier.lastIndexOf('.');
		return dot >= 0 ? identifier.substring(dot + 1) : identifier;
	}

	private static String toSnakeCase(String identifier) {
		return identifier.replaceAll("([a-z0-9])([A-Z])", "$1_$2").toLowerCase(Locale.ROOT);
	}

	private static List<String> listQueryableTables(DatabaseMetaData md) throws SQLException {
		List<String> tables = new ArrayList<>();
		try (ResultSet rs = md.getTables(null, null, "%", new String[] {"TABLE"})) {
			while (rs.next()) {
				String name = rs.getString("TABLE_NAME");
				if (name == null) {
					continue;
				}
				String lower = name.toLowerCase(Locale.ROOT);
				if (lower.startsWith("sqlite_") || FORBIDDEN_RELATIONS.contains(name.toUpperCase(Locale.ROOT))
						|| tables.contains(lower)) {
					continue;
				}
				tables.add(lower);
			}
		}
		java.util.Collections.sort(tables);
		return tables;
	}

	private static List<String> listColumns(DatabaseMetaData md, String table) throws SQLException {
		List<String> columns = new ArrayList<>();
		try (ResultSet rs = md.getColumns(null, null, table, "%")) {
			while (rs.next()) {
				String name = rs.getString("COLUMN_NAME");
				if (name != null) {
					columns.add(name);
				}
			}
		}
		return columns;
	}

	private static void evictConnectionIfPooled(DataSource ds, Connection conn) {
		if (ds instanceof HikariDataSource hikari) {
			try {
				hikari.evictConnection(conn);
			} catch (Exception _) {
			}
		}
	}

	private static Object readCellValue(ResultSet rs, int colIndex, int sqlType, int maxCellChars) throws SQLException {
		if (sqlType == Types.BINARY
				|| sqlType == Types.VARBINARY
				|| sqlType == Types.LONGVARBINARY
				|| sqlType == Types.BLOB) {
			try (InputStream in = rs.getBinaryStream(colIndex)) {
				if (in != null) {
					int maxBytes = Math.max(1, maxCellChars / 2);
					byte[] buf = new byte[maxBytes + 1];
					int total = 0;
					while (total < buf.length) {
						int n = in.read(buf, total, buf.length - total);
						if (n < 0) {
							break;
						}
						total += n;
					}
					boolean truncated = total > maxBytes;
					int hexBytes = truncated ? maxBytes : total;
					String hex = "0x" + HexFormat.of().formatHex(buf, 0, hexBytes);
					return truncated ? hex + "... [truncated]" : hex;
				}
			} catch (SQLFeatureNotSupportedException _) {
				// Fall through to rs.getObject
			} catch (IOException e) {
				throw new SQLException("Failed to read binary column stream: " + e.getMessage(), e);
			}
		}
		return formatCellValue(rs.getObject(colIndex), maxCellChars);
	}

	private static long estimatedCellBytes(Object formattedVal) {
		if (formattedVal == null) {
			return 4L;
		}
		if (formattedVal instanceof Number || formattedVal instanceof Boolean) {
			return 16L;
		}
		return String.valueOf(formattedVal).length() * 2L + 16L;
	}

	private static boolean isSqliteQueryOnly(Connection conn) {
		try (Statement st = conn.createStatement();
			 ResultSet rs = st.executeQuery("PRAGMA query_only")) {
			return rs.next() && rs.getInt(1) == 1;
		} catch (SQLException e) {
			return false;
		}
	}

	private static Object formatCellValue(Object rawVal, int maxCellChars) {
		if (rawVal == null) {
			return null;
		}
		if (rawVal instanceof Number || rawVal instanceof Boolean) {
			return rawVal;
		}
		if (rawVal instanceof Timestamp ts) {
			return ts.toInstant().toString();
		}
		if (rawVal instanceof byte[] bytes) {
			int cap = Math.min(bytes.length, maxCellChars / 2);
			String hex = "0x" + HexFormat.of().formatHex(bytes, 0, cap);
			return bytes.length > cap ? hex + "... [truncated]" : hex;
		}
		String str = String.valueOf(rawVal);
		if (str.length() > maxCellChars) {
			return str.substring(0, maxCellChars) + "... [truncated]";
		}
		return str;
	}
}
