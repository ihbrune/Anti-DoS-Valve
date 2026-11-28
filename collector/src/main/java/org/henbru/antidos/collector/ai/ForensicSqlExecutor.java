package org.henbru.antidos.collector.ai;

import com.zaxxer.hikari.HikariDataSource;
import jakarta.annotation.PreDestroy;
import java.io.IOException;
import java.io.InputStream;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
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
import javax.sql.DataSource;
import org.henbru.antidos.collector.config.CollectorProperties;
import org.sqlite.SQLiteConnection;
import org.sqlite.SQLiteLimits;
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
			"IMPORT", "EXPORT", "RETURNING", "SHARE", "NOWAIT"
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
			"PRINTF", "REPEAT"
	);

	public record SqlQueryResult(
			String dialect,
			long executionTimeMs,
			List<String> columns,
			int rowCount,
			boolean truncated,
			int appliedLimit,
			List<Map<String, Object>> rows
	) {}

	private final DataSource dataSource;
	private final CollectorProperties properties;
	private final ScheduledExecutorService watchdog = Executors.newSingleThreadScheduledExecutor(r -> {
		Thread t = new Thread(r, "mcp-sql-watchdog");
		t.setDaemon(true);
		return t;
	});
	private volatile String cachedDialect;

	public ForensicSqlExecutor(DataSource dataSource, CollectorProperties properties) {
		this.dataSource = dataSource;
		this.properties = properties;
	}

	@PreDestroy
	void shutdownWatchdog() {
		watchdog.shutdownNow();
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
		} catch (Exception ignored) {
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
				if (peekNextNonCommentChar(rawSql, i) == '(') {
					String upperIdent = ident.toString().trim().toUpperCase(Locale.ROOT);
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
		String cleanSql = validateReadOnlyQuery(sql);
		return executeValidatedQuery(cleanSql, requestedLimit);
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

		try (Connection conn = dataSource.getConnection()) {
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
						} catch (SQLException ignored) {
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
					evictConnectionIfPooled(conn);
				}
			}
		} catch (SQLException e) {
			throw new IllegalArgumentException("SQL query execution failed: " + e.getMessage(), e);
		}
	}

	private void evictConnectionIfPooled(Connection conn) {
		if (dataSource instanceof HikariDataSource hikari) {
			try {
				hikari.evictConnection(conn);
			} catch (Exception ignored) {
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
			} catch (SQLFeatureNotSupportedException ignored) {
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
