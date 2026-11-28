package org.henbru.antidos.collector.ai;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import javax.sql.DataSource;
import org.henbru.antidos.collector.config.CollectorProperties;
import org.springframework.stereotype.Service;

/**
 * Guarded read-only SQL execution engine for forensic AI queries.
 * Enforces syntactic validation (single SELECT/WITH/EXPLAIN QUERY PLAN statement,
 * keyword denylist, no semicolon chaining), JDBC connection-level read-only guards
 * ({@code PRAGMA query_only=ON} on SQLite, {@code setReadOnly(true)} on PostgreSQL),
 * query timeouts, row caps, and cell-length truncation.
 */
@Service
public class ForensicSqlExecutor {

	private static final Set<String> FORBIDDEN_KEYWORDS = Set.of(
			"INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "REPLACE",
			"TRUNCATE", "ATTACH", "DETACH", "VACUUM", "REINDEX", "PRAGMA",
			"GRANT", "REVOKE", "COPY", "CALL", "MERGE", "INTO", "LOAD_EXTENSION"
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
	private volatile String cachedDialect;

	public ForensicSqlExecutor(DataSource dataSource, CollectorProperties properties) {
		this.dataSource = dataSource;
		this.properties = properties;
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

			if (Character.isWhitespace(c)) {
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

			// Block comment: /* ... */
			if (c == '/' && i + 1 < len && rawSql.charAt(i + 1) == '*') {
				i += 2;
				boolean closed = false;
				while (i + 1 < len) {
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

			// Single-quoted string literal
			if (c == '\'') {
				i++;
				boolean closed = false;
				while (i < len) {
					if (rawSql.charAt(i) == '\'') {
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
				boolean closed = false;
				while (i < len) {
					if (rawSql.charAt(i) == quote) {
						if (i + 1 < len && rawSql.charAt(i + 1) == quote) {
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
					throw new IllegalArgumentException("Unclosed quoted identifier in SQL query.");
				}
				continue;
			}

			if (Character.isLetter(c) || c == '_') {
				int start = i;
				i++;
				while (i < len && (Character.isLetterOrDigit(rawSql.charAt(i))
						|| rawSql.charAt(i) == '_'
						|| rawSql.charAt(i) == '$')) {
					i++;
				}
				tokens.add(rawSql.substring(start, i).toUpperCase(Locale.ROOT));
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

		for (String token : tokens) {
			if (FORBIDDEN_KEYWORDS.contains(token)) {
				throw new IllegalArgumentException(
						"Forbidden SQL keyword '" + token + "' is not permitted in read-only forensic queries.");
			}
		}

		String cleaned = firstSemicolonIndex >= 0 ? rawSql.substring(0, firstSemicolonIndex) : rawSql;
		return cleaned.trim();
	}

	public SqlQueryResult executeQuery(String sql, Integer requestedLimit) {
		CollectorProperties.McpConfig mcpCfg = properties.getMcp();
		if (!mcpCfg.isSqlToolEnabled()) {
			throw new IllegalStateException(
					"Forensic SQL tool is disabled via configuration (collector.mcp.sql-tool-enabled=false).");
		}

		String cleanSql = validateReadOnlyQuery(sql);
		int maxRowsCap = mcpCfg.getSqlMaxRows();
		int effectiveLimit = requestedLimit == null
				? maxRowsCap
				: Math.max(1, Math.min(requestedLimit, maxRowsCap));
		int timeoutSeconds = mcpCfg.getSqlQueryTimeoutSeconds();
		int maxCellChars = mcpCfg.getSqlMaxCellChars();

		String dialect = getDialect();
		boolean sqlite = "SQLITE".equals(dialect);
		boolean viewerMode = properties.isViewerMode();

		long startNanos = System.nanoTime();
		try (Connection conn = dataSource.getConnection()) {
			boolean toggledSqliteQueryOnly = false;
			boolean toggledJdbcReadOnly = false;
			boolean previousReadOnly = false;

			try {
				if (sqlite) {
					if (!viewerMode && !isSqliteQueryOnly(conn)) {
						try (Statement pragmaOn = conn.createStatement()) {
							pragmaOn.execute("PRAGMA query_only = ON");
						}
						toggledSqliteQueryOnly = true;
					}
				} else {
					previousReadOnly = conn.isReadOnly();
					if (!previousReadOnly) {
						conn.setReadOnly(true);
						toggledJdbcReadOnly = true;
					}
				}

				try (Statement stmt = conn.createStatement()) {
					stmt.setQueryTimeout(timeoutSeconds);
					stmt.setMaxRows(effectiveLimit + 1);

					try (ResultSet rs = stmt.executeQuery(cleanSql)) {
						ResultSetMetaData meta = rs.getMetaData();
						int colCount = meta.getColumnCount();
						List<String> columns = new ArrayList<>(colCount);
						for (int c = 1; c <= colCount; c++) {
							String label = meta.getColumnLabel(c);
							columns.add(label != null && !label.isBlank() ? label : meta.getColumnName(c));
						}

						List<Map<String, Object>> rows = new ArrayList<>();
						boolean truncated = false;
						while (rs.next()) {
							if (rows.size() >= effectiveLimit) {
								truncated = true;
								break;
							}
							Map<String, Object> row = new LinkedHashMap<>();
							for (int c = 1; c <= colCount; c++) {
								Object rawVal = rs.getObject(c);
								row.put(columns.get(c - 1), formatCellValue(rawVal, maxCellChars));
							}
							rows.add(row);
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
					}
				}
			} finally {
				if (toggledSqliteQueryOnly) {
					try (Statement pragmaOff = conn.createStatement()) {
						pragmaOff.execute("PRAGMA query_only = OFF");
					} catch (SQLException ignored) {
					}
				}
				if (toggledJdbcReadOnly) {
					try {
						conn.setReadOnly(previousReadOnly);
					} catch (SQLException ignored) {
					}
				}
			}
		} catch (SQLException e) {
			throw new IllegalArgumentException("SQL query execution failed: " + e.getMessage(), e);
		}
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
