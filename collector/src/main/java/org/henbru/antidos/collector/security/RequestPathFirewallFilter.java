package org.henbru.antidos.collector.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Global servlet firewall rejecting non-canonical, ambiguous, or traversal-like request paths
 * before Spring MVC routing or security interceptors run.
 *
 * <p>Prevents path-normalization discrepancies (such as matrix/path parameters {@code ;x=1},
 * {@code ;jsessionid=...}, double slashes {@code //}, dot segments {@code /../}, backslashes,
 * encoded slashes/dots {@code %2f}/{@code %2e}, double encoding {@code %25}, and control
 * characters) between servlet filters, security interceptors, and Spring MVC's {@code PathPattern}
 * dispatcher.
 */
@Component
@ConditionalOnWebApplication
@Order(Ordered.HIGHEST_PRECEDENCE + 1)
public class RequestPathFirewallFilter extends OncePerRequestFilter {

	@Override
	protected void doFilterInternal(
			HttpServletRequest request,
			HttpServletResponse response,
			FilterChain filterChain) throws ServletException, IOException {
		String rawUri = request.getRequestURI();
		String rejectionReason = validateRawRequestUri(rawUri);
		if (rejectionReason != null) {
			response.setStatus(HttpStatus.BAD_REQUEST.value());
			response.setContentType(MediaType.APPLICATION_JSON_VALUE);
			response.setCharacterEncoding(StandardCharsets.UTF_8.name());
			response.getWriter().write("{\"status\":\"BAD_REQUEST\",\"message\":\"Malformed or non-canonical request path.\"}");
			return;
		}
		filterChain.doFilter(request, response);
	}

	/**
	 * Validates the raw {@code request.getRequestURI()} against path-confusion and traversal patterns.
	 *
	 * @return {@code null} if acceptable, or a diagnostic reason string if rejected
	 */
	static String validateRawRequestUri(String rawUri) {
		if (rawUri == null || rawUri.isEmpty() || rawUri.charAt(0) != '/') {
			return "Path must start with '/'";
		}

		int len = rawUri.length();
		for (int i = 0; i < len; i++) {
			char c = rawUri.charAt(i);
			if (c < 0x20 || c == 0x7F) {
				return "Control character in path";
			}
			if (c == ';') {
				return "Semicolon / matrix parameter in path";
			}
			if (c == '\\') {
				return "Backslash in path";
			}
			if (c == '/' && i + 1 < len && rawUri.charAt(i + 1) == '/') {
				return "Double slash in path";
			}
			if (c == '%') {
				if (i + 2 >= len) {
					return "Truncated percent-encoding in path";
				}
				int hi = hexDigit(rawUri.charAt(i + 1));
				int lo = hexDigit(rawUri.charAt(i + 2));
				if (hi < 0 || lo < 0) {
					return "Invalid percent-encoding in path";
				}
				int decoded = (hi << 4) | lo;
				if (decoded < 0x20 || decoded == 0x7F) {
					return "Encoded control character in path";
				}
				if (decoded == '/' || decoded == '\\' || decoded == ';' || decoded == '.' || decoded == '%') {
					return "Encoded path delimiter or double-encoding in path";
				}
				i += 2;
			}
		}

		// Reject dot-segments (/. /.. /./ /../)
		int segStart = 1;
		while (segStart <= len) {
			int slash = rawUri.indexOf('/', segStart);
			int segEnd = slash >= 0 ? slash : len;
			int segLen = segEnd - segStart;
			if (segLen == 1 && rawUri.charAt(segStart) == '.') {
				return "Dot segment '.' in path";
			}
			if (segLen == 2 && rawUri.charAt(segStart) == '.' && rawUri.charAt(segStart + 1) == '.') {
				return "Parent traversal segment '..' in path";
			}
			if (slash < 0) {
				break;
			}
			segStart = slash + 1;
		}
		return null;
	}

	/**
	 * Resolves the canonical, context-relative, parameter-stripped, percent-decoded request path.
	 * Used by security interceptors and filters so route classification always matches Spring MVC's
	 * {@code PathPattern} matching (including for percent-encoded ASCII letters such as {@code /%61pi/v1/fleet}).
	 */
	public static String canonicalPath(HttpServletRequest request) {
		if (request == null) {
			return "";
		}
		String rawUri = request.getRequestURI();
		if (rawUri == null || rawUri.isEmpty()) {
			return "";
		}
		String contextPath = request.getContextPath();
		if (contextPath != null && !contextPath.isEmpty() && rawUri.startsWith(contextPath)) {
			rawUri = rawUri.substring(contextPath.length());
			if (rawUri.isEmpty()) {
				rawUri = "/";
			}
		}
		return decodeAndStripMatrixParams(rawUri);
	}

	static String decodeAndStripMatrixParams(String path) {
		if (path == null || path.isEmpty()) {
			return "";
		}
		// Strip any semicolon path parameters defensively segment-by-segment
		StringBuilder stripped = new StringBuilder(path.length());
		boolean inParam = false;
		for (int i = 0; i < path.length(); i++) {
			char c = path.charAt(i);
			if (c == ';') {
				inParam = true;
			} else if (c == '/') {
				inParam = false;
				stripped.append(c);
			} else if (!inParam) {
				stripped.append(c);
			}
		}

		// Percent-decode UTF-8 sequences
		String s = stripped.toString();
		if (s.indexOf('%') < 0) {
			return s;
		}
		ByteArrayOutputStream out = new ByteArrayOutputStream(s.length());
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
			if (c == '%' && i + 2 < s.length()) {
				int hi = hexDigit(s.charAt(i + 1));
				int lo = hexDigit(s.charAt(i + 2));
				if (hi >= 0 && lo >= 0) {
					out.write((hi << 4) | lo);
					i += 2;
					continue;
				}
			}
			byte[] utf8 = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
			out.write(utf8, 0, utf8.length);
		}
		return out.toString(StandardCharsets.UTF_8);
	}

	private static int hexDigit(char c) {
		if (c >= '0' && c <= '9') {
			return c - '0';
		}
		if (c >= 'a' && c <= 'f') {
			return c - 'a' + 10;
		}
		if (c >= 'A' && c <= 'F') {
			return c - 'A' + 10;
		}
		return -1;
	}
}
