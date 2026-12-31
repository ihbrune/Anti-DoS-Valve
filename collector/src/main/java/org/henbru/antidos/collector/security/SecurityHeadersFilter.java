package org.henbru.antidos.collector.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.henbru.antidos.collector.config.CollectorProperties;
import org.henbru.antidos.collector.config.CollectorProperties.HeadersConfig.CspMode;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Adds browser security response headers to every Collector response.
 *
 * <ul>
 *   <li>{@code X-Content-Type-Options: nosniff} - disables MIME sniffing.</li>
 *   <li>{@code X-Frame-Options: DENY} (plus CSP {@code frame-ancestors 'none'}) - prevents clickjacking
 *       of the dashboard's action buttons.</li>
 *   <li>{@code Referrer-Policy: same-origin} - keeps URLs (which may carry query parameters) from leaking
 *       to other sites.</li>
 *   <li>A Content-Security-Policy that blocks external scripts, external connections, external form
 *       targets, plugins, and {@code <base>} hijacking. Inline scripts and styles stay permitted because
 *       the dashboard templates still rely on them, so this policy limits the damage of an injection
 *       but does not eliminate it.</li>
 * </ul>
 *
 * <p>The CSP is enforced via {@code Content-Security-Policy} by default. Operators can switch
 * {@code collector.security.headers.csp-mode} to {@code REPORT_ONLY} for console-only diagnostics
 * or {@code OFF} to disable the CSP header.
 */
@Component
@ConditionalOnWebApplication
@Order(Ordered.HIGHEST_PRECEDENCE)
public class SecurityHeadersFilter extends OncePerRequestFilter {

	static final String HEADER_CSP = "Content-Security-Policy";
	static final String HEADER_CSP_REPORT_ONLY = "Content-Security-Policy-Report-Only";

	/** Policy for HTML pages and static assets of the dashboard. */
	static final String DASHBOARD_CSP = "default-src 'self'; "
			+ "script-src 'self' 'unsafe-inline'; "
			+ "style-src 'self' 'unsafe-inline'; "
			+ "img-src 'self' data:; "
			+ "font-src 'self' data:; "
			+ "connect-src 'self'; "
			+ "object-src 'none'; "
			+ "base-uri 'none'; "
			+ "form-action 'self'; "
			+ "frame-ancestors 'none'";

	/** Policy for JSON endpoints ({@code /mcp}, {@code /api/}): they must never be rendered as a page. */
	static final String API_CSP = "default-src 'none'; frame-ancestors 'none'";

	private final CollectorProperties properties;

	public SecurityHeadersFilter(CollectorProperties properties) {
		this.properties = properties;
	}

	@Override
	protected void doFilterInternal(
			HttpServletRequest request,
			HttpServletResponse response,
			FilterChain filterChain) throws ServletException, IOException {
		CollectorProperties.HeadersConfig cfg = properties.getSecurity().getHeaders();
		if (!cfg.isEnabled()) {
			filterChain.doFilter(request, response);
			return;
		}
		applyHeaders(request, response, cfg);
		try {
			filterChain.doFilter(request, response);
		} finally {
			// response.reset() (for example by error handling) drops headers set earlier.
			if (!response.isCommitted() && response.getHeader("X-Content-Type-Options") == null) {
				applyHeaders(request, response, cfg);
			}
		}
	}

	private void applyHeaders(
			HttpServletRequest request,
			HttpServletResponse response,
			CollectorProperties.HeadersConfig cfg) {
		response.setHeader("X-Content-Type-Options", "nosniff");
		response.setHeader("X-Frame-Options", "DENY");
		response.setHeader("Referrer-Policy", "same-origin");
		response.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
		if (cfg.isHstsEnabled() && request.isSecure()) {
			response.setHeader("Strict-Transport-Security",
					"max-age=" + cfg.getHstsMaxAgeSeconds() + "; includeSubDomains");
		}
		if (response.getHeader("Cache-Control") == null) {
			response.setHeader("Cache-Control", isStaticAssetPath(request) ? "no-cache" : "no-store");
		}

		CspMode mode = cfg.getCspMode();
		if (mode == CspMode.OFF) {
			return;
		}
		String policy = isApiPath(request) ? API_CSP : DASHBOARD_CSP;
		response.setHeader(mode == CspMode.ENFORCE ? HEADER_CSP : HEADER_CSP_REPORT_ONLY, policy);
	}

	private static boolean isStaticAssetPath(HttpServletRequest request) {
		String uri = RequestPathFirewallFilter.canonicalPath(request);
		return uri != null && (uri.startsWith("/css/") || uri.startsWith("/js/") || uri.equals("/favicon.ico"));
	}

	private static boolean isApiPath(HttpServletRequest request) {
		String uri = RequestPathFirewallFilter.canonicalPath(request);
		return uri != null && (uri.equals("/mcp") || uri.startsWith("/mcp/")
				|| uri.equals("/api/v1") || uri.startsWith("/api/v1/"));
	}
}
