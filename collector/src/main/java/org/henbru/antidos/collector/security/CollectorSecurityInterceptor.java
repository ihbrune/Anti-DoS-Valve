package org.henbru.antidos.collector.security;

import tools.jackson.databind.ObjectMapper;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import org.henbru.antidos.collector.config.CollectorMode;
import org.henbru.antidos.collector.config.CollectorProperties;
import org.henbru.antidos.collector.config.CollectorTokenRole;
import org.henbru.antidos.collector.ai.McpTelemetryService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

/**
 * Enforces multi-token API authentication, fail-closed write protection, optional read protection,
 * browser session cookies, and brute-force lockout protection across all Collector endpoints.
 */
@Component
@ConditionalOnWebApplication
public class CollectorSecurityInterceptor implements HandlerInterceptor {

	public static final String TOKEN_HEADER = "X-AntiDoS-Token";
	public static final String CSRF_TOKEN_REQUEST_ATTR = "_adc_csrf_token";

	private final CollectorProperties properties;
	private final CollectorSecurityService securityService;
	private final ObjectMapper objectMapper;
	private final ObjectProvider<McpTelemetryService> mcpTelemetry;

	@Autowired
	public CollectorSecurityInterceptor(
			CollectorProperties properties,
			CollectorSecurityService securityService,
			ObjectMapper objectMapper,
			ObjectProvider<McpTelemetryService> mcpTelemetry) {
		this.properties = properties;
		this.securityService = securityService;
		this.objectMapper = objectMapper;
		this.mcpTelemetry = mcpTelemetry;
	}

	public CollectorSecurityInterceptor(
			CollectorProperties properties,
			CollectorSecurityService securityService,
			ObjectMapper objectMapper) {
		this(properties, securityService, objectMapper, null);
	}

	@Override
	public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
		boolean allowed = authorize(request, response);
		if (!allowed && isMcpPath(RequestPathFirewallFilter.canonicalPath(request))) {
			recordRejectedMcpRequest(request, response);
		}
		return allowed;
	}

	/**
	 * Requests that are refused here never reach the MCP controller, so without this hook they would be
	 * invisible: no entry on /system and no MCP_AUDIT log line. An AI client that is rejected (missing or
	 * wrong token, cross-origin request, MCP disabled, lockout) would then look as if it never called the
	 * Collector at all.
	 */
	private void recordRejectedMcpRequest(HttpServletRequest request, HttpServletResponse response) {
		McpTelemetryService telemetry = mcpTelemetry != null ? mcpTelemetry.getIfAvailable() : null;
		if (telemetry == null) {
			return;
		}
		int status = response.getStatus();
		String outcome = switch (status) {
			case 401 -> "UNAUTHORIZED";
			case 403 -> "FORBIDDEN";
			case 429 -> "LOCKED_OUT";
			default -> "REJECTED";
		};
		String hint = switch (status) {
			case 401 -> "Missing or invalid token (send 'Authorization: Bearer <token>' or 'X-AntiDoS-Token').";
			case 403 -> "Refused (MCP disabled, API disabled, or cross-origin request without a token).";
			case 429 -> "IP temporarily locked out after repeated failed authentication attempts.";
			default -> "Refused before reaching the MCP handler.";
		};
		telemetry.recordTransportRejection(
				CollectorAuthContext.getEffectiveActor("anonymous"),
				request.getHeader(HttpHeaders.USER_AGENT),
				"http/" + request.getMethod().toLowerCase(java.util.Locale.ROOT),
				"-",
				outcome,
				"HTTP " + status + " from " + request.getRemoteAddr() + ": " + hint);
	}

	private boolean authorize(HttpServletRequest request, HttpServletResponse response) throws Exception {
		CollectorAuthContext.clear();

		String uri = RequestPathFirewallFilter.canonicalPath(request);
		if (isPublicAssetOrAuthPath(uri)) {
			// Still enforce CSRF on POST /logout if a session cookie is present
			if ("/logout".equals(uri) && isMutatingMethod(request.getMethod())) {
				String sessionCookie = extractCookie(request, CollectorSecurityService.SESSION_COOKIE_NAME);
				if (sessionCookie != null && securityService.authenticateSessionCookie(sessionCookie).isPresent()) {
					if (!verifyCsrfForSession(request, response, sessionCookie)) {
						return false;
					}
				}
			}
			return true;
		}

		String clientIp = request.getRemoteAddr();
		if (securityService.isIpLockedOut(clientIp)) {
			writeJsonError(response, HttpStatus.TOO_MANY_REQUESTS,
					"TOO_MANY_REQUESTS",
					"Too many failed authentication attempts. Please try again later.");
			return false;
		}

		boolean isApiRequest = isApiPath(uri);
		boolean isMcpRequest = isMcpPath(uri);
		String providedToken = extractToken(request, isApiRequest && properties.getSecurity().isAllowQueryToken());
		boolean hasTokensConfigured = securityService.hasConfiguredTokens();

		String sessionCookieVal = null;
		if (providedToken != null) {
			Optional<CollectorAuthContext.AuthPrincipal> tokenPrincipal = securityService.authenticateToken(providedToken);
			if (tokenPrincipal.isEmpty()) {
				boolean lockedNow = securityService.recordAuthFailure(clientIp);
				if (lockedNow) {
					writeJsonError(response, HttpStatus.TOO_MANY_REQUESTS,
							"TOO_MANY_REQUESTS",
							"Too many failed authentication attempts. IP temporarily locked out.");
				} else {
					writeJsonError(response, HttpStatus.UNAUTHORIZED,
							"UNAUTHORIZED",
							"Invalid authentication token.");
				}
				return false;
			}
			securityService.clearAuthFailures(clientIp);
			CollectorAuthContext.set(tokenPrincipal.get());
		} else {
			sessionCookieVal = extractCookie(request, CollectorSecurityService.SESSION_COOKIE_NAME);
			if (sessionCookieVal != null) {
				Optional<CollectorAuthContext.AuthPrincipal> cookiePrincipal =
						securityService.authenticateSessionCookie(sessionCookieVal);
				cookiePrincipal.ifPresent(CollectorAuthContext::set);
			}
		}

		CollectorAuthContext.AuthPrincipal principal = CollectorAuthContext.get();

		// Enforce Fetch Metadata + Origin/Referer + session-bound CSRF token on cookie-authenticated mutations
		if (principal != null && principal.authenticatedViaSession() && sessionCookieVal != null) {
			request.setAttribute(CSRF_TOKEN_REQUEST_ATTR, securityService.createCsrfTokenForSession(sessionCookieVal));
			if (isMutatingMethod(request.getMethod())) {
				if (!verifyCsrfForSession(request, response, sessionCookieVal)) {
					return false;
				}
			} else if ("GET".equalsIgnoreCase(request.getMethod())
					&& !isApiRequest && !isMcpRequest
					&& !securityService.isValidCsrfToken(sessionCookieVal, extractCookie(request, CollectorSecurityService.CSRF_COOKIE_NAME))) {
				addCsrfCookie(request, response, sessionCookieVal);
			}
		}

		if (isMcpRequest) {
			return authorizeMcpRequest(request, response, clientIp, hasTokensConfigured, principal);
		}
		if (isApiRequest) {
			return authorizeApiRequest(request, response, uri, clientIp, hasTokensConfigured, principal);
		}
		return authorizeWebRequest(request, response, clientIp, hasTokensConfigured, principal);
	}

	@Override
	public void afterCompletion(
			HttpServletRequest request,
			HttpServletResponse response,
			Object handler,
			Exception ex) {
		CollectorAuthContext.clear();
	}

	private boolean authorizeApiRequest(
			HttpServletRequest request,
			HttpServletResponse response,
			String uri,
			String clientIp,
			boolean hasTokensConfigured,
			CollectorAuthContext.AuthPrincipal principal) throws IOException {

		if (!properties.getSecurity().isApiEnabled()
				&& (principal == null || !principal.authenticatedViaSession())) {
			writeJsonError(response, HttpStatus.FORBIDDEN,
					"FORBIDDEN",
					"Collector REST API is disabled via configuration.");
			return false;
		}

		String method = request.getMethod();
		boolean isMutatingMethod = !"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method);

		if (isMutatingMethod && isOperationalApiPath(uri)) {
			if (!hasTokensConfigured) {
				writeJsonError(response, HttpStatus.UNAUTHORIZED,
						"UNAUTHORIZED",
						"Active API write endpoints require configured collector.security.tokens (fail-closed by default).");
				return false;
			}
			if (principal == null) {
				writeJsonError(response, HttpStatus.UNAUTHORIZED,
						"UNAUTHORIZED",
						"Authentication token or active login session required.");
				return false;
			}
			if (!properties.canModifyOperationalData()) {
				writeJsonError(response, HttpStatus.FORBIDDEN,
						"FORBIDDEN",
						"Active role/mode (" + properties.getEffectiveMode() + ") does not permit operational writes.");
				return false;
			}
			return true;
		}

		if (isMutatingMethod) {
			if (principal == null && (hasTokensConfigured || !CollectorSecurityService.isLoopbackAddress(clientIp))) {
				writeJsonError(response, HttpStatus.UNAUTHORIZED,
						"UNAUTHORIZED",
						"Authentication token or active login session required.");
				return false;
			}
			return true;
		}

		// Read-only /api/v1/** GET requests
		if (properties.getSecurity().isRequireAuthForRead() && principal == null) {
			if (hasTokensConfigured
					|| (!CollectorSecurityService.isLoopbackAddress(clientIp) && !properties.isDemoMode())) {
				writeJsonError(response, HttpStatus.UNAUTHORIZED,
						"UNAUTHORIZED",
						"Authentication required to access Collector read API (collector.security.require-auth-for-read=true).");
				return false;
			}
		}
		return true;
	}

	private boolean authorizeMcpRequest(
			HttpServletRequest request,
			HttpServletResponse response,
			String clientIp,
			boolean hasTokensConfigured,
			CollectorAuthContext.AuthPrincipal principal) throws IOException {

		if (!properties.getMcp().isEnabled()) {
			writeJsonError(response, HttpStatus.FORBIDDEN,
					"FORBIDDEN",
					"Collector MCP endpoint is disabled via configuration (collector.mcp.enabled=false).");
			return false;
		}

		if (!properties.getSecurity().isApiEnabled()
				&& (principal == null || !principal.authenticatedViaSession())) {
			writeJsonError(response, HttpStatus.FORBIDDEN,
					"FORBIDDEN",
					"Collector API/MCP access is disabled via configuration.");
			return false;
		}

		// DNS-rebinding / cross-origin browser protection for unauthenticated requests
		String origin = request.getHeader(HttpHeaders.ORIGIN);
		if (principal == null && origin != null && !origin.isBlank() && !isLoopbackOrigin(origin)) {
			writeJsonError(response, HttpStatus.FORBIDDEN,
					"FORBIDDEN",
					"Cross-origin unauthenticated MCP requests are forbidden.");
			return false;
		}

		// Allow CORS preflight OPTIONS from loopback origins (e.g. MCP Inspector) even when tokens are configured
		if ("OPTIONS".equalsIgnoreCase(request.getMethod())
				&& ((origin != null && isLoopbackOrigin(origin)) || CollectorSecurityService.isLoopbackAddress(clientIp))) {
			return true;
		}

		if (principal != null) {
			return true;
		}

		if (hasTokensConfigured) {
			writeJsonError(response, HttpStatus.UNAUTHORIZED,
					"UNAUTHORIZED",
					"Authentication token required to access Collector MCP endpoint.");
			return false;
		}

		if (CollectorSecurityService.isLoopbackAddress(clientIp) || properties.isDemoMode()) {
			return true;
		}

		writeJsonError(response, HttpStatus.UNAUTHORIZED,
				"UNAUTHORIZED",
				"Authentication required to access Collector MCP endpoint from non-loopback address.");
		return false;
	}

	public static boolean isLoopbackOrigin(String origin) {
		if (origin == null || origin.isBlank()) {
			return false;
		}
		try {
			URI parsed = URI.create(origin.trim());
			String scheme = parsed.getScheme();
			if (scheme == null || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))) {
				return false;
			}
			String host = parsed.getHost();
			if (host == null || host.isBlank()) {
				return false;
			}
			String normalized = host.trim();
			if (normalized.startsWith("[") && normalized.endsWith("]") && normalized.length() > 2) {
				normalized = normalized.substring(1, normalized.length() - 1);
			}
			return "localhost".equalsIgnoreCase(normalized)
					|| CollectorSecurityService.isLoopbackAddress(normalized);
		} catch (Exception e) {
			return false;
		}
	}

	private boolean authorizeWebRequest(
			HttpServletRequest request,
			HttpServletResponse response,
			String clientIp,
			boolean hasTokensConfigured,
			CollectorAuthContext.AuthPrincipal principal) throws IOException {

		if (hasTokensConfigured && principal == null) {
			if ("true".equalsIgnoreCase(request.getHeader("HX-Request"))) {
				response.setStatus(HttpStatus.UNAUTHORIZED.value());
				response.setHeader("HX-Redirect", "/login");
			} else {
				response.sendRedirect("/login");
			}
			return false;
		}

		// Symmetric fail-closed protection: without configured tokens, only loopback (or demo mode) may access Web UI
		if (!hasTokensConfigured && !properties.isDemoMode() && !CollectorSecurityService.isLoopbackAddress(clientIp)) {
			writeJsonError(response, HttpStatus.FORBIDDEN,
					"REMOTE_AUTH_REQUIRED",
					"Remote Web-UI access requires configured collector.security.tokens (only loopback is permitted without tokens).");
			return false;
		}

		String method = request.getMethod();
		boolean isMutatingMethod = !"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method);
		if (isMutatingMethod && principal != null && principal.role().isAiAgent()) {
			writeJsonError(response, HttpStatus.FORBIDDEN,
					"AI_WEB_MUTATION_FORBIDDEN",
					"AI_AGENT callers must use guarded /api/v1/** endpoints instead of Web-UI mutation routes.");
			return false;
		}

		// On local machines without configured tokens, auto-issue a loopback session cookie on HTML page loads
		if (!hasTokensConfigured
				&& principal == null
				&& CollectorSecurityService.isLoopbackAddress(clientIp)
				&& "GET".equalsIgnoreCase(request.getMethod())) {
			CollectorTokenRole defaultLocalRole = properties.getMode() == CollectorMode.VIEWER
					? CollectorTokenRole.VIEWER
					: (properties.getMode() == CollectorMode.OPERATOR ? CollectorTokenRole.OPERATOR : CollectorTokenRole.ADMIN);
			String cookieVal = securityService.createSessionCookieValue("local", defaultLocalRole);
			boolean secureCookie = properties.getSecurity().resolveCookieSecure(request.isSecure());
			ResponseCookie cookie = ResponseCookie.from(CollectorSecurityService.SESSION_COOKIE_NAME, cookieVal)
					.httpOnly(true)
					.sameSite("Lax")
					.secure(secureCookie)
					.path("/")
					.maxAge(properties.getSecurity().getSessionTtlSeconds())
					.build();
			response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
			addCsrfCookie(request, response, cookieVal);
		}
		return true;
	}

	private static boolean isMutatingMethod(String method) {
		return method != null
				&& !"GET".equalsIgnoreCase(method)
				&& !"HEAD".equalsIgnoreCase(method)
				&& !"OPTIONS".equalsIgnoreCase(method);
	}

	private void addCsrfCookie(HttpServletRequest request, HttpServletResponse response, String sessionCookieVal) {
		String csrfToken = securityService.createCsrfTokenForSession(sessionCookieVal);
		request.setAttribute(CSRF_TOKEN_REQUEST_ATTR, csrfToken);
		boolean secureCookie = properties.getSecurity().resolveCookieSecure(request.isSecure());
		ResponseCookie csrfCookie = ResponseCookie.from(CollectorSecurityService.CSRF_COOKIE_NAME, csrfToken)
				.httpOnly(false)
				.sameSite("Lax")
				.secure(secureCookie)
				.path("/")
				.maxAge(properties.getSecurity().getSessionTtlSeconds())
				.build();
		response.addHeader(HttpHeaders.SET_COOKIE, csrfCookie.toString());
	}

	private boolean verifyCsrfForSession(
			HttpServletRequest request,
			HttpServletResponse response,
			String sessionCookieVal) throws IOException {
		// Layer 1a: Fetch Metadata check (blocks both cross-site and sibling-subdomain same-site attacks)
		String fetchSite = request.getHeader("Sec-Fetch-Site");
		if (fetchSite != null && !fetchSite.isBlank()) {
			String normalizedSite = fetchSite.trim().toLowerCase(java.util.Locale.ROOT);
			if (!"same-origin".equals(normalizedSite) && !"none".equals(normalizedSite)) {
				writeJsonError(response, HttpStatus.FORBIDDEN,
						"CSRF_FORBIDDEN",
						"Cross-origin or cross-subdomain state-changing request rejected.");
				return false;
			}
		}

		// Layer 1b: Origin / Referer host & port match
		String origin = request.getHeader(HttpHeaders.ORIGIN);
		if (origin != null && !origin.isBlank()) {
			if (!isSameOriginAsRequest(origin, request)) {
				writeJsonError(response, HttpStatus.FORBIDDEN,
						"CSRF_FORBIDDEN",
						"Origin header does not match target host.");
				return false;
			}
		} else {
			String referer = request.getHeader(HttpHeaders.REFERER);
			if (referer != null && !referer.isBlank() && !isSameOriginAsRequest(referer, request)) {
				writeJsonError(response, HttpStatus.FORBIDDEN,
						"CSRF_FORBIDDEN",
						"Referer header does not match target host.");
				return false;
			}
		}

		// Layer 2: Session-bound CSRF token (X-CSRF-Token header from HTMX or _csrf form parameter)
		String providedCsrf = request.getHeader(CollectorSecurityService.CSRF_HEADER_NAME);
		if (providedCsrf == null || providedCsrf.isBlank()) {
			providedCsrf = request.getParameter(CollectorSecurityService.CSRF_PARAM_NAME);
		}
		if (!securityService.isValidCsrfToken(sessionCookieVal, providedCsrf)) {
			writeJsonError(response, HttpStatus.FORBIDDEN,
					"CSRF_FORBIDDEN",
					"Missing or invalid CSRF token. Reload the page and try again.");
			return false;
		}
		return true;
	}

	static boolean isSameOriginAsRequest(String headerUrl, HttpServletRequest request) {
		if (headerUrl == null || headerUrl.isBlank() || "null".equalsIgnoreCase(headerUrl.trim())) {
			return false;
		}
		try {
			URI uri = URI.create(headerUrl.trim());
			String uriHost = uri.getHost();
			if (uriHost == null || uriHost.isBlank()) {
				return false;
			}
			int uriPort = effectivePort(uri.getScheme(), uri.getPort());

			String hostHeader = request.getHeader(HttpHeaders.HOST);
			if (hostHeader != null && !hostHeader.isBlank()) {
				URI reqUri = URI.create((request.isSecure() ? "https://" : "http://") + hostHeader.trim());
				String reqHost = reqUri.getHost();
				int reqPort = effectivePort(reqUri.getScheme(), reqUri.getPort());
				if (reqHost != null && !reqHost.isBlank()) {
					return uriHost.equalsIgnoreCase(reqHost) && uriPort == reqPort;
				}
			}

			String reqHost = request.getServerName();
			int reqPort = effectivePort(request.getScheme(), request.getServerPort());
			return reqHost != null && uriHost.equalsIgnoreCase(reqHost) && uriPort == reqPort;
		} catch (Exception e) {
			return false;
		}
	}

	private static int effectivePort(String scheme, int port) {
		if (port > 0) {
			return port;
		}
		return "https".equalsIgnoreCase(scheme) ? 443 : 80;
	}

	private static boolean isPublicAssetOrAuthPath(String uri) {
		if (uri == null) {
			return false;
		}
		return uri.startsWith("/css/")
				|| uri.startsWith("/js/")
				|| uri.equals("/favicon.ico")
				|| uri.equals("/login")
				|| uri.equals("/logout")
				|| uri.equals("/error")
				|| uri.startsWith("/mock-valve/");
	}

	private static boolean isApiPath(String uri) {
		return uri != null && (uri.equals("/api/v1") || uri.startsWith("/api/v1/"));
	}

	private static boolean isMcpPath(String uri) {
		return uri != null && (uri.equals("/mcp") || uri.startsWith("/mcp/"));
	}

	private static boolean isOperationalApiPath(String uri) {
		return uri.startsWith("/api/v1/notes")
				|| uri.startsWith("/api/v1/reports")
				|| uri.startsWith("/api/v1/mitigation");
	}

	private static String extractToken(HttpServletRequest request, boolean allowQueryParam) {
		String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
		if (authHeader != null && authHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
			String token = authHeader.substring(7).trim();
			if (!token.isEmpty()) {
				return token;
			}
		}
		String customHeader = request.getHeader(TOKEN_HEADER);
		if (customHeader != null && !customHeader.isBlank()) {
			return customHeader.trim();
		}
		if (allowQueryParam) {
			String param = request.getParameter("token");
			if (param != null && !param.isBlank()) {
				return param.trim();
			}
		}
		return null;
	}

	private static String extractCookie(HttpServletRequest request, String cookieName) {
		Cookie[] cookies = request.getCookies();
		if (cookies == null) {
			return null;
		}
		for (Cookie c : cookies) {
			if (cookieName.equals(c.getName()) && c.getValue() != null && !c.getValue().isBlank()) {
				return c.getValue();
			}
		}
		return null;
	}

	private void writeJsonError(HttpServletResponse response, HttpStatus status, String code, String message)
			throws IOException {
		response.setStatus(status.value());
		response.setContentType(MediaType.APPLICATION_JSON_VALUE);
		response.setCharacterEncoding("UTF-8");
		Map<String, Object> body = new LinkedHashMap<>();
		body.put("status", code);
		body.put("message", message);
		objectMapper.writeValue(response.getWriter(), body);
	}
}
