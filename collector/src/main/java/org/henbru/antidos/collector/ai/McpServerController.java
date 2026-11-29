package org.henbru.antidos.collector.ai;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.henbru.antidos.collector.ai.CollectorForensicTools.ToolSpec;
import org.henbru.antidos.collector.ai.CollectorKnowledgeProvider.KnowledgeContent;
import org.henbru.antidos.collector.ai.CollectorKnowledgeProvider.KnowledgeResource;
import org.henbru.antidos.collector.ai.CollectorKnowledgeProvider.KnowledgeResourceTemplate;
import org.henbru.antidos.collector.ai.CollectorKnowledgeProvider.PromptArgument;
import org.henbru.antidos.collector.ai.CollectorKnowledgeProvider.PromptDefinition;
import org.henbru.antidos.collector.ai.CollectorKnowledgeProvider.RenderedPrompt;
import org.henbru.antidos.collector.config.CollectorProperties;
import org.henbru.antidos.collector.security.CollectorAuthContext;
import org.henbru.antidos.collector.security.CollectorSecurityInterceptor;
import org.henbru.antidos.collector.security.CollectorSecurityService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

/**
 * Zero-dependency Model Context Protocol (MCP) Streamable HTTP controller ({@code /mcp}).
 * Supports both the stateless {@code 2026-07-28} protocol core ({@code server/discover},
 * {@code Mcp-Method}/{@code Mcp-Name} header consistency validation, {@code structuredContent})
 * and legacy session-based protocol revisions ({@code 2025-11-25}, {@code 2025-06-18},
 * {@code 2025-03-26}, and {@code 2024-11-05}).
 */
@RestController
@RequestMapping("/mcp")
@ConditionalOnWebApplication
public class McpServerController {

	public static final String HEADER_SESSION_ID = "Mcp-Session-Id";
	public static final String HEADER_PROTOCOL_VERSION = "MCP-Protocol-Version";
	public static final String HEADER_MCP_METHOD = "Mcp-Method";
	public static final String HEADER_MCP_NAME = "Mcp-Name";

	public static final String PROTOCOL_2026_07_28 = "2026-07-28";
	public static final String DEFAULT_PROTOCOL_VERSION = PROTOCOL_2026_07_28;

	private static final String META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion";
	private static final String META_SERVER_INFO = "io.modelcontextprotocol/serverInfo";

	private static final List<String> SUPPORTED_PROTOCOL_VERSIONS = List.of(
			PROTOCOL_2026_07_28,
			"2025-11-25",
			"2025-06-18",
			"2025-03-26",
			"2024-11-05"
	);

	private static final int ERR_PARSE = -32700;
	private static final int ERR_INVALID_REQUEST = -32600;
	private static final int ERR_METHOD_NOT_FOUND = -32601;
	private static final int ERR_INVALID_PARAMS = -32602;
	private static final int ERR_INTERNAL = -32603;
	private static final int ERR_HEADER_MISMATCH = -32020;
	private static final int ERR_UNSUPPORTED_PROTOCOL_VERSION = -32022;

	private static final Logger log = LoggerFactory.getLogger(McpServerController.class);

	private static final int MAX_SESSIONS = 1024;
	private static final Duration SESSION_TTL = Duration.ofHours(2);
	private static final int MAX_REQUEST_BODY_BYTES = 262_144;
	private static final int MAX_BATCH_SIZE = 10;
	private static final long CONCURRENCY_ACQUIRE_TIMEOUT_MS = 1_500L;

	private static final String SERVER_INSTRUCTIONS = """
			Anti-DoS Collector Forensic MCP Server:
			1. Start by calling `get_collector_overview` or `get_forensic_reference(topic="environment")` (or reading `antidos://runtime/environment`) to inspect the active SQL dialect (SQLITE vs POSTGRESQL), operational mode (VIEWER/OPERATOR/FULL), monitored Valves, and dataset timestamp horizon. When inspecting an offline historical snapshot, anchor time windows to `recommendedReferenceTime` rather than wall-clock `now`.
			2. Prefer curated forensic tools (`run_advisor_diagnostics`, `diagnose_block`, `compare_traffic_windows`, `query_subnet_rollups`, `query_subnet_profiles`, `analyze_endpoints`, `analyze_user_agents`, `list_network_notes_and_reports`, `preflight_mitigation_check`) for fast, domain-accurate answers.
			3. Before running custom SQL via `execute_forensic_sql`, inspect `get_forensic_reference(topic="schema", table=...)` or `get_forensic_reference(topic="sql_predicates", cidr=...)` (or `antidos://schema/catalog` and `antidos://docs/forensics/toc`). Never full-scan `client_events` without narrow time bounds, never use SQL `LIKE` on IP columns, and always check `authenticated_requests` and `returning_requests` before concluding traffic is malicious.
			""".trim();

	private final CollectorProperties properties;
	private final CollectorSecurityService securityService;
	private final CollectorKnowledgeProvider knowledgeProvider;
	private final CollectorForensicTools forensicTools;
	private final ObjectMapper objectMapper;
	private final McpTelemetryService telemetryService;
	private final ConcurrentHashMap<String, Instant> activeSessions = new ConcurrentHashMap<>();
	private final ReentrantLock concurrencyLock = new ReentrantLock();
	private final Condition slotAvailable = concurrencyLock.newCondition();
	private int activeHeavyCalls = 0;

	public McpServerController(
			CollectorProperties properties,
			CollectorSecurityService securityService,
			CollectorKnowledgeProvider knowledgeProvider,
			CollectorForensicTools forensicTools,
			ObjectMapper objectMapper) {
		this(properties, securityService, knowledgeProvider, forensicTools, objectMapper, null);
	}

	@Autowired
	public McpServerController(
			CollectorProperties properties,
			CollectorSecurityService securityService,
			CollectorKnowledgeProvider knowledgeProvider,
			CollectorForensicTools forensicTools,
			ObjectMapper objectMapper,
			@Autowired(required = false) McpTelemetryService telemetryService) {
		this.properties = properties;
		this.securityService = securityService;
		this.knowledgeProvider = knowledgeProvider;
		this.forensicTools = forensicTools;
		this.objectMapper = objectMapper;
		this.telemetryService = telemetryService;
	}

	@PostMapping
	public ResponseEntity<byte[]> handlePost(
			HttpServletRequest request,
			@RequestHeader(value = HEADER_SESSION_ID, required = false) String incomingSessionId,
			@RequestHeader(value = HEADER_PROTOCOL_VERSION, required = false) String headerProtocolVersion,
			@RequestHeader(value = HEADER_MCP_METHOD, required = false) String headerMcpMethod,
			@RequestHeader(value = HEADER_MCP_NAME, required = false) String headerMcpName) {

		byte[] rawBody;
		try {
			rawBody = readLimitedBody(request.getInputStream(), MAX_REQUEST_BODY_BYTES);
		} catch (PayloadTooLargeException e) {
			return jsonResponse(request, HttpStatus.PAYLOAD_TOO_LARGE, null, null,
					jsonRpcError(null, ERR_INVALID_REQUEST, e.getMessage()));
		} catch (IOException e) {
			return jsonResponse(request, HttpStatus.BAD_REQUEST, null, null,
					jsonRpcError(null, ERR_PARSE, "Failed to read request body."));
		}

		if (rawBody.length == 0) {
			return jsonResponse(request, HttpStatus.BAD_REQUEST, null, null,
					jsonRpcError(null, ERR_PARSE, "Empty JSON-RPC request body."));
		}

		JsonNode root;
		try {
			root = objectMapper.readTree(rawBody);
		} catch (Exception e) {
			return jsonResponse(request, HttpStatus.BAD_REQUEST, null, null,
					jsonRpcError(null, ERR_PARSE, "Invalid JSON payload."));
		}

		String trimmedHeaderVer = (headerProtocolVersion != null && !headerProtocolVersion.isBlank())
				? headerProtocolVersion.trim()
				: null;
		String trimmedHeaderMethod = (headerMcpMethod != null && !headerMcpMethod.isBlank())
				? headerMcpMethod.trim()
				: null;
		String trimmedHeaderName = (headerMcpName != null && !headerMcpName.isBlank())
				? headerMcpName.trim()
				: null;

		Object topLevelId = (root.isObject() && root.has("id")) ? extractId(root.get("id")) : null;
		if (trimmedHeaderVer != null && !SUPPORTED_PROTOCOL_VERSIONS.contains(trimmedHeaderVer)) {
			return jsonResponse(request, HttpStatus.BAD_REQUEST, null, PROTOCOL_2026_07_28,
					unsupportedProtocolVersionError(topLevelId, trimmedHeaderVer));
		}

		if (incomingSessionId != null && !incomingSessionId.isBlank()) {
			touchSession(incomingSessionId.trim());
		}

		ResponseHeadersHolder headersHolder = new ResponseHeadersHolder(
				incomingSessionId != null && !incomingSessionId.isBlank() ? incomingSessionId.trim() : null);
		if (trimmedHeaderVer != null) {
			headersHolder.protocolVersion = trimmedHeaderVer;
		}

		if (root.isArray()) {
			if (PROTOCOL_2026_07_28.equals(trimmedHeaderVer) || trimmedHeaderMethod != null) {
				return jsonResponse(request, HttpStatus.BAD_REQUEST, null, PROTOCOL_2026_07_28,
						jsonRpcError(null, ERR_INVALID_REQUEST,
								"JSON-RPC batching is not supported in stateless MCP 2026-07-28."));
			}
			if (root.isEmpty()) {
				return jsonResponse(request, HttpStatus.BAD_REQUEST, headersHolder.sessionId, headersHolder.protocolVersion,
						jsonRpcError(null, ERR_INVALID_REQUEST, "JSON-RPC batch array must not be empty."));
			}
			if (root.size() > MAX_BATCH_SIZE) {
				return jsonResponse(request, HttpStatus.BAD_REQUEST, headersHolder.sessionId, headersHolder.protocolVersion,
						jsonRpcError(null, ERR_INVALID_REQUEST,
								"JSON-RPC batch size exceeds maximum of " + MAX_BATCH_SIZE + " messages."));
			}
			List<Map<String, Object>> batchResponses = new ArrayList<>();
			for (JsonNode item : root) {
				Optional<Map<String, Object>> resp = processSingleMessage(item, headersHolder);
				resp.ifPresent(batchResponses::add);
			}
			if (batchResponses.isEmpty()) {
				return acceptedEmptyResponse(request, headersHolder.sessionId, headersHolder.protocolVersion);
			}
			return jsonResponse(request, HttpStatus.OK, headersHolder.sessionId, headersHolder.protocolVersion, batchResponses);
		}

		if (root.isObject()) {
			Optional<Map<String, Object>> headerError = validateTransportHeaders(
					root, topLevelId, trimmedHeaderVer, trimmedHeaderMethod, trimmedHeaderName, headersHolder);
			if (headerError.isPresent()) {
				return jsonResponse(request, HttpStatus.BAD_REQUEST, null, headersHolder.protocolVersion, headerError.get());
			}
			Optional<Map<String, Object>> singleResponse = processSingleMessage(root, headersHolder);
			if (singleResponse.isEmpty()) {
				return acceptedEmptyResponse(request, headersHolder.sessionId, headersHolder.protocolVersion);
			}
			return jsonResponse(request, HttpStatus.OK, headersHolder.sessionId, headersHolder.protocolVersion, singleResponse.get());
		}

		return jsonResponse(request, HttpStatus.BAD_REQUEST, null, null,
				jsonRpcError(null, ERR_INVALID_REQUEST, "Expected a JSON-RPC 2.0 object or batch array."));
	}

	/**
	 * Per MCP Streamable HTTP specification, servers that do not emit unsolicited server-initiated
	 * SSE streams return {@code 405 Method Not Allowed} on {@code GET /mcp}.
	 */
	@GetMapping
	public ResponseEntity<Void> handleGet() {
		return ResponseEntity.status(HttpStatus.METHOD_NOT_ALLOWED)
				.allow(HttpMethod.POST, HttpMethod.DELETE, HttpMethod.OPTIONS)
				.build();
	}

	@DeleteMapping
	public ResponseEntity<Void> handleDelete(
			HttpServletRequest request,
			@RequestHeader(value = HEADER_SESSION_ID, required = false) String sessionId) {
		if (sessionId != null && !sessionId.isBlank()) {
			activeSessions.remove(sessionId.trim());
		}
		HttpHeaders headers = new HttpHeaders();
		applyLoopbackCorsHeaders(request, headers);
		return new ResponseEntity<>(headers, HttpStatus.NO_CONTENT);
	}

	@RequestMapping(method = RequestMethod.OPTIONS)
	public ResponseEntity<Void> handleOptions(HttpServletRequest request) {
		HttpHeaders headers = new HttpHeaders();
		headers.setAllow(Set.of(HttpMethod.POST, HttpMethod.DELETE, HttpMethod.OPTIONS));
		applyLoopbackCorsHeaders(request, headers);
		return new ResponseEntity<>(headers, HttpStatus.NO_CONTENT);
	}

	private Optional<Map<String, Object>> processSingleMessage(JsonNode msg, ResponseHeadersHolder headersHolder) {
		if (msg == null || !msg.isObject()) {
			return Optional.of(jsonRpcError(null, ERR_INVALID_REQUEST, "Invalid JSON-RPC message object."));
		}

		JsonNode jsonrpcNode = msg.get("jsonrpc");
		boolean hasId = msg.has("id");
		Object idValue = hasId ? extractId(msg.get("id")) : null;

		if (jsonrpcNode == null || !"2.0".equals(jsonrpcNode.asText())) {
			return Optional.of(jsonRpcError(idValue, ERR_INVALID_REQUEST, "Missing or unsupported jsonrpc version (expected '2.0')."));
		}

		JsonNode methodNode = msg.get("method");
		if (methodNode == null || !methodNode.isTextual() || methodNode.asText().isBlank()) {
			return Optional.of(jsonRpcError(idValue, ERR_INVALID_REQUEST, "Missing JSON-RPC 'method' string."));
		}

		String method = methodNode.asText().trim();
		JsonNode paramsNode = msg.get("params");

		if (telemetryService != null) {
			telemetryService.recordRpcRequest(method, headersHolder.protocolVersion);
		}

		if (!hasId) {
			return Optional.empty();
		}

		try {
			Object result = switch (method) {
				case "server/discover" -> handleServerDiscover(headersHolder);
				case "initialize" -> handleInitialize(paramsNode, headersHolder);
				case "ping" -> Map.of();
				case "tools/list" -> handleToolsList();
				case "tools/call" -> handleToolsCall(paramsNode);
				case "resources/list" -> handleResourcesList();
				case "resources/templates/list" -> handleResourceTemplatesList();
				case "resources/read" -> handleResourcesRead(paramsNode);
				case "prompts/list" -> handlePromptsList();
				case "prompts/get" -> handlePromptsGet(paramsNode);
				default -> null;
			};

			if (result == null) {
				return Optional.of(jsonRpcError(idValue, ERR_METHOD_NOT_FOUND, "Unsupported MCP method: " + method));
			}
			boolean stateless2026 = PROTOCOL_2026_07_28.equals(headersHolder.protocolVersion);
			Object finalResult = result instanceof Map<?, ?> resultMap
					? applyProtocolEnvelope(method, resultMap, stateless2026)
					: result;
			return Optional.of(jsonRpcSuccess(idValue, finalResult));
		} catch (McpRpcException rpcEx) {
			return Optional.of(jsonRpcError(idValue, rpcEx.code, rpcEx.getMessage()));
		} catch (Exception ex) {
			log.warn("Unhandled MCP JSON-RPC error on method '{}': {}", method, ex.getMessage(), ex);
			return Optional.of(jsonRpcError(idValue, ERR_INTERNAL, "Internal MCP server error."));
		}
	}

	private static Map<String, Object> applyProtocolEnvelope(
			String method,
			Map<?, ?> rawResult,
			boolean stateless2026) {
		if (!stateless2026 || "initialize".equals(method)) {
			Map<String, Object> copy = new LinkedHashMap<>();
			for (Map.Entry<?, ?> e : rawResult.entrySet()) {
				copy.put(String.valueOf(e.getKey()), e.getValue());
			}
			return copy;
		}
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("resultType", "complete");
		for (Map.Entry<?, ?> e : rawResult.entrySet()) {
			String key = String.valueOf(e.getKey());
			if (!"resultType".equals(key)) {
				out.put(key, e.getValue());
			}
		}
		switch (method) {
			case "tools/list", "resources/list" -> {
				out.putIfAbsent("ttlMs", 60_000);
				out.putIfAbsent("cacheScope", "private");
			}
			case "resources/templates/list", "prompts/list", "server/discover" -> {
				out.putIfAbsent("ttlMs", 300_000);
				out.putIfAbsent("cacheScope", "private");
			}
			case "resources/read" -> {
				out.putIfAbsent("ttlMs", 30_000);
				out.putIfAbsent("cacheScope", "private");
			}
			default -> {
			}
		}
		return out;
	}

	private Optional<Map<String, Object>> validateTransportHeaders(
			JsonNode msg,
			Object idValue,
			String headerVer,
			String headerMethod,
			String headerName,
			ResponseHeadersHolder headersHolder) {

		String method = msg.has("method") && msg.get("method").isTextual()
				? msg.get("method").asText().trim()
				: null;
		JsonNode paramsNode = msg.get("params");

		String metaVer = null;
		if (paramsNode != null && paramsNode.isObject()) {
			JsonNode metaVerNode = paramsNode.path("_meta").path(META_PROTOCOL_VERSION);
			if (metaVerNode.isTextual() && !metaVerNode.asText().isBlank()) {
				metaVer = metaVerNode.asText().trim();
			}
		}
		if (metaVer == null) {
			JsonNode topMetaVer = msg.path("_meta").path(META_PROTOCOL_VERSION);
			if (topMetaVer.isTextual() && !topMetaVer.asText().isBlank()) {
				metaVer = topMetaVer.asText().trim();
			}
		}

		if (headerVer != null && metaVer != null && !headerVer.equals(metaVer)) {
			return Optional.of(jsonRpcError(idValue, ERR_HEADER_MISMATCH,
					"HeaderMismatchError: MCP-Protocol-Version header '" + headerVer
							+ "' does not match params._meta protocolVersion '" + metaVer + "'."));
		}

		String effectiveVer = headerVer != null ? headerVer : metaVer;
		if (effectiveVer != null && !"initialize".equals(method) && !SUPPORTED_PROTOCOL_VERSIONS.contains(effectiveVer)) {
			headersHolder.protocolVersion = PROTOCOL_2026_07_28;
			return Optional.of(unsupportedProtocolVersionError(idValue, effectiveVer));
		}
		if (effectiveVer != null && SUPPORTED_PROTOCOL_VERSIONS.contains(effectiveVer)) {
			headersHolder.protocolVersion = effectiveVer;
		}
		if (PROTOCOL_2026_07_28.equals(effectiveVer) || "server/discover".equals(method)) {
			headersHolder.sessionId = null;
		}

		if (headerMethod != null && method != null && !headerMethod.equals(method)) {
			return Optional.of(jsonRpcError(idValue, ERR_HEADER_MISMATCH,
					"HeaderMismatchError: Mcp-Method header '" + headerMethod
							+ "' does not match JSON-RPC method '" + method + "'."));
		}

		String expectedTargetName = null;
		if (paramsNode != null && paramsNode.isObject()) {
			if ("tools/call".equals(method) || "prompts/get".equals(method)) {
				JsonNode n = paramsNode.get("name");
				expectedTargetName = (n != null && n.isTextual()) ? n.asText().trim() : null;
			} else if ("resources/read".equals(method)) {
				JsonNode u = paramsNode.get("uri");
				expectedTargetName = (u != null && u.isTextual()) ? u.asText().trim() : null;
			}
		}

		if (headerName != null) {
			if (expectedTargetName == null || !matchesTargetName(headerName, expectedTargetName, method)) {
				return Optional.of(jsonRpcError(idValue, ERR_HEADER_MISMATCH,
						"HeaderMismatchError: Mcp-Name header '" + headerName
								+ "' does not match target name in params."));
			}
		} else if (headerMethod != null && "tools/call".equals(method)) {
			return Optional.of(jsonRpcError(idValue, ERR_HEADER_MISMATCH,
					"HeaderMismatchError: Mcp-Name header is required when Mcp-Method is 'tools/call'."));
		}

		return Optional.empty();
	}

	private static boolean matchesTargetName(String headerName, String expectedTargetName, String method) {
		if (headerName.equals(expectedTargetName)) {
			return true;
		}
		if ("resources/read".equals(method)) {
			try {
				String decoded = URLDecoder.decode(headerName, StandardCharsets.UTF_8);
				return decoded.equals(expectedTargetName);
			} catch (IllegalArgumentException ignored) {
			}
		}
		return false;
	}

	private Map<String, Object> handleServerDiscover(ResponseHeadersHolder headersHolder) {
		if (headersHolder.protocolVersion == null
				|| !SUPPORTED_PROTOCOL_VERSIONS.contains(headersHolder.protocolVersion)) {
			headersHolder.protocolVersion = PROTOCOL_2026_07_28;
		}
		headersHolder.sessionId = null;

		Map<String, Object> serverInfo = Map.of(
				"name", "anti-dos-collector",
				"version", "2.1.0"
		);
		Map<String, Object> result = new LinkedHashMap<>();
		result.put("resultType", "complete");
		result.put("protocolVersion", headersHolder.protocolVersion);
		result.put("supportedVersions", SUPPORTED_PROTOCOL_VERSIONS);
		result.put("capabilities", buildServerCapabilities());
		result.put("serverInfo", serverInfo);
		result.put("_meta", Map.of(META_SERVER_INFO, serverInfo));
		result.put("instructions", SERVER_INSTRUCTIONS);
		result.put("ttlMs", 300_000);
		result.put("cacheScope", "private");
		return result;
	}

	private Map<String, Object> handleInitialize(JsonNode params, ResponseHeadersHolder headersHolder) {
		String requestedVersion = params != null && params.hasNonNull("protocolVersion")
				? params.get("protocolVersion").asText().trim()
				: "2025-11-25";
		String negotiatedVersion = SUPPORTED_PROTOCOL_VERSIONS.contains(requestedVersion)
				? requestedVersion
				: "2025-11-25";

		if (PROTOCOL_2026_07_28.equals(negotiatedVersion)) {
			headersHolder.sessionId = null;
		} else {
			headersHolder.sessionId = createSession();
		}
		headersHolder.protocolVersion = negotiatedVersion;

		Map<String, Object> result = new LinkedHashMap<>();
		result.put("protocolVersion", negotiatedVersion);
		result.put("capabilities", buildServerCapabilities());
		result.put("serverInfo", Map.of(
				"name", "anti-dos-collector",
				"version", "2.1.0"
		));
		result.put("instructions", SERVER_INSTRUCTIONS);
		return result;
	}

	private static Map<String, Object> buildServerCapabilities() {
		Map<String, Object> capabilities = new LinkedHashMap<>();
		capabilities.put("tools", Map.of("listChanged", false));
		capabilities.put("resources", Map.of("subscribe", false, "listChanged", false));
		capabilities.put("prompts", Map.of("listChanged", false));
		return capabilities;
	}

	private Map<String, Object> handleToolsList() {
		List<Map<String, Object>> toolDefs = new ArrayList<>();
		for (ToolSpec spec : forensicTools.listTools()) {
			Map<String, Object> def = new LinkedHashMap<>();
			def.put("name", spec.name());
			def.put("title", spec.title());
			def.put("description", spec.description());
			def.put("inputSchema", spec.inputSchema());
			def.put("annotations", Map.of(
					"title", spec.title(),
					"readOnlyHint", !spec.mutating(),
					"destructiveHint", false,
					"idempotentHint", !spec.mutating(),
					"openWorldHint", false
			));
			toolDefs.add(def);
		}
		return Map.of("tools", toolDefs);
	}

	private Map<String, Object> handleToolsCall(JsonNode params) {
		if (params == null || !params.isObject()) {
			throw new McpRpcException(ERR_INVALID_PARAMS, "tools/call requires a JSON object in 'params'.");
		}
		JsonNode nameNode = params.get("name");
		if (nameNode == null || !nameNode.isTextual() || nameNode.asText().isBlank()) {
			throw new McpRpcException(ERR_INVALID_PARAMS, "tools/call requires a non-empty tool 'name'.");
		}
		String toolName = nameNode.asText().trim();
		ToolSpec spec = forensicTools.findTool(toolName)
				.orElseThrow(() -> new McpRpcException(ERR_INVALID_PARAMS, "Unknown MCP tool: " + toolName));

		if (spec.mutating()) {
			CollectorAuthContext.AuthPrincipal principal = CollectorAuthContext.get();
			if (!securityService.hasConfiguredTokens()
					|| principal == null
					|| principal.role() == null
					|| principal.role().isViewer()
					|| !properties.canModifyOperationalData()) {
				return toolTextResult("Forbidden: mutating MCP tools require an authenticated operational token and writable Collector mode.", true);
			}
		}

		Map<String, Object> args = Map.of();
		JsonNode argsNode = params.get("arguments");
		if (argsNode != null && !argsNode.isNull()) {
			if (!argsNode.isObject()) {
				throw new McpRpcException(ERR_INVALID_PARAMS, "Tool 'arguments' must be a JSON object.");
			}
			args = objectMapper.convertValue(argsNode, new TypeReference<>() {});
		}

		try {
			forensicTools.validateToolArguments(spec, args);
		} catch (IllegalArgumentException ex) {
			if (telemetryService != null) {
				telemetryService.recordToolExecution(toolName, 0L, true, false);
			}
			return toolTextResult("Error: " + ex.getMessage(), true);
		}

		if (!tryAcquireConcurrencySlot()) {
			if (telemetryService != null) {
				telemetryService.recordBusyRejection();
				telemetryService.recordToolExecution(toolName, 0L, true, false);
			}
			return toolTextResult(
					"Server busy: maximum concurrent MCP requests ("
							+ properties.getMcp().getMaxConcurrentRequests()
							+ ") reached. Retry shortly.",
					true);
		}

		long startNanos = System.nanoTime();
		try {
			Object output = spec.handler().apply(args);
			String jsonText = objectMapper.writeValueAsString(output);
			Object structured = objectMapper.readValue(jsonText, Object.class);
			if (telemetryService != null) {
				telemetryService.recordToolExecution(
						toolName, (System.nanoTime() - startNanos) / 1_000_000L, false, false);
			}
			return toolSuccessResult(jsonText, structured);
		} catch (IllegalArgumentException | IllegalStateException ex) {
			long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
			String msg = sanitizeErrorMessage(ex.getMessage());
			boolean timedOut = msg.toLowerCase(java.util.Locale.ROOT).contains("timed out");
			if (telemetryService != null) {
				telemetryService.recordToolExecution(toolName, elapsedMs, true, timedOut);
			}
			return toolTextResult("Error: " + msg, true);
		} catch (DataAccessException ex) {
			long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
			if (telemetryService != null) {
				telemetryService.recordToolExecution(toolName, elapsedMs, true, false);
			}
			Throwable cause = ex.getMostSpecificCause();
			String detail = cause != null ? cause.getMessage() : ex.getMessage();
			return toolTextResult("Database query error: " + sanitizeErrorMessage(detail), true);
		} catch (Exception ex) {
			long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
			if (telemetryService != null) {
				telemetryService.recordToolExecution(toolName, elapsedMs, true, false);
			}
			log.warn("Unexpected MCP tool execution error on '{}': {}", toolName, ex.getMessage(), ex);
			return toolTextResult("Unexpected tool execution error.", true);
		} finally {
			releaseConcurrencySlot();
		}
	}

	private Map<String, Object> handleResourcesList() {
		List<Map<String, Object>> resources = new ArrayList<>();
		for (KnowledgeResource r : knowledgeProvider.listResources()) {
			Map<String, Object> item = new LinkedHashMap<>();
			item.put("uri", r.uri());
			item.put("name", r.name());
			item.put("description", r.description());
			item.put("mimeType", r.mimeType());
			resources.add(item);
		}
		return Map.of("resources", resources);
	}

	private Map<String, Object> handleResourceTemplatesList() {
		List<Map<String, Object>> templates = new ArrayList<>();
		for (KnowledgeResourceTemplate t : knowledgeProvider.listResourceTemplates()) {
			Map<String, Object> item = new LinkedHashMap<>();
			item.put("uriTemplate", t.uriTemplate());
			item.put("name", t.name());
			item.put("description", t.description());
			item.put("mimeType", t.mimeType());
			templates.add(item);
		}
		return Map.of("resourceTemplates", templates);
	}

	private Map<String, Object> handleResourcesRead(JsonNode params) {
		if (params == null || !params.isObject() || !params.hasNonNull("uri")) {
			throw new McpRpcException(ERR_INVALID_PARAMS, "resources/read requires a 'uri' string parameter.");
		}
		String uri = params.get("uri").asText();
		if (!tryAcquireConcurrencySlot()) {
			throw new McpRpcException(ERR_INTERNAL,
					"Server busy: maximum concurrent MCP requests ("
							+ properties.getMcp().getMaxConcurrentRequests()
							+ ") reached. Retry shortly.");
		}
		try {
			KnowledgeContent content = knowledgeProvider.readResource(uri);
			Map<String, Object> entry = new LinkedHashMap<>();
			entry.put("uri", content.uri());
			entry.put("mimeType", content.mimeType());
			entry.put("text", content.text());
			return Map.of("contents", List.of(entry));
		} catch (IllegalArgumentException ex) {
			throw new McpRpcException(ERR_INVALID_PARAMS, ex.getMessage());
		} finally {
			releaseConcurrencySlot();
		}
	}

	private Map<String, Object> handlePromptsList() {
		List<Map<String, Object>> prompts = new ArrayList<>();
		for (PromptDefinition p : knowledgeProvider.listPrompts()) {
			List<Map<String, Object>> args = new ArrayList<>();
			for (PromptArgument a : p.arguments()) {
				args.add(Map.of(
						"name", a.name(),
						"description", a.description(),
						"required", a.required()
				));
			}
			Map<String, Object> item = new LinkedHashMap<>();
			item.put("name", p.name());
			item.put("description", p.description());
			item.put("arguments", args);
			prompts.add(item);
		}
		return Map.of("prompts", prompts);
	}

	private Map<String, Object> handlePromptsGet(JsonNode params) {
		if (params == null || !params.isObject() || !params.hasNonNull("name")) {
			throw new McpRpcException(ERR_INVALID_PARAMS, "prompts/get requires a 'name' string parameter.");
		}
		String name = params.get("name").asText();
		Map<String, Object> args = Map.of();
		JsonNode argsNode = params.get("arguments");
		if (argsNode != null && argsNode.isObject()) {
			args = objectMapper.convertValue(argsNode, new TypeReference<>() {});
		}
		try {
			RenderedPrompt rendered = knowledgeProvider.renderPrompt(name, args);
			Map<String, Object> message = Map.of(
					"role", "user",
					"content", Map.of(
							"type", "text",
							"text", rendered.userMessage()
					)
			);
			return Map.of(
					"description", rendered.description(),
					"messages", List.of(message)
			);
		} catch (IllegalArgumentException ex) {
			throw new McpRpcException(ERR_INVALID_PARAMS, ex.getMessage());
		}
	}

	private static Map<String, Object> toolSuccessResult(String text, Object structuredContent) {
		Map<String, Object> result = new LinkedHashMap<>();
		result.put("content", List.of(Map.of(
				"type", "text",
				"text", text
		)));
		if (structuredContent != null) {
			result.put("structuredContent", structuredContent);
		}
		result.put("isError", false);
		return result;
	}

	private static Map<String, Object> toolTextResult(String text, boolean isError) {
		Map<String, Object> result = new LinkedHashMap<>();
		result.put("content", List.of(Map.of(
				"type", "text",
				"text", text
		)));
		result.put("isError", isError);
		return result;
	}

	private static Map<String, Object> unsupportedProtocolVersionError(Object id, String requestedVersion) {
		Map<String, Object> err = new LinkedHashMap<>();
		err.put("code", ERR_UNSUPPORTED_PROTOCOL_VERSION);
		err.put("message", "UnsupportedProtocolVersionError: Unsupported MCP protocol version '"
				+ requestedVersion + "'. Supported versions: " + String.join(", ", SUPPORTED_PROTOCOL_VERSIONS));
		err.put("data", Map.of(
				"requested", requestedVersion,
				"supported", SUPPORTED_PROTOCOL_VERSIONS,
				"supportedVersions", SUPPORTED_PROTOCOL_VERSIONS
		));
		Map<String, Object> resp = new LinkedHashMap<>();
		resp.put("jsonrpc", "2.0");
		resp.put("id", id);
		resp.put("error", err);
		return resp;
	}

	private static Map<String, Object> jsonRpcSuccess(Object id, Object result) {
		Map<String, Object> resp = new LinkedHashMap<>();
		resp.put("jsonrpc", "2.0");
		resp.put("id", id);
		resp.put("result", result);
		return resp;
	}

	private static Map<String, Object> jsonRpcError(Object id, int code, String message) {
		Map<String, Object> err = new LinkedHashMap<>();
		err.put("code", code);
		err.put("message", message);

		Map<String, Object> resp = new LinkedHashMap<>();
		resp.put("jsonrpc", "2.0");
		resp.put("id", id);
		resp.put("error", err);
		return resp;
	}

	private static Object extractId(JsonNode idNode) {
		if (idNode == null || idNode.isNull()) {
			return null;
		}
		if (idNode.isIntegralNumber()) {
			return idNode.numberValue();
		}
		if (idNode.isFloatingPointNumber()) {
			return idNode.doubleValue();
		}
		if (idNode.isTextual()) {
			return idNode.asText();
		}
		return idNode.toString();
	}

	private ResponseEntity<byte[]> acceptedEmptyResponse(
			HttpServletRequest request,
			String sessionId,
			String protocolVersion) {
		HttpHeaders headers = new HttpHeaders();
		if (sessionId != null) {
			headers.set(HEADER_SESSION_ID, sessionId);
		}
		if (protocolVersion != null) {
			headers.set(HEADER_PROTOCOL_VERSION, protocolVersion);
		}
		applyLoopbackCorsHeaders(request, headers);
		return new ResponseEntity<>(new byte[0], headers, HttpStatus.ACCEPTED);
	}

	private ResponseEntity<byte[]> jsonResponse(
			HttpServletRequest request,
			HttpStatus status,
			String sessionId,
			String protocolVersion,
			Object bodyObject) {
		byte[] bytes;
		try {
			bytes = objectMapper.writeValueAsBytes(bodyObject);
		} catch (Exception e) {
			bytes = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Serialization error\"}}"
					.getBytes(StandardCharsets.UTF_8);
		}
		HttpHeaders headers = new HttpHeaders();
		headers.setContentType(new MediaType(MediaType.APPLICATION_JSON, StandardCharsets.UTF_8));
		if (sessionId != null) {
			headers.set(HEADER_SESSION_ID, sessionId);
		}
		if (protocolVersion != null) {
			headers.set(HEADER_PROTOCOL_VERSION, protocolVersion);
		}
		applyLoopbackCorsHeaders(request, headers);
		return new ResponseEntity<>(bytes, headers, status);
	}

	private static void applyLoopbackCorsHeaders(HttpServletRequest request, HttpHeaders headers) {
		if (request == null) {
			return;
		}
		String origin = request.getHeader(HttpHeaders.ORIGIN);
		if (origin != null && !origin.isBlank() && CollectorSecurityInterceptor.isLoopbackOrigin(origin)) {
			headers.set(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, origin.trim());
			headers.set(HttpHeaders.VARY, HttpHeaders.ORIGIN);
			headers.set(HttpHeaders.ACCESS_CONTROL_ALLOW_METHODS, "POST, DELETE, OPTIONS");
			headers.set(HttpHeaders.ACCESS_CONTROL_ALLOW_HEADERS,
					"Content-Type, Accept, Authorization, X-AntiDoS-Token, MCP-Protocol-Version, Mcp-Session-Id, Mcp-Method, Mcp-Name");
			headers.set(HttpHeaders.ACCESS_CONTROL_EXPOSE_HEADERS,
					"MCP-Protocol-Version, Mcp-Session-Id");
		}
	}

	private String createSession() {
		Instant now = Instant.now();
		if (activeSessions.size() >= MAX_SESSIONS) {
			Instant cutoff = now.minus(SESSION_TTL);
			activeSessions.entrySet().removeIf(e -> e.getValue().isBefore(cutoff));
			if (activeSessions.size() >= MAX_SESSIONS) {
				String firstKey = activeSessions.keys().nextElement();
				if (firstKey != null) {
					activeSessions.remove(firstKey);
				}
			}
		}
		String id = UUID.randomUUID().toString();
		activeSessions.put(id, now);
		return id;
	}

	private void touchSession(String sessionId) {
		activeSessions.computeIfPresent(sessionId, (k, v) -> Instant.now());
	}

	private boolean tryAcquireConcurrencySlot() {
		long remainingNanos = TimeUnit.MILLISECONDS.toNanos(CONCURRENCY_ACQUIRE_TIMEOUT_MS);
		concurrencyLock.lock();
		try {
			while (activeHeavyCalls >= properties.getMcp().getMaxConcurrentRequests()) {
				if (remainingNanos <= 0L) {
					return false;
				}
				remainingNanos = slotAvailable.awaitNanos(remainingNanos);
			}
			activeHeavyCalls++;
			return true;
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			return false;
		} finally {
			concurrencyLock.unlock();
		}
	}

	private void releaseConcurrencySlot() {
		concurrencyLock.lock();
		try {
			if (activeHeavyCalls > 0) {
				activeHeavyCalls--;
			}
			slotAvailable.signalAll();
		} finally {
			concurrencyLock.unlock();
		}
	}

	private static byte[] readLimitedBody(InputStream in, int maxBytes) throws IOException {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		byte[] buf = new byte[4096];
		int total = 0;
		int n;
		while ((n = in.read(buf)) != -1) {
			total += n;
			if (total > maxBytes) {
				throw new PayloadTooLargeException("Request body exceeds maximum size of " + maxBytes + " bytes.");
			}
			out.write(buf, 0, n);
		}
		return out.toByteArray();
	}

	private static String sanitizeErrorMessage(String raw) {
		if (raw == null || raw.isBlank()) {
			return "Unknown error.";
		}
		String clean = raw.replace('\r', ' ').replace('\n', ' ').trim();
		return clean.length() > 300 ? clean.substring(0, 300) + "..." : clean;
	}

	private static final class PayloadTooLargeException extends IOException {
		PayloadTooLargeException(String message) {
			super(message);
		}
	}

	private static final class ResponseHeadersHolder {
		String sessionId;
		String protocolVersion;

		ResponseHeadersHolder(String sessionId) {
			this.sessionId = sessionId;
		}
	}

	private static final class McpRpcException extends RuntimeException {
		final int code;

		McpRpcException(int code, String message) {
			super(message);
			this.code = code;
		}
	}
}
