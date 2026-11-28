package org.henbru.antidos.collector.ai;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.hasItem;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import org.henbru.antidos.collector.config.CollectorMode;
import org.henbru.antidos.collector.config.CollectorProperties;
import org.henbru.antidos.collector.config.CollectorTokenRole;
import org.henbru.antidos.collector.model.ClientSubnetRollup;
import org.henbru.antidos.collector.model.ClientType;
import org.henbru.antidos.collector.model.SlotSnapshot;
import org.henbru.antidos.collector.security.CollectorSecurityService;
import org.henbru.antidos.collector.storage.SlotSnapshotRepository;
import org.henbru.antidos.collector.storage.SubnetRollupRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest(
		webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
		properties = {
				"collector.mode=FULL",
				"collector.security.require-auth-for-read=true",
				"collector.security.api-enabled=true",
				"collector.mcp.enabled=true",
				"collector.mcp.sql-tool-enabled=true",
				"collector.self-protection.enabled=false"
		}
)
@AutoConfigureMockMvc
@SuppressWarnings("null")
class McpServerIntegrationTest {

	private static final String VIEWER_TOKEN = "dd44".repeat(16);

	@TempDir
	static Path tempDir;

	@DynamicPropertySource
	static void registerDatasource(DynamicPropertyRegistry registry) {
		Path dbPath = tempDir.resolve("mcp-integration-test.db");
		registry.add("spring.datasource.url", () -> "jdbc:sqlite:" + dbPath.toAbsolutePath() + "?busy_timeout=60000");
	}

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private CollectorProperties properties;

	@Autowired
	private CollectorSecurityService securityService;

	@Autowired
	private ObjectMapper objectMapper;

	@Autowired
	private JdbcTemplate jdbcTemplate;

	@Autowired
	private SubnetRollupRepository subnetRollupRepository;

	@Autowired
	private SlotSnapshotRepository slotSnapshotRepository;

	@BeforeEach
	void resetState() {
		properties.setMode(CollectorMode.FULL);
		properties.setDemoMode(false);
		properties.getSecurity().setRequireAuthForRead(true);
		properties.getSecurity().setApiEnabled(true);
		properties.getSecurity().setTokens(List.of());
		properties.getMcp().setEnabled(true);
		properties.getMcp().setSqlToolEnabled(true);
		securityService.clearAllFailures();

		jdbcTemplate.update("DELETE FROM client_events");
		jdbcTemplate.update("DELETE FROM client_subnet_rollups");
		jdbcTemplate.update("DELETE FROM slot_snapshots");
		jdbcTemplate.update("DELETE FROM network_annotations");
	}

	@Test
	void streamableHttpHandshakeResourcesPromptsAndToolsWorkEndToEnd() throws Exception {
		// Seed recent telemetry
		Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
		subnetRollupRepository.batchUpsert(List.of(new ClientSubnetRollup(
				0L, now.minus(1, ChronoUnit.HOURS), now, 60,
				"edge-node-01", "Production-Web-Valve", "198.51.100.0/24",
				2500L, 2100L, 400L, 0L, 12, 2, 100, 300, 10,
				64512L, "Example Transit Network", "DE", ClientType.DATACENTER,
				now, 10L, 2500L, 0L, 2500L, 0L
		)));
		slotSnapshotRepository.upsert(new SlotSnapshot(
				0L, "edge-node-01", "Production-Web-Valve", 101L,
				now.minus(5, ChronoUnit.MINUTES), now,
				2500L, 12, 2, 0, true, now
		));

		// 1. Initialize with Streamable HTTP Accept header
		String initPayload = """
				{
				  "jsonrpc": "2.0",
				  "id": 1,
				  "method": "initialize",
				  "params": {
				    "protocolVersion": "2025-06-18",
				    "capabilities": {},
				    "clientInfo": {"name": "test-mcp-client", "version": "1.0.0"}
				  }
				}
				""";
		MvcResult initRes = mockMvc.perform(post("/mcp")
						.header(HttpHeaders.ACCEPT, "application/json, text/event-stream")
						.contentType(MediaType.APPLICATION_JSON)
						.content(initPayload))
				.andExpect(status().isOk())
				.andExpect(header().exists(McpServerController.HEADER_SESSION_ID))
				.andExpect(header().string(McpServerController.HEADER_PROTOCOL_VERSION, "2025-06-18"))
				.andExpect(jsonPath("$.result.protocolVersion").value("2025-06-18"))
				.andExpect(jsonPath("$.result.serverInfo.name").value("anti-dos-collector"))
				.andReturn();

		String sessionId = initRes.getResponse().getHeader(McpServerController.HEADER_SESSION_ID);
		assertNotNull(sessionId);

		// 2. Notification -> 202 Accepted with empty body
		mockMvc.perform(post("/mcp")
						.header(McpServerController.HEADER_SESSION_ID, sessionId)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"jsonrpc":"2.0","method":"notifications/initialized"}
								"""))
				.andExpect(status().isAccepted())
				.andExpect(content().string(""));

		// 3. GET /mcp -> 405 Method Not Allowed, ping -> {}
		mockMvc.perform(get("/mcp"))
				.andExpect(status().isMethodNotAllowed());

		mockMvc.perform(post("/mcp")
						.header(McpServerController.HEADER_SESSION_ID, sessionId)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"jsonrpc":"2.0","id":2,"method":"ping"}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.id").value(2));

		// 4. Resources & Templates discovery and read (raw Markdown from DB_FORENSICS_GUIDE.md)
		MvcResult resList = mockMvc.perform(post("/mcp")
						.header(McpServerController.HEADER_SESSION_ID, sessionId)
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"jsonrpc":"2.0","id":3,"method":"resources/list","params":{}}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.result.resources.length()").value(greaterThan(5)))
				.andReturn();

		JsonNode resourcesNode = objectMapper.readTree(resList.getResponse().getContentAsString())
				.path("result").path("resources");
		String firstGuideSectionUri = null;
		for (JsonNode r : resourcesNode) {
			String uri = r.path("uri").asText();
			if (uri.startsWith(CollectorKnowledgeProvider.URI_FORENSICS_SECTION_PREFIX)
					&& !uri.equals(CollectorKnowledgeProvider.URI_FORENSICS_FULL)
					&& !uri.equals(CollectorKnowledgeProvider.URI_FORENSICS_TOC)) {
				firstGuideSectionUri = uri;
				break;
			}
		}
		assertNotNull(firstGuideSectionUri, "Expected chapter resources extracted from DB_FORENSICS_GUIDE.md");

		mockMvc.perform(post("/mcp")
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"jsonrpc":"2.0","id":4,"method":"resources/templates/list","params":{}}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.result.resourceTemplates[0].uriTemplate")
						.value(CollectorKnowledgeProvider.URI_FORENSICS_TEMPLATE));

		MvcResult sectionRead = mockMvc.perform(post("/mcp")
						.contentType(MediaType.APPLICATION_JSON)
						.content(objectMapper.writeValueAsString(Map.of(
								"jsonrpc", "2.0",
								"id", 5,
								"method", "resources/read",
								"params", Map.of("uri", firstGuideSectionUri)
						))))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.result.contents[0].mimeType").value("text/markdown"))
				.andReturn();

		String sectionText = objectMapper.readTree(sectionRead.getResponse().getContentAsString())
				.path("result").path("contents").get(0).path("text").asText();
		assertTrue(sectionText.startsWith("## "));
		assertFalse(sectionText.contains("<h2"));

		// 5. Prompts list & get
		mockMvc.perform(post("/mcp")
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"jsonrpc":"2.0","id":6,"method":"prompts/list","params":{}}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.result.prompts[*].name", hasItem("overview_triage")));

		mockMvc.perform(post("/mcp")
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"jsonrpc":"2.0","id":7,"method":"prompts/get","params":{"name":"diagnose_client_issue","arguments":{"ipAddress":"203.0.113.42","urlOrPath":"/portal/course/catalog"}}}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.result.messages[0].content.text", containsString("203.0.113.42")));

		// 6. Tools list & call (curated + read-only SQL + rejected SQL)
		mockMvc.perform(post("/mcp")
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"jsonrpc":"2.0","id":8,"method":"tools/list","params":{}}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.result.tools[*].name", hasItem("execute_forensic_sql")))
				.andExpect(jsonPath("$.result.tools[*].name", hasItem("diagnose_block")));

		MvcResult overviewCall = mockMvc.perform(post("/mcp")
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"get_collector_overview","arguments":{"hours":24}}}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.result.isError").value(false))
				.andReturn();
		String overviewText = objectMapper.readTree(overviewCall.getResponse().getContentAsString())
				.path("result").path("content").get(0).path("text").asText();
		assertTrue(overviewText.contains("2500"));

		mockMvc.perform(post("/mcp")
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"jsonrpc":"2.0","id":90,"method":"tools/call","params":{"name":"run_advisor_diagnostics","arguments":{"hours":24}}}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.result.isError").value(false))
				.andExpect(jsonPath("$.result.content[0].text", containsString("recommendedAlwaysAllowedSubnets")));

		mockMvc.perform(post("/mcp")
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"execute_forensic_sql","arguments":{"sql":"SELECT subnet_group, total_requests FROM client_subnet_rollups"}}}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.result.isError").value(false))
				.andExpect(jsonPath("$.result.content[0].text", containsString("198.51.100.0/24")));

		// Rejected DDL returns isError=true so the LLM can self-correct
		mockMvc.perform(post("/mcp")
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"execute_forensic_sql","arguments":{"sql":"DROP TABLE client_subnet_rollups"}}}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.result.isError").value(true))
				.andExpect(jsonPath("$.result.content[0].text", containsString("DROP")));

		// 7. DELETE /mcp closes session cleanly
		mockMvc.perform(delete("/mcp").header(McpServerController.HEADER_SESSION_ID, sessionId))
				.andExpect(status().isNoContent());
	}

	@Test
	void autoAnchorsLookbackWindowsOnHistoricalViewerSnapshots() throws Exception {
		Instant fiveDaysAgo = Instant.now().minus(Duration.ofDays(5)).truncatedTo(ChronoUnit.SECONDS);
		subnetRollupRepository.batchUpsert(List.of(new ClientSubnetRollup(
				0L, fiveDaysAgo.minus(1, ChronoUnit.HOURS), fiveDaysAgo, 60,
				"edge-node-01", "Production-Web-Valve", "203.0.113.0/24",
				4200L, 3800L, 400L, 0L, 25, 3, 50, 220, 10,
				64513L, "Snapshot Test Network", "DE", ClientType.DATACENTER,
				fiveDaysAgo, 0L, 4200L, 0L, 4200L, 0L
		)));
		slotSnapshotRepository.upsert(new SlotSnapshot(
				0L, "edge-node-01", "Production-Web-Valve", 500L,
				fiveDaysAgo.minus(10, ChronoUnit.MINUTES), fiveDaysAgo,
				4200L, 25, 4, 0, true, fiveDaysAgo
		));

		properties.setMode(CollectorMode.VIEWER);

		MvcResult rollupRes = mockMvc.perform(post("/mcp")
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"query_subnet_rollups","arguments":{"hours":24}}}
								"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.result.isError").value(false))
				.andReturn();

		String bodyText = objectMapper.readTree(rollupRes.getResponse().getContentAsString())
				.path("result").path("content").get(0).path("text").asText();
		JsonNode toolJson = objectMapper.readTree(bodyText);
		assertTrue(toolJson.path("analysisWindow").path("anchoredToSnapshotHorizon").asBoolean());
		assertEquals(1, toolJson.path("totalCount").asInt());
		assertTrue(bodyText.contains("203.0.113.0/24"));

		MvcResult overviewRes = mockMvc.perform(post("/mcp")
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"get_collector_overview","arguments":{"hours":24}}}
								"""))
				.andExpect(status().isOk())
				.andReturn();
		String overviewText = objectMapper.readTree(overviewRes.getResponse().getContentAsString())
				.path("result").path("content").get(0).path("text").asText();
		JsonNode overviewJson = objectMapper.readTree(overviewText);
		assertTrue(overviewJson.path("datasetHorizon").path("historicalSnapshot").asBoolean());
		assertEquals(4200L, overviewJson.path("windowMetrics").path("totalRequests").asLong());
	}

	@Test
	void enforcesLoopbackOriginAndBearerTokenSecurity() throws Exception {
		String ping = """
				{"jsonrpc":"2.0","id":1,"method":"ping"}
				""";

		// Loopback without configured tokens -> allowed
		mockMvc.perform(post("/mcp")
						.with(req -> { req.setRemoteAddr("127.0.0.1"); return req; })
						.contentType(MediaType.APPLICATION_JSON)
						.content(ping))
				.andExpect(status().isOk());

		// Non-loopback without configured tokens -> 401 JSON
		mockMvc.perform(post("/mcp")
						.with(req -> { req.setRemoteAddr("198.51.100.77"); return req; })
						.contentType(MediaType.APPLICATION_JSON)
						.content(ping))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.status").value("UNAUTHORIZED"));

		// Cross-origin unauthenticated request -> 403 Forbidden (DNS rebinding / browser protection)
		mockMvc.perform(post("/mcp")
						.with(req -> { req.setRemoteAddr("127.0.0.1"); return req; })
						.header(HttpHeaders.ORIGIN, "https://evil.example.com")
						.contentType(MediaType.APPLICATION_JSON)
						.content(ping))
				.andExpect(status().isForbidden())
				.andExpect(jsonPath("$.status").value("FORBIDDEN"));

		// With configured VIEWER token: unauthenticated -> 401 JSON (never redirect), Bearer -> 200
		properties.getSecurity().setTokens(List.of(
				new CollectorProperties.TokenEntry("audit-viewer", CollectorTokenRole.VIEWER, VIEWER_TOKEN, true)
		));

		mockMvc.perform(post("/mcp")
						.with(req -> { req.setRemoteAddr("127.0.0.1"); return req; })
						.contentType(MediaType.APPLICATION_JSON)
						.content(ping))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.status").value("UNAUTHORIZED"));

		mockMvc.perform(post("/mcp")
						.with(req -> { req.setRemoteAddr("198.51.100.77"); return req; })
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + VIEWER_TOKEN)
						.contentType(MediaType.APPLICATION_JSON)
						.content(ping))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.id").value(1));

		// Disabled MCP -> 403
		properties.getMcp().setEnabled(false);
		mockMvc.perform(post("/mcp")
						.header(HttpHeaders.AUTHORIZATION, "Bearer " + VIEWER_TOKEN)
						.contentType(MediaType.APPLICATION_JSON)
						.content(ping))
				.andExpect(status().isForbidden())
				.andExpect(jsonPath("$.status").value("FORBIDDEN"));
	}
}
