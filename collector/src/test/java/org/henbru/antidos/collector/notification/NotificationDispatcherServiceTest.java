package org.henbru.antidos.collector.notification;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.flywaydb.core.Flyway;
import org.henbru.antidos.collector.config.CollectorMode;
import org.henbru.antidos.collector.config.CollectorProperties;
import org.henbru.antidos.collector.model.EndpointHeartbeat;
import org.henbru.antidos.collector.notification.NotificationModels.DeliveryMode;
import org.henbru.antidos.collector.notification.NotificationModels.Format;
import org.henbru.antidos.collector.notification.NotificationModels.NotificationDeliveryLog;
import org.henbru.antidos.collector.notification.NotificationModels.NotificationEvent;
import org.henbru.antidos.collector.notification.NotificationModels.NotificationRule;
import org.henbru.antidos.collector.notification.NotificationModels.NotificationTarget;
import org.henbru.antidos.collector.notification.NotificationModels.ServerFilterMode;
import org.henbru.antidos.collector.storage.HeartbeatRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.nio.file.Path;

class NotificationDispatcherServiceTest {

	@TempDir
	Path tempDir;

	private NotificationRepository repository;
	private HeartbeatRepository heartbeatRepository;
	private ObjectMapper objectMapper;
	private HttpClient mockHttpClient;
	private HttpResponse<String> mockResponse;

	@BeforeEach
	@SuppressWarnings("unchecked")
	void setUp() {
		String jdbcUrl = "jdbc:sqlite:" + tempDir.resolve("notif-test.db");
		DriverManagerDataSource ds = new DriverManagerDataSource(jdbcUrl);
		ds.setDriverClassName("org.sqlite.JDBC");
		Flyway.configure()
				.dataSource(ds)
				.locations("classpath:db/migration/sqlite")
				.baselineOnMigrate(true)
				.load()
				.migrate();

		JdbcTemplate jdbc = new JdbcTemplate(ds);
		repository = new NotificationRepository(jdbc);
		heartbeatRepository = new HeartbeatRepository(jdbc);
		objectMapper = JsonMapper.builder().build();

		mockHttpClient = mock(HttpClient.class);
		mockResponse = mock(HttpResponse.class);
		when(mockResponse.statusCode()).thenReturn(200);
		when(mockResponse.body()).thenReturn("ok");
		try {
			when(mockHttpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
					.thenReturn(mockResponse);
		} catch (Exception e) {
			throw new RuntimeException(e);
		}
	}

	private CollectorProperties propsWithMode(CollectorMode mode) {
		CollectorProperties p = new CollectorProperties();
		p.setMode(mode);
		return p;
	}

	@Test
	void urlValidationEnforcesSsrfDefaultsAndAllowsDevOptIn() {
		// Default production policy (allowPrivateTargets = false): HTTPS public + env: only
		assertTrue(NotificationDispatcherService.isValidWebhookUrl("https://hooks.slack.com/services/T00/B00/XXX"));
		assertTrue(NotificationDispatcherService.isValidWebhookUrl("env:SLACK_WEBHOOK_URL"));
		assertFalse(NotificationDispatcherService.isValidWebhookUrl("http://internal-relay.example.com/webhook"));
		assertFalse(NotificationDispatcherService.isValidWebhookUrl("https://localhost:9000/webhook"));
		assertFalse(NotificationDispatcherService.isValidWebhookUrl("https://127.0.0.1:9000/webhook"));
		assertFalse(NotificationDispatcherService.isValidWebhookUrl("https://[::1]:9000/webhook"));
		assertFalse(NotificationDispatcherService.isValidWebhookUrl("https://10.0.0.5/webhook"));
		assertFalse(NotificationDispatcherService.isValidWebhookUrl("https://192.168.1.50/webhook"));
		assertFalse(NotificationDispatcherService.isValidWebhookUrl("https://172.16.0.10/webhook"));
		assertFalse(NotificationDispatcherService.isValidWebhookUrl("https://169.254.169.254/latest/meta-data/"));
		assertFalse(NotificationDispatcherService.isValidWebhookUrl("https://[fd00:ec2::254]/latest/meta-data/"));
		assertFalse(NotificationDispatcherService.isValidWebhookUrl("https://metadata.google.internal/computeMetadata/v1/"));
		assertFalse(NotificationDispatcherService.isValidWebhookUrl("file:///etc/passwd"));
		assertFalse(NotificationDispatcherService.isValidWebhookUrl("env:123-invalid"));
		assertFalse(NotificationDispatcherService.isValidWebhookUrl(""));

		// Opt-in dev policy (allowPrivateTargets = true): permits local/private and plain http://
		assertTrue(NotificationDispatcherService.isValidWebhookUrl("http://localhost:9000/webhook", true));
		assertTrue(NotificationDispatcherService.isValidWebhookUrl("http://127.0.0.1:9000/webhook", true));
		assertTrue(NotificationDispatcherService.isValidWebhookUrl("http://[::1]:9000/webhook", true));
		assertTrue(NotificationDispatcherService.isValidWebhookUrl("http://192.168.1.50:8080/webhook", true));
		assertTrue(NotificationDispatcherService.isValidWebhookUrl("http://internal-relay.example.com/webhook", true));

		// Cloud metadata / link-local / unspecified remain ALWAYS blocked even with allowPrivateTargets = true
		assertFalse(NotificationDispatcherService.isValidWebhookUrl("http://169.254.169.254/latest/meta-data/", true));
		assertFalse(NotificationDispatcherService.isValidWebhookUrl("http://[fe80::1]/webhook", true));
		assertFalse(NotificationDispatcherService.isValidWebhookUrl("http://[fd00:ec2::254]/latest/meta-data/", true));
		assertFalse(NotificationDispatcherService.isValidWebhookUrl("http://metadata.google.internal/", true));
		assertFalse(NotificationDispatcherService.isValidWebhookUrl("http://0.0.0.0:8080/webhook", true));
	}

	@Test
	void deliveryBlocksDnsResolvingToPrivateAddressByDefaultAndAllowsWhenOptedIn() throws Exception {
		NotificationTarget target = repository.createTarget(new NotificationTarget(
				null, "Local Dev Hook", "https://dev-hook.example.com/notify",
				Format.SLACK, true, null, "ADMIN", Instant.now(), Instant.now()));

		NotificationDispatcherService.HostResolver loopbackResolver =
				host -> new java.net.InetAddress[] { java.net.InetAddress.getByAddress(new byte[] { 127, 0, 0, 1 }) };

		// Default (allowPrivateTargets = false): blocked before HTTP call
		CollectorProperties strictProps = propsWithMode(CollectorMode.FULL);
		NotificationDispatcherService strictDispatcher = new NotificationDispatcherService(
				strictProps, repository, heartbeatRepository, objectMapper, mockHttpClient, ZoneOffset.UTC, loopbackResolver);

		NotificationDispatcherService.DispatchResult blocked = strictDispatcher.sendDirectTest(target, "alice");
		assertFalse(blocked.delivered());
		assertEquals(0, blocked.statusCode());
		verify(mockHttpClient, never()).send(any(), any());

		// Opt-in (allowPrivateTargets = true): permitted
		CollectorProperties devProps = propsWithMode(CollectorMode.FULL);
		devProps.getNotification().setAllowPrivateTargets(true);
		NotificationDispatcherService devDispatcher = new NotificationDispatcherService(
				devProps, repository, heartbeatRepository, objectMapper, mockHttpClient, ZoneOffset.UTC, loopbackResolver);

		NotificationDispatcherService.DispatchResult allowed = devDispatcher.sendDirectTest(target, "alice");
		assertTrue(allowed.delivered());
		assertEquals(200, allowed.statusCode());
		verify(mockHttpClient, times(1)).send(any(), any());
	}

	@Test
	void failedWebhookDeliveryDoesNotReflectResponseBodyToUiOrDatabase() throws Exception {
		when(mockResponse.statusCode()).thenReturn(500);
		when(mockResponse.body()).thenReturn("INTERNAL_SECRET_RESPONSE_BODY_999");

		NotificationTarget target = repository.createTarget(new NotificationTarget(
				null, "Public Hook", "https://hooks.example.com/notify",
				Format.SLACK, true, null, "ADMIN", Instant.now(), Instant.now()));

		NotificationDispatcherService.HostResolver publicResolver =
				host -> new java.net.InetAddress[] { java.net.InetAddress.getByAddress(new byte[] { (byte) 198, 51, 100, 10 }) };

		NotificationDispatcherService dispatcher = new NotificationDispatcherService(
				propsWithMode(CollectorMode.FULL), repository, heartbeatRepository, objectMapper, mockHttpClient, ZoneOffset.UTC, publicResolver);

		NotificationDispatcherService.DispatchResult res = dispatcher.sendDirectTest(target, "alice");
		assertFalse(res.delivered());
		assertEquals(500, res.statusCode());
		assertEquals("HTTP 500", res.message());
		assertFalse(res.message().contains("INTERNAL_SECRET_RESPONSE_BODY_999"));

		List<NotificationDeliveryLog> logs = repository.findRecentDeliveryLogs(5);
		assertFalse(logs.isEmpty());
		assertEquals("HTTP 500", logs.get(0).errorMessage());
		assertFalse(logs.get(0).errorMessage().contains("INTERNAL_SECRET_RESPONSE_BODY_999"));
	}

	@Test
	void slackFormatterNeutralizesMentionsAndHtml() {
		NotificationEvent ev = new NotificationEvent(
				NotificationEventType.AUTO_BLOCK,
				"WARN",
				"Attack <https://evil.example>",
				"<!channel> <!here> <!everyone> bad org",
				"server-a",
				"asn:64512",
				Map.of(),
				Instant.parse("2026-12-19T10:00:00Z")
		);
		Map<String, Object> payload = SlackPayloadFormatter.formatSingle(Format.SLACK, ev);
		String fallback = (String) payload.get("text");
		assertFalse(fallback.contains("<https://"));
		assertTrue(fallback.contains("&lt;https://evil.example&gt;"));

		@SuppressWarnings("unchecked")
		List<Map<String, Object>> attachments = (List<Map<String, Object>>) payload.get("attachments");
		String text = (String) attachments.get(0).get("text");
		assertFalse(text.contains("<!channel>"));
		assertFalse(text.contains("<!here>"));
		assertFalse(text.contains("<!everyone>"));

		// AUD-16: Pipe-labeled mentions, user/channel mentions, and phishing links are also neutralized
		String sanitized = SlackPayloadFormatter.sanitizeSlackMrkdwn(
				"*Alert* `ok` <!channel|urgent> <!here|ops> <@U12345> <#C99999|sec> <https://evil.example|Acknowledge>");
		assertTrue(sanitized.contains("*Alert* `ok`"));
		assertFalse(sanitized.contains("<!channel"));
		assertFalse(sanitized.contains("<!here"));
		assertFalse(sanitized.contains("<@U12345>"));
		assertFalse(sanitized.contains("<#C99999"));
		assertFalse(sanitized.contains("<https://evil.example"));
	}

	@Test
	void operatorQueuesTestAndHeadlessExecutesIt() throws Exception {
		NotificationTarget target = repository.createTarget(new NotificationTarget(
				null, "Slack Ops", "https://hooks.slack.com/services/T00/B00/TEST",
				Format.SLACK, true, "Ops channel", "ADMIN", Instant.now(), Instant.now()));

		// OPERATOR must not send directly
		NotificationDispatcherService operatorDispatcher = new NotificationDispatcherService(
				propsWithMode(CollectorMode.OPERATOR), repository, heartbeatRepository, objectMapper, mockHttpClient, ZoneOffset.UTC);
		assertFalse(operatorDispatcher.isDeliveryAllowed());

		NotificationDeliveryLog queued = operatorDispatcher.queueTestForTarget(target.id(), "alice");
		assertEquals("QUEUED", queued.status());
		verify(mockHttpClient, never()).send(any(), any());

		// HEADLESS picks up queued test and executes HTTP POST
		NotificationDispatcherService headlessDispatcher = new NotificationDispatcherService(
				propsWithMode(CollectorMode.HEADLESS), repository, heartbeatRepository, objectMapper, mockHttpClient, ZoneOffset.UTC);
		assertTrue(headlessDispatcher.isDeliveryAllowed());

		int processed = headlessDispatcher.processQueuedTestRequests();
		assertEquals(1, processed);
		verify(mockHttpClient, times(1)).send(any(), any());

		List<NotificationDeliveryLog> logs = repository.findRecentDeliveryLogs(10);
		assertEquals("SENT", logs.get(0).status());
		assertEquals(200, logs.get(0).httpStatus());
	}

	@Test
	void serverDownHysteresisAndRecoveryWorkWithServerFilter() throws Exception {
		NotificationTarget target = repository.createTarget(new NotificationTarget(
				null, "Health Channel", "https://hooks.slack.com/services/T00/B00/HEALTH",
				Format.SLACK, true, null, "ADMIN", Instant.now(), Instant.now()));
		repository.createRule(new NotificationRule(
				null, target.id(), "Prod Health", true,
				Set.of(NotificationEventType.SERVER_DOWN, NotificationEventType.SERVER_RECOVERED),
				ServerFilterMode.INCLUDE, Set.of("edge-1"),
				DeliveryMode.IMMEDIATE, 0, 60, 0, 3, 60,
				null, null, null, "ADMIN", Instant.now(), Instant.now()));

		NotificationDispatcherService dispatcher = new NotificationDispatcherService(
				propsWithMode(CollectorMode.HEADLESS), repository, heartbeatRepository, objectMapper, mockHttpClient, ZoneOffset.UTC);

		Instant t0 = Instant.parse("2026-12-19T10:00:00Z");
		// Excluded server never triggers
		dispatcher.onServerPollResult("staging-1", false, "timeout", t0);
		dispatcher.onServerPollResult("staging-1", false, "timeout", t0.plusSeconds(15));
		dispatcher.onServerPollResult("staging-1", false, "timeout", t0.plusSeconds(30));
		verify(mockHttpClient, never()).send(any(), any());

		// First two failures stay quiet (threshold = 3)
		dispatcher.onServerPollResult("edge-1", false, "Connection refused", t0);
		dispatcher.onServerPollResult("edge-1", false, "Connection refused", t0.plusSeconds(15));
		verify(mockHttpClient, never()).send(any(), any());

		// 3rd failure fires SERVER_DOWN
		dispatcher.onServerPollResult("edge-1", false, "Connection refused", t0.plusSeconds(30));
		verify(mockHttpClient, times(1)).send(any(), any());

		// 4th failure within realert window stays quiet
		dispatcher.onServerPollResult("edge-1", false, "Connection refused", t0.plusSeconds(45));
		verify(mockHttpClient, times(1)).send(any(), any());

		// Recovery fires SERVER_RECOVERED
		dispatcher.onServerPollResult("edge-1", true, null, t0.plusSeconds(60));
		verify(mockHttpClient, times(2)).send(any(), any());
	}

	@Test
	void cooldownSuppressesDuplicateImmediateAlerts() throws Exception {
		NotificationTarget target = repository.createTarget(new NotificationTarget(
				null, "Mitigation", "https://hooks.slack.com/services/T00/B00/MIT",
				Format.SLACK, true, null, "ADMIN", Instant.now(), Instant.now()));
		repository.createRule(new NotificationRule(
				null, target.id(), "Auto-Block Immediate", true,
				Set.of(NotificationEventType.AUTO_BLOCK),
				ServerFilterMode.ALL, Set.of(),
				DeliveryMode.IMMEDIATE, 30, 60, 0, 3, 60,
				null, null, null, "ADMIN", Instant.now(), Instant.now()));

		NotificationDispatcherService dispatcher = new NotificationDispatcherService(
				propsWithMode(CollectorMode.FULL), repository, heartbeatRepository, objectMapper, mockHttpClient, ZoneOffset.UTC);

		Instant t0 = Instant.parse("2026-12-19T12:00:00Z");
		dispatcher.dispatch(new NotificationEvent(NotificationEventType.AUTO_BLOCK, "WARN", "Block ASN 64512", "msg", null, "asn:64512", Map.of(), t0));
		dispatcher.dispatch(new NotificationEvent(NotificationEventType.AUTO_BLOCK, "WARN", "Block ASN 64512", "msg", null, "asn:64512", Map.of(), t0.plusSeconds(300)));
		verify(mockHttpClient, times(1)).send(any(), any());

		// After cooldown expires, alert is delivered again
		dispatcher.dispatch(new NotificationEvent(NotificationEventType.AUTO_BLOCK, "WARN", "Block ASN 64512", "msg", null, "asn:64512", Map.of(), t0.plusSeconds(1900)));
		verify(mockHttpClient, times(2)).send(any(), any());
	}

	@Test
	void digestBatchesEventsAndHeartbeatRespectsInterval() throws Exception {
		NotificationTarget target = repository.createTarget(new NotificationTarget(
				null, "Digest Target", "https://hooks.slack.com/services/T00/B00/DIGEST",
				Format.SLACK, true, null, "ADMIN", Instant.now(), Instant.now()));
		repository.createRule(new NotificationRule(
				null, target.id(), "Hourly Digest & Heartbeat", true,
				Set.of(NotificationEventType.AUTO_DRY_RUN, NotificationEventType.HEARTBEAT),
				ServerFilterMode.INCLUDE, Set.of("edge-1"),
				DeliveryMode.DIGEST, 0, 60, 30, 3, 60,
				null, null, null, "ADMIN", Instant.now(), Instant.now()));

		Instant t0 = Instant.parse("2026-12-19T12:00:00Z");
		heartbeatRepository.upsert(new EndpointHeartbeat("edge-1", "http://edge-1.example.com/antidos-status", true, t0, t0, null, 45L, 2));
		heartbeatRepository.upsert(new EndpointHeartbeat("staging-1", "http://staging-1.example.com/antidos-status", false, t0, null, "down", 100L, 0));

		NotificationDispatcherService dispatcher = new NotificationDispatcherService(
				propsWithMode(CollectorMode.HEADLESS), repository, heartbeatRepository, objectMapper, mockHttpClient, ZoneOffset.UTC);

		dispatcher.dispatch(new NotificationEvent(NotificationEventType.AUTO_DRY_RUN, "INFO", "Dry-run 1", "msg", "edge-1", "asn:64512", Map.of(), t0));
		dispatcher.dispatch(new NotificationEvent(NotificationEventType.AUTO_DRY_RUN, "INFO", "Dry-run 2", "msg", "edge-1", "asn:64513", Map.of(), t0.plusSeconds(10)));
		verify(mockHttpClient, never()).send(any(), any());

		assertEquals(1, dispatcher.flushDueDigests(t0.plusSeconds(30)));
		verify(mockHttpClient, times(1)).send(any(), any());

		assertEquals(1, dispatcher.sendDueHeartbeats(t0.plusSeconds(30)));
		verify(mockHttpClient, times(2)).send(any(), any());

		// Second heartbeat within 30 minutes is skipped
		assertEquals(0, dispatcher.sendDueHeartbeats(t0.plusSeconds(600)));
		verify(mockHttpClient, times(2)).send(any(), any());
	}

	@Test
	void buildHttpClientSupportsProxyConfiguration() {
		CollectorProperties props = propsWithMode(CollectorMode.HEADLESS);
		props.getNotification().getProxy().setEnabled(true);
		props.getNotification().getProxy().setHost("proxy.internal.example");
		props.getNotification().getProxy().setPort(3128);
		props.getNotification().getProxy().setUsername("collector");
		props.getNotification().getProxy().setPassword("secret");
		props.getNotification().getProxy().setNonProxyHosts("localhost,127.0.0.1,*.local");

		HttpClient client = NotificationDispatcherService.buildHttpClient(props);
		assertTrue(client.proxy().isPresent());
		assertTrue(client.authenticator().isPresent());
	}

	@Test
	void quietHoursHandlesOvernightWindow() {
		NotificationRule rule = new NotificationRule(
				1L, 1L, "Nightly", true, Set.of(NotificationEventType.HEARTBEAT),
				ServerFilterMode.ALL, Set.of(), DeliveryMode.IMMEDIATE,
				0, 60, 60, 3, 60, "22:00", "07:00", null, "ADMIN", Instant.now(), Instant.now());

		assertTrue(rule.isInQuietHours(Instant.parse("2026-12-19T23:30:00Z"), ZoneOffset.UTC));
		assertTrue(rule.isInQuietHours(Instant.parse("2026-12-20T06:15:00Z"), ZoneOffset.UTC));
		assertFalse(rule.isInQuietHours(Instant.parse("2026-12-20T12:00:00Z"), ZoneOffset.UTC));
	}

	@Test
	void serverDownAndHeartbeatUseThreeLevelGroupLogic() throws Exception {
		CollectorProperties props = propsWithMode(CollectorMode.HEADLESS);
		org.henbru.antidos.collector.config.EndpointConfig web1 = new org.henbru.antidos.collector.config.EndpointConfig();
		web1.setName("web-01");
		web1.setGroup("public-web");
		web1.setEnabled(true);
		org.henbru.antidos.collector.config.EndpointConfig web2 = new org.henbru.antidos.collector.config.EndpointConfig();
		web2.setName("web-02");
		web2.setGroup("public-web");
		web2.setEnabled(true);
		org.henbru.antidos.collector.config.EndpointConfig api1 = new org.henbru.antidos.collector.config.EndpointConfig();
		api1.setName("api-01");
		api1.setGroup("api");
		api1.setEnabled(true);
		props.setEndpoints(List.of(web1, web2, api1));

		NotificationTarget target = repository.createTarget(new NotificationTarget(
				null, "Ops Slack", "https://hooks.slack.com/services/T00/B00/GRP",
				Format.SLACK, true, null, "ADMIN", Instant.now(), Instant.now()));
		repository.createRule(new NotificationRule(
				null, target.id(), "HA Group Alerts", true,
				Set.of(NotificationEventType.SERVER_DOWN, NotificationEventType.SERVER_RECOVERED, NotificationEventType.HEARTBEAT),
				ServerFilterMode.ALL, Set.of(),
				DeliveryMode.IMMEDIATE, 0, 60, 60, 1, 60,
				null, null, null, "ADMIN", Instant.now(), Instant.now()));

		Instant t0 = Instant.parse("2026-12-24T15:00:00Z");
		heartbeatRepository.upsert(new EndpointHeartbeat("web-01", "http://web-01.example/antidos-status", true, t0, t0, null, 20L, 1));
		heartbeatRepository.upsert(new EndpointHeartbeat("web-02", "http://web-02.example/antidos-status", false, t0, null, "refused", 50L, 0));
		heartbeatRepository.upsert(new EndpointHeartbeat("api-01", "http://api-01.example/antidos-status", true, t0, t0, null, 15L, 1));

		NotificationDispatcherService dispatcher = new NotificationDispatcherService(
				props, repository, heartbeatRepository, objectMapper, mockHttpClient, ZoneOffset.UTC);

		// Capture payloads sent to Slack
		org.mockito.ArgumentCaptor<HttpRequest> reqCaptor = org.mockito.ArgumentCaptor.forClass(HttpRequest.class);

		// 1) Heartbeat with 1 healthy group (api) and 1 degraded group (public-web: 1/2 UP)
		assertEquals(1, dispatcher.sendDueHeartbeats(t0));
		// 2) Single node down while peer is UP -> WARN (reduced redundancy)
		dispatcher.onServerPollResult("web-02", false, "refused", t0.plusSeconds(10));
		// 3) Peer also goes down -> CRITICAL outage (0/2 UP)
		heartbeatRepository.upsert(new EndpointHeartbeat("web-01", "http://web-01.example/antidos-status", false, t0.plusSeconds(15), null, "timeout", 50L, 0));
		dispatcher.onServerPollResult("web-01", false, "timeout", t0.plusSeconds(15));
		// 4) One node recovers while peer still down -> partial recovery
		dispatcher.onServerPollResult("web-01", true, null, t0.plusSeconds(30));

		verify(mockHttpClient, times(4)).send(reqCaptor.capture(), any());
		List<NotificationDeliveryLog> logs = repository.findRecentDeliveryLogs(10);
		assertTrue(logs.stream().anyMatch(l -> l.summary().contains("1/2 group(s) fully UP")));
		assertTrue(logs.stream().anyMatch(l -> l.summary().contains("reduced redundancy") && l.summary().contains("public-web: 1/2 UP")));
		assertTrue(logs.stream().anyMatch(l -> l.summary().contains("CRITICAL outage") && l.summary().contains("public-web: 0/2 UP")));
		assertTrue(logs.stream().anyMatch(l -> l.summary().contains("partial") && l.summary().contains("public-web: 1/2 UP")));
	}
}
