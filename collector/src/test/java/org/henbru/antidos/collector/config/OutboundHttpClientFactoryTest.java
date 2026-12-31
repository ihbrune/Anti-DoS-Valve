package org.henbru.antidos.collector.config;

import static org.junit.jupiter.api.Assertions.*;

import java.net.Proxy;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Set;

import org.junit.jupiter.api.Test;

class OutboundHttpClientFactoryTest {

	@Test
	void centralProxyTakesPrecedenceOverLegacyNotificationProxy() {
		CollectorProperties props = new CollectorProperties();
		props.getProxy().setEnabled(true);
		props.getProxy().setHost("central-proxy.internal.example");
		props.getProxy().setPort(3128);
		props.getProxy().setNonProxyHosts("localhost,127.0.0.1,*.internal.example");

		props.getNotification().getProxy().setEnabled(true);
		props.getNotification().getProxy().setHost("legacy-proxy.internal.example");
		props.getNotification().getProxy().setPort(8080);

		assertTrue(OutboundHttpClientFactory.isProxyActive(props));
		assertEquals("central-proxy.internal.example", props.getEffectiveProxy().getHost());
		assertEquals(3128, props.getEffectiveProxy().getPort());

		HttpClient client = OutboundHttpClientFactory.newBuilder(props, Duration.ofSeconds(5)).build();
		assertTrue(client.proxy().isPresent());
		var selector = client.proxy().get();
		assertEquals(Proxy.Type.HTTP, selector.select(URI.create("https://hooks.slack.com/services/T/B/X")).get(0).type());
		assertEquals(Proxy.NO_PROXY, selector.select(URI.create("https://api.internal.example/health")).get(0));
	}

	@Test
	void fallsBackToLegacyNotificationProxyWhenCentralProxyDisabled() {
		CollectorProperties props = new CollectorProperties();
		props.getProxy().setEnabled(false);

		props.getNotification().getProxy().setEnabled(true);
		props.getNotification().getProxy().setHost("legacy-proxy.internal.example");
		props.getNotification().getProxy().setPort(8888);
		props.getNotification().getProxy().setUsername("user");
		props.getNotification().getProxy().setPassword("pass");

		assertTrue(OutboundHttpClientFactory.isProxyActive(props));
		assertEquals("legacy-proxy.internal.example", props.getEffectiveProxy().getHost());
		HttpClient client = OutboundHttpClientFactory.newBuilder(props, Duration.ofSeconds(5)).build();
		assertTrue(client.proxy().isPresent());
		assertTrue(client.authenticator().isPresent());
	}

	@Test
	void matchesNonProxySupportsExactAndWildcardSuffixes() {
		Set<String> patterns = Set.of("localhost", "*.internal.example", ".corp.local");
		assertTrue(OutboundHttpClientFactory.matchesNonProxy("localhost", patterns));
		assertTrue(OutboundHttpClientFactory.matchesNonProxy("svc.internal.example", patterns));
		assertTrue(OutboundHttpClientFactory.matchesNonProxy("api.corp.local", patterns));
		assertFalse(OutboundHttpClientFactory.matchesNonProxy("hooks.slack.com", patterns));
	}

	@Test
	void readBoundedUtf8EnforcesMaximumByteLimit() throws Exception {
		byte[] okBytes = "hello-world".getBytes(java.nio.charset.StandardCharsets.UTF_8);
		assertEquals("hello-world",
				OutboundHttpClientFactory.readBoundedUtf8(new java.io.ByteArrayInputStream(okBytes), okBytes.length));

		byte[] oversized = "x".repeat(1025).getBytes(java.nio.charset.StandardCharsets.UTF_8);
		assertThrows(java.io.IOException.class, () ->
				OutboundHttpClientFactory.readBoundedUtf8(new java.io.ByteArrayInputStream(oversized), 1024));
	}
}
