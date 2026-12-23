package org.henbru.antidos.collector.config;

import java.io.IOException;
import java.net.Authenticator;
import java.net.InetSocketAddress;
import java.net.PasswordAuthentication;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import org.henbru.antidos.collector.notification.NotificationModels;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Shared factory for outbound internet {@link HttpClient} instances (webhooks, crawler IP feed
 * synchronization, and browser version reference APIs) honoring the central
 * {@code collector.proxy} configuration (with fallback to {@code collector.notification.proxy}).
 *
 * <p>Internal Tomcat polling ({@code ValveStatusClient}) intentionally does <em>not</em> use this
 * factory so internal LAN/VLAN traffic always connects directly.</p>
 */
public final class OutboundHttpClientFactory {

	private static final Logger log = LoggerFactory.getLogger(OutboundHttpClientFactory.class);

	private OutboundHttpClientFactory() {}

	public static boolean isProxyActive(CollectorProperties properties) {
		if (properties == null) {
			return false;
		}
		CollectorProperties.ProxyConfig proxy = properties.getEffectiveProxy();
		return proxy != null && proxy.isActive();
	}

	public static HttpClient.Builder newBuilder(CollectorProperties properties, Duration connectTimeout) {
		HttpClient.Builder builder = HttpClient.newBuilder()
				.connectTimeout(connectTimeout != null ? connectTimeout : Duration.ofSeconds(10));

		if (properties == null) {
			return builder;
		}
		CollectorProperties.ProxyConfig proxy = properties.getEffectiveProxy();
		if (proxy == null || !proxy.isActive()) {
			return builder;
		}

		String proxyHost = proxy.getHost().trim();
		int proxyPort = proxy.getPort();
		Set<String> nonProxy = NotificationModels.parseCsvStrings(proxy.getNonProxyHosts());
		InetSocketAddress proxyAddr = new InetSocketAddress(proxyHost, proxyPort);

		builder.proxy(new ProxySelector() {
			@Override
			public List<Proxy> select(URI uri) {
				String targetHost = uri != null ? uri.getHost() : null;
				if (targetHost != null && matchesNonProxy(targetHost, nonProxy)) {
					return List.of(Proxy.NO_PROXY);
				}
				return List.of(new Proxy(Proxy.Type.HTTP, proxyAddr));
			}

			@Override
			public void connectFailed(URI uri, SocketAddress sa, IOException ioe) {
				log.warn("Outbound HTTP proxy connection failed for {} via {}: {}", uri, sa, ioe.getMessage());
			}
		});

		if (proxy.getUsername() != null && !proxy.getUsername().isBlank()) {
			String user = proxy.getUsername().trim();
			char[] pass = proxy.getPassword() != null ? proxy.getPassword().toCharArray() : new char[0];
			builder.authenticator(new Authenticator() {
				@Override
				protected PasswordAuthentication getPasswordAuthentication() {
					if (getRequestorType() == RequestorType.PROXY) {
						return new PasswordAuthentication(user, pass);
					}
					return null;
				}
			});
		}

		log.info("Configured outbound HTTP proxy: {}:{} (nonProxyHosts={})", proxyHost, proxyPort, nonProxy);
		return builder;
	}

	static boolean matchesNonProxy(String host, Set<String> patterns) {
		if (patterns == null || patterns.isEmpty()) {
			return false;
		}
		String lower = host.toLowerCase(Locale.ROOT);
		for (String raw : patterns) {
			String p = raw.toLowerCase(Locale.ROOT);
			if (p.equals(lower)) {
				return true;
			}
			if (p.startsWith("*.") && lower.endsWith(p.substring(1))) {
				return true;
			}
			if (p.startsWith(".") && lower.endsWith(p)) {
				return true;
			}
		}
		return false;
	}
}
