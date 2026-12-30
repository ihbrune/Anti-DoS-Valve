package org.henbru.antidos.collector.demo;

import jakarta.annotation.PostConstruct;
import java.util.ArrayList;
import java.util.List;
import org.henbru.antidos.collector.config.CollectorProperties;
import org.henbru.antidos.collector.config.EndpointConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.web.server.context.WebServerInitializedEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Service;

/**
 * Service orchestrating demo mode provisioning.
 * Automatically configures simulated endpoints pointing to internal mock valves
 * and updates URLs with the dynamic server port upon startup.
 */
@Service
@ConditionalOnProperty(name = "collector.demo-mode", havingValue = "true")
public class DemoModeService {

	private static final Logger log = LoggerFactory.getLogger(DemoModeService.class);

	private final CollectorProperties properties;

	public DemoModeService(CollectorProperties properties) {
		this.properties = properties;
	}

	@PostConstruct
	public void initDefaultDemoEndpoints() {
		registerDemoEndpoints(8090, false);
	}

	@EventListener(WebServerInitializedEvent.class)
	public void onWebServerInitialized(WebServerInitializedEvent event) {
		int port = event.getWebServer().getPort();
		if (port > 0) {
			registerDemoEndpoints(port, true);
		}
	}

	public synchronized void registerDemoEndpoints(int port, boolean printBanner) {
		// Clean out the default placeholder template if present
		properties.getEndpoints().removeIf(e -> "Monitored-Server".equals(e.getName()) && e.getUrl().contains(":8013"));

		boolean alreadyConfigured = properties.getEndpoints().stream()
				.anyMatch(e -> e.getName().startsWith("Demo-"));

		int instanceCount = Math.max(1, Math.min(26, properties.getDemoInstanceCount()));

		if (alreadyConfigured) {
			// Update port for all demo endpoints in case the port changed (e.g. random port in tests)
			for (EndpointConfig ep : properties.getEndpoints()) {
				if (ep.getName().startsWith("Demo-")) {
					ep.setUrl(ep.getUrl().replaceAll(":\\d+/", ":" + port + "/"));
				}
			}
		} else {
			List<EndpointConfig> demoEndpoints = createDemoEndpoints(port, instanceCount);
			properties.getEndpoints().addAll(demoEndpoints);
		}

		if (properties.getValveRules().isEmpty()) {
			// Scenario 1: Subnet Aggregation -> capture every subnet immediately from count 1
			properties.getValveRules().put("Subnet-Guard", new org.henbru.antidos.collector.config.ValveRuleConfig(true, 1, "1000"));
			// Scenario 2: Standard IP Rate Limiter -> filter background noise, capture from count 15
			properties.getValveRules().put("Primary-Rate-Limiter", new org.henbru.antidos.collector.config.ValveRuleConfig(true, 15, "1000"));
			// Scenario 3: Overlapping Valve -> disable active tracking to avoid double-counting IPs
			properties.getValveRules().put("IPv6-Rate-Limiter", new org.henbru.antidos.collector.config.ValveRuleConfig(false, 10, "0"));
			// Scenario 4: Zero-Tolerance Honeypot -> capture every probe immediately
			properties.getValveRules().put("HONEYPOT-PROBE-VALVE", new org.henbru.antidos.collector.config.ValveRuleConfig(true, 1, "500"));
			// Scenario 5: Server-Wide Global Surge Cap -> continuous slot totals in snapshots; record GLOBAL:ALL events only when hard cap triggers
			properties.getValveRules().put("Global-Surge-Cap", new org.henbru.antidos.collector.config.ValveRuleConfig(false, 100, "0"));
		}

		if (printBanner) {
			List<EndpointConfig> currentDemo = properties.getEndpoints().stream()
					.filter(e -> e.getName().startsWith("Demo-"))
					.toList();
			log.info("================================================================================");
			if (instanceCount > 1) {
				log.info(" Anti-DoS Collector: DEMO MODE ACTIVE (Fleet Scale: {} instances/type, {} total servers)",
						instanceCount, currentDemo.size());
			} else {
				log.info(" Anti-DoS Collector: DEMO MODE ACTIVE");
			}
			log.info(" Database:             Isolated SQLite (antidos-collector-demo.db)");
			log.info("                       [Production database remains completely untouched]");
			log.info(" Registered {} simulated AntiDoSValve endpoints on port {}:", currentDemo.size(), port);
			for (EndpointConfig ep : currentDemo) {
				log.info("   - {:<22} {}", ep.getName() + ":", ep.getUrl());
			}
			log.info(" Access the live web dashboard at: http://localhost:{}/", port);
			log.info("================================================================================");
		}
	}

	public static List<EndpointConfig> createDemoEndpoints(int port, int instanceCount) {
		int count = Math.max(1, Math.min(26, instanceCount));
		List<EndpointConfig> demoEndpoints = new ArrayList<>();
		if (count == 1) {
			demoEndpoints.add(withGroup(new EndpointConfig(
					"Demo-Edge-EU",
					"http://localhost:" + port + "/mock-valve/edge-eu/antidos-status",
					"demo-token",
					false,
					true,
					List.of("Primary-Rate-Limiter", "Subnet-Guard", "IPv6-Rate-Limiter", "HONEYPOT-PROBE-VALVE", "Global-Surge-Cap")
			), "edge-eu"));
			demoEndpoints.add(withGroup(new EndpointConfig(
					"Demo-API-Gateway",
					"http://localhost:" + port + "/mock-valve/api-gateway/antidos-status",
					"demo-token",
					false,
					true,
					List.of("API-DoS-Shield")
			), "api-gateway"));
			// Scenario 4: Endpoint-specific override on Staging node (captures active tracking from count 3)
			demoEndpoints.add(withGroup(new EndpointConfig(
					"Demo-Staging-Node",
					"http://localhost:" + port + "/mock-valve/staging-node/antidos-status",
					"demo-token",
					false,
					true,
					List.of(new org.henbru.antidos.collector.config.EndpointValveConfig("Staging-Limiter", true, 3, "500"))
			), "staging"));
		} else {
			for (int i = 0; i < count; i++) {
				char letter = (char) ('A' + i);
				char letterLower = Character.toLowerCase(letter);
				demoEndpoints.add(withGroup(new EndpointConfig(
						"Demo-Edge-EU " + letter,
						"http://localhost:" + port + "/mock-valve/edge-eu-" + letterLower + "/antidos-status",
						"demo-token",
						false,
						true,
						List.of("Primary-Rate-Limiter", "Subnet-Guard", "IPv6-Rate-Limiter", "HONEYPOT-PROBE-VALVE", "Global-Surge-Cap")
				), "edge-eu"));
				demoEndpoints.add(withGroup(new EndpointConfig(
						"Demo-API-Gateway " + letter,
						"http://localhost:" + port + "/mock-valve/api-gateway-" + letterLower + "/antidos-status",
						"demo-token",
						false,
						true,
						List.of("API-DoS-Shield")
				), "api-gateway"));
				demoEndpoints.add(withGroup(new EndpointConfig(
						"Demo-Staging-Node " + letter,
						"http://localhost:" + port + "/mock-valve/staging-node-" + letterLower + "/antidos-status",
						"demo-token",
						false,
						true,
						List.of(new org.henbru.antidos.collector.config.EndpointValveConfig("Staging-Limiter", true, 3, "500"))
				), "staging"));
			}
		}
		return demoEndpoints;
	}

	private static EndpointConfig withGroup(EndpointConfig config, String group) {
		config.setGroup(group);
		return config;
	}
}
