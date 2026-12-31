package org.henbru.antidos;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.apache.catalina.LifecycleException;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.core.StandardEngine;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.Test;

import jakarta.servlet.http.Cookie;

/**
 * Unit test for the valve implementation
 */
class AntiDoSValveTest {

	@Test
	void testMonitorMode() {
		AntiDoSValve valve = new AntiDoSValve();

		assertTrue(valve.isMonitorModeValid());
		assertTrue(valve.isMonitorModeDefault());
		assertFalse(valve.isMonitorModeMarking());

		valve.setMonitorMode("xyz");
		assertFalse(valve.isMonitorModeValid());
		assertFalse(valve.isMonitorModeDefault());
		assertFalse(valve.isMonitorModeMarking());
		
		valve.setMonitorMode(AntiDoSValve.DEFAULT_MONITOR_MODE);
		assertTrue(valve.isMonitorModeValid());
		assertTrue(valve.isMonitorModeDefault());
		assertFalse(valve.isMonitorModeMarking());
		
		valve.setMonitorMode(AntiDoSValve.MARKING_MONITOR_MODE);
		assertTrue(valve.isMonitorModeValid());
		assertFalse(valve.isMonitorModeDefault());
		assertTrue(valve.isMonitorModeMarking());		
	}

	@Test
	void testAlwaysAllowedIPs() {
		AntiDoSValve valve = new AntiDoSValve();

		assertTrue(valve.isAlwaysAllowedIPsValid());

		valve.setAlwaysAllowedIPs("[a-z....");
		assertFalse(valve.isAlwaysAllowedIPsValid());

		valve.setAlwaysAllowedIPs(null);
		assertTrue(valve.isAlwaysAllowedIPsValid());

		assertFalse(valve.isIPAddressInAlwaysAllowed("127.0.0.1"));

		valve.setAlwaysAllowedIPs("127\\.\\d+\\.\\d+\\.\\d+");
		assertTrue(valve.isAlwaysAllowedIPsValid());

		assertTrue(valve.isIPAddressInAlwaysAllowed("127.0.0.1"));
		assertTrue(valve.isIPAddressInAlwaysAllowed("127.210.110.132"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("127..0.1"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("127.0.1"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("129.70.12.1"));

		valve.setAlwaysAllowedIPs("129\\.70\\.\\d+\\.\\d+");
		assertTrue(valve.isAlwaysAllowedIPsValid());

		assertFalse(valve.isIPAddressInAlwaysAllowed("127.0.0.1"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("127.210.110.132"));
		assertTrue(valve.isIPAddressInAlwaysAllowed("129.70.12.1"));
	}

	@Test
	void testAlwaysAllowPrivateIPsBinding() {
		AntiDoSValve valve = new AntiDoSValve();
		assertFalse(valve.isAlwaysAllowPrivateIPs(), "Default must be false");

		valve.setAlwaysAllowPrivateIPs(true);
		assertTrue(valve.isAlwaysAllowPrivateIPs());

		valve.setAlwaysAllowPrivateIPs("false");
		assertFalse(valve.isAlwaysAllowPrivateIPs());

		valve.setAlwaysAllowPrivateIPs("true");
		assertTrue(valve.isAlwaysAllowPrivateIPs());

		// When true, private IPs are in always-allowed
		assertTrue(valve.isIPAddressInAlwaysAllowed("10.68.1.1"));
		assertTrue(valve.isIPAddressInAlwaysAllowed("192.168.0.1"));
		assertTrue(valve.isIPAddressInAlwaysAllowed("172.16.5.10"));
		assertTrue(valve.isIPAddressInAlwaysAllowed("127.0.0.1"));
		assertTrue(valve.isIPAddressInAlwaysAllowed("169.254.10.20"));
		assertTrue(valve.isIPAddressInAlwaysAllowed("::1"));
		assertTrue(valve.isIPAddressInAlwaysAllowed("fd12:3456:789a:1::1"));
		assertTrue(valve.isIPAddressInAlwaysAllowed("fe80::1"));
		assertTrue(valve.isIPAddressInAlwaysAllowed("::ffff:10.68.1.1"));

		// Public IPv4 addresses must evaluate to false
		assertFalse(valve.isIPAddressInAlwaysAllowed("8.8.8.8"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("1.1.1.1"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("9.255.255.255"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("11.0.0.1"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("172.15.255.255"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("172.32.0.1"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("192.167.255.255"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("192.169.0.1"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("203.0.113.42"));

		// Public and IPv4-mapped public IPv6 addresses must evaluate to false
		assertFalse(valve.isIPAddressInAlwaysAllowed("2001:db8::1"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("2607:f8b0:4005:805::200e"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("::ffff:8.8.8.8"));

		// Invalid strings and null must evaluate to false
		assertFalse(valve.isIPAddressInAlwaysAllowed(null));
		assertFalse(valve.isIPAddressInAlwaysAllowed(""));
		assertFalse(valve.isIPAddressInAlwaysAllowed("   "));
		assertFalse(valve.isIPAddressInAlwaysAllowed("not-an-ip"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("10.0.0"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("10.0.0.0.0"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("256.0.0.1"));

		// Combined with alwaysAllowedIPs regex:
		valve.setAlwaysAllowedIPs("198\\.51\\.100\\.42");
		assertTrue(valve.isIPAddressInAlwaysAllowed("198.51.100.42")); // matches regex
		assertTrue(valve.isIPAddressInAlwaysAllowed("10.68.1.1"));     // matches private IP
		assertFalse(valve.isIPAddressInAlwaysAllowed("198.51.100.43"));// matches neither
		assertFalse(valve.isIPAddressInAlwaysAllowed("8.8.8.8"));      // matches neither

		// When set back to false, private IPs are not unconditionally allowed
		valve.setAlwaysAllowPrivateIPs(false);
		valve.setAlwaysAllowedIPs(null);
		assertFalse(valve.isIPAddressInAlwaysAllowed("10.68.1.1"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("192.168.0.1"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("172.16.5.10"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("127.0.0.1"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("169.254.10.20"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("::1"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("fd12:3456:789a:1::1"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("fe80::1"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("::ffff:10.68.1.1"));
		assertFalse(valve.isIPAddressInAlwaysAllowed("8.8.8.8"));
	}

	@Test
	void testIsPrivateOrLocalIPClassification() {
		// RFC 1918 Class A: 10.0.0.0/8
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("10.0.0.1"));
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("10.68.12.34"));
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("10.255.255.255"));

		// RFC 1918 Class B: 172.16.0.0/12
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("172.16.0.1"));
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("172.24.10.5"));
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("172.31.255.255"));
		// Boundaries
		assertFalse(AntiDoSValve.isPrivateOrLocalIP("172.15.255.255"));
		assertFalse(AntiDoSValve.isPrivateOrLocalIP("172.32.0.1"));

		// RFC 1918 Class C: 192.168.0.0/16
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("192.168.0.1"));
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("192.168.178.1"));
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("192.168.255.255"));
		// Boundaries
		assertFalse(AntiDoSValve.isPrivateOrLocalIP("192.167.255.255"));
		assertFalse(AntiDoSValve.isPrivateOrLocalIP("192.169.0.1"));

		// RFC 1122 Loopback IPv4: 127.0.0.0/8
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("127.0.0.1"));
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("127.1.2.3"));
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("127.255.255.255"));

		// RFC 3927 Link-Local IPv4: 169.254.0.0/16
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("169.254.1.1"));
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("169.254.254.254"));

		// Public IPv4
		assertFalse(AntiDoSValve.isPrivateOrLocalIP("8.8.8.8"));
		assertFalse(AntiDoSValve.isPrivateOrLocalIP("1.1.1.1"));
		assertFalse(AntiDoSValve.isPrivateOrLocalIP("9.255.255.255"));
		assertFalse(AntiDoSValve.isPrivateOrLocalIP("11.0.0.1"));
		assertFalse(AntiDoSValve.isPrivateOrLocalIP("203.0.113.195"));

		// IPv6 Loopback: ::1
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("::1"));
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("0:0:0:0:0:0:0:1"));

		// RFC 4193 ULA: fc00::/7 (fc00:: and fd00::)
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("fc00::1"));
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("fd12:3456:789a:1::1"));

		// RFC 4291 Link-Local IPv6: fe80::/10
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("fe80::1"));
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("fe80::200:5aee:feaa:20a2"));

		// Public IPv6
		assertFalse(AntiDoSValve.isPrivateOrLocalIP("2001:db8::1"));
		assertFalse(AntiDoSValve.isPrivateOrLocalIP("2607:f8b0:4005:805::200e"));

		// IPv4-mapped IPv6
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("::ffff:10.68.1.1"));
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("::ffff:192.168.1.1"));
		assertTrue(AntiDoSValve.isPrivateOrLocalIP("::ffff:127.0.0.1"));
		assertFalse(AntiDoSValve.isPrivateOrLocalIP("::ffff:8.8.8.8"));

		// Invalid / null
		assertFalse(AntiDoSValve.isPrivateOrLocalIP(null));
		assertFalse(AntiDoSValve.isPrivateOrLocalIP(""));
		assertFalse(AntiDoSValve.isPrivateOrLocalIP("   "));
		assertFalse(AntiDoSValve.isPrivateOrLocalIP("invalid-ip"));
		assertFalse(AntiDoSValve.isPrivateOrLocalIP("256.0.0.1"));
		assertFalse(AntiDoSValve.isPrivateOrLocalIP("10.0.0"));
		assertFalse(AntiDoSValve.isPrivateOrLocalIP("10.0.0.0.0"));
	}

	@Test
	void testAlwaysAllowPrivateIPsBypassesRateLimiting() {
		AntiDoSValve valve = new AntiDoSValve();
		valve.setMonitorName("TEST_ALWAYS_ALLOW_PRIVATE");
		valve.setMaxIPCacheSize(100);
		valve.setRelevantPaths("/api/.*");
		valve.setAllowedRequestsPerSlot(1);
		valve.setSlotLength(60);
		valve.setNumberOfSlots(5);
		valve.setAlwaysAllowPrivateIPs(true);
		assertNull(valve.reloadMonitor());

		// Private IP (e.g. 10.68.1.5) should NEVER be blocked, even after exceeding threshold
		for (int i = 0; i < 10; i++) {
			assertTrue(valve.isRequestAllowed("10.68.1.5", "/api/test"),
					"Request " + i + " from 10.68.1.5 should be allowed by alwaysAllowPrivateIPs");
		}

		// Loopback (127.0.0.1) should also never be blocked
		for (int i = 0; i < 10; i++) {
			assertTrue(valve.isRequestAllowed("127.0.0.1", "/api/test"),
					"Request " + i + " from 127.0.0.1 should be allowed by alwaysAllowPrivateIPs");
		}

		// Public IP (203.0.113.10) is subject to rate limiting:
		// 1st request allowed (allowedRequestsPerSlot = 1)
		assertTrue(valve.isRequestAllowed("203.0.113.10", "/api/test"));
		// 2nd request exceeded limit and must be blocked
		assertFalse(valve.isRequestAllowed("203.0.113.10", "/api/test"));
	}

	@Test
	void testAlwaysForbiddenOverridesAlwaysAllowPrivateIPs() {
		AntiDoSValve valve = new AntiDoSValve();
		valve.setMonitorName("TEST_ALWAYS_FORBIDDEN_OVERRIDE");
		valve.setMaxIPCacheSize(100);
		valve.setRelevantPaths("/api/.*");
		valve.setAllowedRequestsPerSlot(10);
		valve.setSlotLength(60);
		valve.setNumberOfSlots(5);
		valve.setAlwaysAllowPrivateIPs(true);
		valve.setAlwaysForbiddenIPs("10\\.68\\.99\\.1");
		assertNull(valve.reloadMonitor());

		// Unblacklisted private IP is allowed
		assertTrue(valve.isRequestAllowed("10.68.1.5", "/api/test"));

		// Blacklisted private IP is blocked despite alwaysAllowPrivateIPs=true
		assertFalse(valve.isRequestAllowed("10.68.99.1", "/api/test"));
	}

	@Test
	void testStatusDashboardRendersAlwaysAllowPrivateIPs() {
		AntiDoSValve valve = new AntiDoSValve();
		valve.setMonitorName("TEST_STATUS_PRIVATE");
		valve.setMaxIPCacheSize(100);
		valve.setNumberOfSlots(5);
		valve.setSlotLength(60);
		valve.setAllowedRequestsPerSlot(10);
		valve.setStatusUri("/antidos-status");
		valve.setStatusPassword("mySecretStatusToken123");
		valve.setAlwaysAllowPrivateIPs(true);
		assertNull(valve.reloadMonitor());

		AntiDoSStatusRenderer renderer = valve.getStatusRenderer();
		String html = renderer.buildStatusHtml(null, "mySecretStatusToken123");
		assertTrue(html.contains("Allow Private IPs"), "HTML dashboard should display Allow Private IPs row");
		assertTrue(html.contains("ENABLED"), "HTML dashboard should indicate ENABLED");

		String jsonSummary = renderer.buildStatusJson(null);
		assertTrue(jsonSummary.contains("\"alwaysAllowPrivateIPs\": true"), "JSON summary should include alwaysAllowPrivateIPs");

		String jsonDetail = renderer.buildStatusJsonDetails(null);
		assertTrue(jsonDetail.contains("\"alwaysAllowPrivateIPs\": true"), "JSON detail should include alwaysAllowPrivateIPs");
	}

	@Test
	void testAlwaysForbiddenIPs() {
		AntiDoSValve valve = new AntiDoSValve();

		assertTrue(valve.isAlwaysForbiddenIPsValid());

		valve.setAlwaysForbiddenIPs("[a-z....");
		assertFalse(valve.isAlwaysForbiddenIPsValid());

		valve.setAlwaysForbiddenIPs(null);
		assertTrue(valve.isAlwaysForbiddenIPsValid());

		assertFalse(valve.isIPAddressInAlwaysForbidden("127.0.0.1"));

		valve.setAlwaysForbiddenIPs("127\\.\\d+\\.\\d+\\.\\d+");
		assertTrue(valve.isAlwaysForbiddenIPsValid());

		assertTrue(valve.isIPAddressInAlwaysForbidden("127.0.0.1"));
		assertTrue(valve.isIPAddressInAlwaysForbidden("127.210.110.132"));
		assertFalse(valve.isIPAddressInAlwaysForbidden("127..0.1"));
		assertFalse(valve.isIPAddressInAlwaysForbidden("127.0.1"));
		assertFalse(valve.isIPAddressInAlwaysForbidden("129.70.12.1"));

		valve.setAlwaysForbiddenIPs("129\\.70\\.\\d+\\.\\d+");
		assertTrue(valve.isAlwaysForbiddenIPsValid());

		assertFalse(valve.isIPAddressInAlwaysForbidden("127.0.0.1"));
		assertFalse(valve.isIPAddressInAlwaysForbidden("127.210.110.132"));
		assertTrue(valve.isIPAddressInAlwaysForbidden("129.70.12.1"));
	}

	@Test
	void testAlwaysAllowedIPsArePrefered() {
		AntiDoSValve valve = new AntiDoSValve();

		assertTrue(valve.isRequestAllowed("127.0.0.1", "/xyz"));

		valve.setAlwaysForbiddenIPs("127\\.\\d+\\.\\d+\\.\\d+");
		assertTrue(valve.isIPAddressInAlwaysForbidden("127.0.0.1"));

		assertFalse(valve.isRequestAllowed("127.0.0.1", "/xyz"));

		valve.setAlwaysAllowedIPs("127\\.\\d+\\.\\d+\\.\\d+");
		assertTrue(valve.isIPAddressInAlwaysAllowed("127.0.0.1"));

		assertFalse(valve.isRequestAllowed("127.0.0.1", "/xyz"));
		assertEquals(2, valve.getAlwaysForbiddenBlockedRequests());
	}

	@Test
	void testRelevantPaths() {
		AntiDoSValve valve = new AntiDoSValve();

		assertTrue(valve.isRelevantPathsValid());

		valve.setRelevantPaths("[a-z....");
		assertFalse(valve.isRelevantPathsValid());

		valve.setRelevantPaths(null);
		assertTrue(valve.isRelevantPathsValid());

		assertFalse(valve.isRequestURIInRelevantPaths("/path1/p.html"));

		valve.setRelevantPaths("/path1");
		assertTrue(valve.isRelevantPathsValid());

		assertTrue(valve.isRequestURIInRelevantPaths("/path1"));
		assertFalse(valve.isRequestURIInRelevantPaths("/path1/p.html"));
		assertFalse(valve.isRequestURIInRelevantPaths("/sub/path1/p.html"));

		valve.setRelevantPaths("/path1.*");
		assertTrue(valve.isRelevantPathsValid());

		assertTrue(valve.isRequestURIInRelevantPaths("/path1"));
		assertTrue(valve.isRequestURIInRelevantPaths("/path1/p.html"));
		assertFalse(valve.isRequestURIInRelevantPaths("/sub/path1/p.html"));

		valve.setRelevantPaths("/path1.*|/sub/.*");
		assertTrue(valve.isRelevantPathsValid());

		assertTrue(valve.isRequestURIInRelevantPaths("/path1"));
		assertTrue(valve.isRequestURIInRelevantPaths("/path1/p.html"));
		assertTrue(valve.isRequestURIInRelevantPaths("/sub/path1/p.html"));

	}

	@Test
	void testNonRelevantPaths() {
		AntiDoSValve valve = new AntiDoSValve();

		assertTrue(valve.isNonRelevantPathsValid());

		valve.setNonRelevantPaths("[a-z....");
		assertFalse(valve.isNonRelevantPathsValid());

		valve.setNonRelevantPaths(null);
		assertTrue(valve.isNonRelevantPathsValid());

		assertFalse(valve.isRequestURIInNonRelevantPaths("/path1/p.html"));

		valve.setNonRelevantPaths("/path1");
		assertTrue(valve.isNonRelevantPathsValid());

		assertTrue(valve.isRequestURIInNonRelevantPaths("/path1"));
		assertFalse(valve.isRequestURIInNonRelevantPaths("/path1/p.html"));
		assertFalse(valve.isRequestURIInNonRelevantPaths("/sub/path1/p.html"));

		valve.setNonRelevantPaths("/path1.*");
		assertTrue(valve.isNonRelevantPathsValid());

		assertTrue(valve.isRequestURIInNonRelevantPaths("/path1"));
		assertTrue(valve.isRequestURIInNonRelevantPaths("/path1/p.html"));
		assertFalse(valve.isRequestURIInNonRelevantPaths("/sub/path1/p.html"));

		valve.setNonRelevantPaths("/path1.*|/sub/.*");
		assertTrue(valve.isNonRelevantPathsValid());

		assertTrue(valve.isRequestURIInNonRelevantPaths("/path1"));
		assertTrue(valve.isRequestURIInNonRelevantPaths("/path1/p.html"));
		assertTrue(valve.isRequestURIInNonRelevantPaths("/sub/path1/p.html"));

	}

	@Test
	void testRelevantAndNonRelevantPaths() {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "REL NON REL TEST");
		valve.setAllowedRequestsPerSlot(3);
		valve.reloadMonitor();

		valve.setRelevantPaths("/path1.*");
		assertTrue(valve.isRequestURIInRelevantPaths("/path1"));
		assertTrue(valve.isRequestURIInRelevantPaths("/path1/m"));
		assertTrue(valve.isRequestURIInRelevantPaths("/path1/n"));
		assertTrue(valve.isRequestURIInRelevantPaths("/path1/o"));

		assertTrue(valve.isRequestAllowed("127.0.0.1", "/path1"));
		assertTrue(valve.isRequestAllowed("127.0.0.1", "/path1"));
		assertTrue(valve.isRequestAllowed("127.0.0.1", "/path1"));
		assertFalse(valve.isRequestAllowed("127.0.0.1", "/path1"));
		assertFalse(valve.isRequestAllowed("127.0.0.1", "/path1/m"));
		assertFalse(valve.isRequestAllowed("127.0.0.1", "/path1/n"));
		assertFalse(valve.isRequestAllowed("127.0.0.1", "/path1/o"));

		valve.setNonRelevantPaths("/path1/n");
		assertFalse(valve.isRequestURIInNonRelevantPaths("/path1"));
		assertFalse(valve.isRequestURIInNonRelevantPaths("/path1/m"));
		assertTrue(valve.isRequestURIInNonRelevantPaths("/path1/n"));
		assertFalse(valve.isRequestURIInNonRelevantPaths("/path1/o"));

		assertFalse(valve.isRequestAllowed("127.0.0.1", "/path1"));
		assertFalse(valve.isRequestAllowed("127.0.0.1", "/path1/m"));
		assertTrue(valve.isRequestAllowed("127.0.0.1", "/path1/n"));
		assertFalse(valve.isRequestAllowed("127.0.0.1", "/path1/o"));

	}

	@Test
	void testIPAddressStatus() throws LifecycleException {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "IP STATUS TEST");
		valve.reloadMonitor();

		String ipUnbekannt = "-";
		assertEquals(ipUnbekannt, valve.getIPAddressStatus("127.0.0.1"));

		valve.setRelevantPaths("/xyz");
		valve.isRequestAllowed("127.0.0.1", "/xyz");

		String ipStatus = valve.getIPAddressStatus("127.0.0.1");
		assertNotNull(ipStatus);
		assertFalse(ipUnbekannt.equals(ipStatus));
	}

	@Test
	void testBlocking() throws LifecycleException {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "BLOCK TEST");
		valve.setAllowedRequestsPerSlot(3);
		valve.reloadMonitor();

		valve.setRelevantPaths("/xyz");

		assertTrue(valve.isRequestAllowed("127.0.0.1", "/xyz"));
		assertTrue(valve.isRequestAllowed("127.0.0.1", "/xyz"));
		assertTrue(valve.isRequestAllowed("127.0.0.1", "/xyz"));
		assertFalse(valve.isRequestAllowed("127.0.0.1", "/xyz"));

		assertTrue(valve.isRequestAllowed("127.0.0.2", "/xyz"));
		assertTrue(valve.isRequestAllowed("127.0.0.2", "/xyz"));
		assertTrue(valve.isRequestAllowed("127.0.0.2", "/xyz"));
		assertFalse(valve.isRequestAllowed("127.0.0.2", "/xyz"));
	}

	@Test
	void testReloadAntiDoSMonitor() throws LifecycleException {
		AntiDoSValve valve = new AntiDoSValve();
		assertNotNull(valve.reloadMonitor());

		setValidAntiDoSMonitorconfiguration(valve, "RELOAD TEST");
		assertNull(valve.reloadMonitor());
	}

	@Test
	void testMultiAntiDoSMonitors() throws LifecycleException {
		AntiDoSValve valve1 = new AntiDoSValve();
		assertNotNull(valve1.reloadMonitor());

		AntiDoSValve valve2 = new AntiDoSValve();
		assertNotNull(valve2.reloadMonitor());

		setValidAntiDoSMonitorconfiguration(valve1, "MULTI TEST - Instanz1");
		assertNull(valve1.reloadMonitor());
		assertNotNull(valve2.reloadMonitor());
	}

	@Test
	void testBlockingMulti() throws LifecycleException {
		AntiDoSValve valve1 = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve1, "BLOCK TEST1");
		valve1.setAllowedRequestsPerSlot(3);
		valve1.reloadMonitor();
		valve1.setRelevantPaths("/xyz");

		AntiDoSValve valve2 = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve2, "BLOCK TEST2");
		valve2.setAllowedRequestsPerSlot(4);
		valve2.reloadMonitor();
		valve2.setRelevantPaths("/xyz");

		assertTrue(valve1.isRequestAllowed("127.0.0.1", "/xyz"));
		assertTrue(valve1.isRequestAllowed("127.0.0.1", "/xyz"));
		assertTrue(valve1.isRequestAllowed("127.0.0.1", "/xyz"));
		assertFalse(valve1.isRequestAllowed("127.0.0.1", "/xyz"));

		assertTrue(valve2.isRequestAllowed("127.0.0.1", "/xyz"));
		assertTrue(valve2.isRequestAllowed("127.0.0.1", "/xyz"));
		assertTrue(valve2.isRequestAllowed("127.0.0.1", "/xyz"));
		assertTrue(valve2.isRequestAllowed("127.0.0.1", "/xyz"));
		assertFalse(valve2.isRequestAllowed("127.0.0.1", "/xyz"));

		valve2.reloadMonitor();
		valve2.setRelevantPaths("/xyz2");

		assertTrue(valve1.isRequestAllowed("127.0.0.1", "/xyz2"));
		assertTrue(valve1.isRequestAllowed("127.0.0.1", "/xyz2"));
		assertTrue(valve1.isRequestAllowed("127.0.0.1", "/xyz2"));
		assertTrue(valve1.isRequestAllowed("127.0.0.1", "/xyz2"));

		assertTrue(valve2.isRequestAllowed("127.0.0.1", "/xyz2"));
		assertTrue(valve2.isRequestAllowed("127.0.0.1", "/xyz2"));
		assertTrue(valve2.isRequestAllowed("127.0.0.1", "/xyz2"));
		assertTrue(valve2.isRequestAllowed("127.0.0.1", "/xyz2"));
		assertFalse(valve2.isRequestAllowed("127.0.0.1", "/xyz2"));

	}

	@Test
	void testHttpStatusCode() {
		AntiDoSValve valve = new AntiDoSValve();

		// Default should be 429 (Too Many Requests)
		assertEquals(429, valve.getHttpStatusCode());
		assertEquals(AntiDoSValve.DEFAULT_HTTP_STATUS_CODE, valve.getHttpStatusCode());
		assertTrue(valve.isHttpStatusCodeValid());

		// Legacy behavior: 403 (Forbidden)
		valve.setHttpStatusCode(AntiDoSValve.LEGACY_HTTP_STATUS_CODE);
		assertEquals(403, valve.getHttpStatusCode());
		assertTrue(valve.isHttpStatusCodeValid());

		// Custom status code
		valve.setHttpStatusCode(503);
		assertEquals(503, valve.getHttpStatusCode());
		assertTrue(valve.isHttpStatusCodeValid());

		// Invalid status codes
		valve.setHttpStatusCode(99);
		assertFalse(valve.isHttpStatusCodeValid());

		valve.setHttpStatusCode(600);
		assertFalse(valve.isHttpStatusCodeValid());

		valve.setHttpStatusCode(-1);
		assertFalse(valve.isHttpStatusCodeValid());

		// String setter
		valve.setHttpStatusCode("403");
		assertEquals(403, valve.getHttpStatusCode());
		valve.setHttpStatusCode("");
		assertEquals(AntiDoSValve.DEFAULT_HTTP_STATUS_CODE, valve.getHttpStatusCode());
		valve.setHttpStatusCode("   ");
		assertEquals(AntiDoSValve.DEFAULT_HTTP_STATUS_CODE, valve.getHttpStatusCode());
		valve.setHttpStatusCode((String) null);
		assertEquals(AntiDoSValve.DEFAULT_HTTP_STATUS_CODE, valve.getHttpStatusCode());
	}

	@Test
	void testHttpStatusCodeLifecycleValidation() {
		AntiDoSValve valve = new AntiDoSValve();
		valve.setContainer(new StandardEngine());
		setValidAntiDoSMonitorconfiguration(valve, "STATUS_CODE_VALIDATION_TEST");
		valve.setHttpStatusCode(999);
		assertFalse(valve.isHttpStatusCodeValid());

		LifecycleException thrown = assertThrows(LifecycleException.class, () -> valve.start());
		assertTrue(thrown.getMessage().contains("httpStatusCode is invalid"));
	}

	@Test
	void testMaxBlockedIPCacheSizeConfiguration() {
		AntiDoSValve valve = new AntiDoSValve();
		assertEquals(-1, valve.getMaxBlockedIPCacheSize());

		valve.setMaxBlockedIPCacheSize(500);
		assertEquals(500, valve.getMaxBlockedIPCacheSize());

		setValidAntiDoSMonitorconfiguration(valve, "BLOCKED_CACHE_CONFIG_TEST");
		assertNull(valve.reloadMonitor());
		String status = valve.getMonitorStatus();
		assertNotNull(status);
		assertTrue(status.contains("maxBlockedCountersPerSlot: 500"));

		// When not set (or -1), defaults to maxIPCacheSize (100)
		valve.setMaxBlockedIPCacheSize(-1);
		assertNull(valve.reloadMonitor());
		status = valve.getMonitorStatus();
		assertNotNull(status);
		assertTrue(status.contains("maxBlockedCountersPerSlot: 100"));

		// String setter with valid number, empty string, spaces, and null
		valve.setMaxBlockedIPCacheSize("750");
		assertEquals(750, valve.getMaxBlockedIPCacheSize());

		valve.setMaxBlockedIPCacheSize("");
		assertEquals(-1, valve.getMaxBlockedIPCacheSize());

		valve.setMaxBlockedIPCacheSize("   ");
		assertEquals(-1, valve.getMaxBlockedIPCacheSize());

		valve.setMaxBlockedIPCacheSize((String) null);
		assertEquals(-1, valve.getMaxBlockedIPCacheSize());
	}

	@Test
	void testIpv4SubnetMaskConfiguration() {
		AntiDoSValve valve = new AntiDoSValve();
		assertEquals(32, valve.getIpv4SubnetMask());
		assertTrue(valve.isIpv4SubnetMaskValid());

		valve.setIpv4SubnetMask(24);
		assertEquals(24, valve.getIpv4SubnetMask());
		assertTrue(valve.isIpv4SubnetMaskValid());

		valve.setIpv4SubnetMask("/16");
		assertEquals(16, valve.getIpv4SubnetMask());

		valve.setIpv4SubnetMask("255.255.255.0");
		assertEquals(24, valve.getIpv4SubnetMask());

		valve.setIpv4SubnetMask("32");
		assertEquals(32, valve.getIpv4SubnetMask());

		valve.setIpv4SubnetMask("-1");
		assertEquals(32, valve.getIpv4SubnetMask());

		valve.setIpv4SubnetMask(0);
		assertFalse(valve.isIpv4SubnetMaskValid());

		valve.setIpv4SubnetMask(33);
		assertFalse(valve.isIpv4SubnetMaskValid());

		IllegalArgumentException exInvalid = assertThrows(IllegalArgumentException.class,
				() -> valve.setIpv4SubnetMask("invalid"));
		assertTrue(exInvalid.getMessage().contains("Invalid subnet mask"));

		IllegalArgumentException exNonContig = assertThrows(IllegalArgumentException.class,
				() -> valve.setIpv4SubnetMask("255.255.0.255"));
		assertTrue(exNonContig.getMessage().contains("non-contiguous"));
	}

	@Test
	void testIpv6SubnetMaskConfiguration() {
		AntiDoSValve valve = new AntiDoSValve();
		assertEquals(128, valve.getIpv6SubnetMask());
		assertTrue(valve.isIpv6SubnetMaskValid());

		valve.setIpv6SubnetMask(64);
		assertEquals(64, valve.getIpv6SubnetMask());
		assertTrue(valve.isIpv6SubnetMaskValid());

		valve.setIpv6SubnetMask("/48");
		assertEquals(48, valve.getIpv6SubnetMask());

		valve.setIpv6SubnetMask(0);
		assertFalse(valve.isIpv6SubnetMaskValid());

		valve.setIpv6SubnetMask(129);
		assertFalse(valve.isIpv6SubnetMaskValid());

		IllegalArgumentException exInvalid6 = assertThrows(IllegalArgumentException.class,
				() -> valve.setIpv6SubnetMask("invalid"));
		assertTrue(exInvalid6.getMessage().contains("Invalid subnet mask"));
	}

	@Test
	void testSubnetMaskLifecycleValidation() {
		AntiDoSValve valve = new AntiDoSValve();
		valve.setContainer(new StandardEngine());
		setValidAntiDoSMonitorconfiguration(valve, "SUBNET_LIFECYCLE_TEST");

		valve.setIpv4SubnetMask(35);
		LifecycleException thrown4 = assertThrows(LifecycleException.class, () -> valve.start());
		assertTrue(thrown4.getMessage().contains("ipv4SubnetMask is invalid"));

		valve.setIpv4SubnetMask(24);
		valve.setIpv6SubnetMask(200);
		LifecycleException thrown6 = assertThrows(LifecycleException.class, () -> valve.start());
		assertTrue(thrown6.getMessage().contains("ipv6SubnetMask is invalid"));
	}

	@Test
	void testIpv4SubnetAggregationBlocking() {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "IPV4_SUBNET_TEST");
		valve.setAllowedRequestsPerSlot(2);
		valve.setIpv4SubnetMask(24);
		valve.setRelevantPaths(".*");
		assertNull(valve.reloadMonitor());

		assertEquals("192.168.1.0/24", valve.resolveCounterName("192.168.1.10"));
		assertEquals("192.168.1.0/24", valve.resolveCounterName("192.168.1.250"));

		// 1st request from 192.168.1.10 -> allowed (counter: 1)
		assertTrue(valve.isRequestAllowed("192.168.1.10", "/api"));
		assertFalse(valve.isIPAddressBlocked("192.168.1.10")); // 2nd request from subnet -> allowed (counter: 2)

		// 3rd request from another IP in same /24 -> blocked! (exceeds allowedRequestsPerSlot=2)
		assertFalse(valve.isRequestAllowed("192.168.1.50", "/api"));
		assertTrue(valve.isIPAddressBlocked("192.168.1.99"));

		// Another subnet (192.168.2.x) should not be blocked
		assertTrue(valve.isRequestAllowed("192.168.2.10", "/api"));
	}

	@Test
	void testIpv6SubnetAggregationBlocking() {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "IPV6_SUBNET_TEST");
		valve.setAllowedRequestsPerSlot(2);
		valve.setIpv6SubnetMask(64);
		valve.setRelevantPaths(".*");
		assertNull(valve.reloadMonitor());

		// IPs in same /64
		String ip1 = "2001:db8:abcd:0012:0000:0000:0000:0001";
		String ip2 = "2001:db8:abcd:12::2";
		assertEquals(valve.resolveCounterName(ip1), valve.resolveCounterName(ip2));

		assertTrue(valve.isRequestAllowed(ip1, "/api")); // count 1
		assertFalse(valve.isIPAddressBlocked(ip2)); // count 2
		// 3rd request in same /64 -> blocked!
		assertFalse(valve.isRequestAllowed("2001:db8:abcd:12::99", "/api"));

		// Different /64 -> allowed
		assertTrue(valve.isRequestAllowed("2001:db8:abcd:13::1", "/api"));
	}

	@Test
	void testCollectorIntegrationConfigurationAndLifecycleValidation() throws Exception {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "COLLECTOR_INTEG_TEST");

		// Default is auto
		assertEquals("auto", valve.getCollectorIntegration());
		assertTrue(valve.isCollectorIntegrationValid());
		assertFalse(valve.isCollectorLeaseActive());
		assertFalse(valve.isExtendedMetricsActive());

		// Force true
		valve.setCollectorIntegration("true");
		assertTrue(valve.isCollectorIntegrationValid());
		assertTrue(valve.isExtendedMetricsActive());

		// Force false
		valve.setCollectorIntegration("false");
		assertTrue(valve.isCollectorIntegrationValid());
		assertFalse(valve.isExtendedMetricsActive());

		// Touch lease in auto mode
		valve.setCollectorIntegration("auto");
		assertFalse(valve.isExtendedMetricsActive());
		valve.touchCollectorLease();
		assertTrue(valve.isCollectorLeaseActive());
		assertTrue(valve.isExtendedMetricsActive());

		// Verify HTML status request does NOT touch lease, but JSON status request DOES
		AntiDoSValve statusValve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(statusValve, "LEASE_TRIGGER_TEST");
		statusValve.setStatusUri("/antidos-status");
		statusValve.setStatusPassword("statusSecret");
		statusValve.setCollectorIntegration("auto");
		statusValve.start();

		assertFalse(statusValve.isCollectorLeaseActive());

		// 1. HTML status request -> lease remains inactive
		TestRequest htmlReq = new TestRequest("/antidos-status", "127.0.0.1");
		htmlReq.setParameter("token", "statusSecret");
		TestResponse htmlResp = new TestResponse();
		statusValve.invoke(htmlReq, htmlResp);
		assertFalse(statusValve.isCollectorLeaseActive());

		// 2. JSON status request -> lease is activated!
		TestRequest jsonReq = new TestRequest("/antidos-status", "127.0.0.1");
		jsonReq.setParameter("token", "statusSecret");
		jsonReq.setParameter("format", "json");
		TestResponse jsonResp = new TestResponse();
		statusValve.invoke(jsonReq, jsonResp);
		assertTrue(statusValve.isCollectorLeaseActive());

		statusValve.stop();

		// Invalid configuration
		valve.setCollectorIntegration("invalid");
		assertFalse(valve.isCollectorIntegrationValid());
		LifecycleException ex = org.junit.jupiter.api.Assertions.assertThrows(
				LifecycleException.class, valve::initInternal);
		assertTrue(ex.getMessage().contains("collectorIntegration is invalid"));
	}

	@Test
	void testMultiValveCollectorLeaseTouch() throws Exception {
		AntiDoSValve.clearActiveValves();
		org.apache.catalina.core.StandardEngine engine = new org.apache.catalina.core.StandardEngine();

		AntiDoSValve valve1 = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve1, "VALVE_1");
		valve1.setContainer(engine);
		valve1.setStatusUri("/antidos-status");
		valve1.setStatusPassword("secret");
		valve1.setCollectorIntegration("auto");
		valve1.start();

		AntiDoSValve valve2 = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve2, "VALVE_2");
		valve2.setContainer(engine);
		valve2.setStatusPassword("secret");
		valve2.setCollectorIntegration("auto");
		valve2.start();

		assertFalse(valve1.isCollectorLeaseActive());
		assertFalse(valve2.isCollectorLeaseActive());

		// 1. JSON scrape on valve1 without filter -> touches BOTH valves
		TestRequest jsonReq = new TestRequest("/antidos-status", "127.0.0.1");
		jsonReq.setParameter("token", "secret");
		jsonReq.setParameter("format", "json");
		TestResponse jsonResp = new TestResponse();
		valve1.invoke(jsonReq, jsonResp);

		assertTrue(valve1.isCollectorLeaseActive());
		assertTrue(valve2.isCollectorLeaseActive());

		valve1.stop();
		valve2.stop();
		AntiDoSValve.clearActiveValves();
	}

	@Test
	void testSubnetCardinalityTrackingWithCollectorIntegration() {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "SUBNET_CARDINALITY_TEST");
		valve.setAllowedRequestsPerSlot(50);
		valve.setIpv4SubnetMask(24);
		valve.setCollectorIntegration("true"); // force extended metrics
		valve.setRelevantPaths(".*");
		assertNull(valve.reloadMonitor());

		// 3 requests from 3 distinct IPs in 10.0.1.0/24
		valve.isIPAddressBlocked("10.0.1.10");
		valve.isIPAddressBlocked("10.0.1.20");
		valve.isIPAddressBlocked("10.0.1.30");

		// Check internal counter
		AntiDoSMonitor monitor = valve.provideMonitor();
		assertNotNull(monitor);
		AntiDoSCounter counter = monitor.provideCurrentCounter("10.0.1.0/24");
		assertNotNull(counter);
		assertEquals(3, counter.getCount());
		assertEquals(3, counter.getDistinctClients());

		// Another request from 10.0.1.10 (already seen) -> count 4, distinct remains 3
		valve.isIPAddressBlocked("10.0.1.10");
		assertEquals(4, counter.getCount());
		assertEquals(3, counter.getDistinctClients());
	}

	@Test
	void testSubnetUserAgentDiversityTracking() {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "SUBNET_UA_DIVERSITY_TEST");
		valve.setAllowedRequestsPerSlot(50);
		valve.setIpv4SubnetMask(24);
		valve.setCollectorIntegration("true"); // force extended metrics
		valve.setRelevantPaths(".*");
		assertNull(valve.reloadMonitor());

		// 3 requests with 2 distinct User-Agents
		valve.isIPAddressBlocked("10.0.2.10", false, false, "Mozilla/5.0 (Windows NT 10.0)");
		valve.isIPAddressBlocked("10.0.2.20", false, false, "Mozilla/5.0 (Windows NT 10.0)");
		valve.isIPAddressBlocked("10.0.2.30", false, false, "curl/8.4.0");

		AntiDoSMonitor monitor = valve.provideMonitor();
		assertNotNull(monitor);
		AntiDoSCounter counter = monitor.provideCurrentCounter("10.0.2.0/24");
		assertNotNull(counter);
		assertEquals(3, counter.getCount());
		assertEquals(3, counter.getDistinctClients());
		assertTrue(counter.hasUserAgentTracker());
		assertEquals(2, counter.getDistinctUserAgents());
	}

	@Test
	void testWhitelistPrecedenceWithSubnetAggregation() {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "WHITELIST_SUBNET_TEST");
		valve.setAllowedRequestsPerSlot(1);
		valve.setIpv4SubnetMask(24);
		valve.setAlwaysAllowedIPs("192\\.168\\.1\\.99");
		valve.setRelevantPaths(".*");
		assertNull(valve.reloadMonitor());

		// Trigger block on 192.168.1.0/24 subnet
		valve.isIPAddressBlocked("192.168.1.1");
		valve.isIPAddressBlocked("192.168.1.2"); // blocked now

		// Normal IP in subnet is blocked
		assertFalse(valve.isRequestAllowed("192.168.1.3", "/api"));

		// Whitelisted IP in same subnet is still allowed
		assertTrue(valve.isRequestAllowed("192.168.1.99", "/api"));
	}

	@Test
	void testServerWideBlockingDisabledByDefault() {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "SERVER_WIDE_DEFAULT_TEST");
		valve.setAllowedRequestsPerSlot(2);
		valve.setRelevantPaths("/login.*");
		assertNull(valve.reloadMonitor());
		assertFalse(valve.isServerWideBlocking());

		// 2 requests allowed on /login
		assertTrue(valve.isRequestAllowed("192.168.1.5", "/login"));
		assertTrue(valve.isRequestAllowed("192.168.1.5", "/login"));
		// 3rd request blocked on /login
		assertFalse(valve.isRequestAllowed("192.168.1.5", "/login"));

		// By default (serverWideBlocking=false), other unmonitored paths remain accessible
		assertTrue(valve.isRequestAllowed("192.168.1.5", "/public/index.html"));
	}

	@Test
	void testServerWideBlockingBlocksUnmonitoredPathsWhenLocked() {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "SERVER_WIDE_BLOCK_TEST");
		valve.setAllowedRequestsPerSlot(2);
		valve.setRelevantPaths("/login.*");
		valve.setServerWideBlocking(true);
		assertNull(valve.reloadMonitor());
		assertTrue(valve.isServerWideBlocking());

		// Block IP on /login
		assertTrue(valve.isRequestAllowed("192.168.1.10", "/login"));
		assertTrue(valve.isRequestAllowed("192.168.1.10", "/login"));
		assertFalse(valve.isRequestAllowed("192.168.1.10", "/login")); // locked

		// Server-wide blocking is active: unmonitored paths are blocked too!
		assertFalse(valve.isRequestAllowed("192.168.1.10", "/public/index.html"));
		assertFalse(valve.isRequestAllowed("192.168.1.10", "/api/data"));

		// Other innocent IP is NOT blocked on any path
		assertTrue(valve.isRequestAllowed("192.168.1.20", "/public/index.html"));
		assertTrue(valve.isRequestAllowed("192.168.1.20", "/login"));
	}

	@Test
	void testServerWideBlockingRespectsNonRelevantPaths() {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "SERVER_WIDE_NON_REL_TEST");
		valve.setAllowedRequestsPerSlot(1);
		valve.setRelevantPaths("/login.*");
		valve.setNonRelevantPaths("/status|/error.*");
		valve.setServerWideBlocking(true);
		assertNull(valve.reloadMonitor());

		// Block IP
		assertTrue(valve.isRequestAllowed("192.168.1.30", "/login"));
		assertFalse(valve.isRequestAllowed("192.168.1.30", "/login")); // locked

		// Regular unmonitored path is blocked:
		assertFalse(valve.isRequestAllowed("192.168.1.30", "/other"));

		// Whitelisted nonRelevantPaths remain accessible even when blocked server-wide:
		assertTrue(valve.isRequestAllowed("192.168.1.30", "/status"));
		assertTrue(valve.isRequestAllowed("192.168.1.30", "/error/429.html"));
	}

	@Test
	void testServerWideBlockingDoesNotIncrementCountersOnUnmonitoredPaths() {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "SERVER_WIDE_NO_COUNT_TEST");
		valve.setAllowedRequestsPerSlot(5);
		valve.setRelevantPaths("/login.*");
		valve.setServerWideBlocking(true);
		assertNull(valve.reloadMonitor());

		AntiDoSMonitor monitor = valve.provideMonitor();
		assertNotNull(monitor);

		long initialRequests = monitor.getTotalrequests();

		// Requests to unmonitored path by innocent IP
		for (int i = 0; i < 10; i++) {
			assertTrue(valve.isRequestAllowed("192.168.1.40", "/public/asset" + i));
		}

		// Total requests in monitor MUST not have increased
		assertEquals(initialRequests, monitor.getTotalrequests());
		assertEquals("-", valve.getIPAddressStatus("192.168.1.40"));
		assertFalse(valve.isIPAddressCurrentlyBlocked("192.168.1.40"));
	}

	@Test
	void testHoneypotZeroToleranceConfigurationBlocksOnFirstRequest() {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "HONEYPOT-PROBE-VALVE");
		valve.setAllowedRequestsPerSlot(0);
		valve.setRelevantPaths(".*\\.php$|.*\\.cgi$|.*\\.aspx$");
		valve.setServerWideBlocking(true);
		assertNull(valve.reloadMonitor());
		assertEquals(0, valve.getAllowedRequestsPerSlot());
		assertTrue(valve.isServerWideBlocking());

		// 1st request to honeypot path is blocked IMMEDIATELY (zero tolerance)
		assertFalse(valve.isRequestAllowed("192.168.1.50", "/wp-login.php"));
		assertTrue(valve.isIPAddressCurrentlyBlocked("192.168.1.50"));

		// Server-wide blocking is active: legitimate application URLs are now blocked for this IP too!
		assertFalse(valve.isRequestAllowed("192.168.1.50", "/public/index.html"));
		assertFalse(valve.isRequestAllowed("192.168.1.50", "/api/v1/resource"));

		// Other clean IP visiting /public/index.html is allowed
		assertTrue(valve.isRequestAllowed("192.168.1.99", "/public/index.html"));
	}

	@Test
	void testSetAllowedRequestsPerSlotString() {
		AntiDoSValve valve = new AntiDoSValve();
		valve.setAllowedRequestsPerSlot("0");
		assertEquals(0, valve.getAllowedRequestsPerSlot());

		valve.setAllowedRequestsPerSlot(" 42 ");
		assertEquals(42, valve.getAllowedRequestsPerSlot());

		valve.setAllowedRequestsPerSlot("");
		assertEquals(-1, valve.getAllowedRequestsPerSlot());

		valve.setAllowedRequestsPerSlot((String) null);
		assertEquals(-1, valve.getAllowedRequestsPerSlot());
	}

	@Test
	void testIsIPAddressCurrentlyBlockedValidation() {
		AntiDoSValve valve = new AntiDoSValve();
		IllegalArgumentException exNull = assertThrows(IllegalArgumentException.class,
				() -> valve.isIPAddressCurrentlyBlocked(null));
		assertNotNull(exNull.getMessage());
		IllegalArgumentException exEmpty = assertThrows(IllegalArgumentException.class,
				() -> valve.isIPAddressCurrentlyBlocked(""));
		assertNotNull(exEmpty.getMessage());
	}

	@Test
	void testConcurrentProvideMonitorReturnsConsistentInstance() throws Exception {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "CONCURRENT_PROVIDE_MONITOR_TEST");

		int threadCount = 20;
		java.util.concurrent.ExecutorService executor = java.util.concurrent.Executors.newFixedThreadPool(threadCount);
		java.util.concurrent.CountDownLatch startLatch = new java.util.concurrent.CountDownLatch(1);
		java.util.concurrent.CountDownLatch doneLatch = new java.util.concurrent.CountDownLatch(threadCount);
		AntiDoSMonitor[] instances = new AntiDoSMonitor[threadCount];

		for (int i = 0; i < threadCount; i++) {
			final int index = i;
			executor.submit(() -> {
				try {
					startLatch.await();
					instances[index] = valve.provideMonitor();
				} catch (InterruptedException ignored) {
				} finally {
					doneLatch.countDown();
				}
			});
		}

		startLatch.countDown();
		assertTrue(doneLatch.await(3, java.util.concurrent.TimeUnit.SECONDS));
		executor.shutdownNow();

		assertNotNull(instances[0]);
		for (int i = 1; i < threadCount; i++) {
			assertSame(instances[0], instances[i], "All threads must receive the exact same monitor instance");
		}
	}

	@Test
	void testMaxBlockLogsPerSecondConfiguration() {
		AntiDoSValve valve = new AntiDoSValve();
		assertEquals(AntiDoSLogThrottler.DEFAULT_MAX_LOGS_PER_SECOND, valve.getMaxBlockLogsPerSecond());

		valve.setMaxBlockLogsPerSecond(5);
		assertEquals(5, valve.getMaxBlockLogsPerSecond());

		// Provide monitor and verify delegation
		setValidAntiDoSMonitorconfiguration(valve, "LOG_THROTTLER_VALVE_TEST");
		AntiDoSMonitor monitor = valve.provideMonitor();
		assertNotNull(monitor);
		assertEquals(5, monitor.getMaxBlockLogsPerSecond());

		// Change after monitor exists
		valve.setMaxBlockLogsPerSecond(-1);
		assertEquals(-1, valve.getMaxBlockLogsPerSecond());
		assertEquals(-1, monitor.getMaxBlockLogsPerSecond());

		// Reload monitor preserves configured setting
		valve.reloadMonitor();
		AntiDoSMonitor reloaded = valve.provideMonitor();
		assertEquals(-1, reloaded.getMaxBlockLogsPerSecond());
	}

	@Test
	void testProvideRetryAfterSeconds() {
		AntiDoSValve valve = new AntiDoSValve();
		valve.setSlotLength(10);
		assertEquals(10, valve.getSlotLength());

		// At start of slot (t = 0s)
		assertEquals(10, valve.provideRetryAfterSeconds(0L));

		// 1 second in (t = 1s -> 9s remaining)
		assertEquals(9, valve.provideRetryAfterSeconds(1000L));

		// Mid-slot with fractional second (t = 5.5s -> 4.5s remaining, ceil to 5s)
		assertEquals(5, valve.provideRetryAfterSeconds(5500L));

		// 9 seconds in (t = 9s -> 1s remaining)
		assertEquals(1, valve.provideRetryAfterSeconds(9000L));

		// 9.999 seconds in (t = 9.999s -> 1ms remaining, ceil to 1s minimum)
		assertEquals(1, valve.provideRetryAfterSeconds(9999L));

		// Slot roll at t = 10s -> fresh 10s slot
		assertEquals(10, valve.provideRetryAfterSeconds(10000L));

		// 1ms into new slot at t = 10.001s -> ceil to 10s
		assertEquals(10, valve.provideRetryAfterSeconds(10001L));

		// Unconfigured fallback (default to 30s)
		AntiDoSValve unconfigured = new AntiDoSValve();
		assertEquals(30, unconfigured.provideRetryAfterSeconds(0L));
		assertEquals(20, unconfigured.provideRetryAfterSeconds(10000L));
	}

	private static void setValidAntiDoSMonitorconfiguration(AntiDoSValve valve, String monitorName) {
		valve.setContainer(new StandardEngine());
		valve.setMonitorName(monitorName);
		valve.setNumberOfSlots(10);
		valve.setSlotLength(30);
		valve.setShareOfRetainedFormerRequests("1");
		valve.setAllowedRequestsPerSlot(50);
		valve.setMaxIPCacheSize(100);
	}

	@Test
	void testStatusUriConfig() {
		AntiDoSValve valve = new AntiDoSValve();
		assertNull(valve.getStatusUri());

		valve.setStatusUri("antidos-status");
		assertEquals("/antidos-status", valve.getStatusUri());

		valve.setStatusUri("/custom/status");
		assertEquals("/custom/status", valve.getStatusUri());

		valve.setStatusUri("  ");
		assertNull(valve.getStatusUri());

		valve.setStatusUri(null);
		assertNull(valve.getStatusUri());
	}

	@Test
	void testStatusAllowedIPsConfig() throws LifecycleException {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "STATUS_IP_TEST");

		assertTrue(valve.isStatusAllowedIPsValid());
		assertNull(valve.getStatusAllowedIPs());

		valve.setStatusAllowedIPs("127\\.0\\.0\\.1|::1|10\\..*");
		assertTrue(valve.isStatusAllowedIPsValid());
		assertEquals("127\\.0\\.0\\.1|::1|10\\..*", valve.getStatusAllowedIPs());

		// Test invalid regex
		valve.setStatusAllowedIPs("[invalid-regex");
		assertFalse(valve.isStatusAllowedIPsValid());

		// LifecycleException thrown during start
		LifecycleException thrown = assertThrows(LifecycleException.class, () -> valve.init());
		assertTrue(thrown.getMessage().contains("statusAllowedIPs is invalid"));

		// Reset to null
		valve.setStatusAllowedIPs(null);
		assertTrue(valve.isStatusAllowedIPsValid());
	}

	@Test
	void testStatusPasswordAndRandomTokenGeneration() {
		AntiDoSValve valve = new AntiDoSValve();
		assertNull(valve.getStatusPassword());

		// When configured explicitly
		valve.setStatusPassword("superSecretAdmin123");
		assertEquals("superSecretAdmin123", valve.getStatusPassword());
		assertEquals("superSecretAdmin123", valve.getEffectiveStatusPassword());

		// When unconfigured, falls back to generated random HEX token
		valve.setStatusPassword(null);
		AntiDoSValve.resetGeneratedStatusToken();
		String token1 = valve.getEffectiveStatusPassword();
		assertNotNull(token1);
		assertTrue(token1.length() >= 16 && token1.length() <= 20,
				"Token length should be between 16 and 20, was: " + token1.length());
		assertTrue(token1.matches("^[0-9a-f]+$"), "Token must consist strictly of hex digits (0-9a-f): " + token1);

		// Token is shared and idempotent across calls
		String token2 = valve.getEffectiveStatusPassword();
		assertEquals(token1, token2);
		assertEquals(token1, AntiDoSValve.getOrGenerateStatusToken());

		// Another valve gets the exact same shared token
		AntiDoSValve valve2 = new AntiDoSValve();
		assertEquals(token1, valve2.getEffectiveStatusPassword());

		// After reset, a fresh token is generated
		AntiDoSValve.resetGeneratedStatusToken();
		String token3 = valve.getEffectiveStatusPassword();
		assertNotNull(token3);
		assertTrue(token3.matches("^[0-9a-f]+$"));
	}

	@Test
	void testStatusConcurrencyTimeoutMsConfigurationAndValidation() throws LifecycleException {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "CONC_TIMEOUT_TEST");

		// Default
		assertEquals(2000, valve.getStatusConcurrencyTimeoutMs());

		// Setter int
		valve.setStatusConcurrencyTimeoutMs(5000);
		assertEquals(5000, valve.getStatusConcurrencyTimeoutMs());

		valve.setStatusConcurrencyTimeoutMs(0);
		assertEquals(0, valve.getStatusConcurrencyTimeoutMs());

		valve.setStatusConcurrencyTimeoutMs(-1);
		assertEquals(-1, valve.getStatusConcurrencyTimeoutMs());

		// Setter String
		valve.setStatusConcurrencyTimeoutMs("3500");
		assertEquals(3500, valve.getStatusConcurrencyTimeoutMs());

		valve.setStatusConcurrencyTimeoutMs("");
		assertEquals(2000, valve.getStatusConcurrencyTimeoutMs());

		valve.setStatusConcurrencyTimeoutMs(null);
		assertEquals(2000, valve.getStatusConcurrencyTimeoutMs());

		// Lifecycle validation: < -1 throws LifecycleException
		valve.setStatusConcurrencyTimeoutMs(-2);
		LifecycleException thrown = assertThrows(LifecycleException.class, () -> valve.init());
		assertTrue(thrown.getMessage().contains("statusConcurrencyTimeoutMs must be >= -1"));
	}

	@Test
	void testActiveValvesLifecycle() throws LifecycleException {
		AntiDoSValve.clearActiveValves();
		AntiDoSValve valve1 = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve1, "LIFECYCLE_VALVE_1");
		valve1.setStatusUri("/antidos-status");

		AntiDoSValve valve2 = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve2, "LIFECYCLE_VALVE_2");

		valve1.start();
		assertTrue(AntiDoSValve.getActiveValves().contains(valve1));
		assertEquals(1, AntiDoSValve.getActiveValves().size());

		valve2.start();
		assertTrue(AntiDoSValve.getActiveValves().contains(valve2));
		assertEquals(2, AntiDoSValve.getActiveValves().size());

		valve1.stop();
		assertFalse(AntiDoSValve.getActiveValves().contains(valve1));
		assertTrue(AntiDoSValve.getActiveValves().contains(valve2));
		assertEquals(1, AntiDoSValve.getActiveValves().size());

		valve2.stop();
		assertFalse(AntiDoSValve.getActiveValves().contains(valve2));
	}

	@Test
	void testPipelineOrderAndDeterministicIteration() throws Exception {
		AntiDoSValve.clearActiveValves();
		AntiDoSValve v1 = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(v1, "ORDER_VALVE_1");
		AntiDoSValve v2 = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(v2, "ORDER_VALVE_2");
		AntiDoSValve v3 = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(v3, "ORDER_VALVE_3");

		v1.start();
		v2.start();
		v3.start();

		assertEquals(1, v1.getPipelineOrder());
		assertEquals(2, v2.getPipelineOrder());
		assertEquals(3, v3.getPipelineOrder());

		Set<AntiDoSValve> toRender = v1.getValvesToRender();
		List<AntiDoSValve> list = new java.util.ArrayList<>(toRender);
		assertEquals(3, list.size());
		assertSame(v1, list.get(0));
		assertSame(v2, list.get(1));
		assertSame(v3, list.get(2));

		// Stop v1 and check that remaining valves re-index
		v1.stop();
		assertEquals(1, v2.getPipelineOrder());
		assertEquals(2, v3.getPipelineOrder());

		v2.stop();
		v3.stop();
		AntiDoSValve.clearActiveValves();
	}

	@Test
	void testStoppedValveCannotBeResurrected() throws Exception {
		AntiDoSValve.clearActiveValves();
		AntiDoSValve v1 = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(v1, "STOPPED_VALVE_1");
		AntiDoSValve v2 = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(v2, "STOPPED_VALVE_2");

		v1.start();
		v2.start();

		assertEquals(1, v1.getPipelineOrder());
		assertEquals(2, v2.getPipelineOrder());
		assertEquals(2, AntiDoSValve.getActiveValves().size());

		v1.stop();
		assertTrue(v1.isStopped());
		assertEquals(-1, v1.getPipelineOrder());
		assertFalse(AntiDoSValve.getActiveValves().contains(v1));
		assertEquals(1, AntiDoSValve.getActiveValves().size());

		// Calling getValvesToRender or getPipelineOrder on stopped v1 must not resurrect it
		Set<AntiDoSValve> toRender = v1.getValvesToRender();
		assertFalse(toRender.contains(v1));
		assertFalse(AntiDoSValve.getActiveValves().contains(v1));
		assertEquals(-1, v1.getPipelineOrder());

		v2.stop();
		AntiDoSValve.clearActiveValves();
	}

	@Test
	void testBuildStatusHtmlAndJson() throws Exception {
		AntiDoSValve.clearActiveValves();
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "DASHBOARD_TEST");
		valve.setRelevantPaths("/api/.*");
		valve.setNonRelevantPaths("/api/public");
		valve.setIpv4SubnetMask(24);
		valve.start();

		// HTML Generation
		String html = valve.buildStatusHtml(null);
		assertNotNull(html);
		assertTrue(html.contains("<!DOCTYPE html>"));
		assertTrue(html.contains("Anti-DoS Valve Monitor"));
		assertTrue(html.contains("DASHBOARD_TEST"));
		assertTrue(html.contains("/api/.*"));
		assertTrue(html.contains("/api/public"));
		assertTrue(html.contains("MODE: BLOCKING"));
		assertTrue(html.contains("/24"));
		assertTrue(html.contains("ui-monospace"));

		// Filter matching valve
		String htmlFiltered = valve.buildStatusHtml("DASHBOARD_TEST");
		assertTrue(htmlFiltered.contains("DASHBOARD_TEST"));

		// Filter non-existent valve
		String htmlNotFound = valve.buildStatusHtml("UNKNOWN_VALVE");
		assertTrue(htmlNotFound.contains("No valves matched the filter: UNKNOWN_VALVE"));

		// HTML Escaping test
		AntiDoSValve xssValve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(xssValve, "<script>alert('xss')</script>");
		xssValve.start();
		String xssHtml = xssValve.buildStatusHtml("<script>alert('xss')</script>");
		assertFalse(xssHtml.contains("<script>alert('xss')</script>"));
		assertTrue(xssHtml.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"));
		xssValve.stop();

		// JSON Generation
		String json = valve.buildStatusJson(null);
		assertNotNull(json);
		assertTrue(json.contains("\"serverTime\":"));
		assertTrue(json.contains("\"totalActiveValves\":"));
		assertTrue(json.contains("\"monitorName\": \"DASHBOARD_TEST\""));
		assertTrue(json.contains("\"relevantPaths\": \"/api/.*\""));
		assertTrue(json.contains("\"allowedRequestsPerSlot\": 50"));
		assertTrue(json.contains("\"ipv4SubnetMask\": 24"));

		valve.stop();
	}

	@Test
	void testBuildDashboardUrl() {
		assertEquals("?", AntiDoSValve.buildDashboardUrl(null, null, null, null));
		assertEquals("?token=myToken", AntiDoSValve.buildDashboardUrl("myToken", null, null, null));
		assertEquals("?token=myToken&amp;valve=myValve", AntiDoSValve.buildDashboardUrl("myToken", "myValve", null, null));
		assertEquals("?token=myToken&amp;valve=myValve&amp;view=details", AntiDoSValve.buildDashboardUrl("myToken", "myValve", "details", null));
		assertEquals("?token=myToken&amp;valve=myValve&amp;view=details&amp;format=json", AntiDoSValve.buildDashboardUrl("myToken", "myValve", "details", "json"));
		// URL encoding check for special characters
		assertEquals("?token=pass%2Bword%261%3D2&amp;valve=Valve%231", AntiDoSValve.buildDashboardUrl("pass+word&1=2", "Valve#1", null, null));
		// Non-HTML separator check
		assertEquals("?token=myToken&valve=myValve", AntiDoSValve.buildDashboardUrl("myToken", "myValve", null, null, false));
	}

	@Test
	void testStatusRelevantPathsDisplayBugFix() throws Exception {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "RELEVANT_PATHS_TEST");
		valve.setRelevantPaths(null); // Explicitly unconfigured
		valve.start();

		String html = valve.buildStatusHtml("RELEVANT_PATHS_TEST");
		assertTrue(html.contains("none (no requests monitored)"));
		assertFalse(html.contains("all requests"));

		String htmlDetails = valve.buildStatusHtmlDetails("RELEVANT_PATHS_TEST", null);
		assertTrue(htmlDetails.contains("none (no requests monitored)"));
		assertFalse(htmlDetails.contains("all requests"));

		valve.stop();
	}

	@Test
	void testStatusDetailsHtmlAndJson() throws Exception {
		AntiDoSValve.clearActiveValves();
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "DETAILS_TEST");
		valve.setRelevantPaths("/api/.*");
		valve.setAllowedRequestsPerSlot(5);
		valve.start();

		// Generate some requests:
		// 10.0.0.1 -> 2 requests (active)
		valve.isIPAddressBlocked("10.0.0.1");
		valve.isIPAddressBlocked("10.0.0.1");

		// 10.0.0.2 -> 6 requests (exceeds limit 5 -> blocked)
		for (int i = 0; i < 6; i++) {
			valve.isIPAddressBlocked("10.0.0.2");
		}

		String token = "secretToken123";

		// HTML Details view
		String detailsHtml = valve.buildStatusHtmlDetails("DETAILS_TEST", token);
		assertNotNull(detailsHtml);
		assertTrue(detailsHtml.contains("AntiDoSValve [DETAILS_TEST] Details"));
		assertTrue(detailsHtml.contains("Slot Ring Buffer Timeline"));
		assertTrue(detailsHtml.contains("CURRENT"));
		assertTrue(detailsHtml.contains("Blocked Clients (Current Slot)"));
		assertTrue(detailsHtml.contains("Top Active Clients (Current Slot)"));
		assertTrue(detailsHtml.contains("10.0.0.2"));
		assertTrue(detailsHtml.contains("10.0.0.1"));
		assertTrue(detailsHtml.contains("BLOCKED"));

		// Check links carry token
		assertTrue(detailsHtml.contains("?token=" + token));
		assertTrue(detailsHtml.contains("Back to Overview"));
		assertTrue(detailsHtml.contains("Refresh"));
		assertTrue(detailsHtml.contains("JSON Details"));

		// JSON Details view
		String detailsJson = valve.buildStatusJsonDetails("DETAILS_TEST");
		assertNotNull(detailsJson);
		assertTrue(detailsJson.contains("\"monitorName\": \"DETAILS_TEST\""));
		assertTrue(detailsJson.contains("\"slots\": ["));
		assertTrue(detailsJson.contains("\"blockedClients\": ["));
		assertTrue(detailsJson.contains("\"topActiveClients\": ["));
		assertTrue(detailsJson.contains("\"key\": \"10.0.0.2\""));
		assertTrue(detailsJson.contains("\"key\": \"10.0.0.1\""));

		// JSON Details with slot=current, limit=1
		String jsonLimit1 = valve.buildStatusJsonDetails("DETAILS_TEST", "current", 1);
		assertNotNull(jsonLimit1);
		assertTrue(jsonLimit1.contains("\"blockedLimit\": 1"));
		assertTrue(jsonLimit1.contains("\"totalBlockedClients\": 1"));

		// JSON Details with slot=previous
		String jsonPrev = valve.buildStatusJsonDetails("DETAILS_TEST", "previous", null);
		assertNotNull(jsonPrev);
		assertTrue(jsonPrev.contains("\"blockedLimit\": 50"));

		// Unknown valve error handling
		String notFoundHtml = valve.buildStatusHtmlDetails("NON_EXISTENT", token);
		assertTrue(notFoundHtml.contains("Valve not found: NON_EXISTENT"));
		assertTrue(notFoundHtml.contains("href=\"?token=" + token + "\""));

		String notFoundJson = valve.buildStatusJsonDetails("NON_EXISTENT");
		assertTrue(notFoundJson.contains("Valve not found: NON_EXISTENT"));

		valve.stop();
	}

	@Test
	void testStatusRequestTokenPropagationInLinks() throws Exception {
		AntiDoSValve.clearActiveValves();
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "PROPAGATE_TEST");
		valve.setStatusUri("/antidos-status");
		valve.setStatusPassword("mySuperSecretToken");
		valve.start();

		// Overview request via token parameter
		TestRequest reqOverview = new TestRequest("/antidos-status", "127.0.0.1");
		reqOverview.setParameter("token", "mySuperSecretToken");
		TestResponse respOverview = new TestResponse();
		valve.handleStatusRequest(reqOverview, respOverview, "127.0.0.1");
		assertEquals(-1, respOverview.getErrorCode());
		String overviewHtml = respOverview.getOutput();
		assertTrue(overviewHtml.contains("token=mySuperSecretToken"));
		assertTrue(overviewHtml.contains("view=details"));
		assertTrue(overviewHtml.contains("format=json"));

		// Details request with view=details
		TestRequest reqDetails = new TestRequest("/antidos-status", "127.0.0.1");
		reqDetails.setParameter("token", "mySuperSecretToken");
		reqDetails.setParameter("view", "details");
		reqDetails.setParameter("valve", "PROPAGATE_TEST");
		TestResponse respDetails = new TestResponse();
		valve.handleStatusRequest(reqDetails, respDetails, "127.0.0.1");
		assertEquals(-1, respDetails.getErrorCode());
		String detailsHtml = respDetails.getOutput();
		assertTrue(detailsHtml.contains("AntiDoSValve [PROPAGATE_TEST] Details"));
		assertTrue(detailsHtml.contains("token=mySuperSecretToken"));

		// Details request with details=true parameter
		TestRequest reqDetailsBool = new TestRequest("/antidos-status", "127.0.0.1");
		reqDetailsBool.setParameter("token", "mySuperSecretToken");
		reqDetailsBool.setParameter("details", "true");
		reqDetailsBool.setParameter("valve", "PROPAGATE_TEST");
		TestResponse respDetailsBool = new TestResponse();
		valve.handleStatusRequest(reqDetailsBool, respDetailsBool, "127.0.0.1");
		assertEquals(-1, respDetailsBool.getErrorCode());
		assertTrue(respDetailsBool.getOutput().contains("AntiDoSValve [PROPAGATE_TEST] Details"));

		valve.stop();
	}

	@Test
	void testStatusRequestIPWhitelist() throws Exception {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "IP_WHITELIST_TEST");
		valve.setStatusUri("/antidos-status");
		valve.setStatusAllowedIPs("127\\.0\\.0\\.1");
		valve.setStatusPassword("secret123");
		valve.start();

		// Unauthorized IP -> 404
		TestRequest reqForbidden = new TestRequest("/antidos-status", "192.168.1.50");
		reqForbidden.setParameter("token", "secret123");
		TestResponse respForbidden = new TestResponse();
		valve.handleStatusRequest(reqForbidden, respForbidden, "192.168.1.50");
		assertEquals(404, respForbidden.getErrorCode());

		// Authorized IP with valid token -> 200
		TestRequest reqAllowed = new TestRequest("/antidos-status", "127.0.0.1");
		reqAllowed.setParameter("token", "secret123");
		TestResponse respAllowed = new TestResponse();
		valve.handleStatusRequest(reqAllowed, respAllowed, "127.0.0.1");
		assertEquals(-1, respAllowed.getErrorCode()); // no error sent
		assertTrue(respAllowed.getOutput().contains("Anti-DoS Valve Monitor"));

		valve.stop();
	}

	@Test
	void testStatusRequestAsymmetricRateLimiting() throws Exception {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "RATE_LIMIT_STATUS_TEST");
		valve.setStatusUri("/antidos-status");
		valve.setStatusPassword("myAdminToken");
		valve.setAllowedRequestsPerSlot(2); // threshold = 2 requests
		valve.setSlotLength(60);
		valve.start();

		String attackerIp = "198.51.100.25";

		// Attempt 1 with WRONG token: 401 Unauthorized, recorded in monitor
		TestRequest req1 = new TestRequest("/antidos-status", attackerIp);
		req1.setParameter("token", "wrongPassword");
		TestResponse resp1 = new TestResponse();
		valve.handleStatusRequest(req1, resp1, attackerIp);
		assertEquals(401, resp1.getErrorCode());
		assertFalse(valve.isIPAddressCurrentlyBlocked(attackerIp));

		// Attempt 2 with WRONG token: 401 Unauthorized, reaches limit of 2 requests
		TestRequest req2 = new TestRequest("/antidos-status", attackerIp);
		req2.setParameter("token", "wrongPassword");
		TestResponse resp2 = new TestResponse();
		valve.handleStatusRequest(req2, resp2, attackerIp);
		assertEquals(401, resp2.getErrorCode());

		// Attempt 3 with WRONG token: 3rd request exceeds limit -> IP is now blocked!
		TestRequest req3 = new TestRequest("/antidos-status", attackerIp);
		req3.setParameter("token", "wrongPassword");
		TestResponse resp3 = new TestResponse();
		valve.handleStatusRequest(req3, resp3, attackerIp);
		assertEquals(401, resp3.getErrorCode());
		assertTrue(valve.isIPAddressCurrentlyBlocked(attackerIp));

		// Next request with WRONG token from blocked IP: rejected directly with 429 Too Many Requests
		TestRequest reqBlockedWrong = new TestRequest("/antidos-status", attackerIp);
		reqBlockedWrong.setParameter("token", "wrongPasswordAgain");
		TestResponse respBlockedWrong = new TestResponse();
		valve.handleStatusRequest(reqBlockedWrong, respBlockedWrong, attackerIp);
		assertEquals(429, respBlockedWrong.getErrorCode());

		// But an Administrator with the VALID token can access the dashboard EVEN IF their IP is currently blocked (e.g. while testing application endpoints):
		TestRequest reqAdminBlockedIp = new TestRequest("/antidos-status", attackerIp);
		reqAdminBlockedIp.setParameter("token", "myAdminToken");
		TestResponse respAdminBlockedIp = new TestResponse();
		valve.handleStatusRequest(reqAdminBlockedIp, respAdminBlockedIp, attackerIp);
		assertEquals(-1, respAdminBlockedIp.getErrorCode()); // 200 OK
		assertTrue(respAdminBlockedIp.getOutput().contains("RATE_LIMIT_STATUS_TEST"));

		// Legitimate Admin from clean IP: requests are NOT counted against the rate limit
		String adminIp = "192.168.1.10";
		for (int i = 0; i < 5; i++) {
			TestRequest reqAdmin = new TestRequest("/antidos-status", adminIp);
			reqAdmin.setParameter("token", "myAdminToken");
			TestResponse respAdmin = new TestResponse();
			valve.handleStatusRequest(reqAdmin, respAdmin, adminIp);
			assertEquals(-1, respAdmin.getErrorCode()); // 200 OK (no error)
		}
		// Admin is NOT blocked despite 5 requests (well above limit of 2)
		assertFalse(valve.isIPAddressCurrentlyBlocked(adminIp));

		valve.stop();
	}

	@Test
	void testStatusRequestAuthenticationMethods() throws Exception {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "AUTH_METHODS_TEST");
		valve.setStatusUri("/antidos-status");
		valve.setStatusPassword("validKey");
		valve.start();

		String ip = "10.0.0.1";

		// 1. Via ?token=... (Accepted)
		TestRequest reqToken = new TestRequest("/antidos-status", ip);
		reqToken.setParameter("token", "validKey");
		TestResponse respToken = new TestResponse();
		valve.handleStatusRequest(reqToken, respToken, ip);
		assertEquals(-1, respToken.getErrorCode());

		// 2. Via Authorization: Bearer <token> (Accepted)
		TestRequest reqBearer = new TestRequest("/antidos-status", ip);
		reqBearer.setHeader("Authorization", "Bearer validKey");
		TestResponse respBearer = new TestResponse();
		valve.handleStatusRequest(reqBearer, respBearer, ip);
		assertEquals(-1, respBearer.getErrorCode());

		// 3. Alternative names like ?pwd= are NOT accepted (401)
		TestRequest reqPwd = new TestRequest("/antidos-status", ip);
		reqPwd.setParameter("pwd", "validKey");
		TestResponse respPwd = new TestResponse();
		valve.handleStatusRequest(reqPwd, respPwd, ip);
		assertEquals(401, respPwd.getErrorCode());

		// 4. Custom header X-AntiDoS-Token is NOT accepted (401)
		TestRequest reqHeader = new TestRequest("/antidos-status", ip);
		reqHeader.setHeader("X-AntiDoS-Token", "validKey");
		TestResponse respHeader = new TestResponse();
		valve.handleStatusRequest(reqHeader, respHeader, ip);
		assertEquals(401, respHeader.getErrorCode());

		// 5. Completely missing token (no parameter, no Authorization header) -> 401
		TestRequest reqNoToken = new TestRequest("/antidos-status", ip);
		TestResponse respNoToken = new TestResponse();
		valve.handleStatusRequest(reqNoToken, respNoToken, ip);
		assertEquals(401, respNoToken.getErrorCode());

		// 6. Invalid token via Authorization: Bearer <wrongToken> -> 401
		TestRequest reqWrongBearer = new TestRequest("/antidos-status", ip);
		reqWrongBearer.setHeader("Authorization", "Bearer wrongBearerToken");
		TestResponse respWrongBearer = new TestResponse();
		valve.handleStatusRequest(reqWrongBearer, respWrongBearer, ip);
		assertEquals(401, respWrongBearer.getErrorCode());

		// JSON format via ?format=json
		TestRequest reqJson = new TestRequest("/antidos-status", ip);
		reqJson.setParameter("token", "validKey");
		reqJson.setParameter("format", "json");
		TestResponse respJson = new TestResponse();
		valve.handleStatusRequest(reqJson, respJson, ip);
		assertEquals(-1, respJson.getErrorCode());
		assertTrue(respJson.getOutput().contains("\"totalActiveValves\":"));

		// OpenAPI JSON format via ?format=openapi
		TestRequest reqOpenApi = new TestRequest("/antidos-status", ip);
		reqOpenApi.setParameter("token", "validKey");
		reqOpenApi.setParameter("format", "openapi");
		TestResponse respOpenApi = new TestResponse();
		valve.handleStatusRequest(reqOpenApi, respOpenApi, ip);
		assertEquals(-1, respOpenApi.getErrorCode());
		assertTrue(respOpenApi.getOutput().contains("\"openapi\": \"3.1.0\""));
		assertTrue(respOpenApi.getOutput().contains("\"ValveSummaryResponse\""));

		// OpenAPI JSON format via Accept header
		TestRequest reqOpenApiAccept = new TestRequest("/antidos-status", ip);
		reqOpenApiAccept.setHeader("Authorization", "Bearer validKey");
		reqOpenApiAccept.setHeader("Accept", "application/vnd.oai.openapi+json");
		TestResponse respOpenApiAccept = new TestResponse();
		valve.handleStatusRequest(reqOpenApiAccept, respOpenApiAccept, ip);
		assertEquals(-1, respOpenApiAccept.getErrorCode());
		assertTrue(respOpenApiAccept.getOutput().contains("\"openapi\": \"3.1.0\""));

		// API Docs HTML via ?view=docs
		TestRequest reqDocs = new TestRequest("/antidos-status", ip);
		reqDocs.setParameter("token", "validKey");
		reqDocs.setParameter("view", "docs");
		TestResponse respDocs = new TestResponse();
		valve.handleStatusRequest(reqDocs, respDocs, ip);
		assertEquals(-1, respDocs.getErrorCode());
		assertTrue(respDocs.getOutput().contains("Anti-DoS Valve API Documentation"));
		assertTrue(respDocs.getOutput().contains("token=validKey"));
		assertTrue(respDocs.getOutput().contains("format=openapi"));

		// API Docs HTML via ?view=api
		TestRequest reqApi = new TestRequest("/antidos-status", ip);
		reqApi.setParameter("token", "validKey");
		reqApi.setParameter("view", "api");
		TestResponse respApi = new TestResponse();
		valve.handleStatusRequest(reqApi, respApi, ip);
		assertEquals(-1, respApi.getErrorCode());
		assertTrue(respApi.getOutput().contains("Anti-DoS Valve API Documentation"));

		// Unauthorized request to OpenAPI spec -> 401
		TestRequest reqUnauthorizedOpenApi = new TestRequest("/antidos-status", ip);
		reqUnauthorizedOpenApi.setParameter("format", "openapi");
		TestResponse respUnauthorizedOpenApi = new TestResponse();
		valve.handleStatusRequest(reqUnauthorizedOpenApi, respUnauthorizedOpenApi, ip);
		assertEquals(401, respUnauthorizedOpenApi.getErrorCode());

		valve.stop();
	}

	@Test
	void testStatusConcurrencyLimitingRejectsWith429WhenBusy() throws Exception {
		AntiDoSValve.clearActiveValves();
		AntiDoSValve.resetStatusSemaphore();
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "CONCURRENCY_STATUS_TEST");
		valve.setStatusUri("/antidos-status");
		valve.setStatusPassword("validSecretToken123");
		valve.setStatusConcurrencyTimeoutMs(50);
		valve.start();

		String ip = "127.0.0.1";

		// 1. Normal request when permit is available succeeds
		TestRequest normalReq = new TestRequest("/antidos-status", ip);
		normalReq.setParameter("token", "validSecretToken123");
		normalReq.setParameter("format", "json");
		TestResponse normalResp = new TestResponse();
		valve.handleStatusRequest(normalReq, normalResp, ip);
		assertEquals(200, normalResp.getStatus());
		assertEquals(-1, normalResp.getErrorCode());
		assertTrue(normalResp.getOutput().contains("\"serverGenerationMs\":"));

		// 2. Simulate another thread holding the semaphore
		assertEquals(1, AntiDoSValve.getAvailableStatusPermits());
		java.lang.reflect.Field semField = AntiDoSValve.class.getDeclaredField("STATUS_SEMAPHORE");
		semField.setAccessible(true);
		java.util.concurrent.Semaphore sem = (java.util.concurrent.Semaphore) semField.get(null);
		sem.acquire(); // holds permit

		try {
			assertEquals(0, AntiDoSValve.getAvailableStatusPermits());

			// Concurrent JSON request arrives while permit is held -> fast fails with 429 after 50ms
			TestRequest busyJsonReq = new TestRequest("/antidos-status", ip);
			busyJsonReq.setParameter("token", "validSecretToken123");
			busyJsonReq.setParameter("format", "json");
			TestResponse busyJsonResp = new TestResponse();
			valve.handleStatusRequest(busyJsonReq, busyJsonResp, ip);

			assertEquals(429, busyJsonResp.getStatus());
			assertEquals("2", busyJsonResp.getHeader("Retry-After"));
			assertTrue(busyJsonResp.getOutput().contains("\"error\": \"Status generation busy:"));

			// Concurrent HTML request arrives while permit is held -> fast fails with 429
			TestRequest busyHtmlReq = new TestRequest("/antidos-status", ip);
			busyHtmlReq.setParameter("token", "validSecretToken123");
			TestResponse busyHtmlResp = new TestResponse();
			valve.handleStatusRequest(busyHtmlReq, busyHtmlResp, ip);

			assertEquals(429, busyHtmlResp.getErrorCode());
			assertEquals("2", busyHtmlResp.getHeader("Retry-After"));

			// With statusConcurrencyTimeoutMs = -1 (disabled), request does not try to acquire semaphore
			valve.setStatusConcurrencyTimeoutMs(-1);
			TestRequest disabledReq = new TestRequest("/antidos-status", ip);
			disabledReq.setParameter("token", "validSecretToken123");
			disabledReq.setParameter("format", "json");
			TestResponse disabledResp = new TestResponse();
			valve.handleStatusRequest(disabledReq, disabledResp, ip);
			assertEquals(200, disabledResp.getStatus());
			assertEquals(-1, disabledResp.getErrorCode());
			assertTrue(disabledResp.getOutput().contains("\"serverGenerationMs\":"));
		} finally {
			sem.release();
			AntiDoSValve.resetStatusSemaphore();
			valve.stop();
		}
	}

	@Test
	void testInvokeInterceptsStatusUri() throws Exception {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "INVOKE_INTERCEPT_TEST");
		valve.setStatusUri("/my-status");
		valve.setStatusPassword("testSecret");
		valve.start();

		TestRequest req = new TestRequest("/my-status", "127.0.0.1");
		req.setParameter("token", "testSecret");
		TestResponse resp = new TestResponse();

		valve.invoke(req, resp);
		assertEquals(-1, resp.getErrorCode());
		assertTrue(resp.getOutput().contains("Anti-DoS Valve Monitor"));

		valve.stop();
	}

	@Test
	void testBlockedIpCanStillAccessStatusWithValidToken() throws Exception {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "BLOCKED_IP_STATUS_TEST");
		valve.setStatusUri("/antidos-status");
		valve.setStatusPassword("secureAdminPass");
		valve.setRelevantPaths("/valvetest.*");
		valve.setAllowedRequestsPerSlot(2);
		valve.setSlotLength(60);
		valve.start();

		String clientIp = "192.168.1.55";

		// 1. Call /valvetest until IP is blocked
		assertTrue(valve.isRequestAllowed(clientIp, "/valvetest")); // 1
		assertTrue(valve.isRequestAllowed(clientIp, "/valvetest")); // 2
		assertFalse(valve.isRequestAllowed(clientIp, "/valvetest")); // 3 -> blocked!
		assertTrue(valve.isIPAddressCurrentlyBlocked(clientIp));

		// 2. Now call /antidos-status with VALID token: Must SUCCEED so admin can inspect the valve
		TestRequest statusReqValid = new TestRequest("/antidos-status", clientIp);
		statusReqValid.setParameter("token", "secureAdminPass");
		TestResponse statusRespValid = new TestResponse();
		valve.invoke(statusReqValid, statusRespValid);
		assertEquals(-1, statusRespValid.getErrorCode()); // 200 OK!
		assertTrue(statusRespValid.getOutput().contains("Anti-DoS Valve Monitor"));
		assertTrue(statusRespValid.getOutput().contains("BLOCKED_IP_STATUS_TEST"));
		assertEquals(1, valve.provideMonitor().getCurrentBlockedCounterCount());

		// 3. Call /antidos-status with WRONG token: Must be rejected with 429 because IP is blocked
		TestRequest statusReqWrong = new TestRequest("/antidos-status", clientIp);
		statusReqWrong.setParameter("token", "wrongToken");
		TestResponse statusRespWrong = new TestResponse();
		valve.invoke(statusReqWrong, statusRespWrong);
		assertEquals(429, statusRespWrong.getErrorCode());

		valve.stop();
	}

	@Test
	void testStatusResponseSecurityHeaders() throws Exception {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "SEC_HEADERS_TEST");
		valve.setStatusUri("/antidos-status");
		valve.setStatusPassword("secSecret");
		valve.start();

		// HTML status response
		TestRequest htmlReq = new TestRequest("/antidos-status", "127.0.0.1");
		htmlReq.setParameter("token", "secSecret");
		TestResponse htmlResp = new TestResponse();
		valve.invoke(htmlReq, htmlResp);

		assertEquals("no-store, no-cache, must-revalidate", htmlResp.getHeader("Cache-Control"));
		assertEquals("no-cache", htmlResp.getHeader("Pragma"));
		assertEquals("no-referrer", htmlResp.getHeader("Referrer-Policy"));
		assertEquals("nosniff", htmlResp.getHeader("X-Content-Type-Options"));
		assertEquals("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'", htmlResp.getHeader("Content-Security-Policy"));

		// JSON status response
		TestRequest jsonReq = new TestRequest("/antidos-status", "127.0.0.1");
		jsonReq.setParameter("token", "secSecret");
		jsonReq.setParameter("format", "json");
		TestResponse jsonResp = new TestResponse();
		valve.invoke(jsonReq, jsonResp);

		assertEquals("no-store, no-cache, must-revalidate", jsonResp.getHeader("Cache-Control"));
		assertEquals("no-cache", jsonResp.getHeader("Pragma"));
		assertEquals("no-referrer", jsonResp.getHeader("Referrer-Policy"));
		assertEquals("nosniff", jsonResp.getHeader("X-Content-Type-Options"));
		assertEquals("default-src 'none'; frame-ancestors 'none'", jsonResp.getHeader("Content-Security-Policy"));

		valve.stop();
	}

	@Test
	void testDescriptionConfiguration() {
		AntiDoSValve valve = new AntiDoSValve();
		assertNull(valve.getDescription());

		valve.setDescription("  Protect public APIs  ");
		assertEquals("Protect public APIs", valve.getDescription());

		valve.setDescription("Updated description");
		assertEquals("Updated description", valve.getDescription());

		valve.setDescription("");
		assertNull(valve.getDescription());

		valve.setDescription("   ");
		assertNull(valve.getDescription());

		valve.setDescription(null);
		assertNull(valve.getDescription());
	}

	@Test
	void testVisitorCookieConfigurationAndValidation() {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "COOKIE_CONFIG_TEST");

		assertFalse(valve.isVisitorCookieEnabled());
		assertEquals("_adv", valve.getVisitorCookieName());
		assertNull(valve.getVisitorCookieSecret());
		assertEquals(900, valve.getVisitorCookieTtlSeconds());
		assertEquals(0.5f, valve.getVisitorCookieRefreshRatio());
		assertEquals(24, valve.getVisitorCookieSubnetMaskV4());
		assertEquals(64, valve.getVisitorCookieSubnetMaskV6());
		assertEquals("/", valve.getVisitorCookiePath());
		assertEquals("Lax", valve.getVisitorCookieSameSite());
		assertEquals("auto", valve.getVisitorCookieSecure());

		valve.setVisitorCookieEnabled(true);
		valve.setVisitorCookieName("my_cookie");
		valve.setVisitorCookieSecret("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
		valve.setVisitorCookieTtlSeconds(600);
		valve.setVisitorCookieRefreshRatio(0.4f);
		valve.setVisitorCookieSubnetMaskV4(16);
		valve.setVisitorCookieSubnetMaskV6(48);
		valve.setVisitorCookiePath("/app");
		valve.setVisitorCookieSameSite("Strict");
		valve.setVisitorCookieSecure("true");

		assertTrue(valve.isVisitorCookieEnabled());
		assertEquals("my_cookie", valve.getVisitorCookieName());
		assertEquals("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", valve.getVisitorCookieSecret());
		assertEquals(600, valve.getVisitorCookieTtlSeconds());
		assertEquals(0.4f, valve.getVisitorCookieRefreshRatio());
		assertEquals(16, valve.getVisitorCookieSubnetMaskV4());
		assertEquals(48, valve.getVisitorCookieSubnetMaskV6());
		assertNull(valve.getVisitorCookieDomain());
		assertEquals("/app", valve.getVisitorCookiePath());
		assertEquals("Strict", valve.getVisitorCookieSameSite());
		assertEquals("true", valve.getVisitorCookieSecure());
		assertEquals(10, valve.getVisitorCookieMinAgeSeconds());

		valve.setVisitorCookieMinAgeSeconds(30);
		assertEquals(30, valve.getVisitorCookieMinAgeSeconds());
		assertThrows(IllegalArgumentException.class, () -> valve.setVisitorCookieMinAgeSeconds(-1));

		valve.setVisitorCookieDomain("example.com");
		assertEquals("example.com", valve.getVisitorCookieDomain());

		// Test lifecycle exceptions
		valve.setVisitorCookieTtlSeconds(-1);
		assertThrows(LifecycleException.class, valve::initInternal);

		valve.setVisitorCookieTtlSeconds(600);
		valve.setVisitorCookieRefreshRatio(1.5f);
		assertThrows(LifecycleException.class, valve::initInternal);

		valve.setVisitorCookieRefreshRatio(0.5f);
		valve.setVisitorCookieDomain("example domain.com");
		assertThrows(LifecycleException.class, valve::initInternal);
		valve.setVisitorCookieDomain("example/domain.com");
		assertThrows(LifecycleException.class, valve::initInternal);
		valve.setVisitorCookieDomain("example.com; evil");
		assertThrows(LifecycleException.class, valve::initInternal);
		valve.setVisitorCookieDomain("example.com");
		assertDoesNotThrow(valve::initInternal);
	}

	@Test
	void testVisitorCookieDomainAttribute() {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "COOKIE_DOMAIN_TEST");
		valve.setVisitorCookieEnabled(true);
		valve.initVisitorTokenService();

		// Case 1: No domain configured -> Host-only cookie (no Domain attribute)
		String header1 = valve.buildSetCookieHeader(null, "sample_token", 900);
		assertFalse(header1.contains("Domain="), "Host-only cookie must omit Domain attribute: " + header1);

		// Case 2: Domain configured -> Domain attribute included
		valve.setVisitorCookieDomain("example.com");
		String header2 = valve.buildSetCookieHeader(null, "sample_token", 900);
		assertTrue(header2.contains("; Domain=example.com"), "Set-Cookie must include Domain attribute: " + header2);

		// Case 3: Empty string resets to null / host-only
		valve.setVisitorCookieDomain("   ");
		assertNull(valve.getVisitorCookieDomain());
		String header3 = valve.buildSetCookieHeader(null, "sample_token", 900);
		assertFalse(header3.contains("Domain="), "Reset domain must omit Domain attribute: " + header3);
	}

	@Test
	void testVisitorCookieFirstContactAndReturningVisit() throws Exception {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "COOKIE_VISIT_TEST");
		valve.setVisitorCookieEnabled(true);
		valve.setVisitorCookieMinAgeSeconds(0);
		valve.setVisitorCookieSecret("test-secret-shared-between-nodes-12345");
		valve.setVisitorCookieTtlSeconds(900);
		valve.setRelevantPaths("/.*");
		valve.start();

		String clientIp = "192.168.1.100";

		// 1. First contact without cookie
		TestRequest req1 = new TestRequest("/index.html", clientIp);
		TestResponse resp1 = new TestResponse();
		valve.invoke(req1, resp1);

		assertEquals(Boolean.FALSE, req1.getAttribute(AntiDoSValve.RETURNING_VISITOR_ATTRIBUTE_NAME));
		assertEquals(Boolean.TRUE, req1.getAttribute(AntiDoSValve.FIRST_CONTACT_ATTRIBUTE_NAME));
		assertEquals(0, req1.getAttribute(AntiDoSValve.VISITOR_COUNTER_ATTRIBUTE_NAME));

		// Cookie must be issued in response
		assertFalse(resp1.getSetCookies().isEmpty(), "Set-Cookie must be issued on first contact");
		String setCookieHeader = resp1.getSetCookies().get(0);
		assertTrue(setCookieHeader.startsWith("_adv="));
		assertTrue(setCookieHeader.contains("HttpOnly"));
		assertTrue(setCookieHeader.contains("SameSite=Lax"));

		// Extract cookie value
		String cookieVal = setCookieHeader.substring(5, setCookieHeader.indexOf(';'));

		// 2. Returning request with the cookie
		TestRequest req2 = new TestRequest("/api/data", clientIp);
		req2.setCookies(new Cookie[]{new Cookie("_adv", cookieVal)});
		TestResponse resp2 = new TestResponse();
		valve.invoke(req2, resp2);

		assertEquals(Boolean.TRUE, req2.getAttribute(AntiDoSValve.RETURNING_VISITOR_ATTRIBUTE_NAME));
		assertEquals(Boolean.FALSE, req2.getAttribute(AntiDoSValve.FIRST_CONTACT_ATTRIBUTE_NAME));
		assertEquals(1, req2.getAttribute(AntiDoSValve.VISITOR_COUNTER_ATTRIBUTE_NAME));

		// Since token is fresh (< 50% TTL elapsed), no new Set-Cookie should be sent (prevents HTTP/2 race condition)
		assertTrue(resp2.getSetCookies().isEmpty(), "Fresh cookie should not re-issue Set-Cookie");

		// Verify counter recorded the returning visit
		AntiDoSMonitor monitor = valve.provideMonitor();
		AntiDoSSlot slot = monitor.getSlotByKey(monitor.getCurrentSlotKey());
		AntiDoSCounter counter = slot.getCounter(clientIp);
		assertNotNull(counter);
		assertEquals(2, counter.getCount());
		assertEquals(1, counter.getReturningCount());

		valve.stop();
	}

	@Test
	void testVisitorCookieIPMismatchAndTamperedRejection() throws Exception {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "COOKIE_SECURITY_TEST");
		valve.setVisitorCookieEnabled(true);
		valve.setVisitorCookieSecret("test-secret-security-12345");
		valve.setVisitorCookieSubnetMaskV4(24);
		valve.setRelevantPaths("/.*");
		valve.start();

		// Issue cookie to IP 192.168.1.50 (/24 -> 192.168.1.0)
		TestRequest req1 = new TestRequest("/home", "192.168.1.50");
		TestResponse resp1 = new TestResponse();
		valve.invoke(req1, resp1);
		String setCookie = resp1.getSetCookies().get(0);
		String cookieVal = setCookie.substring(5, setCookie.indexOf(';'));

		// 1. Present from different subnet 10.0.0.1 -> must be rejected as returning
		TestRequest reqDifferentSubnet = new TestRequest("/home", "10.0.0.1");
		reqDifferentSubnet.setCookies(new Cookie[]{new Cookie("_adv", cookieVal)});
		TestResponse respDiff = new TestResponse();
		valve.invoke(reqDifferentSubnet, respDiff);

		assertEquals(Boolean.FALSE, reqDifferentSubnet.getAttribute(AntiDoSValve.RETURNING_VISITOR_ATTRIBUTE_NAME));
		assertEquals(Boolean.TRUE, reqDifferentSubnet.getAttribute(AntiDoSValve.FIRST_CONTACT_ATTRIBUTE_NAME));

		// 2. Tampered cookie -> must be rejected
		String tamperedVal = cookieVal.substring(0, cookieVal.length() - 2) + "==";
		TestRequest reqTampered = new TestRequest("/home", "192.168.1.50");
		reqTampered.setCookies(new Cookie[]{new Cookie("_adv", tamperedVal)});
		TestResponse respTampered = new TestResponse();
		valve.invoke(reqTampered, respTampered);

		assertEquals(Boolean.FALSE, reqTampered.getAttribute(AntiDoSValve.RETURNING_VISITOR_ATTRIBUTE_NAME));
		assertEquals(Boolean.TRUE, reqTampered.getAttribute(AntiDoSValve.FIRST_CONTACT_ATTRIBUTE_NAME));

		valve.stop();
	}

	@Test
	void testVisitorContextSharedAcrossUpstreamAndDownstreamValves() throws Exception {
		// Upstream valve (e.g. Host tier) with visitor cookies enabled
		AntiDoSValve upstreamValve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(upstreamValve, "UPSTREAM_HOST_VALVE");
		upstreamValve.setVisitorCookieEnabled(true);
		upstreamValve.setVisitorCookieMinAgeSeconds(0);
		upstreamValve.setVisitorCookieSecret("upstream-secret-99999");
		upstreamValve.setVisitorCookieSubnetMaskV4(24);
		upstreamValve.setVisitorCookieSubnetMaskV6(64);
		upstreamValve.setRelevantPaths("/.*");
		upstreamValve.start();

		// Downstream valve (e.g. Context tier) without visitorCookieEnabled configured
		AntiDoSValve downstreamValve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(downstreamValve, "DOWNSTREAM_CONTEXT_VALVE");
		downstreamValve.setRelevantPaths("/.*");
		downstreamValve.start();

		// Wire downstream valve as next in pipeline
		upstreamValve.setNext(downstreamValve);

		String clientIp = "192.168.1.80";

		// Step 1: Initial request without cookie
		TestRequest req1 = new TestRequest("/app/resource", clientIp);
		TestResponse resp1 = new TestResponse();
		upstreamValve.invoke(req1, resp1);

		AntiDoSVisitorContext ctx1 = (AntiDoSVisitorContext) req1.getAttribute(AntiDoSValve.VISITOR_CONTEXT_ATTRIBUTE_NAME);
		assertNotNull(ctx1, "VISITOR_CONTEXT attribute must be set by upstream valve");
		assertFalse(ctx1.valid());
		assertEquals(0, ctx1.counter());
		assertEquals(24, ctx1.subnetMaskV4());
		assertEquals(64, ctx1.subnetMaskV6());
		assertNotNull(ctx1.subnetBytes());

		// Verify downstream monitor received returningVisitor = false
		AntiDoSMonitor downMon = downstreamValve.provideMonitor();
		AntiDoSCounter downCounter1 = downMon.getSlotByKey(downMon.getCurrentSlotKey()).getCounter(clientIp);
		assertNotNull(downCounter1);
		assertEquals(1, downCounter1.getCount());
		assertEquals(0, downCounter1.getReturningCount());

		// Extract issued cookie
		String setCookie = resp1.getSetCookies().get(0);
		String cookieVal = setCookie.substring(5, setCookie.indexOf(";"));

		// Step 2: Returning request with cookie
		TestRequest req2 = new TestRequest("/app/resource", clientIp);
		req2.setCookies(new Cookie[]{new Cookie("_adv", cookieVal)});
		TestResponse resp2 = new TestResponse();
		upstreamValve.invoke(req2, resp2);

		AntiDoSVisitorContext ctx2 = (AntiDoSVisitorContext) req2.getAttribute(AntiDoSValve.VISITOR_CONTEXT_ATTRIBUTE_NAME);
		assertNotNull(ctx2);
		assertTrue(ctx2.valid(), "VISITOR_CONTEXT must indicate valid returning visitor");
		assertEquals(1, ctx2.counter());

		// Verify downstream monitor automatically recognized returningVisitor = true
		AntiDoSCounter downCounter2 = downMon.getSlotByKey(downMon.getCurrentSlotKey()).getCounter(clientIp);
		assertEquals(2, downCounter2.getCount());
		assertEquals(1, downCounter2.getReturningCount(), "Downstream valve must record returning visit via shared context");

		// Verify downstream status rendering reflects active/inherited visitor tracking
		assertTrue(downstreamValve.isVisitorTrackingActive(), "Downstream valve must report visitor tracking active when upstream has cookie enabled");
		assertEquals("_adv", downstreamValve.getEffectiveVisitorCookieName());
		String downstreamJson = downstreamValve.getStatusRenderer().buildStatusJsonDetails("DOWNSTREAM_CONTEXT_VALVE", null, null, null, null, null, null);
		assertTrue(downstreamJson.contains("\"visitorCookieEnabled\": true"), "Downstream JSON must report visitorCookieEnabled = true");
		assertTrue(downstreamJson.contains("\"visitorCookieInherited\": true"), "Downstream JSON must report visitorCookieInherited = true");
		assertTrue(downstreamJson.contains("\"returningCount\": 1"), "Downstream JSON must report actual returningCount instead of null");

		String downstreamHtml = downstreamValve.getStatusRenderer().buildStatusHtmlDetails("DOWNSTREAM_CONTEXT_VALVE");
		assertTrue(downstreamHtml.contains("Inherited from <strong>UPSTREAM_HOST_VALVE</strong>"), "Downstream HTML must display inherited visitor status");
		assertTrue(downstreamHtml.contains("<th title=\"Requests carrying valid visitor cookie\">Returning</th>"), "Downstream HTML must include Returning column");

		upstreamValve.stop();
		downstreamValve.stop();
	}

	@Test
	void testVisitorCookieUserAgentTrackingAndEnforcement() throws Exception {
		AntiDoSValve valve = new AntiDoSValve();
		valve.setContainer(new org.apache.catalina.core.StandardEngine());
		setValidAntiDoSMonitorconfiguration(valve, "UA_TRACKING_VALVE");
		valve.setVisitorCookieEnabled(true);
		valve.setVisitorCookieMinAgeSeconds(0);
		valve.setVisitorCookieSecret("ua-tracking-test-secret");
		valve.setRelevantPaths("/.*");
		valve.setVisitorCookieEnforceUserAgent(false); // passive tracking mode
		valve.start();

		try {
			String clientIp = "198.51.100.55";
			String uaChrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0";
			String uaScraper = "Python-requests/2.31.0";

			// 1. Initial request from Chrome -> receives cookie
			TestRequest req1 = new TestRequest("/test/endpoint", clientIp);
			req1.setHeader("User-Agent", uaChrome);
			TestResponse resp1 = new TestResponse();
			valve.invoke(req1, resp1);

			assertFalse(resp1.getSetCookies().isEmpty(), "Set-Cookie must be issued");
			String setCookie = resp1.getSetCookies().get(0);
			String cookieVal = setCookie.substring(5, setCookie.indexOf(";"));

			AntiDoSMonitor monitor = valve.provideMonitor();
			AntiDoSCounter counter = monitor.getSlotByKey(monitor.getCurrentSlotKey()).getCounter(clientIp);
			assertNotNull(counter);
			assertEquals(1, counter.getCount());
			assertEquals(0, counter.getReturningCount());
			assertEquals(0, counter.getUaMismatchCount());

			// 2. Returning request with same cookie but DIFFERENT User-Agent (scraper rotation)
			// Mode: visitorCookieEnforceUserAgent = false -> client is still recognized as returning visitor, but mismatch is counted
			TestRequest req2 = new TestRequest("/test/endpoint", clientIp);
			req2.setHeader("User-Agent", uaScraper);
			req2.setCookies(new Cookie[]{new Cookie("_adv", cookieVal)});
			TestResponse resp2 = new TestResponse();
			valve.invoke(req2, resp2);

			AntiDoSVisitorContext ctx2 = (AntiDoSVisitorContext) req2.getAttribute(AntiDoSValve.VISITOR_CONTEXT_ATTRIBUTE_NAME);
			assertNotNull(ctx2);
			assertTrue(ctx2.valid(), "In permissive mode, returning visitor status is retained");
			assertTrue(ctx2.uaMismatch(), "uaMismatch must be detected and flagged in context");

			assertEquals(2, counter.getCount());
			assertEquals(1, counter.getReturningCount());
			assertEquals(1, counter.getUaMismatchCount(), "uaMismatchCount must be incremented");

			// Verify JSON output exposes uaMismatchCount
			String jsonDetails = valve.getStatusRenderer().buildStatusJsonDetails("UA_TRACKING_VALVE", null, null, null, null, null, null);
			assertTrue(jsonDetails.contains("\"uaMismatchCount\": 1"), "JSON status must contain uaMismatchCount");
			assertTrue(jsonDetails.contains("\"visitorCookieEnforceUserAgent\": false"));

			// Verify HTML output displays UA mismatch indicator badge
			String htmlDetails = valve.getStatusRenderer().buildStatusHtmlDetails("UA_TRACKING_VALVE");
			assertTrue(htmlDetails.contains("UA: <code>track-only</code>"));
			assertTrue(htmlDetails.contains("⚠️ UA (1)"), "HTML details must display UA mismatch badge");

			// 3. Switch valve to enforceUserAgent = true
			valve.setVisitorCookieEnforceUserAgent(true);
			assertTrue(valve.isVisitorCookieEnforceUserAgent());

			// Client sends request with the old Chrome cookie but rotated scraper UA
			TestRequest req3 = new TestRequest("/test/endpoint", clientIp);
			req3.setHeader("User-Agent", uaScraper);
			req3.setCookies(new Cookie[]{new Cookie("_adv", cookieVal)});
			TestResponse resp3 = new TestResponse();
			valve.invoke(req3, resp3);

			AntiDoSVisitorContext ctx3 = (AntiDoSVisitorContext) req3.getAttribute(AntiDoSValve.VISITOR_CONTEXT_ATTRIBUTE_NAME);
			assertNotNull(ctx3);
			assertFalse(ctx3.valid(), "In enforce mode, returning visitor status must be rejected on UA mismatch");
			assertTrue(ctx3.uaMismatch(), "uaMismatch must be flagged");

			assertEquals(3, counter.getCount());
			assertEquals(1, counter.getReturningCount(), "Returning count must NOT increase when enforced");
			assertEquals(2, counter.getUaMismatchCount(), "uaMismatchCount must be incremented even in enforce mode");
		} finally {
			valve.stop();
		}
	}

	@Test
	void testVisitorCookieMinAgeGating() throws Exception {
		java.util.concurrent.atomic.AtomicLong simTime = new java.util.concurrent.atomic.AtomicLong(1_700_000_000_000L);
		AntiDoSValve valve = new AntiDoSValve() {
			@Override
			protected long getTimeInMillis() {
				return simTime.get();
			}
		};
		valve.setContainer(new org.apache.catalina.core.StandardEngine());
		setValidAntiDoSMonitorconfiguration(valve, "MIN_AGE_TEST_VALVE");
		valve.setVisitorCookieEnabled(true);
		valve.setVisitorCookieSecret("min-age-test-secret-12345");
		valve.setVisitorCookieTtlSeconds(900);
		valve.setVisitorCookieMinAgeSeconds(10); // 10 seconds age threshold
		valve.setRelevantPaths("/.*");
		valve.start();

		try {
			String clientIp = "192.168.1.150";

			// 1. Initial request (T0) -> receives cookie with counter=1
			TestRequest req1 = new TestRequest("/index.html", clientIp);
			TestResponse resp1 = new TestResponse();
			valve.invoke(req1, resp1);

			assertEquals(Boolean.FALSE, req1.getAttribute(AntiDoSValve.RETURNING_VISITOR_ATTRIBUTE_NAME));
			assertEquals(Boolean.TRUE, req1.getAttribute(AntiDoSValve.FIRST_CONTACT_ATTRIBUTE_NAME));
			assertFalse(resp1.getSetCookies().isEmpty());
			String cookieVal = resp1.getSetCookies().get(0).substring(5, resp1.getSetCookies().get(0).indexOf(';'));

			AntiDoSMonitor monitor = valve.provideMonitor();
			AntiDoSCounter counter = monitor.getSlotByKey(monitor.getCurrentSlotKey()).getCounter(clientIp);
			assertNotNull(counter);
			assertEquals(1, counter.getCount());
			assertEquals(0, counter.getReturningCount());

			// 2. Immediate subrequest after 2 seconds (e.g. asset scraping bot)
			simTime.addAndGet(2000L); // T0 + 2s < 10s
			TestRequest req2 = new TestRequest("/app.js", clientIp);
			req2.setCookies(new Cookie[]{new Cookie("_adv", cookieVal)});
			TestResponse resp2 = new TestResponse();
			valve.invoke(req2, resp2);

			AntiDoSVisitorContext ctx2 = (AntiDoSVisitorContext) req2.getAttribute(AntiDoSValve.VISITOR_CONTEXT_ATTRIBUTE_NAME);
			assertNotNull(ctx2);
			assertFalse(ctx2.valid(), "Token younger than 10s must NOT grant returning-visitor reputation yet");
			assertEquals(1, ctx2.counter(), "Visitor counter is still 1");
			assertEquals(Boolean.FALSE, req2.getAttribute(AntiDoSValve.RETURNING_VISITOR_ATTRIBUTE_NAME));
			assertEquals(Boolean.TRUE, req2.getAttribute(AntiDoSValve.FIRST_CONTACT_ATTRIBUTE_NAME));
			assertEquals(2, counter.getCount());
			assertEquals(0, counter.getReturningCount(), "Returning count must remain 0 for rapid subrequests < 10s");

			// 3. Subsequent request after 11 seconds (genuine human user navigating after reading page)
			simTime.addAndGet(9000L); // T0 + 11s >= 10s
			TestRequest req3 = new TestRequest("/detail.html", clientIp);
			req3.setCookies(new Cookie[]{new Cookie("_adv", cookieVal)});
			TestResponse resp3 = new TestResponse();
			valve.invoke(req3, resp3);

			AntiDoSVisitorContext ctx3 = (AntiDoSVisitorContext) req3.getAttribute(AntiDoSValve.VISITOR_CONTEXT_ATTRIBUTE_NAME);
			assertNotNull(ctx3);
			assertTrue(ctx3.valid(), "Token aged >= 10s must grant returning-visitor reputation");
			assertEquals(1, ctx3.counter());
			assertEquals(Boolean.TRUE, req3.getAttribute(AntiDoSValve.RETURNING_VISITOR_ATTRIBUTE_NAME));
			assertEquals(Boolean.FALSE, req3.getAttribute(AntiDoSValve.FIRST_CONTACT_ATTRIBUTE_NAME));
			assertEquals(3, counter.getCount());
			assertEquals(1, counter.getReturningCount(), "Returning count must increment once age threshold elapsed");
		} finally {
			valve.stop();
		}
	}

	@Test
	void testBlockedRequestSampleCapture() throws Exception {
		AntiDoSValve testValve = new AntiDoSValve();
		testValve.setContainer(new org.apache.catalina.core.StandardEngine());
		testValve.setMonitorName("SAMPLE_CAPTURE_VALVE");
		testValve.setAllowedRequestsPerSlot(2);
		testValve.setNumberOfSlots(5);
		testValve.setSlotLength(60);
		testValve.setMaxIPCacheSize(100);
		testValve.setRelevantPaths(".*");
		testValve.start();

		String attackerIp = "198.51.100.77";

		// Request 1: Allowed
		TestRequest req1 = new TestRequest("/api/test", attackerIp);
		req1.setMethod("GET");
		TestResponse resp1 = new TestResponse();
		testValve.invoke(req1, resp1);
		assertEquals(-1, resp1.getErrorCode());

		// Request 2: Allowed
		TestRequest req2 = new TestRequest("/api/test", attackerIp);
		req2.setMethod("GET");
		TestResponse resp2 = new TestResponse();
		testValve.invoke(req2, resp2);
		assertEquals(-1, resp2.getErrorCode());

		// Counter should not have a sample yet
		AntiDoSMonitor monitor = testValve.provideMonitor();
		AntiDoSCounter counter = monitor.provideCurrentCounter(attackerIp);
		assertNotNull(counter);
		assertNull(counter.getSample());

		// Request 3: Blocked (HTTP 429) -> First blocked request captures the sample!
		TestRequest req3 = new TestRequest("/wp-login.php?action=login", attackerIp);
		req3.setMethod("POST");
		req3.setHeader("User-Agent", "vulnerability-scanner/2.1");
		TestResponse resp3 = new TestResponse();
		testValve.invoke(req3, resp3);
		assertEquals(429, resp3.getErrorCode());

		// Verify sample was captured on counter
		assertNotNull(counter.getSample());
		assertEquals("POST", counter.getSample().method());
		assertEquals("/wp-login.php", counter.getSample().uri()); // query string stripped
		assertEquals("vulnerability-scanner/2.1", counter.getSample().userAgent());

		// Request 4: Subsequent blocked request must NOT overwrite the initial sample
		TestRequest req4 = new TestRequest("/something-else", attackerIp);
		req4.setMethod("GET");
		req4.setHeader("User-Agent", "different-agent");
		TestResponse resp4 = new TestResponse();
		testValve.invoke(req4, resp4);
		assertEquals(429, resp4.getErrorCode());

		assertEquals("POST", counter.getSample().method());
		assertEquals("/wp-login.php", counter.getSample().uri());
		assertEquals("vulnerability-scanner/2.1", counter.getSample().userAgent());

		// Verify status JSON output includes the sample fields
		String jsonDetails = testValve.getStatusRenderer().buildStatusJsonDetails("SAMPLE_CAPTURE_VALVE", "current", 10);
		assertTrue(jsonDetails.contains("\"sampleMethod\": \"POST\""), "JSON must include sampleMethod");
		assertTrue(jsonDetails.contains("\"sampleUri\": \"/wp-login.php\""), "JSON must include sampleUri");
		assertTrue(jsonDetails.contains("\"sampleUserAgent\": \"vulnerability-scanner/2.1\""), "JSON must include sampleUserAgent");

		// Verify HTML status details includes the sample column and content
		String htmlDetails = testValve.getStatusRenderer().buildStatusHtmlDetails("SAMPLE_CAPTURE_VALVE", "tok", "current", 10, 10);
		assertTrue(htmlDetails.contains("<th>Sample</th>"), "HTML must include Sample column header");
		assertTrue(htmlDetails.contains("POST /wp-login.php"), "HTML must include sample method and path");

		testValve.stop();
	}

	@Test
	void testActiveRequestSemanticSamplingInValve() throws Exception {
		AntiDoSValve testValve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(testValve, "SEMANTIC_SAMPLING_VALVE");
		testValve.setAllowedRequestsPerSlot(50);
		testValve.setNumberOfSlots(5);
		testValve.setSlotLength(60);
		testValve.setCollectorIntegration("true");
		testValve.setActiveSampleThreshold(5); // active threshold = 5
		testValve.setRelevantPaths(".*");
		testValve.reloadMonitor();

		try {
			String clientIp = "192.168.50.10";

			// Request 1: HTML content route (Priority 2)
			TestRequest req1 = new TestRequest("/portal/course/catalog", clientIp);
			TestResponse resp1 = new TestResponse();
			testValve.invoke(req1, resp1);

			// Request 2: CSS asset (Priority 0)
			TestRequest req2 = new TestRequest("/static/css/layout.css", clientIp);
			testValve.invoke(req2, new TestResponse());

			// Request 3: JS asset (Priority 0)
			TestRequest req3 = new TestRequest("/static/js/menus.js", clientIp);
			testValve.invoke(req3, new TestResponse());

			// Request 4: Another JS asset (Priority 0)
			TestRequest req4 = new TestRequest("/static/js/bundle.js", clientIp);
			testValve.invoke(req4, new TestResponse());

			// Request 5: Another JS asset that hits threshold = 5 (Priority 0)
			TestRequest req5 = new TestRequest("/static/js/otherAsset.js", clientIp);
			testValve.invoke(req5, new TestResponse());

			AntiDoSMonitor monitor = testValve.provideMonitor();
			AntiDoSCounter counter = monitor.provideCurrentCounter(clientIp);
			assertNotNull(counter);
			assertEquals(5, counter.getCount());

			// Crucial verification: The captured sample MUST be the semantic HTML content route, NOT otherAsset.js!
			AntiDoSCounter.SampleRequest sample = counter.getSample();
			assertNotNull(sample, "Sample must be present");
			assertEquals("GET", sample.method());
			assertEquals("/portal/course/catalog", sample.uri(),
					"Semantic priority sampling must preserve the content URL instead of the 5th JS asset");
			assertEquals(2, sample.semanticCategory());
			assertEquals(8, sample.priority());

			// Request 6: Mutating POST action (Category 3, Unauth cookieless -> Priority 11) -> Strictly higher than Priority 8, must UPGRADE sample!
			TestRequest req6 = new TestRequest("/idp/login", clientIp);
			req6.setMethod("POST");
			testValve.invoke(req6, new TestResponse());

			assertEquals("POST", counter.getSample().method());
			assertEquals("/idp/login", counter.getSample().uri());
			assertEquals(3, counter.getSample().semanticCategory());
			assertEquals(11, counter.getSample().priority());
		} finally {
			testValve.stop();
		}
	}

	@Test
	void testAuthSessionCacheParsingAndHashing() {
		AntiDoSAuthSessionCache cache = new AntiDoSAuthSessionCache(5);
		long now = 1_700_000_000_000L;

		// 1. Deterministic 64-bit hash & distinctness
		long h1 = AntiDoSAuthSessionCache.computeHash("cookie-payload-alpha");
		long h2 = AntiDoSAuthSessionCache.computeHash("cookie-payload-alpha");
		long h3 = AntiDoSAuthSessionCache.computeHash("cookie-payload-beta");
		assertEquals(h1, h2);
		assertTrue(h1 != h3);

		// 2. Parse Set-Cookie with explicit Max-Age
		cache.processSetCookieHeaders(
				java.util.List.of("AUTH_COOKIE=\"encrypted-saml-session-123\"; Path=/; Max-Age=600; Secure; HttpOnly"),
				"AUTH_COOKIE", 900, null, now);
		assertTrue(cache.isValidSession("encrypted-saml-session-123", now + 599_000L));
		assertFalse(cache.isValidSession("encrypted-saml-session-123", now + 601_000L), "Must expire after Max-Age");

		// 3. Parse Set-Cookie without Max-Age (uses fallback TTL = 900s)
		cache.processSetCookieHeaders(
				java.util.List.of("AUTH_COOKIE=fallback-ttl-token; Path=/; HttpOnly"),
				"AUTH_COOKIE", 900, null, now);
		assertTrue(cache.isValidSession("fallback-ttl-token", now + 899_000L));
		assertFalse(cache.isValidSession("fallback-ttl-token", now + 901_000L));

		// 4. Logout invalidation via Max-Age=0
		cache.processSetCookieHeaders(
				java.util.List.of("AUTH_COOKIE=session-to-logout; Path=/; Max-Age=1200"),
				"AUTH_COOKIE", 900, null, now);
		assertTrue(cache.isValidSession("session-to-logout", now));
		cache.processSetCookieHeaders(
				java.util.List.of("AUTH_COOKIE=; Path=/; Max-Age=0"),
				"AUTH_COOKIE", 900, "session-to-logout", now + 1000L);
		assertFalse(cache.isValidSession("session-to-logout", now + 1000L), "Max-Age=0 must invalidate session");

		// 5. Capacity enforcement & local earliest-expiry replacement (maxEntries = 5)
		cache.clear();
		for (int i = 0; i < 10; i++) {
			cache.registerSession("bulk-token-" + i, 900_000L, now + i * 1000L);
		}
		assertEquals(5, cache.getRawSize(), "Cache size must strictly respect maxCapacity");
		assertEquals(5, cache.getActiveSessionCount(now + 10_000L));
		for (int i = 0; i < 5; i++) {
			assertFalse(cache.isValidSession("bulk-token-" + i, now + 10_000L), "Earlier-expiring session " + i + " must be replaced");
		}
		for (int i = 5; i < 10; i++) {
			assertTrue(cache.isValidSession("bulk-token-" + i, now + 10_000L), "Newer session " + i + " must be retained");
		}
	}

	@Test
	void testAuthTrackingConfigurationValidation() {
		// Invalid authTrackingMode
		AntiDoSValve v1 = new AntiDoSValve();
		v1.setContainer(new org.apache.catalina.core.StandardEngine());
		v1.setRelevantPaths(".*");
		v1.setAllowedRequestsPerSlot(10);
		v1.setNumberOfSlots(2);
		v1.setSlotLength(10);
		v1.setMaxIPCacheSize(50);
		v1.setAuthTrackingMode("BEARER_INVALID");
		assertThrows(LifecycleException.class, v1::start);

		// COOKIE mode missing authCookieName
		AntiDoSValve v2 = new AntiDoSValve();
		v2.setContainer(new org.apache.catalina.core.StandardEngine());
		v2.setRelevantPaths(".*");
		v2.setAllowedRequestsPerSlot(10);
		v2.setNumberOfSlots(2);
		v2.setSlotLength(10);
		v2.setMaxIPCacheSize(50);
		v2.setAuthTrackingMode("COOKIE");
		v2.setAuthLoginPaths("/trust");
		assertThrows(LifecycleException.class, v2::start);

		// COOKIE mode missing authLoginPaths
		AntiDoSValve v3 = new AntiDoSValve();
		v3.setContainer(new org.apache.catalina.core.StandardEngine());
		v3.setRelevantPaths(".*");
		v3.setAllowedRequestsPerSlot(10);
		v3.setNumberOfSlots(2);
		v3.setSlotLength(10);
		v3.setMaxIPCacheSize(50);
		v3.setAuthTrackingMode("COOKIE");
		v3.setAuthCookieName("AUTH_COOKIE");
		assertThrows(LifecycleException.class, v3::start);

		// COOKIE mode with invalid regex in authLoginPaths
		AntiDoSValve v4 = new AntiDoSValve();
		v4.setContainer(new org.apache.catalina.core.StandardEngine());
		v4.setRelevantPaths(".*");
		v4.setAllowedRequestsPerSlot(10);
		v4.setNumberOfSlots(2);
		v4.setSlotLength(10);
		v4.setMaxIPCacheSize(50);
		v4.setAuthTrackingMode("COOKIE");
		v4.setAuthCookieName("AUTH_COOKIE");
		v4.setAuthLoginPaths("[unclosed-regex");
		assertThrows(LifecycleException.class, v4::start);
	}

	@Test
	void testAuthTrackingLoginAndCascadeInheritance() throws Exception {
		AntiDoSValve.getSharedAuthSessionCache().clear();

		// Upstream Valve: configured with authTrackingMode="COOKIE", authCookieName="AUTH_COOKIE", authLoginPaths="/trust"
		// Note: /trust is placed in nonRelevantPaths to verify login observation works even on excluded paths!
		AntiDoSValve upstreamValve = new AntiDoSValve();
		upstreamValve.setContainer(new org.apache.catalina.core.StandardEngine());
		upstreamValve.setMonitorName("UPSTREAM_AUTH_VALVE");
		upstreamValve.setRelevantPaths(".*");
		upstreamValve.setNonRelevantPaths("/trust");
		upstreamValve.setAllowedRequestsPerSlot(50);
		upstreamValve.setNumberOfSlots(5);
		upstreamValve.setSlotLength(60);
		upstreamValve.setMaxIPCacheSize(100);
		upstreamValve.setAuthTrackingMode("COOKIE");
		upstreamValve.setAuthCookieName("AUTH_COOKIE");
		upstreamValve.setAuthLoginPaths("/trust");
		upstreamValve.setAuthSessionTtlSeconds(900);
		upstreamValve.setMaxAuthCacheSize(10000);

		// Downstream Valve: no authTrackingMode configured (OFF by default), inherits from upstream
		AntiDoSValve downstreamValve = new AntiDoSValve();
		downstreamValve.setContainer(new org.apache.catalina.core.StandardEngine());
		downstreamValve.setMonitorName("DOWNSTREAM_APP_VALVE");
		downstreamValve.setRelevantPaths("/app/.*");
		downstreamValve.setAllowedRequestsPerSlot(50);
		downstreamValve.setNumberOfSlots(5);
		downstreamValve.setSlotLength(60);
		downstreamValve.setMaxIPCacheSize(100);

		// Wire pipeline: upstream -> downstream -> mock application servlet
		final String validSamlCookie = "SAML_ENCRYPTED_TOKEN_987654321";
		downstreamValve.setNext(new org.apache.catalina.valves.ValveBase() {
			@Override
			public void invoke(Request request, Response response) {
				if ("/trust".equals(request.getRequestURI())) {
					String failParam = request.getParameter("fail");
					if ("true".equals(failParam)) {
						response.setStatus(401);
						response.addHeader("Set-Cookie", "AUTH_COOKIE=should-not-be-trusted; Path=/; Max-Age=900");
					} else {
						response.setStatus(302);
						response.addHeader("Set-Cookie", "AUTH_COOKIE=" + validSamlCookie + "; Path=/; Max-Age=900; HttpOnly; Secure");
					}
				}
			}
		});
		upstreamValve.setNext(downstreamValve);

		upstreamValve.start();
		downstreamValve.start();

		try {
			String clientIp = "198.51.100.42";

			// Step 1: Unauthenticated request to /app/dashboard
			TestRequest req1 = new TestRequest("/app/dashboard", clientIp);
			TestResponse resp1 = new TestResponse();
			upstreamValve.invoke(req1, resp1);

			assertEquals(Boolean.FALSE, req1.getAttribute(AntiDoSValve.AUTHENTICATED_ATTRIBUTE_NAME));
			AntiDoSCounter upCounter = upstreamValve.provideMonitor().provideCurrentCounter(clientIp);
			AntiDoSCounter downCounter = downstreamValve.provideMonitor().provideCurrentCounter(clientIp);
			assertEquals(1, upCounter.getCount());
			assertEquals(0, upCounter.getAuthenticatedCount());
			assertEquals(1, downCounter.getCount());
			assertEquals(0, downCounter.getAuthenticatedCount());

			// Step 2: Failed login attempt on /trust (HTTP 401) -> Set-Cookie must be ignored
			TestRequest reqFailLogin = new TestRequest("/trust", clientIp);
			reqFailLogin.setParameter("fail", "true");
			TestResponse respFailLogin = new TestResponse();
			upstreamValve.invoke(reqFailLogin, respFailLogin);
			assertEquals(0, AntiDoSValve.getSharedAuthSessionCache().getRawSize(), "401 response must not register auth cookie");

			// Step 3: Successful SSO callback on /trust (HTTP 302 with Set-Cookie: AUTH_COOKIE=...)
			TestRequest reqLogin = new TestRequest("/trust", clientIp);
			TestResponse respLogin = new TestResponse();
			upstreamValve.invoke(reqLogin, respLogin);
			assertEquals(1, AntiDoSValve.getSharedAuthSessionCache().getRawSize(), "302 response on /trust must register AUTH_COOKIE hash");

			// Step 4: Subsequent request with valid AUTH_COOKIE cookie -> recognized by both upstream & downstream valves
			TestRequest reqAuth = new TestRequest("/app/dashboard", clientIp);
			reqAuth.setCookies(new Cookie[]{new Cookie("AUTH_COOKIE", validSamlCookie)});
			TestResponse respAuth = new TestResponse();
			upstreamValve.invoke(reqAuth, respAuth);

			assertEquals(Boolean.TRUE, reqAuth.getAttribute(AntiDoSValve.AUTHENTICATED_ATTRIBUTE_NAME));
			assertEquals(2, upCounter.getCount());
			assertEquals(1, upCounter.getAuthenticatedCount());
			assertEquals(1L, upstreamValve.provideMonitor().getTotalAuthenticatedRequests());
			assertEquals(2, downCounter.getCount());
			assertEquals(1, downCounter.getAuthenticatedCount(), "Downstream valve must inherit authenticated status");
			assertEquals(1L, downstreamValve.provideMonitor().getTotalAuthenticatedRequests());

			// Step 5: Forged/unknown AUTH_COOKIE cookie -> must NOT be counted as authenticated
			TestRequest reqForged = new TestRequest("/app/dashboard", clientIp);
			reqForged.setCookies(new Cookie[]{new Cookie("AUTH_COOKIE", "FORGED_COOKIE_VALUE")});
			TestResponse respForged = new TestResponse();
			upstreamValve.invoke(reqForged, respForged);

			assertEquals(Boolean.FALSE, reqForged.getAttribute(AntiDoSValve.AUTHENTICATED_ATTRIBUTE_NAME));
			assertEquals(3, upCounter.getCount());
			assertEquals(1, upCounter.getAuthenticatedCount(), "Forged cookie must not increment authenticatedCount");

			// Step 6: Verify Status Renderer HTML & JSON output for both upstream and downstream valves
			assertTrue(upstreamValve.isAuthTrackingActive());
			assertTrue(downstreamValve.isAuthTrackingActive());
			assertEquals(upstreamValve, downstreamValve.getInheritedAuthTrackingValve());

			String downJson = downstreamValve.getStatusRenderer().buildStatusJsonDetails("DOWNSTREAM_APP_VALVE", null, null, null, null, null, null);
			assertTrue(downJson.contains("\"authTrackingEnabled\": true"));
			assertTrue(downJson.contains("\"authTrackingInherited\": true"));
			assertTrue(downJson.contains("\"authTrackingMode\": \"COOKIE\""));
			assertTrue(downJson.contains("\"authCookieName\": \"AUTH_COOKIE\""));
			assertTrue(downJson.contains("\"authenticatedCount\": 1"));
			assertTrue(downJson.contains("\"totalAuthenticatedRequests\": 1"));

			String downHtml = downstreamValve.getStatusRenderer().buildStatusHtmlDetails("DOWNSTREAM_APP_VALVE");
			assertTrue(downHtml.contains("Inherited from <strong>UPSTREAM_AUTH_VALVE</strong>"));
			assertTrue(downHtml.contains("<th title=\"Requests carrying valid authenticated login session\">Authenticated</th>"));
		} finally {
			upstreamValve.stop();
			downstreamValve.stop();
			AntiDoSValve.getSharedAuthSessionCache().clear();
		}
	}

	@Test
	void testRelevantAuthScopeConfigurationAndValidation() {
		AntiDoSValve v = new AntiDoSValve();
		assertEquals(AntiDoSValve.RELEVANT_AUTH_SCOPE_ALL, v.getRelevantAuthScope());
		assertTrue(v.isRelevantAuthScopeValid());

		v.setRelevantAuthScope(" aUTHENTICATED_ONLY");
		assertEquals(AntiDoSValve.RELEVANT_AUTH_SCOPE_AUTHENTICATED_ONLY, v.getRelevantAuthScope());
		assertTrue(v.isRelevantAuthScopeValid());

		v.setRelevantAuthScope("UNAUTHENTICATED_only ");
		assertEquals(AntiDoSValve.RELEVANT_AUTH_SCOPE_UNAUTHENTICATED_ONLY, v.getRelevantAuthScope());
		assertTrue(v.isRelevantAuthScopeValid());

		v.setRelevantAuthScope("all");
		assertEquals(AntiDoSValve.RELEVANT_AUTH_SCOPE_ALL, v.getRelevantAuthScope());
		assertTrue(v.isRelevantAuthScopeValid());

		v.setRelevantAuthScope("   ");
		assertEquals(AntiDoSValve.RELEVANT_AUTH_SCOPE_ALL, v.getRelevantAuthScope());

		v.setRelevantAuthScope("INVALID_SCOPE");
		assertEquals("INVALID_SCOPE", v.getRelevantAuthScope());
		assertFalse(v.isRelevantAuthScopeValid());

		v.setContainer(new org.apache.catalina.core.StandardEngine());
		v.setRelevantPaths(".*");
		v.setAllowedRequestsPerSlot(10);
		v.setNumberOfSlots(2);
		v.setSlotLength(10);
		v.setMaxIPCacheSize(50);
		assertThrows(LifecycleException.class, v::start);
	}

	@Test
	void testRelevantAuthScopeFiltering() {
		AntiDoSValve v = new AntiDoSValve();
		v.setMonitorName("RELEVANT_AUTH_SCOPE_FILTER_TEST");
		v.setAllowedRequestsPerSlot(1);
		v.setNumberOfSlots(2);
		v.setSlotLength(60);
		v.setMaxIPCacheSize(50);
		v.setRelevantPaths(".*");
		v.reloadMonitor();

		// Default (ALL): monitors and blocks regardless of auth
		v.setRelevantAuthScope(AntiDoSValve.RELEVANT_AUTH_SCOPE_ALL);
		assertTrue(v.isRequestAllowed("10.0.0.1", "/api/test", false, false));
		assertFalse(v.isRequestAllowed("10.0.0.1", "/api/test", false, false), "Limit exceeded: should be blocked");
		assertFalse(v.isRequestAllowed("10.0.0.1", "/api/test", false, true), "Limit exceeded: should be blocked even when authenticated");

		// AUTHENTICATED_ONLY: unauthenticated requests bypass completely without counting
		v.reloadMonitor();
		v.setRelevantAuthScope(AntiDoSValve.RELEVANT_AUTH_SCOPE_AUTHENTICATED_ONLY);
		for (int i = 0; i < 10; i++) {
			assertTrue(v.isRequestAllowed("10.0.0.2", "/api/test", false, false), "Unauthenticated request should bypass AUTHENTICATED_ONLY valve");
		}
		// Counter should not have incremented for unauthenticated requests
		assertNull(v.provideMonitor().provideCurrentCounter("10.0.0.2"), "Bypassed requests must not create counters");

		// Authenticated requests are counted and enforced
		assertTrue(v.isRequestAllowed("10.0.0.2", "/api/test", false, true), "First authenticated request allowed");
		assertFalse(v.isRequestAllowed("10.0.0.2", "/api/test", false, true), "Second authenticated request exceeds limit and is blocked");

		// UNAUTHENTICATED_ONLY: authenticated requests bypass completely without counting
		v.reloadMonitor();
		v.setRelevantAuthScope(AntiDoSValve.RELEVANT_AUTH_SCOPE_UNAUTHENTICATED_ONLY);
		for (int i = 0; i < 10; i++) {
			assertTrue(v.isRequestAllowed("10.0.0.3", "/api/test", false, true), "Authenticated request should bypass UNAUTHENTICATED_ONLY valve");
		}
		assertNull(v.provideMonitor().provideCurrentCounter("10.0.0.3"), "Bypassed requests must not create counters");

		// Unauthenticated requests are counted and enforced
		assertTrue(v.isRequestAllowed("10.0.0.3", "/api/test", false, false), "First unauthenticated request allowed");
		assertFalse(v.isRequestAllowed("10.0.0.3", "/api/test", false, false), "Second unauthenticated request exceeds limit and is blocked");
	}

	@Test
	void testTieredRateLimitingWithCascadedValves() throws Exception {
		AntiDoSValve.getSharedAuthSessionCache().clear();

		// Valve 1 (Public / Anonymous): strict limit (2 req/slot), observes /trust login cookie, only monitors unauthenticated users
		AntiDoSValve anonValve = new AntiDoSValve();
		anonValve.setContainer(new org.apache.catalina.core.StandardEngine());
		anonValve.setMonitorName("ANON_VALVE");
		anonValve.setRelevantPaths(".*");
		anonValve.setNonRelevantPaths("/trust");
		anonValve.setAllowedRequestsPerSlot(2);
		anonValve.setNumberOfSlots(5);
		anonValve.setSlotLength(60);
		anonValve.setMaxIPCacheSize(50);
		anonValve.setAuthTrackingMode("COOKIE");
		anonValve.setAuthCookieName("AUTH_COOKIE");
		anonValve.setAuthLoginPaths("/trust");
		anonValve.setRelevantAuthScope("UNAUTHENTICATED_ONLY");

		// Valve 2 (Customer / Authenticated): generous limit (5 req/slot), only monitors authenticated users
		AntiDoSValve authValve = new AntiDoSValve();
		authValve.setContainer(new org.apache.catalina.core.StandardEngine());
		authValve.setMonitorName("AUTH_VALVE");
		authValve.setRelevantPaths(".*");
		authValve.setAllowedRequestsPerSlot(5);
		authValve.setNumberOfSlots(5);
		authValve.setSlotLength(60);
		authValve.setMaxIPCacheSize(50);
		authValve.setRelevantAuthScope("AUTHENTICATED_ONLY");

		final String userCookieVal = "VALID_USER_TOKEN_ABCD1234";
		authValve.setNext(new org.apache.catalina.valves.ValveBase() {
			@Override
			public void invoke(Request request, Response response) {
				if ("/trust".equals(request.getRequestURI())) {
					response.setStatus(200);
					response.addHeader("Set-Cookie", "AUTH_COOKIE=" + userCookieVal + "; Path=/; Max-Age=900");
				}
			}
		});
		anonValve.setNext(authValve);

		anonValve.start();
		authValve.start();

		try {
			String ip = "198.51.100.88";

			// 1. Two unauthenticated requests pass Anon valve (2 allowed) and skip Auth valve
			TestRequest req1 = new TestRequest("/search", ip);
			TestResponse resp1 = new TestResponse();
			anonValve.invoke(req1, resp1);
			assertEquals(200, resp1.getStatus());

			TestRequest req2 = new TestRequest("/search", ip);
			TestResponse resp2 = new TestResponse();
			anonValve.invoke(req2, resp2);
			assertEquals(200, resp2.getStatus());

			// 2. Third unauthenticated request is blocked by Anon valve (HTTP 429)
			TestRequest req3 = new TestRequest("/search", ip);
			TestResponse resp3 = new TestResponse();
			anonValve.invoke(req3, resp3);
			assertEquals(429, resp3.getStatus(), "3rd unauthenticated request must be blocked by ANON_VALVE");

			// 3. User authenticates via /trust (which is in nonRelevantPaths so it is allowed through)
			TestRequest reqLogin = new TestRequest("/trust", ip);
			TestResponse respLogin = new TestResponse();
			anonValve.invoke(reqLogin, respLogin);
			assertEquals(200, respLogin.getStatus());
			assertEquals(1, AntiDoSValve.getSharedAuthSessionCache().getRawSize());

			// 4. Now sending authenticated requests:
			// ANON_VALVE ignores them because relevantAuthScope="UNAUTHENTICATED_ONLY"
			// AUTH_VALVE enforces its own 5-request limit
			for (int i = 1; i <= 5; i++) {
				TestRequest reqAuth = new TestRequest("/search", ip);
				reqAuth.setCookies(new Cookie[]{new Cookie("AUTH_COOKIE", userCookieVal)});
				TestResponse respAuth = new TestResponse();
				anonValve.invoke(reqAuth, respAuth);
				assertEquals(200, respAuth.getStatus(), "Authenticated request #" + i + " must pass under AUTH_VALVE's 5-request limit");
			}

			// 5. 6th authenticated request exceeds AUTH_VALVE's 5-request limit -> blocked by AUTH_VALVE
			TestRequest reqAuthBlocked = new TestRequest("/search", ip);
			reqAuthBlocked.setCookies(new Cookie[]{new Cookie("AUTH_COOKIE", userCookieVal)});
			TestResponse respAuthBlocked = new TestResponse();
			anonValve.invoke(reqAuthBlocked, respAuthBlocked);
			assertEquals(429, respAuthBlocked.getStatus(), "6th authenticated request must be blocked by AUTH_VALVE");

			// 6. JSON output verification
			String overviewJson = anonValve.getStatusRenderer().buildStatusJson(null);
			assertTrue(overviewJson.contains("\"relevantAuthScope\": \"UNAUTHENTICATED_ONLY\""));
			assertTrue(overviewJson.contains("\"relevantAuthScope\": \"AUTHENTICATED_ONLY\""));
		} finally {
			anonValve.stop();
			authValve.stop();
			AntiDoSValve.getSharedAuthSessionCache().clear();
		}
	}

	@Test
	void testTrackAlwaysForbiddenInMonitorConfiguration() {
		AntiDoSValve valve = new AntiDoSValve();
		assertFalse(valve.isTrackAlwaysForbiddenInMonitor(), "Default must be false");

		valve.setTrackAlwaysForbiddenInMonitor(true);
		assertTrue(valve.isTrackAlwaysForbiddenInMonitor());

		valve.setTrackAlwaysForbiddenInMonitor("false");
		assertFalse(valve.isTrackAlwaysForbiddenInMonitor());

		valve.setTrackAlwaysForbiddenInMonitor("true");
		assertTrue(valve.isTrackAlwaysForbiddenInMonitor());

		valve.setTrackAlwaysForbiddenInMonitor(null);
		assertTrue(valve.isTrackAlwaysForbiddenInMonitor(), "null string setter should not mutate state");
	}

	@Test
	void testTrackAlwaysForbiddenInMonitorBehavior() {
		AntiDoSValve valve = new AntiDoSValve();
		valve.setMonitorName("ALWAYS_FORBIDDEN_BEHAVIOR_TEST");
		setValidAntiDoSMonitorconfiguration(valve, "ALWAYS_FORBIDDEN_BEHAVIOR_TEST");
		valve.setAlwaysForbiddenIPs("198\\.51\\.100\\..*");
		valve.setRelevantPaths(".*");

		// Case A: trackAlwaysForbiddenInMonitor = false (default)
		assertFalse(valve.isTrackAlwaysForbiddenInMonitor());
		assertFalse(valve.isRequestAllowed("198.51.100.1", "/api/test"));
		assertEquals(1, valve.getAlwaysForbiddenBlockedRequests());
		assertFalse(valve.isIPAddressCurrentlyBlocked("198.51.100.1"), "Should not be tracked in monitor");
		assertNull(valve.provideMonitor().provideCurrentCounter("198.51.100.1"));

		// Case B: trackAlwaysForbiddenInMonitor = true
		valve.setTrackAlwaysForbiddenInMonitor(true);
		assertFalse(valve.isRequestAllowed("198.51.100.1", "/api/test"));
		assertEquals(2, valve.getAlwaysForbiddenBlockedRequests());
		assertTrue(valve.isIPAddressCurrentlyBlocked("198.51.100.1"), "Must now be tracked and blocked in monitor");

		AntiDoSCounter counter = valve.provideMonitor().provideCurrentCounter("198.51.100.1");
		assertNotNull(counter);
		assertTrue(counter.isLocked());
		assertEquals(1, counter.getCount());
		assertEquals(0, counter.getRetainedCounts());

		// Second request increments counter in monitor
		assertFalse(valve.isRequestAllowed("198.51.100.1", "/api/test"));
		assertEquals(3, valve.getAlwaysForbiddenBlockedRequests());
		assertEquals(2, counter.getCount());

		// Innocent IP not matching alwaysForbiddenIPs is allowed and not blocked
		assertTrue(valve.isRequestAllowed("192.168.1.1", "/api/test"));
		assertFalse(valve.isIPAddressCurrentlyBlocked("192.168.1.1"));
	}

	@Test
	void testTrackAlwaysForbiddenInMonitorInvokeAndSampleRecording() throws Exception {
		AntiDoSValve valve = new AntiDoSValve();
		valve.setContainer(new org.apache.catalina.core.StandardEngine());
		valve.setMonitorName("INVOKE_ALWAYS_FORBIDDEN_TEST");
		valve.setAlwaysForbiddenIPs("198\\.51\\.100\\..*");
		valve.setTrackAlwaysForbiddenInMonitor(true);
		valve.setRelevantPaths(".*");
		valve.setAllowedRequestsPerSlot(50);
		valve.setNumberOfSlots(5);
		valve.setSlotLength(60);
		valve.setMaxIPCacheSize(50);
		valve.reloadMonitor();

		valve.start();
		try {
			TestRequest req = new TestRequest("/secret/attack", "198.51.100.5");
			req.setMethod("POST");
			req.headers.put("User-Agent", "AttackBot/1.0");
			TestResponse resp = new TestResponse();

			valve.invoke(req, resp);
			assertEquals(429, resp.getErrorCode(), "Request from alwaysForbiddenIP must be blocked with HTTP 429");

			// Check monitor status
			assertTrue(valve.isIPAddressCurrentlyBlocked("198.51.100.5"));
			AntiDoSCounter c = valve.provideMonitor().provideCurrentCounter("198.51.100.5");
			assertNotNull(c);
			assertEquals(1, c.getCount());
			assertNotNull(c.getSample());
			assertEquals("POST", c.getSample().method());
			assertEquals("/secret/attack", c.getSample().uri());
			assertEquals("AttackBot/1.0", c.getSample().userAgent());

			// Check status JSON details
			String detailsJson = valve.getStatusRenderer().buildStatusJsonDetails("INVOKE_ALWAYS_FORBIDDEN_TEST");
			assertTrue(detailsJson.contains("\"alwaysForbiddenIPs\": \"198\\\\.51\\\\.100\\\\..*\""));
			assertTrue(detailsJson.contains("\"trackAlwaysForbiddenInMonitor\": true"));
			assertTrue(detailsJson.contains("\"key\": \"198.51.100.5\""));
			assertTrue(detailsJson.contains("\"sampleUri\": \"/secret/attack\""));
			assertTrue(detailsJson.contains("\"sampleMethod\": \"POST\""));
			assertTrue(detailsJson.contains("\"sampleUserAgent\": \"AttackBot/1.0\""));
			// Effective limit for always-forbidden IP must be 0
			assertTrue(detailsJson.contains("\"limit\": 0"));

			// Check status HTML details
			String detailsHtml = valve.getStatusRenderer().buildStatusHtmlDetails("INVOKE_ALWAYS_FORBIDDEN_TEST", null);
			assertTrue(detailsHtml.contains("Track Always Forbidden in Monitor"));
			assertTrue(detailsHtml.contains("ENABLED"));
			assertTrue(detailsHtml.contains("0 (Always Forbidden)"));
		} finally {
			valve.stop();
		}
	}

	@Test
	void testCounterScopeConfigurationValidation() throws Exception {
		AntiDoSValve valve = new AntiDoSValve();
		assertEquals(AntiDoSValve.COUNTER_SCOPE_CLIENT, valve.getCounterScope());
		assertTrue(valve.isCounterScopeValid());
		assertFalse(valve.isGlobalCounterScope());

		valve.setCounterScope("global");
		assertEquals(AntiDoSValve.COUNTER_SCOPE_GLOBAL, valve.getCounterScope());
		assertTrue(valve.isCounterScopeValid());
		assertTrue(valve.isGlobalCounterScope());

		valve.setCounterScope("   ");
		assertEquals(AntiDoSValve.COUNTER_SCOPE_CLIENT, valve.getCounterScope());

		valve.setCounterScope(null);
		assertEquals(AntiDoSValve.COUNTER_SCOPE_CLIENT, valve.getCounterScope());

		valve.setCounterScope("INVALID_SCOPE");
		assertFalse(valve.isCounterScopeValid());
		valve.setContainer(new org.apache.catalina.core.StandardEngine());
		valve.setMonitorName("INVALID_COUNTER_SCOPE_TEST");
		setValidAntiDoSMonitorconfiguration(valve, "INVALID_COUNTER_SCOPE_TEST");

		LifecycleException thrown = assertThrows(LifecycleException.class, valve::init);
		assertTrue(thrown.getMessage().contains("counterScope is invalid"));
	}

	@Test
	void testGlobalCounterScopeSharedAcrossIpv4AndIpv6WithExemptionsAndStatus() throws Exception {
		AntiDoSValve.clearActiveValves();
		AntiDoSValve valve = new AntiDoSValve();
		valve.setContainer(new org.apache.catalina.core.StandardEngine());
		valve.setMonitorName("GLOBAL_CAP_TEST");
		valve.setCounterScope("GLOBAL");
		valve.setIpv4SubnetMask(24);
		valve.setIpv6SubnetMask(64);
		valve.setAlwaysAllowPrivateIPs(true);
		valve.setAlwaysAllowedIPs("198\\.51\\.100\\.99");
		valve.setRelevantPaths("/portal/.*");
		valve.setNonRelevantPaths("/portal/health");
		valve.setCollectorIntegration("true");
		valve.setAllowedRequestsPerSlot(3);
		valve.setNumberOfSlots(5);
		valve.setSlotLength(60);
		valve.setShareOfRetainedFormerRequests(0);
		valve.setMaxIPCacheSize(10);
		valve.setMaxBlockedIPCacheSize(10);
		valve.reloadMonitor();
		valve.start();

		try {
			assertFalse(valve.isSubnetAggregationActive(), "Subnet aggregation must be inactive in GLOBAL mode");
			assertEquals(AntiDoSValve.GLOBAL_COUNTER_KEY, valve.resolveCounterName("203.0.113.10"));
			assertEquals(AntiDoSValve.GLOBAL_COUNTER_KEY, valve.resolveCounterName("2001:db8::1"));

			// Private IP & alwaysAllowedIP & nonRelevantPath must bypass GLOBAL counter
			assertTrue(valve.isRequestAllowed("10.0.0.5", "/portal/home"));
			assertTrue(valve.isRequestAllowed("198.51.100.99", "/portal/home"));
			assertTrue(valve.isRequestAllowed("203.0.113.1", "/portal/health"));
			assertNull(valve.provideMonitor().provideCurrentCounter(AntiDoSValve.GLOBAL_COUNTER_KEY));

			// Distinct IPv4 and IPv6 clients share the single GLOBAL:ALL quota of 3 requests
			TestRequest req1 = new TestRequest("/portal/a", "198.51.100.1");
			req1.headers.put("User-Agent", "BotAlpha/1.0");
			TestResponse resp1 = new TestResponse();
			valve.invoke(req1, resp1);
			assertEquals(200, resp1.getStatus());

			TestRequest req2 = new TestRequest("/portal/b", "203.0.113.5");
			req2.headers.put("User-Agent", "BotBeta/2.0");
			TestResponse resp2 = new TestResponse();
			valve.invoke(req2, resp2);
			assertEquals(200, resp2.getStatus());

			TestRequest req3 = new TestRequest("/portal/c", "2001:db8:abcd::9");
			req3.headers.put("User-Agent", "BotGamma/3.0");
			TestResponse resp3 = new TestResponse();
			valve.invoke(req3, resp3);
			assertEquals(200, resp3.getStatus());

			// 4th request from a brand-new IPv4 address exceeds the global cap -> 429
			TestRequest req4 = new TestRequest("/portal/login", "192.0.2.44");
			req4.headers.put("User-Agent", "Scraper/4.0");
			TestResponse resp4 = new TestResponse();
			valve.invoke(req4, resp4);
			assertEquals(429, resp4.getErrorCode());

			// Even after global counter is locked, private/whitelisted/non-relevant remain allowed
			assertTrue(valve.isRequestAllowed("10.0.0.5", "/portal/home"));
			assertTrue(valve.isRequestAllowed("198.51.100.99", "/portal/home"));
			assertTrue(valve.isRequestAllowed("203.0.113.1", "/portal/health"));

			AntiDoSCounter counter = valve.provideMonitor().provideCurrentCounter(AntiDoSValve.GLOBAL_COUNTER_KEY);
			assertNotNull(counter);
			assertTrue(counter.isLocked());
			assertEquals(4, counter.getCount());
			assertEquals(4, counter.getDistinctClients());
			assertEquals(4, counter.getDistinctUserAgents());

			String overviewJson = valve.getStatusRenderer().buildStatusJson("GLOBAL_CAP_TEST");
			assertTrue(overviewJson.contains("\"counterScope\": \"GLOBAL\""));

			String detailsJson = valve.getStatusRenderer().buildStatusJsonDetails("GLOBAL_CAP_TEST");
			assertTrue(detailsJson.contains("\"counterScope\": \"GLOBAL\""));
			assertTrue(detailsJson.contains("\"key\": \"GLOBAL:ALL\""));

			String overviewHtml = valve.getStatusRenderer().buildStatusHtml("GLOBAL_CAP_TEST", null);
			assertTrue(overviewHtml.contains("COUNTER SCOPE: GLOBAL"));
			assertTrue(overviewHtml.contains("GLOBAL:ALL"));

			String detailsHtml = valve.getStatusRenderer().buildStatusHtmlDetails("GLOBAL_CAP_TEST", null);
			assertTrue(detailsHtml.contains("COUNTER SCOPE: GLOBAL"));
			assertTrue(detailsHtml.contains("GLOBAL:ALL"));
			assertTrue(detailsHtml.contains("Distinct IPs"));
		} finally {
			valve.stop();
			AntiDoSValve.clearActiveValves();
		}
	}

	private static class TestRequest extends Request {
		private final String testUri;
		private final String testRemoteAddr;
		private final Map<String, String> params = new HashMap<>();
		private final Map<String, String> headers = new HashMap<>();
		private final Map<String, Object> attributes = new HashMap<>();
		private Cookie[] cookies = null;
		private String method = "GET";

		TestRequest(String uri, String remoteAddr) {
			super(new Connector());
			this.testUri = uri;
			this.testRemoteAddr = remoteAddr;
		}

		@Override
		public String getMethod() {
			return method;
		}

		void setMethod(String method) {
			this.method = method;
		}

		@Override
		public String getRequestURI() {
			return testUri;
		}

		@Override
		public String getRemoteAddr() {
			return testRemoteAddr;
		}

		@Override
		public String getParameter(String name) {
			return params.get(name);
		}

		void setParameter(String name, String value) {
			params.put(name, value);
		}

		@Override
		public String getHeader(String name) {
			return headers.get(name);
		}

		void setHeader(String name, String value) {
			headers.put(name, value);
		}

		@Override
		public void setAttribute(String name, Object value) {
			attributes.put(name, value);
		}

		@Override
		public Object getAttribute(String name) {
			return attributes.get(name);
		}

		@Override
		public Cookie[] getCookies() {
			return cookies;
		}

		void setCookies(Cookie[] cookies) {
			this.cookies = cookies;
		}
	}

	private static class TestResponse extends Response {
		private int errorCode = -1;
		private int statusCode = 200;
		private final StringWriter sw = new StringWriter();
		private final PrintWriter pw = new PrintWriter(sw);
		private final Map<String, String> headers = new HashMap<>();
		private final List<String> setCookies = new ArrayList<>();

		TestResponse() {
			super();
		}

		@Override
		public void setStatus(int status) {
			this.statusCode = status;
		}

		@Override
		public int getStatus() {
			return errorCode != -1 ? errorCode : statusCode;
		}

		@Override
		public void sendError(int status) {
			this.errorCode = status;
		}

		@Override
		public void sendError(int status, String message) {
			this.errorCode = status;
		}

		@Override
		public void setContentType(String type) {
		}

		@Override
		public void setCharacterEncoding(String charset) {
		}

		@Override
		public void setHeader(String name, String value) {
			if ("Set-Cookie".equalsIgnoreCase(name)) {
				setCookies.clear();
				setCookies.add(value);
			}
			headers.put(name, value);
		}

		@Override
		public void addHeader(String name, String value) {
			if ("Set-Cookie".equalsIgnoreCase(name)) {
				setCookies.add(value);
			}
			headers.put(name, value);
		}

		@Override
		public java.util.Collection<String> getHeaders(String name) {
			if ("Set-Cookie".equalsIgnoreCase(name)) {
				return setCookies;
			}
			String v = headers.get(name);
			return v != null ? java.util.Collections.singletonList(v) : java.util.Collections.emptyList();
		}

		List<String> getSetCookies() {
			return setCookies;
		}

		@Override
		public String getHeader(String name) {
			return headers.get(name);
		}

		@Override
		public PrintWriter getWriter() {
			return pw;
		}

		String getOutput() {
			pw.flush();
			return sw.toString();
		}

		int getErrorCode() {
			return errorCode;
		}
	}

	@Test
	void testActiveSampleThresholdConfigurationAndSampling() throws Exception {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "ACTIVE_SAMPLE_TEST");
		valve.setRelevantPaths("/api/.*");
		valve.setAllowedRequestsPerSlot(100);
		valve.setActiveSampleThreshold(3);
		valve.setCollectorIntegration("true");
		valve.reloadMonitor();

		assertEquals(3, valve.getActiveSampleThreshold());
		assertTrue(valve.isExtendedMetricsActive());

		// 1st request -> below threshold (count = 1)
		TestRequest req1 = new TestRequest("/api/data", "198.51.100.10");
		req1.setMethod("GET");
		req1.setHeader("User-Agent", "TestBot/1.0");
		TestResponse resp1 = new TestResponse();
		valve.invoke(req1, resp1);

		AntiDoSCounter counter = valve.provideMonitor().provideCurrentCounter("198.51.100.10");
		assertNotNull(counter);
		assertEquals(1, counter.getCount());
		// Candidate is tracked in counter from request 1
		assertNotNull(counter.getSample());
		assertEquals("GET", counter.getSample().method());
		assertEquals("/api/data", counter.getSample().uri());
		// Status JSON does not expose sample below activeSampleThreshold
		AntiDoSStatusRenderer rendererBelow = new AntiDoSStatusRenderer(valve);
		String jsonBelow = rendererBelow.buildStatusJsonDetails("ACTIVE_SAMPLE_TEST");
		assertFalse(jsonBelow.contains("\"sampleMethod\""), "Sample should not be exposed in JSON below active threshold");

		// 2nd request -> below threshold (count = 2) with lower priority asset
		TestRequest req2 = new TestRequest("/api/style.css", "198.51.100.10");
		req2.setMethod("GET");
		req2.setHeader("User-Agent", "TestBot/1.0");
		TestResponse resp2 = new TestResponse();
		valve.invoke(req2, resp2);
		assertEquals(2, counter.getCount());
		// Candidate remains higher-priority /api/data
		assertEquals("/api/data", counter.getSample().uri());

		// 3rd request -> hits threshold (count = 3)
		TestRequest req3 = new TestRequest("/api/data?id=123", "198.51.100.10");
		req3.setMethod("POST");
		req3.setHeader("User-Agent", "TestBot/2.0");
		TestResponse resp3 = new TestResponse();
		valve.invoke(req3, resp3);
		assertEquals(3, counter.getCount());
		assertNotNull(counter.getSample(), "Sample should be captured when active threshold is reached");
		assertEquals("POST", counter.getSample().method());
		assertEquals("/api/data", counter.getSample().uri());
		assertEquals("TestBot/2.0", counter.getSample().userAgent());

		// Render details JSON and verify sample is present in topActiveClients
		AntiDoSStatusRenderer renderer = new AntiDoSStatusRenderer(valve);
		String json = renderer.buildStatusJsonDetails("ACTIVE_SAMPLE_TEST");
		assertTrue(json.contains("\"activeSampleThreshold\": 3"));
		assertTrue(json.contains("\"sampleMethod\": \"POST\""));
		assertTrue(json.contains("\"sampleUri\": \"/api/data\""));
		assertTrue(json.contains("\"sampleUserAgent\": \"TestBot/2.0\""));
		assertTrue(json.contains("\"sampleAuthenticated\": false"));
		assertTrue(json.contains("\"sampleReturningVisitor\": false"));
	}

	@Test
	void testDynamicBlockRegistryScaleAndTtlExpiration() {
		AntiDoSDynamicBlockRegistry registry = new AntiDoSDynamicBlockRegistry();
		long now = 1_700_000_000_000L;

		// 1. Insert 2,000 IPv4 /24 subnets and 100 IPv6 /64 subnets
		for (int i = 0; i < 2000; i++) {
			int secondOctet = (i >> 8) & 0xFF;
			int thirdOctet = i & 0xFF;
			String cidr = "198." + secondOctet + "." + thirdOctet + ".0/24";
			registry.upsertBlock(cidr, now + 60_000L, "ASN 64496 Wave", now);
		}
		for (int i = 0; i < 100; i++) {
			String cidr = "2001:db8:" + Integer.toHexString(i) + "::/48";
			registry.upsertBlock(cidr, now + 60_000L, "IPv6 Botnet", now);
		}

		assertEquals(2100, registry.getActiveCount(now));
		long rev1 = registry.getRevision(now);
		assertTrue(rev1 > 0);

		// Match IP inside one of the 2,000 subnets
		AntiDoSDynamicBlockRegistry.DynamicBlockEntry hit = registry.match("198.3.210.45", null, now + 1000L);
		assertNotNull(hit);
		assertEquals("198.3.210.0/24", hit.getCidr());

		// Match IPv6 inside one of the 100 /48 subnets
		AntiDoSDynamicBlockRegistry.DynamicBlockEntry hitV6 = registry.match("2001:db8:2a:1234::1", null, now + 1000L);
		assertNotNull(hitV6);
		assertEquals("2001:db8:2a:0:0:0:0:0/48", hitV6.getCidr());

		// Unmatched IPs return null
		assertNull(registry.match("192.0.2.1", null, now + 1000L));
		assertNull(registry.match("2001:db8:999::1", null, now + 1000L));

		// Advance clock past TTL -> self-expiring without external cleanup
		long afterExpiry = now + 60_001L;
		assertNull(registry.match("198.3.210.45", null, afterExpiry));
		assertEquals(0, registry.getActiveCount(afterExpiry));
		assertEquals(0L, registry.getRevision(afterExpiry));
	}

	@Test
	void testDynamicMitigationEndpointPrecedenceAndDeterrenceTracking() throws Exception {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "DYNAMIC_MITIGATION_TEST");
		valve.setRelevantPaths("/api/.*");
		valve.setNonRelevantPaths("/api/health");
		valve.setAlwaysAllowedIPs("198\\.51\\.100\\.99");
		valve.setStatusUri("/antidos-status");
		valve.setStatusPassword("readOnlyStatusToken123");
		valve.setMitigationUri("/antidos-mitigate");
		valve.setMitigationAllowedIPs("127\\.0\\.0\\.1|10\\.0\\.0\\.5");
		valve.setMitigationPassword("superSecretMitigationToken999");
		valve.setCollectorIntegration("true");
		valve.reloadMonitor();

		assertTrue(valve.isDynamicMitigationEnabled());

		// 1. Unauthorized IP gets 404 on mitigation endpoint
		TestRequest badIpReq = new TestRequest("/antidos-mitigate", "203.0.113.77");
		badIpReq.setMethod("POST");
		badIpReq.setHeader("Authorization", "Bearer superSecretMitigationToken999");
		badIpReq.setParameter("action", "upsert");
		badIpReq.setParameter("cidr", "198.51.100.0/24");
		TestResponse badIpResp = new TestResponse();
		valve.invoke(badIpReq, badIpResp);
		assertEquals(404, badIpResp.getErrorCode());

		// 2. Read-only statusPassword gets 401 on mitigation endpoint
		TestRequest wrongTokReq = new TestRequest("/antidos-mitigate", "10.0.0.5");
		wrongTokReq.setMethod("POST");
		wrongTokReq.setHeader("Authorization", "Bearer readOnlyStatusToken123");
		wrongTokReq.setParameter("action", "upsert");
		wrongTokReq.setParameter("cidr", "198.51.100.0/24");
		TestResponse wrongTokResp = new TestResponse();
		valve.invoke(wrongTokReq, wrongTokResp);
		assertEquals(401, wrongTokResp.getErrorCode());

		// 3. Overly broad prefix (/8) gets rejected with 400 Bad Request
		TestRequest broadReq = new TestRequest("/antidos-mitigate", "10.0.0.5");
		broadReq.setMethod("POST");
		broadReq.setHeader("Authorization", "Bearer superSecretMitigationToken999");
		broadReq.setParameter("action", "upsert");
		broadReq.setParameter("cidr", "198.0.0.0/8");
		TestResponse broadResp = new TestResponse();
		valve.invoke(broadReq, broadResp);
		assertEquals(400, broadResp.getErrorCode());

		// 4. Valid POST upsert of 198.51.100.0/24
		TestRequest upsertReq = new TestRequest("/antidos-mitigate", "10.0.0.5");
		upsertReq.setMethod("POST");
		upsertReq.setHeader("Authorization", "Bearer superSecretMitigationToken999");
		upsertReq.setParameter("action", "upsert");
		upsertReq.setParameter("cidr", "198.51.100.15/24");
		upsertReq.setParameter("ttlSeconds", "1800");
		upsertReq.setParameter("reason", "Example Hosting Stealth Carpet Attack");
		TestResponse upsertResp = new TestResponse();
		valve.invoke(upsertReq, upsertResp);
		assertEquals(200, upsertResp.getStatus());
		assertTrue(upsertResp.getOutput().contains("\"dynamicBlocksActiveCount\": 1"));
		assertTrue(upsertResp.getOutput().contains("\"dynamicRulesHashVersion\": 1"));

		// 5. Request from 198.51.100.11 to an UNMONITORED path (/public/home) and nonRelevantPath (/api/health)
		// must be blocked immediately (serverWideBlocking effect of dynamic blocks)
		TestRequest atk1 = new TestRequest("/public/home", "198.51.100.11");
		atk1.setMethod("GET");
		atk1.setHeader("User-Agent", "Chrome/134.0");
		TestResponse atk1Resp = new TestResponse();
		valve.invoke(atk1, atk1Resp);
		assertEquals(429, atk1Resp.getErrorCode());
		assertNotNull(atk1Resp.getHeader("Retry-After"));

		TestRequest atk2 = new TestRequest("/api/health", "198.51.100.22");
		atk2.setMethod("HEAD");
		atk2.setHeader("User-Agent", "Mozilla/5.0 Bot");
		TestResponse atk2Resp = new TestResponse();
		valve.invoke(atk2, atk2Resp);
		assertEquals(429, atk2Resp.getErrorCode());

		// 6. Request from whitelisted IP (198.51.100.99 in alwaysAllowedIPs) inside the blocked /24 MUST be allowed!
		TestRequest whiteReq = new TestRequest("/api/data", "198.51.100.99");
		TestResponse whiteResp = new TestResponse();
		valve.invoke(whiteReq, whiteResp);
		assertEquals(-1, whiteResp.getErrorCode());
		assertEquals(200, whiteResp.getStatus());

		// 7. Verify deterrence tracking in the monitor's current slot under canonical CIDR "198.51.100.0/24"
		AntiDoSCounter cidrCounter = valve.provideMonitor().provideCurrentCounter("198.51.100.0/24");
		assertNotNull(cidrCounter, "Dynamic block hits must be tracked under the matched canonical CIDR in the slot");
		assertTrue(cidrCounter.isLocked());
		assertEquals(2, cidrCounter.getCount());
		assertEquals(2, cidrCounter.getDistinctClients(), "Must track 2 distinct attacking IPs (.11 and .22)");
		assertEquals(2, cidrCounter.getDistinctUserAgents(), "Must track 2 distinct User-Agents");
		assertNotNull(cidrCounter.getSample(), "First blocked request sample must be captured");
		assertEquals("GET", cidrCounter.getSample().method());
		assertEquals("/public/home", cidrCounter.getSample().uri());
		assertEquals("Chrome/134.0", cidrCounter.getSample().userAgent());

		// 8. Verify JSON & HTML status output includes dynamic mitigation telemetry
		AntiDoSStatusRenderer renderer = new AntiDoSStatusRenderer(valve);
		String overviewJson = renderer.buildStatusJson("DYNAMIC_MITIGATION_TEST");
		assertTrue(overviewJson.contains("\"dynamicMitigationEnabled\": true"));
		assertTrue(overviewJson.contains("\"dynamicBlocksActiveCount\": 1"));
		assertTrue(overviewJson.contains("\"dynamicBlocksBlockedRequests\": 2"));

		String detailsJson = renderer.buildStatusJsonDetails("DYNAMIC_MITIGATION_TEST");
		assertTrue(detailsJson.contains("\"dynamicBlocks\": ["));
		assertTrue(detailsJson.contains("\"cidr\": \"198.51.100.0/24\""));
		assertTrue(detailsJson.contains("\"reason\": \"Example Hosting Stealth Carpet Attack\""));

		String detailsHtml = renderer.buildStatusHtmlDetails("DYNAMIC_MITIGATION_TEST");
		assertTrue(detailsHtml.contains("Active Dynamic CIDR Mitigations"));
		assertTrue(detailsHtml.contains("198.51.100.0/24"));
		assertTrue(detailsHtml.contains("0 (Dynamic CIDR)"));

		// 9. Remove the block via POST action=remove and verify traffic is allowed again
		TestRequest remReq = new TestRequest("/antidos-mitigate", "10.0.0.5");
		remReq.setMethod("POST");
		remReq.setHeader("Authorization", "Bearer superSecretMitigationToken999");
		remReq.setParameter("action", "remove");
		remReq.setParameter("cidr", "198.51.100.0/24");
		TestResponse remResp = new TestResponse();
		valve.invoke(remReq, remResp);
		assertEquals(200, remResp.getStatus());
		assertEquals(0, valve.getDynamicBlockRegistry().getActiveCount(valve.getTimeInMillis()));

		TestRequest afterRemReq = new TestRequest("/public/home", "198.51.100.11");
		TestResponse afterRemResp = new TestResponse();
		valve.invoke(afterRemReq, afterRemResp);
		assertEquals(-1, afterRemResp.getErrorCode());
	}

	@Test
	void testMitigationGuardrailParameterBindingAndValidation() {
		AntiDoSValve valve = new AntiDoSValve();
		valve.setContainer(new StandardEngine());
		setValidAntiDoSMonitorconfiguration(valve, "MITIGATION_GUARDRAIL_BINDING_TEST");

		// Defaults
		assertEquals(16, valve.getMitigationMinPrefixV4());
		assertEquals(32, valve.getMitigationMinPrefixV6());
		assertEquals(86400, valve.getMitigationMaxTtlSeconds());
		assertEquals(5000, valve.getMitigationMaxActiveBlocks());

		// String binding (as used by Tomcat's server.xml digester)
		valve.setMitigationMinPrefixV4("/24");
		valve.setMitigationMinPrefixV6("48");
		valve.setMitigationMaxTtlSeconds("3600");
		valve.setMitigationMaxActiveBlocks("100");
		assertEquals(24, valve.getMitigationMinPrefixV4());
		assertEquals(48, valve.getMitigationMinPrefixV6());
		assertEquals(3600, valve.getMitigationMaxTtlSeconds());
		assertEquals(100, valve.getMitigationMaxActiveBlocks());

		// Empty strings restore defaults
		valve.setMitigationMinPrefixV4("");
		valve.setMitigationMinPrefixV6(" ");
		valve.setMitigationMaxTtlSeconds((String) null);
		valve.setMitigationMaxActiveBlocks("");
		assertEquals(16, valve.getMitigationMinPrefixV4());
		assertEquals(32, valve.getMitigationMinPrefixV6());
		assertEquals(86400, valve.getMitigationMaxTtlSeconds());
		assertEquals(5000, valve.getMitigationMaxActiveBlocks());

		// Invalid values fail the lifecycle start
		valve.setMitigationMinPrefixV4(33);
		assertFalse(valve.isMitigationMinPrefixV4Valid());
		LifecycleException exV4 = assertThrows(LifecycleException.class, () -> valve.start());
		assertTrue(exV4.getMessage().contains("mitigationMinPrefixV4"));
		valve.setMitigationMinPrefixV4(16);

		valve.setMitigationMinPrefixV6("abc");
		assertFalse(valve.isMitigationMinPrefixV6Valid());
		LifecycleException exV6 = assertThrows(LifecycleException.class, () -> valve.start());
		assertTrue(exV6.getMessage().contains("mitigationMinPrefixV6"));
		valve.setMitigationMinPrefixV6(32);

		valve.setMitigationMaxTtlSeconds(0);
		assertFalse(valve.isMitigationMaxTtlSecondsValid());
		LifecycleException exTtl = assertThrows(LifecycleException.class, () -> valve.start());
		assertTrue(exTtl.getMessage().contains("mitigationMaxTtlSeconds"));
		valve.setMitigationMaxTtlSeconds(86400);

		valve.setMitigationMaxActiveBlocks(-5);
		assertFalse(valve.isMitigationMaxActiveBlocksValid());
		LifecycleException exMax = assertThrows(LifecycleException.class, () -> valve.start());
		assertTrue(exMax.getMessage().contains("mitigationMaxActiveBlocks"));
	}

	private static TestResponse sendMitigationCommand(AntiDoSValve valve, String... params) throws Exception {
		TestRequest req = new TestRequest("/antidos-mitigate", "10.0.0.5");
		req.setMethod("POST");
		req.setHeader("Authorization", "Bearer guardrailMitigationToken123");
		for (int i = 0; i + 1 < params.length; i += 2) {
			req.setParameter(params[i], params[i + 1]);
		}
		TestResponse resp = new TestResponse();
		valve.invoke(req, resp);
		return resp;
	}

	private static AntiDoSValve createGuardrailTestValve(String name) {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, name);
		valve.setMitigationUri("/antidos-mitigate");
		valve.setMitigationAllowedIPs("10\\.0\\.0\\.5");
		valve.setMitigationPassword("guardrailMitigationToken123");
		valve.reloadMonitor();
		return valve;
	}

	@Test
	void testMitigationGuardrailConfigurableMinPrefix() throws Exception {
		AntiDoSValve valve = createGuardrailTestValve("MITIGATION_MIN_PREFIX_TEST");
		valve.setMitigationMinPrefixV4(24);
		valve.setMitigationMinPrefixV6(48);

		// /20 is allowed by the old hardcoded /16 limit but rejected by the configured /24 limit
		TestResponse broadV4 = sendMitigationCommand(valve, "action", "upsert", "cidr", "198.51.96.0/20");
		assertEquals(400, broadV4.getErrorCode());

		TestResponse okV4 = sendMitigationCommand(valve, "action", "upsert", "cidr", "198.51.100.0/24");
		assertEquals(200, okV4.getStatus());

		TestResponse broadV6 = sendMitigationCommand(valve, "action", "upsert", "cidr", "2001:db8::/40");
		assertEquals(400, broadV6.getErrorCode());

		TestResponse okV6 = sendMitigationCommand(valve, "action", "upsert", "cidr", "2001:db8:1234::/48");
		assertEquals(200, okV6.getStatus());

		// Batch commands (replace) are validated as a whole: one broad entry rejects the complete command
		TestResponse broadReplace = sendMitigationCommand(valve, "action", "replace", "blocks",
				"203.0.113.0/24|600|ok\n203.0.0.0/16|600|too broad");
		assertEquals(400, broadReplace.getErrorCode());
		assertEquals(2, valve.getDynamicBlockRegistry().getActiveCount(valve.getTimeInMillis()));

		// A broader configuration (e.g. /12) is honored as well
		valve.setMitigationMinPrefixV4(12);
		TestResponse okBroad = sendMitigationCommand(valve, "action", "upsert", "cidr", "198.48.0.0/12");
		assertEquals(200, okBroad.getStatus());
	}

	@Test
	void testMitigationGuardrailMaxTtlIsCapped() throws Exception {
		AntiDoSValve valve = createGuardrailTestValve("MITIGATION_MAX_TTL_TEST");
		valve.setMitigationMaxTtlSeconds(3600);

		long before = valve.getTimeInMillis();
		// ttlSeconds far beyond the limit
		TestResponse ttlResp = sendMitigationCommand(valve, "action", "upsert", "cidr", "198.51.100.0/24",
				"ttlSeconds", "604800");
		assertEquals(200, ttlResp.getStatus());
		assertTrue(ttlResp.getOutput().contains("\"ttlCappedCount\": 1"));
		assertTrue(ttlResp.getOutput().contains("\"mitigationMaxTtlSeconds\": 3600"));

		// Absolute expiresAt in the year 2099 via batch upsert
		TestResponse absResp = sendMitigationCommand(valve, "action", "upsert", "blocks",
				"203.0.113.0/24|4102444800000|far future;192.0.2.0/24|600|short");
		assertEquals(200, absResp.getStatus());
		assertTrue(absResp.getOutput().contains("\"ttlCappedCount\": 1"));

		long after = valve.getTimeInMillis();
		long maxAllowed = after + 3600_000L;
		AntiDoSDynamicBlockRegistry registry = valve.getDynamicBlockRegistry();
		long exp1 = registry.getActiveEntryByCidr("198.51.100.0/24", after).getExpiresAtMillis();
		long exp2 = registry.getActiveEntryByCidr("203.0.113.0/24", after).getExpiresAtMillis();
		long exp3 = registry.getActiveEntryByCidr("192.0.2.0/24", after).getExpiresAtMillis();
		assertTrue(exp1 <= maxAllowed && exp1 >= before + 3600_000L, "ttlSeconds must be capped to mitigationMaxTtlSeconds");
		assertTrue(exp2 <= maxAllowed, "Absolute expiresAt must be capped to mitigationMaxTtlSeconds");
		assertTrue(exp3 <= after + 600_000L, "TTLs below the limit must remain untouched");

		// Replace action is capped as well
		TestResponse replResp = sendMitigationCommand(valve, "action", "replace", "blocks",
				"198.51.100.0/24|999999|long");
		assertEquals(200, replResp.getStatus());
		assertTrue(replResp.getOutput().contains("\"ttlCappedCount\": 1"));
		assertTrue(registry.getActiveEntryByCidr("198.51.100.0/24", after).getExpiresAtMillis()
				<= valve.getTimeInMillis() + 3600_000L);
	}

	@Test
	void testMitigationGuardrailMaxActiveBlocks() throws Exception {
		AntiDoSValve valve = createGuardrailTestValve("MITIGATION_MAX_ACTIVE_TEST");
		valve.setMitigationMaxActiveBlocks(3);
		AntiDoSDynamicBlockRegistry registry = valve.getDynamicBlockRegistry();

		TestResponse first = sendMitigationCommand(valve, "action", "upsert", "blocks",
				"198.51.100.0/24|600|a;198.51.101.0/24|600|b");
		assertEquals(200, first.getStatus());
		assertEquals(2, registry.getActiveCount(valve.getTimeInMillis()));

		// Adding two new CIDRs would exceed the limit -> rejected atomically with 409, nothing applied
		TestResponse overflow = sendMitigationCommand(valve, "action", "upsert", "blocks",
				"198.51.102.0/24|600|c;198.51.103.0/24|600|d");
		assertEquals(409, overflow.getErrorCode());
		assertEquals(2, registry.getActiveCount(valve.getTimeInMillis()));
		assertNull(registry.getActiveEntryByCidr("198.51.102.0/24", valve.getTimeInMillis()));

		// Re-upserting (extending) existing CIDRs plus one new CIDR fits into the limit
		TestResponse extend = sendMitigationCommand(valve, "action", "upsert", "blocks",
				"198.51.100.0/24|1200|a2;198.51.101.0/24|1200|b2;198.51.102.0/24|600|c");
		assertEquals(200, extend.getStatus());
		assertEquals(3, registry.getActiveCount(valve.getTimeInMillis()));

		// Single-CIDR upsert beyond the limit is rejected
		TestResponse single = sendMitigationCommand(valve, "action", "upsert", "cidr", "198.51.104.0/24");
		assertEquals(409, single.getErrorCode());
		assertEquals(3, registry.getActiveCount(valve.getTimeInMillis()));

		// Replace with more entries than allowed is rejected and leaves the current set untouched
		TestResponse replaceOverflow = sendMitigationCommand(valve, "action", "replace", "blocks",
				"203.0.113.0/24|600;203.0.114.0/24|600;203.0.115.0/24|600;203.0.116.0/24|600");
		assertEquals(409, replaceOverflow.getErrorCode());
		assertEquals(3, registry.getActiveCount(valve.getTimeInMillis()));
		assertNotNull(registry.getActiveEntryByCidr("198.51.100.0/24", valve.getTimeInMillis()));

		// Replace within the limit swaps the rule set
		TestResponse replaceOk = sendMitigationCommand(valve, "action", "replace", "blocks",
				"203.0.113.0/24|600;203.0.114.0/24|600");
		assertEquals(200, replaceOk.getStatus());
		assertEquals(2, registry.getActiveCount(valve.getTimeInMillis()));

		// Removing frees capacity again
		TestResponse remove = sendMitigationCommand(valve, "action", "remove", "cidr", "203.0.113.0/24");
		assertEquals(200, remove.getStatus());
		TestResponse refill = sendMitigationCommand(valve, "action", "upsert", "blocks",
				"198.51.110.0/24|600;198.51.111.0/24|600");
		assertEquals(200, refill.getStatus());
		assertEquals(3, registry.getActiveCount(valve.getTimeInMillis()));
	}

	@Test
	void testMitigationGuardrailsExposedInStatusOutput() throws Exception {
		AntiDoSValve valve = createGuardrailTestValve("MITIGATION_GUARDRAIL_STATUS_TEST");
		valve.setStatusUri("/antidos-status");
		valve.setStatusPassword("guardrailStatusToken123");
		valve.setMitigationMinPrefixV4(20);
		valve.setMitigationMinPrefixV6(40);
		valve.setMitigationMaxTtlSeconds(7200);
		valve.setMitigationMaxActiveBlocks(250);

		AntiDoSStatusRenderer renderer = new AntiDoSStatusRenderer(valve);
		String overviewJson = renderer.buildStatusJson("MITIGATION_GUARDRAIL_STATUS_TEST");
		assertTrue(overviewJson.contains("\"mitigationMinPrefixV4\": 20"));
		assertTrue(overviewJson.contains("\"mitigationMinPrefixV6\": 40"));
		assertTrue(overviewJson.contains("\"mitigationMaxTtlSeconds\": 7200"));
		assertTrue(overviewJson.contains("\"mitigationMaxActiveBlocks\": 250"));

		String detailsJson = renderer.buildStatusJsonDetails("MITIGATION_GUARDRAIL_STATUS_TEST");
		assertTrue(detailsJson.contains("\"mitigationMaxActiveBlocks\": 250"));

		String detailsHtml = renderer.buildStatusHtmlDetails("MITIGATION_GUARDRAIL_STATUS_TEST");
		assertTrue(detailsHtml.contains("Guardrails"));
		assertTrue(detailsHtml.contains("/20"));
		assertTrue(detailsHtml.contains("/40"));
		assertTrue(detailsHtml.contains("2h 0m"));
	}

	@Test
	void testDynamicUserAgentBlockingWithAuthAndValidReturningBypass() throws Exception {
		AntiDoSValve.getSharedAuthSessionCache().clear();
		AntiDoSValve valve = createGuardrailTestValve("DYNAMIC_UA_BLOCK_TEST");
		valve.setStatusUri("/antidos-status");
		valve.setStatusPassword("uaStatusToken123");
		valve.setRelevantPaths("/portal/.*");
		valve.setAllowedRequestsPerSlot(50);
		valve.setVisitorCookieEnabled(true);
		valve.setVisitorCookieSecret("00112233445566778899aabbccddeeff");
		valve.setVisitorCookieEnforceUserAgent(true);
		valve.setVisitorCookieMinAgeSeconds(10);
		valve.setAuthTrackingMode("COOKIE");
		valve.setAuthCookieName("JSESSIONID");
		valve.setAuthLoginPaths("/trust");
		valve.reloadMonitor();

		String botUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/154.0.0.0 Safari/537.36";
		String cleanUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/157.0.0.0 Safari/537.36";
		int botHash = AntiDoSVisitorTokenService.computeUserAgentHash32(botUa);

		// Push UA block via /antidos-mitigate endpoint
		TestResponse upsertUa = sendMitigationCommand(valve,
				"action", "upsertua",
				"uaHash32", String.valueOf(botHash),
				"ttlSeconds", "600",
				"reason", "Pillar 1 Chrome/154");
		assertEquals(200, upsertUa.getStatus());
		assertTrue(upsertUa.getOutput().contains("\"dynamicUaBlocksActiveCount\": 1"));
		assertEquals(1, valve.getDynamicBlockRegistry().getActiveUaCount(valve.getTimeInMillis()));

		// 1. Unauthenticated first contact with blocked UA -> rejected immediately (HTTP 429) & counted under synthetic UA:<hash> key
		TestRequest r1 = new TestRequest("/portal/catalog", "198.51.100.10");
		r1.setHeader("User-Agent", botUa);
		TestResponse resp1 = new TestResponse();
		valve.invoke(r1, resp1);
		assertEquals(429, resp1.getErrorCode());
		assertEquals(1L, valve.getDynamicBlockRegistry().getTotalUaBlockedRequests());
		assertEquals(0L, valve.getDynamicBlockRegistry().getTotalUaBypassedRequests());
		AntiDoSSlot currentSlot = AntiDoSStatusRenderer.resolveTargetSlot(valve.provideMonitor(), "current");
		assertNotNull(currentSlot.getBlockedCounters().get(AntiDoSValve.DYNAMIC_UA_COUNTER_PREFIX + botHash),
				"Blocked UA request must be accounted under synthetic UA:<hash> counter");
		assertNull(currentSlot.getBlockedCounters().get("198.51.100.10"),
				"Client IP counter must not be locked in blockedCounters by a UA rule");

		// 2. Unrelated legitimate UA from same subnet -> allowed
		TestRequest rClean = new TestRequest("/portal/catalog", "198.51.100.11");
		rClean.setHeader("User-Agent", cleanUa);
		TestResponse respClean = new TestResponse();
		valve.invoke(rClean, respClean);
		assertEquals(-1, respClean.getErrorCode());

		// 3. Valid mismatch-free returning visitor cookie issued on SSO (same subnet, same UA hash, counter=2 or aged >= minAge) -> BYPASSED!
		byte[] subnetBytes = valve.extractVisitorSubnetBytes("198.51.100.20");
		long now = valve.getTimeInMillis();
		String validSsoCookie = valve.getVisitorTokenService().createToken(
				subnetBytes, botHash, 2, 900_000L, now);
		TestRequest rReturning = new TestRequest("/portal/trust", "198.51.100.20");
		rReturning.setHeader("User-Agent", botUa);
		rReturning.setCookies(new Cookie[]{new Cookie(valve.getVisitorCookieName(), validSsoCookie)});
		TestResponse respReturning = new TestResponse();
		valve.invoke(rReturning, respReturning);
		assertEquals(-1, respReturning.getErrorCode(), "Valid mismatch-free returning visitor must bypass dynamic UA block");
		assertEquals(1L, valve.getDynamicBlockRegistry().getTotalUaBypassedRequests());

		// 4. Visitor cookie minted for cleanUa replayed with botUa (uaMismatch=true) -> NOT bypassed, still blocked!
		int cleanHash = AntiDoSVisitorTokenService.computeUserAgentHash32(cleanUa);
		String wrongUaCookie = valve.getVisitorTokenService().createToken(
				subnetBytes, cleanHash, 2, 900_000L, now);
		TestRequest rMismatch = new TestRequest("/portal/catalog", "198.51.100.20");
		rMismatch.setHeader("User-Agent", botUa);
		rMismatch.setCookies(new Cookie[]{new Cookie(valve.getVisitorCookieName(), wrongUaCookie)});
		TestResponse respMismatch = new TestResponse();
		valve.invoke(rMismatch, respMismatch);
		assertEquals(429, respMismatch.getErrorCode(), "Visitor cookie with UA mismatch must NOT bypass UA block");
		assertEquals(2L, valve.getDynamicBlockRegistry().getTotalUaBlockedRequests());

		// 5. Authenticated session -> BYPASSED even without visitor cookie
		AntiDoSValve.getSharedAuthSessionCache().registerSession("auth-sess-42", 1_800_000L, now);
		TestRequest rAuth = new TestRequest("/portal/catalog", "198.51.100.30");
		rAuth.setHeader("User-Agent", botUa);
		rAuth.setCookies(new Cookie[]{new Cookie("JSESSIONID", "auth-sess-42")});
		TestResponse respAuth = new TestResponse();
		valve.invoke(rAuth, respAuth);
		assertEquals(-1, respAuth.getErrorCode(), "Authenticated user must bypass dynamic UA block");
		assertEquals(2L, valve.getDynamicBlockRegistry().getTotalUaBypassedRequests());

		// 6. Status JSON & HTML expose dynamicUaBlocks metrics
		AntiDoSStatusRenderer renderer = new AntiDoSStatusRenderer(valve);
		String overviewJson = renderer.buildStatusJson("DYNAMIC_UA_BLOCK_TEST");
		assertTrue(overviewJson.contains("\"dynamicUaBlocksActiveCount\": 1"));
		assertTrue(overviewJson.contains("\"dynamicUaBlocksBlockedRequests\": 2"));
		assertTrue(overviewJson.contains("\"dynamicUaBlocksBypassedRequests\": 2"));
		String detailsJson = renderer.buildStatusJsonDetails("DYNAMIC_UA_BLOCK_TEST");
		assertTrue(detailsJson.contains("\"dynamicUaBlocks\": ["));

		// 7. Combined replace command updates both CIDR and UA blocks atomically
		TestResponse combinedReplace = sendMitigationCommand(valve,
				"action", "replace",
				"blocks", "203.0.113.0/24|600|subnet",
				"uaBlocks", "");
		assertEquals(200, combinedReplace.getStatus());
		assertEquals(1, valve.getDynamicBlockRegistry().getActiveCount(valve.getTimeInMillis()));
		assertEquals(0, valve.getDynamicBlockRegistry().getActiveUaCount(valve.getTimeInMillis()));
	}

	@Test
	void testDynamicUserAgentBlockDoesNotCollateralLockSubnetOrSameIp() throws Exception {
		AntiDoSValve.getSharedAuthSessionCache().clear();
		AntiDoSValve valve = createGuardrailTestValve("DYNAMIC_UA_SUBNET_ISOLATION_TEST");
		valve.setStatusUri("/antidos-status");
		valve.setStatusPassword("uaSubnetStatusToken123");
		valve.setRelevantPaths("/portal/.*");
		valve.setIpv4SubnetMask(24);
		valve.setAllowedRequestsPerSlot(50);
		valve.setVisitorCookieEnabled(true);
		valve.setVisitorCookieSecret("00112233445566778899aabbccddeeff");
		valve.setVisitorCookieEnforceUserAgent(true);
		valve.setVisitorCookieMinAgeSeconds(10);
		valve.setAuthTrackingMode("COOKIE");
		valve.setAuthCookieName("JSESSIONID");
		valve.setAuthLoginPaths("/trust");
		valve.reloadMonitor();

		String botUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/154.0.0.0 Safari/537.36";
		String cleanUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/158.0.0.0 Safari/537.36";
		int botHash = AntiDoSVisitorTokenService.computeUserAgentHash32(botUa);
		int cleanHash = AntiDoSVisitorTokenService.computeUserAgentHash32(cleanUa);

		assertEquals(200, sendMitigationCommand(valve,
				"action", "upsertua",
				"uaHash32", String.valueOf(botHash),
				"ttlSeconds", "600",
				"reason", "Subnet isolation test").getStatus());

		// 1. Trigger dynamic UA block on 198.51.100.10 (inside /24)
		TestRequest blockedReq = new TestRequest("/portal/catalog", "198.51.100.10");
		blockedReq.setHeader("User-Agent", botUa);
		TestResponse blockedResp = new TestResponse();
		valve.invoke(blockedReq, blockedResp);
		assertEquals(429, blockedResp.getErrorCode());

		AntiDoSSlot slot = AntiDoSStatusRenderer.resolveTargetSlot(valve.provideMonitor(), "current");
		assertNull(slot.getBlockedCounters().get("198.51.100.0/24"),
				"/24 subnet must not be collateral-locked by dynamic UA rule");
		AntiDoSCounter uaCounter = slot.getBlockedCounters().get(AntiDoSValve.DYNAMIC_UA_COUNTER_PREFIX + botHash);
		assertNotNull(uaCounter);
		assertNotNull(uaCounter.getSample());
		assertEquals("/portal/catalog", uaCounter.getSample().uri());

		// 2. Same IP (198.51.100.10) with clean browser UA is allowed immediately
		TestRequest cleanSameIp = new TestRequest("/portal/catalog", "198.51.100.10");
		cleanSameIp.setHeader("User-Agent", cleanUa);
		TestResponse cleanSameIpResp = new TestResponse();
		valve.invoke(cleanSameIp, cleanSameIpResp);
		assertEquals(-1, cleanSameIpResp.getErrorCode());

		// 3. Another IP in same /24 subnet (198.51.100.20) hits UA mismatch -> blocked (429)
		long now = valve.getTimeInMillis();
		byte[] subnetBytes = valve.extractVisitorSubnetBytes("198.51.100.20");
		String wrongCookie = valve.getVisitorTokenService().createToken(subnetBytes, cleanHash, 2, 900_000L, now);
		TestRequest mismatchReq = new TestRequest("/portal/catalog", "198.51.100.20");
		mismatchReq.setHeader("User-Agent", botUa);
		mismatchReq.setCookies(new Cookie[]{new Cookie(valve.getVisitorCookieName(), wrongCookie)});
		TestResponse mismatchResp = new TestResponse();
		valve.invoke(mismatchReq, mismatchResp);
		assertEquals(429, mismatchResp.getErrorCode());

		// 4. Immediately afterwards on the SAME IP (198.51.100.20) with valid mismatch-free cookie -> must bypass!
		String validCookie = valve.getVisitorTokenService().createToken(subnetBytes, botHash, 2, 900_000L, now);
		TestRequest validRetry = new TestRequest("/portal/catalog", "198.51.100.20");
		validRetry.setHeader("User-Agent", botUa);
		validRetry.setCookies(new Cookie[]{new Cookie(valve.getVisitorCookieName(), validCookie)});
		TestResponse validRetryResp = new TestResponse();
		valve.invoke(validRetry, validRetryResp);
		assertEquals(-1, validRetryResp.getErrorCode(),
				"Valid returning visitor on same IP after UA block must not be collateral-blocked");

		// 5. Same IP (198.51.100.10) with authenticated session and blocked UA -> must bypass!
		AntiDoSValve.getSharedAuthSessionCache().registerSession("ua-isolation-auth", 1_800_000L, now);
		TestRequest authRetry = new TestRequest("/portal/catalog", "198.51.100.10");
		authRetry.setHeader("User-Agent", botUa);
		authRetry.setCookies(new Cookie[]{new Cookie("JSESSIONID", "ua-isolation-auth")});
		TestResponse authRetryResp = new TestResponse();
		valve.invoke(authRetry, authRetryResp);
		assertEquals(-1, authRetryResp.getErrorCode(),
				"Authenticated user on same IP after UA block must not be collateral-blocked");

		// Synthetic UA:<hash> counter aggregated distinct attacker IPs (.10 and .20)
		assertEquals(2L, uaCounter.getCount());
		assertEquals(2, uaCounter.getDistinctClients());
	}

	@Test
	void testDynamicUserAgentBlock_emptyAndMissingUserAgent() throws Exception {
		AntiDoSValve.getSharedAuthSessionCache().clear();
		AntiDoSValve valve = createGuardrailTestValve("DYNAMIC_UA_EMPTY_TEST");
		valve.setStatusUri("/antidos-status");
		valve.setStatusPassword("uaEmptyStatusToken123");
		valve.setRelevantPaths("/portal/.*");
		valve.setAllowedRequestsPerSlot(50);
		valve.setAuthTrackingMode("COOKIE");
		valve.setAuthCookieName("JSESSIONID");
		valve.setMitigationBypassPrivateIPs(true);
		valve.reloadMonitor();

		// Push dynamic rule for empty User-Agent (uaHash32 = 0)
		TestResponse upsertEmptyUa = sendMitigationCommand(valve,
				"action", "upsertua",
				"uaHash32", "0",
				"ttlSeconds", "600",
				"reason", "Block empty / missing User-Agents");
		assertEquals(200, upsertEmptyUa.getStatus());
		assertEquals(1, valve.getDynamicBlockRegistry().getActiveUaCount(valve.getTimeInMillis()));

		// 1. Missing User-Agent header (null) from public IP -> blocked (HTTP 429) & registered under UA:0
		TestRequest rNullUa = new TestRequest("/portal/catalog", "198.51.100.50");
		TestResponse respNullUa = new TestResponse();
		valve.invoke(rNullUa, respNullUa);
		assertEquals(429, respNullUa.getErrorCode());
		assertEquals(1L, valve.getDynamicBlockRegistry().getTotalUaBlockedRequests());

		// Slot blockedCounters should contain UA:0
		AntiDoSSlot currentSlot = AntiDoSStatusRenderer.resolveTargetSlot(valve.provideMonitor(), "current");
		assertNotNull(currentSlot.getBlockedCounters().get(AntiDoSValve.DYNAMIC_UA_COUNTER_PREFIX + "0"),
				"Blocked empty UA request must be accounted under UA:0 counter");

		// 2. Blank / Empty User-Agent string ("   ") from public IP -> blocked (HTTP 429)
		TestRequest rBlankUa = new TestRequest("/portal/catalog", "198.51.100.51");
		rBlankUa.setHeader("User-Agent", "   ");
		TestResponse respBlankUa = new TestResponse();
		valve.invoke(rBlankUa, respBlankUa);
		assertEquals(429, respBlankUa.getErrorCode());
		assertEquals(2L, valve.getDynamicBlockRegistry().getTotalUaBlockedRequests());

		// 3. Normal legitimate User-Agent from public IP -> allowed
		TestRequest rNormalUa = new TestRequest("/portal/catalog", "198.51.100.52");
		rNormalUa.setHeader("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
		TestResponse respNormalUa = new TestResponse();
		valve.invoke(rNormalUa, respNormalUa);
		assertEquals(-1, respNormalUa.getErrorCode());

		// 4. Missing User-Agent header from private IP (10.0.0.1) -> BYPASSED via mitigationBypassPrivateIPs
		TestRequest rPrivateIp = new TestRequest("/portal/catalog", "10.0.0.1");
		TestResponse respPrivateIp = new TestResponse();
		valve.invoke(rPrivateIp, respPrivateIp);
		assertEquals(-1, respPrivateIp.getErrorCode(), "Private IP must bypass empty UA block when mitigationBypassPrivateIPs=true");
		assertEquals(1L, valve.getDynamicBlockRegistry().getTotalUaBypassedRequests());

		// 5. Missing User-Agent header from authenticated user -> BYPASSED
		long now = valve.getTimeInMillis();
		AntiDoSValve.getSharedAuthSessionCache().registerSession("auth-empty-ua", 1_800_000L, now);
		TestRequest rAuthEmpty = new TestRequest("/portal/catalog", "198.51.100.53");
		rAuthEmpty.setCookies(new Cookie[]{new Cookie("JSESSIONID", "auth-empty-ua")});
		TestResponse respAuthEmpty = new TestResponse();
		valve.invoke(rAuthEmpty, respAuthEmpty);
		assertEquals(-1, respAuthEmpty.getErrorCode(), "Authenticated user must bypass empty UA block");
		assertEquals(2L, valve.getDynamicBlockRegistry().getTotalUaBypassedRequests());

		// 6. Status HTML rendering includes "Empty UA" badge
		AntiDoSStatusRenderer renderer = new AntiDoSStatusRenderer(valve);
		String detailsHtml = renderer.buildStatusHtmlDetails("DYNAMIC_UA_EMPTY_TEST");
		assertTrue(detailsHtml.contains("<code>0x00000000</code>"));
		assertTrue(detailsHtml.contains("(UA:0)"));
		assertTrue(detailsHtml.contains("Empty UA"));

		// 7. Remove empty UA block via removeua
		TestResponse removeEmpty = sendMitigationCommand(valve,
				"action", "removeua",
				"uaHash32", "0");
		assertEquals(200, removeEmpty.getStatus());
		assertEquals(0, valve.getDynamicBlockRegistry().getActiveUaCount(valve.getTimeInMillis()));

		// 8. Now missing User-Agent is allowed again
		TestRequest rAfterRemove = new TestRequest("/portal/catalog", "198.51.100.50");
		TestResponse respAfterRemove = new TestResponse();
		valve.invoke(rAfterRemove, respAfterRemove);
		assertEquals(-1, respAfterRemove.getErrorCode());
	}

	@Test
	void testMitigationBypassPrivateIPsAndMitigationBypassIPs() throws Exception {
		AntiDoSValve valve = createGuardrailTestValve("MITIGATION_BYPASS_TEST");
		valve.setContainer(new StandardEngine());
		valve.setAlwaysAllowPrivateIPs(false);
		valve.setRelevantPaths("/portal/.*");
		valve.setAllowedRequestsPerSlot(2);
		valve.setNumberOfSlots(2);
		valve.setSlotLength(60);
		valve.setMaxIPCacheSize(50);
		valve.reloadMonitor();

		// 1. Defaults & regex validation
		assertTrue(valve.isMitigationBypassPrivateIPs(), "mitigationBypassPrivateIPs must default to true");
		assertNull(valve.getMitigationBypassIPs());
		assertTrue(valve.isMitigationBypassIPsValid());

		valve.setMitigationBypassIPs("[unclosed-regex");
		assertFalse(valve.isMitigationBypassIPsValid());
		LifecycleException ex = assertThrows(LifecycleException.class, valve::start);
		assertTrue(ex.getMessage().contains("mitigationBypassIPs"));

		valve.setMitigationBypassIPs("");
		assertNull(valve.getMitigationBypassIPs());
		assertTrue(valve.isMitigationBypassIPsValid());
		valve.setMitigationBypassIPs("198\\.51\\.100\\.250|203\\.0\\.113\\..*");
		valve.start();
		try {
			String blockedUa = "ScraperBot/9.9";
			int uaHash = AntiDoSVisitorTokenService.computeUserAgentHash32(blockedUa);

			// Push a dynamic CIDR block covering private 10.20.30.0/24 and public 198.51.100.0/24, plus a dynamic UA block
			assertEquals(200, sendMitigationCommand(valve,
					"action", "upsert",
					"blocks", "10.20.30.0/24|600|internal-cidr;198.51.100.0/24|600|public-cidr").getStatus());
			assertEquals(200, sendMitigationCommand(valve,
					"action", "upsertua",
					"uaHash32", String.valueOf(uaHash),
					"ttlSeconds", "600",
					"reason", "Scraper UA").getStatus());

			// 2. Private IP (10.20.30.40) bypasses both CIDR and UA dynamic blocks while alwaysAllowPrivateIPs=false
			//    and increments dynamicUaBlocksBypassedRequests, yet remains subject to local rate limits (allowedRequestsPerSlot=2)!
			for (int i = 1; i <= 2; i++) {
				TestRequest privReq = new TestRequest("/portal/catalog", "10.20.30.40");
				privReq.setHeader("User-Agent", blockedUa);
				TestResponse privResp = new TestResponse();
				valve.invoke(privReq, privResp);
				assertEquals(-1, privResp.getErrorCode(), "Private IP request #" + i + " must bypass dynamic CIDR/UA blocks");
			}
			assertEquals(2L, valve.getDynamicBlockRegistry().getTotalUaBypassedRequests());
			assertFalse(valve.isIPAddressCurrentlyBlocked("10.20.30.40"));

			// 3rd request from 10.20.30.40 exceeds local allowedRequestsPerSlot=2 -> blocked by local monitor (not dynamic rule)
			TestRequest privLimitReq = new TestRequest("/portal/catalog", "10.20.30.40");
			privLimitReq.setHeader("User-Agent", blockedUa);
			TestResponse privLimitResp = new TestResponse();
			valve.invoke(privLimitReq, privLimitResp);
			assertEquals(429, privLimitResp.getErrorCode(), "Private IP must still be rate-limited locally once threshold is exceeded");
			assertEquals(3L, valve.getDynamicBlockRegistry().getTotalUaBypassedRequests());

			// 3. Another private IP (192.168.1.10) only hitting UA block bypasses it cleanly
			TestRequest priv2Req = new TestRequest("/portal/catalog", "192.168.1.10");
			priv2Req.setHeader("User-Agent", blockedUa);
			TestResponse priv2Resp = new TestResponse();
			valve.invoke(priv2Req, priv2Resp);
			assertEquals(-1, priv2Resp.getErrorCode());
			assertEquals(4L, valve.getDynamicBlockRegistry().getTotalUaBypassedRequests());

			// 4. Turning mitigationBypassPrivateIPs off immediately enforces CIDR and UA blocks on private IPs
			valve.setMitigationBypassPrivateIPs("false");
			assertFalse(valve.isMitigationBypassPrivateIPs());
			TestRequest privBlockedCidr = new TestRequest("/portal/catalog", "10.20.30.41");
			TestResponse privBlockedCidrResp = new TestResponse();
			valve.invoke(privBlockedCidr, privBlockedCidrResp);
			assertEquals(429, privBlockedCidrResp.getErrorCode(), "Private IP in dynamic CIDR must be blocked when mitigationBypassPrivateIPs=false");

			TestRequest privBlockedUa = new TestRequest("/portal/catalog", "192.168.1.11");
			privBlockedUa.setHeader("User-Agent", blockedUa);
			TestResponse privBlockedUaResp = new TestResponse();
			valve.invoke(privBlockedUa, privBlockedUaResp);
			assertEquals(429, privBlockedUaResp.getErrorCode(), "Private IP with blocked UA must be blocked when mitigationBypassPrivateIPs=false");

			// Empty string restores default true
			valve.setMitigationBypassPrivateIPs("");
			assertTrue(valve.isMitigationBypassPrivateIPs());

			// 5. Public gateway IP matching mitigationBypassIPs (198.51.100.250) bypasses both 198.51.100.0/24 CIDR and UA block
			TestRequest gwReq = new TestRequest("/portal/catalog", "198.51.100.250");
			gwReq.setHeader("User-Agent", blockedUa);
			TestResponse gwResp = new TestResponse();
			valve.invoke(gwReq, gwResp);
			assertEquals(-1, gwResp.getErrorCode(), "Gateway IP in mitigationBypassIPs must bypass dynamic CIDR and UA blocks");
			assertEquals(5L, valve.getDynamicBlockRegistry().getTotalUaBypassedRequests());

			// Another public IP inside the same CIDR (198.51.100.10) NOT in mitigationBypassIPs is blocked
			TestRequest extReq = new TestRequest("/portal/catalog", "198.51.100.10");
			extReq.setHeader("User-Agent", blockedUa);
			TestResponse extResp = new TestResponse();
			valve.invoke(extReq, extResp);
			assertEquals(429, extResp.getErrorCode());

			// 6. Status JSON and HTML expose mitigationBypassPrivateIPs and mitigationBypassIPs
			AntiDoSStatusRenderer renderer = new AntiDoSStatusRenderer(valve);
			String overviewJson = renderer.buildStatusJson("MITIGATION_BYPASS_TEST");
			assertTrue(overviewJson.contains("\"mitigationBypassPrivateIPs\": true"));
			assertTrue(overviewJson.contains("\"mitigationBypassIPs\": \"198\\\\.51\\\\.100\\\\.250|203\\\\.0\\\\.113\\\\..*\""));
			String detailsJson = renderer.buildStatusJsonDetails("MITIGATION_BYPASS_TEST");
			assertTrue(detailsJson.contains("\"mitigationBypassPrivateIPs\": true"));
			assertTrue(detailsJson.contains("\"mitigationBypassIPs\": \"198\\\\.51\\\\.100\\\\.250|203\\\\.0\\\\.113\\\\..*\""));
			String overviewHtml = renderer.buildStatusHtml("MITIGATION_BYPASS_TEST");
			assertTrue(overviewHtml.contains("Private IP Bypass:"));
			assertTrue(overviewHtml.contains("Bypass IPs:"));
			String detailsHtml = renderer.buildStatusHtmlDetails("MITIGATION_BYPASS_TEST");
			assertTrue(detailsHtml.contains("Private IP Bypass:"));
			assertTrue(detailsHtml.contains("Bypass IPs:"));
		} finally {
			valve.stop();
		}
	}

	@Test
	void testMitigationCidrAndUaEnforcementToggles() throws Exception {
		AntiDoSValve valve = new AntiDoSValve();
		setValidAntiDoSMonitorconfiguration(valve, "MITIGATION_TOGGLE_TEST");
		valve.setStatusUri("/antidos-status");
		valve.setMitigationUri("/antidos-mitigate");
		valve.setMitigationPassword("guardrailMitigationToken123");
		valve.setMitigationAllowedIPs("10\\.0\\.0\\.5");
		valve.setNext(new org.apache.catalina.valves.ValveBase() {
			@Override
			public void invoke(Request request, Response response) {
				// pass-through
			}
		});
		valve.start();

		try {
			// Defaults: both enabled
			assertTrue(valve.isMitigationCidrEnabled());
			assertTrue(valve.isMitigationUaEnabled());

			String blockedCidr = "198.51.100.0/24";
			String blockedUa = "BlockedBot/1.0";
			int uaHash32 = AntiDoSVisitorTokenService.computeUserAgentHash32(blockedUa);

			// Sync accepts BOTH CIDR and UA rules even when UA enforcement is disabled
			valve.setMitigationCidrEnabled(true);
			valve.setMitigationUaEnabled(false);

			TestResponse cidrSync = sendMitigationCommand(valve,
					"action", "upsert",
					"blocks", blockedCidr + "|600|test-cidr");
			assertEquals(200, cidrSync.getStatus());
			assertTrue(cidrSync.getOutput().contains("\"mitigationCidrEnabled\": true"));
			assertTrue(cidrSync.getOutput().contains("\"mitigationUaEnabled\": false"));

			TestResponse uaSync = sendMitigationCommand(valve,
					"action", "upsertua",
					"uaHash32", String.valueOf(uaHash32),
					"ttlSeconds", "600",
					"reason", "test-ua");
			assertEquals(200, uaSync.getStatus());

			// CIDR-only mode: CIDR is blocked (429), UA passes (-1)
			TestRequest cidrReq = new TestRequest("/portal/catalog", "198.51.100.42");
			TestResponse cidrResp = new TestResponse();
			valve.invoke(cidrReq, cidrResp);
			assertEquals(429, cidrResp.getErrorCode());

			TestRequest uaReq = new TestRequest("/portal/catalog", "203.0.113.10");
			uaReq.setHeader("User-Agent", blockedUa);
			TestResponse uaResp = new TestResponse();
			valve.invoke(uaReq, uaResp);
			assertEquals(-1, uaResp.getErrorCode());

			// UA-only mode: CIDR passes, UA is blocked (429)
			valve.setMitigationCidrEnabled(false);
			valve.setMitigationUaEnabled(true);

			TestRequest cidrPassReq = new TestRequest("/portal/catalog", "198.51.100.43");
			TestResponse cidrPassResp = new TestResponse();
			valve.invoke(cidrPassReq, cidrPassResp);
			assertEquals(-1, cidrPassResp.getErrorCode());

			TestRequest uaBlockReq = new TestRequest("/portal/catalog", "203.0.113.11");
			uaBlockReq.setHeader("User-Agent", blockedUa);
			TestResponse uaBlockResp = new TestResponse();
			valve.invoke(uaBlockReq, uaBlockResp);
			assertEquals(429, uaBlockResp.getErrorCode());

			// Status JSON & HTML expose both toggles
			AntiDoSStatusRenderer renderer = new AntiDoSStatusRenderer(valve);
			String json = renderer.buildStatusJson("MITIGATION_TOGGLE_TEST");
			assertTrue(json.contains("\"mitigationCidrEnabled\": false"));
			assertTrue(json.contains("\"mitigationUaEnabled\": true"));
			String html = renderer.buildStatusHtml("MITIGATION_TOGGLE_TEST");
			assertTrue(html.contains("CIDR=OFF"));
			assertTrue(html.contains("UA=ON"));
		} finally {
			valve.stop();
		}
	}

	@Test
	void testNormalizeRequestPathAndBypassPrevention() throws Exception {
		// 1. Zero-allocation fast path: clean URIs return exact same String reference
		String clean = "/catalog/course/details/2026";
		assertSame(clean, AntiDoSValve.normalizeRequestPath(clean));
		String cleanStatic = "/assets/app.min.css";
		assertSame(cleanStatic, AntiDoSValve.normalizeRequestPath(cleanStatic));
		assertNull(AntiDoSValve.normalizeRequestPath(null));
		assertEquals("", AntiDoSValve.normalizeRequestPath(""));

		// 2. Matrix params (;jsessionid, ;x=.css), percent encoding, double slashes, dot segments
		assertEquals("/app/login", AntiDoSValve.normalizeRequestPath("/app/login;jsessionid=SECRET123456"));
		assertEquals("/app/catalog/details", AntiDoSValve.normalizeRequestPath("/app;v=1/catalog;k=2/details;jsessionid=XYZ"));
		assertEquals("/protected/api", AntiDoSValve.normalizeRequestPath("/protected/api;x=.css"));
		assertEquals("/protected/api", AntiDoSValve.normalizeRequestPath("/protected/api%3bx=.css"));
		assertEquals("/valvetest/secret", AntiDoSValve.normalizeRequestPath("/%76alvetest/secret"));
		assertEquals("/valvetest/secret", AntiDoSValve.normalizeRequestPath("//valvetest//./ex/../secret"));
		assertEquals("/valvetest/secret", AntiDoSValve.normalizeRequestPath("/valvetest\\secret"));

		// 3. End-to-end Valve protection: bypasses are counted & blocked, ;jsessionid does not leak into samples
		AntiDoSValve valve = new AntiDoSValve();
		valve.setContainer(new StandardEngine());
		valve.setMonitorName("PATH_NORM_TEST");
		valve.setRelevantPaths("/valvetest/.*");
		valve.setNonRelevantPaths(".*\\.(css|js)$|/valvetest/ex");
		valve.setAllowedRequestsPerSlot(1);
		valve.setSlotLength(60);
		valve.setNumberOfSlots(2);
		valve.setMaxIPCacheSize(100);
		valve.setShareOfRetainedFormerRequests(0);
		valve.start();
		try {
			// Legitimate static asset is still excluded
			assertTrue(valve.isRequestAllowed("198.51.100.10", "/assets/site.css"));
			assertTrue(valve.isRequestAllowed("198.51.100.10", "/assets/site.css"));

			// Matrix-param '.css' trick does NOT bypass rate limiting
			assertTrue(valve.isRequestAllowed("198.51.100.11", "/valvetest/secret;x=.css"));
			assertFalse(valve.isRequestAllowed("198.51.100.11", "/valvetest/secret;x=.css"));

			// Percent-encoded relevant path does NOT bypass rate limiting
			assertTrue(valve.isRequestAllowed("198.51.100.12", "/%76alvetest/secret"));
			assertFalse(valve.isRequestAllowed("198.51.100.12", "/%76alvetest/secret"));

			// Dot-segment traversal from excluded /valvetest/ex/.. does NOT bypass
			assertTrue(valve.isRequestAllowed("198.51.100.13", "/valvetest/ex/../secret"));
			assertFalse(valve.isRequestAllowed("198.51.100.13", "/valvetest/ex/../secret"));

			// ;jsessionid is matched cleanly against anchored relevantPaths AND stripped from blocked sample URI
			TestRequest req1 = new TestRequest("/valvetest/order;jsessionid=TOPSECRET999", "198.51.100.14");
			TestResponse resp1 = new TestResponse();
			valve.invoke(req1, resp1);
			assertEquals(-1, resp1.getErrorCode());

			TestRequest req2 = new TestRequest("/valvetest/order;jsessionid=TOPSECRET999", "198.51.100.14");
			TestResponse resp2 = new TestResponse();
			valve.invoke(req2, resp2);
			assertEquals(429, resp2.getErrorCode());

			AntiDoSCounter counter = valve.provideMonitor().provideCurrentCounter("198.51.100.14");
			assertNotNull(counter);
			assertNotNull(counter.getSample());
			assertEquals("/valvetest/order", counter.getSample().uri());
			assertFalse(counter.getSample().uri().contains("TOPSECRET999"));
		} finally {
			valve.stop();
		}
	}
}

