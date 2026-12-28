package org.henbru.antidos.collector.notification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

class AlertNotificationServiceTest {

	private NotificationDispatcherService dispatcherService;
	private AlertNotificationService service;

	@BeforeEach
	void setUp() {
		dispatcherService = mock(NotificationDispatcherService.class);
		service = new AlertNotificationService(dispatcherService);
	}

	@Test
	void testMaskUrlHidesSensitiveTokens() {
		assertEquals("-", AlertNotificationService.maskUrl(null));
		assertEquals("-", AlertNotificationService.maskUrl(""));

		String slackUrl = "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX";
		String masked = AlertNotificationService.maskUrl(slackUrl);
		assertTrue(masked.startsWith("https://hooks.slack.com/services/"));
		assertTrue(masked.contains("..."));
		assertFalse(masked.contains("XXXXXXXXXXXXXXXXXXXXXXXX"));
	}

	@Test
	void testAlertMethodsDispatchStructuredEventsToNotificationDispatcher() {
		service.sendAutoBlockAlert(64496L, "Example AS", List.of("198.51.100.0/24"), "BATCH-1", 60, "Carpet attack");
		service.sendDryRunAlert(64496L, "Example AS", List.of("198.51.100.0/24"), "BATCH-1", 60, "Carpet attack");
		service.sendCircuitBreakerAlert(50, 50, 64496L, 5);
		service.sendEmergencyFlushAlert(3, "Operator override", "ADMIN");

		ArgumentCaptor<NotificationModels.NotificationEvent> captor =
				ArgumentCaptor.forClass(NotificationModels.NotificationEvent.class);
		verify(dispatcherService, times(4)).dispatch(captor.capture());

		List<NotificationModels.NotificationEvent> events = captor.getAllValues();
		assertEquals(NotificationEventType.AUTO_BLOCK, events.get(0).type());
		assertEquals("asn:64496", events.get(0).scopeKey());
		assertEquals(NotificationEventType.AUTO_DRY_RUN, events.get(1).type());
		assertEquals(NotificationEventType.CIRCUIT_BREAKER, events.get(2).type());
		assertEquals(NotificationEventType.EMERGENCY_FLUSH, events.get(3).type());
	}

	@Test
	void testAlertMethodsAreSafeNoOpWithoutDispatcher() {
		AlertNotificationService noDispatcher = new AlertNotificationService();
		noDispatcher.sendAutoBlockAlert(64496L, "Example AS", List.of("198.51.100.0/24"), "BATCH-1", 60, "Carpet attack");
		noDispatcher.sendDryRunAlert(64496L, "Example AS", List.of("198.51.100.0/24"), "BATCH-1", 60, "Carpet attack");
		noDispatcher.sendCircuitBreakerAlert(50, 50, 64496L, 5);
		noDispatcher.sendEmergencyFlushAlert(3, "Operator override", "ADMIN");
	}
}
