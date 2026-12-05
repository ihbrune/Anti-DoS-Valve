package org.henbru.antidos.collector.cli;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import java.io.IOException;
import java.util.List;
import org.henbru.antidos.collector.model.ValveOverviewDto;
import org.henbru.antidos.collector.poller.ValveStatusClient;
import org.junit.jupiter.api.Test;

class CollectorCliRunnerTest {

	@Test
	void testIsCliCommand() {
		assertTrue(CollectorCliRunner.isCliCommand(new String[]{"test-endpoint", "--url", "http://localhost:8080"}));
		assertTrue(CollectorCliRunner.isCliCommand(new String[]{"add-endpoint", "--url", "http://localhost:8080"}));
		assertTrue(CollectorCliRunner.isCliCommand(new String[]{"generate-token", "--name", "op", "--role", "OPERATOR"}));
		assertTrue(CollectorCliRunner.isCliCommand(new String[]{"--generate-token"}));
		assertTrue(CollectorCliRunner.isCliCommand(new String[]{"migrate-db", "--source", "a.db", "--target", "jdbc:postgresql://localhost/db"}));
		assertTrue(CollectorCliRunner.isCliCommand(new String[]{"--help"}));
		assertTrue(CollectorCliRunner.isCliCommand(new String[]{"-h"}));
		assertTrue(CollectorCliRunner.isCliCommand(new String[]{"help"}));

		assertFalse(CollectorCliRunner.isCliCommand(null));
		assertFalse(CollectorCliRunner.isCliCommand(new String[0]));
		assertFalse(CollectorCliRunner.isCliCommand(new String[]{"--server.port=9090"}));
	}

	@Test
	void testGenerateTokenDefaultAndCustomOptions() {
		ValveStatusClient client = mock(ValveStatusClient.class);
		CollectorCliRunner runner = new CollectorCliRunner(client);

		java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
		java.io.PrintStream originalOut = System.out;
		System.setOut(new java.io.PrintStream(out));
		try {
			int code = runner.execute("generate-token", "--name", "soc-bot", "--role", "AI_AGENT", "--bytes", "24");
			assertEquals(0, code);
			String output = out.toString();
			assertTrue(output.contains("192-bit Authentication Token"));
			assertTrue(output.contains("name: \"soc-bot\""));
			assertTrue(output.contains("role: AI_AGENT"));
			String tokenLine = output.lines()
					.filter(line -> line.startsWith("Token: "))
					.findFirst()
					.orElseThrow();
			String hex = tokenLine.substring("Token: ".length()).trim();
			assertEquals(48, hex.length());
			assertTrue(hex.matches("[0-9a-f]{48}"));
		} finally {
			System.setOut(originalOut);
		}
		verifyNoInteractions(client);
	}

	@Test
	void testGenerateTokenRejectsInvalidRoleOrBytes() {
		ValveStatusClient client = mock(ValveStatusClient.class);
		CollectorCliRunner runner = new CollectorCliRunner(client);

		assertEquals(1, runner.execute("generate-token", "--role", "SUPERUSER"));
		assertEquals(1, runner.execute("generate-token", "--bytes", "8"));
		assertEquals(1, runner.execute("generate-token", "--bytes", "128"));
		assertEquals(1, runner.execute("--generate-token", "--bytes", "not-a-number"));
		verifyNoInteractions(client);
	}

	@Test
	void testExecuteMissingUrl() {
		ValveStatusClient client = mock(ValveStatusClient.class);
		CollectorCliRunner runner = new CollectorCliRunner(client);

		int code = runner.execute("test-endpoint");
		assertEquals(1, code);
		verifyNoInteractions(client);
	}

	@Test
	void testMigrateDbMissingRequiredOptions() {
		ValveStatusClient client = mock(ValveStatusClient.class);
		CollectorCliRunner runner = new CollectorCliRunner(client);

		assertEquals(1, runner.execute("migrate-db"));
		assertEquals(1, runner.execute("migrate-db", "--source", "nonexistent.db"));
		assertEquals(1, runner.execute("migrate-db", "--source", "nonexistent.db", "--target", "jdbc:sqlite:other.db"));
		verifyNoInteractions(client);
	}

	@Test
	void testExecuteHelp() {
		ValveStatusClient client = mock(ValveStatusClient.class);
		CollectorCliRunner runner = new CollectorCliRunner(client);

		int code = runner.execute("--help");
		assertEquals(0, code);
		verifyNoInteractions(client);
	}

	@Test
	void testExecuteSuccess() throws IOException, InterruptedException {
		ValveStatusClient client = mock(ValveStatusClient.class);
		ValveOverviewDto.ValveSummaryDto summary = new ValveOverviewDto.ValveSummaryDto(
				"TEST-VALVE", 1, "BLOCKING", false, false, 50, 60, 5, 10, 0, 100L, 99L, 500L, 400L, 5, 0);
		ValveOverviewDto dto = new ValveOverviewDto("2026-10-17T12:00:00Z", List.of(summary), null);
		when(client.fetchOverview(any())).thenReturn(dto);

		CollectorCliRunner runner = new CollectorCliRunner(client);
		java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
		java.io.PrintStream originalOut = System.out;
		System.setOut(new java.io.PrintStream(out));
		try {
			int code = runner.execute("test-endpoint", "--url", "http://localhost:8080/antidos-status", "--token", "secret", "--name", "Node-A");
			assertEquals(0, code);
			String output = out.toString();
			assertTrue(output.contains("- \"TEST-VALVE\""));
			assertTrue(output.contains("# Optional override for active telemetry and threshold filtering:"));
			assertTrue(output.contains("# - name: \"TEST-VALVE\""));
			assertTrue(output.contains("#   collect-active: true"));
			assertTrue(output.contains("#   active-min-count: 10"));
		} finally {
			System.setOut(originalOut);
		}
		verify(client, times(1)).fetchOverview(any());
	}
}
