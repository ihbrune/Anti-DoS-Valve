package org.henbru.antidos.collector.storage;

import java.sql.ResultSet;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.LongStream;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowCallbackHandler;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class MitigationRuleRepositoryChunkingTest {

	@Test
	void testRevokeRulesByIdsChunksAcrossMultipleWindowsAndSumsCounts() {
		JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
		MitigationRuleRepository repo = new MitigationRuleRepository(jdbcTemplate);

		List<Integer> seenChunkSizes = new ArrayList<>();
		when(jdbcTemplate.update(anyString(), any(Object[].class))).thenAnswer(inv -> {
			Object[] params = (Object[]) inv.getRawArguments()[1];
			// params = [revoked_at, reason, updated_at, id1, id2, ...]
			int chunkSize = params.length - 3;
			seenChunkSizes.add(chunkSize);
			return chunkSize;
		});

		List<Long> ids = LongStream.rangeClosed(1, 1_100).boxed().toList();
		int totalRevoked = repo.revokeRulesByIds(ids, Instant.parse("2026-12-30T12:00:00Z"), "Bulk cleanup");

		assertEquals(1_100, totalRevoked);
		assertEquals(List.of(500, 500, 100), seenChunkSizes,
				"1,100 IDs must be partitioned into chunks of 500, 500, and 100");
		verify(jdbcTemplate, times(3)).update(anyString(), any(Object[].class));
	}

	@Test
	void testFindRecentlyExpiredOrRevokedCidrsChunksAcrossMultipleWindows() throws Exception {
		JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
		MitigationRuleRepository repo = new MitigationRuleRepository(jdbcTemplate);

		List<Integer> seenChunkSizes = new ArrayList<>();
		doAnswer(inv -> {
			RowCallbackHandler handler = inv.getArgument(1);
			Object[] args = (Object[]) inv.getRawArguments()[2];
			// args = [sinceTs, cidr1, cidr2, ...]
			int chunkSize = args.length - 1;
			seenChunkSizes.add(chunkSize);

			ResultSet rs = mock(ResultSet.class);
			when(rs.getString("cidr")).thenReturn(((String) args[1]).toUpperCase());
			handler.processRow(rs);
			return null;
		}).when(jdbcTemplate).query(anyString(), any(RowCallbackHandler.class), any(Object[].class));

		List<String> cidrs = new ArrayList<>(850);
		for (int i = 0; i < 850; i++) {
			cidrs.add("2001:db8:" + Integer.toHexString(i) + "::/48");
		}

		Set<String> found = repo.findRecentlyExpiredOrRevokedCidrs(cidrs, Instant.parse("2026-12-30T11:00:00Z"));

		assertEquals(List.of(400, 400, 50), seenChunkSizes,
				"850 CIDRs must be partitioned into chunks of 400, 400, and 50");
		assertEquals(Set.of(
				"2001:db8:0::/48",
				"2001:db8:190::/48",
				"2001:db8:320::/48"
		), found);

		ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
		verify(jdbcTemplate, times(3)).query(sqlCaptor.capture(), any(RowCallbackHandler.class), any(Object[].class));
		assertTrue(sqlCaptor.getAllValues().get(2).contains("cidr IN (?"));
	}

	@Test
	void testEmptyInputsDoNotQueryDatabase() {
		JdbcTemplate jdbcTemplate = mock(JdbcTemplate.class);
		MitigationRuleRepository repo = new MitigationRuleRepository(jdbcTemplate);

		assertEquals(0, repo.revokeRulesByIds(List.of(), Instant.now(), "none"));
		assertTrue(repo.findRecentlyExpiredOrRevokedCidrs(List.of(), Instant.now()).isEmpty());
		verifyNoInteractions(jdbcTemplate);
	}
}
