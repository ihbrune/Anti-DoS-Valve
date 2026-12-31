package org.henbru.antidos.collector.enrichment;

import tools.jackson.databind.json.JsonMapper;
import java.util.List;
import org.henbru.antidos.collector.config.CollectorProperties;
import org.henbru.antidos.collector.config.CrawlerFeedConfig;
import org.henbru.antidos.collector.storage.BotIpRangeRepository;
import org.henbru.antidos.collector.storage.CrawlerFeedRepository;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class CrawlerSyncServiceTest {

	@Test
	void testExtractCidrsFromGoogleJson() {
		String json = """
				{
				  "creationTime": "2024-05-01T12:00:00.000",
				  "prefixes": [
				    { "ipv4Prefix": "66.249.64.0/27" },
				    { "ipv4Prefix": "66.249.66.160/27" },
				    { "ipv6Prefix": "2001:4860:4801:2000::/64" }
				  ]
				}
				""";

		CrawlerSyncService service = new CrawlerSyncService(
				new CollectorProperties(),
				mock(CrawlerFeedRepository.class),
				mock(BotIpRangeRepository.class),
				JsonMapper.builder().build()
		);

		List<String> cidrs = service.extractCidrs(json);
		assertEquals(3, cidrs.size());
		assertTrue(cidrs.contains("66.249.64.0/27"));
		assertTrue(cidrs.contains("66.249.66.160/27"));
		assertTrue(cidrs.contains("2001:4860:4801:2000::/64"));
	}

	@Test
	void testExtractCidrsFromPlaintext() {
		String plaintext = """
				# Some crawler IP list
				192.0.2.0/24
				198.51.100.0/24
				
				# IPv6
				2001:db8::/32
				""";

		CrawlerSyncService service = new CrawlerSyncService(
				new CollectorProperties(),
				mock(CrawlerFeedRepository.class),
				mock(BotIpRangeRepository.class),
				JsonMapper.builder().build()
		);

		List<String> cidrs = service.extractCidrs(plaintext);
		assertEquals(3, cidrs.size());
		assertTrue(cidrs.contains("192.0.2.0/24"));
		assertTrue(cidrs.contains("198.51.100.0/24"));
		assertTrue(cidrs.contains("2001:db8::/32"));
	}

	@Test
	void testCleanupOrphans() {
		CrawlerFeedRepository feedRepo = mock(CrawlerFeedRepository.class);
		BotIpRangeRepository rangeRepo = mock(BotIpRangeRepository.class);

		CrawlerSyncService service = new CrawlerSyncService(
				new CollectorProperties(),
				feedRepo,
				rangeRepo,
				JsonMapper.builder().build()
		);

		List<CrawlerFeedConfig> activeConfigs = List.of(
				new CrawlerFeedConfig("googlebot", "Googlebot", "SEARCH_ENGINE", "http://example.com/google.json")
		);

		service.cleanupOrphans(activeConfigs);

		verify(rangeRepo).deleteNotInFeedKeys(List.of("googlebot"));
		verify(feedRepo).deleteNotIn(List.of("googlebot"));
	}

	@Test
	void testExtractCidrsFromTorBulkExitListPlaintext() {
		String torPlaintext = """
				# Tor Bulk Exit List - https://check.torproject.org/torbulkexitlist
				185.220.101.4
				185.220.101.5
				# Another comment
				203.0.113.50
				""";

		CrawlerSyncService service = new CrawlerSyncService(
				new CollectorProperties(),
				mock(CrawlerFeedRepository.class),
				mock(BotIpRangeRepository.class),
				JsonMapper.builder().build()
		);

		List<String> cidrs = service.extractCidrs(torPlaintext);
		assertEquals(3, cidrs.size());
		assertTrue(cidrs.contains("185.220.101.4/32"));
		assertTrue(cidrs.contains("185.220.101.5/32"));
		assertTrue(cidrs.contains("203.0.113.50/32"));
	}

	@Test
	void testSyncFeedWithInvalidCategoryIsRejectedAndLogged() {
		CrawlerFeedRepository feedRepo = mock(CrawlerFeedRepository.class);
		BotIpRangeRepository rangeRepo = mock(BotIpRangeRepository.class);

		CrawlerSyncService service = new CrawlerSyncService(
				new CollectorProperties(),
				feedRepo,
				rangeRepo,
				JsonMapper.builder().build()
		);

		CrawlerFeedConfig badConfig = new CrawlerFeedConfig("bad-feed", "Bad Feed", "INVALID_CAT", "http://example.com/feed.txt");
		boolean result = service.syncFeed(badConfig);

		assertFalse(result, "Feed with invalid category must not be synchronized");
		verify(feedRepo).upsert(argThat(feed ->
				"INVALID_CONFIG".equals(feed.status()) &&
				feed.lastError() != null && feed.lastError().contains("Unknown category 'INVALID_CAT'")
		));
		verify(rangeRepo).replaceRangesForFeed("bad-feed", List.of());
	}

	@Test
	void testSyncFeedDisabledFeedIsSkipped() {
		CrawlerFeedRepository feedRepo = mock(CrawlerFeedRepository.class);
		BotIpRangeRepository rangeRepo = mock(BotIpRangeRepository.class);

		CrawlerSyncService service = new CrawlerSyncService(
				new CollectorProperties(),
				feedRepo,
				rangeRepo,
				JsonMapper.builder().build()
		);

		CrawlerFeedConfig disabledConfig = new CrawlerFeedConfig("disabled-feed", "Disabled Feed", "SEARCH_ENGINE", "http://example.com/feed.txt", false);
		boolean result = service.syncFeed(disabledConfig);

		assertFalse(result, "Disabled feed must not be synchronized");
		verify(feedRepo).upsert(argThat(feed -> "DISABLED".equals(feed.status())));
		verify(rangeRepo).replaceRangesForFeed("disabled-feed", List.of());
	}

	@Test
	void testExtractCidrsFromApplebotJson() {
		String appleJson = """
				{
				  "creationTime": "2024-03-01T00:00:00",
				  "prefixes": [
				    { "ipv4Prefix": "17.58.98.0/24" },
				    { "ipv4Prefix": "17.58.101.0/24" },
				    { "ipv6Prefix": "2620:149:a40::/48" }
				  ]
				}
				""";

		CrawlerSyncService service = new CrawlerSyncService(
				new CollectorProperties(),
				mock(CrawlerFeedRepository.class),
				mock(BotIpRangeRepository.class),
				JsonMapper.builder().build()
		);

		List<String> cidrs = service.extractCidrs(appleJson);
		assertEquals(3, cidrs.size());
		assertTrue(cidrs.contains("17.58.98.0/24"));
		assertTrue(cidrs.contains("17.58.101.0/24"));
		assertTrue(cidrs.contains("2620:149:a40::/48"));
	}

	@Test
	void testDefaultCrawlerFeedsContainsApplebotAndExpandedFeeds() {
		var defaults = org.henbru.antidos.collector.config.EnrichmentConfig.createDefaultCrawlerFeeds();
		assertTrue(defaults.containsKey("applebot"));
		var appleConfig = defaults.get("applebot");
		assertEquals("Applebot", appleConfig.getName());
		assertEquals("SEARCH_ENGINE", appleConfig.getCategory());
		assertEquals("https://search.developer.apple.com/applebot.json", appleConfig.getUrl());
		assertTrue(appleConfig.isEnabled());

		assertTrue(defaults.containsKey("icloud-private-relay"));
		var relayConfig = defaults.get("icloud-private-relay");
		assertEquals("Apple iCloud Private Relay", relayConfig.getName());
		assertEquals("PRIVACY_RELAY", relayConfig.getCategory());
		assertEquals("https://mask-api.icloud.com/egress-ip-ranges.csv", relayConfig.getUrl());
		assertTrue(relayConfig.hasValidCategory());

		assertTrue(defaults.containsKey("anthropic-ai"));
		var claudeConfig = defaults.get("anthropic-ai");
		assertEquals("Anthropic ClaudeBot", claudeConfig.getName());
		assertEquals("AI_CRAWLER", claudeConfig.getCategory());
		assertEquals("https://claude.com/crawling/bots.json", claudeConfig.getUrl());

		assertTrue(defaults.containsKey("perplexitybot"));
		assertTrue(defaults.containsKey("duckduckbot"));
		assertTrue(defaults.containsKey("linkupbot"));
		var linkupConfig = defaults.get("linkupbot");
		assertEquals("LinkupBot", linkupConfig.getName());
		assertEquals("SEARCH_ENGINE", linkupConfig.getCategory());
		assertEquals("https://www.linkup.so/linkupbot-ips.txt", linkupConfig.getUrl());
		assertTrue(linkupConfig.isEnabled());
		assertTrue(defaults.containsKey("openai-searchbot"));
	}

	@Test
	void testExtractCidrsFromICloudPrivateRelayCsv() {
		String csv = """
				172.224.226.0/27,GB,GB-EN,London,
				172.224.226.32/31,GB,GB-SC,Aberdeen,
				104.28.60.0/24,DE,DE-HE,Frankfurt,
				2a09:bac2:1000::/45,DE,DE-BE,Berlin,
				""";

		CrawlerSyncService service = new CrawlerSyncService(
				new CollectorProperties(),
				mock(CrawlerFeedRepository.class),
				mock(BotIpRangeRepository.class),
				JsonMapper.builder().build()
		);

		List<String> cidrs = service.extractCidrs(csv);
		assertEquals(4, cidrs.size());
		assertTrue(cidrs.contains("172.224.226.0/27"));
		assertTrue(cidrs.contains("172.224.226.32/31"));
		assertTrue(cidrs.contains("104.28.60.0/24"));
		assertTrue(cidrs.contains("2a09:bac2:1000::/45"));
	}

	@Test
	void testCoalesceAdjacentAndOverlappingCidrs() {
		List<String> raw = List.of(
				"172.224.226.0/25",
				"172.224.226.128/26",
				"172.224.226.192/27",
				"172.224.226.224/27",
				"104.28.60.0/24",
				"104.28.60.128/25",
				"2a09:bac2:1000::/46",
				"2a09:bac2:1004::/46"
		);

		List<String> coalesced = org.henbru.antidos.collector.util.IpNetworkUtil.coalesceCidrs(raw);
		assertEquals(3, coalesced.size());
		assertTrue(coalesced.contains("172.224.226.0/24"));
		assertTrue(coalesced.contains("104.28.60.0/24"));
		assertTrue(coalesced.contains("2a09:bac2:1000::/45"));
	}

	@Test
	void testSyncFeedFailureRetainsCachedDataAndCallsRecordSyncFailure() {
		CrawlerFeedRepository feedRepo = mock(CrawlerFeedRepository.class);
		BotIpRangeRepository rangeRepo = mock(BotIpRangeRepository.class);

		CrawlerSyncService service = new CrawlerSyncService(
				new CollectorProperties(),
				feedRepo,
				rangeRepo,
				JsonMapper.builder().build()
		);
		// Configure fast retry for unit test
		service.configureRetry(2, 1L);

		// Use an unreachable local port to trigger connection failure
		CrawlerFeedConfig failingConfig = new CrawlerFeedConfig(
				"tor-exit-nodes", "Tor Bulk Exit Nodes", "TOR_EXIT_NODE", "http://127.0.0.1:1/nonexistent");

		boolean result = service.syncFeed(failingConfig);

		assertFalse(result, "Sync must fail when endpoint is unreachable");
		// Verify recordSyncFailure is called instead of overwriting with prefix_count = 0
		verify(feedRepo).recordSyncFailure(eq("tor-exit-nodes"), anyString());
		// Verify existing ranges in DB are NEVER purged/replaced on failure
		verify(rangeRepo, never()).replaceRangesForFeed(eq("tor-exit-nodes"), anyList());
	}

	@Test
	void testSyncFailedFeedsOnlyRetriesFailedFeeds() {
		CrawlerFeedRepository feedRepo = mock(CrawlerFeedRepository.class);
		BotIpRangeRepository rangeRepo = mock(BotIpRangeRepository.class);

		CollectorProperties props = new CollectorProperties();
		props.getEnrichment().setCrawlerFeeds(java.util.Map.of(
				"feed-ok", new CrawlerFeedConfig("feed-ok", "OK Feed", "SEARCH_ENGINE", "http://127.0.0.1:1/ok"),
				"feed-failed", new CrawlerFeedConfig("feed-failed", "Failed Feed", "TOR_EXIT_NODE", "http://127.0.0.1:1/failed")
		));

		when(feedRepo.findAll()).thenReturn(List.of(
				new org.henbru.antidos.collector.model.CrawlerFeed(
						"feed-ok", "OK Feed", "SEARCH_ENGINE", "http://127.0.0.1:1/ok",
						java.time.Instant.now(), "SUCCESS", 100, null),
				new org.henbru.antidos.collector.model.CrawlerFeed(
						"feed-failed", "Failed Feed", "TOR_EXIT_NODE", "http://127.0.0.1:1/failed",
						java.time.Instant.now().minusSeconds(3600), "FAILED", 50, "HTTP 503")
		));

		CrawlerSyncService service = new CrawlerSyncService(
				props,
				feedRepo,
				rangeRepo,
				JsonMapper.builder().build()
		);
		service.configureRetry(1, 1L);

		int recovered = service.syncFailedFeeds();
		assertEquals(0, recovered); // Still fails against dummy port, but only attempted for feed-failed!

		// feed-ok was in status SUCCESS and should NOT be re-synced
		verify(feedRepo, never()).recordSyncFailure(eq("feed-ok"), anyString());
		// feed-failed was in status FAILED and should be attempted
		verify(feedRepo).recordSyncFailure(eq("feed-failed"), anyString());
	}

	@Test
	void cidrGuardrailsRejectOverbroadPrivateAndMalformedFeedEntries() {
		CrawlerSyncService service = new CrawlerSyncService(
				new CollectorProperties(),
				mock(org.henbru.antidos.collector.storage.CrawlerFeedRepository.class),
				mock(org.henbru.antidos.collector.storage.BotIpRangeRepository.class),
				JsonMapper.builder().build()
		);

		// Valid public crawler / relay CIDRs (including large /14 IPv4 and /29 IPv6 blocks)
		assertTrue(service.isValidCidrOrIp("198.51.100.0/24"));
		assertTrue(service.isValidCidrOrIp("198.51.100.42"));
		assertTrue(service.isValidCidrOrIp("172.224.0.0/14"));
		assertTrue(service.isValidCidrOrIp("2001:db8::/32"));
		assertTrue(service.isValidCidrOrIp("2001:db8::/29"));

		// Rejected: overbroad poisoning prefixes, private/loopback/link-local ranges, and URLs
		assertFalse(service.isValidCidrOrIp("0.0.0.0/0"));
		assertFalse(service.isValidCidrOrIp("::/0"));
		assertFalse(service.isValidCidrOrIp("198.0.0.0/8"));
		assertFalse(service.isValidCidrOrIp("198.0.0.0/11"));
		assertFalse(service.isValidCidrOrIp("2001:db8::/24"));
		assertFalse(service.isValidCidrOrIp("10.0.0.0/24"));
		assertFalse(service.isValidCidrOrIp("192.168.1.0/24"));
		assertFalse(service.isValidCidrOrIp("127.0.0.1/32"));
		assertFalse(service.isValidCidrOrIp("169.254.169.254/32"));
		assertFalse(service.isValidCidrOrIp("fc00::/48"));
		assertFalse(service.isValidCidrOrIp("fe80::/64"));
		assertFalse(service.isValidCidrOrIp("https://example.com/ip-list.json"));
	}
}
