package org.henbru.antidos.collector.docs;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class DocumentationServiceTest {

	@Test
	void testGetDocumentationLoadsUiGuideByDefault() {
		DocumentationService service = new DocumentationService();
		DocumentationService.DocumentationPayload payload = service.getDocumentation();

		assertNotNull(payload);
		assertNotNull(payload.html());
		assertFalse(payload.html().isBlank());
		assertTrue(payload.title().contains("Dashboard & Forensics"));

		// Verify key UI sections are present
		assertTrue(payload.html().contains("Fleet Overview Dashboard"));
		assertTrue(payload.html().contains("Top Offender Analytics"));
		assertTrue(payload.html().contains("Incident Explorer"));
		assertTrue(payload.html().contains("System Status &amp; Configuration") || payload.html().contains("System Status & Configuration"));

		// Check TOC
		assertNotNull(payload.tableOfContents());
		assertFalse(payload.tableOfContents().isEmpty());

		boolean foundSystemConfig = false;
		for (DocumentationService.DocumentationTocItem item : payload.tableOfContents()) {
			assertNotNull(item.title());
			assertNotNull(item.anchorId());
			if (item.title().contains("System Status")) {
				foundSystemConfig = true;
				assertTrue(payload.html().contains("id=\"" + item.anchorId() + "\""));
			}
		}
		assertTrue(foundSystemConfig, "TOC should contain System Status & Configuration");

		// Test caching returns the exact same payload instance
		assertSame(payload, service.getDocumentation());
	}

	@Test
	void testGetDocumentationLoadsSetupGuide() {
		DocumentationService service = new DocumentationService();
		DocumentationService.DocumentationPayload payload = service.getDocumentation(DocumentationService.DOC_SETUP);

		assertNotNull(payload);
		assertNotNull(payload.html());
		assertFalse(payload.html().isBlank());
		assertTrue(payload.title().contains("Setup"));

		// Verify key DevOps / Setup sections are present
		assertTrue(payload.html().contains("Production Setup"));
		assertTrue(payload.html().contains("Database Configuration"));
		assertTrue(payload.html().contains("Relational Database Schema"));
		assertTrue(payload.html().contains("systemd"));
	}

	@Test
	void testGetDocumentationLoadsForensicsGuide() {
		DocumentationService service = new DocumentationService();
		DocumentationService.DocumentationPayload payload = service.getDocumentation(DocumentationService.DOC_FORENSICS);

		assertNotNull(payload);
		assertNotNull(payload.html());
		assertFalse(payload.html().isBlank());
		assertTrue(payload.title().contains("Forensics"));

		// Verify key forensic runbook sections are present
		assertTrue(payload.html().contains("Volume Tiers"));
		assertTrue(payload.html().contains("Storage, Capacity &amp; Bloat") || payload.html().contains("Storage, Capacity & Bloat"));
		assertTrue(payload.html().contains("False-Positive &amp; Rate-Limit") || payload.html().contains("False-Positive & Rate-Limit"));
		assertTrue(payload.html().contains("Botnet Forensics") || payload.html().contains("Modern Telemetry Dimensions"));
		assertTrue(payload.html().contains("Valve Configuration") || payload.html().contains("Threat Hunting"));
	}

	@Test
	void testGetSectionHtmlExtractsTargetSectionOnly() {
		DocumentationService service = new DocumentationService();

		// Extract section for Incident Explorer
		String sectionHtml = service.getSectionHtml(DocumentationService.DOC_UI, "incident-explorer");
		assertNotNull(sectionHtml);
		assertFalse(sectionHtml.isBlank());
		assertTrue(sectionHtml.contains("Incident Explorer &amp; Forensic Log Search") || sectionHtml.contains("Incident Explorer & Forensic Log Search"));
		assertTrue(sectionHtml.contains("Multi-Dimensional Filter Controls"));

		// Should NOT contain unrelated sections like Setup or Systemd
		assertFalse(sectionHtml.contains("Production Setup &amp; Zero-Friction"));

		// Extract section for System Status & Configuration
		String systemSectionHtml = service.getSectionHtml(DocumentationService.DOC_UI, "system-status-configuration");
		assertNotNull(systemSectionHtml);
		assertTrue(systemSectionHtml.contains("System Status &amp; Configuration") || systemSectionHtml.contains("System Status & Configuration"));
		assertTrue(systemSectionHtml.contains("Runtime &amp; Database Telemetry") || systemSectionHtml.contains("Runtime & Database Telemetry"));
		assertTrue(systemSectionHtml.contains("Operational Maintenance Triggers"));
		assertTrue(systemSectionHtml.contains("Model Context Protocol"));
		assertTrue(systemSectionHtml.contains("SQL Fallback Share"));
		assertTrue(systemSectionHtml.contains("Observed MCP Clients"));
		assertTrue(systemSectionHtml.contains("Recent MCP Activity"));

		// Extract section for Server Node Detail View
		String serverSectionHtml = service.getSectionHtml(DocumentationService.DOC_UI, "server-node-detail-view");
		assertNotNull(serverSectionHtml);
		assertTrue(serverSectionHtml.contains("Server Node Detail View"));
		assertTrue(serverSectionHtml.contains("Load &amp; Resource Correlation") || serverSectionHtml.contains("Load & Resource Correlation"));
		assertTrue(serverSectionHtml.contains("Discovered Valve Runtime Configurations"));
		assertTrue(serverSectionHtml.contains("Monitored Valves &amp; Active Tracking Configuration") || serverSectionHtml.contains("Monitored Valves & Active Tracking Configuration"));

		String analyticsSectionHtml = service.getSectionHtml(DocumentationService.DOC_UI, "visual-analytics-cluster-forensics");
		assertNotNull(analyticsSectionHtml);
		assertTrue(analyticsSectionHtml.contains("Server Load &amp; Resource Correlation") || analyticsSectionHtml.contains("Server Load & Resource Correlation"));
		assertTrue(analyticsSectionHtml.contains("Heap Post-GC Floor"));
		assertTrue(analyticsSectionHtml.contains("GC Pause Overhead"));
		// Extract section for Subnet Profiles
		String profileSectionHtml = service.getSectionHtml(DocumentationService.DOC_UI, "subnet-profiles");
		assertNotNull(profileSectionHtml);
		assertTrue(profileSectionHtml.contains("Subnet Profiles &amp; Baseline Radar") || profileSectionHtml.contains("Subnet Profiles & Baseline Radar"));
		assertTrue(profileSectionHtml.contains("Real-Time KPI Summary Cards"));

		// Extract section for Operational Day Reports (both variants must resolve to specific section, not entire handbook)
		String reportSectionHtml = service.getSectionHtml(DocumentationService.DOC_UI, "operational-daily-reports");
		assertNotNull(reportSectionHtml);
		assertTrue(reportSectionHtml.contains("Operational Day Reports &amp; Operator Notes") || reportSectionHtml.contains("Operational Day Reports & Operator Notes"));
		assertTrue(reportSectionHtml.contains("Purpose &amp; Retention Immunity") || reportSectionHtml.contains("Purpose & Retention Immunity"));
		assertTrue(reportSectionHtml.length() < 10000, "Should only extract the specific section, not full handbook");

		String reportDaySectionHtml = service.getSectionHtml(DocumentationService.DOC_UI, "operational-day-reports");
		assertNotNull(reportDaySectionHtml);
		assertTrue(reportDaySectionHtml.contains("Operational Day Reports &amp; Operator Notes") || reportDaySectionHtml.contains("Operational Day Reports & Operator Notes"));
		assertTrue(reportDaySectionHtml.length() < 10000, "Should only extract the specific section, not full handbook");

		// Extract section for Verified Crawlers & Browser Intelligence (must resolve to specific section, not entire handbook)
		String crawlerSectionHtml = service.getSectionHtml(DocumentationService.DOC_UI, "verified-crawlers");
		assertNotNull(crawlerSectionHtml);
		assertTrue(crawlerSectionHtml.contains("Verified Crawlers, AI Bots &amp; Browser Intelligence Manager") || crawlerSectionHtml.contains("Verified Crawlers, AI Bots & Browser Intelligence Manager"));
		assertTrue(crawlerSectionHtml.contains("Browser Release Intelligence Feeds &amp; Safari Configuration") || crawlerSectionHtml.contains("Browser Release Intelligence Feeds & Safari Configuration"));
		assertTrue(crawlerSectionHtml.length() < 15000, "Should only extract the specific section, not full handbook (" + crawlerSectionHtml.length() + ")");

		// Both legacy anchor and generic "crawlers" anchor must also resolve specifically
		String legacyCrawlerSectionHtml = service.getSectionHtml(DocumentationService.DOC_UI, "verified-crawlers-ai-bot-manager");
		assertNotNull(legacyCrawlerSectionHtml);
		assertTrue(legacyCrawlerSectionHtml.length() < 15000, "Legacy anchor should only extract the specific section, not full handbook (" + legacyCrawlerSectionHtml.length() + ")");
		assertTrue(legacyCrawlerSectionHtml.contains("Verified Crawlers"));

		String genericCrawlerSectionHtml = service.getSectionHtml(DocumentationService.DOC_UI, "crawlers");
		assertNotNull(genericCrawlerSectionHtml);
		assertTrue(genericCrawlerSectionHtml.length() < 15000, "Generic crawlers anchor should only extract the specific section, not full handbook (" + genericCrawlerSectionHtml.length() + ")");
		assertTrue(genericCrawlerSectionHtml.contains("Verified Crawlers"));
	}


	@Test
	void testReadmeLinksAreRewrittenToInAppRoutes() {
		DocumentationService service = new DocumentationService();
		DocumentationService.DocumentationPayload readmePayload = service.getDocumentation(DocumentationService.DOC_README);

		assertNotNull(readmePayload);
		String html = readmePayload.html();

		// Verify links to DASHBOARD_GUIDE.md were rewritten to in-app /help?doc=ui
		assertTrue(html.contains("href=\"/help?doc=ui\""), "DASHBOARD_GUIDE.md link should be rewritten to /help?doc=ui");
		assertFalse(html.contains("href=\"DASHBOARD_GUIDE.md\""), "Raw markdown link DASHBOARD_GUIDE.md should not remain");

		// Verify links to SETUP_GUIDE.md were rewritten to in-app /help?doc=setup
		assertTrue(html.contains("href=\"/help?doc=setup\""), "SETUP_GUIDE.md link should be rewritten to /help?doc=setup");
		assertFalse(html.contains("href=\"SETUP_GUIDE.md\""), "Raw markdown link SETUP_GUIDE.md should not remain");
	}

	@Test
	void testExternalLinksOpenInNewTabWithSecurityAttributes() {
		DocumentationService service = new DocumentationService();
		DocumentationService.DocumentationPayload setupPayload = service.getDocumentation(DocumentationService.DOC_SETUP);

		assertNotNull(setupPayload);
		String html = setupPayload.html();

		// SETUP_GUIDE.md contains https://db-ip.com links
		assertTrue(html.contains("target=\"_blank\""), "External links should open in new tab");
		assertTrue(html.contains("rel=\"noopener noreferrer\""), "External links should contain noopener noreferrer");
	}
}
