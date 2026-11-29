package org.henbru.antidos.collector.annotation;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class AnnotationMarkdownServiceTest {

	private final AnnotationMarkdownService service = new AnnotationMarkdownService();

	@Test
	void escapesRawHtmlBlocksAndInlineTags() {
		String html = service.renderToHtml("<script>alert(1)</script>\n\nHello <img src=x onerror=alert(1)> world");

		assertFalse(html.contains("<script"), html);
		assertFalse(html.contains("<img"), html);
		assertTrue(html.contains("&lt;script&gt;"), html);
		assertTrue(html.contains("&lt;img src=x onerror=alert(1)&gt;"), html);
	}

	@Test
	void keepsLineBreakTagUsedByReportTables() {
		String html = service.renderToHtml("| ASN | Org |\n| :--- | :--- |\n| **AS64500** | Example<br>*(Net)* |\n");

		assertTrue(html.contains("<br />"), html);
		assertTrue(html.contains("<table>"), html);
	}

	@Test
	void suppressesHtmlCommentsCompletely() {
		String markdown = "<!-- DAILY_NOTE_START -->\n<!-- DAILY_NOTE_END -->\n\nHello <!-- inline comment --> world";
		String html = service.renderToHtml(markdown);

		assertFalse(html.contains("DAILY_NOTE"), html);
		assertFalse(html.contains("inline comment"), html);
		assertFalse(html.contains("&lt;!--"), html);
		assertFalse(html.contains("<!--"), html);
		assertTrue(html.contains("<p>Hello  world</p>"), html);
	}

	@Test
	void doesNotAllowBreakTagWithInjectedAttributes() {
		String html = service.renderToHtml("a <br onclick=alert(1)> b");

		assertFalse(html.contains("<br onclick"), html);
		assertTrue(html.contains("&lt;br onclick=alert(1)&gt;"), html);
	}

	@Test
	void neutralizesJavascriptAndDataUrls() {
		String html = service.renderToHtml("[x](javascript:alert(1)) ![y](data:text/html;base64,AAAA)");

		assertFalse(html.toLowerCase().contains("javascript:"), html);
		assertFalse(html.toLowerCase().contains("data:text"), html);
	}

	@Test
	void externalHttpLinksStillGetNoopenerAttributes() {
		String html = service.renderToHtml("[docs](https://example.com/guide)");

		assertTrue(html.contains("href=\"https://example.com/guide\""), html);
		assertTrue(html.contains("rel=\"noopener noreferrer\""), html);
	}

	@Test
	void backtickUserAgentCannotBreakOutOfCodeSpanWhenEscapedAtSource() {
		String maliciousUa = "Mozilla/5.0 `<img src=x onerror=alert(1)> ``<script>alert(2)</script>";
		String markdown = "- **User-Agent:** " + MarkdownEscape.codeSpan(maliciousUa);

		String html = service.renderToHtml(markdown);

		assertFalse(html.contains("<img"), html);
		assertFalse(html.contains("<script"), html);
		assertTrue(html.contains("<code>"), html);
	}

	@Test
	void backtickUserAgentIsStillSafeWithoutSourceEscapingBecauseRendererEscapesHtml() {
		String html = service.renderToHtml("- **User-Agent:** `Mozilla` <img src=x onerror=alert(1)> `tail`");

		assertFalse(html.contains("<img"), html);
	}

	@Test
	void blankInputRendersEmptyString() {
		assertEquals("", service.renderToHtml("  "));
		assertEquals("", service.renderToHtml(null));
	}
}
