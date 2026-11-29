package org.henbru.antidos.collector.annotation;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class MarkdownEscapeTest {

	@Test
	void codeSpanUsesLongerFenceThanAnyBacktickRunInValue() {
		assertEquals("`plain`", MarkdownEscape.codeSpan("plain"));
		assertEquals("``a`b``", MarkdownEscape.codeSpan("a`b"));
		assertEquals("```a``b```", MarkdownEscape.codeSpan("a``b"));
	}

	@Test
	void codeSpanPadsValuesThatStartOrEndWithBacktick() {
		String span = MarkdownEscape.codeSpan("`x");
		assertTrue(span.startsWith("`` "), span);
		assertTrue(span.endsWith(" ``"), span);
	}

	@Test
	void codeSpanFlattensControlCharactersAndHandlesBlank() {
		assertEquals("`a b c`", MarkdownEscape.codeSpan("a\nb\rc"));
		assertEquals("–", MarkdownEscape.codeSpan(null));
		assertEquals("–", MarkdownEscape.codeSpan("   "));
	}

	@Test
	void textEscapesMarkdownAndHtmlSignificantCharacters() {
		String escaped = MarkdownEscape.text("<b>*x*</b> [l](u) & `c` | #");

		assertFalse(escaped.contains("<b>"), escaped);
		assertTrue(escaped.contains("\\<b\\>"), escaped);
		assertTrue(escaped.contains("\\*x\\*"), escaped);
		assertTrue(escaped.contains("\\[l\\]\\(u\\)"), escaped);
		assertTrue(escaped.contains("\\&"), escaped);
		assertTrue(escaped.contains("\\|"), escaped);
		assertEquals("–", MarkdownEscape.text(null));
	}
}
