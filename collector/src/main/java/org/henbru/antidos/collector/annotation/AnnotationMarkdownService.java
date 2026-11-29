package org.henbru.antidos.collector.annotation;

import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import org.commonmark.Extension;
import org.commonmark.ext.autolink.AutolinkExtension;
import org.commonmark.ext.gfm.tables.TablesExtension;
import org.commonmark.node.HtmlBlock;
import org.commonmark.node.HtmlInline;
import org.commonmark.node.Link;
import org.commonmark.node.Node;
import org.commonmark.parser.Parser;
import org.commonmark.renderer.NodeRenderer;
import org.commonmark.renderer.html.HtmlNodeRendererContext;
import org.commonmark.renderer.html.HtmlRenderer;
import org.commonmark.renderer.html.HtmlWriter;
import org.commonmark.renderer.html.UrlSanitizer;
import org.springframework.stereotype.Service;

/**
 * Service for securely parsing and rendering operator markdown annotations and generated daily
 * reports into HTML.
 *
 * <p>Markdown text may embed attacker-controlled telemetry (User-Agent strings, request URIs) and
 * the rendered HTML is emitted unescaped by the Thymeleaf templates ({@code th:utext}). Raw HTML
 * passthrough is therefore disabled: every raw HTML fragment is rendered as visible text, with the
 * single exception of the line-break tag {@code <br>}, which generated report tables rely on.
 * Link and image URLs are restricted to safe protocols ({@code http}, {@code https},
 * {@code mailto}).
 */
@Service
public class AnnotationMarkdownService {

	/** The only raw HTML fragment permitted in Markdown input: a plain line break. */
	private static final Pattern ALLOWED_BREAK_TAG = Pattern.compile("(?i)<br\\s*/?>");

	/** Matches one or more complete HTML comments with optional surrounding whitespace. */
	private static final Pattern HTML_COMMENT_PATTERN = Pattern.compile("(?s)^(?:<!--.*?-->\\s*)+$");

	private final Parser parser;
	private final HtmlRenderer renderer;

	public AnnotationMarkdownService() {
		List<Extension> extensions = Arrays.asList(
				TablesExtension.create(),
				AutolinkExtension.create()
		);
		this.parser = Parser.builder().extensions(extensions).build();

		HtmlRenderer.Builder rendererBuilder = HtmlRenderer.builder()
				.extensions(extensions)
				.sanitizeUrls(true)
				.urlSanitizer(new SafeProtocolUrlSanitizer())
				.nodeRendererFactory(SafeHtmlNodeRenderer::new);
		rendererBuilder.attributeProviderFactory(context -> (node, tagName, attributes) -> {
			if (node instanceof Link && "a".equals(tagName)) {
				String href = attributes.get("href");
				if (href != null && (href.startsWith("http://") || href.startsWith("https://"))) {
					attributes.put("target", "_blank");
					attributes.put("rel", "noopener noreferrer");
				}
			}
		});
		this.renderer = rendererBuilder.build();
	}

	/**
	 * Converts markdown text into rendered HTML.
	 */
	public String renderToHtml(String markdown) {
		if (markdown == null || markdown.isBlank()) {
			return "";
		}
		Node document = parser.parse(markdown.trim());
		return renderer.render(document);
	}

	/**
	 * Allows only {@code http}, {@code https} and {@code mailto} URLs (plus scheme-less relative
	 * URLs) for both links and images. Anything else, including {@code javascript:} and
	 * {@code data:}, is replaced by an empty URL.
	 */
	private static final class SafeProtocolUrlSanitizer implements UrlSanitizer {

		private static final Set<String> ALLOWED_SCHEMES = Set.of("http", "https", "mailto");

		@Override
		public String sanitizeLinkUrl(String url) {
			return sanitize(url);
		}

		@Override
		public String sanitizeImageUrl(String url) {
			return sanitize(url);
		}

		private static String sanitize(String url) {
			if (url == null) {
				return "";
			}
			String stripped = url.strip();
			StringBuilder visible = new StringBuilder(stripped.length());
			for (int i = 0; i < stripped.length(); i++) {
				char c = stripped.charAt(i);
				if (c > 0x20 && c != 0x7f) {
					visible.append(c);
				}
			}
			String normalized = visible.toString();
			int colon = normalized.indexOf(':');
			if (colon < 0) {
				return stripped;
			}
			int firstDelimiter = normalized.length();
			for (char d : new char[] {'/', '?', '#'}) {
				int idx = normalized.indexOf(d);
				if (idx >= 0) {
					firstDelimiter = Math.min(firstDelimiter, idx);
				}
			}
			if (colon > firstDelimiter) {
				return stripped;
			}
			String scheme = normalized.substring(0, colon).toLowerCase(java.util.Locale.ROOT);
			return ALLOWED_SCHEMES.contains(scheme) ? stripped : "";
		}
	}

	/**
	 * Renders raw HTML nodes ({@link HtmlInline} and {@link HtmlBlock}) safely:
	 * <ul>
	 *   <li>Pure HTML comments ({@code <!-- ... -->}) are discarded completely so technical delimiters
	 *       do not leak into visible text.</li>
	 *   <li>The safe line-break tag {@code <br>} passes through as {@code <br />}.</li>
	 *   <li>All other raw HTML fragments are rendered as escaped text to prevent XSS injection.</li>
	 * </ul>
	 */
	private static final class SafeHtmlNodeRenderer implements NodeRenderer {

		private final HtmlWriter html;

		SafeHtmlNodeRenderer(HtmlNodeRendererContext context) {
			this.html = context.getWriter();
		}

		@Override
		public Set<Class<? extends Node>> getNodeTypes() {
			return Set.of(HtmlInline.class, HtmlBlock.class);
		}

		@Override
		public void render(Node node) {
			if (node instanceof HtmlInline inline) {
				String literal = inline.getLiteral();
				if (literal != null && ALLOWED_BREAK_TAG.matcher(literal).matches()) {
					html.raw("<br />");
				} else if (literal != null && isHtmlComment(literal)) {
					// Drop HTML comments completely - never emit them to HTML
				} else {
					html.text(literal != null ? literal : "");
				}
			} else if (node instanceof HtmlBlock block) {
				String literal = block.getLiteral();
				if (literal != null && isHtmlComment(literal)) {
					// Drop HTML comments completely - never emit them to HTML
				} else {
					html.line();
					html.tag("p");
					html.text(literal != null ? literal : "");
					html.tag("/p");
					html.line();
				}
			}
		}

		private static boolean isHtmlComment(String literal) {
			return HTML_COMMENT_PATTERN.matcher(literal.strip()).matches();
		}
	}
}
