package org.henbru.antidos.collector.security;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.henbru.antidos.collector.config.CollectorProperties;
import org.henbru.antidos.collector.config.CollectorProperties.HeadersConfig.CspMode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@SuppressWarnings("null")
class SecurityHeadersTest {

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private CollectorProperties properties;

	@BeforeEach
	@AfterEach
	void resetHeaderConfig() {
		properties.getSecurity().getHeaders().setEnabled(true);
		properties.getSecurity().getHeaders().setCspMode(CspMode.ENFORCE);
	}

	@Test
	void defaultCspModeIsEnforce() {
		CollectorProperties fresh = new CollectorProperties();
		org.junit.jupiter.api.Assertions.assertEquals(CspMode.ENFORCE, fresh.getSecurity().getHeaders().getCspMode());
	}

	@Test
	void dashboardPagesCarryBaselineHeadersAndEnforcedCspByDefault() throws Exception {
		mockMvc.perform(get("/system"))
				.andExpect(status().isOk())
				.andExpect(header().string("X-Content-Type-Options", "nosniff"))
				.andExpect(header().string("X-Frame-Options", "DENY"))
				.andExpect(header().string("Referrer-Policy", "same-origin"))
				.andExpect(header().exists("Permissions-Policy"))
				.andExpect(header().doesNotExist("Content-Security-Policy-Report-Only"))
				.andExpect(header().string("Content-Security-Policy",
						containsString("default-src 'self'")))
				.andExpect(header().string("Content-Security-Policy",
						containsString("connect-src 'self'")))
				.andExpect(header().string("Content-Security-Policy",
						containsString("object-src 'none'")))
				.andExpect(header().string("Content-Security-Policy",
						containsString("frame-ancestors 'none'")));
	}

	@Test
	void reportOnlyModeSendsReportOnlyCspHeader() throws Exception {
		properties.getSecurity().getHeaders().setCspMode(CspMode.REPORT_ONLY);

		mockMvc.perform(get("/system"))
				.andExpect(status().isOk())
				.andExpect(header().string("Content-Security-Policy-Report-Only", startsWith("default-src 'self'")))
				.andExpect(header().doesNotExist("Content-Security-Policy"));
	}

	@Test
	void offModeKeepsBaselineHeadersButSendsNoCsp() throws Exception {
		properties.getSecurity().getHeaders().setCspMode(CspMode.OFF);

		mockMvc.perform(get("/system"))
				.andExpect(status().isOk())
				.andExpect(header().string("X-Content-Type-Options", "nosniff"))
				.andExpect(header().doesNotExist("Content-Security-Policy"))
				.andExpect(header().doesNotExist("Content-Security-Policy-Report-Only"));
	}

	@Test
	void disabledHeadersSendNothing() throws Exception {
		properties.getSecurity().getHeaders().setEnabled(false);

		mockMvc.perform(get("/system"))
				.andExpect(status().isOk())
				.andExpect(header().doesNotExist("X-Content-Type-Options"))
				.andExpect(header().doesNotExist("X-Frame-Options"))
				.andExpect(header().doesNotExist("Content-Security-Policy-Report-Only"));
	}

	@Test
	void jsonEndpointsGetTheStrictApiPolicy() throws Exception {
		properties.getSecurity().getHeaders().setCspMode(CspMode.ENFORCE);

		mockMvc.perform(post("/mcp")
						.contentType(MediaType.APPLICATION_JSON)
						.content("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}"))
				.andExpect(status().isOk())
				.andExpect(header().string("X-Content-Type-Options", "nosniff"))
				.andExpect(header().string("Content-Security-Policy",
						"default-src 'none'; frame-ancestors 'none'"));
	}

	@Test
	void staticAssetsAreCoveredToo() throws Exception {
		mockMvc.perform(get("/js/htmx-lite.js"))
				.andExpect(status().isOk())
				.andExpect(header().string("X-Content-Type-Options", "nosniff"));
	}

	@Test
	void hstsHeaderIsSentOnlyOnHttpsRequestsWhenEnabled() throws Exception {
		// Plain HTTP: no HSTS header
		mockMvc.perform(get("/system"))
				.andExpect(status().isOk())
				.andExpect(header().doesNotExist("Strict-Transport-Security"));

		// HTTPS (request.isSecure() == true): HSTS header emitted
		mockMvc.perform(get("/system").secure(true))
				.andExpect(status().isOk())
				.andExpect(header().string("Strict-Transport-Security", "max-age=31536000; includeSubDomains"));

		// Disabled via config: no HSTS header even on HTTPS
		properties.getSecurity().getHeaders().setHstsEnabled(false);
		try {
			mockMvc.perform(get("/system").secure(true))
					.andExpect(status().isOk())
					.andExpect(header().doesNotExist("Strict-Transport-Security"));
		} finally {
			properties.getSecurity().getHeaders().setHstsEnabled(true);
		}
	}
}
