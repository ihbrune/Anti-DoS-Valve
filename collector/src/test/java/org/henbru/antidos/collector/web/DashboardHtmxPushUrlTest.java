package org.henbru.antidos.collector.web;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@SuppressWarnings("null")
class DashboardHtmxPushUrlTest {

	@Autowired
	private MockMvc mockMvc;

	@Test
	void profilesFragmentPushesFullProfilesPageUrlWhenOnProfilesPage() throws Exception {
		mockMvc.perform(get("/fragments/profiles-table?activityPattern=BLOCKED&sortBy=SURGE")
						.header("HX-Request", "true")
						.header("HX-Current-URL", "http://localhost:8090/profiles"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Push-Url", "/profiles?activityPattern=BLOCKED&sortBy=SURGE"));
	}

	@Test
	void offendersFragmentPushesFullOffendersPageUrlWhenOnOffendersPage() throws Exception {
		mockMvc.perform(get("/fragments/offenders-table?groupBy=SUBNET")
						.header("HX-Request", "true")
						.header("HX-Current-URL", "http://localhost:8090/offenders"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Push-Url", "/offenders?groupBy=SUBNET"));
	}

	@Test
	void eventsFragmentPushesFullEventsPageUrlWhenOnEventsPage() throws Exception {
		mockMvc.perform(get("/fragments/events-table?status=BLOCKED")
						.header("HX-Request", "true")
						.header("HX-Current-URL", "http://localhost:8090/events"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Push-Url", "/events?status=BLOCKED"));
	}

	@Test
	void analyticsFragmentPushesAnalyticsUrlOnAnalyticsPageButNotOnDashboardRoot() throws Exception {
		mockMvc.perform(get("/fragments/analytics-overview?hours=6&tab=resources")
						.header("HX-Request", "true")
						.header("HX-Current-URL", "http://localhost:8090/analytics"))
				.andExpect(status().isOk())
				.andExpect(header().string("HX-Push-Url", "/analytics?hours=6&tab=resources"));

		// Embedded analytics card on '/' must NOT rewrite the browser URL to '/analytics'
		mockMvc.perform(get("/fragments/analytics-overview?hours=6&tab=charts")
						.header("HX-Request", "true")
						.header("HX-Current-URL", "http://localhost:8090/"))
				.andExpect(status().isOk())
				.andExpect(header().doesNotExist("HX-Push-Url"));
	}

	@Test
	void systemRetentionCardUsesNativeHtmx4PartialInsteadOfOob() throws Exception {
		mockMvc.perform(get("/system"))
				.andExpect(status().isOk())
				.andExpect(content().string(containsString("<template type=\"partial\" hx hx-target=\"#toast-container\" hx-swap=\"innerHTML\">")))
				.andExpect(content().string(not(containsString("hx-swap-oob"))));
	}
}
