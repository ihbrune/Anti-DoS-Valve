package org.henbru.antidos.collector.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

class McpSqlRolesConfigTest {

	@Test
	void defaultsToAllRolesAndIsNotRestricted() {
		CollectorProperties.McpConfig cfg = new CollectorProperties().getMcp();

		assertEquals(CollectorTokenRole.values().length, cfg.getSqlAllowedRoles().size());
		assertFalse(cfg.isSqlRolesRestricted());
		for (CollectorTokenRole role : CollectorTokenRole.values()) {
			assertTrue(cfg.isSqlAllowedForRole(role));
		}
	}

	@Test
	void restrictedListOnlyAllowsListedRoles() {
		CollectorProperties.McpConfig cfg = new CollectorProperties().getMcp();
		cfg.setSqlAllowedRoles(List.of(CollectorTokenRole.ADMIN, CollectorTokenRole.OPERATOR,
				CollectorTokenRole.VIEWER, CollectorTokenRole.ADMIN));

		assertTrue(cfg.isSqlRolesRestricted());
		assertEquals(3, cfg.getSqlAllowedRoles().size());
		assertTrue(cfg.isSqlAllowedForRole(CollectorTokenRole.VIEWER));
		assertFalse(cfg.isSqlAllowedForRole(CollectorTokenRole.AI_AGENT));
	}

	@Test
	void emptyOrNullListFallsBackToAllRoles() {
		CollectorProperties.McpConfig cfg = new CollectorProperties().getMcp();
		cfg.setSqlAllowedRoles(List.of(CollectorTokenRole.ADMIN));
		cfg.setSqlAllowedRoles(List.of());
		assertFalse(cfg.isSqlRolesRestricted());

		cfg.setSqlAllowedRoles(List.of(CollectorTokenRole.ADMIN));
		cfg.setSqlAllowedRoles(null);
		assertFalse(cfg.isSqlRolesRestricted());
	}

	@Test
	void requestsWithoutPrincipalAreNeverRestricted() {
		CollectorProperties.McpConfig cfg = new CollectorProperties().getMcp();
		cfg.setSqlAllowedRoles(List.of(CollectorTokenRole.ADMIN));

		assertTrue(cfg.isSqlAllowedForRole(null));
	}
}
