package org.henbru.antidos.collector.aggregation;

import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.henbru.antidos.collector.model.MonitoredValve;

/**
 * Classifies each active Valve in a server's pipeline into its role for deduplicated
 * ("Net Incoming") request counting so cascaded Valves do not multiply request totals.
 *
 * <ul>
 *   <li>{@link Role#NET_ENTRY}: First active {@code MARKING} Valve with
 *       {@code relevantAuthScope = ALL} (or, as fallback, the first active {@code ALL} Valve).
 *       Its {@code total_requests} represent all requests that reached the baseline layer.</li>
 *   <li>{@link Role#PRE_BLOCK}: Active {@code BLOCKING} Valves placed ahead of {@code NET_ENTRY}
 *       in {@code pipelineOrder}. Requests blocked here never reached {@code NET_ENTRY}, so their
 *       blocked request counts are added to the server's net incoming total.</li>
 *   <li>{@link Role#DOWNSTREAM}: All remaining (downstream or inactive) Valves, excluded from
 *       the net incoming total to prevent double-counting.</li>
 * </ul>
 */
public final class PipelineTrafficAccounting {

	public enum Role {
		PRE_BLOCK,
		NET_ENTRY,
		DOWNSTREAM;

		public boolean contributesToNetTotal() {
			return this == PRE_BLOCK || this == NET_ENTRY;
		}
	}

	private PipelineTrafficAccounting() {
	}

	/**
	 * Classifies all Valves of a single server into {@link Role} values, keyed by {@code valveName}.
	 */
	public static Map<String, Role> classifyServerPipeline(List<MonitoredValve> valves) {
		Map<String, Role> result = new LinkedHashMap<>();
		if (valves == null || valves.isEmpty()) {
			return result;
		}

		List<MonitoredValve> activeSorted = valves.stream()
				.filter(MonitoredValve::isActive)
				.sorted(Comparator.comparingInt(MonitoredValve::pipelineOrder)
						.thenComparing(MonitoredValve::valveName))
				.toList();

		MonitoredValve entry = activeSorted.stream()
				.filter(v -> !v.isBlocking() && "ALL".equalsIgnoreCase(v.relevantAuthScope()))
				.findFirst()
				.or(() -> activeSorted.stream()
						.filter(v -> "ALL".equalsIgnoreCase(v.relevantAuthScope()))
						.findFirst())
				.or(() -> activeSorted.stream().findFirst())
				.orElse(null);

		for (MonitoredValve v : valves) {
			if (!v.isActive() || entry == null) {
				result.put(v.valveName(), Role.DOWNSTREAM);
			} else if (v.valveName().equals(entry.valveName())) {
				result.put(v.valveName(), Role.NET_ENTRY);
			} else if (v.isBlocking() && v.pipelineOrder() < entry.pipelineOrder()) {
				result.put(v.valveName(), Role.PRE_BLOCK);
			} else {
				result.put(v.valveName(), Role.DOWNSTREAM);
			}
		}
		return result;
	}
}
