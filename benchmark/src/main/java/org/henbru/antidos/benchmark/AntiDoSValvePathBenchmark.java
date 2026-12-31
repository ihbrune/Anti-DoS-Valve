package org.henbru.antidos.benchmark;

import java.util.concurrent.TimeUnit;

import org.henbru.antidos.AntiDoSValve;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.TearDown;
import org.openjdk.jmh.infra.Blackhole;

/**
 * JMH benchmark measuring {@link AntiDoSValve#isRequestAllowed(String, String, boolean, boolean, boolean, String)}
 * across clean, static-asset, matrix-parameter ({@code ;jsessionid}), and percent-encoded paths
 * to quantify the cost of path normalization in the request hot path.
 */
@State(Scope.Benchmark)
@BenchmarkMode(Mode.Throughput)
@OutputTimeUnit(TimeUnit.SECONDS)
public class AntiDoSValvePathBenchmark {

	private AntiDoSValve valve;
	private String[] ips;
	private int idx;

	private static final String CLEAN_RELEVANT_PATH = "/catalog/course/details/2026";
	private static final String CLEAN_STATIC_PATH = "/assets/app-bundle.min.css";
	private static final String JSESSIONID_PATH = "/catalog/course/details/2026;jsessionid=9F8E7D6C5B4A3210FEDCBA9876543210";
	private static final String ENCODED_BYPASS_PATH = "/%63atalog/course/details;x=.css";
	private static final String UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36";

	@Setup
	public void setup() {
		valve = new AntiDoSValve();
		valve.setMonitorName("BENCH-PATH-VALVE");
		valve.setRelevantPaths("/catalog/.*");
		valve.setNonRelevantPaths(".*\\.(css|js|png|jpg|jpeg|gif|ico|woff|woff2|svg)$");
		valve.setMaxIPCacheSize(100_000);
		valve.setNumberOfSlots(5);
		valve.setSlotLength(60);
		valve.setAllowedRequestsPerSlot(1_000_000);

		ips = new String[1024];
		for (int i = 0; i < ips.length; i++) {
			ips[i] = "198.51." + ((i >>> 8) & 0xFF) + "." + (i & 0xFF);
		}
		idx = 0;
	}

	@TearDown
	public void tearDown() {
		if (valve != null) {
			try {
				valve.stop();
			} catch (Exception ignored) {
			}
		}
	}

	@Benchmark
	public void cleanRelevantPath(Blackhole bh) {
		String ip = ips[(idx++) & 1023];
		bh.consume(valve.isRequestAllowed(ip, CLEAN_RELEVANT_PATH, false, false, false, UA));
	}

	@Benchmark
	public void cleanStaticNonRelevantPath(Blackhole bh) {
		String ip = ips[(idx++) & 1023];
		bh.consume(valve.isRequestAllowed(ip, CLEAN_STATIC_PATH, false, false, false, UA));
	}

	@Benchmark
	public void jsessionIdMatrixParamPath(Blackhole bh) {
		String ip = ips[(idx++) & 1023];
		bh.consume(valve.isRequestAllowed(ip, JSESSIONID_PATH, false, false, false, UA));
	}

	@Benchmark
	public void encodedAndMatrixBypassPath(Blackhole bh) {
		String ip = ips[(idx++) & 1023];
		bh.consume(valve.isRequestAllowed(ip, ENCODED_BYPASS_PATH, false, false, false, UA));
	}
}
