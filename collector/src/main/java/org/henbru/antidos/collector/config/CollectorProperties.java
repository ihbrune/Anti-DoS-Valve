package org.henbru.antidos.collector.config;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.henbru.antidos.collector.security.CollectorAuthContext;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Global configuration properties for the Anti-DoS Collector service.
 */
@ConfigurationProperties(prefix = "collector")
public class CollectorProperties {

	private String configFile = "collector-config.yaml";
	private int pollIntervalSeconds = 15;
	private int retentionDays = 30;
	private int activeEventRetentionHours = 24;
	private int pollLogRetentionDays = 1;
	private int entityRetentionDays = 60;
	private int userAgentRetentionDays = 60;
	private int slowPollThresholdMs = 1000;
	private int maxCatchUpSlotsPerPoll = 2;
	private int maxCatchUpLagSlots = 6;
	private long endpointPollTimeoutMs = 25_000L;
	private int hostConcurrencyTimeoutSeconds = 15;
	private CollectorMode mode = CollectorMode.FULL;
	private boolean viewerMigrateOnStartup = false;
	private boolean demoMode = false;
	private int demoInstanceCount = 1;
	private boolean parallelFleetPolling = true;
	private int rollupWindowMinutes = 60;
	private int resourceRollupWindowMinutes = 5;
	private int rollupRetentionDays = 30;
	private int lowActivityRollupRetentionDays = 7;
	private long lowActivityRollupMaxRequests = 5L;
	private boolean autoVacuumEnabled = true;
	private long vacuumThresholdBytes = 50L * 1024L * 1024L; // 50 MB freespace threshold for auto-vacuum
	private boolean rollupEnabled = true;
	private boolean reportEnabled = true;
	private String reportCron = "0 0 1 * * *"; // Daily at 01:00 AM (2 hours prior to 03:00 AM retention cleanup)
	private long surgeMinRequests = 1000L; // De minimis volume threshold: min. 24h requests required to qualify as High Surge
	private double surgeMultiplierAlert = 5.0; // Multiplier threshold above 30d baseline to qualify as High Surge
	private String mitigationToken; // Optional fleet-wide default write token for dynamic CIDR mitigation
	private int defaultMitigationTtlMinutes = 60;
	private AutoMitigationConfig autoMitigation = new AutoMitigationConfig();
	private UserAgentHeuristicConfig userAgentHeuristics = new UserAgentHeuristicConfig();
	private NotificationConfig notification = new NotificationConfig();
	private ProxyConfig proxy = new ProxyConfig();
	private DailyReportConfig dailyReport = new DailyReportConfig();
	private BrowserReferenceConfig browserReference = new BrowserReferenceConfig();
	private SecurityConfig security = new SecurityConfig();
	private SelfProtectionConfig selfProtection = new SelfProtectionConfig();
	private EndpointAnalyticsConfig endpointAnalytics = new EndpointAnalyticsConfig();
	private McpConfig mcp = new McpConfig();
	private List<EndpointConfig> endpoints = new ArrayList<>();
	private EnrichmentConfig enrichment = new EnrichmentConfig();
	private List<InternalNetworkConfig> internalNetworks = new ArrayList<>();

	/**
	 * Fleet-wide fallback rule for telemetry and active tracking.
	 * Default: collectActive=false (activeLimit=0), activeMinCount=10, activeLimit="1000".
	 */
	private ValveRuleConfig defaultValveRules = new ValveRuleConfig(false, 10, "1000");

	/**
	 * Global telemetry rules keyed by valve name (case-insensitive lookup).
	 * Applies across all servers in the fleet unless overridden at endpoint level.
	 */
	private Map<String, ValveRuleConfig> valveRules = new LinkedHashMap<>();

	public String getConfigFile() {
		return configFile;
	}

	public void setConfigFile(String configFile) {
		this.configFile = configFile;
	}

	public int getPollIntervalSeconds() {
		return pollIntervalSeconds;
	}

	public void setPollIntervalSeconds(int pollIntervalSeconds) {
		this.pollIntervalSeconds = pollIntervalSeconds;
	}

	public int getRetentionDays() {
		return retentionDays;
	}

	public void setRetentionDays(int retentionDays) {
		this.retentionDays = retentionDays;
	}

	public int getActiveEventRetentionHours() {
		return activeEventRetentionHours;
	}

	public void setActiveEventRetentionHours(int activeEventRetentionHours) {
		this.activeEventRetentionHours = Math.max(1, activeEventRetentionHours);
	}

	public boolean isAutoVacuumEnabled() {
		return autoVacuumEnabled;
	}

	public void setAutoVacuumEnabled(boolean autoVacuumEnabled) {
		this.autoVacuumEnabled = autoVacuumEnabled;
	}

	public long getVacuumThresholdBytes() {
		return vacuumThresholdBytes;
	}

	public void setVacuumThresholdBytes(long vacuumThresholdBytes) {
		this.vacuumThresholdBytes = Math.max(1024L * 1024L, vacuumThresholdBytes);
	}

	public int getPollLogRetentionDays() {
		return pollLogRetentionDays;
	}

	public void setPollLogRetentionDays(int pollLogRetentionDays) {
		this.pollLogRetentionDays = pollLogRetentionDays;
	}

	public int getEntityRetentionDays() {
		return entityRetentionDays;
	}

	public void setEntityRetentionDays(int entityRetentionDays) {
		this.entityRetentionDays = entityRetentionDays;
	}

	public int getUserAgentRetentionDays() {
		return userAgentRetentionDays;
	}

	public void setUserAgentRetentionDays(int userAgentRetentionDays) {
		this.userAgentRetentionDays = Math.max(1, userAgentRetentionDays);
	}

	public int getSlowPollThresholdMs() {
		return slowPollThresholdMs;
	}

	public void setSlowPollThresholdMs(int slowPollThresholdMs) {
		this.slowPollThresholdMs = slowPollThresholdMs;
	}

	public int getMaxCatchUpSlotsPerPoll() {
		return maxCatchUpSlotsPerPoll;
	}

	public void setMaxCatchUpSlotsPerPoll(int maxCatchUpSlotsPerPoll) {
		this.maxCatchUpSlotsPerPoll = Math.max(1, maxCatchUpSlotsPerPoll);
	}

	public int getMaxCatchUpLagSlots() {
		return maxCatchUpLagSlots;
	}

	public void setMaxCatchUpLagSlots(int maxCatchUpLagSlots) {
		this.maxCatchUpLagSlots = Math.max(1, maxCatchUpLagSlots);
	}

	public long getEndpointPollTimeoutMs() {
		return endpointPollTimeoutMs;
	}

	public void setEndpointPollTimeoutMs(long endpointPollTimeoutMs) {
		this.endpointPollTimeoutMs = Math.max(1000L, endpointPollTimeoutMs);
	}

	public int getHostConcurrencyTimeoutSeconds() {
		return hostConcurrencyTimeoutSeconds;
	}

	public void setHostConcurrencyTimeoutSeconds(int hostConcurrencyTimeoutSeconds) {
		this.hostConcurrencyTimeoutSeconds = hostConcurrencyTimeoutSeconds;
	}

	public CollectorMode getMode() {
		return mode != null ? mode : CollectorMode.FULL;
	}

	public void setMode(CollectorMode mode) {
		this.mode = mode != null ? mode : CollectorMode.FULL;
	}

	/**
	 * Resolves the effective runtime mode for the current request by intersecting the
	 * instance-wide {@link #getMode()} with any authenticated request token or session role.
	 */
	public CollectorMode getEffectiveMode() {
		CollectorMode base = getMode();
		if (base == CollectorMode.HEADLESS || base == CollectorMode.VIEWER) {
			return base;
		}
		CollectorAuthContext.AuthPrincipal principal = CollectorAuthContext.get();
		if (principal == null || principal.role() == null) {
			return base;
		}
		if (principal.role().isViewer()) {
			return CollectorMode.VIEWER;
		}
		if (principal.role().isOperatorEquivalent()) {
			return CollectorMode.OPERATOR;
		}
		return base;
	}

	public boolean isViewerMode() {
		return getEffectiveMode().isViewer();
	}

	public boolean isHeadlessMode() {
		return getMode().isHeadless();
	}

	public boolean isOperatorMode() {
		return getEffectiveMode().isOperator();
	}

	public boolean canModifyOperationalData() {
		return getEffectiveMode().canModifyOperationalData();
	}

	public boolean canPerformSystemAdmin() {
		return getEffectiveMode().canPerformSystemAdmin();
	}

	public SecurityConfig getSecurity() {
		if (security == null) {
			security = new SecurityConfig();
		}
		return security;
	}

	public void setSecurity(SecurityConfig security) {
		this.security = security != null ? security : new SecurityConfig();
	}

	public SelfProtectionConfig getSelfProtection() {
		if (selfProtection == null) {
			selfProtection = new SelfProtectionConfig();
		}
		return selfProtection;
	}

	public void setSelfProtection(SelfProtectionConfig selfProtection) {
		this.selfProtection = selfProtection != null ? selfProtection : new SelfProtectionConfig();
	}

	public boolean isViewerMigrateOnStartup() {
		return viewerMigrateOnStartup;
	}

	public void setViewerMigrateOnStartup(boolean viewerMigrateOnStartup) {
		this.viewerMigrateOnStartup = viewerMigrateOnStartup;
	}

	public boolean isDemoMode() {
		return demoMode;
	}

	public void setDemoMode(boolean demoMode) {
		this.demoMode = demoMode;
	}

	public int getDemoInstanceCount() {
		return demoInstanceCount;
	}

	public void setDemoInstanceCount(int demoInstanceCount) {
		this.demoInstanceCount = demoInstanceCount;
	}

	public boolean isParallelFleetPolling() {
		return parallelFleetPolling;
	}

	public void setParallelFleetPolling(boolean parallelFleetPolling) {
		this.parallelFleetPolling = parallelFleetPolling;
	}

	public List<EndpointConfig> getEndpoints() {
		return endpoints;
	}

	public void setEndpoints(List<EndpointConfig> endpoints) {
		this.endpoints = endpoints != null ? endpoints : new ArrayList<>();
	}

	public EnrichmentConfig getEnrichment() {
		return enrichment;
	}

	public void setEnrichment(EnrichmentConfig enrichment) {
		this.enrichment = enrichment != null ? enrichment : new EnrichmentConfig();
	}

	public List<InternalNetworkConfig> getInternalNetworks() {
		return internalNetworks;
	}

	public void setInternalNetworks(List<InternalNetworkConfig> internalNetworks) {
		this.internalNetworks = internalNetworks != null ? internalNetworks : new ArrayList<>();
	}

	public ValveRuleConfig getDefaultValveRules() {
		return defaultValveRules;
	}

	public void setDefaultValveRules(ValveRuleConfig defaultValveRules) {
		this.defaultValveRules = defaultValveRules != null ? defaultValveRules : new ValveRuleConfig(false, 10, "1000");
	}

	public Map<String, ValveRuleConfig> getValveRules() {
		return valveRules;
	}

	public void setValveRules(Map<String, ValveRuleConfig> valveRules) {
		this.valveRules = valveRules != null ? valveRules : new LinkedHashMap<>();
	}

	public int getRollupWindowMinutes() {
		return rollupWindowMinutes;
	}

	public void setRollupWindowMinutes(int rollupWindowMinutes) {
		this.rollupWindowMinutes = Math.max(1, rollupWindowMinutes);
	}

	public int getResourceRollupWindowMinutes() {
		return resourceRollupWindowMinutes;
	}

	public void setResourceRollupWindowMinutes(int resourceRollupWindowMinutes) {
		this.resourceRollupWindowMinutes = Math.max(1, Math.min(60, resourceRollupWindowMinutes));
	}

	public int getRollupRetentionDays() {
		return rollupRetentionDays;
	}

	public void setRollupRetentionDays(int rollupRetentionDays) {
		this.rollupRetentionDays = Math.max(1, rollupRetentionDays);
	}

	public int getLowActivityRollupRetentionDays() {
		return lowActivityRollupRetentionDays;
	}

	public void setLowActivityRollupRetentionDays(int lowActivityRollupRetentionDays) {
		this.lowActivityRollupRetentionDays = Math.max(1, lowActivityRollupRetentionDays);
	}

	public long getLowActivityRollupMaxRequests() {
		return lowActivityRollupMaxRequests;
	}

	public void setLowActivityRollupMaxRequests(long lowActivityRollupMaxRequests) {
		this.lowActivityRollupMaxRequests = Math.max(0L, lowActivityRollupMaxRequests);
	}

	public boolean isRollupEnabled() {
		return rollupEnabled;
	}

	public void setRollupEnabled(boolean rollupEnabled) {
		this.rollupEnabled = rollupEnabled;
	}

	public boolean isReportEnabled() {
		return reportEnabled;
	}

	public void setReportEnabled(boolean reportEnabled) {
		this.reportEnabled = reportEnabled;
	}

	public String getReportCron() {
		return reportCron;
	}

	public void setReportCron(String reportCron) {
		this.reportCron = reportCron;
	}

	public long getSurgeMinRequests() {
		return surgeMinRequests;
	}

	public void setSurgeMinRequests(long surgeMinRequests) {
		this.surgeMinRequests = Math.max(1L, surgeMinRequests);
	}

	public double getSurgeMultiplierAlert() {
		return surgeMultiplierAlert;
	}

	public void setSurgeMultiplierAlert(double surgeMultiplierAlert) {
		this.surgeMultiplierAlert = Math.max(1.0, surgeMultiplierAlert);
	}

	public String getMitigationToken() {
		return mitigationToken;
	}

	public void setMitigationToken(String mitigationToken) {
		this.mitigationToken = mitigationToken;
	}

	public int getDefaultMitigationTtlMinutes() {
		return defaultMitigationTtlMinutes;
	}

	public void setDefaultMitigationTtlMinutes(int defaultMitigationTtlMinutes) {
		this.defaultMitigationTtlMinutes = Math.max(1, defaultMitigationTtlMinutes);
	}

	public AutoMitigationConfig getAutoMitigation() {
		return autoMitigation;
	}

	public void setAutoMitigation(AutoMitigationConfig autoMitigation) {
		this.autoMitigation = autoMitigation != null ? autoMitigation : new AutoMitigationConfig();
	}

	public UserAgentHeuristicConfig getUserAgentHeuristics() {
		if (userAgentHeuristics == null) {
			userAgentHeuristics = new UserAgentHeuristicConfig();
		}
		return userAgentHeuristics;
	}

	public void setUserAgentHeuristics(UserAgentHeuristicConfig userAgentHeuristics) {
		this.userAgentHeuristics = userAgentHeuristics != null ? userAgentHeuristics : new UserAgentHeuristicConfig();
	}

	public NotificationConfig getNotification() {
		return notification;
	}

	public void setNotification(NotificationConfig notification) {
		this.notification = notification != null ? notification : new NotificationConfig();
	}

	public ProxyConfig getProxy() {
		return proxy;
	}

	public void setProxy(ProxyConfig proxy) {
		this.proxy = proxy != null ? proxy : new ProxyConfig();
	}

	/**
	 * Returns the effective outbound HTTP proxy configuration for external internet calls
	 * (webhooks, crawler IP feeds, browser version APIs). Prefers the central
	 * {@code collector.proxy} block and falls back to the legacy
	 * {@code collector.notification.proxy} block for backward compatibility.
	 */
	public ProxyConfig getEffectiveProxy() {
		if (proxy != null && proxy.isActive()) {
			return proxy;
		}
		if (notification != null && notification.getProxy() != null && notification.getProxy().isActive()) {
			return notification.getProxy();
		}
		return proxy != null ? proxy : new ProxyConfig();
	}

	public DailyReportConfig getDailyReport() {
		return dailyReport;
	}

	public void setDailyReport(DailyReportConfig dailyReport) {
		this.dailyReport = dailyReport != null ? dailyReport : new DailyReportConfig();
	}

	public BrowserReferenceConfig getBrowserReference() {
		return browserReference;
	}

	public void setBrowserReference(BrowserReferenceConfig browserReference) {
		this.browserReference = browserReference != null ? browserReference : new BrowserReferenceConfig();
	}

	public EndpointAnalyticsConfig getEndpointAnalytics() {
		return endpointAnalytics;
	}

	public void setEndpointAnalytics(EndpointAnalyticsConfig endpointAnalytics) {
		this.endpointAnalytics = endpointAnalytics != null ? endpointAnalytics : new EndpointAnalyticsConfig();
	}

	public boolean isMcpSqlToolEffectivelyEnabled() {
		return getMcp().isSqlToolEnabled() && (!isDemoMode() || getMcp().isSqlAllowedInDemoMode());
	}

	public McpConfig getMcp() {
		if (mcp == null) {
			mcp = new McpConfig();
		}
		return mcp;
	}

	public void setMcp(McpConfig mcp) {
		this.mcp = mcp != null ? mcp : new McpConfig();
	}

	/**
	 * Configuration properties for authoritative browser release version intelligence.
	 */
	public static class BrowserReferenceConfig {
		private boolean enabled = true;
		private String chromeApiUrl = "https://versionhistory.googleapis.com/v1/chrome/platforms/all/channels/all/versions";
		private String firefoxApiUrl = "https://product-details.mozilla.org/1.0/firefox_versions.json";
		/**
		 * Optional override list for OS-bound Apple Safari versions.
		 * When empty (default), the bundled {@code browser-versions-baseline.json} matrix is used automatically.
		 */
		private List<String> safariVersions = new ArrayList<>();
		private int syncIntervalHours = 24;

		public boolean isEnabled() { return enabled; }
		public void setEnabled(boolean enabled) { this.enabled = enabled; }
		public String getChromeApiUrl() { return chromeApiUrl; }
		public void setChromeApiUrl(String chromeApiUrl) { this.chromeApiUrl = chromeApiUrl; }
		public String getFirefoxApiUrl() { return firefoxApiUrl; }
		public void setFirefoxApiUrl(String firefoxApiUrl) { this.firefoxApiUrl = firefoxApiUrl; }
		public List<String> getSafariVersions() { return safariVersions; }
		public void setSafariVersions(List<String> safariVersions) {
			this.safariVersions = safariVersions != null ? new ArrayList<>(safariVersions) : new ArrayList<>();
		}
		public int getSyncIntervalHours() { return syncIntervalHours; }
		public void setSyncIntervalHours(int syncIntervalHours) { this.syncIntervalHours = Math.max(1, syncIntervalHours); }
	}

	/**
	 * Configuration properties for outbound webhook notifications managed via {@code /notifications}.
	 */
	public static class NotificationConfig {
		private int deliveryLogRetentionDays = 7;
		private int connectTimeoutSeconds = 5;
		private int requestTimeoutSeconds = 8;
		private boolean allowPrivateTargets = false;
		private ProxyConfig proxy = new ProxyConfig();

		public int getDeliveryLogRetentionDays() { return deliveryLogRetentionDays; }
		public void setDeliveryLogRetentionDays(int deliveryLogRetentionDays) { this.deliveryLogRetentionDays = Math.max(1, deliveryLogRetentionDays); }
		public int getConnectTimeoutSeconds() { return connectTimeoutSeconds; }
		public void setConnectTimeoutSeconds(int connectTimeoutSeconds) { this.connectTimeoutSeconds = Math.max(1, connectTimeoutSeconds); }
		public int getRequestTimeoutSeconds() { return requestTimeoutSeconds; }
		public void setRequestTimeoutSeconds(int requestTimeoutSeconds) { this.requestTimeoutSeconds = Math.max(1, requestTimeoutSeconds); }
		public boolean isAllowPrivateTargets() { return allowPrivateTargets; }
		public void setAllowPrivateTargets(boolean allowPrivateTargets) { this.allowPrivateTargets = allowPrivateTargets; }
		public ProxyConfig getProxy() { return proxy; }
		public void setProxy(ProxyConfig proxy) { this.proxy = proxy != null ? proxy : new ProxyConfig(); }
	}

	/**
	 * Optional outbound HTTP proxy configuration for webhook delivery (e.g. HEADLESS deployments behind a corporate proxy).
	 */
	public static class ProxyConfig {
		private boolean enabled = false;
		private String host;
		private int port = 8080;
		private String username;
		private String password;
		private String nonProxyHosts = "localhost,127.0.0.1";

		public boolean isEnabled() { return enabled; }
		public void setEnabled(boolean enabled) { this.enabled = enabled; }
		public String getHost() { return host; }
		public void setHost(String host) { this.host = host; }
		public int getPort() { return port; }
		public void setPort(int port) { this.port = Math.max(1, Math.min(65535, port)); }
		public String getUsername() { return username; }
		public void setUsername(String username) { this.username = username; }
		public String getPassword() { return password; }
		public void setPassword(String password) { this.password = password; }
		public String getNonProxyHosts() { return nonProxyHosts; }
		public void setNonProxyHosts(String nonProxyHosts) { this.nonProxyHosts = nonProxyHosts; }
		public boolean isActive() { return enabled && host != null && !host.isBlank(); }
	}

	/**
	 * Configuration properties for autonomous mitigation engine.
	 */
	public static class AutoMitigationConfig {
		private boolean enabled = false;
		private boolean dryRun = true;
		private int carpetMinSubnets = 8;
		private long carpetMinRequests = 5000L;
		private int carpetWindowHours = 1;
		private String protectedAsns = "8075,16509,14618,15169,13335";
		private String blockedAsns = "";
		private double maxReturningRatioPct = 5.0;
		private long maxAuthenticatedRequests = 0L;
		/**
		 * Minimum requests a single subnet must have produced within the lookback window to be eligible
		 * for an autonomous block. Filters out rotating residential proxy subnets that only send a handful
		 * of requests before moving on (blocking them after the fact has no effect). 0 disables the filter.
		 */
		private long carpetMinRequestsPerSubnet = 20L;
		private int maxActiveRules = 100;
		private int defaultTtlMinutes = 60;
		private boolean autoExtendPersistent = true;
		private int maxExtensionHours = 12;

		public boolean isEnabled() { return enabled; }
		public void setEnabled(boolean enabled) { this.enabled = enabled; }
		public boolean isDryRun() { return dryRun; }
		public void setDryRun(boolean dryRun) { this.dryRun = dryRun; }
		public int getCarpetMinSubnets() { return carpetMinSubnets; }
		public void setCarpetMinSubnets(int carpetMinSubnets) { this.carpetMinSubnets = Math.max(1, carpetMinSubnets); }
		public long getCarpetMinRequests() { return carpetMinRequests; }
		public void setCarpetMinRequests(long carpetMinRequests) { this.carpetMinRequests = Math.max(1L, carpetMinRequests); }
		public int getCarpetWindowHours() { return carpetWindowHours; }
		public void setCarpetWindowHours(int carpetWindowHours) { this.carpetWindowHours = Math.max(1, Math.min(720, carpetWindowHours)); }
		public String getProtectedAsns() { return protectedAsns; }
		public void setProtectedAsns(String protectedAsns) { this.protectedAsns = protectedAsns != null ? protectedAsns.trim() : ""; }
		public Set<Long> getProtectedAsnSet() { return parseAsnSet(this.protectedAsns); }
		public String getBlockedAsns() { return blockedAsns; }
		public void setBlockedAsns(String blockedAsns) { this.blockedAsns = blockedAsns != null ? blockedAsns.trim() : ""; }
		public Set<Long> getBlockedAsnSet() { return parseAsnSet(this.blockedAsns); }
		public double getMaxReturningRatioPct() { return maxReturningRatioPct; }
		public void setMaxReturningRatioPct(double maxReturningRatioPct) { this.maxReturningRatioPct = Math.max(0.0, Math.min(100.0, maxReturningRatioPct)); }
		public long getMaxAuthenticatedRequests() { return maxAuthenticatedRequests; }
		public void setMaxAuthenticatedRequests(long maxAuthenticatedRequests) { this.maxAuthenticatedRequests = Math.max(0L, maxAuthenticatedRequests); }
		public long getCarpetMinRequestsPerSubnet() { return carpetMinRequestsPerSubnet; }
		public void setCarpetMinRequestsPerSubnet(long carpetMinRequestsPerSubnet) { this.carpetMinRequestsPerSubnet = Math.max(0L, carpetMinRequestsPerSubnet); }
		public int getMaxActiveRules() { return maxActiveRules; }
		public void setMaxActiveRules(int maxActiveRules) { this.maxActiveRules = Math.max(1, maxActiveRules); }
		public int getDefaultTtlMinutes() { return defaultTtlMinutes; }
		public void setDefaultTtlMinutes(int defaultTtlMinutes) { this.defaultTtlMinutes = Math.max(1, defaultTtlMinutes); }
		public boolean isAutoExtendPersistent() { return autoExtendPersistent; }
		public void setAutoExtendPersistent(boolean autoExtendPersistent) { this.autoExtendPersistent = autoExtendPersistent; }
		public int getMaxExtensionHours() { return maxExtensionHours; }
		public void setMaxExtensionHours(int maxExtensionHours) { this.maxExtensionHours = Math.max(1, maxExtensionHours); }

		public static Set<Long> parseAsnSet(String csv) {
			if (csv == null || csv.isBlank()) {
				return Set.of();
			}
			Set<Long> set = new HashSet<>();
			for (String part : csv.split(",")) {
				String clean = part.trim().toUpperCase(Locale.ROOT);
				if (clean.startsWith("AS")) {
					clean = clean.substring(2).trim();
				}
				if (!clean.isEmpty()) {
					try {
						long val = Long.parseLong(clean);
						if (val > 0) {
							set.add(val);
						}
					} catch (NumberFormatException _) {}
				}
			}
			return Collections.unmodifiableSet(set);
		}
	}

	/**
	 * Configuration properties for the 3-pillar User-Agent heuristic and Stage-0 immunity thresholds.
	 */
	public static class UserAgentHeuristicConfig {
		private double internalImmunityMinRatioPct = 5.0;
		private long internalImmunityMinRequests = 100L;
		private double searchEngineImmunityMinRatioPct = 50.0;
		private double authImmunityMinSampleRatioPct = 1.0;
		private double authImmunityMinSlotRatioPct = 2.0;

		private long spreadMinRequests = 2500L;
		private int spreadMinSubnets = 100;
		private int spreadMinAsns = 20;
		private double spreadMaxAvgSlotRequests = 10.0;
		private int spreadMinVersionLagMajors = 2;

		private long correlatedMinRequests = 2000L;
		private double correlatedMinIncidentRatioPct = 30.0;
		private double correlatedMinMitigatedAsnRatioPct = 40.0;
		private double correlatedMinUaMismatchRatioPct = 20.0;

		private long datacenterMinRequests = 1500L;
		private double datacenterMinRatioPct = 80.0;

		public double getInternalImmunityMinRatioPct() { return internalImmunityMinRatioPct; }
		public void setInternalImmunityMinRatioPct(double v) { this.internalImmunityMinRatioPct = Math.max(0.0, Math.min(100.0, v)); }
		public long getInternalImmunityMinRequests() { return internalImmunityMinRequests; }
		public void setInternalImmunityMinRequests(long v) { this.internalImmunityMinRequests = Math.max(1L, v); }
		public double getSearchEngineImmunityMinRatioPct() { return searchEngineImmunityMinRatioPct; }
		public void setSearchEngineImmunityMinRatioPct(double v) { this.searchEngineImmunityMinRatioPct = Math.max(0.0, Math.min(100.0, v)); }
		public double getAuthImmunityMinSampleRatioPct() { return authImmunityMinSampleRatioPct; }
		public void setAuthImmunityMinSampleRatioPct(double v) { this.authImmunityMinSampleRatioPct = Math.max(0.0, Math.min(100.0, v)); }
		public double getAuthImmunityMinSlotRatioPct() { return authImmunityMinSlotRatioPct; }
		public void setAuthImmunityMinSlotRatioPct(double v) { this.authImmunityMinSlotRatioPct = Math.max(0.0, Math.min(100.0, v)); }
		public long getSpreadMinRequests() { return spreadMinRequests; }
		public void setSpreadMinRequests(long v) { this.spreadMinRequests = Math.max(1L, v); }
		public int getSpreadMinSubnets() { return spreadMinSubnets; }
		public void setSpreadMinSubnets(int v) { this.spreadMinSubnets = Math.max(1, v); }
		public int getSpreadMinAsns() { return spreadMinAsns; }
		public void setSpreadMinAsns(int v) { this.spreadMinAsns = Math.max(1, v); }
		public double getSpreadMaxAvgSlotRequests() { return spreadMaxAvgSlotRequests; }
		public void setSpreadMaxAvgSlotRequests(double v) { this.spreadMaxAvgSlotRequests = Math.max(0.1, v); }
		public int getSpreadMinVersionLagMajors() { return spreadMinVersionLagMajors; }
		public void setSpreadMinVersionLagMajors(int v) { this.spreadMinVersionLagMajors = Math.max(1, v); }
		public long getCorrelatedMinRequests() { return correlatedMinRequests; }
		public void setCorrelatedMinRequests(long v) { this.correlatedMinRequests = Math.max(1L, v); }
		public double getCorrelatedMinIncidentRatioPct() { return correlatedMinIncidentRatioPct; }
		public void setCorrelatedMinIncidentRatioPct(double v) { this.correlatedMinIncidentRatioPct = Math.max(0.0, Math.min(100.0, v)); }
		public double getCorrelatedMinMitigatedAsnRatioPct() { return correlatedMinMitigatedAsnRatioPct; }
		public void setCorrelatedMinMitigatedAsnRatioPct(double v) { this.correlatedMinMitigatedAsnRatioPct = Math.max(0.0, Math.min(100.0, v)); }
		public double getCorrelatedMinUaMismatchRatioPct() { return correlatedMinUaMismatchRatioPct; }
		public void setCorrelatedMinUaMismatchRatioPct(double v) { this.correlatedMinUaMismatchRatioPct = Math.max(0.0, Math.min(100.0, v)); }
		public long getDatacenterMinRequests() { return datacenterMinRequests; }
		public void setDatacenterMinRequests(long v) { this.datacenterMinRequests = Math.max(1L, v); }
		public double getDatacenterMinRatioPct() { return datacenterMinRatioPct; }
		public void setDatacenterMinRatioPct(double v) { this.datacenterMinRatioPct = Math.max(0.0, Math.min(100.0, v)); }
	}

	/**
	 * Multi-token authentication, brute-force protection, read access policy, and AI guardrails.
	 */
	public static class SecurityConfig {
		private boolean requireAuthForRead = true;
		private boolean apiEnabled = true;
		private boolean allowQueryToken = false;
		private String cookieSecure = "auto";
		private int sessionTtlSeconds = 28800;
		private int maxAuthFailures = 5;
		private int authLockoutSeconds = 300;
		private List<TokenEntry> tokens = new ArrayList<>();
		private AiGuardrailsConfig aiGuardrails = new AiGuardrailsConfig();
		private HeadersConfig headers = new HeadersConfig();

		public HeadersConfig getHeaders() {
			if (headers == null) {
				headers = new HeadersConfig();
			}
			return headers;
		}
		public void setHeaders(HeadersConfig headers) { this.headers = headers != null ? headers : new HeadersConfig(); }
		public boolean isRequireAuthForRead() { return requireAuthForRead; }
		public void setRequireAuthForRead(boolean requireAuthForRead) { this.requireAuthForRead = requireAuthForRead; }
		public boolean isApiEnabled() { return apiEnabled; }
		public void setApiEnabled(boolean apiEnabled) { this.apiEnabled = apiEnabled; }
		public boolean isAllowQueryToken() { return allowQueryToken; }
		public void setAllowQueryToken(boolean allowQueryToken) { this.allowQueryToken = allowQueryToken; }
		public String getCookieSecure() { return cookieSecure != null ? cookieSecure : "auto"; }
		public void setCookieSecure(String cookieSecure) { this.cookieSecure = cookieSecure != null ? cookieSecure.trim() : "auto"; }
		public boolean resolveCookieSecure(boolean requestIsSecure) {
			String mode = getCookieSecure();
			if ("true".equalsIgnoreCase(mode)) {
				return true;
			}
			if ("false".equalsIgnoreCase(mode)) {
				return false;
			}
			return requestIsSecure;
		}
		public int getSessionTtlSeconds() { return sessionTtlSeconds; }
		public void setSessionTtlSeconds(int sessionTtlSeconds) { this.sessionTtlSeconds = Math.max(60, sessionTtlSeconds); }
		public int getMaxAuthFailures() { return maxAuthFailures; }
		public void setMaxAuthFailures(int maxAuthFailures) { this.maxAuthFailures = Math.max(1, maxAuthFailures); }
		public int getAuthLockoutSeconds() { return authLockoutSeconds; }
		public void setAuthLockoutSeconds(int authLockoutSeconds) { this.authLockoutSeconds = Math.max(10, authLockoutSeconds); }
		public List<TokenEntry> getTokens() { return tokens; }
		public void setTokens(List<TokenEntry> tokens) { this.tokens = tokens != null ? tokens : new ArrayList<>(); }
		public AiGuardrailsConfig getAiGuardrails() {
			if (aiGuardrails == null) {
				aiGuardrails = new AiGuardrailsConfig();
			}
			return aiGuardrails;
		}
		public void setAiGuardrails(AiGuardrailsConfig aiGuardrails) {
			this.aiGuardrails = aiGuardrails != null ? aiGuardrails : new AiGuardrailsConfig();
		}
	}

	/**
	 * Browser security response headers (CSP, framing, MIME sniffing, referrer policy).
	 */
	public static class HeadersConfig {

		public enum CspMode {
			/** Send {@code Content-Security-Policy}: violations are blocked. */
			ENFORCE,
			/** Send {@code Content-Security-Policy-Report-Only}: violations are only logged in the browser console. */
			REPORT_ONLY,
			/** Do not send any CSP header. */
			OFF
		}

		private boolean enabled = true;
		private CspMode cspMode = CspMode.ENFORCE;
		private boolean hstsEnabled = true;
		private long hstsMaxAgeSeconds = 31_536_000L;

		public boolean isEnabled() { return enabled; }
		public void setEnabled(boolean enabled) { this.enabled = enabled; }
		public CspMode getCspMode() { return cspMode != null ? cspMode : CspMode.ENFORCE; }
		public void setCspMode(CspMode cspMode) { this.cspMode = cspMode != null ? cspMode : CspMode.ENFORCE; }
		public boolean isHstsEnabled() { return hstsEnabled; }
		public void setHstsEnabled(boolean hstsEnabled) { this.hstsEnabled = hstsEnabled; }
		public long getHstsMaxAgeSeconds() { return hstsMaxAgeSeconds; }
		public void setHstsMaxAgeSeconds(long hstsMaxAgeSeconds) { this.hstsMaxAgeSeconds = Math.max(0L, hstsMaxAgeSeconds); }
	}

	/**
	 * Named authentication token entry with scoped authorization role.
	 */
	public static class TokenEntry {
		private String name;
		private CollectorTokenRole role = CollectorTokenRole.VIEWER;
		private String token;
		private boolean enabled = true;

		public TokenEntry() {}

		public TokenEntry(String name, CollectorTokenRole role, String token, boolean enabled) {
			this.name = name;
			this.role = role != null ? role : CollectorTokenRole.VIEWER;
			this.token = token;
			this.enabled = enabled;
		}

		public String getName() { return name; }
		public void setName(String name) { this.name = name != null ? name.trim() : null; }
		public CollectorTokenRole getRole() { return role != null ? role : CollectorTokenRole.VIEWER; }
		public void setRole(CollectorTokenRole role) { this.role = role != null ? role : CollectorTokenRole.VIEWER; }
		public String getToken() { return token; }
		public void setToken(String token) { this.token = token != null ? token.trim() : null; }
		public boolean isEnabled() { return enabled; }
		public void setEnabled(boolean enabled) { this.enabled = enabled; }
	}

	/**
	 * Safety guardrails applied automatically to tokens with {@link CollectorTokenRole#AI_AGENT}.
	 */
	public static class AiGuardrailsConfig {
		private int maxTtlMinutes = 120;
		private int maxBlocksPerHour = 20;
		private int minReasonLength = 15;
		private boolean allowAsnBatchBlock = false;
		private int minIpv4Prefix = 24;
		private int minIpv6Prefix = 48;

		public int getMaxTtlMinutes() { return maxTtlMinutes; }
		public void setMaxTtlMinutes(int maxTtlMinutes) { this.maxTtlMinutes = Math.max(1, maxTtlMinutes); }
		public int getMaxBlocksPerHour() { return maxBlocksPerHour; }
		public void setMaxBlocksPerHour(int maxBlocksPerHour) { this.maxBlocksPerHour = Math.max(1, maxBlocksPerHour); }
		public int getMinReasonLength() { return minReasonLength; }
		public void setMinReasonLength(int minReasonLength) { this.minReasonLength = Math.max(0, minReasonLength); }
		public boolean isAllowAsnBatchBlock() { return allowAsnBatchBlock; }
		public void setAllowAsnBatchBlock(boolean allowAsnBatchBlock) { this.allowAsnBatchBlock = allowAsnBatchBlock; }
		public int getMinIpv4Prefix() { return minIpv4Prefix; }
		public void setMinIpv4Prefix(int minIpv4Prefix) { this.minIpv4Prefix = Math.max(16, Math.min(32, minIpv4Prefix)); }
		public int getMinIpv6Prefix() { return minIpv6Prefix; }
		public void setMinIpv6Prefix(int minIpv6Prefix) { this.minIpv6Prefix = Math.max(32, Math.min(128, minIpv6Prefix)); }
	}

	/**
	 * Configuration for the embedded {@code AntiDoSValve} protecting the Collector's own Tomcat HTTP server.
	 */
	public static class SelfProtectionConfig {
		private boolean enabled = true;
		private String monitorName = "Collector-Self-Protection";
		private int slotLength = 60;
		private int numberOfSlots = 5;
		private int allowedRequestsPerSlot = 600;
		private float shareOfRetainedFormerRequests = 0.25f;
		private int maxIpCacheSize = 10000;
		private int ipv4SubnetMask = 32;
		private int ipv6SubnetMask = 64;
		private String nonRelevantPaths = ".*\\.(css|js|png|jpg|jpeg|gif|ico|woff|woff2|svg)$";
		private boolean alwaysAllowPrivateIPs = false;
		private String statusUri = null;

		public boolean isEnabled() { return enabled; }
		public void setEnabled(boolean enabled) { this.enabled = enabled; }
		public String getMonitorName() { return monitorName; }
		public void setMonitorName(String monitorName) {
			if (monitorName != null && !monitorName.isBlank()) {
				this.monitorName = monitorName.trim();
			}
		}
		public int getSlotLength() { return slotLength; }
		public void setSlotLength(int slotLength) { this.slotLength = Math.max(1, slotLength); }
		public int getNumberOfSlots() { return numberOfSlots; }
		public void setNumberOfSlots(int numberOfSlots) { this.numberOfSlots = Math.max(1, numberOfSlots); }
		public int getAllowedRequestsPerSlot() { return allowedRequestsPerSlot; }
		public void setAllowedRequestsPerSlot(int allowedRequestsPerSlot) { this.allowedRequestsPerSlot = Math.max(1, allowedRequestsPerSlot); }
		public float getShareOfRetainedFormerRequests() { return shareOfRetainedFormerRequests; }
		public void setShareOfRetainedFormerRequests(float shareOfRetainedFormerRequests) {
			this.shareOfRetainedFormerRequests = Math.max(0.0f, Math.min(1.0f, shareOfRetainedFormerRequests));
		}
		public int getMaxIpCacheSize() { return maxIpCacheSize; }
		public void setMaxIpCacheSize(int maxIpCacheSize) { this.maxIpCacheSize = Math.max(100, maxIpCacheSize); }
		public int getIpv4SubnetMask() { return ipv4SubnetMask; }
		public void setIpv4SubnetMask(int ipv4SubnetMask) { this.ipv4SubnetMask = Math.max(1, Math.min(32, ipv4SubnetMask)); }
		public int getIpv6SubnetMask() { return ipv6SubnetMask; }
		public void setIpv6SubnetMask(int ipv6SubnetMask) { this.ipv6SubnetMask = Math.max(1, Math.min(128, ipv6SubnetMask)); }
		public String getNonRelevantPaths() { return nonRelevantPaths; }
		public void setNonRelevantPaths(String nonRelevantPaths) { this.nonRelevantPaths = nonRelevantPaths; }
		public boolean isAlwaysAllowPrivateIPs() { return alwaysAllowPrivateIPs; }
		public void setAlwaysAllowPrivateIPs(boolean alwaysAllowPrivateIPs) { this.alwaysAllowPrivateIPs = alwaysAllowPrivateIPs; }
		public String getStatusUri() { return statusUri; }
		public void setStatusUri(String statusUri) { this.statusUri = (statusUri != null && !statusUri.isBlank()) ? statusUri.trim() : null; }
	}

	/**
	 * Configuration properties for Endpoint Forensics and URL Hotspot Analysis.
	 */
	public static class EndpointAnalyticsConfig {
		private boolean defaultExcludeAutomated = true;
		private boolean defaultExcludeInternal = false;
		private double internalThresholdPercent = 90.0;
		private List<String> excludedPrefixes = new ArrayList<>(List.of(
				"/display", "/api/room", "/sync", "/health", "/healthz", "/actuator", "/ping", "/status"
		));

		public boolean isDefaultExcludeAutomated() {
			return defaultExcludeAutomated;
		}

		public void setDefaultExcludeAutomated(boolean defaultExcludeAutomated) {
			this.defaultExcludeAutomated = defaultExcludeAutomated;
		}

		public boolean isDefaultExcludeInternal() {
			return defaultExcludeInternal;
		}

		public void setDefaultExcludeInternal(boolean defaultExcludeInternal) {
			this.defaultExcludeInternal = defaultExcludeInternal;
		}

		public double getInternalThresholdPercent() {
			return internalThresholdPercent;
		}

		public void setInternalThresholdPercent(double internalThresholdPercent) {
			this.internalThresholdPercent = Math.max(0.0, Math.min(100.0, internalThresholdPercent));
		}

		public List<String> getExcludedPrefixes() {
			return excludedPrefixes;
		}

		public void setExcludedPrefixes(List<String> excludedPrefixes) {
			if (excludedPrefixes != null) {
				List<String> normalized = new ArrayList<>();
				for (String p : excludedPrefixes) {
					if (p != null && !p.isBlank()) {
						String t = p.trim().toLowerCase(Locale.ROOT);
						if (!t.startsWith("/")) {
							t = "/" + t;
						}
						normalized.add(t);
					}
				}
				this.excludedPrefixes = normalized;
			}
		}
	}

	/**
	 * Configuration properties for the Model Context Protocol (MCP) Streamable HTTP interface
	 * and its guarded read-only forensic SQL sandbox.
	 */
	public static class McpConfig {
		private boolean enabled = true;
		private boolean auditLogEnabled = true;
		private boolean sqlToolEnabled = true;
		private boolean sqlAllowedInDemoMode = false;
		private int sqlQueryTimeoutSeconds = 10;
		private int sqlMaxRows = 200;
		private int sqlMaxCellChars = 500;
		private int sqlMaxResultBytes = 1_048_576;
		private int maxConcurrentRequests = 2;
		private int maxResponseChars = 0;
		private String toolProfile = "full";
		private List<CollectorTokenRole> sqlAllowedRoles = defaultSqlAllowedRoles();
		private McpDatasourceConfig datasource = new McpDatasourceConfig();

		private static List<CollectorTokenRole> defaultSqlAllowedRoles() {
			return List.of(CollectorTokenRole.values());
		}

		/**
		 * Token roles that may use {@code execute_forensic_sql}. The default is every role (open).
		 * Requests without an authenticated principal (loopback access while no tokens are
		 * configured) are not role-restricted.
		 */
		public List<CollectorTokenRole> getSqlAllowedRoles() {
			return sqlAllowedRoles;
		}

		public void setSqlAllowedRoles(List<CollectorTokenRole> sqlAllowedRoles) {
			this.sqlAllowedRoles = (sqlAllowedRoles == null || sqlAllowedRoles.isEmpty())
					? defaultSqlAllowedRoles()
					: List.copyOf(new java.util.LinkedHashSet<>(sqlAllowedRoles));
		}

		public boolean isSqlAllowedForRole(CollectorTokenRole role) {
			return role == null || sqlAllowedRoles.contains(role);
		}

		public boolean isSqlRolesRestricted() {
			return sqlAllowedRoles.size() < CollectorTokenRole.values().length;
		}

		public boolean isEnabled() {
			return enabled;
		}

		public void setEnabled(boolean enabled) {
			this.enabled = enabled;
		}

		public boolean isAuditLogEnabled() {
			return auditLogEnabled;
		}

		public void setAuditLogEnabled(boolean auditLogEnabled) {
			this.auditLogEnabled = auditLogEnabled;
		}

		public boolean isSqlToolEnabled() {
			return sqlToolEnabled;
		}

		public void setSqlToolEnabled(boolean sqlToolEnabled) {
			this.sqlToolEnabled = sqlToolEnabled;
		}

		public boolean isSqlAllowedInDemoMode() {
			return sqlAllowedInDemoMode;
		}

		public void setSqlAllowedInDemoMode(boolean sqlAllowedInDemoMode) {
			this.sqlAllowedInDemoMode = sqlAllowedInDemoMode;
		}

		public int getSqlQueryTimeoutSeconds() {
			return sqlQueryTimeoutSeconds;
		}

		public void setSqlQueryTimeoutSeconds(int sqlQueryTimeoutSeconds) {
			this.sqlQueryTimeoutSeconds = Math.max(1, Math.min(60, sqlQueryTimeoutSeconds));
		}

		public int getSqlMaxRows() {
			return sqlMaxRows;
		}

		public void setSqlMaxRows(int sqlMaxRows) {
			this.sqlMaxRows = Math.max(1, Math.min(1000, sqlMaxRows));
		}

		public int getSqlMaxCellChars() {
			return sqlMaxCellChars;
		}

		public void setSqlMaxCellChars(int sqlMaxCellChars) {
			this.sqlMaxCellChars = Math.max(64, Math.min(8000, sqlMaxCellChars));
		}

		public int getSqlMaxResultBytes() {
			return sqlMaxResultBytes;
		}

		public void setSqlMaxResultBytes(int sqlMaxResultBytes) {
			this.sqlMaxResultBytes = Math.max(65_536, Math.min(16_777_216, sqlMaxResultBytes));
		}

		public int getMaxConcurrentRequests() {
			return maxConcurrentRequests;
		}

		public void setMaxConcurrentRequests(int maxConcurrentRequests) {
			this.maxConcurrentRequests = Math.max(1, Math.min(16, maxConcurrentRequests));
		}

		/**
		 * Optional default response character ceiling for MCP tool payloads ({@code 0} disables
		 * the extra character cap). Individual clients can override this per URL query parameter
		 * ({@code ?maxResponseChars=15000}) or HTTP header ({@code X-MCP-Max-Response-Chars}).
		 */
		public int getMaxResponseChars() {
			return maxResponseChars;
		}

		public void setMaxResponseChars(int maxResponseChars) {
			this.maxResponseChars = maxResponseChars <= 0
					? 0
					: Math.max(2_000, Math.min(500_000, maxResponseChars));
		}

		public String getToolProfile() {
			return toolProfile;
		}

		public void setToolProfile(String toolProfile) {
			if (toolProfile != null && "compact".equalsIgnoreCase(toolProfile.trim())) {
				this.toolProfile = "compact";
			} else {
				this.toolProfile = "full";
			}
		}

		public McpDatasourceConfig getDatasource() {
			if (datasource == null) {
				datasource = new McpDatasourceConfig();
			}
			return datasource;
		}

		public void setDatasource(McpDatasourceConfig datasource) {
			this.datasource = datasource != null ? datasource : new McpDatasourceConfig();
		}
	}

	/**
	 * Optional isolated read-only datasource pool configuration dedicated to MCP forensic SQL queries.
	 */
	public static class McpDatasourceConfig {
		private boolean isolatedPoolEnabled = true;
		private String url;
		private String username;
		private String password;
		private int maxPoolSize = 2;

		public boolean isIsolatedPoolEnabled() {
			return isolatedPoolEnabled;
		}

		public void setIsolatedPoolEnabled(boolean isolatedPoolEnabled) {
			this.isolatedPoolEnabled = isolatedPoolEnabled;
		}

		public String getUrl() {
			return url;
		}

		public void setUrl(String url) {
			this.url = url;
		}

		public String getUsername() {
			return username;
		}

		public void setUsername(String username) {
			this.username = username;
		}

		public String getPassword() {
			return password;
		}

		public void setPassword(String password) {
			this.password = password;
		}

		public int getMaxPoolSize() {
			return maxPoolSize;
		}

		public void setMaxPoolSize(int maxPoolSize) {
			this.maxPoolSize = Math.max(1, Math.min(8, maxPoolSize));
		}
	}

	/**
	 * Configurable thresholds for tiered Daily Operational Report fleet status classification.
	 * Uses HA server groups (configured via {@link EndpointConfig#getGroup()}) and sustained
	 * resource saturation windows to avoid noise from planned rolling updates or restart spikes.
	 */
	public static class DailyReportConfig {
		private double elevatedBlockRatePct = 2.0;
		private double attackMitigatedBlockRatePct = 10.0;
		private double degradedBlockRatePct = 25.0;
		private double criticalBlockRatePct = 50.0;
		private double degradedErrorPollRatePct = 0.5;
		private double criticalErrorPollRatePct = 2.0;
		private double degradedBusyThreadsPct = 65.0;
		private double criticalBusyThreadsPct = 85.0;
		private double degradedGcOverheadPct = 8.0;
		private double criticalGcOverheadPct = 15.0;
		private int sustainedResourceMinutes = 15;
		private int minGroupOutageMinutes = 5;
		private long unprotectedBlacklistMinRequests = 500;

		public double getElevatedBlockRatePct() {
			return elevatedBlockRatePct;
		}

		public void setElevatedBlockRatePct(double elevatedBlockRatePct) {
			this.elevatedBlockRatePct = Math.max(0.0, elevatedBlockRatePct);
		}

		public double getAttackMitigatedBlockRatePct() {
			return attackMitigatedBlockRatePct;
		}

		public void setAttackMitigatedBlockRatePct(double attackMitigatedBlockRatePct) {
			this.attackMitigatedBlockRatePct = Math.max(0.0, attackMitigatedBlockRatePct);
		}

		public double getDegradedBlockRatePct() {
			return degradedBlockRatePct;
		}

		public void setDegradedBlockRatePct(double degradedBlockRatePct) {
			this.degradedBlockRatePct = Math.max(0.0, degradedBlockRatePct);
		}

		public double getCriticalBlockRatePct() {
			return criticalBlockRatePct;
		}

		public void setCriticalBlockRatePct(double criticalBlockRatePct) {
			this.criticalBlockRatePct = Math.max(0.0, criticalBlockRatePct);
		}

		public double getDegradedErrorPollRatePct() {
			return degradedErrorPollRatePct;
		}

		public void setDegradedErrorPollRatePct(double degradedErrorPollRatePct) {
			this.degradedErrorPollRatePct = Math.max(0.0, degradedErrorPollRatePct);
		}

		public double getCriticalErrorPollRatePct() {
			return criticalErrorPollRatePct;
		}

		public void setCriticalErrorPollRatePct(double criticalErrorPollRatePct) {
			this.criticalErrorPollRatePct = Math.max(0.0, criticalErrorPollRatePct);
		}

		public double getDegradedBusyThreadsPct() {
			return degradedBusyThreadsPct;
		}

		public void setDegradedBusyThreadsPct(double degradedBusyThreadsPct) {
			this.degradedBusyThreadsPct = Math.max(0.0, degradedBusyThreadsPct);
		}

		public double getCriticalBusyThreadsPct() {
			return criticalBusyThreadsPct;
		}

		public void setCriticalBusyThreadsPct(double criticalBusyThreadsPct) {
			this.criticalBusyThreadsPct = Math.max(0.0, criticalBusyThreadsPct);
		}

		public double getDegradedGcOverheadPct() {
			return degradedGcOverheadPct;
		}

		public void setDegradedGcOverheadPct(double degradedGcOverheadPct) {
			this.degradedGcOverheadPct = Math.max(0.0, degradedGcOverheadPct);
		}

		public double getCriticalGcOverheadPct() {
			return criticalGcOverheadPct;
		}

		public void setCriticalGcOverheadPct(double criticalGcOverheadPct) {
			this.criticalGcOverheadPct = Math.max(0.0, criticalGcOverheadPct);
		}

		public int getSustainedResourceMinutes() {
			return sustainedResourceMinutes;
		}

		public void setSustainedResourceMinutes(int sustainedResourceMinutes) {
			this.sustainedResourceMinutes = Math.max(1, sustainedResourceMinutes);
		}

		public int getMinGroupOutageMinutes() {
			return minGroupOutageMinutes;
		}

		public void setMinGroupOutageMinutes(int minGroupOutageMinutes) {
			this.minGroupOutageMinutes = Math.max(1, minGroupOutageMinutes);
		}

		public long getUnprotectedBlacklistMinRequests() {
			return unprotectedBlacklistMinRequests;
		}

		public void setUnprotectedBlacklistMinRequests(long unprotectedBlacklistMinRequests) {
			this.unprotectedBlacklistMinRequests = Math.max(1L, unprotectedBlacklistMinRequests);
		}
	}
}
