package app.dnsbypass.settings

import app.dnsbypass.dns.DohProvider
import app.dnsbypass.dns.DohProviders
import app.dnsbypass.dns.ResolverSettings
import app.dnsbypass.net.TrafficRouter
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

enum class LogLevel(val label: String) {
    OFF("Off"),
    BYPASS_ONLY("Bypasses & errors"),
    ALL("All queries"),
}

data class AppSettings(
    val bypassEnabled: Boolean = true,
    val autoStart: Boolean = false,
    val startOnBoot: Boolean = false,
    val cloudflareEnabled: Boolean = true,
    val googleEnabled: Boolean = true,
    val customDohEnabled: Boolean = false,
    val customDohUrl: String = "",
    val customDohBootstrap: String = "",
    val ipv4Enabled: Boolean = true,
    val ipv6Enabled: Boolean = true,
    val cacheMinutes: Int = 10,
    val excludedApps: Set<String> = emptySet(),
    /** Per-query logs are off by default: browsing history is sensitive. */
    val logLevel: LogLevel = LogLevel.OFF,
    val verifyAllLookups: Boolean = false,
    val blockPageAddresses: String = "",
    /** Check GitHub for a newer version at most every 12 hours. */
    val autoCheckUpdates: Boolean = true,
) {
    val customDohValid: Boolean
        get() = customDohUrl.startsWith("https://") && customDohUrl.toHttpUrlOrNull() != null

    /** Providers in priority order. A valid custom provider, when enabled, comes first. */
    fun dohProviders(): List<DohProvider> = buildList {
        if (customDohEnabled && customDohValid) add(DohProviders.custom(customDohUrl, customDohBootstrap))
        if (cloudflareEnabled) add(DohProviders.CLOUDFLARE)
        if (googleEnabled) add(DohProviders.GOOGLE)
    }

    fun resolverSettings() = ResolverSettings(
        bypassEnabled = bypassEnabled,
        normalCacheMaxSeconds = cacheMinutes * 60L,
        alternativeCacheMaxSeconds = cacheMinutes * 60L,
        verifyAllLookups = verifyAllLookups,
    )

    val tunnelConfig: TrafficRouter.TunnelConfig
        get() = TrafficRouter.TunnelConfig(
            ipv4 = ipv4Enabled || !ipv6Enabled, // at least one family is always intercepted
            ipv6 = ipv6Enabled,
            excludedApps = excludedApps,
        )
}
