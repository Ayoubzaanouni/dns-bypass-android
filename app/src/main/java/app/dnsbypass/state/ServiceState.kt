package app.dnsbypass.state

import app.dnsbypass.dns.BlockedDomainRegistry
import app.dnsbypass.dns.Resolution
import app.dnsbypass.dns.ResolutionPath
import app.dnsbypass.dns.ResolverListener
import app.dnsbypass.settings.LogLevel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update

enum class VpnStatus { STOPPED, STARTING, RUNNING, ERROR }

data class Stats(
    val queries: Long = 0,
    val cacheHits: Long = 0,
    val bypasses: Long = 0,
    val blockedDetected: Long = 0,
    val fallbacks: Long = 0,
    val errors: Long = 0,
    val lastError: String? = null,
)

/** Process-wide observable state shared by the VPN service and the UI. Everything stays on the device. */
object ServiceState {
    val status = MutableStateFlow(VpnStatus.STOPPED)
    val statusMessage = MutableStateFlow<String?>(null)
    val network = MutableStateFlow<String?>(null)
    val provider = MutableStateFlow<String?>(null)
    val privateDnsWarning = MutableStateFlow<String?>(null)
    val stats = MutableStateFlow(Stats())
    val logs = MutableStateFlow<List<Resolution>>(emptyList())
    val blockedDomains = MutableStateFlow<List<BlockedDomainRegistry.BlockedDomain>>(emptyList())

    const val MAX_LOGS = 300

    fun resetSession() {
        stats.value = Stats()
        logs.value = emptyList()
        statusMessage.value = null
    }
}

/** Feeds resolver events into [ServiceState], honouring the logging preference. */
class StatsCollector(private val logLevel: () -> LogLevel) : ResolverListener {
    override fun onResolved(resolution: Resolution) {
        ServiceState.stats.update { s ->
            s.copy(
                queries = s.queries + 1,
                cacheHits = s.cacheHits + if (resolution.path == ResolutionPath.CACHE) 1 else 0,
                bypasses = s.bypasses + if (resolution.path == ResolutionPath.BYPASS_KNOWN ||
                    resolution.path == ResolutionPath.BYPASS_DETECTED
                ) 1 else 0,
                fallbacks = s.fallbacks + if (resolution.path == ResolutionPath.FALLBACK_DOH) 1 else 0,
                errors = s.errors + if (resolution.path == ResolutionPath.FAILED) 1 else 0,
            )
        }
        resolution.provider?.let { ServiceState.provider.value = it }
        val keep = when (logLevel()) {
            LogLevel.OFF -> false
            LogLevel.BYPASS_ONLY -> resolution.bypassed || resolution.path == ResolutionPath.FAILED
            LogLevel.ALL -> true
        }
        if (keep) ServiceState.logs.update { (listOf(resolution) + it).take(ServiceState.MAX_LOGS) }
    }

    override fun onBlockedDomainDetected(name: String, reason: String) {
        ServiceState.stats.update { it.copy(blockedDetected = it.blockedDetected + 1) }
    }

    override fun onError(message: String) {
        ServiceState.stats.update { it.copy(lastError = message) }
    }
}
