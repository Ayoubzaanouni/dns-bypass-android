package app.dnsbypass

import android.app.Application
import app.dnsbypass.dns.BlockedDomainRegistry
import app.dnsbypass.settings.SettingsRepository
import app.dnsbypass.state.ServiceState
import app.dnsbypass.update.UpdateManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import java.io.File

/** Holds the process-wide singletons (settings, blocked-domain registry). */
class DnsBypassApp : Application() {
    lateinit var settings: SettingsRepository
        private set
    lateinit var registry: BlockedDomainRegistry
        private set
    lateinit var updates: UpdateManager
        private set

    /** Process-lifetime scope for work that must outlive a screen (update downloads). */
    val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    override fun onCreate() {
        super.onCreate()
        settings = SettingsRepository(this)
        updates = UpdateManager(this, appScope)
        registry = BlockedDomainRegistry(File(filesDir, "blocked_domains.json")).apply {
            load()
            addListener { ServiceState.blockedDomains.value = all() }
        }
        ServiceState.blockedDomains.value = registry.all()
    }
}
