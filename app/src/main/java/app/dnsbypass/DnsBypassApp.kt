package app.dnsbypass

import android.app.Application
import app.dnsbypass.dns.BlockedDomainRegistry
import app.dnsbypass.settings.SettingsRepository
import app.dnsbypass.state.ServiceState
import java.io.File

/** Holds the process-wide singletons (settings, blocked-domain registry). */
class DnsBypassApp : Application() {
    lateinit var settings: SettingsRepository
        private set
    lateinit var registry: BlockedDomainRegistry
        private set

    override fun onCreate() {
        super.onCreate()
        settings = SettingsRepository(this)
        registry = BlockedDomainRegistry(File(filesDir, "blocked_domains.json")).apply {
            load()
            addListener { ServiceState.blockedDomains.value = all() }
        }
        ServiceState.blockedDomains.value = registry.all()
    }
}
