package app.dnsbypass.ui

import android.app.Application
import android.content.Intent
import android.content.pm.PackageManager
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import app.dnsbypass.DnsBypassApp
import app.dnsbypass.settings.AppSettings
import app.dnsbypass.state.ServiceState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class InstalledApp(val packageName: String, val label: String)

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val app = application as DnsBypassApp

    val settings: StateFlow<AppSettings> =
        app.settings.settings.stateIn(viewModelScope, SharingStarted.Eagerly, AppSettings())

    val status = ServiceState.status
    val statusMessage = ServiceState.statusMessage
    val network = ServiceState.network
    val provider = ServiceState.provider

    private val _privateDnsHost = MutableStateFlow<String?>(null)
    /** Private DNS hostname when Android's strict mode would bypass this app. */
    val privateDnsHost: StateFlow<String?> = _privateDnsHost
    val stats = ServiceState.stats
    val logs = ServiceState.logs
    val blockedDomains = ServiceState.blockedDomains
    val updates = app.updates

    private val _apps = MutableStateFlow<List<InstalledApp>?>(null)
    val apps: StateFlow<List<InstalledApp>?> = _apps

    fun refreshPrivateDns() {
        _privateDnsHost.value = PrivateDns.strictHostname(app)
    }

    fun update(transform: (AppSettings) -> AppSettings) {
        viewModelScope.launch { app.settings.update(transform) }
    }

    fun clearLogs() {
        ServiceState.logs.value = emptyList()
    }

    fun clearBlockedDomains() {
        viewModelScope.launch(Dispatchers.IO) { app.registry.clear() }
    }

    fun loadApps() {
        if (_apps.value != null) return
        viewModelScope.launch {
            _apps.value = withContext(Dispatchers.IO) {
                val pm = app.packageManager
                val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
                pm.queryIntentActivities(launcher, PackageManager.MATCH_ALL)
                    .map { it.activityInfo.applicationInfo }
                    .distinctBy { it.packageName }
                    .filter { it.packageName != app.packageName }
                    .map { InstalledApp(it.packageName, pm.getApplicationLabel(it).toString()) }
                    .sortedBy { it.label.lowercase() }
            }
        }
    }
}
