package app.dnsbypass.settings

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.MutablePreferences
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import java.io.IOException

private val Context.dataStore: DataStore<Preferences> by preferencesDataStore(name = "settings")

/** Persists [AppSettings] in app-private storage (excluded from backups). */
class SettingsRepository(private val context: Context) {

    private object Keys {
        val bypass = booleanPreferencesKey("bypass_enabled")
        val autoStart = booleanPreferencesKey("auto_start")
        val boot = booleanPreferencesKey("start_on_boot")
        val cloudflare = booleanPreferencesKey("doh_cloudflare")
        val google = booleanPreferencesKey("doh_google")
        val customEnabled = booleanPreferencesKey("doh_custom_enabled")
        val customUrl = stringPreferencesKey("doh_custom_url")
        val customBootstrap = stringPreferencesKey("doh_custom_bootstrap")
        val ipv4 = booleanPreferencesKey("ipv4")
        val ipv6 = booleanPreferencesKey("ipv6")
        val cacheMinutes = intPreferencesKey("cache_minutes")
        val excluded = stringSetPreferencesKey("excluded_apps")
        val logLevel = stringPreferencesKey("log_level")
        val verifyAll = booleanPreferencesKey("verify_all")
        val blockPages = stringPreferencesKey("block_page_addresses")
        val autoUpdate = booleanPreferencesKey("auto_check_updates")
    }

    val settings: Flow<AppSettings> = context.dataStore.data
        .catch { e -> if (e is IOException) emit(emptyPreferences()) else throw e }
        .map(::read)
        .distinctUntilChanged()

    suspend fun update(transform: (AppSettings) -> AppSettings) {
        context.dataStore.edit { prefs -> write(prefs, transform(read(prefs))) }
    }

    private fun read(p: Preferences): AppSettings {
        val d = AppSettings()
        return AppSettings(
            bypassEnabled = p[Keys.bypass] ?: d.bypassEnabled,
            autoStart = p[Keys.autoStart] ?: d.autoStart,
            startOnBoot = p[Keys.boot] ?: d.startOnBoot,
            cloudflareEnabled = p[Keys.cloudflare] ?: d.cloudflareEnabled,
            googleEnabled = p[Keys.google] ?: d.googleEnabled,
            customDohEnabled = p[Keys.customEnabled] ?: d.customDohEnabled,
            customDohUrl = p[Keys.customUrl] ?: d.customDohUrl,
            customDohBootstrap = p[Keys.customBootstrap] ?: d.customDohBootstrap,
            ipv4Enabled = p[Keys.ipv4] ?: d.ipv4Enabled,
            ipv6Enabled = p[Keys.ipv6] ?: d.ipv6Enabled,
            cacheMinutes = (p[Keys.cacheMinutes] ?: d.cacheMinutes).coerceIn(1, 60),
            excludedApps = p[Keys.excluded] ?: d.excludedApps,
            logLevel = p[Keys.logLevel]?.let { runCatching { LogLevel.valueOf(it) }.getOrNull() } ?: d.logLevel,
            verifyAllLookups = p[Keys.verifyAll] ?: d.verifyAllLookups,
            blockPageAddresses = p[Keys.blockPages] ?: d.blockPageAddresses,
            autoCheckUpdates = p[Keys.autoUpdate] ?: d.autoCheckUpdates,
        )
    }

    private fun write(p: MutablePreferences, s: AppSettings) {
        p[Keys.bypass] = s.bypassEnabled
        p[Keys.autoStart] = s.autoStart
        p[Keys.boot] = s.startOnBoot
        p[Keys.cloudflare] = s.cloudflareEnabled
        p[Keys.google] = s.googleEnabled
        p[Keys.customEnabled] = s.customDohEnabled
        p[Keys.customUrl] = s.customDohUrl
        p[Keys.customBootstrap] = s.customDohBootstrap
        p[Keys.ipv4] = s.ipv4Enabled
        p[Keys.ipv6] = s.ipv6Enabled
        p[Keys.cacheMinutes] = s.cacheMinutes
        p[Keys.excluded] = s.excludedApps
        p[Keys.logLevel] = s.logLevel.name
        p[Keys.verifyAll] = s.verifyAllLookups
        p[Keys.blockPages] = s.blockPageAddresses
        p[Keys.autoUpdate] = s.autoCheckUpdates
    }
}
