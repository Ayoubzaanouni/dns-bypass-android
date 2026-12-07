package app.dnsbypass.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.provider.Settings

/**
 * Android's "Private DNS" in strict mode (a hostname) sends every lookup straight to
 * that DNS-over-TLS server, bypassing the VPN's DNS, so DNS Bypass can't see them.
 * "Automatic" and "Off" are fine.
 */
object PrivateDns {

    /** The Private DNS hostname when strict mode is on, otherwise null. */
    fun strictHostname(context: Context): String? {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        // This app is excluded from its own VPN, so the active network is the physical one.
        cm.activeNetwork?.let { network ->
            cm.getLinkProperties(network)?.privateDnsServerName?.let { return it }
        }
        // No network (or LinkProperties not populated yet): fall back to the setting itself.
        return try {
            val resolver = context.contentResolver
            if (Settings.Global.getString(resolver, "private_dns_mode") == "hostname") {
                Settings.Global.getString(resolver, "private_dns_specifier")?.takeIf { it.isNotBlank() }
            } else {
                null
            }
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Opens the screen closest to the Private DNS option. Android has no public intent
     * for the Private DNS dialog itself; on Pixel/AOSP it lives under "Network & internet".
     */
    fun openSettings(context: Context) {
        val candidates = listOf(
            Intent(Settings.ACTION_WIRELESS_SETTINGS),
            Intent(Settings.ACTION_SETTINGS),
        )
        for (intent in candidates) {
            try {
                context.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                return
            } catch (e: ActivityNotFoundException) {
                // try the next one
            }
        }
    }

    const val HOW_TO =
        "Pixel / Android: Settings › Network & internet › Private DNS\n" +
            "Samsung: Settings › Connections › More connection settings › Private DNS\n" +
            "Xiaomi: Settings › Connection & sharing › Private DNS\n" +
            "Choose \"Automatic\" (or \"Off\"), then come back here."
}
