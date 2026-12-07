package app.dnsbypass.vpn

import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat

/** Entry points for starting and stopping the VPN from the UI and the boot receiver. */
object VpnServiceManager {
    /** Intent that asks the user for VPN consent, or null if already granted. */
    fun consentIntent(context: Context): Intent? = VpnService.prepare(context)

    fun hasConsent(context: Context): Boolean = VpnService.prepare(context) == null

    fun start(context: Context) {
        val intent = Intent(context, BypassVpnService::class.java).setAction(BypassVpnService.ACTION_START)
        ContextCompat.startForegroundService(context, intent)
    }

    fun stop(context: Context) {
        val intent = Intent(context, BypassVpnService::class.java).setAction(BypassVpnService.ACTION_STOP)
        context.startService(intent)
    }
}
