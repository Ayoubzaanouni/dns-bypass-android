package app.dnsbypass.boot

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import app.dnsbypass.DnsBypassApp
import app.dnsbypass.vpn.VpnServiceManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

/**
 * Starts the VPN after boot or an app update when "Start on boot" is on and VPN
 * consent was granted before. Android's own Always-on VPN setting is the more
 * robust alternative and is also supported.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED && intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val pending = goAsync()
        val app = context.applicationContext as DnsBypassApp
        CoroutineScope(Dispatchers.Default).launch {
            try {
                if (app.settings.settings.first().startOnBoot && VpnServiceManager.hasConsent(context)) {
                    VpnServiceManager.start(context)
                }
            } finally {
                pending.finish()
            }
        }
    }
}
