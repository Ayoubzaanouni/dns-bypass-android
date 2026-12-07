package app.dnsbypass.boot

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import app.dnsbypass.DnsBypassApp
import app.dnsbypass.update.UpdateManager
import app.dnsbypass.vpn.VpnServiceManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

/**
 * Starts the VPN after boot or an app update when "Start on boot" is on and VPN
 * consent was granted before, and after an in-app update if protection was on. Android's own Always-on VPN setting is the more
 * robust alternative and is also supported.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED && intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val pending = goAsync()
        val app = context.applicationContext as DnsBypassApp
        CoroutineScope(Dispatchers.Default).launch {
            try {
                // After an in-app update, bring protection back if it was on before.
                val restartAfterUpdate = intent.action == Intent.ACTION_MY_PACKAGE_REPLACED &&
                    UpdateManager.restartFlag(context).delete()
                if ((restartAfterUpdate || app.settings.settings.first().startOnBoot) && VpnServiceManager.hasConsent(context)) {
                    VpnServiceManager.start(context)
                }
            } finally {
                pending.finish()
            }
        }
    }
}
