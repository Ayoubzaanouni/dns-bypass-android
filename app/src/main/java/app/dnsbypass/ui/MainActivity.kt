package app.dnsbypass.ui

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import app.dnsbypass.DnsBypassApp
import app.dnsbypass.state.ServiceState
import app.dnsbypass.state.VpnStatus
import app.dnsbypass.vpn.VpnServiceManager
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private val viewModel: MainViewModel by viewModels()

    private val vpnConsent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            VpnServiceManager.start(this)
        } else {
            Toast.makeText(this, "VPN permission is required to bypass DNS blocking", Toast.LENGTH_LONG).show()
        }
    }

    private val notificationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            DnsBypassTheme {
                var tab by rememberSaveable { mutableIntStateOf(0) }
                Scaffold(
                    bottomBar = {
                        NavigationBar {
                            NavigationBarItem(tab == 0, { tab = 0 }, { Icon(Icons.Filled.Home, null) }, label = { Text("Status") })
                            NavigationBarItem(tab == 1, { tab = 1 }, { Icon(Icons.Filled.Settings, null) }, label = { Text("Settings") })
                            @Suppress("DEPRECATION")
                            NavigationBarItem(tab == 2, { tab = 2 }, { Icon(Icons.Filled.List, null) }, label = { Text("Logs") })
                        }
                    },
                ) { padding ->
                    val modifier = Modifier.padding(padding)
                    when (tab) {
                        0 -> DashboardScreen(viewModel, modifier, onStart = ::startVpn, onStop = { VpnServiceManager.stop(this) })
                        1 -> SettingsScreen(viewModel, modifier)
                        else -> LogsScreen(viewModel, modifier)
                    }
                }
            }
        }
        maybeAutoStart()
    }

    private fun startVpn() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        val consent = VpnServiceManager.consentIntent(this)
        if (consent != null) vpnConsent.launch(consent) else VpnServiceManager.start(this)
    }

    private fun maybeAutoStart() {
        lifecycleScope.launch {
            val settings = (application as DnsBypassApp).settings.settings.first()
            if (settings.autoCheckUpdates) (application as DnsBypassApp).updates.checkIfDue()
            if (settings.autoStart && ServiceState.status.value == VpnStatus.STOPPED && VpnServiceManager.hasConsent(this@MainActivity)) {
                VpnServiceManager.start(this@MainActivity)
            }
        }
    }
}
