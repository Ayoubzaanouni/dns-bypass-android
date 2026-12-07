package app.dnsbypass.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.dnsbypass.state.VpnStatus

@Composable
fun DashboardScreen(vm: MainViewModel, modifier: Modifier, onStart: () -> Unit, onStop: () -> Unit) {
    val status by vm.status.collectAsStateWithLifecycle()
    val message by vm.statusMessage.collectAsStateWithLifecycle()
    val network by vm.network.collectAsStateWithLifecycle()
    val provider by vm.provider.collectAsStateWithLifecycle()
    val privateDnsHost by vm.privateDnsHost.collectAsStateWithLifecycle()
    val context = LocalContext.current
    var confirmStart by remember { mutableStateOf(false) }

    // Re-check when returning from Android Settings, and whenever protection starts/stops.
    LifecycleResumeEffect(status) {
        vm.refreshPrivateDns()
        onPauseOrDispose { }
    }
    val stats by vm.stats.collectAsStateWithLifecycle()
    val blocked by vm.blockedDomains.collectAsStateWithLifecycle()
    val settings by vm.settings.collectAsStateWithLifecycle()

    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("DNS Bypass", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold)

        UpdateCard(vm.updates)

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(20.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    val (color, label) = when (status) {
                        VpnStatus.RUNNING -> Color(0xFF2E7D32) to "Protected"
                        VpnStatus.STARTING -> Color(0xFFF9A825) to "Starting…"
                        VpnStatus.ERROR -> MaterialTheme.colorScheme.error to "Error"
                        VpnStatus.STOPPED -> Color.Gray to "Off"
                    }
                    Box(Modifier.size(14.dp).background(color, CircleShape))
                    Spacer(Modifier.width(10.dp))
                    Text(label, style = MaterialTheme.typography.titleLarge)
                }
                Text(
                    when (status) {
                        VpnStatus.RUNNING -> "All apps use DNS Bypass for name lookups. Blocked domains are resolved over encrypted DNS."
                        VpnStatus.ERROR -> message ?: "The VPN stopped."
                        else -> "Start protection to let every app reach domains blocked by your ISP's DNS."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(top = 8.dp, bottom = 16.dp),
                )
                if (status == VpnStatus.RUNNING || status == VpnStatus.STARTING) {
                    OutlinedButton(onClick = onStop, modifier = Modifier.fillMaxWidth()) { Text("Stop") }
                } else {
                    Button(
                        onClick = { if (privateDnsHost != null) confirmStart = true else onStart() },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Start protection") }
                }
            }
        }

        privateDnsHost?.let { host -> PrivateDnsCard(host) { PrivateDns.openSettings(context) } }
        if (!settings.bypassEnabled) WarningCard("DNS bypass is disabled in Settings: queries are only forwarded to your network's DNS.")
        if (settings.dohProviders().isEmpty()) WarningCard("No encrypted DNS provider is enabled, so blocked domains cannot be bypassed.")

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                InfoRow("Network", network ?: "—")
                InfoRow("DNS provider", provider ?: settings.dohProviders().firstOrNull()?.displayName ?: "None")
                InfoRow("Known blocked domains", blocked.size.toString())
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            StatTile("DNS queries", stats.queries.toString(), Modifier.weight(1f))
            StatTile("Cache hits", stats.cacheHits.toString(), Modifier.weight(1f))
        }
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            StatTile("Blocked detected", stats.blockedDetected.toString(), Modifier.weight(1f))
            StatTile("Bypasses", stats.bypasses.toString(), Modifier.weight(1f))
        }
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            StatTile("DoH fallbacks", stats.fallbacks.toString(), Modifier.weight(1f))
            StatTile("Errors", stats.errors.toString(), Modifier.weight(1f))
        }
        stats.lastError?.let {
            Text("Last error: $it", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        }
    }

    if (confirmStart) {
        AlertDialog(
            onDismissRequest = { confirmStart = false },
            title = { Text("Turn off Private DNS first") },
            text = {
                Text(
                    "Private DNS is set to \"${privateDnsHost ?: ""}\". While it is, Android bypasses DNS Bypass and " +
                        "blocked sites stay blocked.\n\n${PrivateDns.HOW_TO}",
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirmStart = false
                    PrivateDns.openSettings(context)
                }) { Text("Open settings") }
            },
            dismissButton = {
                TextButton(onClick = {
                    confirmStart = false
                    onStart()
                }) { Text("Start anyway") }
            },
        )
    }
}

@Composable
private fun PrivateDnsCard(host: String, onOpenSettings: () -> Unit) {
    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
    ) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.Top) {
                Icon(Icons.Filled.Warning, null, tint = MaterialTheme.colorScheme.onErrorContainer)
                Spacer(Modifier.width(12.dp))
                Column {
                    Text(
                        "Private DNS is blocking DNS Bypass",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                    )
                    Text(
                        "Private DNS is set to \"$host\", so Android sends every lookup straight to that server and " +
                            "DNS Bypass never sees them. Set Private DNS to \"Automatic\" (or \"Off\").",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(top = 4.dp),
                    )
                    Text(
                        PrivateDns.HOW_TO,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(top = 8.dp),
                    )
                }
            }
            Button(onClick = onOpenSettings, modifier = Modifier.fillMaxWidth().padding(top = 12.dp)) {
                Text("Open Private DNS settings")
            }
        }
    }
}

@Composable
private fun WarningCard(text: String) {
    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
    ) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.Top) {
            Icon(Icons.Filled.Warning, null, tint = MaterialTheme.colorScheme.onErrorContainer)
            Spacer(Modifier.width(12.dp))
            Text(text, color = MaterialTheme.colorScheme.onErrorContainer, style = MaterialTheme.typography.bodyMedium)
        }
    }
}
