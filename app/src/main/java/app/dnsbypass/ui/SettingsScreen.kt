package app.dnsbypass.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.dnsbypass.settings.LogLevel
import java.text.DateFormat
import java.util.Date

@Composable
fun SettingsScreen(vm: MainViewModel, modifier: Modifier) {
    val s by vm.settings.collectAsStateWithLifecycle()
    val blocked by vm.blockedDomains.collectAsStateWithLifecycle()
    var showApps by remember { mutableStateOf(false) }
    var showBlocked by remember { mutableStateOf(false) }

    Column(modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp)) {
        Text("Settings", style = MaterialTheme.typography.headlineMedium)

        SectionTitle("Protection")
        SwitchRow("DNS bypass", "Detect blocked domains and resolve them over encrypted DNS", s.bypassEnabled) { v -> vm.update { it.copy(bypassEnabled = v) } }
        SwitchRow("Start when the app opens", null, s.autoStart) { v -> vm.update { it.copy(autoStart = v) } }
        SwitchRow(
            "Start on boot",
            "Tip: Android Settings › Network › VPN › Always-on VPN is the most reliable option",
            s.startOnBoot,
        ) { v -> vm.update { it.copy(startOnBoot = v) } }

        SectionTitle("Encrypted DNS providers")
        SwitchRow("Cloudflare (1.1.1.1)", "Primary", s.cloudflareEnabled) { v -> vm.update { it.copy(cloudflareEnabled = v) } }
        SwitchRow("Google (8.8.8.8)", "Fallback", s.googleEnabled) { v -> vm.update { it.copy(googleEnabled = v) } }
        SwitchRow("Custom DoH provider", "Tried first when enabled", s.customDohEnabled) { v -> vm.update { it.copy(customDohEnabled = v) } }
        if (s.customDohEnabled) {
            var url by remember(s.customDohUrl) { mutableStateOf(s.customDohUrl) }
            var boot by remember(s.customDohBootstrap) { mutableStateOf(s.customDohBootstrap) }
            OutlinedTextField(
                value = url,
                onValueChange = { url = it.trim(); vm.update { st -> st.copy(customDohUrl = url) } },
                label = { Text("https://example.com/dns-query") },
                isError = url.isNotEmpty() && !s.customDohValid,
                supportingText = { if (url.isNotEmpty() && !s.customDohValid) Text("Must be a valid https:// URL") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = boot,
                onValueChange = { boot = it; vm.update { st -> st.copy(customDohBootstrap = boot) } },
                label = { Text("Bootstrap IPs (optional, comma separated)") },
                supportingText = { Text("Without them, the hostname is resolved through Cloudflare/Google, never your ISP") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        }

        SectionTitle("Network")
        SwitchRow("IPv4 DNS interception", null, s.ipv4Enabled, enabled = s.ipv6Enabled) { v -> vm.update { it.copy(ipv4Enabled = v) } }
        SwitchRow("IPv6 DNS interception", null, s.ipv6Enabled, enabled = s.ipv4Enabled) { v -> vm.update { it.copy(ipv6Enabled = v) } }
        Text("DNS cache: up to ${s.cacheMinutes} min (record TTLs are respected)", style = MaterialTheme.typography.bodyLarge)
        Slider(
            value = s.cacheMinutes.toFloat(),
            onValueChange = { v -> vm.update { it.copy(cacheMinutes = v.toInt()) } },
            valueRange = 1f..60f,
        )
        OutlinedButton(onClick = { vm.loadApps(); showApps = true }, modifier = Modifier.fillMaxWidth()) {
            Text("Excluded apps (${s.excludedApps.size})")
        }

        SectionTitle("Detection")
        SwitchRow(
            "Verify every lookup",
            "Also checks honest-looking answers against DoH in the background to learn ISP block-page addresses. Sends more lookups to the DoH provider.",
            s.verifyAllLookups,
        ) { v -> vm.update { it.copy(verifyAllLookups = v) } }
        var pages by remember(s.blockPageAddresses) { mutableStateOf(s.blockPageAddresses) }
        OutlinedTextField(
            value = pages,
            onValueChange = { pages = it; vm.update { st -> st.copy(blockPageAddresses = pages) } },
            label = { Text("Known ISP block-page IPs / CIDRs") },
            supportingText = { Text("Answers pointing here are treated as censorship, e.g. 203.0.113.7, 198.51.100.0/24") },
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedButton(onClick = { showBlocked = true }, modifier = Modifier.fillMaxWidth()) {
            Text("Detected blocked domains (${blocked.size})")
        }

        SectionTitle("Logging")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            LogLevel.entries.forEach { level ->
                FilterChip(selected = s.logLevel == level, onClick = { vm.update { it.copy(logLevel = level) } }, label = { Text(level.label) })
            }
        }
        Text(
            "Logs stay in memory on this device and are cleared when protection stops. They are never uploaded.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = 4.dp),
        )

        SectionTitle("Updates")
        UpdateSettingsSection(vm.updates, s.autoCheckUpdates) { v -> vm.update { it.copy(autoCheckUpdates = v) } }
        Spacer(Modifier.height(24.dp))
    }

    if (showApps) {
        val apps by vm.apps.collectAsStateWithLifecycle()
        AlertDialog(
            onDismissRequest = { showApps = false },
            confirmButton = { TextButton(onClick = { showApps = false }) { Text("Done") } },
            title = { Text("Excluded apps") },
            text = {
                Column {
                    Text("Excluded apps use your network's DNS directly.", style = MaterialTheme.typography.bodySmall)
                    val list = apps
                    if (list == null) {
                        CircularProgressIndicator(Modifier.padding(24.dp).align(Alignment.CenterHorizontally))
                    } else {
                        LazyColumn(Modifier.heightIn(max = 420.dp)) {
                            items(list, key = { it.packageName }) { a ->
                                val checked = a.packageName in s.excludedApps
                                Row(
                                    Modifier.fillMaxWidth().clickable {
                                        vm.update { st -> st.copy(excludedApps = if (checked) st.excludedApps - a.packageName else st.excludedApps + a.packageName) }
                                    },
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Checkbox(checked = checked, onCheckedChange = null)
                                    Column(Modifier.padding(start = 8.dp, top = 6.dp, bottom = 6.dp)) {
                                        Text(a.label)
                                        Text(a.packageName, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                }
                            }
                        }
                    }
                }
            },
        )
    }

    if (showBlocked) {
        val fmt = remember { DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT) }
        AlertDialog(
            onDismissRequest = { showBlocked = false },
            confirmButton = { TextButton(onClick = { showBlocked = false }) { Text("Close") } },
            dismissButton = { TextButton(onClick = { vm.clearBlockedDomains() }) { Text("Clear all") } },
            title = { Text("Detected blocked domains") },
            text = {
                if (blocked.isEmpty()) {
                    Text("None yet. Domains appear here once your network's DNS is caught tampering with them.")
                } else {
                    LazyColumn(Modifier.heightIn(max = 420.dp)) {
                        items(blocked, key = { it.name }) { d ->
                            Column(Modifier.padding(vertical = 6.dp)) {
                                Text(d.name)
                                Text(
                                    "${d.reason} · last confirmed ${fmt.format(Date(d.lastConfirmed))}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            HorizontalDivider()
                        }
                    }
                }
            },
        )
    }
}
