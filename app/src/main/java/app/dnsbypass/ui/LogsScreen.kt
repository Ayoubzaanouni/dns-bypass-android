package app.dnsbypass.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.AssistChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.dnsbypass.dns.DnsType
import app.dnsbypass.dns.ResolutionPath
import app.dnsbypass.settings.LogLevel
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun LogsScreen(vm: MainViewModel, modifier: Modifier) {
    val logs by vm.logs.collectAsStateWithLifecycle()
    val settings by vm.settings.collectAsStateWithLifecycle()
    val time = remember { SimpleDateFormat("HH:mm:ss", Locale.getDefault()) }

    Column(modifier.fillMaxSize().padding(horizontal = 16.dp, vertical = 8.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Diagnostics", style = MaterialTheme.typography.headlineMedium)
            TextButton(onClick = vm::clearLogs) { Text("Clear") }
        }
        if (settings.logLevel == LogLevel.OFF) {
            Text(
                "Per-query logging is off (default, for privacy). Turn it on under Settings › Logging to see lookups here.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(vertical = 12.dp),
            )
        } else if (logs.isEmpty()) {
            Text("No entries yet.", modifier = Modifier.padding(vertical = 12.dp))
        }
        LazyColumn {
            itemsIndexed(logs, key = { i, r -> "${r.timestamp}-$i" }) { _, r ->
                Column(Modifier.padding(vertical = 8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("${r.hostname}  ${DnsType.name(r.type)}", style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                        AssistChip(onClick = {}, label = { Text(pathLabel(r.path)) })
                    }
                    Text(
                        "${time.format(Date(r.timestamp))} · ${r.durationMs} ms${r.provider?.let { " · $it" } ?: ""}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    r.originalResponse?.let { Text("Network DNS: $it", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) }
                    r.alternativeResponse?.let { Text("Encrypted DNS: $it", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) }
                }
                HorizontalDivider()
            }
        }
    }
}

private fun pathLabel(p: ResolutionPath) = when (p) {
    ResolutionPath.CACHE -> "cache"
    ResolutionPath.SYSTEM -> "direct"
    ResolutionPath.PASSTHROUGH -> "passthrough"
    ResolutionPath.BYPASS_KNOWN -> "bypass"
    ResolutionPath.BYPASS_DETECTED -> "blocked → bypass"
    ResolutionPath.FALLBACK_DOH -> "DoH fallback"
    ResolutionPath.GENUINE -> "verified"
    ResolutionPath.FAILED -> "failed"
}
