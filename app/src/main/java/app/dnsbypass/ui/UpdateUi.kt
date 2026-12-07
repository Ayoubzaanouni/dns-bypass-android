package app.dnsbypass.ui

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.dnsbypass.BuildConfig
import app.dnsbypass.update.UpdateInfo
import app.dnsbypass.update.UpdateManager
import app.dnsbypass.update.UpdateState

/** Dashboard card shown while an update is available, downloading, installing or failed. */
@Composable
fun UpdateCard(updates: UpdateManager) {
    val state by updates.state.collectAsStateWithLifecycle()
    val info = when (val s = state) {
        is UpdateState.Available -> s.info
        is UpdateState.Downloading -> s.info
        is UpdateState.Installing -> s.info
        is UpdateState.Failed -> s.info
        else -> null
    } ?: return

    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
    ) {
        Column(Modifier.padding(16.dp)) {
            Text(
                "Update available: v${info.version}",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onPrimaryContainer,
            )
            Text(
                "You have v${BuildConfig.VERSION_NAME}.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onPrimaryContainer,
            )
            UpdateNotes(info)
            UpdateActions(updates, state, info)
        }
    }
}

/** "Updates" section of the Settings screen. */
@Composable
fun UpdateSettingsSection(updates: UpdateManager, autoCheck: Boolean, onAutoCheckChange: (Boolean) -> Unit) {
    val state by updates.state.collectAsStateWithLifecycle()
    Text("Installed version: v${BuildConfig.VERSION_NAME}", style = MaterialTheme.typography.bodyLarge)
    SwitchRow("Check for updates automatically", "Asks GitHub for a newer version at most twice a day", autoCheck, onChange = onAutoCheckChange)
    when (val s = state) {
        UpdateState.Checking -> Text("Checking…", style = MaterialTheme.typography.bodyMedium)
        UpdateState.UpToDate -> Text("You have the latest version.", style = MaterialTheme.typography.bodyMedium)
        is UpdateState.Failed -> if (s.info == null) Text(s.message, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
        is UpdateState.Available, is UpdateState.Downloading, is UpdateState.Installing ->
            Text("A new version is available: see the Status screen.", style = MaterialTheme.typography.bodyMedium)
        UpdateState.Idle -> Unit
    }
    OutlinedButton(
        onClick = { updates.check() },
        enabled = state !is UpdateState.Checking && state !is UpdateState.Downloading && state !is UpdateState.Installing,
        modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
    ) { Text("Check for updates") }
}

@Composable
private fun UpdateNotes(info: UpdateInfo) {
    var expanded by remember { mutableStateOf(false) }
    val notes = info.notes.trim()
    if (notes.isEmpty()) return
    Text(
        if (expanded || notes.length <= 220) notes else notes.take(220) + "…",
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onPrimaryContainer,
        modifier = Modifier.padding(top = 8.dp),
    )
    if (notes.length > 220) {
        TextButton(onClick = { expanded = !expanded }) { Text(if (expanded) "Show less" else "Show more") }
    }
}

@Composable
private fun UpdateActions(updates: UpdateManager, state: UpdateState, info: UpdateInfo) {
    val context = LocalContext.current
    // "Install unknown apps" can be granted in Settings while we're away: re-read on resume.
    var canInstall by remember { mutableStateOf(updates.canInstall()) }
    LifecycleResumeEffect(Unit) {
        canInstall = updates.canInstall()
        onPauseOrDispose { }
    }

    when (state) {
        is UpdateState.Downloading -> {
            Text("Downloading… ${(state.progress * 100).toInt()}%", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 12.dp))
            LinearProgressIndicator(progress = { state.progress }, modifier = Modifier.fillMaxWidth().padding(top = 6.dp))
        }
        is UpdateState.Installing -> Text(
            "Confirm the update in the Android dialog. Protection restarts by itself afterwards.",
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.padding(top = 12.dp),
        )
        else -> {
            if (state is UpdateState.Failed) {
                Text(state.message, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 8.dp))
            }
            if (!canInstall) {
                Text(
                    "First allow DNS Bypass to install updates (Android asks once).",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                    modifier = Modifier.padding(top = 8.dp),
                )
            }
            Row(Modifier.padding(top = 12.dp)) {
                Button(onClick = {
                    if (canInstall) {
                        updates.downloadAndInstall(info)
                    } else {
                        context.startActivity(updates.installPermissionIntent().addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                    }
                }) { Text(if (canInstall) "Update now" else "Allow updates") }
                TextButton(
                    onClick = { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(info.pageUrl)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) },
                    modifier = Modifier.padding(start = 8.dp),
                ) { Text("Release page") }
            }
        }
    }
}
