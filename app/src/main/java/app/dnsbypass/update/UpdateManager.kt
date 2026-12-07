package app.dnsbypass.update

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import app.dnsbypass.BuildConfig
import app.dnsbypass.state.ServiceState
import app.dnsbypass.state.VpnStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

sealed interface UpdateState {
    data object Idle : UpdateState
    data object Checking : UpdateState
    data object UpToDate : UpdateState
    data class Available(val info: UpdateInfo) : UpdateState
    data class Downloading(val info: UpdateInfo, val progress: Float) : UpdateState
    data class Installing(val info: UpdateInfo) : UpdateState
    data class Failed(val message: String, val info: UpdateInfo?) : UpdateState
}

/**
 * In-app updates from the project's GitHub releases.
 *
 * The APK is downloaded, checked (package name, newer version code, same signing
 * key, GitHub's SHA-256 digest when provided) and handed to Android's
 * PackageInstaller, which asks the user to confirm. Android itself also refuses any
 * update not signed with the installed app's key.
 */
class UpdateManager(private val context: Context, private val scope: CoroutineScope) {
    private val _state = MutableStateFlow<UpdateState>(UpdateState.Idle)
    val state: StateFlow<UpdateState> = _state

    private val http = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .build()
    private val checker = UpdateChecker(http, BuildConfig.UPDATE_REPO)
    private val prefs = context.getSharedPreferences("updates", Context.MODE_PRIVATE)

    /** Silent background check, at most every 12 hours. */
    fun checkIfDue() {
        val last = prefs.getLong(KEY_LAST_CHECK, 0)
        if (System.currentTimeMillis() - last >= CHECK_INTERVAL_MS) check(silent = true)
    }

    fun check(silent: Boolean = false) {
        if (_state.value is UpdateState.Downloading || _state.value is UpdateState.Installing) return
        scope.launch {
            if (!silent) _state.value = UpdateState.Checking
            try {
                val info = checker.check(BuildConfig.VERSION_NAME)
                prefs.edit().putLong(KEY_LAST_CHECK, System.currentTimeMillis()).apply()
                _state.value = when {
                    info != null -> UpdateState.Available(info)
                    silent -> UpdateState.Idle
                    else -> UpdateState.UpToDate
                }
            } catch (e: Exception) {
                _state.value = if (silent) UpdateState.Idle else UpdateState.Failed("Couldn't check for updates: ${e.message}", null)
            }
        }
    }

    /** Android requires the user to allow this app to install other APKs ("Install unknown apps"). */
    fun canInstall(): Boolean = context.packageManager.canRequestPackageInstalls()

    fun installPermissionIntent(): Intent =
        Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${context.packageName}"))

    fun downloadAndInstall(info: UpdateInfo) {
        if (_state.value is UpdateState.Downloading || _state.value is UpdateState.Installing) return
        scope.launch {
            try {
                _state.value = UpdateState.Downloading(info, 0f)
                val apk = download(info)
                verify(apk, info)
                _state.value = UpdateState.Installing(info)
                // Installing replaces the running process; bring protection back afterwards.
                if (ServiceState.status.value == VpnStatus.RUNNING) restartFlag(context).createNewFile()
                install(apk)
            } catch (e: Exception) {
                restartFlag(context).delete()
                _state.value = UpdateState.Failed(e.message ?: "Update failed", info)
            }
        }
    }

    /** Called by [InstallResultReceiver] when Android reports a failed or cancelled install. */
    fun onInstallFailed(status: Int, message: String?) {
        restartFlag(context).delete()
        val info = when (val s = _state.value) {
            is UpdateState.Installing -> s.info
            is UpdateState.Available -> s.info
            else -> null
        }
        val text = if (status == PackageInstaller.STATUS_FAILURE_ABORTED) "Update cancelled" else "Install failed: ${message ?: "error $status"}"
        _state.value = UpdateState.Failed(text, info)
    }

    private suspend fun download(info: UpdateInfo): File = withContext(Dispatchers.IO) {
        val dir = File(context.cacheDir, "updates").apply { mkdirs() }
        dir.listFiles()?.forEach { it.delete() }
        val file = File(dir, "update.apk")
        val request = Request.Builder().url(info.apkUrl).header("User-Agent", "DnsBypass-Android").build()
        http.newCall(request).execute().use { resp ->
            if (!resp.isSuccessful) throw IOException("Download failed: HTTP ${resp.code}")
            val body = resp.body ?: throw IOException("Download failed: empty body")
            val total = body.contentLength().takeIf { it > 0 } ?: info.apkSize
            if (total > MAX_APK_BYTES) throw IOException("Update file is unexpectedly large")
            body.byteStream().use { input ->
                file.outputStream().use { out ->
                    val buf = ByteArray(64 * 1024)
                    var done = 0L
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        out.write(buf, 0, n)
                        done += n
                        if (done > MAX_APK_BYTES) throw IOException("Update file is unexpectedly large")
                        if (total > 0) _state.value = UpdateState.Downloading(info, (done.toFloat() / total).coerceIn(0f, 1f))
                    }
                }
            }
        }
        file
    }

    @Suppress("DEPRECATION")
    private fun verify(apk: File, info: UpdateInfo) {
        info.apkDigest?.let { expected ->
            val actual = "sha256:" + MessageDigest.getInstance("SHA-256").digest(apk.readBytes()).joinToString("") { "%02x".format(it) }
            if (!actual.equals(expected, ignoreCase = true)) throw IOException("Downloaded file is corrupted (checksum mismatch)")
        }
        val pm = context.packageManager
        val archive = pm.getPackageArchiveInfo(apk.path, PackageManager.GET_SIGNING_CERTIFICATES)
            ?: throw IOException("Downloaded file is not a valid app")
        if (archive.packageName != context.packageName) {
            throw IOException("This update is for ${archive.packageName}, but this build is ${context.packageName}")
        }
        val installed = pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        if (archive.longVersionCode <= installed.longVersionCode) throw IOException("The downloaded version is not newer")
        val newSigners = archive.signingInfo?.apkContentsSigners?.toSet()
        val oldSigners = installed.signingInfo?.apkContentsSigners?.toSet()
        if (newSigners != null && oldSigners != null && newSigners != oldSigners) {
            throw IOException("Update is not signed with the same key. Refusing to install")
        }
    }

    private fun install(apk: File) {
        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(context.packageName)
        }
        val sessionId = installer.createSession(params)
        installer.openSession(sessionId).use { session ->
            session.openWrite("base.apk", 0, apk.length()).use { out ->
                apk.inputStream().use { it.copyTo(out) }
                session.fsync(out)
            }
            val callback = PendingIntent.getBroadcast(
                context, sessionId,
                Intent(context, InstallResultReceiver::class.java).setAction(InstallResultReceiver.ACTION),
                // Mutable so PackageInstaller can attach the status extras (explicit intent).
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
            )
            session.commit(callback.intentSender)
        }
    }

    companion object {
        private const val KEY_LAST_CHECK = "last_check"
        private const val CHECK_INTERVAL_MS = 12 * 60 * 60 * 1000L
        private const val MAX_APK_BYTES = 100L * 1024 * 1024

        /** Present while an update installs if protection was on; the boot receiver restarts it. */
        fun restartFlag(context: Context) = File(context.filesDir, "restart_vpn_after_update")
    }
}
