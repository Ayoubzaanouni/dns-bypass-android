package app.dnsbypass.update

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import java.io.IOException

/** A newer release published on GitHub. */
data class UpdateInfo(
    val version: String,
    val notes: String,
    val apkUrl: String,
    val apkSize: Long,
    /** "sha256:<hex>" when GitHub provides an asset digest. */
    val apkDigest: String?,
    val pageUrl: String,
)

/** Dotted version comparison ("v0.10.1" > "0.9.3"); pre-release suffixes are ignored. */
object Versions {
    fun parse(version: String): List<Int>? {
        val core = version.trim().removePrefix("v").removePrefix("V").substringBefore('-').substringBefore('+')
        if (core.isEmpty()) return null
        return core.split('.').map { it.toIntOrNull() ?: return null }
    }

    fun compare(a: String, b: String): Int {
        val x = parse(a) ?: return -1
        val y = parse(b) ?: return 1
        for (i in 0 until maxOf(x.size, y.size)) {
            val d = (x.getOrElse(i) { 0 }).compareTo(y.getOrElse(i) { 0 })
            if (d != 0) return d
        }
        return 0
    }
}

/**
 * Reads the public GitHub releases of [repo] ("owner/name"). Drafts are ignored;
 * pre-releases count, because that is how test builds are shared.
 */
class UpdateChecker(
    private val http: OkHttpClient,
    private val repo: String,
    private val apiBase: String = "https://api.github.com",
) {
    /** The newest release above [currentVersion], or null when up to date. */
    suspend fun check(currentVersion: String): UpdateInfo? = withContext(Dispatchers.IO) {
        val request = Request.Builder()
            .url("$apiBase/repos/$repo/releases?per_page=10")
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "DnsBypass-Android")
            .build()
        http.newCall(request).execute().use { resp ->
            if (!resp.isSuccessful) throw IOException("GitHub answered HTTP ${resp.code}")
            pick(resp.body?.string() ?: throw IOException("empty response"), currentVersion)
        }
    }

    companion object {
        /** Release notes are Markdown; show them as plain text. */
        fun plainText(markdown: String): String = markdown
            .replace("\r\n", "\n")
            .lines()
            .joinToString("\n") { line -> line.trimStart('#', ' ').let { if (line.trimStart().startsWith("#")) it else line } }
            .replace(Regex("""\*\*(.+?)\*\*|__(.+?)__""")) { it.groupValues[1].ifEmpty { it.groupValues[2] } }
            .replace(Regex("""`([^`]*)`"""), "$1")
            .replace(Regex("""\[([^\]]+)]\([^)]+\)"""), "$1")
            .trim()

        fun pick(json: String, currentVersion: String): UpdateInfo? {
            val releases = try {
                JSONArray(json)
            } catch (e: Exception) {
                throw IOException("unexpected response from GitHub")
            }
            var best: UpdateInfo? = null
            for (i in 0 until releases.length()) {
                val r = releases.getJSONObject(i)
                if (r.optBoolean("draft")) continue
                val version = r.optString("tag_name")
                if (Versions.parse(version) == null) continue
                val assets = r.optJSONArray("assets") ?: continue
                val apk = (0 until assets.length()).map { assets.getJSONObject(it) }
                    .filter { it.optString("name").endsWith(".apk") && !it.optString("name").contains("debug") }
                    .firstOrNull() ?: continue
                val info = UpdateInfo(
                    version = version.removePrefix("v"),
                    notes = plainText(r.optString("body")).take(2000),
                    apkUrl = apk.optString("browser_download_url"),
                    apkSize = apk.optLong("size"),
                    apkDigest = apk.optString("digest").takeIf { it.startsWith("sha256:") },
                    pageUrl = r.optString("html_url"),
                )
                if (best == null || Versions.compare(info.version, best.version) > 0) best = info
            }
            return best?.takeIf { Versions.compare(it.version, currentVersion) > 0 }
        }
    }
}
