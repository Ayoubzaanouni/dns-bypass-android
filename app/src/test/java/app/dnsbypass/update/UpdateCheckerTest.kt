package app.dnsbypass.update

import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdateCheckerTest {
    private fun release(tag: String, draft: Boolean = false, prerelease: Boolean = false, apk: String? = "dns-bypass-$tag.apk") = """
        {"tag_name":"$tag","draft":$draft,"prerelease":$prerelease,"body":"notes for $tag",
         "html_url":"https://github.com/o/r/releases/tag/$tag",
         "assets":[${if (apk == null) "" else """{"name":"$apk","size":1234,"digest":"sha256:abcd","browser_download_url":"https://github.com/o/r/releases/download/$tag/$apk"}"""}]}
    """.trimIndent()

    private fun list(vararg r: String) = "[${r.joinToString(",")}]"

    @Test
    fun versionComparison() {
        assertTrue(Versions.compare("0.2.0", "0.1.0") > 0)
        assertTrue(Versions.compare("v0.10.0", "0.9.9") > 0)
        assertTrue(Versions.compare("1.0", "1.0.0") == 0)
        assertTrue(Versions.compare("1.0.1-beta", "1.0.0") > 0)
        assertTrue(Versions.compare("garbage", "0.1.0") < 0)
    }

    @Test
    fun picksNewestNonDraftReleaseWithApk() {
        val json = list(
            release("v0.4.0", draft = true),
            release("v0.3.0", apk = null),
            release("v0.2.1", prerelease = true),
            release("v0.2.0"),
            release("v0.1.0"),
        )
        val info = UpdateChecker.pick(json, "0.1.0")!!
        assertEquals("0.2.1", info.version)
        assertEquals("https://github.com/o/r/releases/download/v0.2.1/dns-bypass-v0.2.1.apk", info.apkUrl)
        assertEquals("sha256:abcd", info.apkDigest)
        assertEquals("notes for v0.2.1", info.notes)
    }

    @Test
    fun upToDateReturnsNull() {
        assertNull(UpdateChecker.pick(list(release("v0.2.0"), release("v0.1.0")), "0.2.0"))
        assertNull(UpdateChecker.pick(list(release("v0.1.0")), "0.2.0"))
        assertNull(UpdateChecker.pick("[]", "0.1.0"))
    }

    @Test
    fun releaseNotesAreShownAsPlainText() {
        val md = "## What's new\r\n**New**\n- Faster `DoH`, see [docs](https://x.y/z)\n- __Fix__ crash"
        assertEquals("What's new\nNew\n- Faster DoH, see docs\n- Fix crash", UpdateChecker.plainText(md))
    }

    @Test
    fun ignoresDebugApks() {
        assertNull(UpdateChecker.pick(list(release("v9.0.0", apk = "app-debug.apk")), "0.1.0"))
    }

    @Test
    fun fetchesFromGithubApi() = runBlocking {
        val server = MockWebServer().apply { start() }
        server.enqueue(MockResponse().setBody(list(release("v0.3.0"))))
        val info = UpdateChecker(OkHttpClient(), "owner/repo", server.url("").toString().trimEnd('/')).check("0.2.0")
        assertEquals("0.3.0", info?.version)
        val req = server.takeRequest()
        assertEquals("/repos/owner/repo/releases?per_page=10", req.path)
        assertEquals("DnsBypass-Android", req.getHeader("User-Agent"))
        server.shutdown()
    }
}
