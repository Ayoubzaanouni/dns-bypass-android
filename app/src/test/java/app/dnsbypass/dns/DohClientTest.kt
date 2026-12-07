package app.dnsbypass.dns

import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okio.Buffer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.IOException
import java.net.InetAddress
import java.net.UnknownHostException

class DohClientTest {
    private lateinit var primary: MockWebServer
    private lateinit var secondary: MockWebServer
    private val http = OkHttpClient()

    @Before
    fun setUp() {
        primary = MockWebServer().apply { start() }
        secondary = MockWebServer().apply { start() }
    }

    @After
    fun tearDown() {
        primary.shutdown()
        secondary.shutdown()
    }

    private fun provider(id: String, server: MockWebServer) =
        DohProvider(id, id, server.url("/dns-query").toString(), emptyList())

    private fun dnsReply(query: ByteArray, ip: String) = MockResponse()
        .setHeader("Content-Type", "application/dns-message")
        .setBody(Buffer().write(TestDns.response(DnsMessage.withId(query, 0), addresses = listOf(ip))))

    @Test
    fun sendsRfc8484PostAndRestoresId() = runBlocking {
        val query = TestDns.query("example.com", id = 0x7777)
        primary.enqueue(dnsReply(query, "93.184.216.34"))
        val client = DohClient(http, { listOf(provider("cf", primary)) })

        val answer = client.query(query)
        val msg = DnsMessage.parse(answer.response)
        assertEquals(0x7777, msg.id)
        assertEquals(listOf("93.184.216.34"), msg.answerAddresses().map { it.hostAddress })

        val req = primary.takeRequest()
        assertEquals("POST", req.method)
        assertEquals("application/dns-message", req.getHeader("Content-Type"))
        assertEquals("application/dns-message", req.getHeader("Accept"))
        val sent = req.body.readByteArray()
        assertEquals("RFC 8484 recommends ID 0", 0, u16(sent, 0))
    }

    // Plan scenario 5: Cloudflare unavailable -> Google answers
    @Test
    fun failsOverToSecondaryProvider() = runBlocking {
        val query = TestDns.query("example.com")
        primary.enqueue(MockResponse().setResponseCode(503))
        secondary.enqueue(dnsReply(query, "1.2.3.4"))
        val client = DohClient(http, { listOf(provider("cloudflare", primary), provider("google", secondary)) })
        val answer = client.query(query)
        assertEquals("google", answer.provider.id)
        assertEquals("google", client.lastProvider?.id)
    }

    @Test
    fun recentlyFailedProviderIsTriedLast() = runBlocking {
        val query = TestDns.query("example.com")
        primary.enqueue(MockResponse().setResponseCode(500))
        secondary.enqueue(dnsReply(query, "1.2.3.4"))
        secondary.enqueue(dnsReply(query, "1.2.3.4"))
        val client = DohClient(http, { listOf(provider("cloudflare", primary), provider("google", secondary)) })
        client.query(query)
        client.query(query)
        assertEquals("primary skipped while penalised", 1, primary.requestCount)
    }

    // Plan scenario 6: Google unavailable while Cloudflare works -> no impact
    @Test
    fun secondaryOutageIsInvisibleWhenPrimaryWorks() = runBlocking {
        val query = TestDns.query("example.com")
        primary.enqueue(dnsReply(query, "1.2.3.4"))
        secondary.shutdown()
        val client = DohClient(http, { listOf(provider("cloudflare", primary), provider("google", secondary)) })
        assertEquals("cloudflare", client.query(query).provider.id)
    }

    // Plan scenario 7: both unavailable
    @Test
    fun throwsWhenAllProvidersFail() = runBlocking {
        primary.enqueue(MockResponse().setResponseCode(502))
        secondary.enqueue(MockResponse().setHeader("Content-Type", "text/html").setBody("<html>blocked</html>"))
        val client = DohClient(http, { listOf(provider("a", primary), provider("b", secondary)) })
        try {
            client.query(TestDns.query("example.com"))
            fail("expected IOException")
        } catch (e: IOException) {
            assertTrue(e.message!!.contains("all DNS-over-HTTPS providers failed"))
        }
    }

    @Test
    fun rejectsMalformedDnsBody() = runBlocking {
        primary.enqueue(MockResponse().setHeader("Content-Type", "application/dns-message").setBody("xx"))
        val client = DohClient(http, { listOf(provider("a", primary)) })
        try {
            client.query(TestDns.query("example.com"))
            fail("expected IOException")
        } catch (e: IOException) {
            // ok
        }
    }

    @Test
    fun bootstrapDnsNeverUsesSystemResolver() {
        val dns = BootstrapDns({ listOf(DohProviders.CLOUDFLARE, DohProviders.GOOGLE) })
        assertEquals("1.1.1.1", dns.lookup("cloudflare-dns.com").first().hostAddress)
        assertEquals("8.8.8.8", dns.lookup("DNS.GOOGLE").first().hostAddress)
        assertEquals("9.9.9.9", dns.lookup("9.9.9.9").single().hostAddress)
        try {
            dns.lookup("example.com")
            fail("unknown hosts must not fall through to the system resolver")
        } catch (e: UnknownHostException) {
            // ok
        }
    }

    @Test
    fun bootstrapDnsUsesFallbackForCustomProvider() {
        val custom = DohProviders.custom("https://doh.example.net/dns-query", "")
        val dns = BootstrapDns({ listOf(custom) }) { host ->
            assertEquals("doh.example.net", host)
            listOf(InetAddress.getByName("2001:db8::1"), InetAddress.getByName("192.0.2.1"))
        }
        assertEquals("IPv4 first", "192.0.2.1", dns.lookup("doh.example.net").first().hostAddress)
        val withBootstrap = DohProviders.custom("https://doh.example.net/dns-query", "192.0.2.9, 2001:db8::9")
        assertEquals(2, withBootstrap.bootstrap.size)
    }
}
