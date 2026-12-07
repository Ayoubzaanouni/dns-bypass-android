package app.dnsbypass.dns

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import java.io.IOException
import java.net.InetAddress

/**
 * Talks to the real Cloudflare and Google DoH endpoints. Opt-in, because CI may be
 * offline: run with `LIVE_DOH=1 ./gradlew testDebugUnitTest --tests '*LiveDohTest*'`.
 */
class LiveDohTest {
    @Before
    fun requireOptIn() = assumeTrue("set LIVE_DOH=1 to run", System.getenv("LIVE_DOH") == "1")

    private fun client(vararg providers: DohProvider): DohClient {
        val list = providers.toList()
        return DohClient(DohClient.createHttpClient(BootstrapDns({ list })), { list })
    }

    @Test
    fun cloudflareAndGoogleResolveViaBootstrapIps() = runBlocking {
        for (p in listOf(DohProviders.CLOUDFLARE, DohProviders.GOOGLE)) {
            for (type in listOf(DnsType.A, DnsType.AAAA)) {
                val answer = client(p).query(TestDns.query("one.one.one.one", type, id = 0x4444))
                val msg = DnsMessage.parse(answer.response)
                assertEquals(0x4444, msg.id)
                assertEquals(DnsRcode.NOERROR, msg.rcode)
                assertTrue("${p.id} ${DnsType.name(type)}", msg.answerAddresses(type).isNotEmpty())
            }
        }
    }

    @Test
    fun tlsCertificateIsValidated() = runBlocking {
        // Point the Cloudflare hostname at Google's IP: the certificate will not match.
        val impostor = DohProviders.CLOUDFLARE.copy(bootstrap = listOf(InetAddress.getByName("8.8.8.8")))
        try {
            client(impostor).query(TestDns.query("example.com"))
            throw AssertionError("connection with a mismatched certificate must fail")
        } catch (e: IOException) {
            val chain = generateSequence(e as Throwable) { it.cause }.toList()
            assertTrue("expected a TLS failure, got $chain", chain.any { it is javax.net.ssl.SSLException })
        }
    }

    @Test
    fun fullResolverBypassesPoisonedIspAnswer() = runBlocking {
        val isp = FakeUpstream(Answers.addresses("0.0.0.0"))
        val listener = RecordingListener()
        val registry = BlockedDomainRegistry(null)
        val resolver = DnsResolver(
            isp, client(DohProviders.CLOUDFLARE, DohProviders.GOOGLE), DnsCache(), registry, PoisonDetector(),
            { ResolverSettings() }, listener, this,
        )
        val msg = DnsMessage.parse(resolver.resolve(TestDns.query("example.com"))!!)
        val ips = msg.answerAddresses(DnsType.A)
        assertTrue(ips.isNotEmpty() && ips.none { PoisonDetector.isSinkhole(it) })
        assertTrue(registry.isBlocked("example.com"))
        assertEquals(ResolutionPath.BYPASS_DETECTED, listener.lastPath)
    }
}
