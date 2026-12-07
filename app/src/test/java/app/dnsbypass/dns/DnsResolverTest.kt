package app.dnsbypass.dns

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Covers the plan's DNS test matrix (scenarios 1-7) against the decision engine. */
class DnsResolverTest {
    private var now = 1_000_000L

    private class Env(
        val resolver: DnsResolver,
        val isp: FakeUpstream,
        val doh: FakeDoh,
        val registry: BlockedDomainRegistry,
        val cache: DnsCache,
        val listener: RecordingListener,
    )

    private fun TestScope.env(
        isp: suspend (ByteArray) -> ByteArray,
        doh: suspend (ByteArray) -> ByteArray,
        settings: ResolverSettings = ResolverSettings(),
        scope: CoroutineScope = this,
    ): Env {
        val up = FakeUpstream(isp)
        val d = FakeDoh(doh)
        val registry = BlockedDomainRegistry(null, clock = { now })
        val cache = DnsCache(clock = { now })
        val listener = RecordingListener()
        val resolver = DnsResolver(up, d, cache, registry, PoisonDetector(), { settings }, listener, scope, clock = { now })
        return Env(resolver, up, d, registry, cache, listener)
    }

    private suspend fun Env.ask(name: String, type: Int = DnsType.A, id: Int = 0x1111): DnsMessage {
        val bytes = resolver.resolve(TestDns.query(name, type, id))!!
        val msg = DnsMessage.parse(bytes)
        assertEquals("reply must carry the client's ID", id, msg.id)
        return msg
    }

    private fun DnsMessage.ips() = answerAddresses().map { it.hostAddress }

    // 1. Normal DNS resolution
    @Test
    fun normalResolutionUsesNetworkDnsOnly() = runTest {
        val e = env(Answers.addresses("93.184.216.34"), Answers.addresses("9.9.9.9"))
        assertEquals(listOf("93.184.216.34"), e.ask("example.com").ips())
        assertEquals(0, e.doh.calls.get())
        assertEquals(ResolutionPath.SYSTEM, e.listener.lastPath)
        assertFalse(e.registry.isBlocked("example.com"))
    }

    // 2. ISP returns NXDOMAIN for an existing domain
    @Test
    fun forgedNxdomainIsBypassed() = runTest {
        val e = env(Answers.rcode(DnsRcode.NXDOMAIN), Answers.addresses("104.16.1.1"))
        val m = e.ask("blocked.example")
        assertEquals(DnsRcode.NOERROR, m.rcode)
        assertEquals(listOf("104.16.1.1"), m.ips())
        assertTrue(e.registry.isBlocked("blocked.example"))
        assertEquals(ResolutionPath.BYPASS_DETECTED, e.listener.lastPath)
        assertEquals(listOf("blocked.example"), e.listener.detected)
    }

    // 3. ISP returns 0.0.0.0
    @Test
    fun zeroAddressIsBypassed() = runTest {
        val e = env(Answers.addresses("0.0.0.0"), Answers.addresses("104.16.1.1"))
        assertEquals(listOf("104.16.1.1"), e.ask("blocked.example").ips())
        assertTrue(e.registry.isBlocked("blocked.example"))
    }

    // 4. ISP returns 127.0.0.1
    @Test
    fun loopbackAddressIsBypassed() = runTest {
        val e = env(Answers.addresses("127.0.0.1"), Answers.addresses("104.16.1.1"))
        assertEquals(listOf("104.16.1.1"), e.ask("blocked.example").ips())
        assertTrue(e.registry.isBlocked("blocked.example"))
    }

    @Test
    fun genuineNxdomainIsServedAndNotFlagged() = runTest {
        val e = env(Answers.rcode(DnsRcode.NXDOMAIN), Answers.rcode(DnsRcode.NXDOMAIN))
        assertEquals(DnsRcode.NXDOMAIN, e.ask("doesnotexist.example").rcode)
        assertFalse(e.registry.isBlocked("doesnotexist.example"))
        assertEquals(ResolutionPath.GENUINE, e.listener.lastPath)
        // Cached: a second lookup touches neither resolver.
        e.ask("doesnotexist.example")
        assertEquals(1, e.isp.calls.get())
        assertEquals(1, e.doh.calls.get())
    }

    // 5-7. Alternative resolvers unavailable (the per-provider failover is covered in DohClientTest)
    @Test
    fun dohUnavailableReturnsNetworkAnswerUncached() = runTest {
        val e = env(Answers.addresses("0.0.0.0"), Answers.timeout)
        val m = e.ask("blocked.example")
        assertEquals(listOf("0.0.0.0"), m.ips()) // never fabricate an answer
        assertFalse(e.registry.isBlocked("blocked.example"))
        assertEquals(ResolutionPath.FAILED, e.listener.lastPath)
        assertTrue(e.listener.errors.isNotEmpty())
        e.ask("blocked.example")
        assertEquals("not cached, so it is retried", 2, e.isp.calls.get())
    }

    @Test
    fun everythingDownGivesServfail() = runTest {
        val e = env(Answers.timeout, Answers.timeout)
        assertEquals(DnsRcode.SERVFAIL, e.ask("example.com").rcode)
        assertEquals(ResolutionPath.FAILED, e.listener.lastPath)
    }

    @Test
    fun brokenNetworkResolverFallsBackWithoutFlagging() = runTest {
        val e = env(Answers.timeout, Answers.addresses("93.184.216.34"))
        e.isp.healthy = false // the ISP resolver is down for everything
        assertEquals(listOf("93.184.216.34"), e.ask("example.com").ips())
        assertFalse(e.registry.isBlocked("example.com"))
        assertEquals(ResolutionPath.FALLBACK_DOH, e.listener.lastPath)
    }

    @Test
    fun domainSpecificDropIsTreatedAsBlocking() = runTest {
        val e = env(Answers.timeout, Answers.addresses("104.16.1.1"))
        e.isp.healthy = true // answers other names fine
        assertEquals(listOf("104.16.1.1"), e.ask("blocked.example").ips())
        assertTrue(e.registry.isBlocked("blocked.example"))
    }

    @Test
    fun knownBlockedDomainSkipsNetworkDns() = runTest {
        val e = env(Answers.addresses("0.0.0.0"), Answers.addresses("104.16.1.1", ttl = 30))
        e.registry.markBlocked("blocked.example", "test")
        val m = e.ask("blocked.example", DnsType.AAAA)
        assertEquals(listOf("104.16.1.1"), m.ips())
        assertEquals(0, e.isp.calls.get())
        assertEquals(ResolutionPath.BYPASS_KNOWN, e.listener.lastPath)
    }

    @Test
    fun recheckClearsDomainOnceIspStopsBlocking() = runTest {
        val e = env(Answers.addresses("0.0.0.0"), Answers.addresses("104.16.1.1", ttl = 30))
        e.ask("blocked.example")
        assertTrue(e.registry.isBlocked("blocked.example"))

        // Within the 1-minute window: no recheck.
        now += 30_000
        e.cache.clear()
        e.ask("blocked.example")
        advanceUntilIdle()
        assertEquals(1, e.isp.calls.get())

        // ISP unblocks; after the window a query triggers a background recheck.
        e.isp.handler = Answers.addresses("104.16.1.1")
        now += 31_000
        e.cache.clear()
        e.ask("blocked.example")
        advanceUntilIdle()
        assertFalse(e.registry.isBlocked("blocked.example"))
        assertEquals(listOf("blocked.example"), e.listener.cleared)
    }

    @Test
    fun recheckKeepsStillBlockedDomain() = runTest {
        val e = env(Answers.addresses("0.0.0.0"), Answers.addresses("104.16.1.1"))
        e.registry.markBlocked("blocked.example", "loaded from disk")
        now += 61_000
        e.resolver.recheckAll()
        advanceUntilIdle()
        assertTrue(e.registry.isBlocked("blocked.example"))
    }

    @Test
    fun cacheRespectsTtlAndConfiguredMaximum() = runTest {
        val e = env(Answers.addresses("93.184.216.34", ttl = 3600), Answers.timeout, ResolverSettings(normalCacheMaxSeconds = 600))
        e.ask("example.com")
        now += 599_000
        val cached = e.ask("example.com", id = 0x2222)
        assertEquals(1, e.isp.calls.get())
        assertEquals(ResolutionPath.CACHE, e.listener.lastPath)
        assertTrue("TTL aged", cached.answers[0].ttl <= 3600 - 599)
        now += 2_000
        e.ask("example.com")
        assertEquals(2, e.isp.calls.get())
    }

    @Test
    fun concurrentIdenticalQueriesShareOneLookup() = runTest {
        val e = env(Answers.addresses("93.184.216.34"), Answers.timeout)
        e.isp.latencyMs = 100
        val results = (1..5).map { i -> async { e.ask("example.com", id = i) } }.awaitAll()
        assertEquals(1, e.isp.calls.get())
        results.forEachIndexed { i, m -> assertEquals(i + 1, m.id) }
    }

    @Test
    fun bypassDisabledForwardsEverything() = runTest {
        val e = env(Answers.addresses("0.0.0.0"), Answers.addresses("104.16.1.1"), ResolverSettings(bypassEnabled = false))
        assertEquals(listOf("0.0.0.0"), e.ask("blocked.example").ips())
        assertEquals(0, e.doh.calls.get())
        assertEquals(ResolutionPath.PASSTHROUGH, e.listener.lastPath)
    }

    @Test
    fun localAndReverseNamesNeverGoToDoh() = runTest {
        val e = env(Answers.rcode(DnsRcode.NXDOMAIN), Answers.addresses("104.16.1.1"))
        for (name in listOf("printer.lan", "nas.local", "router.home.arpa", "4.3.2.1.in-addr.arpa", "myhost")) {
            assertEquals(name, DnsRcode.NXDOMAIN, e.ask(name, if (name.endsWith("arpa")) DnsType.PTR else DnsType.A).rcode)
        }
        assertEquals(0, e.doh.calls.get())
        assertTrue(e.registry.all().isEmpty())
    }

    @Test
    fun malformedQueryGetsFormerr() = runTest {
        val e = env(Answers.timeout, Answers.timeout)
        val reply = e.resolver.resolve(byteArrayOf(0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, 'a'.code.toByte()))!!
        assertEquals(DnsRcode.FORMERR, DnsMessage.parse(reply).rcode)
        assertEquals(0x1234, DnsMessage.parse(reply).id)
    }

    @Test
    fun verifyModeLearnsPublicBlockPage() = runTest {
        val blockPage = "203.0.113.80"
        val e = env(Answers.addresses(blockPage), { q -> TestDns.response(q, addresses = listOf("198.51.100.${q[1].toInt() and 0x7F}")) }, ResolverSettings(verifyAllLookups = true))
        for (i in 1..PoisonDetector.LEARN_THRESHOLD) {
            e.ask("site$i.example", id = i)
            advanceUntilIdle()
        }
        assertTrue(e.registry.isBlocked("site${PoisonDetector.LEARN_THRESHOLD}.example"))
        // Once learned, the block page is caught on first sight.
        val m = e.ask("fresh.example", id = 77)
        assertEquals(listOf("198.51.100.77"), m.ips())
        assertEquals(ResolutionPath.BYPASS_DETECTED, e.listener.lastPath)
    }
}
