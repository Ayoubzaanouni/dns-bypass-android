package app.dnsbypass.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class DnsMessageTest {
    @Test
    fun parsesQuery() {
        val m = DnsMessage.parse(TestDns.query("www.Example.com", DnsType.AAAA, id = 0xBEEF))
        assertEquals(0xBEEF, m.id)
        assertFalse(m.isResponse)
        assertEquals("www.Example.com", m.question!!.name)
        assertEquals("www.example.com", m.question!!.normalizedName)
        assertEquals(DnsType.AAAA, m.question!!.type)
        assertNull(m.ednsUdpSize)
    }

    @Test
    fun parsesResponseWithCompressedNames() {
        val q = TestDns.query("example.com")
        val m = DnsMessage.parse(TestDns.response(q, addresses = listOf("93.184.216.34", "2606:2800:220:1::1"), ttl = 120))
        assertTrue(m.isResponse)
        assertEquals(DnsRcode.NOERROR, m.rcode)
        assertEquals(listOf("93.184.216.34"), m.answerAddresses(DnsType.A).map { it.hostAddress })
        assertEquals(2, m.answerAddresses().size)
        assertEquals("example.com", m.answers[0].name)
        assertEquals(120L, m.cacheTtlSeconds())
        assertEquals("NOERROR 93.184.216.34, 2606:2800:220:1:0:0:0:1", m.summary())
    }

    @Test
    fun negativeTtlComesFromSoa() {
        val q = TestDns.query("nope.example")
        val m = DnsMessage.parse(TestDns.response(q, rcode = DnsRcode.NXDOMAIN, soaMinimum = 900))
        assertEquals(900L, m.cacheTtlSeconds())
    }

    @Test
    fun rejectsCompressionLoops() {
        val q = TestDns.query("a.b")
        val bad = q.copyOf()
        // Replace the first label with a pointer to itself.
        bad[12] = 0xC0.toByte()
        bad[13] = 12
        try {
            DnsMessage.parse(bad)
            fail("expected DnsFormatException")
        } catch (e: DnsFormatException) {
            // ok
        }
    }

    @Test
    fun rejectsTruncatedInput() {
        val r = TestDns.response(TestDns.query("example.com"), addresses = listOf("1.2.3.4"))
        try {
            DnsMessage.parse(r, r.size - 2)
            fail("expected DnsFormatException")
        } catch (e: DnsFormatException) {
            // ok
        }
    }

    @Test
    fun prepareForClientRestoresIdAndCase() {
        val upstreamQuery = TestDns.query("example.com", id = 1)
        val response = TestDns.response(upstreamQuery, addresses = listOf("1.2.3.4"))
        val client = DnsMessage.parse(TestDns.query("ExAmPlE.CoM", id = 0x4242))
        val out = DnsMessage.parse(DnsMessage.prepareForClient(response, client))
        assertEquals(0x4242, out.id)
        assertEquals("ExAmPlE.CoM", out.question!!.name)
        assertEquals(listOf("1.2.3.4"), out.answerAddresses().map { it.hostAddress })
    }

    @Test
    fun ttlAging() {
        val m = DnsMessage.parse(TestDns.response(TestDns.query("example.com"), addresses = listOf("1.2.3.4"), ttl = 100))
        assertEquals(70L, DnsMessage.parse(DnsMessage.withTtlsReducedBy(m, 30)).answers[0].ttl)
        assertEquals(0L, DnsMessage.parse(DnsMessage.withTtlsReducedBy(m, 500)).answers[0].ttl)
    }

    @Test
    fun truncatedResponseKeepsOnlyQuestion() {
        val m = DnsMessage.parse(TestDns.response(TestDns.query("example.com"), addresses = listOf("1.2.3.4")))
        val t = DnsMessage.parse(DnsMessage.truncatedResponse(m))
        assertTrue(t.isTruncated)
        assertTrue(t.answers.isEmpty())
        assertEquals("example.com", t.question!!.name)
    }

    @Test
    fun errorResponseEchoesQuestion() {
        val q = DnsMessage.parse(TestDns.query("example.com", id = 7))
        val e = DnsMessage.parse(DnsMessage.errorResponse(q, DnsRcode.SERVFAIL))
        assertEquals(7, e.id)
        assertTrue(e.isResponse)
        assertEquals(DnsRcode.SERVFAIL, e.rcode)
        assertEquals("example.com", e.question!!.name)
    }

    @Test
    fun clientUdpLimitHonoursEdns() {
        assertEquals(512, DnsMessage.clientUdpLimit(DnsMessage.parse(TestDns.query("a.com"))))
        assertEquals(1232, DnsMessage.clientUdpLimit(DnsMessage.parse(TestDns.query("a.com", ednsSize = 1232))))
        assertEquals(4096, DnsMessage.clientUdpLimit(DnsMessage.parse(TestDns.query("a.com", ednsSize = 65000))))
    }
}
