package app.dnsbypass.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.InetAddress

class PoisonDetectorTest {
    private val detector = PoisonDetector()
    private val qA = DnsQuestion("blocked.example", DnsType.A)
    private val qAAAA = DnsQuestion("blocked.example", DnsType.AAAA)

    private fun resp(q: DnsQuestion, rcode: Int = DnsRcode.NOERROR, vararg addrs: String) =
        DnsMessage.parse(TestDns.response(TestDns.query(q.name, q.type), rcode, addrs.toList()))

    private fun classify(q: DnsQuestion, m: DnsMessage) = detector.classify(q, m, null).classification

    @Test
    fun publicAnswerIsClean() = assertEquals(Classification.CLEAN, classify(qA, resp(qA, addrs = arrayOf("93.184.216.34"))))

    @Test
    fun nxdomainIsSuspicious() = assertEquals(Classification.SUSPICIOUS, classify(qA, resp(qA, DnsRcode.NXDOMAIN)))

    @Test
    fun sinkholesAreSuspicious() {
        assertEquals(Classification.SUSPICIOUS, classify(qA, resp(qA, addrs = arrayOf("0.0.0.0"))))
        assertEquals(Classification.SUSPICIOUS, classify(qA, resp(qA, addrs = arrayOf("127.0.0.1"))))
        assertEquals(Classification.SUSPICIOUS, classify(qAAAA, resp(qAAAA, addrs = arrayOf("::"))))
        assertEquals(Classification.SUSPICIOUS, classify(qAAAA, resp(qAAAA, addrs = arrayOf("::1"))))
    }

    @Test
    fun emptyAIsSuspiciousButEmptyAaaaIsNormal() {
        assertEquals(Classification.SUSPICIOUS, classify(qA, resp(qA)))
        assertEquals(Classification.CLEAN, classify(qAAAA, resp(qAAAA)))
    }

    @Test
    fun networkErrorsAreNotCensorship() {
        assertEquals(Classification.NETWORK_FAILURE, detector.classify(qA, null, IOException("timeout")).classification)
        assertEquals(Classification.SUSPICIOUS, detector.classify(qA, null, DnsFormatException("garbage")).classification)
    }

    @Test
    fun mismatchedQuestionIsSuspicious() {
        val other = resp(DnsQuestion("other.example", DnsType.A), addrs = arrayOf("1.2.3.4"))
        assertEquals(Classification.SUSPICIOUS, classify(qA, other))
    }

    @Test
    fun confirmsNxdomainForgery() {
        assertTrue(detector.confirmsBlocking(qA, resp(qA, DnsRcode.NXDOMAIN), resp(qA, addrs = arrayOf("104.16.1.1"))))
    }

    @Test
    fun genuineNxdomainIsNotBlocking() {
        assertFalse(detector.confirmsBlocking(qA, resp(qA, DnsRcode.NXDOMAIN), resp(qA, DnsRcode.NXDOMAIN)))
    }

    @Test
    fun confirmsSinkholeReplacement() {
        assertTrue(detector.confirmsBlocking(qA, resp(qA, addrs = arrayOf("0.0.0.0")), resp(qA, addrs = arrayOf("104.16.1.1"))))
        assertTrue(detector.confirmsBlocking(qA, resp(qA, addrs = arrayOf("127.0.0.1")), resp(qA, addrs = arrayOf("104.16.1.1"))))
    }

    @Test
    fun splitHorizonPrivateNamesAreNotBlocking() {
        val priv = resp(qA, addrs = arrayOf("192.168.1.10"))
        assertEquals(Classification.SUSPICIOUS, classify(qA, priv))
        // Public DoH has no such name -> NXDOMAIN -> not blocking.
        assertFalse(detector.confirmsBlocking(qA, priv, resp(qA, DnsRcode.NXDOMAIN)))
        // DoH returns the same private address -> not blocking.
        assertFalse(detector.confirmsBlocking(qA, priv, resp(qA, addrs = arrayOf("192.168.1.10"))))
        // DoH returns a public address -> ISP rewrote it.
        assertTrue(detector.confirmsBlocking(qA, priv, resp(qA, addrs = arrayOf("151.101.1.1"))))
    }

    @Test
    fun userConfiguredBlockPage() {
        val d = PoisonDetector(userBlockPages = { Cidr.parseList("203.0.113.0/24, 198.51.100.7") })
        val q = qA
        assertEquals(Classification.SUSPICIOUS, d.classify(q, resp(q, addrs = arrayOf("203.0.113.99")), null).classification)
        assertEquals(Classification.SUSPICIOUS, d.classify(q, resp(q, addrs = arrayOf("198.51.100.7")), null).classification)
        assertEquals(Classification.CLEAN, d.classify(q, resp(q, addrs = arrayOf("198.51.100.8")), null).classification)
    }

    @Test
    fun learnsBlockPageAfterRepeatedMismatches() {
        val learned = mutableListOf<String>()
        val d = PoisonDetector(onBlockPageLearned = { learned += it })
        val blockPage = listOf(InetAddress.getByName("203.0.113.5"))
        for (i in 1 until PoisonDetector.LEARN_THRESHOLD) {
            assertFalse(d.recordMismatch("site$i.example", blockPage, listOf(InetAddress.getByName("198.51.100.$i"))))
        }
        assertTrue(d.recordMismatch("site99.example", blockPage, listOf(InetAddress.getByName("198.51.100.99"))))
        assertEquals(listOf("203.0.113.5"), learned)
        assertTrue(d.isBlockPage(blockPage[0]))
    }

    @Test
    fun cdnAddressesSeenInDohAreNeverLearned() {
        val d = PoisonDetector()
        val cdn = InetAddress.getByName("198.51.100.1")
        d.recordMismatch("other.example", listOf(InetAddress.getByName("192.0.2.1")), listOf(cdn))
        for (i in 0..10) d.recordMismatch("s$i.example", listOf(cdn), listOf(InetAddress.getByName("192.0.2.${i + 10}")))
        assertFalse(d.isBlockPage(cdn))
    }

    @Test
    fun cidrParsing() {
        assertNotNull(Cidr.parse("10.0.0.0/8"))
        assertNotNull(Cidr.parse("2001:db8::/32"))
        assertNull(Cidr.parse("10.0.0.0/33"))
        assertNull(Cidr.parse("not-an-ip"))
        assertNull(Cidr.parse("999.1.1.1"))
        assertTrue(Cidr.parse("10.0.0.0/8")!!.contains(InetAddress.getByName("10.200.3.4")))
        assertFalse(Cidr.parse("10.0.0.0/8")!!.contains(InetAddress.getByName("11.0.0.1")))
    }

    @Test
    fun siteOf() {
        assertEquals("example.com", PoisonDetector.siteOf("a.b.example.com"))
        assertEquals("example.co.uk", PoisonDetector.siteOf("www.example.co.uk"))
        assertEquals("example.com", PoisonDetector.siteOf("example.com"))
    }
}
