package app.dnsbypass.vpn

import app.dnsbypass.dns.BlockedDomainRegistry
import app.dnsbypass.dns.DnsCache
import app.dnsbypass.dns.DnsMessage
import app.dnsbypass.dns.DnsResolver
import app.dnsbypass.dns.DnsType
import app.dnsbypass.dns.FakeDoh
import app.dnsbypass.dns.FakeUpstream
import app.dnsbypass.dns.PoisonDetector
import app.dnsbypass.dns.RecordingListener
import app.dnsbypass.dns.ResolverSettings
import app.dnsbypass.dns.TestDns
import app.dnsbypass.net.IpPacket
import app.dnsbypass.net.PacketBuilder
import app.dnsbypass.net.UdpDatagram
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

/**
 * End-to-end through the packet layer: an app's UDP DNS packet goes in, the ISP
 * answer is poisoned, and a correct reply packet comes back out.
 */
class DnsInterceptorTest {
    private val app4 = InetAddress.getByName("10.53.111.1").address
    private val dns4 = InetAddress.getByName("10.53.111.53").address
    private val app6 = InetAddress.getByName("fd53:6e73:6279::1").address
    private val dns6 = InetAddress.getByName("fd53:6e73:6279::53").address

    private fun reply(raw: ByteArray): Pair<IpPacket, DnsMessage> {
        val ip = IpPacket.parse(raw, raw.size)!!
        return ip to DnsMessage.parse(UdpDatagram.parse(ip)!!.payload)
    }

    @Test
    fun poisonedLookupIsAnsweredWithRealAddressOverIpv4AndIpv6() = runTest {
        val isp = FakeUpstream { q -> TestDns.response(q, addresses = listOf(if (DnsMessage.parse(q).question!!.type == DnsType.A) "0.0.0.0" else "::")) }
        val doh = FakeDoh { q ->
            val type = DnsMessage.parse(q).question!!.type
            TestDns.response(q, addresses = listOf(if (type == DnsType.A) "104.16.1.1" else "2606:4700::1"))
        }
        val resolver = DnsResolver(isp, doh, DnsCache(), BlockedDomainRegistry(null), PoisonDetector(), { ResolverSettings() }, RecordingListener(), this)
        val out = mutableListOf<ByteArray>()
        val interceptor = DnsInterceptor(listOf(dns4, dns6), resolver::resolve, { out += it }, this)

        val q4 = PacketBuilder.udp(app4, dns4, 33333, 53, TestDns.query("blocked.example", DnsType.A, 0x0A0A))
        assertTrue(interceptor.onPacket(IpPacket.parse(q4, q4.size)!!))
        val q6 = PacketBuilder.udp(app6, dns6, 44444, 53, TestDns.query("blocked.example", DnsType.AAAA, 0x0B0B))
        assertTrue(interceptor.onPacket(IpPacket.parse(q6, q6.size)!!))
        advanceUntilIdle()

        assertEquals(2, out.size)
        val (ip4, m4) = reply(out.first { it[0].toInt() shr 4 == 4 })
        assertArrayEquals(dns4, ip4.src)
        assertArrayEquals(app4, ip4.dst)
        assertEquals(33333, UdpDatagram.parse(ip4)!!.dstPort)
        assertEquals(0x0A0A, m4.id)
        assertEquals(listOf("104.16.1.1"), m4.answerAddresses().map { it.hostAddress })

        val (ip6, m6) = reply(out.first { it[0].toInt() shr 4 == 6 })
        assertArrayEquals(dns6, ip6.src)
        assertEquals(0x0B0B, m6.id)
        assertEquals(listOf("2606:4700:0:0:0:0:0:1"), m6.answerAddresses().map { it.hostAddress })
    }

    @Test
    fun oversizedUdpAnswerIsTruncatedSoClientRetriesOverTcp() = runTest {
        val isp = FakeUpstream { q -> TestDns.response(q, addresses = listOf("93.184.216.34"), padTo = 900) }
        val resolver = DnsResolver(isp, FakeDoh { error("unused") }, DnsCache(), BlockedDomainRegistry(null), PoisonDetector(), { ResolverSettings() }, RecordingListener(), this)
        val out = mutableListOf<ByteArray>()
        val interceptor = DnsInterceptor(listOf(dns4), resolver::resolve, { out += it }, this)

        val small = PacketBuilder.udp(app4, dns4, 1000, 53, TestDns.query("big.example"))
        interceptor.onPacket(IpPacket.parse(small, small.size)!!)
        val edns = PacketBuilder.udp(app4, dns4, 1001, 53, TestDns.query("big.example", ednsSize = 1232))
        interceptor.onPacket(IpPacket.parse(edns, edns.size)!!)
        advanceUntilIdle()

        val byPort = out.associateBy { UdpDatagram.parse(IpPacket.parse(it, it.size)!!)!!.dstPort }
        val truncated = reply(byPort.getValue(1000)).second
        assertTrue(truncated.isTruncated)
        assertTrue(truncated.answers.isEmpty())
        val full = reply(byPort.getValue(1001)).second
        assertFalse(full.isTruncated)
        assertTrue(full.answers.size > 1)
    }

    @Test
    fun ignoresPacketsNotForTheVirtualDnsServer() = runTest {
        val interceptor = DnsInterceptor(listOf(dns4), { error("must not resolve") }, { error("must not write") }, this)
        val elsewhere = PacketBuilder.udp(app4, InetAddress.getByName("8.8.8.8").address, 1, 53, TestDns.query("a.com"))
        assertFalse(interceptor.onPacket(IpPacket.parse(elsewhere, elsewhere.size)!!))
        val wrongPort = PacketBuilder.udp(app4, dns4, 1, 5353, TestDns.query("a.com"))
        assertFalse(interceptor.onPacket(IpPacket.parse(wrongPort, wrongPort.size)!!))
    }
}
