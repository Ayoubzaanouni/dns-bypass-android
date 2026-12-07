package app.dnsbypass.net

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class PacketTest {
    private val v4a = InetAddress.getByName("10.53.111.1").address
    private val v4b = InetAddress.getByName("10.53.111.53").address
    private val v6a = InetAddress.getByName("fd53:6e73:6279::1").address
    private val v6b = InetAddress.getByName("fd53:6e73:6279::53").address

    /** A valid checksum makes the one's-complement sum come out as 0. */
    private fun transportSumIsValid(ip: IpPacket): Boolean {
        val segment = ip.data.copyOfRange(ip.transportOffset, ip.length)
        return PacketBuilder.transportChecksum(ip.src, ip.dst, ip.protocol, segment) == 0
    }

    @Test
    fun udpV4RoundTrip() {
        val payload = byteArrayOf(1, 2, 3, 4, 5)
        val raw = PacketBuilder.udp(v4a, v4b, 40000, 53, payload)
        val ip = IpPacket.parse(raw, raw.size)!!
        assertEquals(4, ip.version)
        assertEquals(IpProto.UDP, ip.protocol)
        assertArrayEquals(v4a, ip.src)
        assertArrayEquals(v4b, ip.dst)
        assertEquals("IPv4 header checksum", 0, PacketBuilder.finish(PacketBuilder.sum(raw, 0, 20, 0)))
        assertTrue(transportSumIsValid(ip))
        val udp = UdpDatagram.parse(ip)!!
        assertEquals(40000, udp.srcPort)
        assertEquals(53, udp.dstPort)
        assertArrayEquals(payload, udp.payload)
    }

    @Test
    fun udpV6RoundTrip() {
        val payload = ByteArray(301) { it.toByte() }
        val raw = PacketBuilder.udp(v6a, v6b, 5353, 53, payload)
        val ip = IpPacket.parse(raw, raw.size)!!
        assertEquals(6, ip.version)
        assertTrue(transportSumIsValid(ip))
        assertArrayEquals(payload, UdpDatagram.parse(ip)!!.payload)
    }

    @Test
    fun tcpRoundTripWithMss() {
        val raw = PacketBuilder.tcp(v4a, v4b, 1234, 53, 0xFFFFFFF0L, 42, TcpFlags.SYN or TcpFlags.ACK, 65535, mss = 1360)
        val ip = IpPacket.parse(raw, raw.size)!!
        assertTrue(transportSumIsValid(ip))
        val seg = TcpSegment.parse(ip)!!
        assertEquals(0xFFFFFFF0L, seg.seq)
        assertEquals(42L, seg.ack)
        assertTrue(seg.has(TcpFlags.SYN) && seg.has(TcpFlags.ACK))
        assertEquals(0, seg.payload.size)
    }

    @Test
    fun tcpV6WithPayload() {
        val data = "hello".toByteArray()
        val raw = PacketBuilder.tcp(v6a, v6b, 1234, 53, 1, 2, TcpFlags.ACK or TcpFlags.PSH, 1000, data)
        val ip = IpPacket.parse(raw, raw.size)!!
        assertTrue(transportSumIsValid(ip))
        assertArrayEquals(data, TcpSegment.parse(ip)!!.payload)
    }

    @Test
    fun rejectsFragmentsAndGarbage() {
        val raw = PacketBuilder.udp(v4a, v4b, 1, 53, byteArrayOf(1))
        raw[6] = 0x20 // more-fragments flag
        assertNull(IpPacket.parse(raw, raw.size))
        assertNull(IpPacket.parse(ByteArray(10), 10))
        assertNull(IpPacket.parse(ByteArray(40) { 0x70 }, 40))
    }

    @Test
    fun ignoresTrailingBytesBeyondTotalLength() {
        val raw = PacketBuilder.udp(v4a, v4b, 1, 53, byteArrayOf(9, 9))
        val padded = raw + ByteArray(20)
        val ip = IpPacket.parse(padded, padded.size)
        assertNotNull(ip)
        assertEquals(raw.size, ip!!.length)
    }
}
