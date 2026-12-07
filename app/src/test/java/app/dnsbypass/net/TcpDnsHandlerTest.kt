package app.dnsbypass.net

import app.dnsbypass.dns.DnsMessage
import app.dnsbypass.dns.TestDns
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class TcpDnsHandlerTest {
    private val client = InetAddress.getByName("10.53.111.1").address
    private val server = InetAddress.getByName("10.53.111.53").address
    private val out = mutableListOf<TcpSegment>()
    private val handler = TcpDnsHandler(
        output = { raw -> out += TcpSegment.parse(IpPacket.parse(raw, raw.size)!!)!! },
        resolve = { q -> TestDns.response(q, addresses = listOf("93.184.216.34")) },
        scope = CoroutineScope(Dispatchers.Unconfined),
    )

    private fun send(seq: Long, ack: Long, flags: Int, payload: ByteArray = ByteArray(0), port: Int = 53) {
        val raw = PacketBuilder.tcp(client, server, 40001, port, seq, ack, flags, 65535, payload)
        handler.onPacket(IpPacket.parse(raw, raw.size)!!)
    }

    @Test
    fun servesDnsOverTcp() {
        send(1000, 0, TcpFlags.SYN)
        val synAck = out.single()
        assertTrue(synAck.has(TcpFlags.SYN) && synAck.has(TcpFlags.ACK))
        assertEquals(1001L, synAck.ack)
        val serverSeq = synAck.seq + 1
        out.clear()

        send(1001, serverSeq, TcpFlags.ACK)
        assertTrue("bare ACK needs no reply", out.isEmpty())

        val query = TestDns.query("example.com", id = 0x5151)
        val framed = byteArrayOf((query.size ushr 8).toByte(), query.size.toByte()) + query
        // Deliver the framed query in two segments to exercise reassembly.
        send(1001, serverSeq, TcpFlags.ACK or TcpFlags.PSH, framed.copyOfRange(0, 5))
        send(1006, serverSeq, TcpFlags.ACK or TcpFlags.PSH, framed.copyOfRange(5, framed.size))

        val data = out.filter { it.payload.isNotEmpty() }
        assertEquals(1, data.size)
        val bytes = data[0].payload
        val len = ((bytes[0].toInt() and 0xFF) shl 8) or (bytes[1].toInt() and 0xFF)
        val reply = DnsMessage.parse(bytes.copyOfRange(2, 2 + len))
        assertEquals(0x5151, reply.id)
        assertEquals(listOf("93.184.216.34"), reply.answerAddresses().map { it.hostAddress })
        assertEquals(serverSeq, data[0].seq)

        out.clear()
        val clientNext = 1001L + framed.size
        val serverNext = serverSeq + bytes.size
        send(clientNext, serverNext, TcpFlags.FIN or TcpFlags.ACK)
        val fin = out.single()
        assertTrue(fin.has(TcpFlags.FIN))
        assertEquals(clientNext + 1, fin.ack)
        send(clientNext + 1, serverNext + 1, TcpFlags.ACK)
        assertEquals(0, handler.activeConnections)
    }

    @Test
    fun outOfOrderDataIsDupAcked() {
        send(1, 0, TcpFlags.SYN)
        val s = out.single().seq + 1
        out.clear()
        send(50, s, TcpFlags.ACK, byteArrayOf(0, 1, 2))
        val ack = out.single()
        assertEquals(2L, ack.ack)
        assertTrue(ack.payload.isEmpty())
    }

    @Test
    fun otherPortsAreReset() {
        send(7, 0, TcpFlags.SYN, port = 853) // DNS-over-TLS probe from "Automatic" Private DNS
        val rst = out.single()
        assertTrue(rst.has(TcpFlags.RST))
        assertEquals(8L, rst.ack)
        assertEquals(0, handler.activeConnections)
    }

    @Test
    fun unknownConnectionIsReset() {
        send(7, 99, TcpFlags.ACK, byteArrayOf(1))
        val rst = out.single()
        assertTrue(rst.has(TcpFlags.RST))
        assertEquals(99L, rst.seq)
    }
}
