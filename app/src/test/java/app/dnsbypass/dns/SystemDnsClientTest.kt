package app.dnsbypass.dns

import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.DataInputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import kotlin.concurrent.thread

/** Runs the real network-DNS client against a fake resolver on localhost. */
class SystemDnsClientTest {
    private val loopback = InetAddress.getByName("127.0.0.1")
    private val closeables = mutableListOf<AutoCloseable>()

    @After
    fun tearDown() = closeables.forEach { runCatching { it.close() } }

    private val transport = object : UpstreamTransport {
        override val servers = listOf(loopback)
        override fun bind(socket: DatagramSocket) {}
        override fun bind(socket: Socket) {}
    }

    /** Fake ISP resolver. [truncate] answers UDP with TC set and serves the full answer over TCP. */
    private fun fakeResolver(truncate: Boolean = false, spoofFirst: Boolean = false): Int {
        val udp = DatagramSocket(0, loopback).also { closeables += it }
        val port = udp.localPort
        thread(isDaemon = true) {
            val buf = ByteArray(1500)
            while (!udp.isClosed) {
                val p = DatagramPacket(buf, buf.size)
                try { udp.receive(p) } catch (e: IOException) { return@thread }
                val q = buf.copyOf(p.length)
                if (spoofFirst) {
                    // A datagram with the wrong transaction ID must be ignored.
                    val spoof = DnsMessage.withId(TestDns.response(q, addresses = listOf("6.6.6.6")), (u16(q, 0) + 1) and 0xFFFF)
                    udp.send(DatagramPacket(spoof, spoof.size, p.socketAddress))
                }
                var r = TestDns.response(q, addresses = listOf("93.184.216.34"))
                if (truncate) r = DnsMessage.truncatedResponse(DnsMessage.parse(r))
                udp.send(DatagramPacket(r, r.size, p.socketAddress))
            }
        }
        if (truncate) {
            val tcp = ServerSocket(port, 5, loopback).also { closeables += it }
            thread(isDaemon = true) {
                while (!tcp.isClosed) {
                    val s = try { tcp.accept() } catch (e: IOException) { return@thread }
                    s.use {
                        val input = DataInputStream(it.getInputStream())
                        val q = ByteArray(input.readUnsignedShort()).also(input::readFully)
                        val r = TestDns.response(q, addresses = listOf("93.184.216.34", "93.184.216.35"))
                        it.getOutputStream().write(byteArrayOf((r.size ushr 8).toByte(), r.size.toByte()) + r)
                    }
                }
            }
        }
        return port
    }

    @Test
    fun resolvesOverUdpAndKeepsClientId() = runBlocking {
        val client = SystemDnsClient({ transport }, port = fakeResolver(spoofFirst = true))
        assertFalse(client.recentlyHealthy(60_000))
        val r = DnsMessage.parse(client.query(TestDns.query("example.com", id = 0x3131)))
        assertEquals(0x3131, r.id)
        assertEquals(listOf("93.184.216.34"), r.answerAddresses().map { it.hostAddress })
        assertTrue(client.recentlyHealthy(60_000))
    }

    @Test
    fun retriesTruncatedAnswerOverTcp() = runBlocking {
        val client = SystemDnsClient({ transport }, port = fakeResolver(truncate = true))
        val r = DnsMessage.parse(client.query(TestDns.query("example.com")))
        assertFalse(r.isTruncated)
        assertEquals(2, r.answerAddresses().size)
    }

    @Test
    fun timesOutWhenResolverIsSilent() = runBlocking {
        val silent = DatagramSocket(0, loopback).also { closeables += it }
        val client = SystemDnsClient({ transport }, timeoutMs = 200, port = silent.localPort)
        try {
            client.query(TestDns.query("example.com"))
            fail("expected timeout")
        } catch (e: IOException) {
            // ok
        }
    }

    @Test
    fun failsWithoutNetwork() = runBlocking {
        val client = SystemDnsClient({ null })
        try {
            client.query(TestDns.query("example.com"))
            fail("expected IOException")
        } catch (e: IOException) {
            assertEquals("no underlying network", e.message)
        }
    }
}
