package app.dnsbypass.dns

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.DataInputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.SecureRandom

/** The current physical network's own DNS servers (normally the ISP's). */
interface UpstreamDns {
    /** Sends [query] to the network resolver and returns its raw answer. Throws [IOException] on failure. */
    suspend fun query(query: ByteArray): ByteArray

    /** True if the network resolver answered any query within the last [windowMs]. */
    fun recentlyHealthy(windowMs: Long): Boolean
}

/** How to reach the underlying network, outside the VPN. */
interface UpstreamTransport {
    val servers: List<InetAddress>
    fun bind(socket: DatagramSocket)
    fun bind(socket: Socket)
}

/**
 * Plain DNS client for the underlying network's resolvers.
 *
 * Sockets are bound to the physical network (and the app is excluded from its own
 * VPN), so these queries never loop back into the tunnel. Two attempts are made
 * across the available servers; a truncated UDP answer is retried over TCP.
 */
class SystemDnsClient(
    private val transport: () -> UpstreamTransport?,
    private val timeoutMs: Int = 1200,
    private val attempts: Int = 2,
    private val port: Int = 53,
    private val clock: () -> Long = System::currentTimeMillis,
) : UpstreamDns {
    private val random = SecureRandom()

    @Volatile
    private var lastSuccess = 0L

    override fun recentlyHealthy(windowMs: Long): Boolean = clock() - lastSuccess <= windowMs

    override suspend fun query(query: ByteArray): ByteArray = withContext(Dispatchers.IO) {
        val t = transport() ?: throw IOException("no underlying network")
        val servers = t.servers
        if (servers.isEmpty()) throw IOException("network has no DNS servers")
        val originalId = u16(query, 0)
        var last: IOException? = null
        for (attempt in 0 until attempts) {
            ensureActive()
            val server = servers[attempt % servers.size]
            try {
                val id = random.nextInt(0x10000)
                var resp = udpQuery(t, server, DnsMessage.withId(query, id), id)
                if (resp.size >= DnsMessage.HEADER_SIZE && (u16(resp, 2) and DnsMessage.FLAG_TC) != 0) {
                    resp = tcpQuery(t, server, DnsMessage.withId(query, id))
                }
                lastSuccess = clock()
                return@withContext DnsMessage.withId(resp, originalId)
            } catch (e: IOException) {
                last = e
            }
        }
        throw last ?: IOException("network DNS failed")
    }

    private fun udpQuery(t: UpstreamTransport, server: InetAddress, query: ByteArray, id: Int): ByteArray {
        DatagramSocket().use { socket ->
            t.bind(socket)
            socket.soTimeout = timeoutMs
            socket.connect(server, port)
            socket.send(DatagramPacket(query, query.size))
            val buf = ByteArray(4096)
            val deadline = System.nanoTime() + timeoutMs * 1_000_000L
            while (true) {
                val remaining = ((deadline - System.nanoTime()) / 1_000_000L).toInt()
                if (remaining <= 0) throw SocketTimeoutException("network DNS timed out")
                socket.soTimeout = remaining
                val packet = DatagramPacket(buf, buf.size)
                socket.receive(packet)
                // Ignore stray datagrams with the wrong transaction ID (anti-spoofing).
                if (packet.length >= DnsMessage.HEADER_SIZE && u16(buf, 0) == id) {
                    return buf.copyOf(packet.length)
                }
            }
        }
    }

    private fun tcpQuery(t: UpstreamTransport, server: InetAddress, query: ByteArray): ByteArray {
        Socket().use { socket ->
            t.bind(socket)
            socket.soTimeout = timeoutMs * 2
            socket.connect(InetSocketAddress(server, port), timeoutMs)
            val out = socket.getOutputStream()
            out.write(byteArrayOf((query.size ushr 8).toByte(), query.size.toByte()) + query)
            out.flush()
            val input = DataInputStream(socket.getInputStream())
            val len = input.readUnsignedShort()
            val resp = ByteArray(len)
            input.readFully(resp)
            return resp
        }
    }
}
