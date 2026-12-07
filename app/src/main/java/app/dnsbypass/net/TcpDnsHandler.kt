package app.dnsbypass.net

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap

/**
 * A deliberately tiny TCP endpoint that only serves DNS-over-TCP (RFC 7766) on the
 * virtual DNS address.
 *
 * Only DNS packets enter the tunnel, so this is not a general TCP stack. The peer is
 * the local kernel over a lossless TUN device, so there is no retransmission or
 * congestion control: in-order data is accepted, anything else is dup-ACKed and the
 * client's stack retransmits. Connections to other ports (e.g. DNS-over-TLS on 853
 * from "Automatic" Private DNS) get an RST, which makes Android fall back to port 53.
 */
class TcpDnsHandler(
    private val output: (ByteArray) -> Unit,
    private val resolve: suspend (ByteArray) -> ByteArray?,
    private val scope: CoroutineScope,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    private enum class State { SYN_RECEIVED, ESTABLISHED, CLOSE_WAIT, LAST_ACK }

    private class Conn(
        val clientAddr: ByteArray,
        val clientPort: Int,
        val serverAddr: ByteArray,
        val serverPort: Int,
        var clientNext: Long,
        var serverNext: Long,
    ) {
        var state = State.SYN_RECEIVED
        val buffer = ByteArrayOutputStream()
        var pending = 0
        var finReceived = false
        var lastActivity = 0L
    }

    private val conns = ConcurrentHashMap<String, Conn>()
    private val random = SecureRandom()
    private var lastSweep = 0L

    val activeConnections: Int get() = conns.size

    fun onPacket(ip: IpPacket) {
        val seg = TcpSegment.parse(ip) ?: return
        val key = key(ip.src, seg.srcPort, ip.dst, seg.dstPort)
        sweep()
        if (seg.has(TcpFlags.RST)) {
            conns.remove(key)
            return
        }
        val conn = conns[key]
        if (conn == null) {
            if (seg.has(TcpFlags.SYN) && !seg.has(TcpFlags.ACK) && seg.dstPort == DNS_PORT && conns.size < MAX_CONNECTIONS) {
                accept(key, ip, seg)
            } else {
                reset(ip, seg)
            }
            return
        }
        synchronized(conn) { onSegment(key, conn, seg) }
    }

    private fun accept(key: String, ip: IpPacket, seg: TcpSegment) {
        val isn = random.nextInt().toLong() and MASK
        val conn = Conn(ip.src, seg.srcPort, ip.dst, seg.dstPort, (seg.seq + 1) and MASK, (isn + 1) and MASK)
        conn.lastActivity = clock()
        conns[key] = conn
        output(PacketBuilder.tcp(ip.dst, ip.src, seg.dstPort, seg.srcPort, isn, conn.clientNext, TcpFlags.SYN or TcpFlags.ACK, WINDOW, mss = MSS))
    }

    private fun onSegment(key: String, c: Conn, seg: TcpSegment) {
        c.lastActivity = clock()
        if (seg.has(TcpFlags.SYN)) {
            // Retransmitted SYN: repeat our SYN-ACK.
            if (c.state == State.SYN_RECEIVED) {
                send(c, (c.serverNext - 1) and MASK, TcpFlags.SYN or TcpFlags.ACK, mss = MSS)
            }
            return
        }
        if (seg.has(TcpFlags.ACK) && c.state == State.SYN_RECEIVED) c.state = State.ESTABLISHED
        if (c.state == State.LAST_ACK && seg.has(TcpFlags.ACK) && seg.ack == c.serverNext) {
            conns.remove(key)
            return
        }

        val data = seg.payload
        if (data.isNotEmpty()) {
            if (seg.seq == c.clientNext) {
                c.buffer.write(data)
                c.clientNext = (c.clientNext + data.size) and MASK
                send(c, c.serverNext, TcpFlags.ACK)
                drainMessages(key, c)
            } else {
                send(c, c.serverNext, TcpFlags.ACK) // duplicate or out of order: re-ACK what we have
                return
            }
        }

        if (seg.has(TcpFlags.FIN) && !c.finReceived && ((seg.seq + data.size) and MASK) == c.clientNext) {
            c.finReceived = true
            c.clientNext = (c.clientNext + 1) and MASK
            if (c.pending == 0) closeFromServer(c) else {
                c.state = State.CLOSE_WAIT
                send(c, c.serverNext, TcpFlags.ACK)
            }
        }
    }

    private fun drainMessages(key: String, c: Conn) {
        while (true) {
            val bytes = c.buffer.toByteArray()
            if (bytes.size < 2) return
            val len = u16(bytes, 0)
            if (bytes.size < 2 + len) return
            val query = bytes.copyOfRange(2, 2 + len)
            c.buffer.reset()
            c.buffer.write(bytes, 2 + len, bytes.size - 2 - len)
            c.pending++
            scope.launch {
                val response = try {
                    resolve(query)
                } catch (e: Exception) {
                    if (e is kotlinx.coroutines.CancellationException) throw e
                    null
                }
                synchronized(c) {
                    c.pending--
                    if (conns[key] !== c) return@launch
                    if (response != null) sendData(c, frame(response))
                    if (c.finReceived && c.pending == 0 && c.state != State.LAST_ACK) closeFromServer(c)
                }
            }
        }
    }

    private fun sendData(c: Conn, data: ByteArray) {
        var off = 0
        while (off < data.size) {
            val n = minOf(MSS, data.size - off)
            send(c, c.serverNext, TcpFlags.ACK or TcpFlags.PSH, data.copyOfRange(off, off + n))
            c.serverNext = (c.serverNext + n) and MASK
            off += n
        }
    }

    private fun closeFromServer(c: Conn) {
        send(c, c.serverNext, TcpFlags.FIN or TcpFlags.ACK)
        c.serverNext = (c.serverNext + 1) and MASK
        c.state = State.LAST_ACK
    }

    private fun send(c: Conn, seq: Long, flags: Int, payload: ByteArray = ByteArray(0), mss: Int? = null) {
        output(PacketBuilder.tcp(c.serverAddr, c.clientAddr, c.serverPort, c.clientPort, seq, c.clientNext, flags, WINDOW, payload, mss))
    }

    private fun reset(ip: IpPacket, seg: TcpSegment) {
        val (seq, ack, flags) = if (seg.has(TcpFlags.ACK)) {
            Triple(seg.ack, 0L, TcpFlags.RST)
        } else {
            val consumed = seg.payload.size + (if (seg.has(TcpFlags.SYN)) 1 else 0) + (if (seg.has(TcpFlags.FIN)) 1 else 0)
            Triple(0L, (seg.seq + consumed) and MASK, TcpFlags.RST or TcpFlags.ACK)
        }
        output(PacketBuilder.tcp(ip.dst, ip.src, seg.dstPort, seg.srcPort, seq, ack, flags, 0))
    }

    private fun sweep() {
        val now = clock()
        if (now - lastSweep < 10_000) return
        lastSweep = now
        conns.entries.removeIf { now - it.value.lastActivity > IDLE_TIMEOUT_MS }
    }

    private fun frame(msg: ByteArray): ByteArray {
        val out = ByteArray(2 + msg.size)
        putU16(out, 0, msg.size)
        System.arraycopy(msg, 0, out, 2, msg.size)
        return out
    }

    private fun key(src: ByteArray, sp: Int, dst: ByteArray, dp: Int) =
        "${src.joinToString(".")}:$sp>${dst.joinToString(".")}:$dp"

    companion object {
        const val DNS_PORT = 53
        const val MSS = 1360
        const val WINDOW = 65535
        const val MAX_CONNECTIONS = 256
        const val IDLE_TIMEOUT_MS = 30_000L
        private const val MASK = 0xFFFFFFFFL
    }
}
