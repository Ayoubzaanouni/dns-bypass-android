package app.dnsbypass.vpn

import app.dnsbypass.dns.DnsFormatException
import app.dnsbypass.dns.DnsMessage
import app.dnsbypass.net.IpPacket
import app.dnsbypass.net.IpProto
import app.dnsbypass.net.PacketBuilder
import app.dnsbypass.net.TcpDnsHandler
import app.dnsbypass.net.UdpDatagram
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore

/**
 * Turns IP packets addressed to the virtual DNS server into DNS queries, and DNS
 * answers back into IP packets. Handles UDP and TCP, IPv4 and IPv6.
 */
class DnsInterceptor(
    private val dnsAddresses: List<ByteArray>,
    private val resolve: suspend (ByteArray) -> ByteArray?,
    private val output: (ByteArray) -> Unit,
    private val scope: CoroutineScope,
    maxConcurrent: Int = 128,
) {
    private val tcp = TcpDnsHandler(output, resolve, scope)
    private val permits = Semaphore(maxConcurrent)

    /** Returns true if the packet was a DNS packet for us. */
    fun onPacket(ip: IpPacket): Boolean {
        if (dnsAddresses.none { it.contentEquals(ip.dst) }) return false
        return when (ip.protocol) {
            IpProto.UDP -> handleUdp(ip)
            IpProto.TCP -> {
                tcp.onPacket(ip)
                true
            }
            else -> false
        }
    }

    private fun handleUdp(ip: IpPacket): Boolean {
        val udp = UdpDatagram.parse(ip) ?: return false
        if (udp.dstPort != 53) return false
        // Too many queries in flight: drop. The client's resolver retries.
        if (!permits.tryAcquire()) return true
        scope.launch {
            try {
                val response = resolve(udp.payload) ?: return@launch
                val payload = fitForUdp(udp.payload, response)
                output(PacketBuilder.udp(ip.dst, ip.src, 53, udp.srcPort, payload))
            } finally {
                permits.release()
            }
        }
        return true
    }

    /** Applies the client's UDP size limit; oversized answers are truncated so it retries over TCP. */
    private fun fitForUdp(query: ByteArray, response: ByteArray): ByteArray {
        val limit = try {
            DnsMessage.clientUdpLimit(DnsMessage.parse(query))
        } catch (e: DnsFormatException) {
            DnsMessage.MAX_UDP_PLAIN
        }
        if (response.size <= limit) return response
        return try {
            DnsMessage.truncatedResponse(DnsMessage.parse(response))
        } catch (e: DnsFormatException) {
            response.copyOf(DnsMessage.HEADER_SIZE)
        }
    }
}
