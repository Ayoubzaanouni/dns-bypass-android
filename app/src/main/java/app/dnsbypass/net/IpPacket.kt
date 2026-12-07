package app.dnsbypass.net

import java.util.concurrent.atomic.AtomicInteger

object IpProto {
    const val TCP = 6
    const val UDP = 17
}

/**
 * An IPv4 or IPv6 packet read from the TUN device. Fragments and unknown extension
 * headers are rejected: DNS queries from the local stack are never fragmented.
 */
class IpPacket private constructor(
    val data: ByteArray,
    val version: Int,
    val protocol: Int,
    val src: ByteArray,
    val dst: ByteArray,
    /** Offset of the transport header. */
    val transportOffset: Int,
) {
    val length: Int get() = data.size

    companion object {
        fun parse(buf: ByteArray, len: Int): IpPacket? {
            if (len < 20) return null
            return when ((buf[0].toInt() and 0xF0) shr 4) {
                4 -> parseV4(buf, len)
                6 -> parseV6(buf, len)
                else -> null
            }
        }

        private fun parseV4(buf: ByteArray, len: Int): IpPacket? {
            val ihl = (buf[0].toInt() and 0x0F) * 4
            if (ihl < 20 || ihl > len) return null
            val total = u16(buf, 2)
            if (total < ihl || total > len) return null
            if (u16(buf, 6) and 0x3FFF != 0) return null // MF flag or fragment offset
            val data = buf.copyOf(total)
            return IpPacket(data, 4, buf[9].toInt() and 0xFF, data.copyOfRange(12, 16), data.copyOfRange(16, 20), ihl)
        }

        private fun parseV6(buf: ByteArray, len: Int): IpPacket? {
            if (len < 40) return null
            val total = 40 + u16(buf, 4)
            if (total > len) return null
            var next = buf[6].toInt() and 0xFF
            var off = 40
            // Skip hop-by-hop (0), routing (43) and destination-options (60) headers.
            while (next == 0 || next == 43 || next == 60) {
                if (off + 8 > total) return null
                next = buf[off].toInt() and 0xFF
                off += ((buf[off + 1].toInt() and 0xFF) + 1) * 8
            }
            if (off > total) return null
            val data = buf.copyOf(total)
            return IpPacket(data, 6, next, data.copyOfRange(8, 24), data.copyOfRange(24, 40), off)
        }
    }
}

class UdpDatagram(val srcPort: Int, val dstPort: Int, val payload: ByteArray) {
    companion object {
        fun parse(ip: IpPacket): UdpDatagram? {
            val o = ip.transportOffset
            if (ip.protocol != IpProto.UDP || o + 8 > ip.length) return null
            val udpLen = u16(ip.data, o + 4)
            if (udpLen < 8 || o + udpLen > ip.length) return null
            return UdpDatagram(u16(ip.data, o), u16(ip.data, o + 2), ip.data.copyOfRange(o + 8, o + udpLen))
        }
    }
}

object TcpFlags {
    const val FIN = 0x01
    const val SYN = 0x02
    const val RST = 0x04
    const val PSH = 0x08
    const val ACK = 0x10
}

class TcpSegment(
    val srcPort: Int,
    val dstPort: Int,
    val seq: Long,
    val ack: Long,
    val flags: Int,
    val window: Int,
    val payload: ByteArray,
) {
    fun has(flag: Int) = flags and flag != 0

    companion object {
        fun parse(ip: IpPacket): TcpSegment? {
            val o = ip.transportOffset
            if (ip.protocol != IpProto.TCP || o + 20 > ip.length) return null
            val dataOffset = ((ip.data[o + 12].toInt() and 0xF0) shr 4) * 4
            if (dataOffset < 20 || o + dataOffset > ip.length) return null
            return TcpSegment(
                srcPort = u16(ip.data, o),
                dstPort = u16(ip.data, o + 2),
                seq = u32(ip.data, o + 4),
                ack = u32(ip.data, o + 8),
                flags = ip.data[o + 13].toInt() and 0x3F,
                window = u16(ip.data, o + 14),
                payload = ip.data.copyOfRange(o + dataOffset, ip.length),
            )
        }
    }
}

/** Builds reply packets (with correct checksums) to write back into the TUN device. */
object PacketBuilder {
    private val ipId = AtomicInteger(1)

    fun udp(src: ByteArray, dst: ByteArray, srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray {
        val udpLen = 8 + payload.size
        val segment = ByteArray(udpLen)
        putU16(segment, 0, srcPort)
        putU16(segment, 2, dstPort)
        putU16(segment, 4, udpLen)
        System.arraycopy(payload, 0, segment, 8, payload.size)
        var sum = transportChecksum(src, dst, IpProto.UDP, segment)
        if (sum == 0) sum = 0xFFFF // RFC 768: zero means "no checksum"
        putU16(segment, 6, sum)
        return wrap(src, dst, IpProto.UDP, segment)
    }

    fun tcp(
        src: ByteArray,
        dst: ByteArray,
        srcPort: Int,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        window: Int,
        payload: ByteArray = EMPTY,
        mss: Int? = null,
    ): ByteArray {
        val optLen = if (mss != null) 4 else 0
        val headerLen = 20 + optLen
        val segment = ByteArray(headerLen + payload.size)
        putU16(segment, 0, srcPort)
        putU16(segment, 2, dstPort)
        putU32(segment, 4, seq and 0xFFFFFFFFL)
        putU32(segment, 8, ack and 0xFFFFFFFFL)
        segment[12] = ((headerLen / 4) shl 4).toByte()
        segment[13] = flags.toByte()
        putU16(segment, 14, window)
        if (mss != null) {
            segment[20] = 2
            segment[21] = 4
            putU16(segment, 22, mss)
        }
        System.arraycopy(payload, 0, segment, headerLen, payload.size)
        putU16(segment, 16, transportChecksum(src, dst, IpProto.TCP, segment))
        return wrap(src, dst, IpProto.TCP, segment)
    }

    private fun wrap(src: ByteArray, dst: ByteArray, proto: Int, segment: ByteArray): ByteArray =
        if (src.size == 4) {
            val out = ByteArray(20 + segment.size)
            out[0] = 0x45
            putU16(out, 2, out.size)
            putU16(out, 4, ipId.getAndIncrement() and 0xFFFF)
            putU16(out, 6, 0x4000) // don't fragment
            out[8] = 64
            out[9] = proto.toByte()
            System.arraycopy(src, 0, out, 12, 4)
            System.arraycopy(dst, 0, out, 16, 4)
            putU16(out, 10, finish(sum(out, 0, 20, 0L)))
            System.arraycopy(segment, 0, out, 20, segment.size)
            out
        } else {
            val out = ByteArray(40 + segment.size)
            out[0] = 0x60
            putU16(out, 4, segment.size)
            out[6] = proto.toByte()
            out[7] = 64
            System.arraycopy(src, 0, out, 8, 16)
            System.arraycopy(dst, 0, out, 24, 16)
            System.arraycopy(segment, 0, out, 40, segment.size)
            out
        }

    /** Internet checksum over the IPv4/IPv6 pseudo-header plus [segment]. */
    fun transportChecksum(src: ByteArray, dst: ByteArray, proto: Int, segment: ByteArray): Int {
        var acc = sum(src, 0, src.size, 0L)
        acc = sum(dst, 0, dst.size, acc)
        acc += proto.toLong()
        acc += segment.size.toLong()
        return finish(sum(segment, 0, segment.size, acc))
    }

    internal fun sum(b: ByteArray, off: Int, len: Int, initial: Long): Long {
        var acc = initial
        var i = off
        val end = off + len
        while (i + 1 < end) {
            acc += ((b[i].toInt() and 0xFF) shl 8 or (b[i + 1].toInt() and 0xFF)).toLong()
            i += 2
        }
        if (i < end) acc += ((b[i].toInt() and 0xFF) shl 8).toLong()
        return acc
    }

    internal fun finish(acc: Long): Int {
        var a = acc
        while (a ushr 16 != 0L) a = (a and 0xFFFF) + (a ushr 16)
        return (a.inv() and 0xFFFF).toInt()
    }

    private val EMPTY = ByteArray(0)
}

internal fun u16(b: ByteArray, off: Int): Int = ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

internal fun u32(b: ByteArray, off: Int): Long =
    ((b[off].toLong() and 0xFF) shl 24) or ((b[off + 1].toLong() and 0xFF) shl 16) or
        ((b[off + 2].toLong() and 0xFF) shl 8) or (b[off + 3].toLong() and 0xFF)

internal fun putU16(b: ByteArray, off: Int, v: Int) {
    b[off] = (v ushr 8).toByte()
    b[off + 1] = v.toByte()
}

internal fun putU32(b: ByteArray, off: Int, v: Long) {
    b[off] = (v ushr 24).toByte()
    b[off + 1] = (v ushr 16).toByte()
    b[off + 2] = (v ushr 8).toByte()
    b[off + 3] = v.toByte()
}
