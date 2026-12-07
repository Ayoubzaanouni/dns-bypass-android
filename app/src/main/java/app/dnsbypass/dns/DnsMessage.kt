package app.dnsbypass.dns

import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.util.Locale

/** Resource-record types the app cares about. */
object DnsType {
    const val A = 1
    const val NS = 2
    const val CNAME = 5
    const val SOA = 6
    const val PTR = 12
    const val MX = 15
    const val TXT = 16
    const val AAAA = 28
    const val OPT = 41
    const val SVCB = 64
    const val HTTPS = 65

    fun name(type: Int): String = when (type) {
        A -> "A"
        NS -> "NS"
        CNAME -> "CNAME"
        SOA -> "SOA"
        PTR -> "PTR"
        MX -> "MX"
        TXT -> "TXT"
        AAAA -> "AAAA"
        OPT -> "OPT"
        SVCB -> "SVCB"
        HTTPS -> "HTTPS"
        else -> "TYPE$type"
    }
}

object DnsRcode {
    const val NOERROR = 0
    const val FORMERR = 1
    const val SERVFAIL = 2
    const val NXDOMAIN = 3
    const val NOTIMP = 4
    const val REFUSED = 5

    fun name(rcode: Int): String = when (rcode) {
        NOERROR -> "NOERROR"
        FORMERR -> "FORMERR"
        SERVFAIL -> "SERVFAIL"
        NXDOMAIN -> "NXDOMAIN"
        NOTIMP -> "NOTIMP"
        REFUSED -> "REFUSED"
        else -> "RCODE$rcode"
    }
}

class DnsFormatException(message: String) : Exception(message)

data class DnsQuestion(val name: String, val type: Int, val qclass: Int = DnsMessage.CLASS_IN) {
    /** Lower-cased name without the trailing dot; used as identity everywhere. */
    val normalizedName: String get() = normalize(name)

    companion object {
        fun normalize(name: String): String = name.trimEnd('.').lowercase(Locale.ROOT)
    }
}

/** A parsed resource record. Keeps offsets into the raw message so TTLs can be rewritten in place. */
class DnsRecord internal constructor(
    val name: String,
    val type: Int,
    val rclass: Int,
    val ttl: Long,
    internal val ttlOffset: Int,
    internal val rdataOffset: Int,
    val rdataLength: Int,
    private val raw: ByteArray,
) {
    fun rdata(): ByteArray = raw.copyOfRange(rdataOffset, rdataOffset + rdataLength)

    fun address(): InetAddress? = when {
        type == DnsType.A && rdataLength == 4 -> InetAddress.getByAddress(rdata())
        type == DnsType.AAAA && rdataLength == 16 -> InetAddress.getByAddress(rdata())
        else -> null
    }
}

/**
 * Minimal, allocation-light DNS wire-format codec (RFC 1035).
 *
 * The app mostly forwards messages untouched; it only needs to read the question, the
 * response code, A/AAAA answers and TTLs, and to build a few synthetic replies
 * (errors, truncation). A full DNS library would be overkill.
 */
class DnsMessage private constructor(
    val raw: ByteArray,
    val id: Int,
    val flags: Int,
    val questions: List<DnsQuestion>,
    /** Offset just past the question section. */
    val questionEnd: Int,
    val answers: List<DnsRecord>,
    val authorities: List<DnsRecord>,
    val additionals: List<DnsRecord>,
) {
    val isResponse: Boolean get() = flags and FLAG_QR != 0
    val opcode: Int get() = (flags shr 11) and 0xF
    val isTruncated: Boolean get() = flags and FLAG_TC != 0
    val rcode: Int get() = flags and 0xF
    val question: DnsQuestion? get() = questions.firstOrNull()

    /** A/AAAA addresses in the answer section, optionally restricted to one type. */
    fun answerAddresses(type: Int? = null): List<InetAddress> = answers.asSequence()
        .filter { it.type == DnsType.A || it.type == DnsType.AAAA }
        .filter { type == null || it.type == type }
        .mapNotNull { it.address() }
        .toList()

    /** UDP payload size advertised in an EDNS(0) OPT record, if any. */
    val ednsUdpSize: Int? get() = additionals.firstOrNull { it.type == DnsType.OPT }?.rclass

    /** Minimum answer TTL, or the negative-caching TTL from the SOA for negative answers. */
    fun cacheTtlSeconds(): Long? {
        val ans = answers.filter { it.type != DnsType.OPT }
        if (ans.isNotEmpty()) return ans.minOf { it.ttl }
        val soa = authorities.firstOrNull { it.type == DnsType.SOA && it.rdataLength >= 20 } ?: return null
        val minimum = u32(raw, soa.rdataOffset + soa.rdataLength - 4)
        return minOf(soa.ttl, minimum)
    }

    /** Short human-readable summary used by the diagnostics screen. */
    fun summary(): String {
        val addrs = answerAddresses()
        return buildString {
            append(DnsRcode.name(rcode))
            when {
                addrs.isNotEmpty() -> {
                    append(' ')
                    append(addrs.take(3).joinToString(", ") { it.hostAddress ?: "?" })
                    if (addrs.size > 3) append(", +${addrs.size - 3}")
                }
                answers.isNotEmpty() -> append(" (${answers.size} records)")
                rcode == DnsRcode.NOERROR -> append(" (no data)")
            }
        }
    }

    companion object {
        const val HEADER_SIZE = 12
        const val CLASS_IN = 1
        const val FLAG_QR = 0x8000
        const val FLAG_TC = 0x0200
        const val FLAG_RD = 0x0100
        const val FLAG_RA = 0x0080
        const val MAX_UDP_PLAIN = 512
        private const val MAX_NAME_LENGTH = 255

        fun parse(bytes: ByteArray, length: Int = bytes.size): DnsMessage {
            if (length < HEADER_SIZE) throw DnsFormatException("message shorter than header")
            val raw = if (length == bytes.size) bytes else bytes.copyOf(length)
            val id = u16(raw, 0)
            val flags = u16(raw, 2)
            val qd = u16(raw, 4)
            val an = u16(raw, 6)
            val ns = u16(raw, 8)
            val ar = u16(raw, 10)
            if (qd > 4) throw DnsFormatException("too many questions")

            var pos = HEADER_SIZE
            val questions = ArrayList<DnsQuestion>(qd)
            repeat(qd) {
                val (name, next) = readName(raw, pos)
                if (next + 4 > raw.size) throw DnsFormatException("truncated question")
                questions += DnsQuestion(name, u16(raw, next), u16(raw, next + 2))
                pos = next + 4
            }
            val questionEnd = pos

            fun records(count: Int): List<DnsRecord> {
                val list = ArrayList<DnsRecord>(minOf(count, 32))
                repeat(count) {
                    val (name, next) = readName(raw, pos)
                    if (next + 10 > raw.size) throw DnsFormatException("truncated record")
                    val type = u16(raw, next)
                    val cls = u16(raw, next + 2)
                    val ttl = u32(raw, next + 4)
                    val rdlen = u16(raw, next + 8)
                    val rdataOffset = next + 10
                    if (rdataOffset + rdlen > raw.size) throw DnsFormatException("truncated rdata")
                    list += DnsRecord(name, type, cls, ttl, next + 4, rdataOffset, rdlen, raw)
                    pos = rdataOffset + rdlen
                }
                return list
            }

            val answers = records(an)
            val authorities = records(ns)
            val additionals = records(ar)
            return DnsMessage(raw, id, flags, questions, questionEnd, answers, authorities, additionals)
        }

        /** Builds a standard recursive query for [name]/[type]. */
        fun buildQuery(name: String, type: Int, id: Int): ByteArray {
            val out = ByteArrayOutputStream(64)
            out.writeU16(id and 0xFFFF)
            out.writeU16(FLAG_RD)
            out.writeU16(1)
            out.writeU16(0)
            out.writeU16(0)
            out.writeU16(0)
            writeName(out, name)
            out.writeU16(type)
            out.writeU16(CLASS_IN)
            return out.toByteArray()
        }

        /** A response carrying only [query]'s question and the given error code. */
        fun errorResponse(query: DnsMessage, rcode: Int): ByteArray {
            val qLen = query.questionEnd - HEADER_SIZE
            val out = ByteArray(HEADER_SIZE + qLen)
            putU16(out, 0, query.id)
            // Echo opcode and RD from the query.
            putU16(out, 2, FLAG_QR or (query.flags and 0x7900) or FLAG_RA or (rcode and 0xF))
            putU16(out, 4, query.questions.size)
            System.arraycopy(query.raw, HEADER_SIZE, out, HEADER_SIZE, qLen)
            return out
        }

        /** FORMERR for input we could not parse beyond the ID. */
        fun formatErrorFor(raw: ByteArray, length: Int): ByteArray? {
            if (length < 2) return null
            val out = ByteArray(HEADER_SIZE)
            out[0] = raw[0]
            out[1] = raw[1]
            putU16(out, 2, FLAG_QR or FLAG_RA or DnsRcode.FORMERR)
            return out
        }

        /** Header + question with TC set: tells the client to retry over TCP. */
        fun truncatedResponse(response: DnsMessage): ByteArray {
            val end = response.questionEnd
            val out = response.raw.copyOf(end)
            putU16(out, 2, response.flags or FLAG_TC)
            putU16(out, 6, 0)
            putU16(out, 8, 0)
            putU16(out, 10, 0)
            return out
        }

        /**
         * Copies [response] for delivery to the client that sent [query]: restores the
         * client's transaction ID and its exact question bytes (preserving 0x20 case
         * randomisation, which some stub resolvers verify).
         */
        fun prepareForClient(response: ByteArray, query: DnsMessage): ByteArray {
            val out = response.copyOf()
            if (out.size < HEADER_SIZE) return out
            putU16(out, 0, query.id)
            val qLen = query.questionEnd - HEADER_SIZE
            if (query.questions.size == 1 && out.size >= HEADER_SIZE + qLen && u16(out, 4) == 1 &&
                sameQuestion(out, query.raw, HEADER_SIZE, qLen)
            ) {
                System.arraycopy(query.raw, HEADER_SIZE, out, HEADER_SIZE, qLen)
            }
            return out
        }

        /** Returns a copy of [message] with every TTL reduced by [elapsedSeconds] (cache aging). */
        fun withTtlsReducedBy(message: DnsMessage, elapsedSeconds: Long): ByteArray {
            val out = message.raw.copyOf()
            if (elapsedSeconds <= 0) return out
            for (r in message.answers + message.authorities + message.additionals) {
                if (r.type == DnsType.OPT) continue
                putU32(out, r.ttlOffset, maxOf(0L, r.ttl - elapsedSeconds))
            }
            return out
        }

        fun withId(bytes: ByteArray, id: Int): ByteArray = bytes.copyOf().also { putU16(it, 0, id) }

        /** Largest UDP reply the client accepts (RFC 6891), capped at 4096. */
        fun clientUdpLimit(query: DnsMessage): Int =
            minOf(4096, maxOf(MAX_UDP_PLAIN, query.ednsUdpSize ?: MAX_UDP_PLAIN))

        private fun sameQuestion(a: ByteArray, b: ByteArray, off: Int, len: Int): Boolean {
            // Name bytes compare case-insensitively; the trailing type/class must match exactly.
            for (i in off until off + len - 4) {
                if (lowerAscii(a[i]) != lowerAscii(b[i])) return false
            }
            for (i in off + len - 4 until off + len) if (a[i] != b[i]) return false
            return true
        }

        private fun lowerAscii(b: Byte): Int {
            val c = b.toInt() and 0xFF
            return if (c in 'A'.code..'Z'.code) c + 32 else c
        }

        internal fun readName(buf: ByteArray, start: Int): Pair<String, Int> {
            val sb = StringBuilder()
            var pos = start
            var end = -1
            var jumps = 0
            while (true) {
                if (pos >= buf.size) throw DnsFormatException("name out of bounds")
                val len = u8(buf, pos)
                when {
                    len == 0 -> {
                        pos++
                        break
                    }
                    len and 0xC0 == 0xC0 -> {
                        if (pos + 1 >= buf.size) throw DnsFormatException("truncated pointer")
                        val ptr = ((len and 0x3F) shl 8) or u8(buf, pos + 1)
                        if (end < 0) end = pos + 2
                        if (++jumps > 32 || ptr >= buf.size) throw DnsFormatException("bad compression pointer")
                        pos = ptr
                    }
                    len and 0xC0 != 0 -> throw DnsFormatException("unsupported label type")
                    else -> {
                        if (pos + 1 + len > buf.size) throw DnsFormatException("label out of bounds")
                        if (sb.isNotEmpty()) sb.append('.')
                        for (i in 1..len) sb.append(u8(buf, pos + i).toChar())
                        if (sb.length > MAX_NAME_LENGTH) throw DnsFormatException("name too long")
                        pos += 1 + len
                    }
                }
            }
            return sb.toString() to (if (end >= 0) end else pos)
        }

        internal fun writeName(out: ByteArrayOutputStream, name: String) {
            for (label in name.trimEnd('.').split('.')) {
                if (label.isEmpty()) continue
                val bytes = label.toByteArray(Charsets.US_ASCII)
                require(bytes.size <= 63) { "label too long: $label" }
                out.write(bytes.size)
                out.write(bytes)
            }
            out.write(0)
        }
    }
}
