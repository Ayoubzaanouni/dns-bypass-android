package app.dnsbypass.dns

import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap

/** An IPv4 or IPv6 prefix such as `203.0.113.0/24`. */
class Cidr(private val network: ByteArray, private val prefix: Int) {
    fun contains(addr: InetAddress): Boolean {
        val bytes = addr.address
        if (bytes.size != network.size) return false
        var bits = prefix
        var i = 0
        while (bits > 0) {
            val mask = if (bits >= 8) 0xFF else (0xFF shl (8 - bits)) and 0xFF
            if ((bytes[i].toInt() and mask) != (network[i].toInt() and mask)) return false
            bits -= 8
            i++
        }
        return true
    }

    companion object {
        fun parse(text: String): Cidr? {
            val t = text.trim()
            if (t.isEmpty()) return null
            val parts = t.split('/')
            if (parts.size > 2) return null
            val addr = IpLiteral.parse(parts[0]) ?: return null
            val max = addr.size * 8
            val prefix = if (parts.size == 2) parts[1].toIntOrNull() ?: return null else max
            if (prefix !in 0..max) return null
            return Cidr(addr, prefix)
        }

        fun parseList(text: String): List<Cidr> =
            text.split(',', ';', ' ', '\n', '\t').mapNotNull { parse(it) }
    }
}

/** Parses numeric IP literals without ever touching DNS. */
object IpLiteral {
    private val V4 = Regex("""^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$""")
    private val V6_CHARS = Regex("""^[0-9a-fA-F:.]+$""")

    fun parse(text: String): ByteArray? {
        val t = text.trim()
        V4.matchEntire(t)?.let { m ->
            val parts = m.groupValues.drop(1).map { it.toInt() }
            if (parts.any { it > 255 }) return null
            return ByteArray(4) { parts[it].toByte() }
        }
        if (t.contains(':') && V6_CHARS.matches(t)) {
            return try {
                InetAddress.getByName(t).address.takeIf { it.size == 16 }
            } catch (e: Exception) {
                null
            }
        }
        return null
    }

    fun isLiteral(text: String): Boolean = parse(text) != null
}

enum class Classification {
    /** The network resolver's answer looks genuine; serve it. */
    CLEAN,

    /** The answer matches a censorship pattern; confirm with DoH before trusting it. */
    SUSPICIOUS,

    /** No usable answer at all (timeout / unreachable). */
    NETWORK_FAILURE,
}

data class Verdict(val classification: Classification, val reason: String)

/**
 * Decides whether a network-resolver answer looks like DNS tampering.
 *
 * Classification alone never marks a domain as blocked: a SUSPICIOUS verdict only
 * triggers a DoH lookup, and [confirmsBlocking] compares both answers. A real
 * NXDOMAIN (both resolvers agree) is therefore never treated as censorship.
 */
class PoisonDetector(
    private val userBlockPages: () -> List<Cidr> = { emptyList() },
    initialLearnedBlockPages: Set<String> = emptySet(),
    private val onBlockPageLearned: (String) -> Unit = {},
) {
    private val learned: MutableSet<String> = ConcurrentHashMap.newKeySet<String>().apply { addAll(initialLearnedBlockPages) }

    /** ISP address -> distinct sites for which the ISP disagreed with DoH (verify mode only). */
    private val candidates = ConcurrentHashMap<String, MutableSet<String>>()

    /** Addresses seen in genuine DoH answers. These are never learned as block pages. */
    private val trusted: MutableSet<String> = ConcurrentHashMap.newKeySet()

    fun classify(question: DnsQuestion, response: DnsMessage?, error: Throwable?): Verdict {
        if (response == null) {
            return if (error is DnsFormatException) {
                Verdict(Classification.SUSPICIOUS, "malformed response")
            } else {
                Verdict(Classification.NETWORK_FAILURE, error?.message ?: "no response")
            }
        }
        val rq = response.question
        if (!response.isResponse || rq == null ||
            rq.normalizedName != question.normalizedName || rq.type != question.type
        ) {
            return Verdict(Classification.SUSPICIOUS, "response does not match query")
        }
        if (question.qclass != DnsMessage.CLASS_IN) return Verdict(Classification.CLEAN, "non-IN class")

        return when (response.rcode) {
            DnsRcode.NXDOMAIN -> Verdict(Classification.SUSPICIOUS, "NXDOMAIN")
            DnsRcode.SERVFAIL -> Verdict(Classification.SUSPICIOUS, "SERVFAIL")
            DnsRcode.REFUSED -> Verdict(Classification.SUSPICIOUS, "REFUSED")
            DnsRcode.NOERROR -> classifyNoError(question, response)
            else -> Verdict(Classification.CLEAN, DnsRcode.name(response.rcode))
        }
    }

    private fun classifyNoError(question: DnsQuestion, response: DnsMessage): Verdict {
        if (question.type != DnsType.A && question.type != DnsType.AAAA) {
            return Verdict(Classification.CLEAN, "ok")
        }
        val addrs = response.answerAddresses(question.type)
        if (addrs.isEmpty()) {
            // A domain without IPv6 is normal; a domain without IPv4 is rare enough to verify.
            return if (question.type == DnsType.A && response.answers.none { it.type == DnsType.CNAME }) {
                Verdict(Classification.SUSPICIOUS, "empty answer")
            } else {
                Verdict(Classification.CLEAN, "no data")
            }
        }
        addrs.firstOrNull { isSinkhole(it) }?.let { return Verdict(Classification.SUSPICIOUS, "sinkhole ${it.hostAddress}") }
        addrs.firstOrNull { isBlockPage(it) }?.let { return Verdict(Classification.SUSPICIOUS, "block page ${it.hostAddress}") }
        if (addrs.all { isPrivate(it) }) {
            return Verdict(Classification.SUSPICIOUS, "private address ${addrs.first().hostAddress}")
        }
        return Verdict(Classification.CLEAN, "ok")
    }

    /**
     * True when DoH proves that the network resolver lied: DoH returns real data for a
     * name the ISP said does not exist, or real addresses where the ISP returned
     * sinkhole / block-page / private addresses.
     */
    fun confirmsBlocking(question: DnsQuestion, isp: DnsMessage, doh: DnsMessage): Boolean {
        if (doh.rcode != DnsRcode.NOERROR) return false
        if (question.type != DnsType.A && question.type != DnsType.AAAA) {
            return isp.rcode != DnsRcode.NOERROR && doh.answers.isNotEmpty()
        }
        val dohAddrs = doh.answerAddresses(question.type).filterNot { isSinkhole(it) }
        dohAddrs.forEach { trusted.add(it.hostAddress ?: "") }
        if (dohAddrs.isEmpty()) {
            // DoH has the name (CNAME chain) but no address of this type: the ISP's NXDOMAIN was still a lie.
            return isp.rcode == DnsRcode.NXDOMAIN && doh.answers.isNotEmpty()
        }
        if (isp.rcode != DnsRcode.NOERROR) return true
        val ispAddrs = isp.answerAddresses(question.type)
        if (ispAddrs.isEmpty()) return true
        if (ispAddrs.any { isSinkhole(it) || isBlockPage(it) }) {
            ispAddrs.filter { isBlockPage(it) || isSinkhole(it) }.forEach { learnAddress(it) }
            return true
        }
        if (ispAddrs.all { isPrivate(it) }) {
            // Legitimate split-horizon names resolve to the same private address everywhere.
            return dohAddrs.any { !isPrivate(it) } && dohAddrs.intersect(ispAddrs.toSet()).isEmpty()
        }
        return false
    }

    /**
     * Verify mode: the ISP answer looked clean but disagrees with DoH. ISP block pages
     * usually serve many unrelated sites from one public address, so an address
     * that keeps disagreeing for several distinct sites is learned as a block page.
     * Returns true if [ispAddrs] contains a (now) known block page.
     */
    fun recordMismatch(name: String, ispAddrs: Collection<InetAddress>, dohAddrs: Collection<InetAddress>): Boolean {
        if (ispAddrs.isEmpty() || dohAddrs.isEmpty()) return false
        dohAddrs.forEach { trusted.add(it.hostAddress ?: "") }
        if (ispAddrs.any { it in dohAddrs }) return false
        val site = siteOf(DnsQuestion.normalize(name))
        for (a in ispAddrs) {
            val key = a.hostAddress ?: continue
            if (key in trusted) continue
            val sites = candidates.getOrPut(key) { ConcurrentHashMap.newKeySet() }
            if (sites.size < 64) sites.add(site)
            if (sites.size >= LEARN_THRESHOLD) learnAddress(a)
        }
        if (candidates.size > 4096) candidates.clear()
        return ispAddrs.any { isBlockPage(it) }
    }

    private fun learnAddress(a: InetAddress) {
        if (isSinkhole(a)) return
        val key = a.hostAddress ?: return
        if (learned.add(key)) onBlockPageLearned(key)
    }

    fun isBlockPage(a: InetAddress): Boolean =
        (a.hostAddress in learned) || userBlockPages().any { it.contains(a) }

    companion object {
        const val LEARN_THRESHOLD = 5

        /** 0.0.0.0/8, 127/8, broadcast, multicast, ::, ::1 — never valid public answers. */
        fun isSinkhole(a: InetAddress): Boolean {
            val b = a.address
            return when (b.size) {
                4 -> {
                    val first = b[0].toInt() and 0xFF
                    first == 0 || first == 127 || first >= 224
                }
                16 -> {
                    val allZeroButLast = (0 until 15).all { b[it].toInt() == 0 }
                    (allZeroButLast && (b[15].toInt() == 0 || b[15].toInt() == 1)) || (b[0].toInt() and 0xFF) == 0xFF
                }
                else -> false
            }
        }

        /** RFC 1918, link-local, ULA. Valid for intranet names, suspicious for public ones. */
        fun isPrivate(a: InetAddress): Boolean {
            val b = a.address.map { it.toInt() and 0xFF }
            return when (b.size) {
                4 -> b[0] == 10 || (b[0] == 172 && b[1] in 16..31) || (b[0] == 192 && b[1] == 168) ||
                    (b[0] == 169 && b[1] == 254)
                16 -> (b[0] and 0xFE) == 0xFC || (b[0] == 0xFE && (b[1] and 0xC0) == 0x80)
                else -> false
            }
        }

        /** Rough registrable domain (eTLD+1) without shipping the public suffix list. */
        fun siteOf(name: String): String {
            val labels = name.split('.')
            if (labels.size <= 2) return name
            val sld = labels[labels.size - 2]
            val take = if (labels.last().length == 2 && sld.length <= 3) 3 else 2
            return labels.takeLast(take).joinToString(".")
        }
    }
}
