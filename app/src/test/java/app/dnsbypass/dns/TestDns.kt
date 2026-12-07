package app.dnsbypass.dns

import java.io.ByteArrayOutputStream
import java.net.InetAddress

/** Builders for synthetic DNS traffic used across tests. */
object TestDns {
    fun query(name: String, type: Int = DnsType.A, id: Int = 0x1234, ednsSize: Int? = null): ByteArray {
        val q = DnsMessage.buildQuery(name, type, id)
        if (ednsSize == null) return q
        val out = ByteArrayOutputStream()
        out.write(q)
        // OPT pseudo-record: root name, type 41, class = UDP size, ttl 0, rdlen 0
        out.write(byteArrayOf(0, 0, 41, (ednsSize ushr 8).toByte(), ednsSize.toByte(), 0, 0, 0, 0, 0, 0))
        val bytes = out.toByteArray()
        bytes[11] = 1 // ARCOUNT
        return bytes
    }

    /**
     * A response to [query] with the given rcode and A/AAAA [addresses]. Records use a
     * compression pointer to the question name. [soaMinimum] adds an SOA to the authority section.
     */
    fun response(
        query: ByteArray,
        rcode: Int = DnsRcode.NOERROR,
        addresses: List<String> = emptyList(),
        ttl: Long = 300,
        soaMinimum: Long? = null,
        cname: String? = null,
        padTo: Int = 0,
    ): ByteArray {
        val q = DnsMessage.parse(query)
        val out = ByteArrayOutputStream()
        val header = ByteArray(12)
        putU16(header, 0, q.id)
        putU16(header, 2, 0x8180 or rcode)
        putU16(header, 4, 1)
        val answerCount = addresses.size + (if (cname != null) 1 else 0)
        putU16(header, 6, answerCount)
        putU16(header, 8, if (soaMinimum != null) 1 else 0)
        out.write(header)
        out.write(query, 12, q.questionEnd - 12)
        if (cname != null) {
            val target = ByteArrayOutputStream().also { DnsMessage.writeName(it, cname) }.toByteArray()
            record(out, DnsType.CNAME, ttl, target)
        }
        for (a in addresses) {
            val bytes = InetAddress.getByAddress(IpLiteral.parse(a)!!).address
            record(out, if (bytes.size == 4) DnsType.A else DnsType.AAAA, ttl, bytes)
        }
        if (soaMinimum != null) {
            val rdata = ByteArrayOutputStream()
            DnsMessage.writeName(rdata, "ns.example")
            DnsMessage.writeName(rdata, "hostmaster.example")
            repeat(4) { rdata.write(byteArrayOf(0, 0, 0, 1)) }
            val min = ByteArray(4).also { putU32(it, 0, soaMinimum) }
            rdata.write(min)
            record(out, DnsType.SOA, 3600, rdata.toByteArray())
        }
        var bytes = out.toByteArray()
        var count = answerCount
        // Pad with TXT answers so the message exceeds a UDP size limit.
        while (bytes.size < padTo) {
            require(soaMinimum == null) { "padding is only supported without an authority section" }
            val o2 = ByteArrayOutputStream()
            o2.write(bytes)
            record(o2, DnsType.TXT, ttl, ByteArray(256).also { it[0] = 255.toByte() })
            bytes = o2.toByteArray()
            count++
        }
        putU16(bytes, 6, count)
        return bytes
    }

    private fun record(out: ByteArrayOutputStream, type: Int, ttl: Long, rdata: ByteArray) {
        out.write(byteArrayOf(0xC0.toByte(), 0x0C))
        val fixed = ByteArray(10)
        putU16(fixed, 0, type)
        putU16(fixed, 2, 1)
        putU32(fixed, 4, ttl)
        putU16(fixed, 8, rdata.size)
        out.write(fixed)
        out.write(rdata)
    }
}
