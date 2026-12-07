package app.dnsbypass.dns

/**
 * Names that belong to the local network or to reverse DNS. They are never censorship
 * targets, and sending them to a public DoH provider would leak LAN details, so they
 * are only ever resolved by the network's own resolver.
 */
object LocalNames {
    private val SUFFIXES = listOf(
        "local", "lan", "home", "internal", "intranet", "corp", "localdomain", "localhost",
        "home.arpa", "in-addr.arpa", "ip6.arpa",
    )

    fun isLocal(name: String): Boolean {
        val n = DnsQuestion.normalize(name)
        if (n.isEmpty() || !n.contains('.')) return true // single-label names: search-domain/LAN lookups
        return SUFFIXES.any { n == it || n.endsWith(".$it") }
    }
}
