package app.dnsbypass.dns

/**
 * Bounded LRU cache of complete DNS responses keyed by (name, type, class).
 *
 * Entries keep their original wire bytes; when served, TTLs are aged by the time
 * spent in the cache and the ID/question are rewritten for the requesting client.
 */
class DnsCache(
    private val maxEntries: Int = 2048,
    private val clock: () -> Long = { System.nanoTime() / 1_000_000 },
) {
    data class Key(val name: String, val type: Int, val qclass: Int) {
        companion object {
            fun of(q: DnsQuestion) = Key(q.normalizedName, q.type, q.qclass)
        }
    }

    enum class Source { SYSTEM, ALTERNATIVE }

    class Entry(val message: DnsMessage, val storedAt: Long, val expiresAt: Long, val source: Source)

    private val map = object : LinkedHashMap<Key, Entry>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Key, Entry>?): Boolean = size > maxEntries
    }

    @Synchronized
    fun get(key: Key): Entry? {
        val e = map[key] ?: return null
        if (clock() >= e.expiresAt) {
            map.remove(key)
            return null
        }
        return e
    }

    @Synchronized
    fun put(key: Key, message: DnsMessage, lifetimeSeconds: Long, source: Source) {
        if (lifetimeSeconds <= 0) return
        val now = clock()
        map[key] = Entry(message, now, now + lifetimeSeconds * 1000, source)
    }

    @Synchronized
    fun invalidate(name: String) {
        val n = DnsQuestion.normalize(name)
        map.keys.removeAll { it.name == n }
    }

    @Synchronized
    fun clear() = map.clear()

    @get:Synchronized
    val size: Int get() = map.size

    fun serve(entry: Entry, query: DnsMessage): ByteArray {
        val elapsed = (clock() - entry.storedAt) / 1000
        return DnsMessage.prepareForClient(DnsMessage.withTtlsReducedBy(entry.message, elapsed), query)
    }
}
