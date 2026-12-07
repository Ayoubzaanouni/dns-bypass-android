package app.dnsbypass.dns

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Domains confirmed to be censored by the network resolver, persisted across restarts.
 *
 * Known-blocked domains go straight to DoH. Each is rechecked against the network
 * resolver at most once per [recheckIntervalMs] (when it is queried, plus once at
 * startup) and dropped when the network resolver answers it honestly again.
 */
class BlockedDomainRegistry(
    private val file: File?,
    private val recheckIntervalMs: Long = 60_000,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    data class BlockedDomain(val name: String, val reason: String, val firstDetected: Long, val lastConfirmed: Long)

    private val domains = ConcurrentHashMap<String, BlockedDomain>()
    private val lastChecked = ConcurrentHashMap<String, Long>()
    private val blockPages: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val listeners = CopyOnWriteArrayList<() -> Unit>()

    fun addListener(listener: () -> Unit) {
        listeners += listener
    }

    private fun changed() {
        save()
        listeners.forEach { it() }
    }

    @Synchronized
    fun load() {
        val f = file ?: return
        if (!f.exists()) return
        try {
            val json = JSONObject(f.readText())
            val arr = json.optJSONArray("domains") ?: JSONArray()
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                val d = BlockedDomain(
                    name = o.getString("name"),
                    reason = o.optString("reason"),
                    firstDetected = o.optLong("firstDetected"),
                    lastConfirmed = o.optLong("lastConfirmed"),
                )
                domains[d.name] = d
            }
            val pages = json.optJSONArray("blockPages") ?: JSONArray()
            for (i in 0 until pages.length()) blockPages += pages.getString(i)
        } catch (e: Exception) {
            // A corrupt file only costs re-detection; never crash the VPN over it.
            domains.clear()
        }
    }

    @Synchronized
    fun save() {
        val f = file ?: return
        val json = JSONObject()
        json.put("version", 1)
        json.put("domains", JSONArray().apply {
            domains.values.forEach { d ->
                put(JSONObject().apply {
                    put("name", d.name)
                    put("reason", d.reason)
                    put("firstDetected", d.firstDetected)
                    put("lastConfirmed", d.lastConfirmed)
                })
            }
        })
        json.put("blockPages", JSONArray().apply { blockPages.forEach { put(it) } })
        val tmp = File(f.parentFile, f.name + ".tmp")
        tmp.writeText(json.toString())
        if (!tmp.renameTo(f)) {
            f.writeText(json.toString())
            tmp.delete()
        }
    }

    fun isBlocked(name: String): Boolean = domains.containsKey(DnsQuestion.normalize(name))

    fun markBlocked(name: String, reason: String) {
        val n = DnsQuestion.normalize(name)
        val now = clock()
        val previous = domains[n]
        domains[n] = previous?.copy(reason = reason, lastConfirmed = now) ?: BlockedDomain(n, reason, now, now)
        lastChecked[n] = now
        if (previous == null) changed()
    }

    fun confirm(name: String) {
        val n = DnsQuestion.normalize(name)
        val now = clock()
        domains.computeIfPresent(n) { _, d -> d.copy(lastConfirmed = now) }
        lastChecked[n] = now
    }

    fun markUnblocked(name: String) {
        val n = DnsQuestion.normalize(name)
        lastChecked.remove(n)
        if (domains.remove(n) != null) changed()
    }

    fun markChecked(name: String) {
        lastChecked[DnsQuestion.normalize(name)] = clock()
    }

    /** Claims the right to recheck [name]. Returns true at most once per interval per domain. */
    fun claimRecheck(name: String): Boolean {
        val n = DnsQuestion.normalize(name)
        if (!domains.containsKey(n)) return false
        val now = clock()
        var claimed = false
        lastChecked.compute(n) { _, last ->
            if (last == null || now - last >= recheckIntervalMs) {
                claimed = true
                now
            } else {
                last
            }
        }
        return claimed
    }

    fun all(): List<BlockedDomain> = domains.values.sortedByDescending { it.lastConfirmed }

    val size: Int get() = domains.size

    fun clear() {
        domains.clear()
        lastChecked.clear()
        blockPages.clear()
        changed()
    }

    fun learnedBlockPages(): Set<String> = blockPages.toSet()

    fun addBlockPage(address: String) {
        if (blockPages.add(address)) changed()
    }
}
