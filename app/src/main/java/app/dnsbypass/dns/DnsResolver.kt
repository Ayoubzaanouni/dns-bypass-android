package app.dnsbypass.dns

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.io.IOException
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap

data class ResolverSettings(
    val bypassEnabled: Boolean = true,
    /** Upper bound for caching honest network-resolver answers (default 10 min). */
    val normalCacheMaxSeconds: Long = 600,
    /** Upper bound for caching DoH answers; record TTLs are respected below it. */
    val alternativeCacheMaxSeconds: Long = 600,
    /** Also compare clean answers with DoH in the background to learn ISP block-page IPs. */
    val verifyAllLookups: Boolean = false,
)

enum class ResolutionPath {
    CACHE,
    /** Network resolver answer served as-is. */
    SYSTEM,
    /** Bypass disabled, or a local/reverse name: forwarded to the network resolver only. */
    PASSTHROUGH,
    /** Domain already known to be blocked: answered by DoH. */
    BYPASS_KNOWN,
    /** Tampering detected and confirmed by DoH on this query. */
    BYPASS_DETECTED,
    /** Network resolver unreachable; DoH answered instead. Not counted as censorship. */
    FALLBACK_DOH,
    /** Suspicious answer that DoH confirmed (e.g. a real NXDOMAIN). */
    GENUINE,
    FAILED,
}

data class Resolution(
    val timestamp: Long,
    val hostname: String,
    val type: Int,
    val path: ResolutionPath,
    val originalResponse: String?,
    val alternativeResponse: String?,
    val provider: String?,
    val durationMs: Long,
) {
    val bypassed: Boolean
        get() = path == ResolutionPath.BYPASS_KNOWN || path == ResolutionPath.BYPASS_DETECTED ||
            path == ResolutionPath.FALLBACK_DOH
}

interface ResolverListener {
    fun onResolved(resolution: Resolution) {}
    fun onBlockedDomainDetected(name: String, reason: String) {}
    fun onBlockedDomainCleared(name: String) {}
    fun onError(message: String) {}
}

/**
 * The decision engine. For each query:
 *
 * 1. Serve from cache when possible.
 * 2. Known-blocked domain -> DoH directly (and maybe a background recheck).
 * 3. Otherwise ask the network resolver and classify the answer.
 *    - clean -> serve it;
 *    - suspicious -> ask DoH; serve DoH only if it *proves* tampering;
 *    - unreachable -> serve DoH, flagging the domain only if the network resolver
 *      is otherwise healthy (domain-specific drops are a censorship technique).
 *
 * Concurrent identical queries share one upstream resolution.
 */
class DnsResolver(
    private val upstream: UpstreamDns,
    private val doh: DohResolver,
    private val cache: DnsCache,
    private val registry: BlockedDomainRegistry,
    private val detector: PoisonDetector,
    private val settings: () -> ResolverSettings,
    private val listener: ResolverListener,
    private val scope: CoroutineScope,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    private val inFlight = ConcurrentHashMap<DnsCache.Key, Deferred<ByteArray>>()
    private val random = SecureRandom()

    /** Returns the response for [query] (with the query's ID), or null if it must be dropped. */
    suspend fun resolve(query: ByteArray): ByteArray? {
        val msg = try {
            DnsMessage.parse(query)
        } catch (e: DnsFormatException) {
            return DnsMessage.formatErrorFor(query, query.size)
        }
        if (msg.isResponse) return null
        if (msg.opcode != 0) return DnsMessage.errorResponse(msg, DnsRcode.NOTIMP)
        val q = msg.question
        if (q == null || msg.questions.size != 1) return DnsMessage.errorResponse(msg, DnsRcode.FORMERR)

        val key = DnsCache.Key.of(q)
        cache.get(key)?.let { entry ->
            report(q, ResolutionPath.CACHE, entry.message.summary(), null, null, clock())
            return cache.serve(entry, msg)
        }

        var created: Deferred<ByteArray>? = null
        val shared = inFlight.computeIfAbsent(key) {
            scope.async(start = CoroutineStart.LAZY) { resolveUncached(msg, q, key) }.also { created = it }
        }
        if (shared === created) {
            shared.invokeOnCompletion { inFlight.remove(key, shared) }
            shared.start()
        }
        val response = try {
            shared.await()
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            DnsMessage.errorResponse(msg, DnsRcode.SERVFAIL)
        }
        return DnsMessage.prepareForClient(response, msg)
    }

    private suspend fun resolveUncached(msg: DnsMessage, q: DnsQuestion, key: DnsCache.Key): ByteArray {
        val start = clock()
        val s = settings()
        val name = q.normalizedName

        if (!s.bypassEnabled || LocalNames.isLocal(name)) {
            return try {
                val bytes = upstream.query(msg.raw)
                val parsed = runCatching { DnsMessage.parse(bytes) }.getOrNull()
                if (parsed != null) cache.put(key, parsed, lifetime(parsed, s.normalCacheMaxSeconds), DnsCache.Source.SYSTEM)
                report(q, ResolutionPath.PASSTHROUGH, parsed?.summary(), null, null, start)
                bytes
            } catch (e: IOException) {
                report(q, ResolutionPath.FAILED, e.message, null, null, start)
                DnsMessage.errorResponse(msg, DnsRcode.SERVFAIL)
            }
        }

        // 1. Known-blocked domain: answer from DoH right away.
        if (q.qclass == DnsMessage.CLASS_IN && registry.isBlocked(name)) {
            if (registry.claimRecheck(name)) scope.launch { recheck(name) }
            try {
                val alt = doh.query(msg.raw)
                val altMsg = DnsMessage.parse(alt.response)
                cache.put(key, altMsg, lifetime(altMsg, s.alternativeCacheMaxSeconds), DnsCache.Source.ALTERNATIVE)
                report(q, ResolutionPath.BYPASS_KNOWN, null, altMsg.summary(), alt.provider.displayName, start)
                return alt.response
            } catch (e: Exception) {
                listener.onError("DoH unavailable for blocked domain $name: ${e.message}")
                // fall through to the network resolver; something is better than nothing
            }
        }

        // 2. Ask the network resolver.
        var ispError: Throwable? = null
        val ispBytes: ByteArray? = try {
            upstream.query(msg.raw)
        } catch (e: IOException) {
            ispError = e
            null
        }
        val ispMsg: DnsMessage? = ispBytes?.let {
            try {
                DnsMessage.parse(it)
            } catch (e: DnsFormatException) {
                ispError = e
                null
            }
        }
        val verdict = detector.classify(q, ispMsg, ispError)

        when (verdict.classification) {
            Classification.CLEAN -> {
                ispMsg!!
                cache.put(key, ispMsg, lifetime(ispMsg, s.normalCacheMaxSeconds), DnsCache.Source.SYSTEM)
                if (s.verifyAllLookups && (q.type == DnsType.A || q.type == DnsType.AAAA)) {
                    scope.launch { verifyInBackground(msg, q, key, ispMsg) }
                }
                report(q, ResolutionPath.SYSTEM, ispMsg.summary(), null, null, start)
                return ispBytes!!
            }

            Classification.SUSPICIOUS -> {
                val alt = try {
                    doh.query(msg.raw)
                } catch (e: IOException) {
                    listener.onError("Alternative resolvers unavailable: ${e.message}")
                    report(q, ResolutionPath.FAILED, ispMsg?.summary() ?: verdict.reason, e.message, null, start)
                    // Never fabricate: return what the network said, uncached.
                    return if (ispMsg != null) ispBytes!! else DnsMessage.errorResponse(msg, DnsRcode.SERVFAIL)
                }
                val altMsg = DnsMessage.parse(alt.response)
                val blocked = if (ispMsg != null) {
                    detector.confirmsBlocking(q, ispMsg, altMsg)
                } else {
                    altMsg.rcode == DnsRcode.NOERROR && altMsg.answers.isNotEmpty()
                }
                if (blocked) {
                    registry.markBlocked(name, verdict.reason)
                    listener.onBlockedDomainDetected(name, verdict.reason)
                    cache.put(key, altMsg, lifetime(altMsg, s.alternativeCacheMaxSeconds), DnsCache.Source.ALTERNATIVE)
                    report(q, ResolutionPath.BYPASS_DETECTED, ispMsg?.summary() ?: verdict.reason, altMsg.summary(), alt.provider.displayName, start)
                    return alt.response
                }
                // Both resolvers agree (e.g. the name really does not exist): the network answer is honest.
                return if (ispMsg != null) {
                    cache.put(key, ispMsg, lifetime(ispMsg, NEGATIVE_CACHE_MAX_SECONDS), DnsCache.Source.SYSTEM)
                    report(q, ResolutionPath.GENUINE, ispMsg.summary(), altMsg.summary(), alt.provider.displayName, start)
                    ispBytes!!
                } else {
                    cache.put(key, altMsg, lifetime(altMsg, NEGATIVE_CACHE_MAX_SECONDS), DnsCache.Source.ALTERNATIVE)
                    report(q, ResolutionPath.FALLBACK_DOH, verdict.reason, altMsg.summary(), alt.provider.displayName, start)
                    alt.response
                }
            }

            Classification.NETWORK_FAILURE -> {
                val alt = try {
                    doh.query(msg.raw)
                } catch (e: IOException) {
                    listener.onError("No resolver reachable (network: ${verdict.reason}; DoH: ${e.message})")
                    report(q, ResolutionPath.FAILED, verdict.reason, e.message, null, start)
                    return DnsMessage.errorResponse(msg, DnsRcode.SERVFAIL)
                }
                val altMsg = DnsMessage.parse(alt.response)
                // The network resolver answers other names but silently drops this one: a
                // known censorship technique. A generally broken resolver is just a fallback.
                val domainSpecific = upstream.recentlyHealthy(HEALTH_WINDOW_MS) &&
                    altMsg.rcode == DnsRcode.NOERROR && altMsg.answers.isNotEmpty()
                cache.put(key, altMsg, minOf(60L, lifetime(altMsg, s.alternativeCacheMaxSeconds)), DnsCache.Source.ALTERNATIVE)
                if (domainSpecific) {
                    val reason = "network DNS drops this name"
                    registry.markBlocked(name, reason)
                    listener.onBlockedDomainDetected(name, reason)
                    report(q, ResolutionPath.BYPASS_DETECTED, verdict.reason, altMsg.summary(), alt.provider.displayName, start)
                } else {
                    report(q, ResolutionPath.FALLBACK_DOH, verdict.reason, altMsg.summary(), alt.provider.displayName, start)
                }
                return alt.response
            }
        }
    }

    /** Re-asks the network resolver whether [name] is still censored. */
    suspend fun recheck(name: String) {
        val q = DnsQuestion(name, DnsType.A)
        val probe = DnsMessage.buildQuery(name, DnsType.A, random.nextInt(0x10000))
        val ispMsg = try {
            DnsMessage.parse(upstream.query(probe))
        } catch (e: IOException) {
            // Cannot tell right now (offline, or the name is dropped): keep it blocked.
            registry.markChecked(name)
            return
        } catch (e: DnsFormatException) {
            null
        }
        val verdict = detector.classify(q, ispMsg, null)
        if (verdict.classification == Classification.CLEAN) {
            unblock(name)
            return
        }
        val altMsg = try {
            DnsMessage.parse(doh.query(probe).response)
        } catch (e: Exception) {
            registry.markChecked(name)
            return
        }
        if (ispMsg == null || detector.confirmsBlocking(q, ispMsg, altMsg)) {
            registry.confirm(name)
        } else {
            unblock(name)
        }
    }

    private fun unblock(name: String) {
        registry.markUnblocked(name)
        cache.invalidate(name)
        listener.onBlockedDomainCleared(name)
    }

    /** Rechecks every known-blocked domain, spaced out, e.g. at startup or after a network change. */
    fun recheckAll(): Job = scope.launch {
        for (d in registry.all()) {
            if (registry.claimRecheck(d.name)) recheck(d.name)
            delay(250)
        }
    }

    private suspend fun verifyInBackground(msg: DnsMessage, q: DnsQuestion, key: DnsCache.Key, ispMsg: DnsMessage) {
        val alt = try {
            doh.query(msg.raw)
        } catch (e: IOException) {
            return
        }
        val altMsg = runCatching { DnsMessage.parse(alt.response) }.getOrNull() ?: return
        val ispAddrs = ispMsg.answerAddresses(q.type)
        val dohAddrs = altMsg.answerAddresses(q.type)
        if (detector.recordMismatch(q.normalizedName, ispAddrs, dohAddrs)) {
            val reason = "block page ${ispAddrs.first().hostAddress}"
            registry.markBlocked(q.normalizedName, reason)
            listener.onBlockedDomainDetected(q.normalizedName, reason)
            cache.put(key, altMsg, lifetime(altMsg, settings().alternativeCacheMaxSeconds), DnsCache.Source.ALTERNATIVE)
        }
    }

    private fun lifetime(m: DnsMessage, maxSeconds: Long): Long =
        (m.cacheTtlSeconds() ?: DEFAULT_TTL_SECONDS).coerceIn(MIN_CACHE_SECONDS, maxOf(MIN_CACHE_SECONDS, maxSeconds))

    private fun report(q: DnsQuestion, path: ResolutionPath, original: String?, alternative: String?, provider: String?, start: Long) {
        val now = clock()
        listener.onResolved(Resolution(now, q.normalizedName, q.type, path, original, alternative, provider, now - start))
    }

    companion object {
        const val MIN_CACHE_SECONDS = 10L
        const val DEFAULT_TTL_SECONDS = 60L
        const val NEGATIVE_CACHE_MAX_SECONDS = 300L
        const val HEALTH_WINDOW_MS = 60_000L
    }
}
