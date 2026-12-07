package app.dnsbypass.dns

import kotlinx.coroutines.delay
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger

/** Scriptable network resolver ("the ISP"). */
class FakeUpstream(var handler: suspend (ByteArray) -> ByteArray) : UpstreamDns {
    val calls = AtomicInteger()
    var healthy = true
    var latencyMs = 0L

    override suspend fun query(query: ByteArray): ByteArray {
        calls.incrementAndGet()
        if (latencyMs > 0) delay(latencyMs)
        return handler(query)
    }

    override fun recentlyHealthy(windowMs: Long) = healthy
}

class FakeDoh(var handler: suspend (ByteArray) -> ByteArray) : DohResolver {
    val calls = AtomicInteger()
    private val provider = DohProvider("fake", "FakeDoH", "https://doh.test/dns-query", emptyList())

    override suspend fun query(query: ByteArray): DohAnswer {
        calls.incrementAndGet()
        return DohAnswer(handler(query), provider)
    }
}

object Answers {
    fun addresses(vararg addrs: String, ttl: Long = 300): suspend (ByteArray) -> ByteArray =
        { q -> TestDns.response(q, addresses = addrs.toList(), ttl = ttl) }

    fun rcode(rcode: Int): suspend (ByteArray) -> ByteArray = { q -> TestDns.response(q, rcode = rcode, soaMinimum = 60) }

    val timeout: suspend (ByteArray) -> ByteArray = { throw IOException("timed out") }
}

class RecordingListener : ResolverListener {
    val resolutions = mutableListOf<Resolution>()
    val detected = mutableListOf<String>()
    val cleared = mutableListOf<String>()
    val errors = mutableListOf<String>()

    override fun onResolved(resolution: Resolution) {
        synchronized(this) { resolutions += resolution }
    }

    override fun onBlockedDomainDetected(name: String, reason: String) {
        synchronized(this) { detected += name }
    }

    override fun onBlockedDomainCleared(name: String) {
        synchronized(this) { cleared += name }
    }

    override fun onError(message: String) {
        synchronized(this) { errors += message }
    }

    val lastPath get() = synchronized(this) { resolutions.last().path }
}
