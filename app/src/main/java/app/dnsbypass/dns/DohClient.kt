package app.dnsbypass.dns

import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeout
import okhttp3.Call
import okhttp3.Callback
import okhttp3.ConnectionPool
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import java.io.IOException
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * A DNS-over-HTTPS endpoint (RFC 8484). [bootstrap] holds fixed IP addresses for the
 * endpoint's hostname so connecting to it never depends on the (censored) network DNS.
 */
data class DohProvider(
    val id: String,
    val displayName: String,
    val url: String,
    val bootstrap: List<InetAddress>,
) {
    val host: String get() = url.substringAfter("://").substringBefore('/').substringBefore(':').lowercase(Locale.ROOT)
}

object DohProviders {
    val CLOUDFLARE = DohProvider(
        id = "cloudflare",
        displayName = "Cloudflare (1.1.1.1)",
        url = "https://cloudflare-dns.com/dns-query",
        bootstrap = ips("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"),
    )
    val GOOGLE = DohProvider(
        id = "google",
        displayName = "Google (8.8.8.8)",
        url = "https://dns.google/dns-query",
        bootstrap = ips("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"),
    )

    fun custom(url: String, bootstrap: String): DohProvider = DohProvider(
        id = "custom",
        displayName = url.substringAfter("://").substringBefore('/'),
        url = url,
        bootstrap = bootstrap.split(',', ' ', ';').mapNotNull { IpLiteral.parse(it)?.let(InetAddress::getByAddress) },
    )

    private fun ips(vararg literals: String): List<InetAddress> =
        literals.map { InetAddress.getByAddress(IpLiteral.parse(it)!!) }
}

data class DohAnswer(val response: ByteArray, val provider: DohProvider)

interface DohResolver {
    /** Resolves [query] over DoH. The result carries [query]'s ID. Throws [IOException] if every provider fails. */
    suspend fun query(query: ByteArray): DohAnswer
}

/**
 * Resolves the DoH provider hostnames from the providers' fixed bootstrap addresses.
 * A custom provider without bootstrap addresses is resolved through [fallback]
 * (the built-in DoH providers), never through the network resolver.
 */
class BootstrapDns(
    private val providers: () -> List<DohProvider>,
    private val fallback: ((String) -> List<InetAddress>)? = null,
) : Dns {
    override fun lookup(hostname: String): List<InetAddress> {
        val host = hostname.lowercase(Locale.ROOT)
        IpLiteral.parse(host)?.let { return listOf(InetAddress.getByAddress(it)) }
        val fixed = providers().filter { it.host == host }.flatMap { it.bootstrap }
        if (fixed.isNotEmpty()) return orderV4First(fixed)
        val resolved = fallback?.invoke(host).orEmpty()
        if (resolved.isNotEmpty()) return orderV4First(resolved)
        throw UnknownHostException("no bootstrap address for $hostname")
    }

    // OkHttp 4 tries addresses in order; IPv4 first, IPv6 used when IPv4 is unreachable.
    private fun orderV4First(list: List<InetAddress>) = list.sortedBy { if (it.address.size == 4) 0 else 1 }
}

/**
 * RFC 8484 client with ordered failover across providers.
 *
 * TLS certificates are validated by OkHttp against the system trust store and the
 * provider hostname. A provider that failed recently is tried last for 30 seconds.
 */
class DohClient(
    private val http: OkHttpClient,
    private val providers: () -> List<DohProvider>,
    private val totalTimeoutMs: Long = 7_000,
    private val clock: () -> Long = System::currentTimeMillis,
) : DohResolver {
    private val failures = ConcurrentHashMap<String, Long>()

    @Volatile
    var lastProvider: DohProvider? = null
        private set

    override suspend fun query(query: ByteArray): DohAnswer {
        val list = providers()
        if (list.isEmpty()) throw IOException("no DNS-over-HTTPS provider enabled")
        val now = clock()
        val ordered = list.sortedBy { p -> if (now - (failures[p.id] ?: 0L) < FAILURE_PENALTY_MS) 1 else 0 }
        val originalId = u16(query, 0)
        // RFC 8484 §4.1: use ID 0 to maximise HTTP cache friendliness.
        val body = DnsMessage.withId(query, 0)
        var last: Exception? = null
        try {
            withTimeout(totalTimeoutMs) {
                for (p in ordered) {
                    try {
                        val resp = post(p, body)
                        failures.remove(p.id)
                        lastProvider = p
                        return@withTimeout DohAnswer(DnsMessage.withId(resp, originalId), p)
                    } catch (e: IOException) {
                        last = e
                        failures[p.id] = clock()
                    }
                }
                null
            }?.let { return it }
        } catch (e: kotlinx.coroutines.TimeoutCancellationException) {
            last = IOException("DNS-over-HTTPS timed out", e)
        }
        throw IOException("all DNS-over-HTTPS providers failed: ${last?.message}", last)
    }

    private suspend fun post(p: DohProvider, body: ByteArray): ByteArray {
        val request = Request.Builder()
            .url(p.url)
            .header("Accept", DNS_MESSAGE)
            .post(body.toRequestBody(DNS_MEDIA_TYPE))
            .build()
        http.newCall(request).await().use { resp ->
            if (!resp.isSuccessful) throw IOException("${p.displayName}: HTTP ${resp.code}")
            val type = resp.header("Content-Type").orEmpty()
            if (!type.startsWith(DNS_MESSAGE)) throw IOException("${p.displayName}: unexpected content type $type")
            val bytes = resp.body?.bytes() ?: throw IOException("${p.displayName}: empty body")
            try {
                val msg = DnsMessage.parse(bytes)
                if (!msg.isResponse) throw IOException("${p.displayName}: not a DNS response")
            } catch (e: DnsFormatException) {
                throw IOException("${p.displayName}: malformed DNS message", e)
            }
            return bytes
        }
    }

    /** Drops pooled connections; call when the underlying network changes. */
    fun onNetworkChanged() {
        http.connectionPool.evictAll()
        failures.clear()
    }

    companion object {
        const val DNS_MESSAGE = "application/dns-message"
        private val DNS_MEDIA_TYPE = DNS_MESSAGE.toMediaType()
        private const val FAILURE_PENALTY_MS = 30_000L

        fun createHttpClient(dns: Dns, socketFactory: SocketFactory? = null): OkHttpClient =
            OkHttpClient.Builder()
                .dns(dns)
                .apply { if (socketFactory != null) socketFactory(socketFactory) }
                .protocols(listOf(Protocol.HTTP_2, Protocol.HTTP_1_1))
                .connectTimeout(3, TimeUnit.SECONDS)
                .readTimeout(3, TimeUnit.SECONDS)
                .writeTimeout(3, TimeUnit.SECONDS)
                .callTimeout(4, TimeUnit.SECONDS)
                .connectionPool(ConnectionPool(4, 5, TimeUnit.MINUTES))
                .followRedirects(false)
                .build()
    }
}

internal suspend fun Call.await(): Response = suspendCancellableCoroutine { cont ->
    enqueue(object : Callback {
        override fun onResponse(call: Call, response: Response) {
            if (cont.isActive) cont.resume(response) else response.close()
        }

        override fun onFailure(call: Call, e: IOException) {
            if (cont.isActive) cont.resumeWithException(e)
        }
    })
    cont.invokeOnCancellation { cancel() }
}
