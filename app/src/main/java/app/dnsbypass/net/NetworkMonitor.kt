package app.dnsbypass.net

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import app.dnsbypass.dns.UpstreamTransport
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap

/**
 * Tracks the physical (non-VPN) network that traffic actually leaves through, and
 * its DNS servers. Emits a new [Upstream] on Wi-Fi <-> mobile transitions, DNS
 * server changes and connectivity loss.
 */
class NetworkMonitor(context: Context) {

    data class Upstream(
        val network: Network,
        val dnsServers: List<InetAddress>,
        val label: String,
        val validated: Boolean,
        val privateDnsActive: Boolean,
        val privateDnsServerName: String?,
    ) : UpstreamTransport {
        override val servers: List<InetAddress> get() = dnsServers
        override fun bind(socket: DatagramSocket) = network.bindSocket(socket)
        override fun bind(socket: Socket) = network.bindSocket(socket)
    }

    private class Info(@Volatile var caps: NetworkCapabilities?, @Volatile var link: LinkProperties?)

    private val cm = context.getSystemService(ConnectivityManager::class.java)
    private val known = ConcurrentHashMap<Network, Info>()
    private val _current = MutableStateFlow<Upstream?>(null)
    val current: StateFlow<Upstream?> = _current

    @Volatile
    private var registered = false

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            known.putIfAbsent(network, Info(null, null))
            reevaluate()
        }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            known.getOrPut(network) { Info(null, null) }.caps = caps
            reevaluate()
        }

        override fun onLinkPropertiesChanged(network: Network, link: LinkProperties) {
            known.getOrPut(network) { Info(null, null) }.link = link
            reevaluate()
        }

        override fun onLost(network: Network) {
            known.remove(network)
            reevaluate()
        }
    }

    @Synchronized
    fun start() {
        if (registered) return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        cm.registerNetworkCallback(request, callback)
        registered = true
        // Seed with the current default network so DNS works before the first callback arrives.
        cm.activeNetwork?.let { known.putIfAbsent(it, Info(null, null)) }
        reevaluate()
    }

    @Synchronized
    fun stop() {
        if (!registered) return
        runCatching { cm.unregisterNetworkCallback(callback) }
        registered = false
        known.clear()
        _current.value = null
    }

    private fun reevaluate() {
        // This app is excluded from its own VPN, so its "active network" is the
        // physical default network the system routes through.
        val active = cm.activeNetwork
        val candidates = known.entries.mapNotNull { (network, info) ->
            val caps = info.caps ?: cm.getNetworkCapabilities(network) ?: return@mapNotNull null
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@mapNotNull null
            Triple(network, caps, info)
        }
        val best = candidates.firstOrNull { it.first == active } ?: candidates.maxByOrNull { score(it.second) }
        _current.value = best?.let { (network, caps, info) ->
            val link = info.link ?: cm.getLinkProperties(network)
            Upstream(
                network = network,
                dnsServers = link?.dnsServers.orEmpty(),
                label = label(caps),
                validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                privateDnsActive = link?.isPrivateDnsActive ?: false,
                privateDnsServerName = link?.privateDnsServerName,
            )
        }
    }

    private fun score(caps: NetworkCapabilities): Int {
        var s = 0
        if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) s += 4
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) s += 2
        if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)) s += 1
        return s
    }

    private fun label(caps: NetworkCapabilities): String = when {
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Mobile data"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH) -> "Bluetooth"
        else -> "Network"
    }
}
