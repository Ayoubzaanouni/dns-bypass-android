package app.dnsbypass.net

import android.content.pm.PackageManager
import android.net.VpnService
import android.system.OsConstants
import app.dnsbypass.dns.IpLiteral

/**
 * Decides what enters the tunnel: only the virtual DNS server addresses.
 *
 * Apps keep connecting straight to the real servers over the physical network. Once
 * DNS returns the correct address, TCP, TLS (with the original SNI), HTTP/2, QUIC and
 * WebSockets run untouched in the kernel. Nothing is proxied or decrypted.
 */
object TrafficRouter {
    const val TUN_ADDRESS_V4 = "10.53.111.1"
    const val DNS_ADDRESS_V4 = "10.53.111.53"
    const val TUN_ADDRESS_V6 = "fd53:6e73:6279::1"
    const val DNS_ADDRESS_V6 = "fd53:6e73:6279::53"
    const val MTU = 1500

    /** Settings that require re-establishing the interface when changed. */
    data class TunnelConfig(val ipv4: Boolean, val ipv6: Boolean, val excludedApps: Set<String>)

    fun dnsAddresses(cfg: TunnelConfig): List<ByteArray> = buildList {
        if (cfg.ipv4) add(IpLiteral.parse(DNS_ADDRESS_V4)!!)
        if (cfg.ipv6) add(IpLiteral.parse(DNS_ADDRESS_V6)!!)
    }

    fun configure(builder: VpnService.Builder, cfg: TunnelConfig, ownPackage: String) {
        builder.setMtu(MTU)
        if (cfg.ipv4) {
            builder.addAddress(TUN_ADDRESS_V4, 32)
            builder.addRoute(DNS_ADDRESS_V4, 32)
            builder.addDnsServer(DNS_ADDRESS_V4)
        }
        if (cfg.ipv6) {
            builder.addAddress(TUN_ADDRESS_V6, 128)
            builder.addRoute(DNS_ADDRESS_V6, 128)
            builder.addDnsServer(DNS_ADDRESS_V6)
        }
        // Without this, Android blocks every address family the VPN configures no
        // route for. We want unrouted traffic to flow normally over the physical network.
        builder.allowFamily(OsConstants.AF_INET)
        builder.allowFamily(OsConstants.AF_INET6)
        // Our own DoH and network-DNS sockets must never re-enter the tunnel.
        builder.addDisallowedApplication(ownPackage)
        for (pkg in cfg.excludedApps) {
            try {
                builder.addDisallowedApplication(pkg)
            } catch (e: PackageManager.NameNotFoundException) {
                // uninstalled since it was excluded
            }
        }
        builder.setBlocking(false)
        // Inherit metered-ness from the underlying network instead of always "metered".
        builder.setMetered(false)
    }
}
