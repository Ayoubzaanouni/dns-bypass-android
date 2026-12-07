package app.dnsbypass.net

import android.net.Network
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.SocketFactory

/** Creates sockets bound to the current physical network (used for DoH connections). */
class NetworkBoundSocketFactory(private val network: () -> Network?) : SocketFactory() {
    private fun bound(): Socket = Socket().also { s -> network()?.let { runCatching { it.bindSocket(s) } } }

    override fun createSocket(): Socket = bound()

    override fun createSocket(host: String, port: Int): Socket =
        bound().apply { connect(InetSocketAddress(host, port)) }

    override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
        bound().apply {
            bind(InetSocketAddress(localHost, localPort))
            connect(InetSocketAddress(host, port))
        }

    override fun createSocket(host: InetAddress, port: Int): Socket =
        bound().apply { connect(InetSocketAddress(host, port)) }

    override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket =
        bound().apply {
            bind(InetSocketAddress(localAddress, localPort))
            connect(InetSocketAddress(address, port))
        }
}
