package app.dnsbypass.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import app.dnsbypass.DnsBypassApp
import app.dnsbypass.R
import app.dnsbypass.dns.BootstrapDns
import app.dnsbypass.dns.Cidr
import app.dnsbypass.dns.DnsCache
import app.dnsbypass.dns.DnsMessage
import app.dnsbypass.dns.DnsResolver
import app.dnsbypass.dns.DnsType
import app.dnsbypass.dns.DohClient
import app.dnsbypass.dns.DohProviders
import app.dnsbypass.dns.PoisonDetector
import app.dnsbypass.dns.SystemDnsClient
import app.dnsbypass.net.NetworkBoundSocketFactory
import app.dnsbypass.net.NetworkMonitor
import app.dnsbypass.net.TrafficRouter
import app.dnsbypass.settings.AppSettings
import app.dnsbypass.settings.LogLevel
import app.dnsbypass.state.ServiceState
import app.dnsbypass.state.StatsCollector
import app.dnsbypass.state.VpnStatus
import app.dnsbypass.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.net.InetAddress

/**
 * The local VPN. Owns the TUN interface and wires the components together:
 *
 * TUN -> [PacketProcessor] -> [DnsInterceptor] -> [DnsResolver] -> network DNS / DoH
 *
 * Supports Android's always-on VPN, restarts after process death (START_STICKY),
 * follows network changes and rebuilds the interface when routing settings change.
 */
class BypassVpnService : VpnService() {

    private inner class Session(
        val pfd: ParcelFileDescriptor,
        val processor: PacketProcessor,
        val thread: Thread,
        val job: Job,
        val doh: DohClient,
        val cache: DnsCache,
        val resolver: DnsResolver,
        val tunnel: TrafficRouter.TunnelConfig,
    )

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val lifecycle = Mutex()
    private lateinit var app: DnsBypassApp
    private lateinit var monitor: NetworkMonitor
    private var session: Session? = null
    private var watchers: Job? = null

    @Volatile
    private var settings = AppSettings()

    override fun onCreate() {
        super.onCreate()
        app = application as DnsBypassApp
        monitor = NetworkMonitor(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            scope.launch { stopVpn(null) }
            return START_NOT_STICKY
        }
        // ACTION_START, the always-on "android.net.VpnService" action, or a sticky restart (null intent).
        startInForeground()
        scope.launch { startVpn() }
        return START_STICKY
    }

    override fun onRevoke() {
        // Another VPN took over, or the user revoked consent.
        scope.launch { stopVpn("VPN permission was revoked or another VPN started") }
    }

    override fun onDestroy() {
        watchers?.cancel()
        session?.let { closeSession(it) }
        session = null
        monitor.stop()
        app.registry.save()
        if (ServiceState.status.value != VpnStatus.ERROR) ServiceState.status.value = VpnStatus.STOPPED
        scope.cancel()
        super.onDestroy()
    }

    private suspend fun startVpn() = lifecycle.withLock {
        if (session != null) return@withLock
        ServiceState.resetSession()
        ServiceState.status.value = VpnStatus.STARTING
        if (prepare(this) != null) {
            fail("VPN permission not granted. Open DNS Bypass and press Start.")
            return@withLock
        }
        settings = app.settings.settings.first()
        monitor.start()
        try {
            session = openSession(settings)
        } catch (e: Exception) {
            Log.e(TAG, "failed to establish VPN", e)
            fail("Could not start the VPN: ${e.message}")
            return@withLock
        }
        ServiceState.status.value = VpnStatus.RUNNING
        ServiceState.provider.value = settings.dohProviders().firstOrNull()?.displayName ?: "None"
        startWatchers()
    }

    private fun openSession(s: AppSettings): Session {
        val cfg = s.tunnelConfig
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setConfigureIntent(mainActivityIntent())
        TrafficRouter.configure(builder, cfg, packageName)
        monitor.current.value?.let { builder.setUnderlyingNetworks(arrayOf(it.network)) }
        val pfd = builder.establish() ?: throw IllegalStateException("VPN permission revoked")

        val job = SupervisorJob(scope.coroutineContext[Job])
        val sessionScope = CoroutineScope(Dispatchers.Default + job)
        val providers = { settings.dohProviders() }
        val socketFactory = NetworkBoundSocketFactory { monitor.current.value?.network }
        // Built-in providers resolve a custom provider's hostname when it has no bootstrap IPs.
        val builtins = listOf(DohProviders.CLOUDFLARE, DohProviders.GOOGLE)
        val builtinDoh by lazy {
            DohClient(DohClient.createHttpClient(BootstrapDns({ builtins }), socketFactory), { builtins })
        }
        val dns = BootstrapDns(providers) { host -> resolveViaDoh(builtinDoh, host) }
        val doh = DohClient(DohClient.createHttpClient(dns, socketFactory), providers)
        val upstream = SystemDnsClient({ monitor.current.value })
        val cache = DnsCache()
        val detector = PoisonDetector(
            userBlockPages = { Cidr.parseList(settings.blockPageAddresses) },
            initialLearnedBlockPages = app.registry.learnedBlockPages(),
            onBlockPageLearned = app.registry::addBlockPage,
        )
        val resolver = DnsResolver(
            upstream = upstream,
            doh = doh,
            cache = cache,
            registry = app.registry,
            detector = detector,
            settings = { settings.resolverSettings() },
            listener = StatsCollector { settings.logLevel },
            scope = sessionScope,
        )

        lateinit var processor: PacketProcessor
        val interceptor = DnsInterceptor(TrafficRouter.dnsAddresses(cfg), resolver::resolve, { processor.write(it) }, sessionScope)
        processor = PacketProcessor(pfd.fileDescriptor) { interceptor.onPacket(it) }
        val thread = Thread({
            try {
                processor.run()
            } catch (e: Exception) {
                Log.e(TAG, "tunnel reader stopped", e)
                scope.launch { onTunnelDied(pfd, e) }
            }
        }, "dns-tun-reader").apply {
            isDaemon = true
            start()
        }
        resolver.recheckAll()
        return Session(pfd, processor, thread, job, doh, cache, resolver, cfg)
    }

    private fun resolveViaDoh(doh: DohClient, host: String): List<InetAddress> = runBlocking {
        listOf(DnsType.A, DnsType.AAAA).flatMap { type ->
            runCatching {
                DnsMessage.parse(doh.query(DnsMessage.buildQuery(host, type, 0)).response).answerAddresses(type)
            }.getOrDefault(emptyList())
        }
    }

    private fun startWatchers() {
        watchers?.cancel()
        watchers = scope.launch {
            launch {
                var lastNetwork: android.net.Network? = null
                monitor.current.collect { up ->
                    setUnderlyingNetworks(up?.let { arrayOf(it.network) })
                    ServiceState.network.value = up?.let { u ->
                        "${u.label}${if (u.validated) "" else " (no internet)"} · DNS ${u.dnsServers.firstOrNull()?.hostAddress ?: "none"}"
                    } ?: "No connection"
                    ServiceState.privateDnsWarning.value = up?.privateDnsServerName?.let {
                        "Private DNS is set to \"$it\". Android sends DNS straight to that server, so this app " +
                            "cannot see lookups (that server usually avoids ISP blocking anyway). Set Private DNS " +
                            "to Off or Automatic to let DNS Bypass handle them."
                    }
                    val s = session
                    if (s != null && up?.network != lastNetwork) {
                        // New network = new ISP resolver: drop cached answers and stale connections.
                        s.doh.onNetworkChanged()
                        s.cache.clear()
                        if (up != null) s.resolver.recheckAll()
                    }
                    lastNetwork = up?.network
                }
            }
            launch {
                app.settings.settings.collect { new ->
                    val old = settings
                    settings = new
                    ServiceState.provider.value = new.dohProviders().firstOrNull()?.displayName ?: "None"
                    if (new.logLevel == LogLevel.OFF) ServiceState.logs.value = emptyList()
                    val s = session ?: return@collect
                    if (old.dohProviders() != new.dohProviders()) s.doh.onNetworkChanged()
                    if (old.bypassEnabled != new.bypassEnabled || old.cacheMinutes != new.cacheMinutes) s.cache.clear()
                    if (new.tunnelConfig != s.tunnel) rebuild()
                }
            }
        }
    }

    /** Re-establishes the interface (IPv4/IPv6 or excluded apps changed). */
    private suspend fun rebuild() = lifecycle.withLock {
        val old = session ?: return@withLock
        try {
            // establish() on a new Builder replaces the interface without dropping the VPN.
            session = openSession(settings)
            closeSession(old)
        } catch (e: Exception) {
            Log.e(TAG, "rebuild failed", e)
            ServiceState.statusMessage.value = "Could not apply settings: ${e.message}"
        }
    }

    private suspend fun onTunnelDied(pfd: ParcelFileDescriptor, e: Exception) {
        if (session?.pfd === pfd) stopVpn("Tunnel stopped unexpectedly: ${e.message}")
    }

    private suspend fun stopVpn(error: String?) = lifecycle.withLock {
        watchers?.cancel()
        watchers = null
        session?.let { closeSession(it) }
        session = null
        monitor.stop()
        app.registry.save()
        ServiceState.network.value = null
        ServiceState.privateDnsWarning.value = null
        if (error != null) {
            ServiceState.status.value = VpnStatus.ERROR
            ServiceState.statusMessage.value = error
        } else {
            ServiceState.status.value = VpnStatus.STOPPED
        }
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun closeSession(s: Session) {
        s.processor.stop()
        s.thread.join(1000)
        s.job.cancel()
        runCatching { s.pfd.close() }
        s.processor.release()
    }

    private suspend fun fail(message: String) {
        ServiceState.status.value = VpnStatus.ERROR
        ServiceState.statusMessage.value = message
        monitor.stop()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun startInForeground() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, getString(R.string.notification_channel), NotificationManager.IMPORTANCE_LOW).apply {
                setShowBadge(false)
            },
        )
        val stop = PendingIntent.getService(
            this, 1,
            Intent(this, BypassVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val notification: Notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(getString(R.string.notification_text))
            .setContentIntent(mainActivityIntent())
            .addAction(0, getString(R.string.action_stop), stop)
            .setOngoing(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, type)
    }

    private fun mainActivityIntent(): PendingIntent = PendingIntent.getActivity(
        this, 0,
        Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    companion object {
        const val ACTION_START = "app.dnsbypass.action.START"
        const val ACTION_STOP = "app.dnsbypass.action.STOP"
        private const val TAG = "BypassVpnService"
        private const val CHANNEL_ID = "vpn_status"
        private const val NOTIFICATION_ID = 1
    }
}
