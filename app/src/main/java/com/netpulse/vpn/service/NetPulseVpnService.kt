package com.netpulse.vpn.service

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.TrafficStats
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.netpulse.vpn.MainActivity
import com.netpulse.vpn.NetPulseApp
import com.netpulse.vpn.R
import com.netpulse.vpn.core.config.XrayConfigBuilder
import com.netpulse.vpn.core.model.AppSettings
import com.netpulse.vpn.core.model.ConnectionState
import com.netpulse.vpn.core.model.SplitTunnelMode
import com.netpulse.vpn.core.model.UsageSnapshot
import com.netpulse.vpn.core.model.VpnProfile
import com.netpulse.vpn.core.network.NetworkDiagnostics
import com.netpulse.vpn.core.network.OutboundDomainResolver
import com.netpulse.vpn.core.storage.AppStorage
import com.netpulse.vpn.core.storage.TunnelRuntimeBus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray

class NetPulseVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.netpulse.vpn.action.START"
        const val ACTION_STOP = "com.netpulse.vpn.action.STOP"
        private const val NOTIF_ID_TUNNEL = 1001
        private const val NOTIF_ID_ALERT = 1002

        fun startTunnel(context: Context) {
            val intent = Intent(context, NetPulseVpnService::class.java).apply {
                action = ACTION_START
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stopTunnel(context: Context) {
            val intent = Intent(context, NetPulseVpnService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val tunnelMutex = Mutex()
    private lateinit var storage: AppStorage
    private var tunPfd: ParcelFileDescriptor? = null
    private var coreController: CoreController? = null
    private var telemetryJob: Job? = null
    private var failoverJob: Job? = null
    private var activeProfile: VpnProfile? = null

    private val autoSwitchListener = NetworkAutoSwitchManager.ActiveTunnelSwitchListener { transport, _, autoSelectedProfile ->
        if (autoSelectedProfile != null) {
            serviceScope.launch {
                tunnelMutex.withLock {
                    val current = activeProfile
                    if (current != null && current.id != autoSelectedProfile.id) {
                        TunnelRuntimeBus.updateState(ConnectionState.RECONNECTING, autoSelectedProfile.name)
                        TunnelRuntimeBus.appendLog(
                            "[INFO] ${transport.label} active — auto-switching tunnel to '${autoSelectedProfile.name}'..."
                        )
                        postAlertNotification(
                            "Auto-Switched (${transport.label})",
                            "Connected V2Ray link switched to ${autoSelectedProfile.name}"
                        )
                        startSelectedProfileLocked(autoSelectedProfile)
                    }
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        storage = AppStorage(applicationContext)
        NetPulseApp.ensureCoreInitialized(applicationContext)
        NetworkAutoSwitchManager.startWatching(applicationContext)
        NetworkAutoSwitchManager.registerTunnelListener(autoSwitchListener)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            TunnelRuntimeBus.appendLog("[INFO] Disconnecting VPN tunnel...")
            serviceScope.launch {
                tunnelMutex.withLock {
                    teardownTunnelLocked()
                    stopSelf()
                }
            }
            return START_NOT_STICKY
        }

        promoteToForeground("Connecting...", UsageSnapshot())
        serviceScope.launch {
            tunnelMutex.withLock {
                startSelectedProfileLocked()
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        TunnelRuntimeBus.appendLog("[WARN] Android VPN permission revoked by system.")
        activeProfile = null
        teardownCoreAndInterfaceSync()
        TunnelRuntimeBus.updateState(ConnectionState.DISCONNECTED)
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        NetworkAutoSwitchManager.unregisterTunnelListener(autoSwitchListener)
        activeProfile = null
        teardownCoreAndInterfaceSync()
        storage.flushUsageDb()
        if (TunnelRuntimeBus.connectionState.value != ConnectionState.ERROR) {
            TunnelRuntimeBus.updateState(ConnectionState.DISCONNECTED)
        }
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startSelectedProfileLocked(overrideProfile: VpnProfile? = null) {
        val state = storage.loadState()
        val settings = state.settings
        val profile = overrideProfile
            ?: state.profiles.firstOrNull { it.id == settings.selectedProfileId }
            ?: state.profiles.firstOrNull()

        if (profile == null) {
            val msg = "No VPN profile selected. Paste or add a server link first."
            TunnelRuntimeBus.appendLog("[ERROR] $msg")
            TunnelRuntimeBus.reportError(msg)
            TunnelRuntimeBus.updateState(ConnectionState.ERROR)
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        if (prepare(this) != null) {
            val msg = "Android VPN permission has not been granted yet. Open NetPulse VPN and tap Connect."
            TunnelRuntimeBus.appendLog("[ERROR] $msg")
            TunnelRuntimeBus.reportError(msg)
            TunnelRuntimeBus.updateState(ConnectionState.ERROR, profile.name)
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        teardownCoreAndInterfaceSync()
        activeProfile = profile
        TunnelRuntimeBus.clearError()
        TunnelRuntimeBus.updateState(ConnectionState.CONNECTING, profile.name)
        TunnelRuntimeBus.appendLog("[INFO] Starting tunnel '${profile.name}' (${profile.transportSummary})...")

        try {
            NetPulseApp.ensureCoreInitialized(applicationContext)

            // Pre-resolve server domain on physical carrier/Wi-Fi network BEFORE establishing TUN
            // (works with Phone Private DNS both ON and OFF, and avoids Android's missing /etc/resolv.conf in Go)
            val globalBug = if (settings.enableGlobalBugHost) settings.globalBugHostSni else null
            val preConnect = OutboundDomainResolver.prepareForProfile(
                context = applicationContext,
                profile = profile,
                globalBugHost = globalBug
            )
            val dialTarget = preConnect.resolvedIps.firstOrNull() ?: profile.effectiveServerAddress(globalBug)
            TunnelRuntimeBus.appendLog(
                "[INFO] Endpoint: $dialTarget:${profile.serverPort} | SNI=${profile.effectiveSni(globalBug).ifBlank { "—" }} | Host=${profile.effectiveHostHeader(globalBug).ifBlank { "—" }}"
            )

            val configJson = XrayConfigBuilder.build(
                profile = profile,
                settings = settings,
                includeTunInbound = true,
                vpnMtu = 1500,
                preResolvedIps = preConnect.resolvedIps,
                pinnedCertSha256 = preConnect.pinnedCertSha256
            )

            val establishedPfd = establishVpnTun(profile, settings)
                ?: error("Android VpnService.Builder.establish() returned null. Check if another VPN app is locked as Always-On VPN.")
            tunPfd = establishedPfd

            val controller = Libv2ray.newCoreController(object : CoreCallbackHandler {
                override fun startup(): Long = 0L
                override fun shutdown(): Long = 0L
                override fun onEmitStatus(code: Long, msg: String?): Long {
                    if (!msg.isNullOrBlank()) {
                        TunnelRuntimeBus.appendLog("[CORE] $msg")
                    }
                    return 0L
                }
            })

            controller.startLoop(configJson, establishedPfd.fd)
            if (!controller.isRunning) {
                error("Xray core did not enter running state.")
            }

            coreController = controller
            storage.resetSessionCounters()
            TunnelRuntimeBus.updateState(ConnectionState.CONNECTED, profile.name)
            TunnelRuntimeBus.appendLog("[INFO] Tunnel active -> '${profile.name}'.")
            promoteToForeground(profile.name, storage.getCurrentSnapshot(settings))

            // Non-blocking through-tunnel handshake probe for immediate diagnostics in Live Logs
            serviceScope.launch {
                delay(800L)
                if (coreController === controller && controller.isRunning) {
                    val delayMs = runCatching {
                        controller.measureDelay("https://www.gstatic.com/generate_204")
                    }.getOrDefault(-1L)
                    if (delayMs > 0L) {
                        TunnelRuntimeBus.appendLog("[INFO] Tunnel connectivity verified (${delayMs} ms).")
                    } else {
                        TunnelRuntimeBus.appendLog(
                            "[WARN] Tunnel running, handshake probe timed out — verify Address / Host / SNI if internet does not load."
                        )
                    }
                }
            }

            startTelemetryLoop(profile)
            if (settings.enableSmartFailover) {
                startSmartFailoverLoop()
            }
        } catch (t: Throwable) {
            activeProfile = null
            val errMsg = t.message?.takeIf { it.isNotBlank() } ?: t.javaClass.simpleName
            TunnelRuntimeBus.appendLog("[ERROR] Connection failed: $errMsg")
            TunnelRuntimeBus.reportError(errMsg)
            teardownCoreAndInterfaceSync()
            TunnelRuntimeBus.updateState(ConnectionState.ERROR, profile.name)
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun establishVpnTun(profile: VpnProfile, settings: AppSettings): ParcelFileDescriptor? {
        // Use 26.26.26.1/30 (same non-CGNAT private range used by v2rayNG) to avoid 10.x.x.x mobile carrier CGNAT collisions.
        // Do NOT call builder.setUnderlyingNetworks(...) so Android tracks the system default data SIM/Wi-Fi and Private DNS cleanly.
        val builder = Builder()
            .setSession("NetPulse — ${profile.name}")
            .setMtu(1500)
            .addAddress("26.26.26.1", 30)
            .addRoute("0.0.0.0", 0)

        val candidateDns = listOf(
            settings.primaryDns.trim(),
            settings.secondaryDns.trim()
        ).filter { OutboundDomainResolver.isPureIpAddress(it) && !it.contains(':') }

        val tunDnsList = candidateDns.ifEmpty { listOf("1.1.1.1", "8.8.8.8") }
        for (dnsIp in tunDnsList) {
            runCatching { builder.addDnsServer(dnsIp) }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        // Per-App Split Tunneling + Always exclude own package so Xray sockets exit directly via physical NIC
        when (settings.splitTunnelMode) {
            SplitTunnelMode.ALL_APPS -> {
                runCatching { builder.addDisallowedApplication(packageName) }
            }
            SplitTunnelMode.BYPASS_SELECTED -> {
                runCatching { builder.addDisallowedApplication(packageName) }
                for (pkg in settings.selectedApps) {
                    if (pkg.isNotBlank()) {
                        runCatching { builder.addDisallowedApplication(pkg) }
                    }
                }
            }
            SplitTunnelMode.ONLY_SELECTED -> {
                val targets = settings.selectedApps.filter { it.isNotBlank() && it != packageName }
                if (targets.isEmpty()) {
                    runCatching { builder.addDisallowedApplication(packageName) }
                } else {
                    var added = 0
                    for (pkg in targets) {
                        if (runCatching { builder.addAllowedApplication(pkg) }.isSuccess) {
                            added++
                        }
                    }
                    if (added == 0) {
                        runCatching { builder.addDisallowedApplication(packageName) }
                    }
                }
            }
        }

        return builder.establish()
    }

    private fun startTelemetryLoop(profile: VpnProfile) {
        telemetryJob?.cancel()
        telemetryJob = serviceScope.launch {
            var prevOsRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
            var prevOsTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
            var flushCounter = 0

            while (isActive && coreController?.isRunning == true) {
                delay(1000L)
                val settings = storage.loadState().settings
                val statsLine = runCatching { coreController?.queryAllOutboundTrafficStats().orEmpty() }.getOrDefault("")
                val downDelta: Long
                val upDelta: Long

                if (statsLine.isNotBlank()) {
                    val (d, u) = parseXrayTrafficStats(statsLine)
                    downDelta = d
                    upDelta = u
                    prevOsRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
                    prevOsTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
                } else {
                    val curRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
                    val curTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
                    downDelta = (curRx - prevOsRx).coerceAtLeast(0L)
                    upDelta = (curTx - prevOsTx).coerceAtLeast(0L)
                    prevOsRx = curRx
                    prevOsTx = curTx
                }

                val snap = storage.recordTrafficDelta(
                    deltaDown = downDelta,
                    deltaUp = upDelta,
                    elapsedSec = 1.0,
                    settings = settings,
                    onQuotaWarning = { msg ->
                        TunnelRuntimeBus.appendLog("[WARN] $msg")
                        postAlertNotification("Data Cap Warning", msg)
                    },
                    onQuotaExceeded = { msg ->
                        TunnelRuntimeBus.appendLog("[WARN] $msg")
                        postAlertNotification("Data Limit Reached", msg)
                        if (settings.autoDisconnectOnQuota) {
                            TunnelRuntimeBus.appendLog("[INFO] Auto-disconnecting because data limit was reached.")
                            stopTunnel(applicationContext)
                        }
                    }
                )

                updateForegroundNotification(profile.name, snap)
                if (++flushCounter % 10 == 0) {
                    storage.flushUsageDb()
                }
            }
        }
    }

    private fun startSmartFailoverLoop() {
        failoverJob?.cancel()
        failoverJob = serviceScope.launch {
            var failures = 0
            while (isActive && coreController?.isRunning == true) {
                val state = storage.loadState()
                val intervalMs = (state.settings.failoverIntervalSec.coerceIn(8, 120)) * 1000L
                delay(intervalMs)
                if (!state.settings.enableSmartFailover || state.profiles.size <= 1) continue

                val delayMs = runCatching {
                    coreController?.measureDelay("https://cp.cloudflare.com/generate_204") ?: -1L
                }.getOrDefault(-1L)

                if (delayMs > 0L) {
                    failures = 0
                    continue
                }

                failures++
                TunnelRuntimeBus.appendLog("[WARN] Failover health check failed ($failures/3).")
                if (failures >= 3) {
                    TunnelRuntimeBus.updateState(ConnectionState.RECONNECTING, activeProfile?.name.orEmpty())
                    val globalBug = if (state.settings.enableGlobalBugHost) state.settings.globalBugHostSni else null
                    val pinged = NetworkDiagnostics.pingAllProfiles(state.profiles, globalBug)
                    val backup = pinged
                        .filter { it.lastPingMs > 0 }
                        .minByOrNull { if (it.id == activeProfile?.id) it.lastPingMs + 80 else it.lastPingMs }

                    if (backup != null && backup.id != activeProfile?.id) {
                        TunnelRuntimeBus.appendLog("[INFO] Smart Failover switching to '${backup.name}' (${backup.pingDisplay}).")
                        storage.saveState(
                            state.copy(
                                profiles = pinged,
                                settings = state.settings.copy(selectedProfileId = backup.id)
                            )
                        )
                        TunnelRuntimeBus.notifyPersistedStateChanged()
                        postAlertNotification("Smart Failover Switched", "Connected to backup server: ${backup.name}")
                        tunnelMutex.withLock {
                            startSelectedProfileLocked(backup)
                        }
                        break
                    }
                }
            }
        }
    }

    private fun parseXrayTrafficStats(raw: String): Pair<Long, Long> {
        var down = 0L
        var up = 0L
        for (segment in raw.split(';')) {
            if (segment.isBlank()) continue
            val parts = segment.split(',')
            if (parts.size == 3 && parts[0] == "proxy") {
                val bytes = parts[2].toLongOrNull() ?: 0L
                if (parts[1].contains("down", ignoreCase = true)) down += bytes
                else if (parts[1].contains("up", ignoreCase = true)) up += bytes
            }
        }
        return down to up
    }

    private fun promoteToForeground(serverName: String, snap: UsageSnapshot) {
        val notification = buildTunnelNotification(serverName, snap)
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIF_ID_TUNNEL, notification, fgsType)
    }

    private fun updateForegroundNotification(serverName: String, snap: UsageSnapshot) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.notify(NOTIF_ID_TUNNEL, buildTunnelNotification(serverName, snap))
    }

    private fun buildTunnelNotification(serverName: String, snap: UsageSnapshot): Notification {
        val openPending = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, NetPulseVpnService::class.java).apply { action = ACTION_STOP }
        val stopPending = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val speedLine = "↓ ${UsageSnapshot.formatSpeed(snap.downSpeedBps)}   ↑ ${UsageSnapshot.formatSpeed(snap.upSpeedBps)}   •   Today: ${UsageSnapshot.formatBytes(snap.todayTotalBytes)}"

        return NotificationCompat.Builder(this, NetPulseApp.CHANNEL_TUNNEL)
            .setSmallIcon(R.drawable.ic_qs_shield)
            .setContentTitle("Protected • $serverName")
            .setContentText(speedLine)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openPending)
            .addAction(0, "Disconnect", stopPending)
            .build()
    }

    private fun postAlertNotification(title: String, body: String) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val notif = NotificationCompat.Builder(this, NetPulseApp.CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_qs_shield)
            .setContentTitle(title)
            .setContentText(body)
            .setAutoCancel(true)
            .build()
        nm.notify(NOTIF_ID_ALERT, notif)
    }

    private fun teardownCoreAndInterfaceSync() {
        telemetryJob?.cancel()
        failoverJob?.cancel()
        val hadRunningCore = coreController != null
        runCatching {
            coreController?.stopLoop()
        }
        coreController = null
        if (hadRunningCore) {
            runCatching { Thread.sleep(100L) }
        }
        runCatching { tunPfd?.close() }
        tunPfd = null
    }

    private fun teardownTunnelLocked() {
        activeProfile = null
        teardownCoreAndInterfaceSync()
        storage.flushUsageDb()
        TunnelRuntimeBus.updateState(ConnectionState.DISCONNECTED)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
    }
}
