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
    private lateinit var storage: AppStorage
    private var tunPfd: ParcelFileDescriptor? = null
    private var coreController: CoreController? = null
    private var telemetryJob: Job? = null
    private var failoverJob: Job? = null
    private var activeProfile: VpnProfile? = null

    override fun onCreate() {
        super.onCreate()
        storage = AppStorage(applicationContext)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            TunnelRuntimeBus.appendLog("[INFO] Disconnecting VPN tunnel...")
            teardownTunnel()
            stopSelf()
            return START_NOT_STICKY
        }

        promoteToForeground("Connecting...", UsageSnapshot())
        serviceScope.launch {
            startSelectedProfileInternal()
        }
        return START_STICKY
    }

    override fun onRevoke() {
        TunnelRuntimeBus.appendLog("[WARN] Android VPN permission revoked by system.")
        teardownTunnel()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        teardownTunnel()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startSelectedProfileInternal(overrideProfile: VpnProfile? = null) {
        val state = storage.loadState()
        val settings = state.settings
        val profile = overrideProfile
            ?: state.profiles.firstOrNull { it.id == settings.selectedProfileId }
            ?: state.profiles.firstOrNull()

        if (profile == null) {
            TunnelRuntimeBus.appendLog("[ERROR] No server profile available to connect.")
            TunnelRuntimeBus.updateState(ConnectionState.ERROR)
            stopSelf()
            return
        }

        teardownCoreAndInterfaceOnly()
        activeProfile = profile
        TunnelRuntimeBus.updateState(ConnectionState.CONNECTING, profile.name)
        TunnelRuntimeBus.appendLog("[INFO] Starting tunnel '${profile.name}' (${profile.transportSummary})...")

        try {
            val establishedPfd = establishVpnTun(profile, settings)
                ?: error("Failed to establish Android VpnService TUN interface.")
            tunPfd = establishedPfd

            Libv2ray.initCoreEnv(filesDir.absolutePath, "")
            val configJson = XrayConfigBuilder.build(profile, settings, includeTunInbound = true, vpnMtu = 1500)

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
            TunnelRuntimeBus.appendLog("[INFO] Connected to '${profile.name}'.")
            promoteToForeground(profile.name, storage.getCurrentSnapshot(settings))

            startTelemetryLoop(profile)
            if (settings.enableSmartFailover) {
                startSmartFailoverLoop()
            }
        } catch (e: Exception) {
            TunnelRuntimeBus.appendLog("[ERROR] Connection failed: ${e.message}")
            teardownCoreAndInterfaceOnly()
            TunnelRuntimeBus.updateState(ConnectionState.ERROR, profile.name)
            stopSelf()
        }
    }

    private fun establishVpnTun(profile: VpnProfile, settings: AppSettings): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("NetPulse — ${profile.name}")
            .setMtu(1500)
            .addAddress("10.10.14.1", 30)
            .addRoute("0.0.0.0", 0)

        val dns1 = settings.primaryDns.trim().ifBlank { "1.1.1.1" }
        val dns2 = settings.secondaryDns.trim().ifBlank { "8.8.8.8" }
        runCatching { builder.addDnsServer(dns1) }
        runCatching { builder.addDnsServer(dns2) }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        // Per-App Split Tunneling + Always exclude own package to prevent routing loops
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
                var downDelta = 0L
                var upDelta = 0L

                if (statsLine.isNotBlank()) {
                    val (d, u) = parseXrayTrafficStats(statsLine)
                    downDelta = d
                    upDelta = u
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
                if (!state.settings.enableSmartFailover) continue

                val delayMs = runCatching {
                    coreController?.measureDelay("https://cp.cloudflare.com/generate_204") ?: -1L
                }.getOrDefault(-1L)

                if (delayMs > 0L) {
                    failures = 0
                    continue
                }

                failures++
                TunnelRuntimeBus.appendLog("[WARN] Failover health check failed ($failures/2).")
                if (failures >= 2 && state.profiles.size > 1) {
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
                        postAlertNotification("Smart Failover Switched", "Connected to backup server: ${backup.name}")
                        startSelectedProfileInternal(backup)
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

    private fun teardownCoreAndInterfaceOnly() {
        telemetryJob?.cancel()
        failoverJob?.cancel()
        runCatching {
            if (coreController?.isRunning == true) {
                coreController?.stopLoop()
            }
        }
        coreController = null
        runCatching { tunPfd?.close() }
        tunPfd = null
    }

    private fun teardownTunnel() {
        teardownCoreAndInterfaceOnly()
        storage.flushUsageDb()
        TunnelRuntimeBus.updateState(ConnectionState.DISCONNECTED)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
    }
}
