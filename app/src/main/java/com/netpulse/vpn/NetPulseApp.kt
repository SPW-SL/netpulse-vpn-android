package com.netpulse.vpn

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import com.netpulse.vpn.core.storage.TunnelRuntimeBus
import go.Seq
import libv2ray.Libv2ray

class NetPulseApp : Application() {

    companion object {
        const val CHANNEL_TUNNEL = "netpulse_tunnel_status"
        const val CHANNEL_ALERTS = "netpulse_quota_alerts"
    }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannels()
        runCatching {
            Seq.setContext(applicationContext)
            Libv2ray.initCoreEnv(filesDir.absolutePath, "")
            TunnelRuntimeBus.appendLog("[CORE] Initialized ${Libv2ray.checkVersionX()}")
        }.onFailure { e ->
            TunnelRuntimeBus.appendLog("[WARN] Core env init notice: ${e.message}")
        }
    }

    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java) ?: return
            val tunnelChannel = NotificationChannel(
                CHANNEL_TUNNEL,
                "VPN Tunnel & Live Speed",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Shows live VPN download/upload speed and today's data usage"
                setShowBadge(false)
            }

            val alertChannel = NotificationChannel(
                CHANNEL_ALERTS,
                "Data Cap & Failover Alerts",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Alerts when data usage reaches warning/cutoff thresholds or failover switches servers"
            }

            nm.createNotificationChannel(tunnelChannel)
            nm.createNotificationChannel(alertChannel)
        }
    }
}
