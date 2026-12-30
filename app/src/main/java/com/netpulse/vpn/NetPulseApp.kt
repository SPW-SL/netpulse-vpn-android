package com.netpulse.vpn

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import android.provider.Settings
import android.util.Base64
import com.netpulse.vpn.core.storage.TunnelRuntimeBus
import com.netpulse.vpn.service.NetworkAutoSwitchManager
import go.Seq
import libv2ray.Libv2ray
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

class NetPulseApp : Application() {

    companion object {
        const val CHANNEL_TUNNEL = "netpulse_tunnel_status"
        const val CHANNEL_ALERTS = "netpulse_quota_alerts"
        private val coreEnvReady = AtomicBoolean(false)

        fun ensureCoreInitialized(context: Context) {
            if (coreEnvReady.compareAndSet(false, true)) {
                try {
                    val appCtx = context.applicationContext
                    Seq.setContext(appCtx)
                    val xudpKey = buildXudpBaseKey(appCtx)
                    Libv2ray.initCoreEnv(appCtx.filesDir.absolutePath, xudpKey)
                    TunnelRuntimeBus.appendLog("[CORE] Initialized ${Libv2ray.checkVersionX()}")
                } catch (t: Throwable) {
                    coreEnvReady.set(false)
                    TunnelRuntimeBus.appendLog("[WARN] Core env init warning: ${t.message}")
                }
            }
        }

        private fun buildXudpBaseKey(context: Context): String {
            val raw = runCatching {
                Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
            }.getOrNull().orEmpty().ifBlank { "NetPulseVPN-Android-XUDP-Key" }
            val sha32 = MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8))
            return Base64.encodeToString(
                sha32,
                Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
            )
        }
    }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannels()
        ensureCoreInitialized(this)
        NetworkAutoSwitchManager.startWatching(this)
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
