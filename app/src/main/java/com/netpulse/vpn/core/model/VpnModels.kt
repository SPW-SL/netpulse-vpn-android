package com.netpulse.vpn.core.model

import com.google.gson.annotations.SerializedName
import java.util.Locale
import java.util.UUID

enum class VpnProtocol {
    VLESS,
    VMess,
    Trojan,
    Shadowsocks,
    Hysteria2
}

enum class TransportProtocol {
    TCP,
    WebSocket,
    gRPC,
    HTTPUpgrade
}

enum class TlsMode {
    None,
    TLS,
    Reality
}

enum class ConnectionState {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    RECONNECTING,
    ERROR
}

enum class SplitTunnelMode {
    ALL_APPS,
    BYPASS_SELECTED,
    ONLY_SELECTED
}

data class VpnProfile(
    @SerializedName("Id")
    val id: String = UUID.randomUUID().toString().replace("-", ""),
    @SerializedName("Name")
    val name: String = "New Server",
    @SerializedName("Group")
    val group: String = "Manual",
    @SerializedName("Protocol")
    val protocol: VpnProtocol = VpnProtocol.VLESS,
    @SerializedName("ServerAddress")
    val serverAddress: String = "",
    @SerializedName("ServerPort")
    val serverPort: Int = 443,
    @SerializedName("Uuid")
    val uuid: String = "",
    @SerializedName("Password")
    val password: String = "",
    @SerializedName("Method")
    val method: String = "aes-256-gcm",
    @SerializedName("AlterId")
    val alterId: Int = 0,
    @SerializedName("Flow")
    val flow: String = "",
    @SerializedName("Transport")
    val transport: TransportProtocol = TransportProtocol.TCP,
    @SerializedName("Path")
    val path: String = "/",
    @SerializedName("HostHeader")
    val hostHeader: String = "",
    @SerializedName("ServiceName")
    val serviceName: String = "",
    @SerializedName("CustomHeaders")
    val customHeaders: Map<String, String> = emptyMap(),
    @SerializedName("HttpPayload")
    val httpPayload: String = "",
    @SerializedName("Tls")
    val tls: TlsMode = TlsMode.TLS,
    @SerializedName("Sni")
    val sni: String = "",
    @SerializedName("BugHostOverride")
    val bugHostOverride: String = "",
    @SerializedName("SwapHostWithBugHost")
    val swapHostWithBugHost: Boolean = false,
    @SerializedName("AllowInsecure")
    val allowInsecure: Boolean = false,
    @SerializedName("Fingerprint")
    val fingerprint: String = "chrome",
    @SerializedName("Alpn")
    val alpn: String = "",
    @SerializedName("RealityPublicKey")
    val realityPublicKey: String = "",
    @SerializedName("RealityShortId")
    val realityShortId: String = "",
    @SerializedName("UpMbps")
    val upMbps: Int = 50,
    @SerializedName("DownMbps")
    val downMbps: Int = 200,
    @SerializedName("ObfsType")
    val obfsType: String = "",
    @SerializedName("ObfsPassword")
    val obfsPassword: String = "",
    @SerializedName("IsLocked")
    val isLocked: Boolean = false,
    @SerializedName("LockedAuthor")
    val lockedAuthor: String = "",
    @SerializedName("LockedNote")
    val lockedNote: String = "",
    @SerializedName("ExpiresAtUtc")
    val expiresAtUtc: String? = null,
    @SerializedName("HardwareIdLock")
    val hardwareIdLock: String = "",
    @SerializedName("LastPingMs")
    val lastPingMs: Int = -1
) {
    val displayEndpoint: String
        get() = if (isLocked) "🔒 Locked Config Endpoint" else "$serverAddress:$serverPort"

    val transportSummary: String
        get() {
            val tlsTag = if (tls == TlsMode.None) "Plain" else tls.name
            return "${protocol.name} • ${transport.name} • $tlsTag"
        }

    val pingDisplay: String
        get() = when {
            lastPingMs < 0 -> "—"
            lastPingMs == 0 -> "<1 ms"
            else -> "$lastPingMs ms"
        }

    fun effectiveServerAddress(globalBugHost: String?): String {
        val bug = bugHostOverride.trim().ifEmpty { globalBugHost?.trim().orEmpty() }
        return if (swapHostWithBugHost && bug.isNotEmpty()) bug else serverAddress.trim()
    }

    fun effectiveSni(globalBugHost: String?): String {
        return when {
            bugHostOverride.isNotBlank() -> bugHostOverride.trim()
            !globalBugHost.isNullOrBlank() -> globalBugHost.trim()
            sni.isNotBlank() -> sni.trim()
            hostHeader.isNotBlank() -> hostHeader.trim()
            else -> serverAddress.trim()
        }
    }

    fun effectiveHostHeader(globalBugHost: String?): String {
        return when {
            bugHostOverride.isNotBlank() && !swapHostWithBugHost -> bugHostOverride.trim()
            !globalBugHost.isNullOrBlank() && !swapHostWithBugHost -> globalBugHost.trim()
            hostHeader.isNotBlank() -> hostHeader.trim()
            sni.isNotBlank() -> sni.trim()
            else -> serverAddress.trim()
        }
    }
}

data class SubscriptionSource(
    val id: String = UUID.randomUUID().toString().replace("-", ""),
    val name: String = "Subscription",
    val url: String = "",
    val enabled: Boolean = true,
    val profileCount: Int = 0,
    val lastUpdatedEpochMs: Long = 0L
)

data class AppSettings(
    val isSimpleMode: Boolean = true,
    val selectedProfileId: String? = null,
    val autoConnectOnBoot: Boolean = false,
    val enableSmartFailover: Boolean = true,
    val failoverIntervalSec: Int = 12,
    val allowLanHotspotSharing: Boolean = false,
    val localProxyPort: Int = 10808,
    val enableGlobalBugHost: Boolean = false,
    val globalBugHostSni: String = "",
    val bypassLanAndPrivate: Boolean = true,
    val blockAdsAndTrackers: Boolean = false,
    val primaryDns: String = "1.1.1.1",
    val secondaryDns: String = "8.8.8.8",
    val dailyDataLimitMB: Long = 0L,
    val monthlyDataLimitGB: Double = 0.0,
    val quotaWarningPercent: Int = 80,
    val autoDisconnectOnQuota: Boolean = false,
    val splitTunnelMode: SplitTunnelMode = SplitTunnelMode.ALL_APPS,
    val selectedApps: Set<String> = emptySet()
)

data class DailyUsageEntry(
    val dateKey: String,
    val bytesReceived: Long = 0L,
    val bytesSent: Long = 0L
) {
    val totalBytes: Long get() = bytesReceived + bytesSent
}

data class SpeedSample(
    val timestampMs: Long,
    val downloadBps: Double,
    val uploadBps: Double
)

data class UsageSnapshot(
    val downSpeedBps: Double = 0.0,
    val upSpeedBps: Double = 0.0,
    val peakDownBps: Double = 0.0,
    val sessionDownBytes: Long = 0L,
    val sessionUpBytes: Long = 0L,
    val todayDownBytes: Long = 0L,
    val todayUpBytes: Long = 0L,
    val monthDownBytes: Long = 0L,
    val monthUpBytes: Long = 0L,
    val dailyQuotaPercent: Double = 0.0,
    val monthlyQuotaPercent: Double = 0.0
) {
    val sessionTotalBytes: Long get() = sessionDownBytes + sessionUpBytes
    val todayTotalBytes: Long get() = todayDownBytes + todayUpBytes
    val monthTotalBytes: Long get() = monthDownBytes + monthUpBytes

    companion object {
        fun formatBytes(bytes: Long): String {
            val safe = bytes.coerceAtLeast(0L)
            val units = arrayOf("B", "KB", "MB", "GB", "TB")
            var value = safe.toDouble()
            var idx = 0
            while (value >= 1024.0 && idx < units.lastIndex) {
                value /= 1024.0
                idx++
            }
            return if (idx == 0) {
                String.format(Locale.US, "%.0f %s", value, units[idx])
            } else {
                String.format(Locale.US, "%.2f %s", value, units[idx])
            }
        }

        fun formatSpeed(bps: Double): String {
            val safe = bps.coerceAtLeast(0.0)
            return when {
                safe < 1024.0 -> String.format(Locale.US, "%.0f B/s", safe)
                safe < 1024.0 * 1024.0 -> String.format(Locale.US, "%.1f KB/s", safe / 1024.0)
                else -> String.format(Locale.US, "%.2f MB/s", safe / (1024.0 * 1024.0))
            }
        }
    }
}
