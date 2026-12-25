package com.netpulse.vpn.core.network

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import com.netpulse.vpn.core.model.SubscriptionSource
import com.netpulse.vpn.core.model.VpnProfile
import com.netpulse.vpn.core.parser.ShareLinkParser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.net.URL
import kotlin.math.roundToInt

data class PublicIpResult(
    val ip: String = "Unknown",
    val country: String = "",
    val isp: String = ""
) {
    val label: String
        get() = if (country.isBlank()) ip else "$ip ($country)"
}

data class SpeedBenchmarkResult(
    val downloadMbps: Double,
    val uploadMbps: Double,
    val pingMs: Int
)

data class InstalledAppItem(
    val label: String,
    val packageName: String
)

object NetworkDiagnostics {

    suspend fun pingProfileTcp(
        profile: VpnProfile,
        globalBugHost: String? = null,
        timeoutMs: Int = 3200
    ): Int = withContext(Dispatchers.IO) {
        val host = profile.effectiveServerAddress(globalBugHost)
        if (host.isBlank() || profile.serverPort <= 0) return@withContext -1
        val start = System.nanoTime()
        runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress(host, profile.serverPort), timeoutMs)
            }
            ((System.nanoTime() - start) / 1_000_000L).toInt().coerceAtLeast(1)
        }.getOrDefault(-1)
    }

    suspend fun pingAllProfiles(
        profiles: List<VpnProfile>,
        globalBugHost: String? = null
    ): List<VpnProfile> = withContext(Dispatchers.IO) {
        val sem = Semaphore(10)
        coroutineScope {
            profiles.map { p ->
                async {
                    sem.withPermit {
                        val ms = pingProfileTcp(p, globalBugHost)
                        p.copy(lastPingMs = ms)
                    }
                }
            }.awaitAll()
        }
    }

    suspend fun fetchSubscription(sub: SubscriptionSource): List<VpnProfile> = withContext(Dispatchers.IO) {
        val conn = (URL(sub.url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 12_000
            readTimeout = 12_000
            setRequestProperty("User-Agent", "NetPulseVPN-Android/1.0 (v2rayNG; sing-box)")
        }
        try {
            val body = conn.inputStream.bufferedReader().use { it.readText() }
            ShareLinkParser.parseMany(body, sub.name)
        } finally {
            conn.disconnect()
        }
    }

    suspend fun fetchPublicIp(): PublicIpResult = withContext(Dispatchers.IO) {
        runCatching {
            val conn = (URL("https://ipwho.is/").openConnection() as HttpURLConnection).apply {
                connectTimeout = 5500
                readTimeout = 5500
                setRequestProperty("User-Agent", "NetPulseVPN-Android/1.0")
            }
            try {
                val text = conn.inputStream.bufferedReader().use { it.readText() }
                val json = JSONObject(text)
                val ip = json.optString("ip", "Unknown")
                val country = json.optString("country", "")
                val isp = json.optJSONObject("connection")?.optString("isp", "").orEmpty()
                PublicIpResult(ip = ip, country = country, isp = isp)
            } finally {
                conn.disconnect()
            }
        }.getOrElse {
            runCatching {
                val ip = URL("https://api.ipify.org").readText().trim()
                PublicIpResult(ip = ip)
            }.getOrDefault(PublicIpResult(ip = "Offline / Unreachable"))
        }
    }

    suspend fun runSpeedBenchmark(onStatus: (String) -> Unit): SpeedBenchmarkResult = withContext(Dispatchers.IO) {
        onStatus("Measuring tunnel latency...")
        val pingStart = System.nanoTime()
        (URL("https://speed.cloudflare.com/__down?bytes=64").openConnection() as HttpURLConnection).apply {
            connectTimeout = 10_000
            readTimeout = 10_000
            inputStream.use { it.readBytes() }
            disconnect()
        }
        val pingMs = ((System.nanoTime() - pingStart) / 1_000_000L).toInt().coerceAtLeast(1)

        onStatus("Testing download throughput (5 MB)...")
        val downStart = System.nanoTime()
        var totalRead = 0L
        val downConn = (URL("https://speed.cloudflare.com/__down?bytes=5242880").openConnection() as HttpURLConnection).apply {
            connectTimeout = 15_000
            readTimeout = 20_000
        }
        try {
            downConn.inputStream.use { stream ->
                val buf = ByteArray(32768)
                var n = stream.read(buf)
                while (n > 0) {
                    totalRead += n
                    n = stream.read(buf)
                }
            }
        } finally {
            downConn.disconnect()
        }
        val downSec = ((System.nanoTime() - downStart) / 1_000_000_000.0).coerceAtLeast(0.1)
        val downMbps = ((totalRead * 8.0) / (downSec * 1_000_000.0) * 100.0).roundToInt() / 100.0

        onStatus("Testing upload throughput (1 MB)...")
        val payload = ByteArray(1024 * 1024)
        val upStart = System.nanoTime()
        val upConn = (URL("https://speed.cloudflare.com/__up").openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 15_000
            readTimeout = 20_000
            setFixedLengthStreamingMode(payload.size)
        }
        try {
            upConn.outputStream.use { it.write(payload) }
            upConn.inputStream.use { it.readBytes() }
        } finally {
            upConn.disconnect()
        }
        val upSec = ((System.nanoTime() - upStart) / 1_000_000_000.0).coerceAtLeast(0.1)
        val upMbps = ((payload.size * 8.0) / (upSec * 1_000_000.0) * 100.0).roundToInt() / 100.0

        onStatus("Speed benchmark complete.")
        SpeedBenchmarkResult(downloadMbps = downMbps, uploadMbps = upMbps, pingMs = pingMs)
    }

    fun getLocalLanIp(): String {
        return runCatching {
            val interfaces = NetworkInterface.getNetworkInterfaces() ?: return "127.0.0.1"
            for (ni in interfaces) {
                if (!ni.isUp || ni.isLoopback || ni.name.startsWith("tun") || ni.name.startsWith("xray")) continue
                for (addr in ni.inetAddresses) {
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        return addr.hostAddress ?: "127.0.0.1"
                    }
                }
            }
            "127.0.0.1"
        }.getOrDefault("127.0.0.1")
    }

    suspend fun loadInstalledUserApps(context: Context): List<InstalledAppItem> = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val selfPkg = context.packageName
        runCatching {
            pm.getInstalledApplications(PackageManager.GET_META_DATA)
                .asSequence()
                .filter { app ->
                    app.packageName != selfPkg &&
                        (pm.getLaunchIntentForPackage(app.packageName) != null ||
                            (app.flags and ApplicationInfo.FLAG_SYSTEM) == 0)
                }
                .map { app ->
                    InstalledAppItem(
                        label = pm.getApplicationLabel(app).toString(),
                        packageName = app.packageName
                    )
                }
                .distinctBy { it.packageName }
                .sortedBy { it.label.lowercase() }
                .toList()
        }.getOrDefault(emptyList())
    }
}
