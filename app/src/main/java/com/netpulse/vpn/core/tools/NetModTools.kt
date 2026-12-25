package com.netpulse.vpn.core.tools

import android.graphics.Bitmap
import android.graphics.Color
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.EncodeHintType
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

enum class PayloadInjectionMode(val label: String) {
    WEBSOCKET_UPGRADE("WebSocket Upgrade"),
    FRONT_INJECT("Front Inject"),
    BACK_INJECT("Back Inject"),
    SPLIT_CRLF("Split CRLF"),
    NORMAL("Normal CONNECT")
}

data class PayloadRequest(
    val bugHost: String = "cdn.cloudflare.com",
    val path: String = "/",
    val mode: PayloadInjectionMode = PayloadInjectionMode.WEBSOCKET_UPGRADE,
    val includeOnlineHost: Boolean = true,
    val includeForwardHost: Boolean = true,
    val includeKeepAlive: Boolean = true,
    val includeUserAgent: Boolean = true
)

data class BugHostScanResult(
    val host: String,
    val resolvedIp: String,
    val reachable: Boolean,
    val latencyMs: Int,
    val httpStatus: String,
    val serverHeader: String,
    val tlsProtocol: String
)

object NetModTools {
    fun generatePayload(req: PayloadRequest): String {
        val host = req.bugHost.trim().ifBlank { "[host]" }
        val path = req.path.trim().ifBlank { "/" }
        val sb = StringBuilder()

        fun appendHeaders() {
            if (req.includeOnlineHost) sb.append("X-Online-Host: $host[crlf]")
            if (req.includeForwardHost) sb.append("X-Forward-Host: $host[crlf]")
            if (req.includeKeepAlive && req.mode != PayloadInjectionMode.WEBSOCKET_UPGRADE) {
                sb.append("Connection: Keep-Alive[crlf]")
            }
            if (req.includeUserAgent) {
                sb.append("User-Agent: Mozilla/5.0 (Linux; Android 15) Chrome/131.0.0.0 Mobile[crlf]")
            }
        }

        when (req.mode) {
            PayloadInjectionMode.WEBSOCKET_UPGRADE -> {
                sb.append("GET $path HTTP/1.1[crlf]")
                sb.append("Host: $host[crlf]")
                sb.append("Upgrade: websocket[crlf]")
                sb.append("Connection: Upgrade[crlf]")
                appendHeaders()
                sb.append("[crlf]")
            }
            PayloadInjectionMode.FRONT_INJECT -> {
                sb.append("GET http://$host$path HTTP/1.1[crlf]")
                sb.append("Host: $host[crlf]")
                appendHeaders()
                sb.append("[crlf]CONNECT [host_port] [protocol][crlf][crlf]")
            }
            PayloadInjectionMode.BACK_INJECT -> {
                sb.append("CONNECT [host_port] HTTP/1.1[crlf][crlf]")
                sb.append("GET http://$host$path [protocol][crlf]")
                sb.append("Host: $host[crlf]")
                appendHeaders()
                sb.append("[crlf]")
            }
            PayloadInjectionMode.SPLIT_CRLF -> {
                sb.append("CONNECT [host_port] [protocol][crlf][instant_split]GET http://$host$path HTTP/1.1[crlf]")
                sb.append("Host: $host[crlf]")
                appendHeaders()
                sb.append("[crlf]")
            }
            PayloadInjectionMode.NORMAL -> {
                sb.append("CONNECT [host_port] [protocol][crlf]")
                sb.append("Host: $host[crlf]")
                appendHeaders()
                sb.append("[crlf]")
            }
        }
        return sb.toString()
    }

    suspend fun scanBugHosts(
        hosts: List<String>,
        port: Int = 443,
        timeoutMs: Int = 4500
    ): List<BugHostScanResult> = withContext(Dispatchers.IO) {
        val gate = Semaphore(8)
        val cleanHosts = hosts
            .map {
                it.replace("https://", "", true)
                    .replace("http://", "", true)
                    .substringBefore('/')
                    .substringBefore(':')
                    .trim()
            }
            .filter { it.isNotEmpty() }
            .distinct()

        coroutineScope {
            cleanHosts.map { host ->
                async {
                    gate.withPermit {
                        probeHost(host, port, timeoutMs)
                    }
                }
            }.awaitAll()
                .sortedWith(compareByDescending<BugHostScanResult> { it.reachable }.thenBy { if (it.latencyMs < 0) Int.MAX_VALUE else it.latencyMs })
        }
    }

    private fun probeHost(host: String, port: Int, timeoutMs: Int): BugHostScanResult {
        var resolvedIp = "—"
        val startNs = System.nanoTime()
        return try {
            val addr = InetAddress.getByName(host)
            resolvedIp = addr.hostAddress ?: "—"

            Socket().use { rawSocket ->
                rawSocket.soTimeout = timeoutMs
                rawSocket.connect(InetSocketAddress(addr, port), timeoutMs)
                val connectMs = ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceAtLeast(1)

                val useTls = port in setOf(443, 8443, 2053, 2083, 2087, 2096)
                var tlsProto = "Plain"
                val activeSocket = if (useTls) {
                    val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                    val ssl = factory.createSocket(rawSocket, host, port, true) as SSLSocket
                    ssl.soTimeout = timeoutMs
                    val params: SSLParameters = ssl.sslParameters
                    params.serverNames = listOf(SNIHostName(host))
                    ssl.sslParameters = params
                    ssl.startHandshake()
                    tlsProto = ssl.session.protocol ?: "TLS"
                    ssl
                } else {
                    rawSocket
                }

                val req = "HEAD / HTTP/1.1\r\nHost: $host\r\nUser-Agent: NetPulseVPN-Android/1.0\r\nConnection: close\r\n\r\n"
                activeSocket.getOutputStream().write(req.toByteArray(Charsets.US_ASCII))
                activeSocket.getOutputStream().flush()

                val reader = BufferedReader(InputStreamReader(activeSocket.getInputStream()))
                var status = "Connected"
                var server = "Unknown"
                val first = reader.readLine()
                if (first != null && first.startsWith("HTTP/", ignoreCase = true)) {
                    status = first.substringAfter(' ').trim()
                }
                var line = reader.readLine()
                while (!line.isNullOrEmpty()) {
                    if (line.startsWith("Server:", ignoreCase = true)) {
                        server = line.substringAfter(':').trim()
                        break
                    }
                    line = reader.readLine()
                }

                BugHostScanResult(
                    host = host,
                    resolvedIp = resolvedIp,
                    reachable = true,
                    latencyMs = connectMs,
                    httpStatus = status,
                    serverHeader = server,
                    tlsProtocol = tlsProto
                )
            }
        } catch (e: Exception) {
            BugHostScanResult(
                host = host,
                resolvedIp = resolvedIp,
                reachable = false,
                latencyMs = -1,
                httpStatus = e.javaClass.simpleName,
                serverHeader = "—",
                tlsProtocol = "—"
            )
        }
    }

    fun generateQrBitmap(content: String, sizePx: Int = 560): Bitmap {
        val hints = mapOf(
            EncodeHintType.CHARACTER_SET to "UTF-8",
            EncodeHintType.MARGIN to 1
        )
        val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
        val pixels = IntArray(sizePx * sizePx)
        for (y in 0 until sizePx) {
            for (x in 0 until sizePx) {
                pixels[y * sizePx + x] = if (matrix[x, y]) Color.BLACK else Color.WHITE
            }
        }
        return Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888).apply {
            setPixels(pixels, 0, sizePx, 0, 0, sizePx, sizePx)
        }
    }

    fun decodeQrBitmap(bitmap: Bitmap): String? {
        return runCatching {
            val w = bitmap.width
            val h = bitmap.height
            val pixels = IntArray(w * h)
            bitmap.getPixels(pixels, 0, w, 0, 0, w, h)
            val source = RGBLuminanceSource(w, h, pixels)
            val binary = BinaryBitmap(HybridBinarizer(source))
            QRCodeReader().decode(binary).text
        }.getOrNull()
    }
}
