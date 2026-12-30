package com.netpulse.vpn.core.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import com.netpulse.vpn.core.model.TlsMode
import com.netpulse.vpn.core.model.VpnProfile
import com.netpulse.vpn.core.model.VpnProtocol
import com.netpulse.vpn.core.storage.TunnelRuntimeBus
import libv2ray.Libv2ray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import kotlin.random.Random

data class PreConnectResolution(
    val resolvedIps: List<String> = emptyList(),
    val pinnedCertSha256: String? = null
)

/**
 * Resolves the V2Ray server domain BEFORE Xray starts on Android.
 *
 * Why this is essential on Android:
 * 1. Go's pure-Go resolver inside libv2ray.aar looks for /etc/resolv.conf (absent on Android)
 *    and falls back to 127.0.0.1:53 (connection refused), causing domain-based server addresses
 *    (e.g. news.zoom.us, meetzoom.errorsudo.dev) to silently fail inside Xray unless pre-populated
 *    into Xray's dns.hosts with sockopt.domainStrategy = "UseIP" (same approach as v2rayNG).
 * 2. When Android Private DNS (DNS-over-TLS port 853, e.g. dns.adguard.com / dns.google) is ON
 *    on a zero-rated mobile SIM before VPN connects, Android's system InetAddress.getAllByName()
 *    can fail because port 853 is blocked outside the tunnel. We automatically fall back to a
 *    direct UDP port-53 query to the carrier/Wi-Fi router's native LinkProperties DNS servers!
 * 3. Xray-core v26.12.22 removed "allowInsecure: true" in favor of "pinnedPeerCertSha256".
 *    When allowInsecure is enabled, we automatically probe the server's leaf certificate SHA-256
 *    so self-signed and zero-rated SNI configs connect in 1 tap like NetMod.
 */
object OutboundDomainResolver {

    private val ipv4Regex = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

    fun isPureIpAddress(host: String): Boolean {
        val clean = host.trim().removeSurrounding("[", "]")
        if (clean.isEmpty()) return false
        if (ipv4Regex.matches(clean)) return true
        return clean.contains(':')
    }

    fun prepareForProfile(
        context: Context,
        profile: VpnProfile,
        globalBugHost: String?
    ): PreConnectResolution {
        val serverHost = profile.effectiveServerAddress(globalBugHost).trim()
        if (serverHost.isEmpty()) return PreConnectResolution()

        val physicalNet = findBestPhysicalNetwork(context)
        val resolvedIps = if (isPureIpAddress(serverHost)) {
            listOf(serverHost.removeSurrounding("[", "]"))
        } else {
            resolveDomainIps(context, physicalNet, serverHost)
        }

        if (!isPureIpAddress(serverHost)) {
            if (resolvedIps.isNotEmpty()) {
                TunnelRuntimeBus.appendLog(
                    "[DNS] Resolved '$serverHost' -> ${resolvedIps.take(3).joinToString(", ")}"
                )
            } else {
                TunnelRuntimeBus.appendLog(
                    "[WARN] Could not pre-resolve '$serverHost' via system/carrier DNS."
                )
            }
        }

        val sni = profile.effectiveSni(globalBugHost)
        val needsCertPin = profile.allowInsecure &&
            (profile.protocol == VpnProtocol.Hysteria2 || profile.tls == TlsMode.TLS)

        val certPin = if (needsCertPin) {
            val dialTarget = resolvedIps.firstOrNull() ?: serverHost
            probeServerCertSha256(
                dialAddress = dialTarget,
                port = profile.serverPort,
                sni = sni.ifBlank { serverHost },
                isQuic = profile.protocol == VpnProtocol.Hysteria2
            )?.also { sha ->
                TunnelRuntimeBus.appendLog("[TLS] Auto-pinned server certificate SHA-256 (${sha.take(12)}…).")
            }
        } else {
            null
        }

        return PreConnectResolution(
            resolvedIps = resolvedIps,
            pinnedCertSha256 = certPin
        )
    }

    private fun resolveDomainIps(
        context: Context,
        physicalNet: Network?,
        domain: String
    ): List<String> {
        // 1. Try resolving explicitly on the active non-VPN physical Network (bypasses any stale TUN)
        if (physicalNet != null) {
            val netIps = runCatching {
                sortAddressesIpv4First(physicalNet.getAllByName(domain).toList())
            }.getOrNull()
            if (!netIps.isNullOrEmpty()) return netIps
        }

        // 2. Try Android OS default resolver (works when Private DNS is reachable or off)
        val sysIps = runCatching {
            sortAddressesIpv4First(InetAddress.getAllByName(domain).toList())
        }.getOrNull()
        if (!sysIps.isNullOrEmpty()) return sysIps

        // 3. Fallback for Zero-Rated SIMs with Phone Private DNS ON (where port 853 DoT is blocked
        //    before VPN connects, but carrier/router UDP port-53 DNS in LinkProperties works!)
        val cm = context.applicationContext
            .getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val carrierDnsIps = buildList {
            if (cm != null && physicalNet != null) {
                runCatching {
                    cm.getLinkProperties(physicalNet)?.dnsServers?.forEach { addr ->
                        addr.hostAddress?.takeIf { it.isNotBlank() && !it.contains(':') }?.let { add(it) }
                    }
                }
            }
            add("1.1.1.1")
            add("8.8.8.8")
        }.distinct()

        for (dnsIp in carrierDnsIps) {
            val udpResults = queryUdpDnsARecords(physicalNet, dnsIp, domain, timeoutMs = 2200)
            if (udpResults.isNotEmpty()) {
                return udpResults
            }
        }

        return emptyList()
    }

    private fun sortAddressesIpv4First(addrs: List<InetAddress>): List<String> {
        val v4 = addrs.filterIsInstance<Inet4Address>().mapNotNull { it.hostAddress }
        val v6 = addrs.filterIsInstance<Inet6Address>()
            .filterNot { it.isLinkLocalAddress }
            .mapNotNull { it.hostAddress?.substringBefore('%') }
        return (v4 + v6).distinct()
    }

    private fun findBestPhysicalNetwork(context: Context): Network? {
        val cm = context.applicationContext
            .getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return null

        // Check activeNetwork first if VPN is not currently replacing it
        runCatching {
            val active = cm.activeNetwork
            val caps = if (active != null) cm.getNetworkCapabilities(active) else null
            if (active != null && caps != null &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            ) {
                return active
            }
        }

        @Suppress("DEPRECATION")
        return runCatching {
            val candidates = cm.allNetworks.mapNotNull { net ->
                val caps = cm.getNetworkCapabilities(net)
                if (caps != null &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                ) {
                    net to caps
                } else null
            }
            candidates.firstOrNull {
                it.second.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                    it.second.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            }?.first
                ?: candidates.firstOrNull { it.second.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) }?.first
                ?: candidates.firstOrNull {
                    it.second.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) &&
                        it.second.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                }?.first
                ?: candidates.firstOrNull { it.second.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) }?.first
                ?: candidates.firstOrNull()?.first
        }.getOrNull()
    }

    /**
     * Minimal RFC-1035 IPv4 A-record UDP resolver bound directly to the physical network socket.
     * Bypasses broken Android Private DNS (port 853 DoT) when connecting from zero-rated packages.
     */
    internal fun queryUdpDnsARecords(
        physicalNet: Network?,
        dnsServerIp: String,
        domain: String,
        timeoutMs: Int = 2200
    ): List<String> {
        return runCatching {
            val txId = Random.nextInt(1, 0xFFFF)
            val queryBytes = buildDnsAQueryPacket(txId, domain)
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                runCatching { physicalNet?.bindSocket(socket) }
                val target = InetSocketAddress(InetAddress.getByName(dnsServerIp), 53)
                socket.send(DatagramPacket(queryBytes, queryBytes.size, target))

                val respBuf = ByteArray(1500)
                val respPacket = DatagramPacket(respBuf, respBuf.size)
                socket.receive(respPacket)
                parseDnsAResponsePacket(txId, respBuf, respPacket.length)
            }
        }.getOrDefault(emptyList())
    }

    internal fun buildDnsAQueryPacket(txId: Int, domain: String): ByteArray {
        val baos = ByteArrayOutputStream(128)
        val dos = DataOutputStream(baos)
        dos.writeShort(txId and 0xFFFF)
        dos.writeShort(0x0100) // Standard query, Recursion Desired
        dos.writeShort(1)      // QDCOUNT = 1
        dos.writeShort(0)      // ANCOUNT = 0
        dos.writeShort(0)      // NSCOUNT = 0
        dos.writeShort(0)      // ARCOUNT = 0
        for (label in domain.trim().trimEnd('.').split('.')) {
            val bytes = label.toByteArray(Charsets.UTF_8)
            require(bytes.size in 1..63) { "Invalid DNS label" }
            dos.writeByte(bytes.size)
            dos.write(bytes)
        }
        dos.writeByte(0)       // End of QNAME
        dos.writeShort(1)      // QTYPE = A (1)
        dos.writeShort(1)      // QCLASS = IN (1)
        dos.flush()
        return baos.toByteArray()
    }

    internal fun parseDnsAResponsePacket(expectedTxId: Int, buf: ByteArray, length: Int): List<String> {
        if (length < 12) return emptyList()
        val rxId = ((buf[0].toInt() and 0xFF) shl 8) or (buf[1].toInt() and 0xFF)
        if (rxId != (expectedTxId and 0xFFFF)) return emptyList()

        val qdCount = ((buf[4].toInt() and 0xFF) shl 8) or (buf[5].toInt() and 0xFF)
        val anCount = ((buf[6].toInt() and 0xFF) shl 8) or (buf[7].toInt() and 0xFF)
        if (anCount <= 0) return emptyList()

        var offset = 12
        repeat(qdCount) {
            offset = skipDnsName(buf, length, offset)
            if (offset < 0 || offset + 4 > length) return emptyList()
            offset += 4
        }

        val ips = ArrayList<String>()
        repeat(anCount) {
            offset = skipDnsName(buf, length, offset)
            if (offset < 0 || offset + 10 > length) return ips
            val rType = ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
            val rdLength = ((buf[offset + 8].toInt() and 0xFF) shl 8) or (buf[offset + 9].toInt() and 0xFF)
            offset += 10
            if (offset + rdLength > length) return ips
            if (rType == 1 && rdLength == 4) {
                val ip = "${buf[offset].toInt() and 0xFF}.${buf[offset + 1].toInt() and 0xFF}." +
                    "${buf[offset + 2].toInt() and 0xFF}.${buf[offset + 3].toInt() and 0xFF}"
                ips.add(ip)
            }
            offset += rdLength
        }
        return ips.distinct()
    }

    private fun skipDnsName(buf: ByteArray, length: Int, startOffset: Int): Int {
        var pos = startOffset
        var jumps = 0
        while (pos < length) {
            val len = buf[pos].toInt() and 0xFF
            if (len == 0) {
                return pos + 1
            }
            if ((len and 0xC0) == 0xC0) {
                return if (pos + 1 < length) pos + 2 else -1
            }
            pos += 1 + len
            if (++jumps > 64) return -1
        }
        return -1
    }

    private fun probeServerCertSha256(
        dialAddress: String,
        port: Int,
        sni: String,
        isQuic: Boolean
    ): String? {
        return runCatching {
            val req = JSONObject()
                .put("address", dialAddress)
                .put("port", port)
                .put("serverName", sni)
                .put("timeoutMs", 3500L)
                .toString()
            val rawJson = if (isQuic) {
                Libv2ray.fetchQuicCertSha256(req)
            } else {
                Libv2ray.fetchTlsCertSha256(req)
            }
            val res = JSONObject(rawJson)
            res.optString("sha256", "").trim().takeIf { it.length == 64 }
        }.getOrNull()
    }
}
