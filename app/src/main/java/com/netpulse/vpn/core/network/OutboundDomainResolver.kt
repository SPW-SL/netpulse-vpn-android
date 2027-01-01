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
import java.net.NetworkInterface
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
        val hasIpv4Stack = hasNonVpnIpv4Interface()

        // 1. Try resolving explicitly on the active non-VPN physical Network (bypasses any stale TUN)
        if (physicalNet != null) {
            val netIps = runCatching {
                sortAddressesIpv4First(physicalNet.getAllByName(domain).toList(), hasIpv4Stack)
            }.getOrNull()
            if (!netIps.isNullOrEmpty()) return netIps
        }

        // 2. Try Android OS default resolver (works when Private DNS is reachable or off)
        val sysIps = runCatching {
            sortAddressesIpv4First(InetAddress.getAllByName(domain).toList(), hasIpv4Stack)
        }.getOrNull()
        if (!sysIps.isNullOrEmpty()) return sysIps

        // 3. Fallback for Zero-Rated SIMs with Phone Private DNS ON (where port 853 DoT is blocked
        //    before VPN connects, but carrier/router UDP port-53 DNS in LinkProperties works —
        //    supporting BOTH IPv4 and IPv6 carrier DNS servers on 4G/5G APNs!)
        val cm = context.applicationContext
            .getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val carrierDnsIps = buildList {
            if (cm != null && physicalNet != null) {
                runCatching {
                    cm.getLinkProperties(physicalNet)?.dnsServers?.forEach { addr ->
                        if (!addr.isLinkLocalAddress) {
                            addr.hostAddress?.substringBefore('%')
                                ?.takeIf { it.isNotBlank() }
                                ?.let { add(it) }
                        }
                    }
                }
            }
            if (hasIpv4Stack) {
                add("1.1.1.1")
                add("8.8.8.8")
            }
        }.distinct()

        for (dnsIp in carrierDnsIps) {
            if (!hasIpv4Stack && dnsIp.contains(':')) {
                val v6First = queryUdpDnsRecords(physicalNet, dnsIp, domain, qType = 28, timeoutMs = 2200)
                if (v6First.isNotEmpty()) {
                    val addrs = v6First.mapNotNull { runCatching { InetAddress.getByName(it) }.getOrNull() }
                    return sortAddressesIpv4First(addrs, hasSystemIpv4 = false).ifEmpty { v6First }
                }
            }
            val aResults = queryUdpDnsRecords(physicalNet, dnsIp, domain, qType = 1, timeoutMs = 2200)
            if (aResults.isNotEmpty()) {
                return aResults
            }
            if (dnsIp.contains(':')) {
                val aaaaResults = queryUdpDnsRecords(physicalNet, dnsIp, domain, qType = 28, timeoutMs = 2200)
                if (aaaaResults.isNotEmpty()) {
                    val addrs = aaaaResults.mapNotNull { runCatching { InetAddress.getByName(it) }.getOrNull() }
                    return sortAddressesIpv4First(addrs, hasIpv4Stack).ifEmpty { aaaaResults }
                }
            }
        }

        return emptyList()
    }

    internal fun sortAddressesIpv4First(
        addrs: List<InetAddress>,
        hasSystemIpv4: Boolean = true
    ): List<String> {
        val v4 = addrs.filterIsInstance<Inet4Address>().mapNotNull { it.hostAddress }.toMutableList()
        val v6Raw = addrs.filterIsInstance<Inet6Address>()
            .filterNot { it.isLinkLocalAddress }

        // On IPv6-only mobile carriers with DNS64/464XLAT (e.g. Dialog 5G Sri Lanka),
        // getAllByName() can return only synthesized NAT64 64:ff9b::/96 addresses while clatd
        // (v4-rmnet_dataX) supports IPv4 sockets natively. Extract the embedded IPv4!
        val extractedNat64V4 = mutableListOf<String>()
        for (inet6 in v6Raw) {
            val raw = inet6.address
            if (raw.size == 16 &&
                raw[0] == 0x00.toByte() && raw[1] == 0x64.toByte() &&
                raw[2] == 0xFF.toByte() && raw[3] == 0x9B.toByte()
            ) {
                val extractedV4 = "${raw[12].toInt() and 0xFF}.${raw[13].toInt() and 0xFF}." +
                    "${raw[14].toInt() and 0xFF}.${raw[15].toInt() and 0xFF}"
                if (extractedV4 !in v4 && extractedV4 !in extractedNat64V4) {
                    extractedNat64V4.add(extractedV4)
                }
            }
        }

        val v6 = v6Raw.mapNotNull { it.hostAddress?.substringBefore('%') }
        return if (hasSystemIpv4) {
            (v4 + extractedNat64V4 + v6).distinct()
        } else {
            // Pure IPv6 interface without 464XLAT clatd: dial native IPv6/NAT64 first to avoid ENETUNREACH
            (v6 + v4 + extractedNat64V4).distinct()
        }
    }

    private fun hasNonVpnIpv4Interface(): Boolean {
        return runCatching {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return@runCatching true
            while (ifaces.hasMoreElements()) {
                val nif = ifaces.nextElement() ?: continue
                val name = nif.name?.lowercase().orEmpty()
                if (!nif.isUp || nif.isLoopback) continue
                if (name.startsWith("tun") || name.startsWith("xray") || name.startsWith("ppp")) continue
                val addrs = nif.inetAddresses
                while (addrs.hasMoreElements()) {
                    val a = addrs.nextElement()
                    if (a is Inet4Address && !a.isLoopbackAddress) {
                        return@runCatching true
                    }
                }
            }
            false
        }.getOrDefault(true)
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
     * Minimal RFC-1035 A / AAAA UDP resolver bound directly to the physical network socket.
     * Bypasses broken Android Private DNS (port 853 DoT) when connecting from zero-rated packages.
     */
    internal fun queryUdpDnsRecords(
        physicalNet: Network?,
        dnsServerIp: String,
        domain: String,
        qType: Int = 1,
        timeoutMs: Int = 2200
    ): List<String> {
        return runCatching {
            val txId = Random.nextInt(1, 0xFFFF)
            val queryBytes = buildDnsAQueryPacket(txId, domain, qType)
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

    internal fun buildDnsAQueryPacket(txId: Int, domain: String, qType: Int = 1): ByteArray {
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
        dos.writeShort(qType)  // QTYPE = A (1) or AAAA (28)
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
            } else if (rType == 28 && rdLength == 16) {
                val rawV6 = buf.copyOfRange(offset, offset + 16)
                runCatching { InetAddress.getByAddress(rawV6).hostAddress?.substringBefore('%') }
                    .getOrNull()
                    ?.takeIf { it.isNotBlank() }
                    ?.let { ips.add(it) }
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
