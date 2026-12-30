package com.netpulse.vpn.core.config

import com.netpulse.vpn.core.model.AppSettings
import com.netpulse.vpn.core.model.TlsMode
import com.netpulse.vpn.core.model.TransportProtocol
import com.netpulse.vpn.core.model.VpnProfile
import com.netpulse.vpn.core.model.VpnProtocol
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress
import java.net.ServerSocket

object XrayConfigBuilder {

    private const val PLAIN_BRIDGE_TAG = "plain-bridge-in"

    fun build(
        profile: VpnProfile,
        settings: AppSettings,
        includeTunInbound: Boolean = true,
        vpnMtu: Int = 1500
    ): String {
        val globalBug = if (settings.enableGlobalBugHost) settings.globalBugHostSni else null
        val realServerHost = profile.effectiveServerAddress(globalBug)
        val usePlainLoopbackBridge = requiresPlaintextLoopbackBridge(profile, realServerHost)
        val bridgePort = if (usePlainLoopbackBridge) {
            allocateLoopbackPort(avoidPort = settings.localProxyPort)
        } else {
            0
        }

        val root = JSONObject()

        root.put("log", JSONObject().put("loglevel", "warning"))
        root.put("stats", JSONObject())
        root.put(
            "policy",
            JSONObject()
                .put(
                    "levels",
                    JSONObject().put(
                        "8",
                        JSONObject()
                            .put("handshake", 4)
                            .put("connIdle", 300)
                            .put("uplinkOnly", 1)
                            .put("downlinkOnly", 1)
                    )
                )
                .put(
                    "system",
                    JSONObject()
                        .put("statsOutboundUplink", true)
                        .put("statsOutboundDownlink", true)
                )
        )

        val dns1 = settings.primaryDns.trim().ifBlank { "1.1.1.1" }
        val dns2 = settings.secondaryDns.trim().ifBlank { "8.8.8.8" }
        val dnsServers = JSONArray()
        // Query DNS over TCP through the encrypted tunnel first so zero-rated SNI / Cloudflare WS servers work even when UDP is blocked
        if (!dns1.contains("://")) {
            dnsServers.put("tcp://$dns1")
        }
        dnsServers.put(dns1)
        dnsServers.put(dns2)
        root.put("dns", JSONObject().put("servers", dnsServers))

        val inbounds = JSONArray()
        if (includeTunInbound) {
            val listenHost = if (settings.allowLanHotspotSharing) "0.0.0.0" else "127.0.0.1"
            inbounds.put(
                JSONObject()
                    .put("tag", "socks")
                    .put("listen", listenHost)
                    .put("port", settings.localProxyPort.coerceIn(1025, 65534))
                    .put("protocol", "socks")
                    .put(
                        "settings",
                        JSONObject()
                            .put("auth", "noauth")
                            .put("udp", true)
                            .put("userLevel", 8)
                    )
                    .put(
                        "sniffing",
                        JSONObject()
                            .put("enabled", true)
                            .put("destOverride", JSONArray().put("http").put("tls").put("quic"))
                    )
            )

            inbounds.put(
                JSONObject()
                    .put("tag", "tun")
                    .put("protocol", "tun")
                    .put(
                        "settings",
                        JSONObject()
                            .put("name", "xray0")
                            .put("MTU", vpnMtu)
                            .put("userLevel", 8)
                    )
                    .put(
                        "sniffing",
                        JSONObject()
                            .put("enabled", true)
                            .put("destOverride", JSONArray().put("http").put("tls").put("quic"))
                    )
            )
        }

        // Xray-core v26.7.11+ blocks unencrypted VLESS/Trojan directly to public hosts;
        // bridging through a local 127.0.0.1 dokodemo-door tunnel inbound to freedom outbound
        // preserves full compatibility with plain-HTTP zero-rated / Cloudflare WS configs.
        if (usePlainLoopbackBridge) {
            inbounds.put(
                JSONObject()
                    .put("tag", PLAIN_BRIDGE_TAG)
                    .put("listen", "127.0.0.1")
                    .put("port", bridgePort)
                    .put("protocol", "dokodemo-door")
                    .put(
                        "settings",
                        JSONObject()
                            .put("address", realServerHost)
                            .put("port", profile.serverPort)
                            .put("network", "tcp")
                    )
            )
        }
        root.put("inbounds", inbounds)

        val directOutbound = JSONObject()
            .put("tag", "direct")
            .put("protocol", "freedom")
            .put(
                "streamSettings",
                JSONObject().put(
                    "sockopt",
                    JSONObject().put(
                        "happyEyeballs",
                        JSONObject()
                            .put("tryDelayMs", 250)
                            .put("interleave", 2)
                    )
                )
            )

        val targetHost = if (usePlainLoopbackBridge) "127.0.0.1" else realServerHost
        val targetPort = if (usePlainLoopbackBridge) bridgePort else profile.serverPort

        val outbounds = JSONArray()
            .put(buildProxyOutbound(profile, globalBug, targetHost, targetPort))
            .put(directOutbound)
            .put(JSONObject().put("tag", "block").put("protocol", "blackhole"))
            .put(JSONObject().put("tag", "dns-out").put("protocol", "dns"))
        root.put("outbounds", outbounds)

        root.put("routing", buildRouting(settings, includeTunInbound, usePlainLoopbackBridge))
        return root.toString(2)
    }

    private fun requiresPlaintextLoopbackBridge(profile: VpnProfile, serverHost: String): Boolean {
        if (profile.tls != TlsMode.None) return false
        if (serverHost.equals("127.0.0.1", ignoreCase = true) ||
            serverHost.equals("localhost", ignoreCase = true) ||
            serverHost == "::1"
        ) {
            return false
        }
        return when (profile.protocol) {
            VpnProtocol.VLESS -> {
                val enc = profile.vlessEncryption.trim()
                enc.isEmpty() || enc.equals("none", ignoreCase = true)
            }
            VpnProtocol.Trojan -> true
            else -> false
        }
    }

    private fun allocateLoopbackPort(avoidPort: Int): Int {
        for (candidate in 10819..10849) {
            if (candidate == avoidPort) continue
            val free = runCatching {
                ServerSocket(candidate, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
            }.getOrNull()
            if (free != null && free > 0) return free
        }
        return runCatching {
            ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
        }.getOrDefault(10819)
    }

    fun normalizeVlessFlow(flow: String?, transport: TransportProtocol, tls: TlsMode): String {
        val clean = flow?.trim().orEmpty()
        if (clean.isEmpty() || clean.equals("none", ignoreCase = true)) return ""
        if (transport != TransportProtocol.TCP || tls == TlsMode.None) return ""
        return if (clean.equals("xtls-rprx-vision", ignoreCase = true)) "xtls-rprx-vision" else ""
    }

    private fun normalizeVmessSecurity(method: String?): String {
        val clean = method?.trim()?.lowercase().orEmpty()
        return if (clean in setOf("auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero")) {
            clean
        } else {
            "auto"
        }
    }

    /**
     * Xray-core v26+ flat outbound settings format (settings.vnext and settings.servers were removed in v26).
     */
    private fun buildProxyOutbound(
        profile: VpnProfile,
        globalBugHost: String?,
        connectHost: String,
        connectPort: Int
    ): JSONObject {
        val sni = profile.effectiveSni(globalBugHost)
        val hostHeader = profile.effectiveHostHeader(globalBugHost)

        val outbound = JSONObject().put("tag", "proxy")

        when (profile.protocol) {
            VpnProtocol.VLESS -> {
                val enc = profile.vlessEncryption.trim().ifBlank { "none" }
                val flatSettings = JSONObject()
                    .put("address", connectHost)
                    .put("port", connectPort)
                    .put("id", profile.uuid.trim())
                    .put("encryption", enc)
                    .put("level", 8)

                val validFlow = normalizeVlessFlow(profile.flow, profile.transport, profile.tls)
                if (validFlow.isNotEmpty()) {
                    flatSettings.put("flow", validFlow)
                }

                outbound.put("protocol", "vless")
                outbound.put("settings", flatSettings)
            }

            VpnProtocol.VMess -> {
                val flatSettings = JSONObject()
                    .put("address", connectHost)
                    .put("port", connectPort)
                    .put("id", profile.uuid.trim())
                    .put("security", normalizeVmessSecurity(profile.method))
                    .put("level", 8)

                outbound.put("protocol", "vmess")
                outbound.put("settings", flatSettings)
            }

            VpnProtocol.Trojan -> {
                val flatSettings = JSONObject()
                    .put("address", connectHost)
                    .put("port", connectPort)
                    .put("password", profile.password)
                    .put("level", 8)

                outbound.put("protocol", "trojan")
                outbound.put("settings", flatSettings)
            }

            VpnProtocol.Shadowsocks -> {
                val flatSettings = JSONObject()
                    .put("address", connectHost)
                    .put("port", connectPort)
                    .put("method", profile.method.ifBlank { "aes-256-gcm" })
                    .put("password", profile.password)
                    .put("level", 8)

                outbound.put("protocol", "shadowsocks")
                outbound.put("settings", flatSettings)
            }

            VpnProtocol.Hysteria2 -> {
                outbound.put("protocol", "hysteria")
                outbound.put(
                    "settings",
                    JSONObject()
                        .put("version", 2)
                        .put("address", connectHost)
                        .put("port", connectPort)
                )
            }
        }

        outbound.put("streamSettings", buildStreamSettings(profile, sni, hostHeader))
        return outbound
    }

    private fun buildStreamSettings(
        profile: VpnProfile,
        sni: String,
        hostHeader: String
    ): JSONObject {
        if (profile.protocol == VpnProtocol.Hysteria2) {
            val hyStream = JSONObject()
                .put("network", "hysteria")
                .put("security", "tls")
                .put(
                    "hysteriaSettings",
                    JSONObject()
                        .put("version", 2)
                        .put("auth", profile.password)
                )
                .put(
                    "tlsSettings",
                    JSONObject()
                        .put("serverName", sni)
                        .put("allowInsecure", profile.allowInsecure)
                        .put("alpn", JSONArray().put("h3"))
                )

            if (profile.obfsPassword.isNotBlank() && !profile.obfsType.equals("none", ignoreCase = true)) {
                val mask = JSONObject()
                    .put("type", "salamander")
                    .put("settings", JSONObject().put("password", profile.obfsPassword))
                hyStream.put("finalmask", JSONObject().put("udp", JSONArray().put(mask)))
            }
            return hyStream
        }

        val net = when (profile.transport) {
            TransportProtocol.WebSocket -> "ws"
            TransportProtocol.gRPC -> "grpc"
            TransportProtocol.HTTPUpgrade -> "httpupgrade"
            TransportProtocol.XHTTP -> "xhttp"
            TransportProtocol.TCP -> "tcp"
        }

        val security = when (profile.tls) {
            TlsMode.Reality -> "reality"
            TlsMode.TLS -> "tls"
            TlsMode.None -> "none"
        }

        val stream = JSONObject()
            .put("network", net)
            .put("security", security)

        if (profile.tls == TlsMode.TLS) {
            val tlsObj = JSONObject()
                .put("serverName", sni)
                .put("allowInsecure", profile.allowInsecure)

            val fp = profile.fingerprint.trim()
            if (fp.isNotEmpty() && !fp.equals("none", ignoreCase = true)) {
                tlsObj.put("fingerprint", fp)
            }

            val cleanAlpn = profile.alpn.trim()
            if (cleanAlpn.isNotEmpty() && !cleanAlpn.equals("none", ignoreCase = true)) {
                val arr = JSONArray()
                cleanAlpn.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach { arr.put(it) }
                if (arr.length() > 0) tlsObj.put("alpn", arr)
            } else if (profile.transport == TransportProtocol.WebSocket || profile.transport == TransportProtocol.HTTPUpgrade) {
                tlsObj.put("alpn", JSONArray().put("http/1.1"))
            } else if (profile.transport == TransportProtocol.gRPC) {
                tlsObj.put("alpn", JSONArray().put("h2"))
            }

            stream.put("tlsSettings", tlsObj)
        } else if (profile.tls == TlsMode.Reality) {
            val fp = profile.fingerprint.trim().let {
                if (it.isEmpty() || it.equals("none", ignoreCase = true)) "chrome" else it
            }
            stream.put(
                "realitySettings",
                JSONObject()
                    .put("serverName", sni)
                    .put("fingerprint", fp)
                    .put("publicKey", profile.realityPublicKey)
                    .put("shortId", profile.realityShortId)
            )
        }

        val extraHeaders = JSONObject()
        profile.customHeaders.forEach { (k, v) ->
            if (k.isNotBlank() && !k.equals("Host", ignoreCase = true)) {
                extraHeaders.put(k, v)
            }
        }

        when (profile.transport) {
            TransportProtocol.WebSocket -> {
                val wsObj = JSONObject()
                    .put("path", profile.path.ifBlank { "/" })
                if (hostHeader.isNotBlank()) {
                    wsObj.put("host", hostHeader)
                }
                if (extraHeaders.length() > 0) {
                    wsObj.put("headers", extraHeaders)
                }
                stream.put("wsSettings", wsObj)
            }
            TransportProtocol.gRPC -> {
                stream.put(
                    "grpcSettings",
                    JSONObject().put("serviceName", profile.serviceName)
                )
            }
            TransportProtocol.HTTPUpgrade -> {
                val huObj = JSONObject()
                    .put("path", profile.path.ifBlank { "/" })
                if (hostHeader.isNotBlank()) {
                    huObj.put("host", hostHeader)
                }
                if (extraHeaders.length() > 0) {
                    huObj.put("headers", extraHeaders)
                }
                stream.put("httpupgradeSettings", huObj)
            }
            TransportProtocol.XHTTP -> {
                val xhObj = JSONObject()
                    .put("path", profile.path.ifBlank { "/" })
                    .put("mode", "auto")
                if (hostHeader.isNotBlank()) {
                    xhObj.put("host", hostHeader)
                }
                stream.put("xhttpSettings", xhObj)
            }
            TransportProtocol.TCP -> {
                if (profile.headerType.equals("http", ignoreCase = true)) {
                    val reqHeaders = JSONObject()
                    if (hostHeader.isNotBlank()) {
                        val hostArr = JSONArray()
                        hostHeader.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach { hostArr.put(it) }
                        reqHeaders.put("Host", hostArr)
                    }
                    reqHeaders.put(
                        "User-Agent",
                        JSONArray().put("Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36")
                    )
                    reqHeaders.put("Accept-Encoding", JSONArray().put("gzip, deflate"))
                    reqHeaders.put("Connection", JSONArray().put("keep-alive"))
                    reqHeaders.put("Pragma", "no-cache")

                    val pathArr = JSONArray()
                    profile.path.ifBlank { "/" }.split(',').map { it.trim().ifBlank { "/" } }.forEach { pathArr.put(it) }

                    val headerObj = JSONObject()
                        .put("type", "http")
                        .put(
                            "request",
                            JSONObject()
                                .put("version", "1.1")
                                .put("method", "GET")
                                .put("path", pathArr)
                                .put("headers", reqHeaders)
                        )
                    stream.put("tcpSettings", JSONObject().put("header", headerObj))
                }
            }
        }

        return stream
    }

    private fun buildRouting(
        settings: AppSettings,
        includeTunInbound: Boolean,
        usePlainLoopbackBridge: Boolean
    ): JSONObject {
        val rules = JSONArray()

        if (usePlainLoopbackBridge) {
            rules.put(
                JSONObject()
                    .put("type", "field")
                    .put("inboundTag", JSONArray().put(PLAIN_BRIDGE_TAG))
                    .put("outboundTag", "direct")
            )
        }

        if (includeTunInbound) {
            rules.put(
                JSONObject()
                    .put("type", "field")
                    .put("inboundTag", JSONArray().put("tun"))
                    .put("port", "53")
                    .put("outboundTag", "dns-out")
            )
        }

        if (settings.bypassLanAndPrivate) {
            rules.put(
                JSONObject()
                    .put("type", "field")
                    .put(
                        "ip",
                        JSONArray()
                            .put("127.0.0.0/8")
                            .put("10.0.0.0/8")
                            .put("172.16.0.0/12")
                            .put("192.168.0.0/16")
                    )
                    .put("outboundTag", "direct")
            )
        }

        if (settings.blockAdsAndTrackers) {
            rules.put(
                JSONObject()
                    .put("type", "field")
                    .put(
                        "domain",
                        JSONArray()
                            .put("domain:doubleclick.net")
                            .put("domain:googlesyndication.com")
                            .put("domain:googleadservices.com")
                            .put("domain:adservice.google.com")
                    )
                    .put("outboundTag", "block")
            )
        }

        // Use "AsIs" so sniffed domains are sent directly through the encrypted proxy tunnel
        // without blocking on local ISP DNS (essential for zero-rated SNI / firewall networks).
        return JSONObject()
            .put("domainStrategy", "AsIs")
            .put("rules", rules)
    }
}
