package com.netpulse.vpn.core.config

import com.netpulse.vpn.core.model.AppSettings
import com.netpulse.vpn.core.model.TlsMode
import com.netpulse.vpn.core.model.TransportProtocol
import com.netpulse.vpn.core.model.VpnProfile
import com.netpulse.vpn.core.model.VpnProtocol
import org.json.JSONArray
import org.json.JSONObject

object XrayConfigBuilder {

    fun build(
        profile: VpnProfile,
        settings: AppSettings,
        includeTunInbound: Boolean = true,
        vpnMtu: Int = 1500
    ): String {
        val globalBug = if (settings.enableGlobalBugHost) settings.globalBugHostSni else null
        val root = JSONObject()

        root.put("log", JSONObject().put("loglevel", "warning"))
        root.put("stats", JSONObject())
        root.put(
            "policy",
            JSONObject().put(
                "system",
                JSONObject()
                    .put("statsOutboundUplink", true)
                    .put("statsOutboundDownlink", true)
            )
        )

        root.put(
            "dns",
            JSONObject().put(
                "servers",
                JSONArray()
                    .put(settings.primaryDns.trim().ifBlank { "1.1.1.1" })
                    .put(settings.secondaryDns.trim().ifBlank { "8.8.8.8" })
            )
        )

        val inbounds = JSONArray()
        if (includeTunInbound) {
            inbounds.put(
                JSONObject()
                    .put("tag", "tun")
                    .put("protocol", "tun")
                    .put(
                        "settings",
                        JSONObject()
                            .put("name", "xray0")
                            .put("MTU", vpnMtu)
                    )
                    .put(
                        "sniffing",
                        JSONObject()
                            .put("enabled", true)
                            .put("destOverride", JSONArray().put("http").put("tls"))
                    )
            )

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
                    )
                    .put(
                        "sniffing",
                        JSONObject()
                            .put("enabled", true)
                            .put("destOverride", JSONArray().put("http").put("tls"))
                    )
            )
        }
        root.put("inbounds", inbounds)

        val outbounds = JSONArray()
            .put(buildProxyOutbound(profile, globalBug))
            .put(JSONObject().put("tag", "direct").put("protocol", "freedom"))
            .put(JSONObject().put("tag", "block").put("protocol", "blackhole"))
            .put(JSONObject().put("tag", "dns-out").put("protocol", "dns"))
        root.put("outbounds", outbounds)

        root.put("routing", buildRouting(settings, includeTunInbound))
        return root.toString(2)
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

    private fun buildProxyOutbound(profile: VpnProfile, globalBugHost: String?): JSONObject {
        val serverHost = profile.effectiveServerAddress(globalBugHost)
        val sni = profile.effectiveSni(globalBugHost)
        val hostHeader = profile.effectiveHostHeader(globalBugHost)

        val outbound = JSONObject().put("tag", "proxy")

        when (profile.protocol) {
            VpnProtocol.VLESS -> {
                val userObj = JSONObject()
                    .put("id", profile.uuid)
                    .put("encryption", "none")
                val validFlow = normalizeVlessFlow(profile.flow, profile.transport, profile.tls)
                if (validFlow.isNotEmpty()) {
                    userObj.put("flow", validFlow)
                }

                outbound.put("protocol", "vless")
                outbound.put(
                    "settings",
                    JSONObject().put(
                        "vnext",
                        JSONArray().put(
                            JSONObject()
                                .put("address", serverHost)
                                .put("port", profile.serverPort)
                                .put("users", JSONArray().put(userObj))
                        )
                    )
                )
            }

            VpnProtocol.VMess -> {
                val userObj = JSONObject()
                    .put("id", profile.uuid)
                    .put("alterId", profile.alterId)
                    .put("security", normalizeVmessSecurity(profile.method))

                outbound.put("protocol", "vmess")
                outbound.put(
                    "settings",
                    JSONObject().put(
                        "vnext",
                        JSONArray().put(
                            JSONObject()
                                .put("address", serverHost)
                                .put("port", profile.serverPort)
                                .put("users", JSONArray().put(userObj))
                        )
                    )
                )
            }

            VpnProtocol.Trojan -> {
                outbound.put("protocol", "trojan")
                outbound.put(
                    "settings",
                    JSONObject().put(
                        "servers",
                        JSONArray().put(
                            JSONObject()
                                .put("address", serverHost)
                                .put("port", profile.serverPort)
                                .put("password", profile.password)
                        )
                    )
                )
            }

            VpnProtocol.Shadowsocks -> {
                outbound.put("protocol", "shadowsocks")
                outbound.put(
                    "settings",
                    JSONObject().put(
                        "servers",
                        JSONArray().put(
                            JSONObject()
                                .put("address", serverHost)
                                .put("port", profile.serverPort)
                                .put("method", profile.method.ifBlank { "aes-256-gcm" })
                                .put("password", profile.password)
                        )
                    )
                )
            }

            VpnProtocol.Hysteria2 -> {
                outbound.put("protocol", "hysteria")
                outbound.put(
                    "settings",
                    JSONObject()
                        .put("version", 2)
                        .put("address", serverHost)
                        .put("port", profile.serverPort)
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
                .put("fingerprint", profile.fingerprint.ifBlank { "chrome" })

            if (profile.alpn.isNotBlank()) {
                val arr = JSONArray()
                profile.alpn.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach { arr.put(it) }
                tlsObj.put("alpn", arr)
            } else if (profile.transport == TransportProtocol.WebSocket || profile.transport == TransportProtocol.HTTPUpgrade) {
                tlsObj.put("alpn", JSONArray().put("http/1.1"))
            } else if (profile.transport == TransportProtocol.gRPC) {
                tlsObj.put("alpn", JSONArray().put("h2"))
            }

            stream.put("tlsSettings", tlsObj)
        } else if (profile.tls == TlsMode.Reality) {
            stream.put(
                "realitySettings",
                JSONObject()
                    .put("serverName", sni)
                    .put("fingerprint", profile.fingerprint.ifBlank { "chrome" })
                    .put("publicKey", profile.realityPublicKey)
                    .put("shortId", profile.realityShortId)
            )
        }

        val headers = JSONObject()
        if (hostHeader.isNotBlank()) headers.put("Host", hostHeader)
        profile.customHeaders.forEach { (k, v) ->
            if (k.isNotBlank()) headers.put(k, v)
        }

        when (profile.transport) {
            TransportProtocol.WebSocket -> {
                stream.put(
                    "wsSettings",
                    JSONObject()
                        .put("path", profile.path.ifBlank { "/" })
                        .put("headers", headers)
                )
            }
            TransportProtocol.gRPC -> {
                stream.put(
                    "grpcSettings",
                    JSONObject().put("serviceName", profile.serviceName)
                )
            }
            TransportProtocol.HTTPUpgrade -> {
                stream.put(
                    "httpupgradeSettings",
                    JSONObject()
                        .put("host", hostHeader)
                        .put("path", profile.path.ifBlank { "/" })
                )
            }
            TransportProtocol.TCP -> Unit
        }

        return stream
    }

    private fun buildRouting(settings: AppSettings, includeTunInbound: Boolean): JSONObject {
        val rules = JSONArray()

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

        return JSONObject()
            .put("domainStrategy", "IPIfNonMatch")
            .put("rules", rules)
    }
}
