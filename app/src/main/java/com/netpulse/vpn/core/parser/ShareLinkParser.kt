package com.netpulse.vpn.core.parser

import com.netpulse.vpn.core.model.TlsMode
import com.netpulse.vpn.core.model.TransportProtocol
import com.netpulse.vpn.core.model.VpnProfile
import com.netpulse.vpn.core.model.VpnProtocol
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.Base64

object ShareLinkParser {
    private val supportedPrefixes = listOf(
        "vless://", "vmess://", "trojan://", "ss://", "hy2://", "hysteria2://"
    )

    fun parseMany(rawInput: String, groupName: String = "Imported"): List<VpnProfile> {
        if (rawInput.isBlank()) return emptyList()
        var content = rawInput.trim()

        if (!startsWithSupported(content)) {
            tryDecodeBase64(content)?.let { decoded ->
                if (supportedPrefixes.any { decoded.contains(it, ignoreCase = true) }) {
                    content = decoded
                }
            }
        }

        return content.lineSequence()
            .map { it.trim() }
            .filter { startsWithSupported(it) }
            .mapNotNull { line ->
                runCatching { parseSingle(line).copy(group = groupName) }.getOrNull()
            }
            .toList()
    }

    fun parseSingle(rawUri: String): VpnProfile {
        val trimmed = rawUri.trim()
        require(trimmed.isNotEmpty()) { "Share link cannot be empty." }

        return when {
            trimmed.startsWith("vmess://", ignoreCase = true) -> parseVmess(trimmed)
            trimmed.startsWith("vless://", ignoreCase = true) -> parseVless(trimmed)
            trimmed.startsWith("trojan://", ignoreCase = true) -> parseTrojan(trimmed)
            trimmed.startsWith("ss://", ignoreCase = true) -> parseShadowsocks(trimmed)
            trimmed.startsWith("hy2://", ignoreCase = true) ||
                trimmed.startsWith("hysteria2://", ignoreCase = true) -> parseHysteria2(trimmed)
            else -> throw IllegalArgumentException("Unsupported VPN URI scheme.")
        }
    }

    fun toShareUri(profile: VpnProfile): String {
        check(!profile.isLocked) { "Locked (.npv) configurations cannot be exported as plain links." }
        val remark = urlEncode(profile.name)
        return when (profile.protocol) {
            VpnProtocol.VLESS -> buildStandardUri("vless", profile.uuid, profile, remark)
            VpnProtocol.Trojan -> buildStandardUri("trojan", profile.password, profile, remark)
            VpnProtocol.VMess -> buildVmessUri(profile)
            VpnProtocol.Shadowsocks -> buildShadowsocksUri(profile, remark)
            VpnProtocol.Hysteria2 -> buildHysteria2Uri(profile, remark)
        }
    }

    private fun parseVless(raw: String): VpnProfile {
        val (cleanUri, remark) = splitFragment(raw)
        val uri = URI(cleanUri)
        val q = parseQuery(uri.rawQuery)
        val rawFlow = q["flow"].orEmpty()
        val cleanFlow = if (rawFlow.equals("none", ignoreCase = true)) "" else rawFlow
        val enc = q["encryption"].orEmpty().ifBlank { "none" }

        val base = VpnProfile(
            name = remark.ifBlank { "VLESS-${uri.host}" },
            protocol = VpnProtocol.VLESS,
            uuid = urlDecode(uri.rawUserInfo.orEmpty()),
            serverAddress = uri.host.orEmpty(),
            serverPort = if (uri.port > 0) uri.port else 443,
            vlessEncryption = enc,
            flow = cleanFlow
        )
        return applyCommonParams(base, q, defaultTls = TlsMode.None)
    }

    private fun parseTrojan(raw: String): VpnProfile {
        val (cleanUri, remark) = splitFragment(raw)
        val uri = URI(cleanUri)
        val q = parseQuery(uri.rawQuery)

        val base = VpnProfile(
            name = remark.ifBlank { "Trojan-${uri.host}" },
            protocol = VpnProtocol.Trojan,
            password = urlDecode(uri.rawUserInfo.orEmpty()),
            serverAddress = uri.host.orEmpty(),
            serverPort = if (uri.port > 0) uri.port else 443,
            tls = TlsMode.TLS
        )
        return applyCommonParams(base, q, defaultTls = TlsMode.TLS)
    }

    private fun parseVmess(raw: String): VpnProfile {
        val payload = raw.substring("vmess://".length).trim()
        val decodedJson = if (!payload.contains("@")) tryDecodeBase64(payload) else null
        if (decodedJson != null && decodedJson.trimStart().startsWith("{")) {
            val obj = JSONObject(decodedJson)
            val host = obj.optString("add", "")
            val port = obj.optString("port", "443").toIntOrNull()?.takeIf { it > 0 } ?: 443
            val aid = obj.optString("aid", "0").toIntOrNull() ?: 0
            val net = obj.optString("net", "tcp")
            val hdrType = obj.optString("type", "none").ifBlank { "none" }
            val tlsStr = obj.optString("tls", "")
            val hostHdr = obj.optString("host", "")
            val sni = obj.optString("sni", "").ifBlank { hostHdr }
            val path = obj.optString("path", "/").ifBlank { "/" }

            return VpnProfile(
                name = obj.optString("ps", "").ifBlank { "VMess-$host" },
                protocol = VpnProtocol.VMess,
                serverAddress = host,
                serverPort = port,
                uuid = obj.optString("id", ""),
                alterId = aid,
                method = obj.optString("scy", "auto").ifBlank { "auto" },
                transport = parseTransport(net),
                headerType = hdrType,
                hostHeader = hostHdr,
                path = path,
                serviceName = obj.optString("path", ""),
                tls = if (tlsStr.equals("tls", ignoreCase = true)) TlsMode.TLS else TlsMode.None,
                sni = sni,
                fingerprint = obj.optString("fp", "chrome").ifBlank { "chrome" },
                alpn = obj.optString("alpn", "")
            )
        }

        val (cleanUri, remark) = splitFragment(raw)
        val uri = URI(cleanUri)
        val q = parseQuery(uri.rawQuery)
        val base = VpnProfile(
            name = remark.ifBlank { "VMess-${uri.host}" },
            protocol = VpnProtocol.VMess,
            uuid = urlDecode(uri.rawUserInfo.orEmpty()),
            serverAddress = uri.host.orEmpty(),
            serverPort = if (uri.port > 0) uri.port else 443,
            method = "auto"
        )
        return applyCommonParams(base, q, defaultTls = TlsMode.None)
    }

    private fun parseShadowsocks(raw: String): VpnProfile {
        val (withoutFrag, remark) = splitFragment(raw)
        var body = withoutFrag.substring("ss://".length)
        val qIdx = body.indexOf('?')
        if (qIdx >= 0) body = body.substring(0, qIdx)

        val userInfo: String
        val hostPart: String
        if (body.contains('@')) {
            val atIdx = body.lastIndexOf('@')
            val rawUser = body.substring(0, atIdx)
            hostPart = body.substring(atIdx + 1)
            val decoded = tryDecodeBase64(rawUser)
            userInfo = if (decoded != null && decoded.contains(':')) decoded else urlDecode(rawUser)
        } else {
            val fullDecoded = tryDecodeBase64(body)
                ?: throw IllegalArgumentException("Invalid Shadowsocks Base64 URI.")
            val atIdx = fullDecoded.lastIndexOf('@')
            require(atIdx > 0) { "Invalid Shadowsocks URI structure." }
            userInfo = fullDecoded.substring(0, atIdx)
            hostPart = fullDecoded.substring(atIdx + 1)
        }

        val colonIdx = userInfo.indexOf(':')
        require(colonIdx > 0) { "Missing Shadowsocks cipher:password." }
        val method = userInfo.substring(0, colonIdx)
        val password = userInfo.substring(colonIdx + 1)
        val hostUri = URI("http://$hostPart")

        return VpnProfile(
            name = remark.ifBlank { "SS-${hostUri.host}" },
            protocol = VpnProtocol.Shadowsocks,
            serverAddress = hostUri.host.orEmpty(),
            serverPort = if (hostUri.port > 0) hostUri.port else 8388,
            method = method,
            password = password,
            tls = TlsMode.None,
            transport = TransportProtocol.TCP
        )
    }

    private fun parseHysteria2(raw: String): VpnProfile {
        val normalized = if (raw.startsWith("hy2://", ignoreCase = true)) {
            "hysteria2://" + raw.substring("hy2://".length)
        } else raw

        val (cleanUri, remark) = splitFragment(normalized)
        val uri = URI(cleanUri)
        val q = parseQuery(uri.rawQuery)
        val insecure = q["insecure"].orEmpty().ifBlank { q["allowinsecure"].orEmpty() }

        return VpnProfile(
            name = remark.ifBlank { "HY2-${uri.host}" },
            protocol = VpnProtocol.Hysteria2,
            password = urlDecode(uri.rawUserInfo.orEmpty()),
            serverAddress = uri.host.orEmpty(),
            serverPort = if (uri.port > 0) uri.port else 443,
            tls = TlsMode.TLS,
            sni = q["sni"].orEmpty().ifBlank { uri.host.orEmpty() },
            allowInsecure = insecure == "1" || insecure.equals("true", ignoreCase = true),
            alpn = q["alpn"].orEmpty().ifBlank { "h3" },
            obfsType = q["obfs"].orEmpty(),
            obfsPassword = q["obfs-password"].orEmpty()
        )
    }

    private fun applyCommonParams(
        base: VpnProfile,
        q: Map<String, String>,
        defaultTls: TlsMode
    ): VpnProfile {
        val transport = parseTransport(q["type"].orEmpty())
        val tls = when (q["security"].orEmpty().lowercase()) {
            "tls", "xtls" -> TlsMode.TLS
            "reality" -> TlsMode.Reality
            "none" -> TlsMode.None
            else -> defaultTls
        }
        val sni = q["sni"].orEmpty().ifBlank { q["peer"].orEmpty() }
        val path = q["path"].orEmpty().ifBlank { "/" }
        val hdrType = q["headertype"].orEmpty().ifBlank { "none" }
        val insecure = q["allowinsecure"].orEmpty().ifBlank { q["insecure"].orEmpty() }

        return base.copy(
            transport = transport,
            headerType = hdrType,
            tls = tls,
            sni = sni,
            hostHeader = q["host"].orEmpty(),
            path = path,
            serviceName = q["servicename"].orEmpty(),
            fingerprint = q["fp"].orEmpty().ifBlank { "chrome" },
            alpn = q["alpn"].orEmpty(),
            realityPublicKey = q["pbk"].orEmpty(),
            realityShortId = q["sid"].orEmpty(),
            allowInsecure = insecure == "1" || insecure.equals("true", ignoreCase = true)
        )
    }

    private fun buildStandardUri(scheme: String, cred: String, p: VpnProfile, remark: String): String {
        val params = mutableListOf("type=${toTransportParam(p.transport)}")
        if (p.protocol == VpnProtocol.VLESS) {
            params += "encryption=${urlEncode(p.vlessEncryption.ifBlank { "none" })}"
        }
        val sec = when (p.tls) {
            TlsMode.Reality -> "reality"
            TlsMode.TLS -> "tls"
            TlsMode.None -> "none"
        }
        params += "security=$sec"
        if (p.headerType.isNotBlank() && !p.headerType.equals("none", ignoreCase = true)) {
            params += "headerType=${urlEncode(p.headerType)}"
        }
        if (p.sni.isNotBlank()) params += "sni=${urlEncode(p.sni)}"
        if (p.hostHeader.isNotBlank()) params += "host=${urlEncode(p.hostHeader)}"
        if ((p.transport == TransportProtocol.WebSocket ||
                p.transport == TransportProtocol.HTTPUpgrade ||
                p.transport == TransportProtocol.XHTTP ||
                (p.transport == TransportProtocol.TCP && p.headerType.equals("http", ignoreCase = true))) && p.path.isNotBlank()
        ) {
            params += "path=${urlEncode(p.path)}"
        }
        if (p.transport == TransportProtocol.gRPC && p.serviceName.isNotBlank()) {
            params += "serviceName=${urlEncode(p.serviceName)}"
        }
        if (p.flow.isNotBlank() && !p.flow.equals("none", ignoreCase = true)) {
            params += "flow=${urlEncode(p.flow)}"
        }
        if (p.fingerprint.isNotBlank() && !p.fingerprint.equals("none", ignoreCase = true)) {
            params += "fp=${urlEncode(p.fingerprint)}"
        }
        if (p.alpn.isNotBlank() && !p.alpn.equals("none", ignoreCase = true)) {
            params += "alpn=${urlEncode(p.alpn)}"
        }
        if (p.tls == TlsMode.Reality) {
            if (p.realityPublicKey.isNotBlank()) params += "pbk=${urlEncode(p.realityPublicKey)}"
            if (p.realityShortId.isNotBlank()) params += "sid=${urlEncode(p.realityShortId)}"
        }
        if (p.allowInsecure) params += "allowInsecure=1"
        return "$scheme://${urlEncode(cred)}@${p.serverAddress}:${p.serverPort}?${params.joinToString("&")}#$remark"
    }

    private fun buildVmessUri(p: VpnProfile): String {
        val obj = JSONObject().apply {
            put("v", "2")
            put("ps", p.name)
            put("add", p.serverAddress)
            put("port", p.serverPort.toString())
            put("id", p.uuid)
            put("aid", p.alterId.toString())
            put("scy", p.method.ifBlank { "auto" })
            put("net", toTransportParam(p.transport))
            put("type", p.headerType.ifBlank { "none" })
            put("host", p.hostHeader)
            put("path", if (p.transport == TransportProtocol.gRPC) p.serviceName else p.path)
            put("tls", if (p.tls == TlsMode.TLS) "tls" else "")
            put("sni", p.sni)
            put("alpn", if (p.alpn.equals("none", ignoreCase = true)) "" else p.alpn)
            put("fp", if (p.fingerprint.equals("none", ignoreCase = true)) "" else p.fingerprint)
        }
        val b64 = Base64.getEncoder().encodeToString(obj.toString().toByteArray(StandardCharsets.UTF_8))
        return "vmess://$b64"
    }

    private fun buildShadowsocksUri(p: VpnProfile, remark: String): String {
        val raw = "${p.method}:${p.password}".toByteArray(StandardCharsets.UTF_8)
        val b64 = Base64.getUrlEncoder().withoutPadding().encodeToString(raw)
        return "ss://$b64@${p.serverAddress}:${p.serverPort}#$remark"
    }

    private fun buildHysteria2Uri(p: VpnProfile, remark: String): String {
        val qp = mutableListOf<String>()
        if (p.sni.isNotBlank()) qp += "sni=${urlEncode(p.sni)}"
        if (p.allowInsecure) qp += "insecure=1"
        if (p.obfsType.isNotBlank()) {
            qp += "obfs=${urlEncode(p.obfsType)}"
            if (p.obfsPassword.isNotBlank()) qp += "obfs-password=${urlEncode(p.obfsPassword)}"
        }
        val query = if (qp.isEmpty()) "" else "?" + qp.joinToString("&")
        return "hy2://${urlEncode(p.password)}@${p.serverAddress}:${p.serverPort}$query#$remark"
    }

    private fun parseTransport(net: String): TransportProtocol = when (net.lowercase()) {
        "ws", "websocket" -> TransportProtocol.WebSocket
        "grpc" -> TransportProtocol.gRPC
        "httpupgrade" -> TransportProtocol.HTTPUpgrade
        "xhttp", "splithttp" -> TransportProtocol.XHTTP
        else -> TransportProtocol.TCP
    }

    private fun toTransportParam(t: TransportProtocol): String = when (t) {
        TransportProtocol.WebSocket -> "ws"
        TransportProtocol.gRPC -> "grpc"
        TransportProtocol.HTTPUpgrade -> "httpupgrade"
        TransportProtocol.XHTTP -> "xhttp"
        TransportProtocol.TCP -> "tcp"
    }

    private fun startsWithSupported(s: String): Boolean =
        supportedPrefixes.any { s.startsWith(it, ignoreCase = true) }

    private fun splitFragment(raw: String): Pair<String, String> {
        val idx = raw.indexOf('#')
        val rawUriPart = if (idx < 0) raw else raw.substring(0, idx)
        val remarkPart = if (idx < 0) "" else urlDecode(raw.substring(idx + 1))
        val safeUriPart = rawUriPart.trim()
            .replace(" ", "%20")
            .replace("|", "%7C")
        return safeUriPart to remarkPart
    }

    private fun parseQuery(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val map = LinkedHashMap<String, String>()
        for (part in rawQuery.split('&')) {
            if (part.isBlank()) continue
            val eq = part.indexOf('=')
            if (eq > 0) {
                val k = urlDecode(part.substring(0, eq)).lowercase()
                val v = urlDecode(part.substring(eq + 1))
                map[k] = v
            }
        }
        return map
    }

    private fun urlDecode(s: String): String =
        runCatching { URLDecoder.decode(s, StandardCharsets.UTF_8.name()) }.getOrDefault(s)

    private fun urlEncode(s: String): String =
        URLEncoder.encode(s, StandardCharsets.UTF_8.name()).replace("+", "%20")

    fun tryDecodeBase64(input: String): String? {
        return runCatching {
            var clean = input.trim()
                .replace('-', '+')
                .replace('_', '/')
                .replace("\r", "")
                .replace("\n", "")
            when (clean.length % 4) {
                2 -> clean += "=="
                3 -> clean += "="
            }
            val bytes = Base64.getDecoder().decode(clean)
            String(bytes, StandardCharsets.UTF_8)
        }.getOrNull()
    }
}
