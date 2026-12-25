package com.netpulse.vpn

import com.netpulse.vpn.core.config.XrayConfigBuilder
import com.netpulse.vpn.core.model.AppSettings
import com.netpulse.vpn.core.model.TlsMode
import com.netpulse.vpn.core.model.TransportProtocol
import com.netpulse.vpn.core.model.VpnProtocol
import com.netpulse.vpn.core.parser.ShareLinkParser
import com.netpulse.vpn.core.security.LockedConfigCrypto
import com.netpulse.vpn.core.security.LockedConfigOptions
import com.netpulse.vpn.core.tools.NetModTools
import com.netpulse.vpn.core.tools.PayloadInjectionMode
import com.netpulse.vpn.core.tools.PayloadRequest
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.Base64

class CoreEngineTest {

    @Test
    fun parseVlessWebSocketFlowNone_stripsFlowAndSetsCloudflareHttp11Alpn() {
        val link = "vless://15684f9c-dcfa-4592-98b9-0094879907ed@141.193.213.21:443?encryption=none&flow=none&security=tls&sni=meetzoom.errorsudo.dev&type=ws&host=meetzoom.errorsudo.dev&path=%2F#D%20Zoom-spw"
        val profile = ShareLinkParser.parseSingle(link)

        assertEquals("D Zoom-spw", profile.name)
        assertEquals(VpnProtocol.VLESS, profile.protocol)
        assertEquals(TransportProtocol.WebSocket, profile.transport)
        assertEquals(TlsMode.TLS, profile.tls)
        assertEquals("", profile.flow)

        // Even if Flow was saved as "none", XrayConfigBuilder must omit flow and set ALPN http/1.1
        val json = JSONObject(XrayConfigBuilder.build(profile.copy(flow = "none"), AppSettings()))
        val inbounds = json.getJSONArray("inbounds")
        assertEquals("tun", inbounds.getJSONObject(0).getString("protocol"))

        val proxyOutbound = json.getJSONArray("outbounds").getJSONObject(0)
        val userObj = proxyOutbound.getJSONObject("settings")
            .getJSONArray("vnext").getJSONObject(0)
            .getJSONArray("users").getJSONObject(0)
        assertFalse(userObj.has("flow"))

        val alpn = proxyOutbound.getJSONObject("streamSettings")
            .getJSONObject("tlsSettings")
            .getJSONArray("alpn").getString(0)
        assertEquals("http/1.1", alpn)
    }

    @Test
    fun parseBase64Subscription_parsesAllFiveProtocols() {
        val vmessJson = """{"v":"2","ps":"JP-VMess","add":"jp.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","host":"cdn.jp.net","path":"/ws","tls":"tls","sni":"cdn.jp.net"}"""
        val vmess = "vmess://" + Base64.getEncoder().encodeToString(vmessJson.toByteArray(StandardCharsets.UTF_8))
        val vless = "vless://22222222-2222-3333-4444-555555555555@sg.example.com:443?type=tcp&security=reality&sni=www.microsoft.com&pbk=PubKey1&sid=ab12&flow=xtls-rprx-vision#SG-Reality"
        val trojan = "trojan://pass123@de.example.com:443?type=grpc&security=tls&serviceName=grpcTun#DE-Trojan"
        val ssCred = Base64.getUrlEncoder().withoutPadding().encodeToString("aes-256-gcm:ssSecret".toByteArray())
        val ss = "ss://$ssCred@us.example.com:8388#US-SS"
        val hy2 = "hy2://hy2Pass@in.example.com:8443?sni=in.example.com&obfs=salamander&obfs-password=obfsKey#IN-HY2"

        val subPayload = Base64.getEncoder().encodeToString(
            listOf(vmess, vless, trojan, ss, hy2).joinToString("\n").toByteArray(StandardCharsets.UTF_8)
        )

        val list = ShareLinkParser.parseMany(subPayload, "VIP-Sub")
        assertEquals(5, list.size)
        assertTrue(list.any { it.protocol == VpnProtocol.Hysteria2 && it.obfsPassword == "obfsKey" })
    }

    @Test
    fun lockedConfigCrypto_encryptsAndDecryptsWindowsCompatibleNpvFormat() {
        val original = ShareLinkParser.parseSingle(
            "trojan://topSecret@vip.spw.lk:443?type=ws&security=tls&sni=zoom.us#VIP-Node"
        )
        val locked = LockedConfigCrypto.exportLockedConfig(
            original,
            LockedConfigOptions(
                password = "spw2026",
                author = "SPW-SL",
                note = "Cross-Platform Config",
                hardwareIdLock = "DEV-1234"
            )
        )

        assertTrue(locked.startsWith("npv://"))
        assertFalse(locked.contains("vip.spw.lk"))
        assertFalse(locked.contains("topSecret"))

        val unlocked = LockedConfigCrypto.importLockedConfig(locked, "spw2026", "DEV-1234")
        assertTrue(unlocked.isLocked)
        assertEquals("🔒 Locked Config Endpoint", unlocked.displayEndpoint)
        assertEquals("vip.spw.lk", unlocked.serverAddress)
    }

    @Test
    fun payloadGenerator_generatesExpectedFrontInjectTemplate() {
        val text = NetModTools.generatePayload(
            PayloadRequest(bugHost = "zoom.us", path = "/", mode = PayloadInjectionMode.FRONT_INJECT)
        )
        assertTrue(text.contains("Host: zoom.us[crlf]"))
        assertTrue(text.contains("X-Online-Host: zoom.us[crlf]"))
    }
}
