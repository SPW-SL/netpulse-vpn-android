package com.netpulse.vpn

import com.netpulse.vpn.core.config.XrayConfigBuilder
import com.netpulse.vpn.core.model.AppSettings
import com.netpulse.vpn.core.model.PhysicalNetworkType
import com.netpulse.vpn.core.model.TlsMode
import com.netpulse.vpn.core.model.TransportProtocol
import com.netpulse.vpn.core.model.VpnProtocol
import com.netpulse.vpn.core.parser.ShareLinkParser
import com.netpulse.vpn.core.security.LockedConfigCrypto
import com.netpulse.vpn.core.security.LockedConfigOptions
import com.netpulse.vpn.core.tools.NetModTools
import com.netpulse.vpn.core.tools.PayloadInjectionMode
import com.netpulse.vpn.core.tools.PayloadRequest
import com.netpulse.vpn.core.update.AppUpdater
import com.netpulse.vpn.core.update.ReleaseAssetItem
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.Base64

class CoreEngineTest {

    @Test
    fun parseVlessWebSocketFlowNone_usesXray26FlatSettingsAndValidatesAgainstXrayBinary() {
        val link = "vless://15684f9c-dcfa-4592-98b9-0094879907ed@141.193.213.21:443?encryption=none&flow=none&security=tls&sni=meetzoom.errorsudo.dev&type=ws&host=meetzoom.errorsudo.dev&path=%2F#D%20Zoom-spw"
        val profile = ShareLinkParser.parseSingle(link)

        assertEquals("D Zoom-spw", profile.name)
        assertEquals(VpnProtocol.VLESS, profile.protocol)
        assertEquals(TransportProtocol.WebSocket, profile.transport)
        assertEquals(TlsMode.TLS, profile.tls)
        assertEquals("", profile.flow)

        // Verify Xray v26+ flat outbound settings (no legacy settings.vnext)
        val rawConfig = XrayConfigBuilder.build(profile.copy(flow = "none"), AppSettings(blockAdsAndTrackers = true))
        val json = JSONObject(rawConfig)
        val inbounds = json.getJSONArray("inbounds")
        assertEquals("socks", inbounds.getJSONObject(0).getString("protocol"))
        assertEquals("tun", inbounds.getJSONObject(1).getString("protocol"))
        assertEquals("AsIs", json.getJSONObject("routing").getString("domainStrategy"))

        val proxyOutbound = json.getJSONArray("outbounds").getJSONObject(0)
        val flatSettings = proxyOutbound.getJSONObject("settings")
        assertFalse(flatSettings.has("vnext"))
        assertEquals("141.193.213.21", flatSettings.getString("address"))
        assertEquals(443, flatSettings.getInt("port"))
        assertEquals("15684f9c-dcfa-4592-98b9-0094879907ed", flatSettings.getString("id"))
        assertFalse(flatSettings.has("flow"))

        val stream = proxyOutbound.getJSONObject("streamSettings")
        assertEquals("http/1.1", stream.getJSONObject("tlsSettings").getJSONArray("alpn").getString(0))
        assertEquals("meetzoom.errorsudo.dev", stream.getJSONObject("wsSettings").getString("host"))

        validateWithLocalXrayBinaryIfPresent(rawConfig, "VLESS_WS_TLS")
    }

    @Test
    fun plainHttpVlessAndTcpHeaderHttp_bridgesViaLoopbackAndPassesXray26Validation() {
        val plainWsLink = "vless://c92be24f-b4f6-44f9-cb6b-cac54bfd2900@meetzoom.errorsudo.dev:8443?encryption=none&security=none&type=ws&host=m.youtube.com&path=%2F#A260-atpk5cov"
        val profile = ShareLinkParser.parseSingle(plainWsLink)
        assertEquals(TlsMode.None, profile.tls)
        assertEquals("m.youtube.com", profile.hostHeader)

        val rawConfig = XrayConfigBuilder.build(profile, AppSettings())
        val json = JSONObject(rawConfig)

        // Verify proxy outbound points to 127.0.0.1 loopback bridge and dokodemo-door points to real server
        val proxyOutbound = json.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("127.0.0.1", proxyOutbound.getJSONObject("settings").getString("address"))
        assertEquals("m.youtube.com", proxyOutbound.getJSONObject("streamSettings").getJSONObject("wsSettings").getString("host"))

        val inbounds = json.getJSONArray("inbounds")
        val bridgeInbound = inbounds.getJSONObject(inbounds.length() - 1)
        assertEquals("plain-bridge-in", bridgeInbound.getString("tag"))
        assertEquals("dokodemo-door", bridgeInbound.getString("protocol"))
        assertEquals("meetzoom.errorsudo.dev", bridgeInbound.getJSONObject("settings").getString("address"))
        assertEquals(8443, bridgeInbound.getJSONObject("settings").getInt("port"))

        validateWithLocalXrayBinaryIfPresent(rawConfig, "PLAIN_HTTP_VLESS_WS")

        // Also verify TCP headerType=http + fingerprint=none
        val tcpHttpProfile = profile.copy(
            transport = TransportProtocol.TCP,
            headerType = "http",
            tls = TlsMode.None,
            fingerprint = "none"
        )
        val tcpHttpCfg = XrayConfigBuilder.build(tcpHttpProfile, AppSettings())
        validateWithLocalXrayBinaryIfPresent(tcpHttpCfg, "PLAIN_TCP_HEADER_HTTP")
    }

    @Test
    fun appUpdater_comparesVersionsAndSelectsBestAbiApk() {
        assertTrue(AppUpdater.isRemoteNewer("1.0.1", "v1.0.2"))
        assertTrue(AppUpdater.isRemoteNewer("1.0.2", "v1.1.0"))
        assertFalse(AppUpdater.isRemoteNewer("1.0.2", "v1.0.2"))
        assertFalse(AppUpdater.isRemoteNewer("1.0.2", "v1.0.1"))

        val assets = listOf(
            ReleaseAssetItem("NetPulseVPN-android-arm64-v8a.apk", "https://example.com/arm64.apk", 31_000_000L),
            ReleaseAssetItem("NetPulseVPN-android-armeabi-v7a.apk", "https://example.com/v7a.apk", 32_000_000L),
            ReleaseAssetItem("NetPulseVPN-android-universal.apk", "https://example.com/uni.apk", 71_000_000L)
        )
        assertEquals(
            "NetPulseVPN-android-arm64-v8a.apk",
            AppUpdater.selectBestApkAsset(assets, listOf("arm64-v8a", "armeabi-v7a"))?.name
        )
        assertEquals(
            "NetPulseVPN-android-universal.apk",
            AppUpdater.selectBestApkAsset(assets, listOf("x86_64"))?.name
        )
    }

    @Test
    fun parseBase64Subscription_allFiveProtocolsPassXray26Validation() {
        val vmessJson = """{"v":"2","ps":"JP-VMess","add":"jp.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","host":"cdn.jp.net","path":"/ws","tls":"tls","sni":"cdn.jp.net"}"""
        val vmess = "vmess://" + Base64.getEncoder().encodeToString(vmessJson.toByteArray(StandardCharsets.UTF_8))
        val vless = "vless://22222222-2222-3333-4444-555555555555@sg.example.com:443?type=tcp&security=reality&sni=www.microsoft.com&pbk=m6-7K8p9Q0r1S2t3U4v5W6x7Y8z9A0b1C2d3E4f5G6g&sid=ab12&flow=xtls-rprx-vision#SG-Reality"
        val trojan = "trojan://pass123@de.example.com:443?type=grpc&security=tls&serviceName=grpcTun#DE-Trojan"
        val ssCred = Base64.getUrlEncoder().withoutPadding().encodeToString("aes-256-gcm:ssSecret".toByteArray())
        val ss = "ss://$ssCred@us.example.com:8388#US-SS"
        val hy2 = "hy2://hy2Pass@in.example.com:8443?sni=in.example.com&obfs=salamander&obfs-password=obfsKey#IN-HY2"
        val xhttp = "vless://22222222-2222-3333-4444-555555555555@xh.example.com:443?type=xhttp&security=tls&sni=xh.example.com&path=%2Fxhttp#XH-Node"

        val subPayload = Base64.getEncoder().encodeToString(
            listOf(vmess, vless, trojan, ss, hy2, xhttp).joinToString("\n").toByteArray(StandardCharsets.UTF_8)
        )

        val list = ShareLinkParser.parseMany(subPayload, "VIP-Sub")
        assertEquals(6, list.size)

        val settings = AppSettings(enableGlobalBugHost = true, globalBugHostSni = "zoom.us")
        for (p in list) {
            val cfg = XrayConfigBuilder.build(p, settings)
            validateWithLocalXrayBinaryIfPresent(cfg, p.name)
        }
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

    @Test
    fun networkAutoSwitch_resolvesWifiAndMobileDataProfilesAccurately() {
        val wifiLink = ShareLinkParser.parseSingle(
            "vless://11111111-2222-3333-4444-555555555555@wifi.example.com:443?type=ws&security=tls&sni=slt.zoom.us#SLT-WiFi-Link"
        )
        val dataLink = ShareLinkParser.parseSingle(
            "vless://22222222-2222-3333-4444-555555555555@data.example.com:443?type=ws&security=tls&sni=mobile.zoom.us#Mobile-Data-Link"
        )
        val profiles = listOf(wifiLink, dataLink)

        val disabledSettings = AppSettings(
            enableNetworkAutoSwitch = false,
            wifiProfileId = wifiLink.id,
            mobileDataProfileId = dataLink.id
        ).sanitized()
        assertNull(disabledSettings.resolveAutoSwitchProfile(PhysicalNetworkType.WIFI, profiles))
        assertNull(disabledSettings.resolveAutoSwitchProfile(PhysicalNetworkType.MOBILE_DATA, profiles))

        val enabledSettings = disabledSettings.copy(enableNetworkAutoSwitch = true).sanitized()
        assertEquals(
            "SLT-WiFi-Link",
            enabledSettings.resolveAutoSwitchProfile(PhysicalNetworkType.WIFI, profiles)?.name
        )
        assertEquals(
            "Mobile-Data-Link",
            enabledSettings.resolveAutoSwitchProfile(PhysicalNetworkType.MOBILE_DATA, profiles)?.name
        )
        assertNull(enabledSettings.resolveAutoSwitchProfile(PhysicalNetworkType.OTHER, profiles))
    }

    private fun validateWithLocalXrayBinaryIfPresent(configJson: String, label: String) {
        val xrayBin = File("/tmp/xray26/xray")
        if (!xrayBin.exists()) return
        val tempCfg = File.createTempFile("npv_xray26_", ".json")
        try {
            tempCfg.writeText(configJson)
            val proc = ProcessBuilder(xrayBin.absolutePath, "run", "-test", "-c", tempCfg.absolutePath)
                .redirectErrorStream(true)
                .start()
            val out = proc.inputStream.bufferedReader().readText()
            val code = proc.waitFor()
            assertTrue("Xray 26.12.22 rejected config [$label] (code=$code):\n$out\n$configJson", code == 0)
        } finally {
            tempCfg.delete()
        }
    }
}
