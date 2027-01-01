package com.netpulse.vpn

import com.netpulse.vpn.core.config.XrayConfigBuilder
import com.netpulse.vpn.core.model.AppSettings
import com.netpulse.vpn.core.model.PhysicalNetworkType
import com.netpulse.vpn.core.model.TlsMode
import com.netpulse.vpn.core.model.TransportProtocol
import com.netpulse.vpn.core.model.VpnProtocol
import com.netpulse.vpn.core.network.OutboundDomainResolver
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
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.net.InetAddress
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
        assertEquals("edge", profile.fingerprint)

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
        assertEquals("edge", stream.getJSONObject("tlsSettings").getString("fingerprint"))
        assertEquals("http/1.1", stream.getJSONObject("tlsSettings").getJSONArray("alpn").getString(0))
        assertEquals("meetzoom.errorsudo.dev", stream.getJSONObject("wsSettings").getString("host"))

        validateWithLocalXrayBinaryIfPresent(rawConfig, "VLESS_WS_TLS")
    }

    @Test
    fun dZoomLiveLink_usesDirectIpSinglePacketTlsAndPreservesExplicitSniOverGlobalBugHost() {
        val dZoomLink = "vless://15684f9c-dcfa-4592-98b9-0094879907ed@news.zoom.us:443?encryption=none&type=ws&host=meetzoom.errorsudo.dev&headerType=none&path=%2F&security=tls&sni=meetzoom.errorsudo.dev#D%20Zoom-spw"
        val parsed = ShareLinkParser.parseSingle(dZoomLink)
        // Simulate an existing profile previously saved in v1.0.1-v1.0.3 with fingerprint="chrome"
        // AND Global Bug Host enabled to "zoom.us" in Settings:
        val legacySavedProfile = parsed.copy(fingerprint = "chrome")
        val settingsWithGlobalBug = AppSettings(
            enableGlobalBugHost = true,
            globalBugHostSni = "zoom.us"
        )

        val rawConfig = XrayConfigBuilder.build(
            profile = legacySavedProfile,
            settings = settingsWithGlobalBug,
            preResolvedIps = listOf("141.193.213.20", "141.193.213.21")
        )
        val json = JSONObject(rawConfig)

        val proxyOutbound = json.getJSONArray("outbounds").getJSONObject(0)
        // Must dial pre-resolved IP directly (bypassing Xray internal DNS & Go /etc/resolv.conf)
        assertEquals("141.193.213.20", proxyOutbound.getJSONObject("settings").getString("address"))
        assertEquals(443, proxyOutbound.getJSONObject("settings").getInt("port"))

        val stream = proxyOutbound.getJSONObject("streamSettings")
        val tls = stream.getJSONObject("tlsSettings")
        // Explicit profile SNI must NOT be overwritten by Global Bug Host!
        assertEquals("meetzoom.errorsudo.dev", tls.getString("serverName"))
        // Legacy "chrome" must normalize to single-packet 517-byte "edge" (SNI in TCP Packet #1)
        assertEquals("edge", tls.getString("fingerprint"))
        assertEquals("meetzoom.errorsudo.dev", stream.getJSONObject("wsSettings").getString("host"))

        validateWithLocalXrayBinaryIfPresent(rawConfig, "D_ZOOM_LIVE_LINK_V104")
    }

    @Test
    fun domainBasedServerWithAllowInsecure_dialsResolvedIpDirectlyAndPinsCertWithoutCrash() {
        val link = "vless://15684f9c-dcfa-4592-98b9-0094879907ed@news.zoom.us:443?encryption=none&security=tls&allowInsecure=1&sni=meetzoom.errorsudo.dev&type=ws&host=meetzoom.errorsudo.dev&path=%2F#D%20Zoom-spw"
        val profile = ShareLinkParser.parseSingle(link)
        assertTrue(profile.allowInsecure)

        val fakeSha256 = "70a0b222450ab45590b8fad3a9e24e7aa54435392e64506d6883606c2babb284"
        val rawConfig = XrayConfigBuilder.build(
            profile = profile,
            settings = AppSettings(),
            preResolvedIps = listOf("170.114.52.2"),
            pinnedCertSha256 = fakeSha256
        )
        val json = JSONObject(rawConfig)

        // Verify dns.hosts maps server domain + Android Private DNS providers with UseIP strategy
        val dns = json.getJSONObject("dns")
        assertEquals("dns-module", dns.getString("tag"))
        assertEquals("UseIP", dns.getString("queryStrategy"))
        val hosts = dns.getJSONObject("hosts")
        assertEquals("170.114.52.2", hosts.getJSONArray("news.zoom.us").getString(0))
        assertTrue(hosts.has("dns.adguard.com"))
        assertTrue(hosts.has("dns.google"))
        assertTrue(hosts.has("one.one.one.one"))

        // Verify proxy outbound dials resolved IP directly, pins cert SHA-256, and omits removed allowInsecure
        val proxyOutbound = json.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("170.114.52.2", proxyOutbound.getJSONObject("settings").getString("address"))
        val tlsSettings = proxyOutbound.getJSONObject("streamSettings").getJSONObject("tlsSettings")
        assertFalse(tlsSettings.has("allowInsecure"))
        assertEquals("edge", tlsSettings.getString("fingerprint"))
        assertEquals(fakeSha256, tlsSettings.getString("pinnedPeerCertSha256"))

        // Must pass Xray 26.12.22 validation even with allowInsecure=1 on the profile!
        validateWithLocalXrayBinaryIfPresent(rawConfig, "DOMAIN_TLS_PINNED_V26")
    }

    @Test
    fun carrierUdpDnsAndDns64Resolver_handlesCompressedAAndAaaaNat64Records() {
        val txId = 0x4A2B
        val query = OutboundDomainResolver.buildDnsAQueryPacket(txId, "news.zoom.us")
        assertTrue(query.size > 20)

        // Build simulated RFC-1035 compressed Type-A response containing 170.114.52.2
        val resp = ByteArrayOutputStream().apply {
            val dos = DataOutputStream(this)
            dos.writeShort(txId)
            dos.writeShort(0x8180) // Response, No error
            dos.writeShort(1)      // QDCOUNT = 1
            dos.writeShort(1)      // ANCOUNT = 1
            dos.writeShort(0)
            dos.writeShort(0)
            dos.write(query, 12, query.size - 12)
            dos.writeShort(0xC00C)
            dos.writeShort(1)
            dos.writeShort(1)
            dos.writeInt(60)
            dos.writeShort(4)
            dos.write(byteArrayOf(170.toByte(), 114.toByte(), 52.toByte(), 2.toByte()))
            dos.flush()
        }.toByteArray()

        val parsedIps = OutboundDomainResolver.parseDnsAResponsePacket(txId, resp, resp.size)
        assertEquals(listOf("170.114.52.2"), parsedIps)

        // Verify DNS64 NAT64 (64:ff9b::8dc1:d514 -> 141.193.213.20) extraction & stack ordering
        val nat64Addr = InetAddress.getByName("64:ff9b::8dc1:d514")
        val expectedV6Text = nat64Addr.hostAddress.orEmpty()
        val orderedWithClatV4 = OutboundDomainResolver.sortAddressesIpv4First(
            listOf(nat64Addr),
            hasSystemIpv4 = true
        )
        assertEquals("141.193.213.20", orderedWithClatV4.first())
        assertTrue(orderedWithClatV4.contains(expectedV6Text))

        val orderedPureIpv6 = OutboundDomainResolver.sortAddressesIpv4First(
            listOf(nat64Addr),
            hasSystemIpv4 = false
        )
        assertEquals(expectedV6Text, orderedPureIpv6.first())
        assertEquals("141.193.213.20", orderedPureIpv6[1])

        val ipv6Cfg = XrayConfigBuilder.build(
            profile = ShareLinkParser.parseSingle("vless://15684f9c-dcfa-4592-98b9-0094879907ed@news.zoom.us:443?encryption=none&type=ws&host=meetzoom.errorsudo.dev&security=tls&sni=meetzoom.errorsudo.dev#D%20Zoom-spw"),
            settings = AppSettings(),
            preResolvedIps = orderedPureIpv6
        )
        validateWithLocalXrayBinaryIfPresent(ipv6Cfg, "D_ZOOM_PURE_IPV6_NAT64")
    }

    @Test
    fun plainHttpVlessAndTcpHeaderHttp_bridgesViaLoopbackAndPassesXray26Validation() {
        val plainWsLink = "vless://c92be24f-b4f6-44f9-cb6b-cac54bfd2900@meetzoom.errorsudo.dev:8443?encryption=none&security=none&type=ws&host=m.youtube.com&path=%2F#A260-atpk5cov"
        val profile = ShareLinkParser.parseSingle(plainWsLink)
        assertEquals(TlsMode.None, profile.tls)
        assertEquals("m.youtube.com", profile.hostHeader)

        val rawConfig = XrayConfigBuilder.build(
            profile = profile,
            settings = AppSettings(),
            preResolvedIps = listOf("104.21.10.55")
        )
        val json = JSONObject(rawConfig)

        // Verify proxy outbound points to 127.0.0.1 loopback bridge and dokodemo-door points directly to pre-resolved IP
        val proxyOutbound = json.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("127.0.0.1", proxyOutbound.getJSONObject("settings").getString("address"))
        assertEquals("m.youtube.com", proxyOutbound.getJSONObject("streamSettings").getJSONObject("wsSettings").getString("host"))

        val inbounds = json.getJSONArray("inbounds")
        val bridgeInbound = inbounds.getJSONObject(inbounds.length() - 1)
        assertEquals("plain-bridge-in", bridgeInbound.getString("tag"))
        assertEquals("dokodemo-door", bridgeInbound.getString("protocol"))
        assertEquals("104.21.10.55", bridgeInbound.getJSONObject("settings").getString("address"))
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
