package com.netpulse.vpn.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.netpulse.vpn.core.model.TlsMode
import com.netpulse.vpn.core.model.TransportProtocol
import com.netpulse.vpn.core.model.VpnProfile
import com.netpulse.vpn.core.model.VpnProtocol
import com.netpulse.vpn.ui.theme.AccentAmber
import com.netpulse.vpn.ui.theme.AccentCyan
import com.netpulse.vpn.ui.theme.AccentRed
import com.netpulse.vpn.ui.theme.BgCard
import com.netpulse.vpn.ui.theme.BgInput
import com.netpulse.vpn.ui.theme.BgMain
import com.netpulse.vpn.ui.theme.BorderSubtle
import com.netpulse.vpn.ui.theme.TextPrimary
import com.netpulse.vpn.ui.theme.TextSecondary
import java.net.URI

/**
 * Full-screen NetMod-style V2Ray / Xray Configuration Editor.
 * Matches NetMod's clean top-to-bottom layout (Remarks, Address/Port, Encrypt method, Flow,
 * User ID/Password, Transfer protocol, Header type, Host, Path, TLS type, SNI, Fingerprint, ALPN)
 * so editing bug hosts, ports, UUIDs, and TLS/plain HTTP settings is immediately clear.
 */
@Composable
fun NetModV2RayEditorDialog(
    initial: VpnProfile?,
    onDismiss: () -> Unit,
    onSave: (VpnProfile) -> Unit
) {
    val isCreating = initial == null
    val base = initial ?: VpnProfile(
        tls = TlsMode.TLS,
        transport = TransportProtocol.WebSocket,
        fingerprint = "none",
        alpn = "none"
    )

    var protocol by remember { mutableStateOf(base.protocol) }
    var remarks by remember { mutableStateOf(if (isCreating) "" else base.name) }
    var address by remember { mutableStateOf(base.serverAddress) }
    var port by remember { mutableStateOf(base.serverPort.toString()) }

    var vlessEncryption by remember { mutableStateOf(base.vlessEncryption.ifBlank { "none" }) }
    var vlessFlow by remember { mutableStateOf(base.flow.ifBlank { "none" }) }
    var userId by remember { mutableStateOf(base.uuid) }
    var password by remember { mutableStateOf(base.password) }
    var alterId by remember { mutableStateOf(base.alterId.toString()) }
    var vmessSecurity by remember {
        mutableStateOf(
            if (base.protocol == VpnProtocol.VMess) base.method.ifBlank { "auto" } else "auto"
        )
    }
    var ssCipher by remember {
        mutableStateOf(
            if (base.protocol == VpnProtocol.Shadowsocks) base.method.ifBlank { "aes-256-gcm" } else "aes-256-gcm"
        )
    }

    var transport by remember { mutableStateOf(base.transport) }
    var headerType by remember { mutableStateOf(base.headerType.ifBlank { "none" }) }
    var hostHeader by remember { mutableStateOf(base.hostHeader) }
    var path by remember { mutableStateOf(base.path.ifBlank { "/" }) }
    var grpcServiceName by remember { mutableStateOf(base.serviceName) }

    var tlsMode by remember { mutableStateOf(base.tls) }
    var sni by remember { mutableStateOf(base.sni) }
    var fingerprint by remember { mutableStateOf(base.fingerprint.ifBlank { "none" }) }
    var alpn by remember { mutableStateOf(base.alpn.ifBlank { "none" }) }
    var allowInsecure by remember { mutableStateOf(base.allowInsecure) }

    var realityPubKey by remember { mutableStateOf(base.realityPublicKey) }
    var realityShortId by remember { mutableStateOf(base.realityShortId) }

    var hyObfsType by remember { mutableStateOf(base.obfsType.ifBlank { "none" }) }
    var hyObfsPassword by remember { mutableStateOf(base.obfsPassword) }

    var bugHostOverride by remember { mutableStateOf(base.bugHostOverride) }
    var swapAddressWithBugHost by remember { mutableStateOf(base.swapHostWithBugHost) }
    var showExtraOverride by remember { mutableStateOf(base.bugHostOverride.isNotBlank()) }
    var validationError by remember { mutableStateOf<String?>(null) }

    val protocolLabel = when (protocol) {
        VpnProtocol.VLESS -> "VLess"
        VpnProtocol.VMess -> "VMess"
        VpnProtocol.Trojan -> "Trojan"
        VpnProtocol.Shadowsocks -> "Shadowsocks"
        VpnProtocol.Hysteria2 -> "Hysteria2"
    }

    val performSave = save@{
        val cleanAddr = address.trim()
        if (cleanAddr.isEmpty()) {
            validationError = "Server Address is required."
            return@save
        }
        val parsedPort = port.trim().toIntOrNull()
        if (parsedPort == null || parsedPort !in 1..65535) {
            validationError = "Port must be between 1 and 65535."
            return@save
        }

        // NetMod helper: support wss://host/path or ws://host/path pasted directly into Path
        var resolvedHost = hostHeader.trim()
        var resolvedPath = path.trim().ifBlank { "/" }
        if (resolvedPath.startsWith("ws://", ignoreCase = true) ||
            resolvedPath.startsWith("wss://", ignoreCase = true)
        ) {
            runCatching {
                val u = URI(resolvedPath)
                if (!u.host.isNullOrBlank() && resolvedHost.isEmpty()) {
                    resolvedHost = u.host
                }
                val p = u.rawPath?.takeIf { it.isNotEmpty() } ?: "/"
                val q = u.rawQuery?.takeIf { it.isNotEmpty() }?.let { "?$it" }.orEmpty()
                resolvedPath = p + q
            }
        }

        val isUuidProto = protocol == VpnProtocol.VLESS || protocol == VpnProtocol.VMess
        if (isUuidProto && userId.trim().isEmpty()) {
            validationError = "User ID (UUID) cannot be empty."
            return@save
        }
        if (!isUuidProto && password.trim().isEmpty()) {
            validationError = "Password cannot be empty."
            return@save
        }

        val finalMethod = when (protocol) {
            VpnProtocol.VMess -> vmessSecurity
            VpnProtocol.Shadowsocks -> ssCipher
            else -> base.method.ifBlank { "aes-256-gcm" }
        }

        val finalTls = when (protocol) {
            VpnProtocol.Shadowsocks -> TlsMode.None
            VpnProtocol.Hysteria2 -> TlsMode.TLS
            VpnProtocol.VMess -> if (tlsMode == TlsMode.Reality) TlsMode.TLS else tlsMode
            else -> tlsMode
        }

        val saved = base.copy(
            name = remarks.trim().ifBlank { "$protocolLabel-$cleanAddr" },
            protocol = protocol,
            serverAddress = cleanAddr,
            serverPort = parsedPort,
            uuid = if (isUuidProto) userId.trim() else "",
            password = if (!isUuidProto) password.trim() else "",
            method = finalMethod,
            vlessEncryption = if (protocol == VpnProtocol.VLESS) vlessEncryption.trim().ifBlank { "none" } else "none",
            alterId = if (protocol == VpnProtocol.VMess) (alterId.toIntOrNull() ?: 0).coerceAtLeast(0) else 0,
            flow = if (protocol == VpnProtocol.VLESS && !vlessFlow.equals("none", ignoreCase = true)) vlessFlow else "",
            transport = if (protocol == VpnProtocol.Shadowsocks || protocol == VpnProtocol.Hysteria2) TransportProtocol.TCP else transport,
            headerType = if (transport == TransportProtocol.TCP) headerType else "none",
            hostHeader = resolvedHost,
            path = resolvedPath,
            serviceName = if (transport == TransportProtocol.gRPC) grpcServiceName.trim() else base.serviceName,
            tls = finalTls,
            sni = sni.trim(),
            fingerprint = fingerprint.trim().ifBlank { "none" },
            alpn = if (alpn.equals("none", ignoreCase = true)) "" else alpn.trim(),
            allowInsecure = allowInsecure,
            realityPublicKey = realityPubKey.trim(),
            realityShortId = realityShortId.trim(),
            obfsType = if (protocol == VpnProtocol.Hysteria2 && !hyObfsType.equals("none", ignoreCase = true)) hyObfsType else "",
            obfsPassword = if (protocol == VpnProtocol.Hysteria2) hyObfsPassword.trim() else "",
            bugHostOverride = bugHostOverride.trim(),
            swapHostWithBugHost = swapAddressWithBugHost
        )
        onSave(saved)
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false
        )
    ) {
        Surface(
            color = BgMain,
            modifier = Modifier.fillMaxSize()
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                // NetMod-style Top Action Bar: [X]   Edit VLess   [✓]
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(Color(0xFF0E1424))
                        .statusBarsPadding()
                        .padding(horizontal = 6.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        IconButton(onClick = onDismiss) {
                            Icon(Icons.Default.Close, contentDescription = "Close", tint = TextPrimary)
                        }
                        Text(
                            text = if (isCreating) "Add $protocolLabel" else "Edit $protocolLabel",
                            fontSize = 18.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = TextPrimary,
                            modifier = Modifier.padding(start = 6.dp)
                        )
                    }
                    IconButton(onClick = performSave) {
                        Icon(
                            Icons.Default.Check,
                            contentDescription = "Save Config",
                            tint = AccentCyan,
                            modifier = Modifier.size(26.dp)
                        )
                    }
                }

                HorizontalDivider(color = BorderSubtle, thickness = 1.dp)

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .navigationBarsPadding()
                        .imePadding()
                        .padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    validationError?.let { err ->
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(AccentRed.copy(alpha = 0.16f))
                                .border(1.dp, AccentRed, RoundedCornerShape(10.dp))
                                .padding(10.dp)
                        ) {
                            Text(err, color = AccentRed, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }

                    // Protocol Selector (Clean dropdown — never cut off on narrow screens)
                    NetModDropdownField(
                        label = "Protocol",
                        selectedValue = protocol.name,
                        options = VpnProtocol.entries.map { it.name to it.name },
                        onSelect = { chosen ->
                            protocol = VpnProtocol.valueOf(chosen)
                            validationError = null
                        }
                    )

                    // Remarks
                    NetModTextField(
                        label = "Remarks",
                        value = remarks,
                        onValueChange = { remarks = it },
                        placeholder = "e.g. D Zoom-spw"
                    )

                    // Address + Port side-by-side (matching NetMod)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        NetModTextField(
                            label = "Address",
                            value = address,
                            onValueChange = {
                                address = it
                                validationError = null
                            },
                            placeholder = "news.zoom.us or Server IP",
                            modifier = Modifier.weight(2.2f)
                        )
                        NetModTextField(
                            label = "Port",
                            value = port,
                            onValueChange = {
                                port = it.filter { ch -> ch.isDigit() }
                                validationError = null
                            },
                            placeholder = "443",
                            keyboardType = KeyboardType.Number,
                            modifier = Modifier.weight(1f)
                        )
                    }

                    HorizontalDivider(
                        color = BorderSubtle.copy(alpha = 0.7f),
                        modifier = Modifier.padding(vertical = 2.dp)
                    )

                    // Protocol-specific authentication & encryption fields
                    when (protocol) {
                        VpnProtocol.VLESS -> {
                            val encOptions = remember(vlessEncryption) {
                                val defaults = mutableListOf("none" to "none")
                                if (!vlessEncryption.equals("none", ignoreCase = true) && vlessEncryption.isNotBlank()) {
                                    defaults.add(vlessEncryption to vlessEncryption)
                                }
                                defaults
                            }
                            NetModDropdownField(
                                label = "Encrypt method",
                                selectedValue = vlessEncryption,
                                options = encOptions,
                                onSelect = { vlessEncryption = it }
                            )
                            NetModDropdownField(
                                label = "Flow",
                                selectedValue = vlessFlow.ifBlank { "none" },
                                options = listOf(
                                    "none" to "none",
                                    "xtls-rprx-vision" to "xtls-rprx-vision"
                                ),
                                onSelect = { vlessFlow = it }
                            )
                            NetModTextField(
                                label = "User ID",
                                value = userId,
                                onValueChange = {
                                    userId = it
                                    validationError = null
                                },
                                placeholder = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                            )
                        }

                        VpnProtocol.VMess -> {
                            NetModTextField(
                                label = "User ID",
                                value = userId,
                                onValueChange = {
                                    userId = it
                                    validationError = null
                                },
                                placeholder = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                NetModDropdownField(
                                    label = "Encrypt method",
                                    selectedValue = vmessSecurity,
                                    options = listOf(
                                        "auto" to "auto",
                                        "aes-128-gcm" to "aes-128-gcm",
                                        "chacha20-poly1305" to "chacha20-poly1305",
                                        "none" to "none",
                                        "zero" to "zero"
                                    ),
                                    onSelect = { vmessSecurity = it },
                                    modifier = Modifier.weight(1.8f)
                                )
                                NetModTextField(
                                    label = "AlterID",
                                    value = alterId,
                                    onValueChange = { alterId = it.filter { ch -> ch.isDigit() } },
                                    keyboardType = KeyboardType.Number,
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        }

                        VpnProtocol.Trojan -> {
                            NetModTextField(
                                label = "Password",
                                value = password,
                                onValueChange = {
                                    password = it
                                    validationError = null
                                },
                                placeholder = "Trojan password"
                            )
                        }

                        VpnProtocol.Shadowsocks -> {
                            NetModDropdownField(
                                label = "Encrypt method",
                                selectedValue = ssCipher,
                                options = listOf(
                                    "aes-256-gcm" to "aes-256-gcm",
                                    "aes-128-gcm" to "aes-128-gcm",
                                    "chacha20-poly1305" to "chacha20-poly1305",
                                    "2022-blake3-aes-256-gcm" to "2022-blake3-aes-256-gcm",
                                    "2022-blake3-aes-128-gcm" to "2022-blake3-aes-128-gcm"
                                ),
                                onSelect = { ssCipher = it }
                            )
                            NetModTextField(
                                label = "Password",
                                value = password,
                                onValueChange = {
                                    password = it
                                    validationError = null
                                },
                                placeholder = "Shadowsocks password"
                            )
                        }

                        VpnProtocol.Hysteria2 -> {
                            NetModTextField(
                                label = "Auth Password",
                                value = password,
                                onValueChange = {
                                    password = it
                                    validationError = null
                                },
                                placeholder = "Hysteria2 auth password"
                            )
                            NetModDropdownField(
                                label = "Obfs type",
                                selectedValue = hyObfsType,
                                options = listOf(
                                    "none" to "none",
                                    "salamander" to "salamander"
                                ),
                                onSelect = { hyObfsType = it }
                            )
                            if (hyObfsType.equals("salamander", ignoreCase = true)) {
                                NetModTextField(
                                    label = "Obfs password",
                                    value = hyObfsPassword,
                                    onValueChange = { hyObfsPassword = it },
                                    placeholder = "Salamander password"
                                )
                            }
                        }
                    }

                    // Transport / Stream Settings (VLESS, VMess, Trojan)
                    if (protocol == VpnProtocol.VLESS ||
                        protocol == VpnProtocol.VMess ||
                        protocol == VpnProtocol.Trojan
                    ) {
                        HorizontalDivider(
                            color = BorderSubtle.copy(alpha = 0.7f),
                            modifier = Modifier.padding(vertical = 2.dp)
                        )

                        val transportDisplay = when (transport) {
                            TransportProtocol.TCP -> "tcp"
                            TransportProtocol.WebSocket -> "ws"
                            TransportProtocol.gRPC -> "grpc"
                            TransportProtocol.HTTPUpgrade -> "httpupgrade"
                            TransportProtocol.XHTTP -> "xhttp"
                        }

                        NetModDropdownField(
                            label = "Transfer protocol",
                            selectedValue = transportDisplay,
                            options = listOf(
                                "tcp" to "tcp",
                                "ws" to "ws (WebSocket)",
                                "grpc" to "grpc",
                                "httpupgrade" to "httpupgrade",
                                "xhttp" to "xhttp"
                            ),
                            onSelect = { key ->
                                transport = when (key) {
                                    "ws" -> TransportProtocol.WebSocket
                                    "grpc" -> TransportProtocol.gRPC
                                    "httpupgrade" -> TransportProtocol.HTTPUpgrade
                                    "xhttp" -> TransportProtocol.XHTTP
                                    else -> TransportProtocol.TCP
                                }
                                if (transport != TransportProtocol.TCP) {
                                    headerType = "none"
                                }
                            }
                        )

                        NetModDropdownField(
                            label = "Header type",
                            selectedValue = if (transport == TransportProtocol.TCP) headerType else "none",
                            options = if (transport == TransportProtocol.TCP) {
                                listOf("none" to "none", "http" to "http")
                            } else {
                                listOf("none" to "none")
                            },
                            onSelect = { headerType = it }
                        )

                        if (transport == TransportProtocol.gRPC) {
                            NetModTextField(
                                label = "Host / Authority",
                                value = hostHeader,
                                onValueChange = { hostHeader = it },
                                placeholder = "Optional gRPC authority host"
                            )
                            NetModTextField(
                                label = "Service name",
                                value = grpcServiceName,
                                onValueChange = { grpcServiceName = it },
                                placeholder = "e.g. grpcTun"
                            )
                        } else {
                            NetModTextField(
                                label = "Host",
                                value = hostHeader,
                                onValueChange = { hostHeader = it },
                                placeholder = "e.g. m.youtube.com or meetzoom.errorsudo.dev"
                            )
                            NetModTextField(
                                label = "Path(ex: \"wss://host/path\" or \"/path\")",
                                value = path,
                                onValueChange = { path = it },
                                placeholder = "/"
                            )
                        }
                    }

                    // TLS / Reality Section
                    if (protocol != VpnProtocol.Shadowsocks) {
                        HorizontalDivider(
                            color = BorderSubtle.copy(alpha = 0.7f),
                            modifier = Modifier.padding(vertical = 2.dp)
                        )

                        if (protocol != VpnProtocol.Hysteria2) {
                            val tlsOptions = if (protocol == VpnProtocol.VMess) {
                                listOf("none" to "none", "tls" to "tls")
                            } else {
                                listOf("none" to "none", "tls" to "tls", "reality" to "reality")
                            }
                            val currentTlsKey = when (tlsMode) {
                                TlsMode.None -> "none"
                                TlsMode.TLS -> "tls"
                                TlsMode.Reality -> "reality"
                            }
                            NetModDropdownField(
                                label = "TLS type",
                                selectedValue = currentTlsKey,
                                options = tlsOptions,
                                onSelect = { key ->
                                    tlsMode = when (key) {
                                        "tls" -> TlsMode.TLS
                                        "reality" -> TlsMode.Reality
                                        else -> TlsMode.None
                                    }
                                }
                            )
                        }

                        val activeTls = if (protocol == VpnProtocol.Hysteria2) TlsMode.TLS else tlsMode
                        if (activeTls == TlsMode.TLS) {
                            NetModTextField(
                                label = "Server name indication",
                                value = sni,
                                onValueChange = { sni = it },
                                placeholder = "e.g. meetzoom.errorsudo.dev"
                            )

                            if (protocol != VpnProtocol.Hysteria2) {
                                NetModDropdownField(
                                    label = "Fingerprint",
                                    selectedValue = fingerprint.ifBlank { "none" },
                                    options = listOf(
                                        "none" to "none",
                                        "chrome" to "chrome",
                                        "firefox" to "firefox",
                                        "safari" to "safari",
                                        "ios" to "ios",
                                        "android" to "android",
                                        "edge" to "edge",
                                        "random" to "random",
                                        "randomized" to "randomized"
                                    ),
                                    onSelect = { fingerprint = it }
                                )

                                NetModDropdownField(
                                    label = "Alpn",
                                    selectedValue = alpn.ifBlank { "none" },
                                    options = listOf(
                                        "none" to "none",
                                        "http/1.1" to "http/1.1",
                                        "h2,http/1.1" to "h2,http/1.1",
                                        "h2" to "h2",
                                        "h3" to "h3"
                                    ),
                                    onSelect = { alpn = it }
                                )
                            }

                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(BgCard)
                                    .border(1.dp, BorderSubtle, RoundedCornerShape(10.dp))
                                    .padding(horizontal = 14.dp, vertical = 6.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    "Allow Insecure (Skip Cert Check)",
                                    fontSize = 13.sp,
                                    color = TextPrimary,
                                    modifier = Modifier.weight(1f)
                                )
                                Switch(checked = allowInsecure, onCheckedChange = { allowInsecure = it })
                            }
                        } else if (activeTls == TlsMode.Reality) {
                            NetModTextField(
                                label = "Server name indication",
                                value = sni,
                                onValueChange = { sni = it },
                                placeholder = "e.g. www.microsoft.com"
                            )
                            NetModTextField(
                                label = "Public key (pbk)",
                                value = realityPubKey,
                                onValueChange = { realityPubKey = it },
                                placeholder = "Reality public key"
                            )
                            NetModTextField(
                                label = "Short ID (sid)",
                                value = realityShortId,
                                onValueChange = { realityShortId = it },
                                placeholder = "Optional shortId (hex)"
                            )
                            NetModDropdownField(
                                label = "Fingerprint",
                                selectedValue = fingerprint.let {
                                    if (it.isBlank() || it.equals("none", ignoreCase = true)) "chrome" else it
                                },
                                options = listOf(
                                    "chrome" to "chrome",
                                    "firefox" to "firefox",
                                    "safari" to "safari",
                                    "ios" to "ios",
                                    "android" to "android",
                                    "edge" to "edge",
                                    "random" to "random",
                                    "randomized" to "randomized"
                                ),
                                onSelect = { fingerprint = it }
                            )
                        }
                    }

                    // Collapsible Optional Extra NetPulse Bug Host Override
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(BgCard)
                            .border(1.dp, BorderSubtle, RoundedCornerShape(10.dp))
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { showExtraOverride = !showExtraOverride }
                                .padding(horizontal = 14.dp, vertical = 11.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    "Optional Bug Host Override",
                                    fontSize = 12.5.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = if (bugHostOverride.isNotBlank()) AccentAmber else TextSecondary
                                )
                                Text(
                                    if (bugHostOverride.isNotBlank()) "Active: $bugHostOverride"
                                    else "Leave empty if you set Address / Host / SNI directly above",
                                    fontSize = 11.sp,
                                    color = TextSecondary
                                )
                            }
                            Icon(
                                imageVector = if (showExtraOverride) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                                contentDescription = null,
                                tint = TextSecondary
                            )
                        }

                        if (showExtraOverride) {
                            Column(
                                modifier = Modifier.padding(start = 14.dp, end = 14.dp, bottom = 12.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                NetModTextField(
                                    label = "Bug Host Override (Zero-Rated SNI)",
                                    value = bugHostOverride,
                                    onValueChange = { bugHostOverride = it },
                                    placeholder = "Optional override domain"
                                )
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        "Also replace Server Address with Bug Host",
                                        fontSize = 12.5.sp,
                                        color = TextPrimary,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Switch(
                                        checked = swapAddressWithBugHost,
                                        onCheckedChange = { swapAddressWithBugHost = it }
                                    )
                                }
                            }
                        }
                    }

                    Spacer(Modifier.height(24.dp))
                }
            }
        }
    }
}

@Composable
private fun NetModTextField(
    label: String,
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String = "",
    keyboardType: KeyboardType = KeyboardType.Text,
    modifier: Modifier = Modifier.fillMaxWidth()
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label, fontSize = 12.sp) },
        placeholder = if (placeholder.isNotEmpty()) {
            { Text(placeholder, fontSize = 13.sp, color = TextSecondary.copy(alpha = 0.6f)) }
        } else null,
        singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = keyboardType),
        shape = RoundedCornerShape(10.dp),
        colors = OutlinedTextFieldDefaults.colors(
            focusedContainerColor = BgInput,
            unfocusedContainerColor = BgInput,
            focusedBorderColor = AccentCyan,
            unfocusedBorderColor = BorderSubtle,
            focusedLabelColor = AccentCyan,
            unfocusedLabelColor = TextSecondary,
            focusedTextColor = TextPrimary,
            unfocusedTextColor = TextPrimary
        ),
        modifier = modifier
    )
}

@Composable
private fun NetModDropdownField(
    label: String,
    selectedValue: String,
    options: List<Pair<String, String>>,
    onSelect: (String) -> Unit,
    modifier: Modifier = Modifier.fillMaxWidth()
) {
    var expanded by remember { mutableStateOf(false) }
    val displayLabel = options.firstOrNull { it.first.equals(selectedValue, ignoreCase = true) }?.second
        ?: selectedValue

    Box(modifier = modifier) {
        OutlinedTextField(
            value = displayLabel,
            onValueChange = {},
            readOnly = true,
            label = { Text(label, fontSize = 12.sp) },
            trailingIcon = {
                Icon(Icons.Default.ArrowDropDown, contentDescription = null, tint = TextSecondary)
            },
            singleLine = true,
            shape = RoundedCornerShape(10.dp),
            colors = OutlinedTextFieldDefaults.colors(
                focusedContainerColor = BgInput,
                unfocusedContainerColor = BgInput,
                focusedBorderColor = AccentCyan,
                unfocusedBorderColor = BorderSubtle,
                focusedLabelColor = AccentCyan,
                unfocusedLabelColor = TextSecondary,
                focusedTextColor = TextPrimary,
                unfocusedTextColor = TextPrimary
            ),
            modifier = Modifier.fillMaxWidth()
        )

        // Transparent full-field click target so tapping anywhere reliably opens the dropdown
        Box(
            modifier = Modifier
                .matchParentSize()
                .padding(top = 8.dp)
                .clip(RoundedCornerShape(10.dp))
                .clickable { expanded = true }
        )

        DropdownMenu(
            expanded = expanded,
            onDismissRequest = { expanded = false },
            modifier = Modifier.background(BgCard)
        ) {
            options.forEach { (key, text) ->
                val isSelected = key.equals(selectedValue, ignoreCase = true)
                DropdownMenuItem(
                    text = {
                        Text(
                            text = text,
                            fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Normal,
                            color = if (isSelected) AccentCyan else TextPrimary
                        )
                    },
                    onClick = {
                        onSelect(key)
                        expanded = false
                    }
                )
            }
        }
    }
}
