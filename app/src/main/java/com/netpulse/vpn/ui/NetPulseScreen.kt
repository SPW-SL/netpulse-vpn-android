package com.netpulse.vpn.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.BarChart
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.FlashOn
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.QrCode
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.netpulse.vpn.R
import com.netpulse.vpn.core.model.ConnectionState
import com.netpulse.vpn.core.model.PhysicalNetworkType
import com.netpulse.vpn.core.model.SpeedSample
import com.netpulse.vpn.core.model.SplitTunnelMode
import com.netpulse.vpn.core.model.TlsMode
import com.netpulse.vpn.core.model.TransportProtocol
import com.netpulse.vpn.core.model.UsageSnapshot
import com.netpulse.vpn.core.model.VpnProfile
import com.netpulse.vpn.core.model.VpnProtocol
import com.netpulse.vpn.core.network.NetworkDiagnostics
import com.netpulse.vpn.core.parser.ShareLinkParser
import com.netpulse.vpn.core.storage.TunnelRuntimeBus
import com.netpulse.vpn.core.tools.NetModTools
import com.netpulse.vpn.core.tools.PayloadInjectionMode
import com.netpulse.vpn.core.tools.PayloadRequest
import com.netpulse.vpn.core.update.UpdateUiState
import com.netpulse.vpn.ui.theme.AccentAmber
import com.netpulse.vpn.ui.theme.AccentCyan
import com.netpulse.vpn.ui.theme.AccentGreen
import com.netpulse.vpn.ui.theme.AccentRed
import com.netpulse.vpn.ui.theme.AccentSky
import com.netpulse.vpn.ui.theme.BgCard
import com.netpulse.vpn.ui.theme.BgInput
import com.netpulse.vpn.ui.theme.BgMain
import com.netpulse.vpn.ui.theme.BorderSubtle
import com.netpulse.vpn.ui.theme.TextMuted
import com.netpulse.vpn.ui.theme.TextPrimary
import com.netpulse.vpn.ui.theme.TextSecondary
import kotlinx.coroutines.delay
import java.util.Locale

@Composable
fun NetPulseScreen(
    viewModel: MainViewModel,
    onRequestStartVpn: () -> Unit,
    onPickNpvFile: () -> Unit,
    onPickQrImage: () -> Unit
) {
    val context = LocalContext.current
    val appState by viewModel.appState.collectAsState()
    val connState by viewModel.connectionState.collectAsState()
    val connectedSince by viewModel.connectedSinceMs.collectAsState()
    val usage by viewModel.usageSnapshot.collectAsState()
    val speedHistory by viewModel.speedHistory.collectAsState()
    val publicIp by viewModel.publicIpLabel.collectAsState()
    val pendingNpv by viewModel.pendingPasswordNpv.collectAsState()
    val lastError by viewModel.lastErrorMessage.collectAsState()
    val updateState by viewModel.updateUiState.collectAsState()

    val settings = appState.settings
    var currentTab by remember { mutableIntStateOf(0) }
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }

    var editingProfile by remember { mutableStateOf<VpnProfile?>(null) }
    var showCreateDialog by remember { mutableStateOf(false) }
    var lockingProfile by remember { mutableStateOf<VpnProfile?>(null) }
    var qrContentToDisplay by remember { mutableStateOf<Pair<String, String>?>(null) }
    var showSubDialog by remember { mutableStateOf(false) }
    var showManualPasteDialog by remember { mutableStateOf(false) }
    var showAboutUpdateDialog by remember { mutableStateOf(false) }

    val hasUpdateBadge = updateState is UpdateUiState.UpdateAvailable ||
        updateState is UpdateUiState.ReadyToInstall

    val handleSmartPaste: () -> Unit = {
        val clip = pasteFromClipboard(context)
        if (!clip.isNullOrBlank()) {
            viewModel.importRawText(clip, "Clipboard")
        } else {
            showManualPasteDialog = true
        }
    }

    LaunchedEffect(connState) {
        while (connState == ConnectionState.CONNECTED) {
            nowMs = System.currentTimeMillis()
            delay(1000L)
        }
        viewModel.refreshPublicIp()
    }

    val durationSec = if (connState == ConnectionState.CONNECTED && connectedSince > 0L) {
        ((nowMs - connectedSince) / 1000L).coerceAtLeast(0L)
    } else 0L
    val timerText = String.format(
        Locale.US,
        "%02d:%02d:%02d",
        durationSec / 3600,
        (durationSec % 3600) / 60,
        durationSec % 60
    )

    Scaffold(
        containerColor = BgMain,
        topBar = {
            TopHeaderBar(
                connState = connState,
                timerText = timerText,
                isSimpleMode = settings.isSimpleMode,
                hasUpdateBadge = hasUpdateBadge,
                onOpenAboutUpdate = { showAboutUpdateDialog = true },
                onToggleSimple = { simple ->
                    viewModel.updateSettings { it.copy(isSimpleMode = simple) }
                    if (simple) currentTab = 0
                }
            )
        },
        bottomBar = {
            if (!settings.isSimpleMode) {
                NavigationBar(containerColor = Color(0xFF0E1424)) {
                    val items = listOf(
                        "Home" to Icons.Default.Home,
                        "Servers" to Icons.Default.Dns,
                        "Data" to Icons.Default.BarChart,
                        "Tools" to Icons.Default.Build,
                        "Settings" to Icons.Default.Settings
                    )
                    items.forEachIndexed { index, (label, icon) ->
                        NavigationBarItem(
                            selected = currentTab == index,
                            onClick = { currentTab = index },
                            icon = { Icon(icon, contentDescription = label) },
                            label = { Text(label, fontSize = 11.sp) }
                        )
                    }
                }
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            when (if (settings.isSimpleMode) 0 else currentTab) {
                0 -> DashboardPage(
                    viewModel = viewModel,
                    connState = connState,
                    usage = usage,
                    speedHistory = speedHistory,
                    publicIp = publicIp,
                    isSimpleMode = settings.isSimpleMode,
                    onToggleConnect = {
                        if (connState == ConnectionState.CONNECTED || connState == ConnectionState.CONNECTING) {
                            viewModel.disconnectVpn()
                        } else {
                            onRequestStartVpn()
                        }
                    },
                    onSmartFastest = {
                        viewModel.pingAllAndSort { onRequestStartVpn() }
                    },
                    onPasteClipboard = handleSmartPaste,
                    onEditSelected = { sel ->
                        if (!sel.isLocked) editingProfile = sel
                    },
                    onAddManual = { showCreateDialog = true },
                    onOpenAboutUpdate = { showAboutUpdateDialog = true }
                )

                1 -> ServersPage(
                    viewModel = viewModel,
                    onConnectProfile = { profile ->
                        viewModel.selectProfile(profile)
                        onRequestStartVpn()
                    },
                    onAddManual = { showCreateDialog = true },
                    onEditProfile = { editingProfile = it },
                    onLockProfile = { lockingProfile = it },
                    onShowQr = { profile ->
                        if (profile.isLocked) {
                            val npv = viewModel.exportLockedNpv(profile, profile.lockedAuthor, profile.lockedNote, "", 0, false)
                            qrContentToDisplay = profile.name to npv
                        } else {
                            qrContentToDisplay = profile.name to ShareLinkParser.toShareUri(profile)
                        }
                    },
                    onPasteClipboard = handleSmartPaste,
                    onPickNpvFile = onPickNpvFile,
                    onPickQrImage = onPickQrImage,
                    onOpenSubDialog = { showSubDialog = true }
                )

                2 -> DataUsagePage(viewModel = viewModel, usage = usage)

                3 -> NetModToolsPage(viewModel = viewModel)

                4 -> SettingsAndLogsPage(viewModel = viewModel)
            }
        }
    }

    // Visible Connection Error Alert Dialog
    lastError?.let { errText ->
        AlertDialog(
            onDismissRequest = { viewModel.dismissError() },
            containerColor = BgCard,
            title = { Text("Connection Error", fontWeight = FontWeight.Bold, color = AccentRed) },
            text = { Text(errText, fontSize = 13.sp, color = TextPrimary) },
            confirmButton = {
                Button(onClick = { viewModel.dismissError() }) { Text("OK") }
            }
        )
    }

    // Manual Link Paste Dialog (Fallback when clipboard is empty or restricted by OEM privacy)
    if (showManualPasteDialog) {
        var manualLink by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showManualPasteDialog = false },
            containerColor = BgCard,
            title = { Text("Import VPN Link / .npv", fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "Paste any vless://, vmess://, trojan://, ss://, hy2://, Base64 subscription, or npv:// locked config:",
                        fontSize = 12.5.sp,
                        color = TextSecondary
                    )
                    OutlinedTextField(
                        value = manualLink,
                        onValueChange = { manualLink = it },
                        placeholder = { Text("vless://... or npv://...") },
                        modifier = Modifier.fillMaxWidth().height(110.dp)
                    )
                }
            },
            confirmButton = {
                Button(onClick = {
                    viewModel.importRawText(manualLink, "Manual Paste")
                    showManualPasteDialog = false
                }) { Text("Import") }
            },
            dismissButton = {
                TextButton(onClick = { showManualPasteDialog = false }) { Text("Cancel") }
            }
        )
    }

    // Password Unlock Dialog for Protected .npv Locked Config
    if (pendingNpv != null) {
        var pwd by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { viewModel.dismissPasswordPrompt() },
            containerColor = BgCard,
            title = { Text("🔒 Unlock .npv Config", fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("This encrypted NetPulse config requires a password:", fontSize = 13.sp, color = TextSecondary)
                    OutlinedTextField(
                        value = pwd,
                        onValueChange = { pwd = it },
                        label = { Text("Unlock Password") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            },
            confirmButton = {
                Button(onClick = { viewModel.unlockPendingNpv(pwd) }) { Text("Unlock") }
            },
            dismissButton = {
                TextButton(onClick = { viewModel.dismissPasswordPrompt() }) { Text("Cancel") }
            }
        )
    }

    if (showCreateDialog || editingProfile != null) {
        NetModV2RayEditorDialog(
            initial = editingProfile,
            onDismiss = {
                showCreateDialog = false
                editingProfile = null
            },
            onSave = { saved ->
                viewModel.saveOrUpdateProfile(saved)
                showCreateDialog = false
                editingProfile = null
            }
        )
    }

    if (showAboutUpdateDialog) {
        AboutAndUpdateDialog(
            viewModel = viewModel,
            onDismiss = { showAboutUpdateDialog = false }
        )
    }

    lockingProfile?.let { target ->
        ExportLockedNpvDialog(
            profile = target,
            viewModel = viewModel,
            onDismiss = { lockingProfile = null },
            onShowQr = { title, npv ->
                lockingProfile = null
                qrContentToDisplay = title to npv
            }
        )
    }

    qrContentToDisplay?.let { (title, uriText) ->
        val bmp = remember(uriText) { NetModTools.generateQrBitmap(uriText, 540) }
        AlertDialog(
            onDismissRequest = { qrContentToDisplay = null },
            containerColor = BgCard,
            title = { Text("QR Code • $title", fontWeight = FontWeight.Bold, fontSize = 16.sp) },
            text = {
                Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                    Image(
                        bitmap = bmp.asImageBitmap(),
                        contentDescription = "Server QR Code",
                        modifier = Modifier
                            .size(230.dp)
                            .clip(RoundedCornerShape(12.dp))
                    )
                    Spacer(Modifier.height(8.dp))
                    Text("Scan on NetPulse VPN (Android or Windows)", fontSize = 12.sp, color = TextSecondary)
                }
            },
            confirmButton = {
                Button(onClick = {
                    copyToClipboard(context, uriText)
                    qrContentToDisplay = null
                }) { Text("Copy Link") }
            },
            dismissButton = {
                TextButton(onClick = { qrContentToDisplay = null }) { Text("Close") }
            }
        )
    }

    if (showSubDialog) {
        var subName by remember { mutableStateOf("My Subscription") }
        var subUrl by remember { mutableStateOf("https://") }
        AlertDialog(
            onDismissRequest = { showSubDialog = false },
            containerColor = BgCard,
            title = { Text("Add Subscription URL", fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = subName, onValueChange = { subName = it }, label = { Text("Group Name") }, singleLine = true)
                    OutlinedTextField(value = subUrl, onValueChange = { subUrl = it }, label = { Text("Subscription HTTPS URL") }, singleLine = true)
                }
            },
            confirmButton = {
                Button(onClick = {
                    viewModel.addAndSyncSubscription(subName, subUrl)
                    showSubDialog = false
                }) { Text("Sync") }
            },
            dismissButton = {
                TextButton(onClick = { showSubDialog = false }) { Text("Cancel") }
            }
        )
    }
}

@Composable
private fun TopHeaderBar(
    connState: ConnectionState,
    timerText: String,
    isSimpleMode: Boolean,
    hasUpdateBadge: Boolean,
    onOpenAboutUpdate: () -> Unit,
    onToggleSimple: (Boolean) -> Unit
) {
    val dotColor = when (connState) {
        ConnectionState.CONNECTED -> AccentGreen
        ConnectionState.CONNECTING, ConnectionState.RECONNECTING -> AccentAmber
        ConnectionState.ERROR -> AccentRed
        ConnectionState.DISCONNECTED -> TextMuted
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(Color(0xFF0E1424))
            .statusBarsPadding()
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
            Image(
                painter = painterResource(id = R.drawable.app_logo),
                contentDescription = "NetPulse Logo",
                modifier = Modifier
                    .size(34.dp)
                    .clip(RoundedCornerShape(8.dp))
            )
            Spacer(Modifier.width(10.dp))
            Column {
                Text("NetPulse VPN", fontWeight = FontWeight.Bold, fontSize = 15.sp, color = TextPrimary)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(7.dp)
                            .clip(CircleShape)
                            .background(dotColor)
                    )
                    Spacer(Modifier.width(5.dp))
                    Text(
                        text = if (connState == ConnectionState.CONNECTED) "PROTECTED • $timerText" else connState.name,
                        fontSize = 11.sp,
                        color = TextSecondary,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        }

        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Box(
                modifier = Modifier
                    .size(32.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(BgMain)
                    .border(
                        1.dp,
                        if (hasUpdateBadge) AccentGreen else BorderSubtle,
                        RoundedCornerShape(8.dp)
                    )
                    .clickable(onClick = onOpenAboutUpdate),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    Icons.Default.Info,
                    contentDescription = "Update & About",
                    tint = if (hasUpdateBadge) AccentGreen else AccentCyan,
                    modifier = Modifier.size(18.dp)
                )
                if (hasUpdateBadge) {
                    Box(
                        modifier = Modifier
                            .align(Alignment.TopEnd)
                            .padding(3.dp)
                            .size(7.dp)
                            .clip(CircleShape)
                            .background(AccentGreen)
                    )
                }
            }

            Row(
                modifier = Modifier
                    .clip(RoundedCornerShape(9.dp))
                    .background(BgMain)
                    .border(1.dp, BorderSubtle, RoundedCornerShape(9.dp))
                    .padding(2.dp)
            ) {
                ModePillOption("Simple", selected = isSimpleMode) { onToggleSimple(true) }
                ModePillOption("Advanced", selected = !isSimpleMode) { onToggleSimple(false) }
            }
        }
    }
}

@Composable
private fun ModePillOption(label: String, selected: Boolean, onClick: () -> Unit) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(7.dp))
            .background(if (selected) AccentCyan else Color.Transparent)
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 5.dp)
    ) {
        Text(
            text = label,
            fontSize = 11.5.sp,
            fontWeight = FontWeight.SemiBold,
            color = if (selected) Color(0xFF04131D) else TextSecondary
        )
    }
}

@Composable
private fun DashboardPage(
    viewModel: MainViewModel,
    connState: ConnectionState,
    usage: UsageSnapshot,
    speedHistory: List<SpeedSample>,
    publicIp: String,
    isSimpleMode: Boolean,
    onToggleConnect: () -> Unit,
    onSmartFastest: () -> Unit,
    onPasteClipboard: () -> Unit,
    onEditSelected: (VpnProfile) -> Unit,
    onAddManual: () -> Unit,
    onOpenAboutUpdate: () -> Unit
) {
    val appState by viewModel.appState.collectAsState()
    val updateState by viewModel.updateUiState.collectAsState()
    val settings = appState.settings
    val profiles = appState.profiles
    val selectedProfile = viewModel.getSelectedProfile()
    val speedBenchText by viewModel.speedTestStatus.collectAsState()
    val isTestingSpeed by viewModel.isTestingSpeed.collectAsState()
    var dropdownExpanded by remember { mutableStateOf(false) }

    val ringColor = when (connState) {
        ConnectionState.CONNECTED -> AccentGreen
        ConnectionState.CONNECTING, ConnectionState.RECONNECTING -> AccentAmber
        ConnectionState.ERROR -> AccentRed
        ConnectionState.DISCONNECTED -> AccentCyan
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1-Tap In-App Update Available Banner
        if (updateState is UpdateUiState.UpdateAvailable) {
            val rel = (updateState as UpdateUiState.UpdateAvailable).release
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(AccentGreen.copy(alpha = 0.14f))
                    .border(1.dp, AccentGreen, RoundedCornerShape(12.dp))
                    .clickable(onClick = onOpenAboutUpdate)
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    "🎉 Update ${rel.versionTag} available — Tap to update in-app",
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = AccentGreen,
                    modifier = Modifier.weight(1f)
                )
                Text("UPDATE ▸", fontSize = 11.5.sp, fontWeight = FontWeight.Bold, color = AccentCyan)
            }
        }

        // HERO 1-TAP CONNECT CARD
        CyberCard {
            Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("QUICK TUNNEL", fontSize = 11.sp, fontWeight = FontWeight.Bold, color = AccentCyan)
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.clickable { viewModel.refreshPublicIp() }
                    ) {
                        Text("IP: $publicIp", fontSize = 11.5.sp, color = TextSecondary)
                        Spacer(Modifier.width(4.dp))
                        Icon(Icons.Default.Refresh, contentDescription = "Refresh IP", tint = AccentSky, modifier = Modifier.size(14.dp))
                    }
                }

                Spacer(Modifier.height(14.dp))

                // Glowing Circular 1-Tap Connect Ring
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .size(134.dp)
                        .clip(CircleShape)
                        .background(if (connState == ConnectionState.CONNECTED) Color(0xFF0B2E28) else Color(0xFF102238))
                        .border(3.5.dp, ringColor, CircleShape)
                        .clickable(onClick = onToggleConnect)
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Icon(
                            Icons.Default.PowerSettingsNew,
                            contentDescription = "Connect",
                            tint = ringColor,
                            modifier = Modifier.size(38.dp)
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = when (connState) {
                                ConnectionState.CONNECTED -> "DISCONNECT"
                                ConnectionState.CONNECTING -> "STARTING..."
                                ConnectionState.RECONNECTING -> "FAILOVER..."
                                else -> "CONNECT"
                            },
                            fontWeight = FontWeight.Bold,
                            fontSize = 13.sp,
                            color = TextPrimary
                        )
                    }
                }

                Spacer(Modifier.height(14.dp))

                // Server Selector Box + Direct NetMod-style Edit & Add Buttons
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(modifier = Modifier.weight(1f)) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(BgInput)
                                .border(1.dp, BorderSubtle, RoundedCornerShape(10.dp))
                                .clickable { if (profiles.isNotEmpty()) dropdownExpanded = true }
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = selectedProfile?.name ?: "No Server — Tap Paste or +",
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 13.5.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = selectedProfile?.transportSummary ?: "VLESS • VMess • Trojan • SS • HY2 • .npv",
                                    fontSize = 11.sp,
                                    color = TextSecondary
                                )
                            }
                            Text(
                                text = selectedProfile?.pingDisplay ?: "▾",
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold,
                                color = AccentGreen
                            )
                        }

                        DropdownMenu(
                            expanded = dropdownExpanded,
                            onDismissRequest = { dropdownExpanded = false }
                        ) {
                            profiles.forEach { p ->
                                DropdownMenuItem(
                                    text = { Text("${p.name} (${p.pingDisplay})") },
                                    onClick = {
                                        viewModel.selectProfile(p)
                                        dropdownExpanded = false
                                    }
                                )
                            }
                        }
                    }

                    if (selectedProfile != null && !selectedProfile.isLocked) {
                        Box(
                            modifier = Modifier
                                .size(44.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(BgInput)
                                .border(1.dp, AccentCyan.copy(alpha = 0.6f), RoundedCornerShape(10.dp))
                                .clickable { onEditSelected(selectedProfile) },
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                Icons.Default.Edit,
                                contentDescription = "Edit V2Ray Config",
                                tint = AccentCyan,
                                modifier = Modifier.size(19.dp)
                            )
                        }
                    }

                    Box(
                        modifier = Modifier
                            .size(44.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(BgInput)
                            .border(1.dp, BorderSubtle, RoundedCornerShape(10.dp))
                            .clickable(onClick = onAddManual),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            Icons.Default.Add,
                            contentDescription = "New V2Ray Config",
                            tint = TextPrimary,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                }

                Spacer(Modifier.height(10.dp))

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = onPasteClipboard,
                        modifier = Modifier.weight(1f),
                        border = BorderStroke(1.dp, BorderSubtle)
                    ) {
                        Icon(Icons.Default.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Paste / .npv", fontSize = 12.sp)
                    }
                    Button(
                        onClick = onSmartFastest,
                        modifier = Modifier.weight(1f),
                        colors = ButtonDefaults.buttonColors(containerColor = AccentCyan)
                    ) {
                        Icon(Icons.Default.FlashOn, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Smart Fastest", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        // LIVE SPEED GRAPH & DATA QUOTA CARD
        CyberCard {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("LIVE SPEED & DATA USAGE", fontSize = 11.sp, fontWeight = FontWeight.Bold, color = AccentCyan)

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatMiniTile(
                        label = "↓ DOWNLOAD",
                        value = UsageSnapshot.formatSpeed(usage.downSpeedBps),
                        accent = AccentGreen,
                        modifier = Modifier.weight(1f)
                    )
                    StatMiniTile(
                        label = "↑ UPLOAD",
                        value = UsageSnapshot.formatSpeed(usage.upSpeedBps),
                        accent = AccentSky,
                        modifier = Modifier.weight(1f)
                    )
                    StatMiniTile(
                        label = "TODAY",
                        value = UsageSnapshot.formatBytes(usage.todayTotalBytes),
                        accent = AccentAmber,
                        modifier = Modifier.weight(1f)
                    )
                }

                LiveSpeedChartCanvas(samples = speedHistory)

                val maxPct = maxOf(usage.dailyQuotaPercent, usage.monthlyQuotaPercent).toFloat()
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text("Session: ${UsageSnapshot.formatBytes(usage.sessionTotalBytes)}", fontSize = 11.5.sp, color = TextSecondary)
                    Text("Month: ${UsageSnapshot.formatBytes(usage.monthTotalBytes)}", fontSize = 11.5.sp, color = TextSecondary)
                }

                LinearProgressIndicator(
                    progress = { (maxPct / 100f).coerceIn(0f, 1f) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(7.dp)
                        .clip(RoundedCornerShape(4.dp)),
                    color = when {
                        maxPct >= 100f -> AccentRed
                        maxPct >= settings.quotaWarningPercent -> AccentAmber
                        else -> AccentCyan
                    },
                    trackColor = BgInput
                )
            }
        }

        // QUICK AUTOMATION TOGGLES
        CyberCard {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("QUICK AUTOMATION", fontSize = 11.sp, fontWeight = FontWeight.Bold, color = AccentCyan)
                NetworkAutoSwitchSection(viewModel = viewModel)
                CompactSwitchRow("Auto-Turn On When Phone Starts", settings.autoConnectOnBoot) { v ->
                    viewModel.updateSettings { it.copy(autoConnectOnBoot = v) }
                }
                CompactSwitchRow("Smart Failover (Auto-Switch Fastest)", settings.enableSmartFailover) { v ->
                    viewModel.updateSettings { it.copy(enableSmartFailover = v) }
                }
                CompactSwitchRow("Share VPN on Wi-Fi Hotspot (:${settings.localProxyPort})", settings.allowLanHotspotSharing) { v ->
                    viewModel.updateSettings { it.copy(allowLanHotspotSharing = v) }
                }
            }
        }

        if (!isSimpleMode) {
            CyberCard {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("THROUGH-TUNNEL SPEED BENCHMARK", fontSize = 11.sp, fontWeight = FontWeight.Bold, color = AccentCyan)
                    Text(speedBenchText, fontSize = 12.5.sp, color = TextPrimary)
                    Button(
                        onClick = { viewModel.runSpeedBenchmark() },
                        enabled = !isTestingSpeed
                    ) {
                        Text(if (isTestingSpeed) "Testing..." else "🚀 Run Speed Test")
                    }
                }
            }
        }
    }
}

@Composable
private fun LiveSpeedChartCanvas(samples: List<SpeedSample>) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(112.dp)
            .clip(RoundedCornerShape(10.dp))
            .background(Color(0xFF080D18))
            .border(1.dp, BorderSubtle, RoundedCornerShape(10.dp))
            .padding(6.dp)
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            if (samples.size < 2) return@Canvas
            val w = size.width
            val h = size.height
            val maxVal = (samples.maxOf { maxOf(it.downloadBps, it.uploadBps) } * 1.15).coerceAtLeast(32768.0)

            for (i in 1..3) {
                val gy = h * (i / 4f)
                drawLine(BorderSubtle.copy(alpha = 0.45f), Offset(0f, gy), Offset(w, gy), strokeWidth = 1f)
            }

            val downPath = Path()
            val fillPath = Path().apply { moveTo(0f, h) }
            val upPath = Path()

            samples.forEachIndexed { idx, s ->
                val x = (idx.toFloat() / (samples.size - 1)) * w
                val dy = h - ((s.downloadBps / maxVal).coerceIn(0.0, 1.0).toFloat() * (h - 8f)) - 2f
                val uy = h - ((s.uploadBps / maxVal).coerceIn(0.0, 1.0).toFloat() * (h - 8f)) - 2f

                if (idx == 0) {
                    downPath.moveTo(x, dy)
                    upPath.moveTo(x, uy)
                } else {
                    downPath.lineTo(x, dy)
                    upPath.lineTo(x, uy)
                }
                fillPath.lineTo(x, dy)
            }
            fillPath.lineTo(w, h)
            fillPath.close()

            drawPath(
                path = fillPath,
                brush = Brush.verticalGradient(listOf(AccentGreen.copy(alpha = 0.26f), Color.Transparent))
            )
            drawPath(path = downPath, color = AccentGreen, style = Stroke(width = 4f))
            drawPath(path = upPath, color = AccentSky, style = Stroke(width = 2.6f))
        }
    }
}

@Composable
private fun ServersPage(
    viewModel: MainViewModel,
    onConnectProfile: (VpnProfile) -> Unit,
    onAddManual: () -> Unit,
    onEditProfile: (VpnProfile) -> Unit,
    onLockProfile: (VpnProfile) -> Unit,
    onShowQr: (VpnProfile) -> Unit,
    onPasteClipboard: () -> Unit,
    onPickNpvFile: () -> Unit,
    onPickQrImage: () -> Unit,
    onOpenSubDialog: () -> Unit
) {
    val appState by viewModel.appState.collectAsState()
    val settings = appState.settings
    var bugSniText by remember(settings.globalBugHostSni) { mutableStateOf(settings.globalBugHostSni) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Global Zero-Rated SNI / Bug Host Override
        CyberCard {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                CompactSwitchRow("Global SNI / Zero-Rated Bug Host Override", settings.enableGlobalBugHost) { enabled ->
                    viewModel.updateSettings { it.copy(enableGlobalBugHost = enabled, globalBugHostSni = bugSniText.trim()) }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = bugSniText,
                        onValueChange = { bugSniText = it },
                        placeholder = { Text("e.g. zoom.us, cdn.cloudflare.com", fontSize = 12.sp) },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    Button(onClick = {
                        viewModel.updateSettings {
                            it.copy(
                                globalBugHostSni = bugSniText.trim(),
                                enableGlobalBugHost = bugSniText.isNotBlank()
                            )
                        }
                    }) { Text("Apply") }
                }
            }
        }

        // Scrollable Action Bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Button(onClick = onAddManual) {
                Icon(Icons.Default.Add, null, Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp))
                Text("Add")
            }
            OutlinedButton(onClick = onPasteClipboard) { Text("📋 Paste") }
            OutlinedButton(onClick = onPickQrImage) { Text("📷 Scan QR") }
            OutlinedButton(onClick = onPickNpvFile) { Text("📂 Import .npv") }
            OutlinedButton(onClick = onOpenSubDialog) { Text("🔗 Add Sub") }
            OutlinedButton(onClick = { viewModel.refreshAllSubscriptions() }) { Text("🔄 Sync Subs") }
            OutlinedButton(onClick = { viewModel.pingAllAndSort() }) { Text("⚡ Ping All") }
        }

        LazyColumn(
            verticalArrangement = Arrangement.spacedBy(8.dp),
            contentPadding = PaddingValues(bottom = 16.dp),
            modifier = Modifier.weight(1f)
        ) {
            items(appState.profiles, key = { it.id }) { profile ->
                val isSelected = profile.id == settings.selectedProfileId
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = if (isSelected) Color(0xFF163250) else BgCard
                    ),
                    border = BorderStroke(1.dp, if (isSelected) AccentCyan else BorderSubtle),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onConnectProfile(profile) }
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(profile.name, fontWeight = FontWeight.Bold, fontSize = 14.5.sp, color = TextPrimary)
                                Text("${profile.transportSummary} • ${profile.displayEndpoint}", fontSize = 11.5.sp, color = TextSecondary)
                                if (profile.bugHostOverride.isNotBlank()) {
                                    Text("SNI Bug Host: ${profile.bugHostOverride}", fontSize = 11.sp, color = AccentSky)
                                }
                                if (settings.enableNetworkAutoSwitch) {
                                    val tags = buildList {
                                        if (profile.id == settings.wifiProfileId) add("📶 Wi-Fi Link")
                                        if (profile.id == settings.mobileDataProfileId) add("📱 Mobile Data Link")
                                    }
                                    if (tags.isNotEmpty()) {
                                        Text(
                                            text = tags.joinToString("  •  "),
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            color = AccentGreen
                                        )
                                    }
                                }
                            }
                            Text(
                                text = profile.pingDisplay,
                                fontWeight = FontWeight.Bold,
                                fontSize = 12.5.sp,
                                color = if (profile.lastPingMs in 1..180) AccentGreen else AccentAmber
                            )
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.End
                        ) {
                            IconButton(onClick = { onShowQr(profile) }) {
                                Icon(Icons.Default.QrCode, contentDescription = "QR", tint = TextSecondary)
                            }
                            IconButton(onClick = { onLockProfile(profile) }) {
                                Icon(Icons.Default.Lock, contentDescription = "Export Locked .npv", tint = AccentCyan)
                            }
                            if (!profile.isLocked) {
                                IconButton(onClick = { onEditProfile(profile) }) {
                                    Icon(Icons.Default.Edit, contentDescription = "Edit", tint = TextSecondary)
                                }
                            }
                            IconButton(onClick = { viewModel.deleteProfile(profile) }) {
                                Icon(Icons.Default.Delete, contentDescription = "Delete", tint = AccentRed)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DataUsagePage(viewModel: MainViewModel, usage: UsageSnapshot) {
    val appState by viewModel.appState.collectAsState()
    val sevenDays by viewModel.sevenDayHistory.collectAsState()
    val s = appState.settings

    var dailyMb by remember(s.dailyDataLimitMB) { mutableStateOf(s.dailyDataLimitMB.toString()) }
    var monthlyGb by remember(s.monthlyDataLimitGB) { mutableStateOf(s.monthlyDataLimitGB.toString()) }
    var warnPct by remember(s.quotaWarningPercent) { mutableStateOf(s.quotaWarningPercent.toString()) }
    var autoStop by remember(s.autoDisconnectOnQuota) { mutableStateOf(s.autoDisconnectOnQuota) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            StatMiniTile("SESSION", UsageSnapshot.formatBytes(usage.sessionTotalBytes), AccentCyan, Modifier.weight(1f))
            StatMiniTile("TODAY", UsageSnapshot.formatBytes(usage.todayTotalBytes), AccentGreen, Modifier.weight(1f))
            StatMiniTile("THIS MONTH", UsageSnapshot.formatBytes(usage.monthTotalBytes), AccentSky, Modifier.weight(1f))
        }

        // 7-Day Visual Bar Chart
        CyberCard {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text("LAST 7 DAYS DATA USAGE", fontSize = 11.sp, fontWeight = FontWeight.Bold, color = AccentCyan)
                    Text(
                        "Reset",
                        fontSize = 12.sp,
                        color = AccentRed,
                        modifier = Modifier.clickable { viewModel.resetDataUsageHistory() }
                    )
                }

                val maxDay = (sevenDays.maxOfOrNull { it.totalBytes } ?: 1L).coerceAtLeast(1024L * 1024L)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(115.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.Bottom
                ) {
                    sevenDays.forEach { day ->
                        val ratio = (day.totalBytes.toFloat() / maxDay.toFloat()).coerceIn(0.05f, 1f)
                        Column(
                            modifier = Modifier.weight(1f),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth(0.65f)
                                    .height((ratio * 84f).dp)
                                    .clip(RoundedCornerShape(topStart = 5.dp, topEnd = 5.dp))
                                    .background(AccentCyan)
                            )
                            Spacer(Modifier.height(4.dp))
                            Text(day.dateKey.takeLast(5), fontSize = 10.sp, color = TextSecondary)
                        }
                    }
                }
            }
        }

        // Quota & Auto-Cutoff Rules
        CyberCard {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("DATA CAPS & AUTO-CUTOFF ALERTS", fontSize = 11.sp, fontWeight = FontWeight.Bold, color = AccentCyan)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = dailyMb,
                        onValueChange = { dailyMb = it },
                        label = { Text("Daily (MB)") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = monthlyGb,
                        onValueChange = { monthlyGb = it },
                        label = { Text("Month (GB)") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = warnPct,
                        onValueChange = { warnPct = it },
                        label = { Text("Warn %") },
                        singleLine = true,
                        modifier = Modifier.weight(0.8f)
                    )
                }

                CompactSwitchRow("Auto-disconnect VPN at 100% data limit", autoStop) { autoStop = it }

                Button(onClick = {
                    viewModel.updateSettings {
                        it.copy(
                            dailyDataLimitMB = dailyMb.toLongOrNull()?.coerceAtLeast(0L) ?: 0L,
                            monthlyDataLimitGB = monthlyGb.toDoubleOrNull()?.coerceAtLeast(0.0) ?: 0.0,
                            quotaWarningPercent = (warnPct.toIntOrNull() ?: 80).coerceIn(50, 99),
                            autoDisconnectOnQuota = autoStop
                        )
                    }
                }) { Text("Save Data Cap Rules") }
            }
        }
    }
}

@Composable
private fun NetModToolsPage(viewModel: MainViewModel) {
    val context = LocalContext.current
    val appState by viewModel.appState.collectAsState()
    val scanResults by viewModel.scanResults.collectAsState()
    val isScanning by viewModel.isScanningHosts.collectAsState()
    val installedApps by viewModel.installedApps.collectAsState()

    var subTab by remember { mutableIntStateOf(0) }
    var bugHost by remember { mutableStateOf("cdn.cloudflare.com") }
    var path by remember { mutableStateOf("/") }
    var injMode by remember { mutableStateOf(PayloadInjectionMode.WEBSOCKET_UPGRADE) }
    var generatedPayload by remember { mutableStateOf(NetModTools.generatePayload(PayloadRequest())) }

    var scannerHosts by remember { mutableStateOf("cloudflare.com\nzoom.us\nwhatsapp.net\nfast.com") }
    var scannerPort by remember { mutableStateOf("443") }
    var appFilterQuery by remember { mutableStateOf("") }

    LaunchedEffect(subTab) {
        if (subTab == 2) viewModel.loadInstalledAppsIfNeeded()
    }

    Column(modifier = Modifier.fillMaxSize().padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(selected = subTab == 0, onClick = { subTab = 0 }, label = { Text("Payload Builder") })
            FilterChip(selected = subTab == 1, onClick = { subTab = 1 }, label = { Text("SNI Host Scanner") })
            FilterChip(selected = subTab == 2, onClick = { subTab = 2 }, label = { Text("Per-App VPN") })
        }

        when (subTab) {
            0 -> {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    CyberCard {
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text("HTTP PAYLOAD & HEADER GENERATOR", fontSize = 11.sp, fontWeight = FontWeight.Bold, color = AccentCyan)
                            OutlinedTextField(
                                value = bugHost,
                                onValueChange = {
                                    bugHost = it
                                    generatedPayload = NetModTools.generatePayload(PayloadRequest(bugHost = it, path = path, mode = injMode))
                                },
                                label = { Text("Bug Host / Front Domain") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Row(
                                modifier = Modifier.horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                PayloadInjectionMode.entries.forEach { mode ->
                                    FilterChip(
                                        selected = injMode == mode,
                                        onClick = {
                                            injMode = mode
                                            generatedPayload = NetModTools.generatePayload(PayloadRequest(bugHost = bugHost, path = path, mode = mode))
                                        },
                                        label = { Text(mode.label, fontSize = 11.sp) }
                                    )
                                }
                            }
                            OutlinedTextField(
                                value = generatedPayload,
                                onValueChange = { generatedPayload = it },
                                label = { Text("Generated Payload") },
                                modifier = Modifier.fillMaxWidth().height(110.dp)
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(onClick = { copyToClipboard(context, generatedPayload) }) { Text("Copy") }
                                Button(onClick = {
                                    viewModel.applyPayloadToSelected(PayloadRequest(bugHost = bugHost, path = path, mode = injMode))
                                }) { Text("Apply to Selected Server") }
                            }
                        }
                    }
                }
            }

            1 -> {
                CyberCard {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("CONCURRENT SNI & CDN BUG HOST SCANNER", fontSize = 11.sp, fontWeight = FontWeight.Bold, color = AccentCyan)
                        OutlinedTextField(
                            value = scannerHosts,
                            onValueChange = { scannerHosts = it },
                            label = { Text("Hosts (one per line)") },
                            modifier = Modifier.fillMaxWidth().height(96.dp)
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                            OutlinedTextField(
                                value = scannerPort,
                                onValueChange = { scannerPort = it },
                                label = { Text("Port") },
                                singleLine = true,
                                modifier = Modifier.width(96.dp)
                            )
                            Button(
                                onClick = { viewModel.scanBugHosts(scannerHosts, scannerPort.toIntOrNull() ?: 443) },
                                enabled = !isScanning
                            ) { Text(if (isScanning) "Scanning..." else "🔍 Scan Hosts") }
                        }
                    }
                }

                LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.weight(1f)) {
                    items(scanResults) { r ->
                        CyberCard {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text("${r.host} (${r.resolvedIp})", fontWeight = FontWeight.Bold, fontSize = 13.sp)
                                    Text("${r.httpStatus} • ${r.serverHeader} • ${r.tlsProtocol}", fontSize = 11.5.sp, color = TextSecondary)
                                }
                                TextButton(onClick = {
                                    viewModel.updateSettings { it.copy(enableGlobalBugHost = true, globalBugHostSni = r.host) }
                                }) {
                                    Text(if (r.reachable) "${r.latencyMs} ms • Use" else "Failed", color = if (r.reachable) AccentGreen else AccentRed)
                                }
                            }
                        }
                    }
                }
            }

            2 -> {
                val mode = appState.settings.splitTunnelMode
                val selectedPkgs = appState.settings.selectedApps
                CyberCard {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("PER-APP VPN SPLIT TUNNELING", fontSize = 11.sp, fontWeight = FontWeight.Bold, color = AccentCyan)
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.horizontalScroll(rememberScrollState())) {
                            FilterChip(selected = mode == SplitTunnelMode.ALL_APPS, onClick = { viewModel.setSplitTunnelMode(SplitTunnelMode.ALL_APPS) }, label = { Text("All Apps") })
                            FilterChip(selected = mode == SplitTunnelMode.BYPASS_SELECTED, onClick = { viewModel.setSplitTunnelMode(SplitTunnelMode.BYPASS_SELECTED) }, label = { Text("Bypass Checked") })
                            FilterChip(selected = mode == SplitTunnelMode.ONLY_SELECTED, onClick = { viewModel.setSplitTunnelMode(SplitTunnelMode.ONLY_SELECTED) }, label = { Text("Only Checked") })
                        }
                        OutlinedTextField(
                            value = appFilterQuery,
                            onValueChange = { appFilterQuery = it },
                            placeholder = { Text("Search installed Android apps...") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }

                val filteredApps = remember(installedApps, appFilterQuery) {
                    if (appFilterQuery.isBlank()) installedApps
                    else installedApps.filter {
                        it.label.contains(appFilterQuery, true) || it.packageName.contains(appFilterQuery, true)
                    }
                }

                LazyColumn(verticalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.weight(1f)) {
                    items(filteredApps, key = { it.packageName }) { app ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(9.dp))
                                .background(BgCard)
                                .clickable { viewModel.toggleSplitTunnelApp(app.packageName) }
                                .padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(
                                checked = app.packageName in selectedPkgs,
                                onCheckedChange = { viewModel.toggleSplitTunnelApp(app.packageName) }
                            )
                            Column(modifier = Modifier.padding(start = 6.dp)) {
                                Text(app.label, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                                Text(app.packageName, fontSize = 11.sp, color = TextSecondary)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsAndLogsPage(viewModel: MainViewModel) {
    val context = LocalContext.current
    val appState by viewModel.appState.collectAsState()
    val logs by viewModel.logs.collectAsState()
    val s = appState.settings

    var dns1 by remember(s.primaryDns) { mutableStateOf(s.primaryDns) }
    var portStr by remember(s.localProxyPort) { mutableStateOf(s.localProxyPort.toString()) }
    val lanIp = remember { NetworkDiagnostics.getLocalLanIp() }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        CyberCard {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("WI-FI ↔ MOBILE DATA V2RAY AUTO-SWITCH", fontSize = 11.sp, fontWeight = FontWeight.Bold, color = AccentCyan)
                NetworkAutoSwitchSection(viewModel = viewModel)
            }
        }

        CyberCard {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("BOOT, HOTSPOT TETHERING & SECURITY", fontSize = 11.sp, fontWeight = FontWeight.Bold, color = AccentCyan)
                CompactSwitchRow("Auto-Connect VPN on Phone Boot", s.autoConnectOnBoot) { v ->
                    viewModel.updateSettings { it.copy(autoConnectOnBoot = v) }
                }
                CompactSwitchRow("Smart Failover Watchdog", s.enableSmartFailover) { v ->
                    viewModel.updateSettings { it.copy(enableSmartFailover = v) }
                }
                CompactSwitchRow("Bypass Local LAN / Wi-Fi Subnets", s.bypassLanAndPrivate) { v ->
                    viewModel.updateSettings { it.copy(bypassLanAndPrivate = v) }
                }
                CompactSwitchRow("Block Ad & Tracker Domains", s.blockAdsAndTrackers) { v ->
                    viewModel.updateSettings { it.copy(blockAdsAndTrackers = v) }
                }
                CompactSwitchRow("Wi-Fi Hotspot Proxy Sharing", s.allowLanHotspotSharing) { v ->
                    viewModel.updateSettings { it.copy(allowLanHotspotSharing = v) }
                }
                Text("Hotspot Proxy Endpoint: $lanIp:${s.localProxyPort} (SOCKS5/HTTP)", fontSize = 11.5.sp, color = AccentSky)

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = portStr,
                        onValueChange = { portStr = it },
                        label = { Text("Proxy Port") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = dns1,
                        onValueChange = { dns1 = it },
                        label = { Text("Primary DNS") },
                        singleLine = true,
                        modifier = Modifier.weight(1.3f)
                    )
                }

                Button(onClick = {
                    viewModel.updateSettings {
                        it.copy(
                            localProxyPort = (portStr.toIntOrNull() ?: 10808).coerceIn(1025, 65534),
                            primaryDns = dns1.trim().ifBlank { "1.1.1.1" }
                        )
                    }
                }) { Text("Save Network Settings") }
            }
        }

        CyberCard {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text("LIVE CORE & TUNNEL LOGS", fontSize = 11.sp, fontWeight = FontWeight.Bold, color = AccentCyan)
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text("Copy", fontSize = 12.sp, color = AccentSky, modifier = Modifier.clickable {
                            copyToClipboard(context, logs.joinToString("\n"))
                        })
                        Text("Clear", fontSize = 12.sp, color = AccentRed, modifier = Modifier.clickable {
                            TunnelRuntimeBus.clearLogs()
                        })
                    }
                }

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(180.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(Color(0xFF070B14))
                        .padding(8.dp)
                        .verticalScroll(rememberScrollState())
                ) {
                    Text(
                        text = if (logs.isEmpty()) "Ready — connect to stream live Xray TUN logs." else logs.takeLast(80).joinToString("\n"),
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        color = TextSecondary
                    )
                }
            }
        }

        AboutAndUpdateCards(viewModel = viewModel)
    }
}

@Composable
private fun ExportLockedNpvDialog(
    profile: VpnProfile,
    viewModel: MainViewModel,
    onDismiss: () -> Unit,
    onShowQr: (String, String) -> Unit
) {
    val context = LocalContext.current
    var author by remember { mutableStateOf("NetPulse Admin") }
    var note by remember { mutableStateOf("Locked High-Speed Tunnel (Windows & Android)") }
    var password by remember { mutableStateOf("") }
    var days by remember { mutableStateOf("30") }
    var bindDevice by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = BgCard,
        title = { Text("🔒 Export Locked .npv Config", fontWeight = FontWeight.Bold, fontSize = 16.sp) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("AES-256-GCM encrypted — works on both NetPulse Windows & Android!", fontSize = 12.sp, color = TextSecondary)
                OutlinedTextField(value = author, onValueChange = { author = it }, label = { Text("Author") }, singleLine = true)
                OutlinedTextField(value = note, onValueChange = { note = it }, label = { Text("Banner Note") }, singleLine = true)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = password, onValueChange = { password = it }, label = { Text("Optional Password") }, singleLine = true, modifier = Modifier.weight(1.6f))
                    OutlinedTextField(value = days, onValueChange = { days = it }, label = { Text("Days") }, singleLine = true, modifier = Modifier.weight(1f))
                }
                CompactSwitchRow("Bind to this Device ID (${viewModel.getDeviceHardwareId().take(8)}…)", bindDevice) { bindDevice = it }
            }
        },
        confirmButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedButton(onClick = {
                    val npv = viewModel.exportLockedNpv(profile, author, note, password, days.toIntOrNull() ?: 0, bindDevice)
                    onShowQr(profile.name, npv)
                }) { Text("QR") }

                Button(onClick = {
                    val npv = viewModel.exportLockedNpv(profile, author, note, password, days.toIntOrNull() ?: 0, bindDevice)
                    copyToClipboard(context, npv)
                    val sendIntent = Intent(Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(Intent.EXTRA_SUBJECT, "${profile.name}.npv")
                        putExtra(Intent.EXTRA_TEXT, npv)
                    }
                    context.startActivity(Intent.createChooser(sendIntent, "Share Locked .npv Config"))
                    onDismiss()
                }) {
                    Icon(Icons.Default.Share, null, Modifier.size(15.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Copy & Share")
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

@Composable
private fun CyberCard(content: @Composable () -> Unit) {
    Card(
        colors = CardDefaults.cardColors(containerColor = BgCard),
        border = BorderStroke(1.dp, BorderSubtle),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Box(modifier = Modifier.padding(14.dp)) {
            content()
        }
    }
}

@Composable
private fun StatMiniTile(
    label: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(BgInput)
            .border(1.dp, BorderSubtle, RoundedCornerShape(10.dp))
            .padding(horizontal = 10.dp, vertical = 8.dp)
    ) {
        Text(label, fontSize = 10.sp, fontWeight = FontWeight.Bold, color = accent)
        Spacer(Modifier.height(3.dp))
        Text(value, fontSize = 13.5.sp, fontWeight = FontWeight.Bold, color = TextPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
private fun NetworkAutoSwitchSection(viewModel: MainViewModel) {
    val appState by viewModel.appState.collectAsState()
    val physicalNetwork by viewModel.physicalNetwork.collectAsState()
    val settings = appState.settings
    val profiles = appState.profiles

    val netBadgeText = when (physicalNetwork) {
        PhysicalNetworkType.WIFI -> "📶 Wi-Fi Active"
        PhysicalNetworkType.MOBILE_DATA -> "📱 Mobile Data Active"
        PhysicalNetworkType.OTHER -> "Offline"
    }
    val netBadgeColor = when (physicalNetwork) {
        PhysicalNetworkType.WIFI -> AccentGreen
        PhysicalNetworkType.MOBILE_DATA -> AccentSky
        PhysicalNetworkType.OTHER -> TextMuted
    }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    "Auto-Switch Link (Wi-Fi ↔ Mobile Data)",
                    fontSize = 13.sp,
                    color = TextPrimary,
                    fontWeight = FontWeight.Medium
                )
                Text(
                    text = "Current Radio: $netBadgeText",
                    fontSize = 11.sp,
                    color = netBadgeColor,
                    fontWeight = FontWeight.SemiBold
                )
            }
            Switch(
                checked = settings.enableNetworkAutoSwitch,
                onCheckedChange = { viewModel.setNetworkAutoSwitch(it) }
            )
        }

        if (settings.enableNetworkAutoSwitch) {
            if (profiles.isEmpty()) {
                Text(
                    text = "Import your Wi-Fi and Mobile Data V2Ray links first to assign them here.",
                    fontSize = 11.5.sp,
                    color = AccentAmber
                )
            } else {
                val wifiSelected = profiles.firstOrNull { it.id == settings.wifiProfileId } ?: profiles.first()
                val dataSelected = profiles.firstOrNull { it.id == settings.mobileDataProfileId }
                    ?: profiles.firstOrNull { it.id != wifiSelected.id }
                    ?: profiles.first()

                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(BgMain)
                        .border(1.dp, BorderSubtle, RoundedCornerShape(10.dp))
                        .padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    AutoLinkDropdownRow(
                        title = "📶 Wi-Fi V2Ray Link",
                        isActiveNow = physicalNetwork == PhysicalNetworkType.WIFI,
                        selectedProfile = wifiSelected,
                        profiles = profiles,
                        onSelect = { viewModel.setWifiAutoProfile(it) }
                    )
                    AutoLinkDropdownRow(
                        title = "📱 Mobile Data V2Ray Link",
                        isActiveNow = physicalNetwork == PhysicalNetworkType.MOBILE_DATA,
                        selectedProfile = dataSelected,
                        profiles = profiles,
                        onSelect = { viewModel.setMobileDataAutoProfile(it) }
                    )
                }
            }
        }
    }
}

@Composable
private fun AutoLinkDropdownRow(
    title: String,
    isActiveNow: Boolean,
    selectedProfile: VpnProfile,
    profiles: List<VpnProfile>,
    onSelect: (VpnProfile) -> Unit
) {
    var expanded by remember { mutableStateOf(false) }

    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(title, fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold, color = TextSecondary)
            if (isActiveNow) {
                Text(
                    text = "ACTIVE",
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    color = AccentGreen
                )
            }
        }

        Box(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(BgInput)
                    .border(1.dp, if (isActiveNow) AccentCyan else BorderSubtle, RoundedCornerShape(8.dp))
                    .clickable { expanded = true }
                    .padding(horizontal = 10.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "${selectedProfile.name} (${selectedProfile.protocol.name})",
                    fontSize = 12.5.sp,
                    color = TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Text("▾", fontSize = 13.sp, color = AccentCyan, fontWeight = FontWeight.Bold)
            }

            DropdownMenu(
                expanded = expanded,
                onDismissRequest = { expanded = false }
            ) {
                profiles.forEach { p ->
                    DropdownMenuItem(
                        text = { Text("${p.name} (${p.transportSummary})") },
                        onClick = {
                            onSelect(p)
                            expanded = false
                        }
                    )
                }
            }
        }
    }
}

@Composable
private fun CompactSwitchRow(label: String, checked: Boolean, onChanged: (Boolean) -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(label, fontSize = 13.sp, color = TextPrimary, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = onChanged)
    }
}

private fun copyToClipboard(context: Context, text: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
    cm.setPrimaryClip(ClipData.newPlainText("NetPulseVPN", text))
}

private fun pasteFromClipboard(context: Context): String? {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return null
    val item = cm.primaryClip?.getItemAt(0) ?: return null
    return item.coerceToText(context)?.toString()
}
