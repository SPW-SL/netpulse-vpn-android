package com.netpulse.vpn.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.OpenInNew
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.Computer
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.SystemUpdate
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.netpulse.vpn.BuildConfig
import com.netpulse.vpn.R
import com.netpulse.vpn.core.model.UsageSnapshot
import com.netpulse.vpn.core.update.AppUpdater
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
import com.netpulse.vpn.ui.theme.TextPrimary
import com.netpulse.vpn.ui.theme.TextSecondary
import libv2ray.Libv2ray

@Composable
fun AboutAndUpdateDialog(
    viewModel: MainViewModel,
    onDismiss: () -> Unit
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false
        )
    ) {
        Surface(color = BgMain, modifier = Modifier.fillMaxSize()) {
            Column(modifier = Modifier.fillMaxSize()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(Color(0xFF0E1424))
                        .statusBarsPadding()
                        .padding(horizontal = 8.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    IconButton(onClick = onDismiss) {
                        Icon(Icons.Default.Close, contentDescription = "Close", tint = TextPrimary)
                    }
                    Text(
                        text = "App Update & About",
                        fontSize = 18.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = TextPrimary,
                        modifier = Modifier.padding(start = 6.dp)
                    )
                }

                HorizontalDivider(color = BorderSubtle, thickness = 1.dp)

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .navigationBarsPadding()
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    AboutAndUpdateCards(viewModel = viewModel)
                }
            }
        }
    }
}

@Composable
fun AboutAndUpdateCards(viewModel: MainViewModel) {
    val context = LocalContext.current
    val updateState by viewModel.updateUiState.collectAsState()
    val primaryAbi = remember { Build.SUPPORTED_ABIS.firstOrNull() ?: "universal" }
    val coreVer = remember {
        runCatching { Libv2ray.checkVersionX() }.getOrDefault("Xray-core v26.12.22")
    }

    // CARD 1: IN-APP SELF-UPDATER
    Card(
        colors = CardDefaults.cardColors(containerColor = BgCard),
        border = BorderStroke(1.dp, BorderSubtle),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    "IN-APP UPDATE",
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    color = AccentCyan
                )
                Text(
                    "Installed: v${BuildConfig.VERSION_NAME} ($primaryAbi)",
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    color = TextSecondary
                )
            }

            when (val st = updateState) {
                is UpdateUiState.Idle -> {
                    Text(
                        "Update NetPulse VPN directly inside the app without opening GitHub or manually choosing APK files.",
                        fontSize = 12.5.sp,
                        color = TextSecondary
                    )
                    Button(
                        onClick = { viewModel.checkForAppUpdates(silent = false) },
                        colors = ButtonDefaults.buttonColors(containerColor = AccentCyan),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(17.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Check for Updates", fontWeight = FontWeight.Bold)
                    }
                }

                is UpdateUiState.Checking -> {
                    Text(
                        "Checking SPW-SL/netpulse-vpn-android for new releases...",
                        fontSize = 12.5.sp,
                        color = TextPrimary
                    )
                    LinearProgressIndicator(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(4.dp)),
                        color = AccentCyan,
                        trackColor = BgInput
                    )
                }

                is UpdateUiState.UpToDate -> {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(AccentGreen.copy(alpha = 0.13f))
                            .border(1.dp, AccentGreen.copy(alpha = 0.5f), RoundedCornerShape(10.dp))
                            .padding(10.dp)
                    ) {
                        Text(
                            "✓ You are on the latest version (v${st.currentVersion}).",
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = AccentGreen
                        )
                    }
                    OutlinedButton(
                        onClick = { viewModel.checkForAppUpdates(silent = false) },
                        border = BorderStroke(1.dp, BorderSubtle),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Check Again")
                    }
                }

                is UpdateUiState.UpdateAvailable -> {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(AccentCyan.copy(alpha = 0.12f))
                            .border(1.dp, AccentCyan, RoundedCornerShape(10.dp))
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            "🎉 New Version Available: ${st.release.versionTag}",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold,
                            color = AccentGreen
                        )
                        Text(
                            "Package: ${st.release.apkName}" +
                                if (st.release.apkSizeBytes > 0L) " • ${UsageSnapshot.formatBytes(st.release.apkSizeBytes)}" else "",
                            fontSize = 11.5.sp,
                            color = TextSecondary
                        )
                        if (st.release.releaseNotes.isNotBlank()) {
                            Text(
                                text = st.release.releaseNotes.take(280),
                                fontSize = 11.5.sp,
                                color = TextPrimary
                            )
                        }
                    }

                    Button(
                        onClick = { viewModel.downloadAndInstallUpdate(st.release) },
                        colors = ButtonDefaults.buttonColors(containerColor = AccentGreen),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(
                            Icons.Default.SystemUpdate,
                            contentDescription = null,
                            tint = Color(0xFF04131D),
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            "Download & Update Now",
                            fontWeight = FontWeight.Bold,
                            color = Color(0xFF04131D)
                        )
                    }
                }

                is UpdateUiState.Downloading -> {
                    val progressText = if (st.totalBytes > 0L) {
                        "Downloading ${st.release.versionTag}... ${st.progressPercent}% (${UsageSnapshot.formatBytes(st.downloadedBytes)} / ${UsageSnapshot.formatBytes(st.totalBytes)})"
                    } else {
                        "Downloading ${st.release.versionTag}... ${UsageSnapshot.formatBytes(st.downloadedBytes)}"
                    }
                    Text(progressText, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold, color = TextPrimary)
                    LinearProgressIndicator(
                        progress = { (st.progressPercent / 100f).coerceIn(0f, 1f) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(8.dp)
                            .clip(RoundedCornerShape(4.dp)),
                        color = AccentGreen,
                        trackColor = BgInput
                    )
                }

                is UpdateUiState.ReadyToInstall -> {
                    if (st.needsUnknownSourcePermission) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(AccentAmber.copy(alpha = 0.15f))
                                .border(1.dp, AccentAmber, RoundedCornerShape(10.dp))
                                .padding(10.dp)
                        ) {
                            Text(
                                "Update downloaded! Allow 'Install unknown apps' for NetPulse VPN, then tap Install below (no re-download needed).",
                                fontSize = 12.sp,
                                color = AccentAmber
                            )
                        }
                    }
                    Button(
                        onClick = { viewModel.installReadyUpdate(st.release, st.apkFilePath) },
                        colors = ButtonDefaults.buttonColors(containerColor = AccentGreen),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(
                            Icons.Default.SystemUpdate,
                            contentDescription = null,
                            tint = Color(0xFF04131D),
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            "Install Downloaded Update (${st.release.versionTag})",
                            fontWeight = FontWeight.Bold,
                            color = Color(0xFF04131D)
                        )
                    }
                }

                is UpdateUiState.Error -> {
                    Text(st.message, fontSize = 12.sp, color = AccentRed)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        Button(
                            onClick = { viewModel.checkForAppUpdates(silent = false) },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Retry")
                        }
                        OutlinedButton(
                            onClick = { openExternalUrl(context, AppUpdater.RELEASES_PAGE_URL) },
                            border = BorderStroke(1.dp, BorderSubtle),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("GitHub Page")
                        }
                    }
                }
            }
        }
    }

    // CARD 2: ABOUT APP & DEVELOPER INFO
    Card(
        colors = CardDefaults.cardColors(containerColor = BgCard),
        border = BorderStroke(1.dp, BorderSubtle),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                "ABOUT NETPULSE VPN & DEVELOPER",
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold,
                color = AccentCyan
            )

            Row(verticalAlignment = Alignment.CenterVertically) {
                Image(
                    painter = painterResource(id = R.drawable.app_logo),
                    contentDescription = "NetPulse VPN Logo",
                    modifier = Modifier
                        .size(52.dp)
                        .clip(RoundedCornerShape(12.dp))
                )
                Spacer(Modifier.width(12.dp))
                Column {
                    Text(
                        "NetPulse VPN for Android",
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold,
                        color = TextPrimary
                    )
                    Text(
                        "Version ${BuildConfig.VERSION_NAME} (Build ${BuildConfig.VERSION_CODE})",
                        fontSize = 12.sp,
                        color = AccentGreen,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        "Developed by @${AppUpdater.DEVELOPER_USERNAME}",
                        fontSize = 12.sp,
                        color = AccentSky
                    )
                }
            }

            HorizontalDivider(color = BorderSubtle.copy(alpha = 0.7f))

            AboutDetailRow("Developer", "@${AppUpdater.DEVELOPER_USERNAME}")
            AboutDetailRow("Core Engine", coreVer)
            AboutDetailRow("Device Architecture", primaryAbi)
            AboutDetailRow("Locked Config Format", "NPV1 (AES-256-GCM • Windows & Android)")
            AboutDetailRow("License", "MIT Open-Source License")

            HorizontalDivider(color = BorderSubtle.copy(alpha = 0.7f))

            AboutLinkButton(
                icon = Icons.Default.Person,
                title = "Developer GitHub (@${AppUpdater.DEVELOPER_USERNAME})",
                subtitle = AppUpdater.DEVELOPER_GITHUB_URL,
                onClick = { openExternalUrl(context, AppUpdater.DEVELOPER_GITHUB_URL) }
            )
            AboutLinkButton(
                icon = Icons.Default.Code,
                title = "NetPulse VPN Android Repository",
                subtitle = AppUpdater.ANDROID_REPO_URL,
                onClick = { openExternalUrl(context, AppUpdater.ANDROID_REPO_URL) }
            )
            AboutLinkButton(
                icon = Icons.Default.Computer,
                title = "NetPulse VPN for Windows PC",
                subtitle = AppUpdater.WINDOWS_REPO_URL,
                onClick = { openExternalUrl(context, AppUpdater.WINDOWS_REPO_URL) }
            )
        }
    }
}

@Composable
private fun AboutDetailRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(label, fontSize = 12.sp, color = TextSecondary)
        Text(
            value,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            color = TextPrimary
        )
    }
}

@Composable
private fun AboutLinkButton(
    icon: ImageVector,
    title: String,
    subtitle: String,
    onClick: () -> Unit
) {
    OutlinedButton(
        onClick = onClick,
        border = BorderStroke(1.dp, BorderSubtle),
        shape = RoundedCornerShape(10.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                Icon(icon, contentDescription = null, tint = AccentCyan, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(10.dp))
                Column {
                    Text(title, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold, color = TextPrimary)
                    Text(subtitle, fontSize = 10.5.sp, color = TextSecondary)
                }
            }
            Icon(Icons.AutoMirrored.Filled.OpenInNew, contentDescription = null, tint = AccentSky, modifier = Modifier.size(15.dp))
        }
    }
}

private fun openExternalUrl(context: Context, url: String) {
    runCatching {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
    }
}
