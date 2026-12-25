package com.netpulse.vpn

import android.Manifest
import android.content.Intent
import android.graphics.BitmapFactory
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import com.netpulse.vpn.service.NetPulseVpnService
import com.netpulse.vpn.ui.MainViewModel
import com.netpulse.vpn.ui.NetPulseScreen
import com.netpulse.vpn.ui.theme.NetPulseTheme

class MainActivity : ComponentActivity() {
    private val viewModel: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        handleIncomingIntent(intent)

        setContent {
            NetPulseTheme {
                val toast by viewModel.toastMessage.collectAsState()

                val notifPermissionLauncher = rememberLauncherForActivityResult(
                    ActivityResultContracts.RequestPermission()
                ) { }

                val vpnConsentLauncher = rememberLauncherForActivityResult(
                    ActivityResultContracts.StartActivityForResult()
                ) { result ->
                    if (result.resultCode == RESULT_OK) {
                        NetPulseVpnService.startTunnel(applicationContext)
                    } else {
                        Toast.makeText(this, "VPN permission is required to start tunnel.", Toast.LENGTH_SHORT).show()
                    }
                }

                val openNpvFileLauncher = rememberLauncherForActivityResult(
                    ActivityResultContracts.OpenDocument()
                ) { uri: Uri? ->
                    if (uri != null) {
                        runCatching {
                            contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
                        }.getOrNull()?.let { content ->
                            viewModel.importRawText(content, ".npv File")
                        }
                    }
                }

                val pickQrImageLauncher = rememberLauncherForActivityResult(
                    ActivityResultContracts.GetContent()
                ) { uri: Uri? ->
                    if (uri != null) {
                        runCatching {
                            contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it) }
                        }.getOrNull()?.let { bmp ->
                            viewModel.importQrBitmap(bmp)
                        }
                    }
                }

                LaunchedEffect(Unit) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                    }
                }

                LaunchedEffect(toast) {
                    toast?.let {
                        Toast.makeText(this@MainActivity, it, Toast.LENGTH_SHORT).show()
                        viewModel.consumeToast()
                    }
                }

                NetPulseScreen(
                    viewModel = viewModel,
                    onRequestStartVpn = {
                        if (viewModel.getSelectedProfile() == null) {
                            Toast.makeText(this, "Paste or add a VPN server link first!", Toast.LENGTH_SHORT).show()
                        } else {
                            val prepareIntent = VpnService.prepare(this)
                            if (prepareIntent != null) {
                                vpnConsentLauncher.launch(prepareIntent)
                            } else {
                                NetPulseVpnService.startTunnel(applicationContext)
                            }
                        }
                    },
                    onPickNpvFile = { openNpvFileLauncher.launch(arrayOf("*/*")) },
                    onPickQrImage = { pickQrImageLauncher.launch("image/*") }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(intent: Intent?) {
        val dataString = intent?.dataString ?: return
        if (dataString.isNotBlank()) {
            viewModel.importRawText(dataString, "Deep Link")
        }
    }
}
