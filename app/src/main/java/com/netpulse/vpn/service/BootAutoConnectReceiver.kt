package com.netpulse.vpn.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.netpulse.vpn.core.storage.AppStorage
import com.netpulse.vpn.core.storage.TunnelRuntimeBus

class BootAutoConnectReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action == Intent.ACTION_BOOT_COMPLETED ||
            action == Intent.ACTION_MY_PACKAGE_REPLACED ||
            action == "android.intent.action.QUICKBOOT_POWERON"
        ) {
            val storage = AppStorage(context.applicationContext)
            val state = storage.loadState()
            if (state.settings.autoConnectOnBoot && state.profiles.isNotEmpty()) {
                if (VpnService.prepare(context) == null) {
                    TunnelRuntimeBus.appendLog("[INFO] Phone boot detected — auto-starting VPN tunnel.")
                    NetPulseVpnService.startTunnel(context.applicationContext)
                }
            }
        }
    }
}
