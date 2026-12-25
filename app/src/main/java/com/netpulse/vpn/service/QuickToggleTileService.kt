package com.netpulse.vpn.service

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.netpulse.vpn.MainActivity
import com.netpulse.vpn.core.model.ConnectionState
import com.netpulse.vpn.core.storage.TunnelRuntimeBus

class QuickToggleTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTileState()
    }

    override fun onClick() {
        super.onClick()
        val state = TunnelRuntimeBus.connectionState.value
        if (state == ConnectionState.CONNECTED || state == ConnectionState.CONNECTING) {
            NetPulseVpnService.stopTunnel(applicationContext)
            refreshTileState(forceState = ConnectionState.DISCONNECTED)
            return
        }

        if (VpnService.prepare(applicationContext) == null) {
            NetPulseVpnService.startTunnel(applicationContext)
            refreshTileState(forceState = ConnectionState.CONNECTING)
        } else {
            val openApp = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = PendingIntent.getActivity(
                    this,
                    0,
                    openApp,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(openApp)
            }
        }
    }

    private fun refreshTileState(forceState: ConnectionState? = null) {
        val tile = qsTile ?: return
        val current = forceState ?: TunnelRuntimeBus.connectionState.value
        when (current) {
            ConnectionState.CONNECTED -> {
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = TunnelRuntimeBus.activeProfileName.value.ifBlank { "Protected" }
                }
            }
            ConnectionState.CONNECTING, ConnectionState.RECONNECTING -> {
                tile.state = Tile.STATE_ACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Connecting..."
                }
            }
            else -> {
                tile.state = Tile.STATE_INACTIVE
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Off"
                }
            }
        }
        tile.updateTile()
    }
}
