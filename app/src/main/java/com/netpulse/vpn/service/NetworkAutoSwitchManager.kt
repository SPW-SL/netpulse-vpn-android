package com.netpulse.vpn.service

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import com.netpulse.vpn.core.model.PhysicalNetworkType
import com.netpulse.vpn.core.model.VpnProfile
import com.netpulse.vpn.core.storage.AppStorage
import com.netpulse.vpn.core.storage.TunnelRuntimeBus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Monitors the real non-VPN physical radio (Wi-Fi vs Mobile Data) even while
 * NetPulseVpnService's TUN interface is active, automatically updating the selected
 * V2Ray profile and hot-swapping an active tunnel when transitioning between Wi-Fi and Mobile Data.
 */
object NetworkAutoSwitchManager {

    fun interface ActiveTunnelSwitchListener {
        fun onPhysicalTransportChanged(
            transport: PhysicalNetworkType,
            underlyingNetwork: Network?,
            autoSelectedProfile: VpnProfile?
        )
    }

    private const val HANDOFF_DEBOUNCE_MS = 650L

    private val started = AtomicBoolean(false)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val trackedNetworks = ConcurrentHashMap<Network, NetworkCapabilities>()
    private val evalLock = Any()

    @Volatile
    private var lastActiveRadioTransport: PhysicalNetworkType = PhysicalNetworkType.OTHER

    @Volatile
    private var currentUnderlyingNetwork: Network? = null

    @Volatile
    private var tunnelListener: ActiveTunnelSwitchListener? = null

    private var debounceJob: Job? = null

    fun getCurrentUnderlyingNetwork(): Network? = currentUnderlyingNetwork

    fun registerTunnelListener(listener: ActiveTunnelSwitchListener) {
        tunnelListener = listener
    }

    fun unregisterTunnelListener(listener: ActiveTunnelSwitchListener) {
        if (tunnelListener === listener) {
            tunnelListener = null
        }
    }

    fun startWatching(context: Context) {
        val appCtx = context.applicationContext
        if (!started.compareAndSet(false, true)) return

        val cm = appCtx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        seedFromSystem(cm)
        evaluateAndApply(appCtx, cm, isInitial = true)

        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()

        runCatching {
            cm.registerNetworkCallback(
                request,
                object : ConnectivityManager.NetworkCallback() {
                    override fun onAvailable(network: Network) {
                        val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
                        if (caps != null && isEligiblePhysicalNetwork(caps)) {
                            trackedNetworks[network] = caps
                        }
                        scheduleDebouncedEvaluation(appCtx, cm)
                    }

                    override fun onCapabilitiesChanged(
                        network: Network,
                        networkCapabilities: NetworkCapabilities
                    ) {
                        if (isEligiblePhysicalNetwork(networkCapabilities)) {
                            trackedNetworks[network] = networkCapabilities
                        } else {
                            trackedNetworks.remove(network)
                        }
                        scheduleDebouncedEvaluation(appCtx, cm)
                    }

                    override fun onLost(network: Network) {
                        trackedNetworks.remove(network)
                        scheduleDebouncedEvaluation(appCtx, cm)
                    }
                }
            )
        }.onFailure { e ->
            TunnelRuntimeBus.appendLog("[WARN] Network auto-switch monitor warning: ${e.message}")
        }
    }

    /**
     * Immediately refreshes the physical transport state and returns the detected
     * PhysicalNetworkType (WIFI, MOBILE_DATA, or OTHER).
     */
    fun refreshPhysicalNetwork(context: Context): PhysicalNetworkType {
        val cm = context.applicationContext
            .getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return TunnelRuntimeBus.physicalNetwork.value
        val (transport, underlying) = resolveDominantPhysicalNetwork(cm)
        currentUnderlyingNetwork = underlying
        TunnelRuntimeBus.updatePhysicalNetwork(transport)
        if (transport == PhysicalNetworkType.WIFI || transport == PhysicalNetworkType.MOBILE_DATA) {
            lastActiveRadioTransport = transport
        }
        return transport
    }

    private fun scheduleDebouncedEvaluation(appCtx: Context, cm: ConnectivityManager) {
        debounceJob?.cancel()
        debounceJob = scope.launch {
            delay(HANDOFF_DEBOUNCE_MS)
            evaluateAndApply(appCtx, cm, isInitial = false)
        }
    }

    private fun evaluateAndApply(appCtx: Context, cm: ConnectivityManager, isInitial: Boolean) {
        synchronized(evalLock) {
            val (transport, underlyingNet) = resolveDominantPhysicalNetwork(cm)
            currentUnderlyingNetwork = underlyingNet
            TunnelRuntimeBus.updatePhysicalNetwork(transport)

            if (transport != PhysicalNetworkType.WIFI && transport != PhysicalNetworkType.MOBILE_DATA) {
                tunnelListener?.onPhysicalTransportChanged(transport, null, null)
                return
            }

            val radioSwitched = isInitial || (transport != lastActiveRadioTransport)
            lastActiveRadioTransport = transport

            val storage = AppStorage(appCtx)
            val state = storage.loadState()
            val targetProfile = if (radioSwitched) {
                state.settings.resolveAutoSwitchProfile(transport, state.profiles)
            } else {
                null
            }

            if (targetProfile != null && state.settings.selectedProfileId != targetProfile.id) {
                storage.saveState(
                    state.copy(
                        settings = state.settings.copy(selectedProfileId = targetProfile.id)
                    )
                )
                TunnelRuntimeBus.notifyPersistedStateChanged()
                TunnelRuntimeBus.appendLog(
                    "[INFO] Network switched to ${transport.label} — auto-selected '${targetProfile.name}'."
                )
            }

            tunnelListener?.onPhysicalTransportChanged(transport, underlyingNet, targetProfile)
        }
    }

    private fun resolveDominantPhysicalNetwork(
        cm: ConnectivityManager
    ): Pair<PhysicalNetworkType, Network?> {
        val snapshot = ArrayList<Pair<Network, NetworkCapabilities>>()
        val iterator = trackedNetworks.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next()
            val liveCaps = runCatching { cm.getNetworkCapabilities(entry.key) }.getOrNull()
            if (liveCaps == null || !isEligiblePhysicalNetwork(liveCaps)) {
                iterator.remove()
            } else {
                entry.setValue(liveCaps)
                snapshot.add(entry.key to liveCaps)
            }
        }

        if (snapshot.isEmpty()) {
            seedFromSystem(cm)
            for ((net, caps) in trackedNetworks) {
                snapshot.add(net to caps)
            }
        }

        val wifiCandidates = snapshot.filter {
            it.second.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                it.second.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
        }
        if (wifiCandidates.isNotEmpty()) {
            val bestWifi = wifiCandidates.firstOrNull {
                it.second.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            } ?: wifiCandidates.first()
            return PhysicalNetworkType.WIFI to bestWifi.first
        }

        val cellCandidates = snapshot.filter {
            it.second.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
        }
        if (cellCandidates.isNotEmpty()) {
            val bestCell = cellCandidates.firstOrNull {
                it.second.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            } ?: cellCandidates.first()
            return PhysicalNetworkType.MOBILE_DATA to bestCell.first
        }

        return PhysicalNetworkType.OTHER to null
    }

    @Suppress("DEPRECATION")
    private fun seedFromSystem(cm: ConnectivityManager) {
        runCatching {
            for (net in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(net) ?: continue
                if (isEligiblePhysicalNetwork(caps)) {
                    trackedNetworks[net] = caps
                }
            }
        }
    }

    private fun isEligiblePhysicalNetwork(caps: NetworkCapabilities): Boolean {
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return false
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return false
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
    }
}
