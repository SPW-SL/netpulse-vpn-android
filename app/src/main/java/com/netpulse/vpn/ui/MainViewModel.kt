package com.netpulse.vpn.ui

import android.app.Application
import android.graphics.Bitmap
import android.os.Build
import android.provider.Settings
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.netpulse.vpn.BuildConfig
import com.netpulse.vpn.core.model.AppSettings
import com.netpulse.vpn.core.model.ConnectionState
import com.netpulse.vpn.core.model.DailyUsageEntry
import com.netpulse.vpn.core.model.PhysicalNetworkType
import com.netpulse.vpn.core.model.SplitTunnelMode
import com.netpulse.vpn.core.model.SubscriptionSource
import com.netpulse.vpn.core.model.VpnProfile
import com.netpulse.vpn.core.network.InstalledAppItem
import com.netpulse.vpn.core.network.NetworkDiagnostics
import com.netpulse.vpn.core.parser.ShareLinkParser
import com.netpulse.vpn.core.security.LockedConfigCrypto
import com.netpulse.vpn.core.security.LockedConfigOptions
import com.netpulse.vpn.core.storage.AppStorage
import com.netpulse.vpn.core.storage.PersistedAppState
import com.netpulse.vpn.core.storage.TunnelRuntimeBus
import com.netpulse.vpn.core.tools.BugHostScanResult
import com.netpulse.vpn.core.tools.NetModTools
import com.netpulse.vpn.core.tools.PayloadRequest
import com.netpulse.vpn.core.update.AppReleaseInfo
import com.netpulse.vpn.core.update.AppUpdater
import com.netpulse.vpn.core.update.UpdateUiState
import com.netpulse.vpn.service.NetPulseVpnService
import com.netpulse.vpn.service.NetworkAutoSwitchManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.io.File
import java.security.MessageDigest
import java.time.Instant
import java.time.temporal.ChronoUnit

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val storage = AppStorage(application.applicationContext)

    private val _appState = MutableStateFlow(storage.loadState())
    val appState: StateFlow<PersistedAppState> = _appState.asStateFlow()

    private val _publicIpLabel = MutableStateFlow("Checking IP...")
    val publicIpLabel: StateFlow<String> = _publicIpLabel.asStateFlow()

    private val _toastMessage = MutableStateFlow<String?>(null)
    val toastMessage: StateFlow<String?> = _toastMessage.asStateFlow()

    private val _pendingPasswordNpv = MutableStateFlow<String?>(null)
    val pendingPasswordNpv: StateFlow<String?> = _pendingPasswordNpv.asStateFlow()

    private val _sevenDayHistory = MutableStateFlow(storage.getLastSevenDays())
    val sevenDayHistory: StateFlow<List<DailyUsageEntry>> = _sevenDayHistory.asStateFlow()

    private val _speedTestStatus = MutableStateFlow("Tap Run Speed Test to benchmark active connection.")
    val speedTestStatus: StateFlow<String> = _speedTestStatus.asStateFlow()

    private val _isTestingSpeed = MutableStateFlow(false)
    val isTestingSpeed: StateFlow<Boolean> = _isTestingSpeed.asStateFlow()

    private val _scanResults = MutableStateFlow<List<BugHostScanResult>>(emptyList())
    val scanResults: StateFlow<List<BugHostScanResult>> = _scanResults.asStateFlow()

    private val _isScanningHosts = MutableStateFlow(false)
    val isScanningHosts: StateFlow<Boolean> = _isScanningHosts.asStateFlow()

    private val _installedApps = MutableStateFlow<List<InstalledAppItem>>(emptyList())
    val installedApps: StateFlow<List<InstalledAppItem>> = _installedApps.asStateFlow()

    private val _updateUiState = MutableStateFlow<UpdateUiState>(UpdateUiState.Idle)
    val updateUiState: StateFlow<UpdateUiState> = _updateUiState.asStateFlow()
    private var updateCheckSucceededOnce = false

    val connectionState = TunnelRuntimeBus.connectionState
    val connectedSinceMs = TunnelRuntimeBus.connectedSinceMs
    val usageSnapshot = TunnelRuntimeBus.usageSnapshot
    val speedHistory = TunnelRuntimeBus.speedHistory
    val logs = TunnelRuntimeBus.logs
    val lastErrorMessage = TunnelRuntimeBus.lastErrorMessage
    val physicalNetwork = TunnelRuntimeBus.physicalNetwork

    init {
        NetworkAutoSwitchManager.startWatching(application.applicationContext)
        NetworkAutoSwitchManager.refreshPhysicalNetwork(application.applicationContext)
        _appState.value = storage.loadState()
        val snap = storage.getCurrentSnapshot(_appState.value.settings)
        TunnelRuntimeBus.pushTelemetry(snap, speedHistory.value)
        refreshPublicIp()
        checkForAppUpdates(silent = true)

        viewModelScope.launch {
            TunnelRuntimeBus.stateVersion.collect { version ->
                if (version > 0L) {
                    _appState.value = storage.loadState()
                }
            }
        }

        viewModelScope.launch {
            TunnelRuntimeBus.connectionState.collect { st ->
                if (st == ConnectionState.CONNECTED && !updateCheckSucceededOnce) {
                    checkForAppUpdates(silent = true)
                }
            }
        }
    }

    fun dismissError() {
        TunnelRuntimeBus.clearError()
    }

    fun consumeToast() {
        _toastMessage.value = null
    }

    private fun emitToast(msg: String) {
        _toastMessage.value = msg
    }

    private fun isTunnelActiveOrConnecting(): Boolean {
        val st = TunnelRuntimeBus.connectionState.value
        return st == ConnectionState.CONNECTED ||
            st == ConnectionState.CONNECTING ||
            st == ConnectionState.RECONNECTING
    }

    fun getDeviceHardwareId(): String {
        val raw = runCatching {
            val aid = Settings.Secure.getString(getApplication<Application>().contentResolver, Settings.Secure.ANDROID_ID)
            "${Build.MANUFACTURER}:${Build.MODEL}:$aid"
        }.getOrDefault("ANDROID-DEVICE")
        val digest = MessageDigest.getInstance("SHA-256").digest(raw.toByteArray())
        return digest.joinToString("") { "%02X".format(it) }.take(16)
    }

    fun getSelectedProfile(): VpnProfile? {
        val cur = _appState.value
        return cur.profiles.firstOrNull { it.id == cur.settings.selectedProfileId }
            ?: cur.profiles.firstOrNull()
    }

    fun updateSettings(transform: (AppSettings) -> AppSettings) {
        val updated = _appState.value.copy(settings = transform(_appState.value.settings))
        _appState.value = updated
        storage.saveState(updated)
        _sevenDayHistory.value = storage.getLastSevenDays()
    }

    fun selectProfile(profile: VpnProfile) {
        val changed = _appState.value.settings.selectedProfileId != profile.id
        updateSettings { it.copy(selectedProfileId = profile.id) }
        if (changed && isTunnelActiveOrConnecting()) {
            NetPulseVpnService.startTunnel(getApplication())
        }
    }

    fun setNetworkAutoSwitch(enabled: Boolean) {
        val cur = _appState.value
        val profiles = cur.profiles
        val fallbackId = cur.settings.selectedProfileId
            ?.takeIf { id -> profiles.any { it.id == id } }
            ?: profiles.firstOrNull()?.id

        val resolvedWifiId = cur.settings.wifiProfileId
            ?.takeIf { id -> profiles.any { it.id == id } }
            ?: fallbackId
        val resolvedDataId = cur.settings.mobileDataProfileId
            ?.takeIf { id -> profiles.any { it.id == id } }
            ?: profiles.firstOrNull { it.id != resolvedWifiId }?.id
            ?: resolvedWifiId

        var nextSettings = cur.settings.copy(
            enableNetworkAutoSwitch = enabled,
            wifiProfileId = resolvedWifiId,
            mobileDataProfileId = resolvedDataId
        )

        var switchedTarget: VpnProfile? = null
        if (enabled) {
            val activeTransport = NetworkAutoSwitchManager.refreshPhysicalNetwork(getApplication())
            val target = nextSettings.resolveAutoSwitchProfile(activeTransport, profiles)
            if (target != null) {
                nextSettings = nextSettings.copy(selectedProfileId = target.id)
                if (cur.settings.selectedProfileId != target.id) {
                    switchedTarget = target
                    TunnelRuntimeBus.appendLog(
                        "[INFO] Auto-Switch enabled (${activeTransport.label}) — selected '${target.name}'."
                    )
                }
            }
        }

        val updated = cur.copy(settings = nextSettings)
        _appState.value = updated
        storage.saveState(updated)

        if (switchedTarget != null && isTunnelActiveOrConnecting()) {
            NetPulseVpnService.startTunnel(getApplication())
        }
    }

    fun setWifiAutoProfile(profile: VpnProfile) {
        val cur = _appState.value
        val activeTransport = NetworkAutoSwitchManager.refreshPhysicalNetwork(getApplication())
        val shouldApplyNow = cur.settings.enableNetworkAutoSwitch && activeTransport == PhysicalNetworkType.WIFI
        val prevSelected = cur.settings.selectedProfileId

        updateSettings { s ->
            s.copy(
                wifiProfileId = profile.id,
                selectedProfileId = if (shouldApplyNow) profile.id else s.selectedProfileId
            )
        }
        if (shouldApplyNow && prevSelected != profile.id && isTunnelActiveOrConnecting()) {
            TunnelRuntimeBus.appendLog("[INFO] Wi-Fi V2Ray link updated — switching tunnel to '${profile.name}'.")
            NetPulseVpnService.startTunnel(getApplication())
        }
    }

    fun setMobileDataAutoProfile(profile: VpnProfile) {
        val cur = _appState.value
        val activeTransport = NetworkAutoSwitchManager.refreshPhysicalNetwork(getApplication())
        val shouldApplyNow = cur.settings.enableNetworkAutoSwitch && activeTransport == PhysicalNetworkType.MOBILE_DATA
        val prevSelected = cur.settings.selectedProfileId

        updateSettings { s ->
            s.copy(
                mobileDataProfileId = profile.id,
                selectedProfileId = if (shouldApplyNow) profile.id else s.selectedProfileId
            )
        }
        if (shouldApplyNow && prevSelected != profile.id && isTunnelActiveOrConnecting()) {
            TunnelRuntimeBus.appendLog("[INFO] Mobile Data V2Ray link updated — switching tunnel to '${profile.name}'.")
            NetPulseVpnService.startTunnel(getApplication())
        }
    }

    fun saveOrUpdateProfile(profile: VpnProfile) {
        val list = _appState.value.profiles.toMutableList()
        val idx = list.indexOfFirst { it.id == profile.id }
        if (idx >= 0) {
            list[idx] = profile
        } else {
            list.add(profile)
        }
        val selectedId = _appState.value.settings.selectedProfileId ?: profile.id
        val baseSettings = _appState.value.settings.copy(selectedProfileId = selectedId)
        val next = _appState.value.copy(
            profiles = list,
            settings = ensureAutoSwitchIds(baseSettings, list)
        )
        _appState.value = next
        storage.saveState(next)
        emitToast("Saved '${profile.name}'")

        if (selectedId == profile.id && isTunnelActiveOrConnecting()) {
            TunnelRuntimeBus.appendLog("[INFO] Active server '${profile.name}' edited — reloading tunnel...")
            NetPulseVpnService.startTunnel(getApplication())
        }
    }

    fun deleteProfile(profile: VpnProfile) {
        val list = _appState.value.profiles.filterNot { it.id == profile.id }
        val curSettings = _appState.value.settings
        val newSel = if (curSettings.selectedProfileId == profile.id) {
            list.firstOrNull()?.id
        } else {
            curSettings.selectedProfileId
        }
        val newWifi = if (curSettings.wifiProfileId == profile.id) {
            list.firstOrNull()?.id
        } else {
            curSettings.wifiProfileId
        }
        val newData = if (curSettings.mobileDataProfileId == profile.id) {
            list.firstOrNull { it.id != newWifi }?.id ?: list.firstOrNull()?.id
        } else {
            curSettings.mobileDataProfileId
        }
        val next = _appState.value.copy(
            profiles = list,
            settings = curSettings.copy(
                selectedProfileId = newSel,
                wifiProfileId = newWifi,
                mobileDataProfileId = newData
            )
        )
        _appState.value = next
        storage.saveState(next)
    }

    fun importRawText(raw: String, sourceLabel: String = "Clipboard") {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            emitToast("Nothing to import.")
            return
        }

        if (trimmed.startsWith("npv://", ignoreCase = true) || trimmed.contains("\"Magic\":\"NPV1\"") || trimmed.contains("\"Magic\": \"NPV1\"")) {
            runCatching {
                val env = LockedConfigCrypto.inspectEnvelope(trimmed)
                if (env.requiresPassword) {
                    _pendingPasswordNpv.value = trimmed
                } else {
                    completeLockedImport(trimmed, null)
                }
            }.onFailure { e ->
                emitToast("Invalid .npv config: ${e.message}")
            }
            return
        }

        val parsed = ShareLinkParser.parseMany(trimmed, sourceLabel)
        if (parsed.isEmpty()) {
            emitToast("No supported VLESS, VMess, Trojan, SS, HY2, or npv:// link found.")
            return
        }

        val merged = _appState.value.profiles + parsed
        val baseSettings = _appState.value.settings.copy(selectedProfileId = parsed.first().id)
        val next = _appState.value.copy(
            profiles = merged,
            settings = ensureAutoSwitchIds(baseSettings, merged)
        )
        _appState.value = next
        storage.saveState(next)
        TunnelRuntimeBus.appendLog("[INFO] Imported ${parsed.size} profile(s) from $sourceLabel.")
        emitToast("Imported ${parsed.size} server(s)!")
    }

    fun dismissPasswordPrompt() {
        _pendingPasswordNpv.value = null
    }

    fun unlockPendingNpv(password: String) {
        val raw = _pendingPasswordNpv.value ?: return
        completeLockedImport(raw, password)
    }

    private fun completeLockedImport(raw: String, password: String?) {
        runCatching {
            val profile = LockedConfigCrypto.importLockedConfig(raw, password, getDeviceHardwareId())
            _pendingPasswordNpv.value = null
            val merged = _appState.value.profiles + profile
            val baseSettings = _appState.value.settings.copy(selectedProfileId = profile.id)
            val next = _appState.value.copy(
                profiles = merged,
                settings = ensureAutoSwitchIds(baseSettings, merged)
            )
            _appState.value = next
            storage.saveState(next)
            TunnelRuntimeBus.appendLog("[INFO] Imported locked config '${profile.name}'.")
            emitToast("Unlocked '${profile.name}'!")
        }.onFailure { e ->
            emitToast(e.message ?: "Failed to unlock .npv config.")
        }
    }

    private fun ensureAutoSwitchIds(settings: AppSettings, profiles: List<VpnProfile>): AppSettings {
        if (profiles.isEmpty()) return settings
        val wifiId = settings.wifiProfileId?.takeIf { id -> profiles.any { it.id == id } }
            ?: profiles.first().id
        val dataId = settings.mobileDataProfileId?.takeIf { id -> profiles.any { it.id == id } }
            ?: profiles.firstOrNull { it.id != wifiId }?.id
            ?: wifiId
        return settings.copy(wifiProfileId = wifiId, mobileDataProfileId = dataId)
    }

    fun exportLockedNpv(
        profile: VpnProfile,
        author: String,
        note: String,
        password: String,
        expiryDays: Int,
        lockToThisDevice: Boolean
    ): String {
        val expIso = if (expiryDays > 0) {
            Instant.now().plus(expiryDays.toLong(), ChronoUnit.DAYS).toString()
        } else null
        return LockedConfigCrypto.exportLockedConfig(
            profile,
            LockedConfigOptions(
                password = password,
                author = author,
                note = note,
                expiresAtUtcIso = expIso,
                hardwareIdLock = if (lockToThisDevice) getDeviceHardwareId() else ""
            )
        )
    }

    fun importQrBitmap(bitmap: Bitmap) {
        val text = NetModTools.decodeQrBitmap(bitmap)
        if (text.isNullOrBlank()) {
            emitToast("Could not detect a QR code in the selected image.")
        } else {
            importRawText(text, "QR Code")
        }
    }

    fun addAndSyncSubscription(name: String, url: String) {
        if (url.isBlank()) return
        val sub = SubscriptionSource(name = name.ifBlank { "Subscription" }, url = url.trim())
        val nextSubs = _appState.value.subscriptions + sub
        val next = _appState.value.copy(subscriptions = nextSubs)
        _appState.value = next
        storage.saveState(next)
        refreshAllSubscriptions()
    }

    fun refreshAllSubscriptions() {
        val subs = _appState.value.subscriptions.filter { it.enabled }
        if (subs.isEmpty()) {
            emitToast("Add a subscription URL first.")
            return
        }
        viewModelScope.launch {
            var totalImported = 0
            var profiles = _appState.value.profiles.toMutableList()
            val updatedSubs = _appState.value.subscriptions.toMutableList()

            for (sub in subs) {
                runCatching {
                    val fetched = NetworkDiagnostics.fetchSubscription(sub)
                    if (fetched.isNotEmpty()) {
                        profiles = profiles.filterNot { !it.isLocked && it.group.equals(sub.name, ignoreCase = true) }.toMutableList()
                        profiles.addAll(fetched)
                        totalImported += fetched.size
                        val sIdx = updatedSubs.indexOfFirst { it.id == sub.id }
                        if (sIdx >= 0) {
                            updatedSubs[sIdx] = sub.copy(
                                profileCount = fetched.size,
                                lastUpdatedEpochMs = System.currentTimeMillis()
                            )
                        }
                    }
                }.onFailure { e ->
                    TunnelRuntimeBus.appendLog("[ERROR] Subscription '${sub.name}' failed: ${e.message}")
                }
            }

            val next = _appState.value.copy(
                profiles = profiles,
                subscriptions = updatedSubs,
                settings = _appState.value.settings.copy(
                    selectedProfileId = _appState.value.settings.selectedProfileId ?: profiles.firstOrNull()?.id
                )
            )
            _appState.value = next
            storage.saveState(next)
            emitToast("Synced $totalImported subscription server(s).")
        }
    }

    fun pingAllAndSort(onFastestReady: ((VpnProfile) -> Unit)? = null) {
        val current = _appState.value.profiles
        if (current.isEmpty()) {
            emitToast("Import or add a server first.")
            return
        }
        viewModelScope.launch {
            TunnelRuntimeBus.appendLog("[INFO] Pinging ${current.size} server(s)...")
            val globalBug = if (_appState.value.settings.enableGlobalBugHost) {
                _appState.value.settings.globalBugHostSni
            } else null
            val pinged = NetworkDiagnostics.pingAllProfiles(current, globalBug)
                .sortedBy { if (it.lastPingMs <= 0) Int.MAX_VALUE else it.lastPingMs }

            val fastest = pinged.firstOrNull { it.lastPingMs > 0 }
            val next = _appState.value.copy(
                profiles = pinged,
                settings = if (fastest != null && onFastestReady != null) {
                    _appState.value.settings.copy(selectedProfileId = fastest.id)
                } else _appState.value.settings
            )
            _appState.value = next
            storage.saveState(next)

            if (onFastestReady != null) {
                val target = fastest ?: getSelectedProfile()
                if (target != null) {
                    onFastestReady(target)
                } else {
                    emitToast("No server available to connect.")
                }
            } else {
                emitToast("Latency check complete.")
            }
        }
    }

    fun refreshPublicIp() {
        viewModelScope.launch {
            _publicIpLabel.value = "Checking IP..."
            val res = NetworkDiagnostics.fetchPublicIp()
            _publicIpLabel.value = res.label
        }
    }

    fun runSpeedBenchmark() {
        if (_isTestingSpeed.value) return
        viewModelScope.launch {
            _isTestingSpeed.value = true
            runCatching {
                val res = NetworkDiagnostics.runSpeedBenchmark { status ->
                    _speedTestStatus.value = status
                }
                _speedTestStatus.value = "↓ ${res.downloadMbps} Mbps  •  ↑ ${res.uploadMbps} Mbps  •  Ping: ${res.pingMs} ms"
                TunnelRuntimeBus.appendLog("[INFO] Speed Test: ↓ ${res.downloadMbps} Mbps, ↑ ${res.uploadMbps} Mbps (${res.pingMs} ms)")
            }.onFailure { e ->
                _speedTestStatus.value = "Benchmark error: ${e.message}"
            }
            _isTestingSpeed.value = false
        }
    }

    fun applyPayloadToSelected(req: PayloadRequest) {
        val sel = getSelectedProfile()
        if (sel == null) {
            emitToast("Select a profile first.")
            return
        }
        if (sel.isLocked) {
            emitToast("Locked (.npv) profiles cannot be modified.")
            return
        }
        val headers = LinkedHashMap<String, String>()
        val host = req.bugHost.trim()
        if (host.isNotEmpty()) {
            headers["Host"] = host
            if (req.includeOnlineHost) headers["X-Online-Host"] = host
            if (req.includeForwardHost) headers["X-Forward-Host"] = host
        }
        if (req.includeUserAgent) {
            headers["User-Agent"] = "Mozilla/5.0 (Linux; Android 15) Chrome/131.0.0.0 Mobile"
        }
        val updated = sel.copy(
            bugHostOverride = host,
            hostHeader = host,
            path = req.path.ifBlank { "/" },
            httpPayload = NetModTools.generatePayload(req),
            customHeaders = headers
        )
        saveOrUpdateProfile(updated)
    }

    fun scanBugHosts(rawHosts: String, port: Int) {
        if (_isScanningHosts.value) return
        val list = rawHosts.split('\n', ',', ';').map { it.trim() }.filter { it.isNotEmpty() }
        if (list.isEmpty()) return
        viewModelScope.launch {
            _isScanningHosts.value = true
            _scanResults.value = NetModTools.scanBugHosts(list, port.coerceIn(1, 65535))
            _isScanningHosts.value = false
        }
    }

    fun loadInstalledAppsIfNeeded() {
        if (_installedApps.value.isNotEmpty()) return
        viewModelScope.launch {
            _installedApps.value = NetworkDiagnostics.loadInstalledUserApps(getApplication())
        }
    }

    fun toggleSplitTunnelApp(packageName: String) {
        val cur = _appState.value.settings.selectedApps.toMutableSet()
        if (!cur.add(packageName)) cur.remove(packageName)
        updateSettings { it.copy(selectedApps = cur) }
    }

    fun setSplitTunnelMode(mode: SplitTunnelMode) {
        updateSettings { it.copy(splitTunnelMode = mode) }
    }

    fun resetDataUsageHistory() {
        storage.resetAllUsageHistory(_appState.value.settings)
        _sevenDayHistory.value = storage.getLastSevenDays()
        emitToast("Data usage history reset.")
    }

    fun disconnectVpn() {
        NetPulseVpnService.stopTunnel(getApplication())
    }

    fun checkForAppUpdates(silent: Boolean = false) {
        val curState = _updateUiState.value
        if (curState is UpdateUiState.Checking || curState is UpdateUiState.Downloading) return
        viewModelScope.launch {
            if (!silent) {
                _updateUiState.value = UpdateUiState.Checking
            }
            runCatching {
                AppUpdater.checkLatestRelease(BuildConfig.VERSION_NAME)
            }.onSuccess { info ->
                updateCheckSucceededOnce = true
                if (info.isUpdateAvailable) {
                    _updateUiState.value = UpdateUiState.UpdateAvailable(info)
                    if (!silent) {
                        emitToast("New version ${info.versionTag} is available!")
                    }
                } else {
                    _updateUiState.value = UpdateUiState.UpToDate(BuildConfig.VERSION_NAME)
                    if (!silent) {
                        emitToast("You already have the latest version (v${BuildConfig.VERSION_NAME}).")
                    }
                }
            }.onFailure { e ->
                if (!silent) {
                    _updateUiState.value = UpdateUiState.Error(
                        e.message ?: "Could not reach GitHub Releases. Connect VPN first if on a zero-rated package."
                    )
                }
            }
        }
    }

    fun downloadAndInstallUpdate(release: AppReleaseInfo) {
        if (_updateUiState.value is UpdateUiState.Downloading) return
        viewModelScope.launch {
            _updateUiState.value = UpdateUiState.Downloading(
                release = release,
                downloadedBytes = 0L,
                totalBytes = release.apkSizeBytes,
                progressPercent = 0
            )
            runCatching {
                AppUpdater.downloadReleaseApk(
                    context = getApplication(),
                    release = release
                ) { readBytes, totalBytes, pct ->
                    _updateUiState.value = UpdateUiState.Downloading(
                        release = release,
                        downloadedBytes = readBytes,
                        totalBytes = totalBytes,
                        progressPercent = pct
                    )
                }
            }.onSuccess { apkFile ->
                TunnelRuntimeBus.appendLog("[INFO] Downloaded update ${release.versionTag} (${apkFile.name}).")
                val launched = runCatching {
                    AppUpdater.launchApkInstaller(getApplication(), apkFile)
                }.getOrDefault(false)
                _updateUiState.value = UpdateUiState.ReadyToInstall(
                    release = release,
                    apkFilePath = apkFile.absolutePath,
                    needsUnknownSourcePermission = !launched
                )
            }.onFailure { e ->
                _updateUiState.value = UpdateUiState.Error(
                    e.message ?: "Update download failed. Please check your connection and retry."
                )
            }
        }
    }

    fun installReadyUpdate(release: AppReleaseInfo, apkPath: String) {
        val file = File(apkPath)
        if (!file.exists()) {
            downloadAndInstallUpdate(release)
            return
        }
        val launched = runCatching {
            AppUpdater.launchApkInstaller(getApplication(), file)
        }.getOrDefault(false)
        _updateUiState.value = UpdateUiState.ReadyToInstall(
            release = release,
            apkFilePath = apkPath,
            needsUnknownSourcePermission = !launched
        )
    }
}
