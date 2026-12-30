package com.netpulse.vpn.core.storage

import android.content.Context
import com.google.gson.Gson
import com.google.gson.GsonBuilder
import com.netpulse.vpn.core.model.AppSettings
import com.netpulse.vpn.core.model.ConnectionState
import com.netpulse.vpn.core.model.DailyUsageEntry
import com.netpulse.vpn.core.model.PhysicalNetworkType
import com.netpulse.vpn.core.model.SpeedSample
import com.netpulse.vpn.core.model.SubscriptionSource
import com.netpulse.vpn.core.model.UsageSnapshot
import com.netpulse.vpn.core.model.VpnProfile
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.io.File
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale

data class PersistedAppState(
    val settings: AppSettings = AppSettings(),
    val profiles: List<VpnProfile> = emptyList(),
    val subscriptions: List<SubscriptionSource> = emptyList()
)

data class PersistedUsageDb(
    val dailyHistory: MutableList<DailyUsageEntry> = mutableListOf()
)

object TunnelRuntimeBus {
    private val _connectionState = MutableStateFlow(ConnectionState.DISCONNECTED)
    val connectionState: StateFlow<ConnectionState> = _connectionState.asStateFlow()

    private val _activeProfileName = MutableStateFlow("")
    val activeProfileName: StateFlow<String> = _activeProfileName.asStateFlow()

    private val _connectedSinceMs = MutableStateFlow(0L)
    val connectedSinceMs: StateFlow<Long> = _connectedSinceMs.asStateFlow()

    private val _usageSnapshot = MutableStateFlow(UsageSnapshot())
    val usageSnapshot: StateFlow<UsageSnapshot> = _usageSnapshot.asStateFlow()

    private val _speedHistory = MutableStateFlow(
        List(60) { SpeedSample(System.currentTimeMillis(), 0.0, 0.0) }
    )
    val speedHistory: StateFlow<List<SpeedSample>> = _speedHistory.asStateFlow()

    private val _logs = MutableStateFlow<List<String>>(emptyList())
    val logs: StateFlow<List<String>> = _logs.asStateFlow()

    private val _lastErrorMessage = MutableStateFlow<String?>(null)
    val lastErrorMessage: StateFlow<String?> = _lastErrorMessage.asStateFlow()

    private val _physicalNetwork = MutableStateFlow(PhysicalNetworkType.OTHER)
    val physicalNetwork: StateFlow<PhysicalNetworkType> = _physicalNetwork.asStateFlow()

    private val _stateVersion = MutableStateFlow(0L)
    val stateVersion: StateFlow<Long> = _stateVersion.asStateFlow()

    fun updatePhysicalNetwork(networkType: PhysicalNetworkType) {
        _physicalNetwork.value = networkType
    }

    fun notifyPersistedStateChanged() {
        _stateVersion.update { it + 1L }
    }

    fun updateState(state: ConnectionState, profileName: String = _activeProfileName.value) {
        _connectionState.value = state
        _activeProfileName.value = profileName
        if (state == ConnectionState.CONNECTED) {
            _lastErrorMessage.value = null
            if (_connectedSinceMs.value == 0L) {
                _connectedSinceMs.value = System.currentTimeMillis()
            }
        } else if (state == ConnectionState.DISCONNECTED || state == ConnectionState.ERROR) {
            _connectedSinceMs.value = 0L
        }
    }

    fun reportError(errorText: String) {
        _lastErrorMessage.value = errorText
    }

    fun clearError() {
        _lastErrorMessage.value = null
    }

    fun pushTelemetry(snapshot: UsageSnapshot, history: List<SpeedSample>) {
        _usageSnapshot.value = snapshot
        _speedHistory.value = history
    }

    fun appendLog(message: String) {
        val stamp = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        val current = _logs.value.toMutableList()
        current.add("[$stamp] $message")
        if (current.size > 600) {
            current.subList(0, current.size - 500).clear()
        }
        _logs.value = current
    }

    fun clearLogs() {
        _logs.value = emptyList()
    }
}

class AppStorage(context: Context) {
    private val appDir: File = context.filesDir
    private val stateFile = File(appDir, "netpulse_state.json")
    private val usageFile = File(appDir, "netpulse_usage.json")
    private val gson: Gson = GsonBuilder().setPrettyPrinting().create()
    private val lock = Any()

    private var usageDb: PersistedUsageDb = loadUsageDb()
    private val speedRing = ArrayDeque<SpeedSample>(60).apply {
        val now = System.currentTimeMillis()
        for (i in 0 until 60) addLast(SpeedSample(now - (60 - i) * 1000L, 0.0, 0.0))
    }

    private var sessionDown = 0L
    private var sessionUp = 0L
    private var peakDownBps = 0.0
    private var dailyWarnFired = false
    private var monthlyWarnFired = false
    private var quotaCutoffFired = false

    @Suppress("SENSELESS_COMPARISON", "USELESS_ELVIS")
    fun loadState(): PersistedAppState = synchronized(lock) {
        runCatching {
            if (stateFile.exists()) {
                val raw = gson.fromJson(stateFile.readText(), PersistedAppState::class.java) ?: PersistedAppState()
                PersistedAppState(
                    settings = (raw.settings ?: AppSettings()).sanitized(),
                    profiles = (raw.profiles ?: emptyList()).map { it.sanitized() },
                    subscriptions = raw.subscriptions ?: emptyList()
                )
            } else {
                PersistedAppState()
            }
        }.getOrDefault(PersistedAppState())
    }

    fun saveState(state: PersistedAppState) = synchronized(lock) {
        runCatching {
            val tmp = File(appDir, "netpulse_state.json.tmp")
            tmp.writeText(gson.toJson(state))
            tmp.renameTo(stateFile)
        }
    }

    fun resetSessionCounters() = synchronized(lock) {
        sessionDown = 0L
        sessionUp = 0L
        quotaCutoffFired = false
    }

    fun resetAllUsageHistory(settings: AppSettings) = synchronized(lock) {
        usageDb = PersistedUsageDb()
        sessionDown = 0L
        sessionUp = 0L
        peakDownBps = 0.0
        dailyWarnFired = false
        monthlyWarnFired = false
        quotaCutoffFired = false
        saveUsageDbInternal()
        val snap = buildSnapshotInternal(0.0, 0.0, settings)
        TunnelRuntimeBus.pushTelemetry(snap, speedRing.toList())
    }

    fun recordTrafficDelta(
        deltaDown: Long,
        deltaUp: Long,
        elapsedSec: Double,
        settings: AppSettings,
        onQuotaWarning: ((String) -> Unit)? = null,
        onQuotaExceeded: ((String) -> Unit)? = null
    ): UsageSnapshot {
        val safeDown = deltaDown.coerceAtLeast(0L)
        val safeUp = deltaUp.coerceAtLeast(0L)
        val dt = elapsedSec.coerceAtLeast(0.2)

        var warnMsg: String? = null
        var limitMsg: String? = null
        val snapshot: UsageSnapshot
        val historyCopy: List<SpeedSample>

        synchronized(lock) {
            sessionDown += safeDown
            sessionUp += safeUp
            val downBps = safeDown / dt
            val upBps = safeUp / dt
            if (downBps > peakDownBps) peakDownBps = downBps

            speedRing.addLast(SpeedSample(System.currentTimeMillis(), downBps, upBps))
            while (speedRing.size > 60) speedRing.removeFirst()

            val todayKey = todayKey()
            val idx = usageDb.dailyHistory.indexOfFirst { it.dateKey == todayKey }
            if (idx >= 0) {
                val old = usageDb.dailyHistory[idx]
                usageDb.dailyHistory[idx] = old.copy(
                    bytesReceived = old.bytesReceived + safeDown,
                    bytesSent = old.bytesSent + safeUp
                )
            } else {
                dailyWarnFired = false
                usageDb.dailyHistory.add(DailyUsageEntry(todayKey, safeDown, safeUp))
            }

            if (usageDb.dailyHistory.size > 90) {
                val trimmed = usageDb.dailyHistory.sortedByDescending { it.dateKey }.take(90).sortedBy { it.dateKey }
                usageDb.dailyHistory.clear()
                usageDb.dailyHistory.addAll(trimmed)
            }

            snapshot = buildSnapshotInternal(downBps, upBps, settings)
            historyCopy = speedRing.toList()

            val warnAt = settings.quotaWarningPercent.coerceIn(50, 99)
            if (settings.dailyDataLimitMB > 0) {
                if (snapshot.dailyQuotaPercent >= 100.0 && !quotaCutoffFired) {
                    quotaCutoffFired = true
                    limitMsg = "Daily data limit (${settings.dailyDataLimitMB} MB) reached."
                } else if (snapshot.dailyQuotaPercent >= warnAt && !dailyWarnFired) {
                    dailyWarnFired = true
                    warnMsg = "Used ${snapshot.dailyQuotaPercent.toInt()}% of ${settings.dailyDataLimitMB} MB daily cap."
                }
            }
            if (settings.monthlyDataLimitGB > 0.0) {
                if (snapshot.monthlyQuotaPercent >= 100.0 && !quotaCutoffFired) {
                    quotaCutoffFired = true
                    limitMsg = "Monthly data limit (${settings.monthlyDataLimitGB} GB) reached."
                } else if (snapshot.monthlyQuotaPercent >= warnAt && !monthlyWarnFired) {
                    monthlyWarnFired = true
                    if (warnMsg == null) {
                        warnMsg = "Used ${snapshot.monthlyQuotaPercent.toInt()}% of ${settings.monthlyDataLimitGB} GB monthly cap."
                    }
                }
            }
        }

        TunnelRuntimeBus.pushTelemetry(snapshot, historyCopy)
        warnMsg?.let { onQuotaWarning?.invoke(it) }
        limitMsg?.let { onQuotaExceeded?.invoke(it) }
        return snapshot
    }

    fun getCurrentSnapshot(settings: AppSettings): UsageSnapshot = synchronized(lock) {
        buildSnapshotInternal(0.0, 0.0, settings)
    }

    fun getLastSevenDays(): List<DailyUsageEntry> = synchronized(lock) {
        val map = usageDb.dailyHistory.associateBy { it.dateKey }
        val fmt = SimpleDateFormat("yyyy-MM-dd", Locale.US)
        val result = ArrayList<DailyUsageEntry>(7)
        for (i in 6 downTo 0) {
            val cal = Calendar.getInstance()
            cal.add(Calendar.DAY_OF_YEAR, -i)
            val key = fmt.format(cal.time)
            result.add(map[key] ?: DailyUsageEntry(key))
        }
        result
    }

    fun flushUsageDb() = synchronized(lock) {
        saveUsageDbInternal()
    }

    private fun buildSnapshotInternal(downBps: Double, upBps: Double, settings: AppSettings): UsageSnapshot {
        val today = todayKey()
        val monthPrefix = today.substring(0, 8)
        val todayEntry = usageDb.dailyHistory.firstOrNull { it.dateKey == today }
        val tDown = todayEntry?.bytesReceived ?: 0L
        val tUp = todayEntry?.bytesSent ?: 0L

        var mDown = 0L
        var mUp = 0L
        for (e in usageDb.dailyHistory) {
            if (e.dateKey.startsWith(monthPrefix)) {
                mDown += e.bytesReceived
                mUp += e.bytesSent
            }
        }

        val dailyPct = if (settings.dailyDataLimitMB > 0) {
            (((tDown + tUp).toDouble() / (settings.dailyDataLimitMB * 1024.0 * 1024.0)) * 100.0).coerceAtMost(100.0)
        } else 0.0

        val monthlyPct = if (settings.monthlyDataLimitGB > 0.0) {
            (((mDown + mUp).toDouble() / (settings.monthlyDataLimitGB * 1024.0 * 1024.0 * 1024.0)) * 100.0).coerceAtMost(100.0)
        } else 0.0

        return UsageSnapshot(
            downSpeedBps = downBps,
            upSpeedBps = upBps,
            peakDownBps = peakDownBps,
            sessionDownBytes = sessionDown,
            sessionUpBytes = sessionUp,
            todayDownBytes = tDown,
            todayUpBytes = tUp,
            monthDownBytes = mDown,
            monthUpBytes = mUp,
            dailyQuotaPercent = dailyPct,
            monthlyQuotaPercent = monthlyPct
        )
    }

    private fun loadUsageDb(): PersistedUsageDb {
        return runCatching {
            if (usageFile.exists()) {
                gson.fromJson(usageFile.readText(), PersistedUsageDb::class.java) ?: PersistedUsageDb()
            } else {
                PersistedUsageDb()
            }
        }.getOrDefault(PersistedUsageDb())
    }

    private fun saveUsageDbInternal() {
        runCatching {
            val tmp = File(appDir, "netpulse_usage.json.tmp")
            tmp.writeText(gson.toJson(usageDb))
            tmp.renameTo(usageFile)
        }
    }

    private fun todayKey(): String =
        SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())
}
