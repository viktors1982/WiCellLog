package com.wicelllog.analyzer.data.repository

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color as AndroidColor
import android.graphics.Paint
import androidx.core.graphics.createBitmap
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.local.CellTowerEntity
import com.wicelllog.analyzer.data.local.GatewayBaselineEntity
import com.wicelllog.analyzer.data.local.KnownLanDeviceEntity
import com.wicelllog.analyzer.data.local.LogSessionEntity
import com.wicelllog.analyzer.data.local.NetworkSnapshotEntity
import com.wicelllog.analyzer.data.local.RfEventEntity
import com.wicelllog.analyzer.data.local.RfSampleEntity
import com.wicelllog.analyzer.data.local.SecurityAuditHistoryEntity
import com.wicelllog.analyzer.data.local.WatchedHostEntity
import com.wicelllog.analyzer.data.local.WiCellDao
import com.wicelllog.analyzer.data.local.WolTargetEntity
import com.wicelllog.analyzer.data.model.BufferbloatResult
import com.wicelllog.analyzer.data.model.CellTowerLocation
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import com.wicelllog.analyzer.data.model.DeviceGeoPoint
import com.wicelllog.analyzer.data.model.GatewayDriftReport
import com.wicelllog.analyzer.data.model.HeatmapPoint
import com.wicelllog.analyzer.data.model.LanHost
import com.wicelllog.analyzer.data.model.NeighborCellSnapshot
import com.wicelllog.analyzer.data.model.PingStats
import com.wicelllog.analyzer.data.model.SecurityAuditCategory
import com.wicelllog.analyzer.data.model.SignalPoint
import com.wicelllog.analyzer.data.model.SpeedTestPhase
import com.wicelllog.analyzer.data.model.ThroughputPoint
import com.wicelllog.analyzer.data.model.TowerBearing
import com.wicelllog.analyzer.data.model.WifiApTimeSeries
import com.wicelllog.analyzer.data.model.WifiConnectionInfo
import com.wicelllog.analyzer.data.model.WifiScanAp
import com.wicelllog.analyzer.data.model.WifiWalkPoint
import com.wicelllog.analyzer.data.prefs.SettingsRepository
import com.wicelllog.analyzer.domain.ApexRfSecurityEngine
import com.wicelllog.analyzer.domain.CellTowerTriangulator
import com.wicelllog.analyzer.domain.RfDataExporter
import com.wicelllog.analyzer.domain.UltraRfAndCalcEngine
import com.wicelllog.analyzer.domain.WifiHeatmapInterpolator
import com.wicelllog.analyzer.network.ApexSecurityDiagnosticsEngine
import com.wicelllog.analyzer.network.BleSecurityScannerEngine
import com.wicelllog.analyzer.network.CellTowerLookupService
import com.wicelllog.analyzer.network.CellularAnalyzerEngine
import com.wicelllog.analyzer.network.DeviceCompassProvider
import com.wicelllog.analyzer.network.DeviceLocationProvider
import com.wicelllog.analyzer.network.LanScannerEngine
import com.wicelllog.analyzer.network.NetworkDiagnosticsEngine
import com.wicelllog.analyzer.network.ProNetworkDiagnosticsEngine
import com.wicelllog.analyzer.network.RfGeigerAudioEngine
import com.wicelllog.analyzer.network.UltraNetworkDiagnosticsEngine
import com.wicelllog.analyzer.network.WifiAnalyzerEngine
import com.wicelllog.analyzer.util.AppLocaleManager
import com.wicelllog.analyzer.widget.WiCellHomeWidgetProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.io.FileWriter
import java.io.InputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class WiCellRepository(
    private val context: Context,
    val dao: WiCellDao,
    val settingsRepository: SettingsRepository,
    val wifiEngine: WifiAnalyzerEngine,
    val cellularEngine: CellularAnalyzerEngine,
    val locationProvider: DeviceLocationProvider,
    val compassProvider: DeviceCompassProvider,
    val towerLookupService: CellTowerLookupService,
    val lanScanner: LanScannerEngine,
    val diagnostics: NetworkDiagnosticsEngine,
    val proDiagnostics: ProNetworkDiagnosticsEngine,
    val ultraDiagnostics: UltraNetworkDiagnosticsEngine,
    val apexDiagnostics: ApexSecurityDiagnosticsEngine,
    val bleScanner: BleSecurityScannerEngine,
    val geigerAudio: RfGeigerAudioEngine
) {

    private val _wifiConnection = MutableStateFlow(WifiConnectionInfo())
    val wifiConnection: StateFlow<WifiConnectionInfo> = _wifiConnection.asStateFlow()

    private val _wifiScanAps = MutableStateFlow<List<WifiScanAp>>(emptyList())
    val wifiScanAps: StateFlow<List<WifiScanAp>> = _wifiScanAps.asStateFlow()

    private val _remainingWifiScans = MutableStateFlow(4)
    val remainingWifiScans: StateFlow<Int> = _remainingWifiScans.asStateFlow()

    private val _servingCell = MutableStateFlow<CellTowerSnapshot?>(null)
    val servingCell: StateFlow<CellTowerSnapshot?> = _servingCell.asStateFlow()

    private val _neighborCells = MutableStateFlow<List<NeighborCellSnapshot>>(emptyList())
    val neighborCells: StateFlow<List<NeighborCellSnapshot>> = _neighborCells.asStateFlow()

    private val _simSlotCount = MutableStateFlow(1)
    val simSlotCount: StateFlow<Int> = _simSlotCount.asStateFlow()

    private val _selectedSimSlot = MutableStateFlow(0)
    val selectedSimSlot: StateFlow<Int> = _selectedSimSlot.asStateFlow()

    private val _servingTowerLocation = MutableStateFlow<CellTowerLocation?>(null)
    val servingTowerLocation: StateFlow<CellTowerLocation?> = _servingTowerLocation.asStateFlow()

    private val _servingTowerBearing = MutableStateFlow<TowerBearing?>(null)
    val servingTowerBearing: StateFlow<TowerBearing?> = _servingTowerBearing.asStateFlow()

    private val _signalHistory = MutableStateFlow<List<SignalPoint>>(emptyList())
    val signalHistory: StateFlow<List<SignalPoint>> = _signalHistory.asStateFlow()

    private val _throughputHistory = MutableStateFlow<List<ThroughputPoint>>(emptyList())
    val throughputHistory: StateFlow<List<ThroughputPoint>> = _throughputHistory.asStateFlow()

    private val _walkPoints = MutableStateFlow<List<WifiWalkPoint>>(emptyList())
    val walkPoints: StateFlow<List<WifiWalkPoint>> = _walkPoints.asStateFlow()

    private val _heatmapPoints = MutableStateFlow<List<HeatmapPoint>>(emptyList())
    val heatmapPoints: StateFlow<List<HeatmapPoint>> = _heatmapPoints.asStateFlow()

    private val _wifiApTimeSeries = MutableStateFlow<List<WifiApTimeSeries>>(emptyList())
    val wifiApTimeSeries: StateFlow<List<WifiApTimeSeries>> = _wifiApTimeSeries.asStateFlow()

    private val _geigerTargetBssid = MutableStateFlow<String?>(null)
    val geigerTargetBssid: StateFlow<String?> = _geigerTargetBssid.asStateFlow()

    private val _isGeigerActive = MutableStateFlow(false)
    val isGeigerActive: StateFlow<Boolean> = _isGeigerActive.asStateFlow()

    private val _geigerCellMode = MutableStateFlow(false)
    val geigerCellMode: StateFlow<Boolean> = _geigerCellMode.asStateFlow()

    private val _isLoggingActive = MutableStateFlow(false)
    val isLoggingActive: StateFlow<Boolean> = _isLoggingActive.asStateFlow()

    private val _isMonitorServiceRunning = MutableStateFlow(false)
    val isMonitorServiceRunning: StateFlow<Boolean> = _isMonitorServiceRunning.asStateFlow()

    private val _isAppInForeground = MutableStateFlow(true)
    val isAppInForeground: StateFlow<Boolean> = _isAppInForeground.asStateFlow()

    private val _nearbyTowers = MutableStateFlow<List<CellTowerEntity>>(emptyList())
    val nearbyTowers: StateFlow<List<CellTowerEntity>> = _nearbyTowers.asStateFlow()

    private val _activeSessionId = MutableStateFlow<Long?>(null)
    val activeSessionId: StateFlow<Long?> = _activeSessionId.asStateFlow()

    private var lastServingCellKey: String? = null
    private var lastServingGen: String? = null
    private var lastWifiBssid: String? = null
    private var lastLowSignalAlertMs: Long = 0L
    private var lastRfRetriangulationMs: Long = 0L
    private var lastNearbyQueryMs: Long = 0L
    private var lastWidgetUpdateMs: Long = 0L
    private val apHistoryMap = LinkedHashMap<String, MutableList<Pair<Long, Int>>>()

    val deviceLocation: StateFlow<DeviceGeoPoint?> = locationProvider.location
    val compassHeading: StateFlow<Double?> = compassProvider.headingDegrees
    val recentGeoSamples: Flow<List<RfSampleEntity>> = dao.observeRecentGeoSamples(300)
    val recentEvents: Flow<List<RfEventEntity>> = dao.observeRecentEvents(100)
    val sessions: Flow<List<LogSessionEntity>> = dao.observeSessions()
    val cachedTowers: Flow<List<CellTowerEntity>> = dao.observeTowers(250)
    val towerCount: Flow<Int> = dao.observeTowerCount()
    val wolTargets: Flow<List<WolTargetEntity>> = dao.observeWolTargets()
    val knownLanDevices: Flow<List<KnownLanDeviceEntity>> = dao.observeKnownLanDevices()
    val watchedHosts: Flow<List<WatchedHostEntity>> = dao.observeWatchedHosts()
    val networkSnapshots: Flow<List<NetworkSnapshotEntity>> = dao.observeSnapshots(50)
    val recentSamplesFlow: Flow<List<RfSampleEntity>> = dao.observeRecentSamples(300)
    val securityAuditHistory: Flow<List<SecurityAuditHistoryEntity>> = dao.observeSecurityAuditHistory(60)
    val gatewayBaselines: Flow<List<GatewayBaselineEntity>> = dao.observeGatewayBaselines()

    private val _isWifiLowLatencyHeld = MutableStateFlow(false)
    val isWifiLowLatencyHeld: StateFlow<Boolean> = _isWifiLowLatencyHeld.asStateFlow()

    fun setWifiLowLatencyLock(enabled: Boolean): Boolean {
        val held = wifiEngine.setLowLatencyLockEnabled(enabled)
        _isWifiLowLatencyHeld.value = held
        return held
    }

    fun setSelectedSimSlot(slotIndex: Int) {
        val next = slotIndex.coerceAtLeast(0)
        if (_selectedSimSlot.value != next) {
            _selectedSimSlot.value = next
            // Reset handoff trackers so manual SIM switching does not log a false handoff event
            lastServingCellKey = null
            lastServingGen = null
            _servingTowerLocation.value = null
            _servingTowerBearing.value = null
        }
    }

    fun setAppInForeground(inForeground: Boolean) {
        _isAppInForeground.value = inForeground
    }

    fun setMonitorServiceRunning(running: Boolean) {
        _isMonitorServiceRunning.value = running
    }

    fun setLoggingState(active: Boolean, sessionId: Long?) {
        _isLoggingActive.value = active
        _activeSessionId.value = sessionId
    }

    suspend fun startNewSession(customName: String? = null): Long = withContext(Dispatchers.IO) {
        val stamp = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date())
        val name = customName?.takeIf { it.isNotBlank() } ?: "Drive-Test $stamp"
        val id = dao.insertSession(
            LogSessionEntity(
                name = name,
                startedAtMs = System.currentTimeMillis()
            )
        )
        setLoggingState(true, id)
        id
    }

    suspend fun finishActiveSession() = withContext(Dispatchers.IO) {
        val sid = _activeSessionId.value
        setLoggingState(false, null)
        if (sid != null) {
            val samples = dao.getSamplesForSession(sid)
            val cellVals = samples.mapNotNull { it.cellRsrpDbm }
            val wifiVals = samples.mapNotNull { it.wifiRssiDbm }
            dao.finishSession(
                sessionId = sid,
                endedAtMs = System.currentTimeMillis(),
                count = samples.size,
                minCell = cellVals.minOrNull(),
                avgCell = if (cellVals.isNotEmpty()) cellVals.average().toInt() else null,
                minWifi = wifiVals.minOrNull(),
                avgWifi = if (wifiVals.isNotEmpty()) wifiVals.average().toInt() else null
            )
        }
    }

    suspend fun deleteSession(sessionId: Long) = withContext(Dispatchers.IO) {
        dao.deleteSamplesForSession(sessionId)
        dao.deleteSession(sessionId)
    }

    /**
     * Takes one complete live snapshot of Wi-Fi, Cellular, GPS, and Throughput,
     * checks for RF handoffs/roaming, optionally persists to Room, and resolves cell tower position.
     * Returns an alert message if signal dropped below configured threshold (with 60s cooldown).
     */
    suspend fun pollTelemetry(persistToDb: Boolean = false): String? {
        // Fetch Wi-Fi scan results once and reuse them to enrich connected Wi-Fi metadata
        val rawAps = withContext(Dispatchers.IO) { wifiEngine.readScanResults() }
        val wifi = withContext(Dispatchers.IO) { wifiEngine.readConnectionInfo(preScannedAps = rawAps) }
        val aps = if (wifi.bssid.isNotBlank()) {
            rawAps.map { ap ->
                ap.copy(isConnected = ap.bssid.equals(wifi.bssid, ignoreCase = true))
            }
        } else {
            rawAps
        }
        val cellReadout = cellularEngine.readCellular(_selectedSimSlot.value)
        val geo = locationProvider.refreshLastKnown() ?: locationProvider.location.value
        val tp = diagnostics.sampleThroughput()

        _wifiConnection.value = wifi
        if (aps.isNotEmpty() || _wifiScanAps.value.isEmpty()) {
            _wifiScanAps.value = aps
            updateWifiApTimeSeries(aps)
        }
        _remainingWifiScans.value = wifiEngine.remainingScanQuota()
        _servingCell.value = cellReadout.servingCell
        _neighborCells.value = cellReadout.neighbors
        _simSlotCount.value = cellReadout.simSlotCount
        if (_selectedSimSlot.value >= cellReadout.simSlotCount) {
            _selectedSimSlot.value = 0
        }

        // Feed live signal into Geiger audio finder if active
        if (_isGeigerActive.value) {
            val cellMode = _geigerCellMode.value
            val dbm = if (cellMode) {
                cellReadout.servingCell?.primarySignalDbm ?: -125
            } else {
                val targetBssid = _geigerTargetBssid.value
                if (!targetBssid.isNullOrBlank()) {
                    aps.firstOrNull { it.bssid.equals(targetBssid, ignoreCase = true) }?.rssiDbm
                        ?: wifi.rssiDbm.takeIf { wifi.isConnected } ?: -95
                } else {
                    wifi.rssiDbm.takeIf { wifi.isConnected } ?: -95
                }
            }
            geigerAudio.updateSignal(dbm, isCell = cellMode)
        }

        // Refresh Home Screen Widget (throttled to every 15s)
        val widgetNow = System.currentTimeMillis()
        if (widgetNow - lastWidgetUpdateMs >= 15_000L) {
            lastWidgetUpdateMs = widgetNow
            runCatching { WiCellHomeWidgetProvider.updateAllWidgets(context, wifi, cellReadout.servingCell) }
        }

        // Rolling 90-point charts
        val nextSignal = SignalPoint(
            wifiDbm = if (wifi.isConnected && wifi.rssiDbm > -120) wifi.rssiDbm else null,
            cellDbm = cellReadout.servingCell?.primarySignalDbm?.takeIf { it > -140 }
        )
        _signalHistory.value = (_signalHistory.value + nextSignal).takeLast(90)
        _throughputHistory.value = (_throughputHistory.value + tp).takeLast(60)

        // Detect handoffs, generation switches & Wi-Fi roaming
        val cell = cellReadout.servingCell
        detectAndLogEvents(wifi, cell)

        val now = System.currentTimeMillis()
        // Query geographically nearby cached/imported towers around the user's GPS fix (throttled to 10s)
        if (geo != null && now - lastNearbyQueryMs > 10_000L) {
            lastNearbyQueryMs = now
            refreshNearbyTowers(geo)
        }

        // Record GPS observation & resolve tower location
        if (cell != null && cell.ci > 0L) {
            towerLookupService.recordObservation(cell, geo)
            val currentLoc = _servingTowerLocation.value
            val needsInitialOrSwitch = currentLoc == null || currentLoc.towerKey != cell.towerKey
            val needsRfRefinement = currentLoc != null &&
                currentLoc.towerKey == cell.towerKey &&
                currentLoc.source == com.wicelllog.analyzer.data.model.CellLookupSource.RF_ESTIMATED &&
                now - lastRfRetriangulationMs >= 15_000L
            if (needsInitialOrSwitch || needsRfRefinement) {
                if (needsRfRefinement) lastRfRetriangulationMs = now
                val settings = settingsRepository.current()
                val resolved = towerLookupService.resolveTowerLocation(
                    cell = cell,
                    allowBeaconDb = settings.beaconDbLookupEnabled,
                    openCellIdApiKey = settings.openCellIdApiKey
                )
                _servingTowerLocation.value = resolved
            }
            val towerLoc = _servingTowerLocation.value
            _servingTowerBearing.value = if (geo != null && towerLoc != null) {
                CellTowerTriangulator.computeBearing(
                    deviceLat = geo.latitude,
                    deviceLon = geo.longitude,
                    towerLat = towerLoc.latitude,
                    towerLon = towerLoc.longitude
                )
            } else {
                null
            }
        } else {
            _servingTowerLocation.value = null
            _servingTowerBearing.value = null
        }

        if (persistToDb) {
            withContext(Dispatchers.IO) {
                dao.insertSample(
                    RfSampleEntity(
                        sessionId = _activeSessionId.value,
                        timestampMs = System.currentTimeMillis(),
                        wifiSsid = wifi.ssid.takeIf { wifi.isConnected },
                        wifiBssid = wifi.bssid.takeIf { wifi.isConnected },
                        wifiRssiDbm = wifi.rssiDbm.takeIf { wifi.isConnected && it > -120 },
                        wifiFreqMhz = wifi.frequencyMhz.takeIf { wifi.isConnected && it > 0 },
                        wifiChannel = wifi.channel.takeIf { wifi.isConnected && it > 0 },
                        wifiLinkMbps = wifi.linkSpeedMbps.takeIf { wifi.isConnected && it > 0 },
                        cellGeneration = cell?.generation?.shortLabel,
                        cellOperator = cell?.operatorName,
                        cellMcc = cell?.mcc?.takeIf { it > 0 },
                        cellMnc = cell?.mnc?.takeIf { it >= 0 },
                        cellTac = cell?.tacOrLac?.takeIf { it > 0 },
                        cellCi = cell?.ci?.takeIf { it > 0L },
                        cellPci = cell?.pciOrPsc?.takeIf { it >= 0 },
                        cellBand = cell?.bandInfo?.bandName,
                        cellRsrpDbm = cell?.primarySignalDbm?.takeIf { it > -140 },
                        cellRsrqDb = cell?.rsrqDb,
                        cellSinrDb = cell?.sinrDb,
                        cellTa = cell?.timingAdvance,
                        latitude = geo?.latitude,
                        longitude = geo?.longitude,
                        accuracyMeters = geo?.accuracyMeters
                    )
                )
            }
        }

        // Low-signal alert with 60s hysteresis/cooldown
        val settings = settingsRepository.current()
        val cellSig = cell?.primarySignalDbm
        if (cellSig != null && cellSig > -140 && cellSig <= settings.signalDropThresholdDbm && now - lastLowSignalAlertMs > 60_000L) {
            lastLowSignalAlertMs = now
            val locCtx = AppLocaleManager.localizedContext(context)
            withContext(Dispatchers.IO) {
                dao.insertEvent(
                    RfEventEntity(
                        timestampMs = now,
                        category = "SIGNAL_DROP",
                        title = locCtx.getString(R.string.event_low_signal_title, cellSig),
                        details = "${cell.generation.shortLabel} ${cell.bandInfo.bandName} • CI ${cell.ci}"
                    )
                )
            }
            return locCtx.getString(
                R.string.event_low_signal_alert,
                cell.generation.shortLabel,
                cellSig,
                cell.bandInfo.bandName
            )
        }
        return null
    }

    private suspend fun detectAndLogEvents(wifi: WifiConnectionInfo, cell: CellTowerSnapshot?) {
        val now = System.currentTimeMillis()
        val locCtx = AppLocaleManager.localizedContext(context)
        withContext(Dispatchers.IO) {
            if (cell != null && cell.ci > 0L) {
                val prevKey = lastServingCellKey
                val prevGen = lastServingGen
                if (prevKey != null && prevKey != cell.towerKey) {
                    dao.insertEvent(
                        RfEventEntity(
                            timestampMs = now,
                            category = "CELL_HANDOFF",
                            title = locCtx.getString(R.string.event_cell_handoff_title, cell.ci),
                            details = "${cell.generation.shortLabel} ${cell.bandInfo.bandName} PCI ${cell.pciOrPsc} (${cell.primarySignalDbm} dBm)"
                        )
                    )
                }
                if (prevGen != null && prevGen != cell.generation.shortLabel) {
                    dao.insertEvent(
                        RfEventEntity(
                            timestampMs = now,
                            category = "GEN_CHANGE",
                            title = locCtx.getString(R.string.event_gen_change_title, prevGen, cell.generation.shortLabel),
                            details = "${cell.operatorName} ${cell.bandInfo.frequencyLabel}"
                        )
                    )
                }
                lastServingCellKey = cell.towerKey
                lastServingGen = cell.generation.shortLabel
            }

            if (wifi.isConnected && wifi.bssid.isNotBlank()) {
                val prevBssid = lastWifiBssid
                if (prevBssid != null && !prevBssid.equals(wifi.bssid, ignoreCase = true)) {
                    dao.insertEvent(
                        RfEventEntity(
                            timestampMs = now,
                            category = "WIFI_ROAM",
                            title = locCtx.getString(R.string.event_wifi_roam_title, wifi.ssid),
                            details = "${wifi.bssid} • ${locCtx.getString(R.string.wifi_channel_short, wifi.channel)} (${wifi.band.label}) ${wifi.rssiDbm} dBm"
                        )
                    )
                }
                lastWifiBssid = wifi.bssid
            }
        }
    }

    suspend fun triggerWifiScan(): Boolean = withContext(Dispatchers.IO) {
        val ok = wifiEngine.triggerScan()
        _remainingWifiScans.value = wifiEngine.remainingScanQuota()
        val aps = wifiEngine.readScanResults(_wifiConnection.value.bssid)
        _wifiScanAps.value = aps
        updateWifiApTimeSeries(aps)
        ok
    }

    suspend fun forceResolveServingTower(): CellTowerLocation? {
        val cell = _servingCell.value ?: return null
        val settings = settingsRepository.current()
        val loc = towerLookupService.resolveTowerLocation(
            cell = cell,
            allowBeaconDb = settings.beaconDbLookupEnabled,
            openCellIdApiKey = settings.openCellIdApiKey,
            forceRefreshOnline = true
        )
        _servingTowerLocation.value = loc
        val geo = locationProvider.location.value
        _servingTowerBearing.value = if (geo != null && loc != null) {
            CellTowerTriangulator.computeBearing(geo.latitude, geo.longitude, loc.latitude, loc.longitude)
        } else {
            null
        }
        return loc
    }

    suspend fun importOpenCellIdCsv(stream: InputStream): Int {
        val count = towerLookupService.importOpenCellIdCsv(stream)
        locationProvider.location.value?.let { refreshNearbyTowers(it) }
        return count
    }

    private suspend fun refreshNearbyTowers(geo: DeviceGeoPoint) = withContext(Dispatchers.IO) {
        val latDelta = 0.15 // ~16.7 km radius
        val lonDelta = 0.25
        val candidates = dao.findNearbyTowers(
            minLat = geo.latitude - latDelta,
            maxLat = geo.latitude + latDelta,
            minLon = geo.longitude - lonDelta,
            maxLon = geo.longitude + lonDelta,
            limit = 200
        )
        _nearbyTowers.value = candidates
            .sortedBy { CellTowerTriangulator.haversineDistanceMeters(geo.latitude, geo.longitude, it.latitude, it.longitude) }
            .take(50)
    }

    fun addWalkTestSpot(label: String) {
        val wifi = _wifiConnection.value
        val locCtx = AppLocaleManager.localizedContext(context)
        val point = WifiWalkPoint(
            id = System.currentTimeMillis(),
            label = label.trim().ifBlank { locCtx.getString(R.string.wifi_walk_default_spot, _walkPoints.value.size + 1) },
            ssid = wifi.ssid.ifBlank { locCtx.getString(R.string.not_connected) },
            bssid = wifi.bssid,
            rssiDbm = wifi.rssiDbm,
            band = wifi.band,
            channel = wifi.channel,
            linkSpeedMbps = wifi.linkSpeedMbps,
            timestampMs = System.currentTimeMillis()
        )
        _walkPoints.value = listOf(point) + _walkPoints.value
    }

    fun clearWalkTestSpots() {
        _walkPoints.value = emptyList()
    }

    // Floor Plan Wi-Fi Heatmap Points (Feature #25)
    fun addHeatmapPoint(xNorm: Float, yNorm: Float, label: String = "") {
        val wifi = _wifiConnection.value
        val rssi = if (wifi.isConnected && wifi.rssiDbm > -115) wifi.rssiDbm else -95
        val point = HeatmapPoint(
            id = System.currentTimeMillis(),
            xNorm = xNorm.coerceIn(0.02f, 0.98f),
            yNorm = yNorm.coerceIn(0.02f, 0.98f),
            rssiDbm = rssi,
            ssid = wifi.ssid.ifBlank { "Wi-Fi" },
            bssid = wifi.bssid,
            channel = wifi.channel,
            linkSpeedMbps = wifi.linkSpeedMbps,
            label = label.trim().ifBlank { "#${_heatmapPoints.value.size + 1}" }
        )
        _heatmapPoints.value = _heatmapPoints.value + point
    }

    fun undoHeatmapPoint() {
        val cur = _heatmapPoints.value
        if (cur.isNotEmpty()) _heatmapPoints.value = cur.dropLast(1)
    }

    fun clearHeatmapPoints() {
        _heatmapPoints.value = emptyList()
    }

    suspend fun exportHeatmapPng(background: Bitmap? = null): File = withContext(Dispatchers.IO) {
        val validBg = background?.takeIf { !it.isRecycled && it.width > 0 && it.height > 0 }
        val aspect = if (validBg != null) {
            (validBg.width.toFloat() / validBg.height.toFloat()).coerceIn(0.65f, 1.8f)
        } else {
            4f / 3f
        }
        val width = 1200
        val height = (width / aspect).toInt().coerceIn(660, 1850)
        val outBmp = createBitmap(width, height)
        val canvas = Canvas(outBmp)
        canvas.drawColor(AndroidColor.rgb(12, 17, 23))

        if (validBg != null) {
            val dest = android.graphics.Rect(0, 0, width, height)
            canvas.drawBitmap(validBg, null, dest, Paint(Paint.FILTER_BITMAP_FLAG))
        } else {
            val gridPaint = Paint().apply {
                color = AndroidColor.argb(65, 148, 163, 184)
                strokeWidth = 2f
            }
            for (x in 0..width step 100) canvas.drawLine(x.toFloat(), 0f, x.toFloat(), height.toFloat(), gridPaint)
            for (y in 0..height step 100) canvas.drawLine(0f, y.toFloat(), width.toFloat(), y.toFloat(), gridPaint)
        }

        val pts = _heatmapPoints.value
        val grid = WifiHeatmapInterpolator.interpolateGrid(pts, cols = 48, rows = 36)
        if (grid != null) {
            val cellW = width.toFloat() / 48f
            val cellH = height.toFloat() / 36f
            val cellPaint = Paint(Paint.ANTI_ALIAS_FLAG)
            for (r in grid.indices) {
                for (c in grid[r].indices) {
                    cellPaint.color = WifiHeatmapInterpolator.rssiToHeatmapArgb(grid[r][c], alpha = 155)
                    canvas.drawRect(c * cellW, r * cellH, (c + 1) * cellW + 1f, (r + 1) * cellH + 1f, cellPaint)
                }
            }
        }

        val pinPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = AndroidColor.WHITE }
        val pinRingPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = AndroidColor.BLACK
            style = Paint.Style.STROKE
            strokeWidth = 3f
        }
        val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = AndroidColor.WHITE
            textSize = 24f
            isFakeBoldText = true
            setShadowLayer(4f, 0f, 1f, AndroidColor.BLACK)
        }
        for (pt in pts) {
            val cx = pt.xNorm * width
            val cy = pt.yNorm * height
            canvas.drawCircle(cx, cy, 11f, pinPaint)
            canvas.drawCircle(cx, cy, 11f, pinRingPaint)
            canvas.drawText("${pt.rssiDbm} dBm", (cx + 15f).coerceAtMost(width - 140f), cy + 8f, textPaint)
        }

        val exportDir = File(context.cacheDir, "exports").apply { mkdirs() }
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val file = File(exportDir, "wicelllog_heatmap_$stamp.png")
        FileOutputStream(file).use { out ->
            outBmp.compress(Bitmap.CompressFormat.PNG, 95, out)
        }
        outBmp.recycle()
        file
    }

    // Geiger Audio Signal Finder (Feature #26)
    fun startGeigerAudio(isCellMode: Boolean, targetWifiBssid: String? = null) {
        _geigerCellMode.value = isCellMode
        _geigerTargetBssid.value = targetWifiBssid
        _isGeigerActive.value = true
        val initialDbm = if (isCellMode) {
            _servingCell.value?.primarySignalDbm ?: -110
        } else {
            if (!targetWifiBssid.isNullOrBlank()) {
                _wifiScanAps.value.firstOrNull { it.bssid.equals(targetWifiBssid, ignoreCase = true) }?.rssiDbm ?: -75
            } else {
                _wifiConnection.value.rssiDbm.takeIf { _wifiConnection.value.isConnected } ?: -75
            }
        }
        geigerAudio.start(initialDbm, isCellMode)
    }

    fun stopGeigerAudio() {
        _isGeigerActive.value = false
        geigerAudio.stop()
    }

    private fun updateWifiApTimeSeries(aps: List<WifiScanAp>) {
        if (aps.isEmpty()) return
        val now = System.currentTimeMillis()
        synchronized(apHistoryMap) {
            for (ap in aps.take(18)) {
                val list = apHistoryMap.getOrPut(ap.bssid.uppercase(Locale.US)) { mutableListOf() }
                list += now to ap.rssiDbm
                if (list.size > 30) list.removeAt(0)
            }
            // Evict stale BSSIDs unseen for >5 minutes or beyond cap so drive-tests never grow unboundedly in RAM
            val staleCutoff = now - 300_000L
            val iter = apHistoryMap.entries.iterator()
            while (iter.hasNext()) {
                val entry = iter.next()
                val lastTs = entry.value.lastOrNull()?.first ?: 0L
                if (lastTs < staleCutoff) iter.remove()
            }
            while (apHistoryMap.size > 64) {
                val oldestKey = apHistoryMap.entries.minByOrNull { it.value.lastOrNull()?.first ?: 0L }?.key ?: break
                apHistoryMap.remove(oldestKey)
            }
            val metaByBssid = aps.associateBy { it.bssid.uppercase(Locale.US) }
            val series = apHistoryMap.entries
                .mapNotNull { (bssid, samples) ->
                    val ap = metaByBssid[bssid] ?: return@mapNotNull null
                    WifiApTimeSeries(
                        bssid = ap.bssid,
                        ssid = ap.ssid,
                        band = ap.band,
                        channel = ap.channel,
                        samples = samples.toList()
                    )
                }
                .sortedByDescending { it.latestDbm }
                .take(12)
            _wifiApTimeSeries.value = series
        }
    }

    // LAN Intruder Detection & Trusted Watchlist (Feature #30)
    suspend fun reconcileLanScanWithWatchlist(hosts: List<LanHost>): Pair<List<LanHost>, Int> =
        withContext(Dispatchers.IO) {
            val now = System.currentTimeMillis()
            val existing = dao.getAllKnownLanDevices().associateBy { it.deviceKey }
            val hasBaseline = existing.isNotEmpty()
            var newIntruderCount = 0
            val locCtx = AppLocaleManager.localizedContext(context)

            val enriched = hosts.map { host ->
                val key = host.macAddress.takeIf { it.isNotBlank() }?.uppercase(Locale.US) ?: "IP:${host.ipAddress}"
                val prev = existing[key]
                val isNew = prev == null
                val isTrusted = prev?.isTrusted ?: (host.isGateway || host.isLocalDevice)
                val customName = prev?.customName.orEmpty()
                val isIntruder = hasBaseline && isNew && !isTrusted

                dao.upsertKnownLanDevice(
                    KnownLanDeviceEntity(
                        deviceKey = key,
                        ipAddress = host.ipAddress,
                        macAddress = host.macAddress,
                        hostname = host.hostname.ifBlank { prev?.hostname.orEmpty() },
                        vendor = host.vendor.ifBlank { prev?.vendor.orEmpty() },
                        deviceType = host.deviceType,
                        customName = customName,
                        isTrusted = isTrusted,
                        firstSeenMs = prev?.firstSeenMs ?: now,
                        lastSeenMs = now,
                        seenCount = (prev?.seenCount ?: 0) + 1
                    )
                )

                if (isIntruder) {
                    newIntruderCount++
                    dao.insertEvent(
                        RfEventEntity(
                            timestampMs = now,
                            category = "LAN_INTRUDER",
                            title = locCtx.getString(R.string.event_lan_intruder_title, host.ipAddress),
                            details = "${host.deviceType} ${host.hostname.ifBlank { host.vendor }}".trim()
                        )
                    )
                }

                host.copy(
                    isNewIntruder = isIntruder,
                    isTrusted = isTrusted,
                    customName = customName
                )
            }
            enriched to newIntruderCount
        }

    suspend fun setLanDeviceTrusted(deviceKey: String, trusted: Boolean) = withContext(Dispatchers.IO) {
        dao.setLanDeviceTrusted(deviceKey, trusted)
    }

    suspend fun setLanDeviceCustomName(deviceKey: String, customName: String) = withContext(Dispatchers.IO) {
        dao.setLanDeviceCustomName(deviceKey, customName.trim())
    }

    // Continuous Host Uptime Watcher (Feature #31)
    suspend fun addWatchedHost(label: String, host: String, port: Int = 0) = withContext(Dispatchers.IO) {
        val cleanHost = host.trim()
        if (cleanHost.isBlank()) return@withContext
        dao.upsertWatchedHost(
            WatchedHostEntity(
                host = cleanHost,
                label = label.trim().ifBlank { cleanHost },
                port = port.coerceIn(0, 65535)
            )
        )
    }

    suspend fun deleteWatchedHost(host: String) = withContext(Dispatchers.IO) {
        dao.deleteWatchedHost(host)
    }

    suspend fun checkAllWatchedHosts(): List<WatchedHostEntity> = withContext(Dispatchers.IO) {
        val list = dao.getAllWatchedHosts()
        if (list.isEmpty()) return@withContext emptyList()
        val now = System.currentTimeMillis()
        val locCtx = AppLocaleManager.localizedContext(context)
        coroutineScope {
            list.map { item ->
                async {
                    val (isUp, rtt) = proDiagnostics.probeWatchedHost(item.host, item.port)
                    val prevUp = item.lastUp
                    val updated = item.copy(
                        lastUp = isUp,
                        lastRttMs = rtt,
                        lastCheckedMs = now,
                        totalChecks = item.totalChecks + 1,
                        upChecks = item.upChecks + if (isUp) 1 else 0,
                        consecutiveFailures = if (isUp) 0 else item.consecutiveFailures + 1
                    )
                    dao.upsertWatchedHost(updated)

                    if (prevUp == true && !isUp) {
                        dao.insertEvent(
                            RfEventEntity(
                                timestampMs = now,
                                category = "HOST_DOWN",
                                title = locCtx.getString(R.string.event_host_down_title, item.label),
                                details = "${item.host}${if (item.port > 0) ":${item.port}" else ""}"
                            )
                        )
                    } else if (prevUp == false && isUp) {
                        dao.insertEvent(
                            RfEventEntity(
                                timestampMs = now,
                                category = "HOST_UP",
                                title = locCtx.getString(R.string.event_host_up_title, item.label),
                                details = "${item.host} (${rtt?.let { "%.1f ms".format(Locale.US, it) } ?: "OK"})"
                            )
                        )
                    }
                    updated
                }
            }.awaitAll()
        }
    }

    suspend fun exportDiagnosticReport(markdown: String): File = withContext(Dispatchers.IO) {
        val exportDir = File(context.cacheDir, "exports").apply { mkdirs() }
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val file = File(exportDir, "wicelllog_report_$stamp.md")
        FileWriter(file).use { it.write(markdown) }
        file
    }

    suspend fun saveWolTarget(name: String, mac: String, broadcastIp: String, port: Int) {
        withContext(Dispatchers.IO) {
            dao.upsertWolTarget(
                WolTargetEntity(
                    macAddress = mac.trim().uppercase(),
                    name = name.trim().ifBlank { mac.trim().uppercase() },
                    broadcastIp = broadcastIp.trim().ifBlank { "255.255.255.255" },
                    port = port.coerceIn(1, 65535),
                    lastSentMs = System.currentTimeMillis()
                )
            )
        }
    }

    suspend fun deleteWolTarget(mac: String) = withContext(Dispatchers.IO) {
        dao.deleteWolTarget(mac)
    }

    suspend fun exportLogs(format: String, sessionId: Long? = null): File = withContext(Dispatchers.IO) {
        val exportDir = File(context.cacheDir, "exports").apply { mkdirs() }
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val samples = if (sessionId != null) dao.getSamplesForSession(sessionId) else dao.getAllSamples()
        val towers = dao.getAllTowers()

        val ext = when (format.lowercase()) {
            "json" -> "json"
            "geojson" -> "geojson"
            "kml" -> "kml"
            "wigle" -> "wigle.csv"
            else -> "csv"
        }
        val file = File(exportDir, "wicelllog_$stamp.$ext")
        FileWriter(file).use { writer ->
            when (format.lowercase()) {
                "json" -> RfDataExporter.exportJson(samples, towers, writer)
                "geojson" -> RfDataExporter.exportGeoJson(samples, towers, writer)
                "kml" -> RfDataExporter.exportKml("WiCellLog $stamp", samples, towers, writer)
                "wigle" -> RfDataExporter.exportWigleCsv(samples, _wifiScanAps.value, locationProvider.location.value, writer)
                else -> RfDataExporter.exportCsv(samples, writer)
            }
        }
        file
    }

    suspend fun saveBaselineSnapshot(
        label: String,
        pingStats: PingStats?,
        bufferbloat: BufferbloatResult?,
        overallScore: Int?
    ): Long = withContext(Dispatchers.IO) {
        val wifi = _wifiConnection.value
        val cell = _servingCell.value
        val validBloat = bufferbloat?.takeIf { it.phase == SpeedTestPhase.COMPLETED && it.error == null }
        val stamp = SimpleDateFormat("MM-dd HH:mm", Locale.US).format(Date())
        val computedScore = overallScore ?: when {
            wifi.isConnected -> wifi.qualityScore
            cell != null -> cell.qualityScore
            else -> 0
        }
        dao.insertSnapshot(
            NetworkSnapshotEntity(
                label = label.trim().ifBlank { "Snapshot $stamp" },
                timestampMs = System.currentTimeMillis(),
                wifiSsid = if (wifi.isConnected) wifi.ssid else "",
                wifiBand = if (wifi.isConnected) wifi.band.label else "",
                wifiChannel = if (wifi.isConnected) wifi.channel else 0,
                wifiRssiDbm = wifi.rssiDbm.takeIf { wifi.isConnected && it > -120 },
                wifiLinkMbps = wifi.linkSpeedMbps.takeIf { wifi.isConnected && it > 0 },
                cellGen = cell?.generation?.shortLabel.orEmpty(),
                cellBand = cell?.bandInfo?.bandName.orEmpty(),
                cellRsrpDbm = cell?.primarySignalDbm?.takeIf { it > -140 },
                cellSinrDb = cell?.sinrDb,
                pingAvgMs = pingStats?.avgMs,
                pingJitterMs = pingStats?.jitterMs,
                pingLossPct = pingStats?.lossPercent,
                downloadMbps = validBloat?.downloadMbps,
                uploadMbps = validBloat?.uploadMbps,
                bufferbloatGrade = validBloat?.grade?.label.orEmpty(),
                overallScore = computedScore
            )
        )
    }

    suspend fun deleteBaselineSnapshot(id: Long) = withContext(Dispatchers.IO) {
        dao.deleteSnapshot(id)
    }

    suspend fun exportLanInventoryCsvFile(): File = withContext(Dispatchers.IO) {
        val exportDir = File(context.cacheDir, "exports").apply { mkdirs() }
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val devices = dao.getAllKnownLanDevices()
        val file = File(exportDir, "wicelllog_lan_inventory_$stamp.csv")
        FileWriter(file).use { RfDataExporter.exportLanInventoryCsv(devices, it) }
        file
    }

    suspend fun buildHomelabJsonSnapshot(): String = withContext(Dispatchers.IO) {
        val lanCount = dao.getAllKnownLanDevices().size
        val cell = _servingCell.value
        val cong = UltraRfAndCalcEngine.estimateCellCongestion(cell, _neighborCells.value)
        RfDataExporter.buildHomelabTelemetryJson(
            wifi = _wifiConnection.value,
            cell = cell,
            congestion = cong,
            lanDeviceCount = lanCount
        )
    }

    suspend fun exportHomelabJsonFile(jsonPayload: String): File = withContext(Dispatchers.IO) {
        val exportDir = File(context.cacheDir, "exports").apply { mkdirs() }
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val file = File(exportDir, "wicelllog_homelab_$stamp.json")
        FileWriter(file).use { it.write(jsonPayload) }
        file
    }

    // ======================== v4.0 Feature #94 & #78: Security Audit History & Gateway Baselines ========================

    suspend fun recordSecurityAudit(
        category: SecurityAuditCategory,
        targetLabel: String,
        score: Int,
        grade: String,
        criticalCount: Int,
        summary: String
    ) = withContext(Dispatchers.IO) {
        dao.insertSecurityAudit(
            SecurityAuditHistoryEntity(
                timestampMs = System.currentTimeMillis(),
                category = category.key,
                targetLabel = targetLabel.ifBlank { "Device / Network" }.take(64),
                score = score.coerceIn(0, 100),
                grade = grade,
                criticalCount = criticalCount.coerceAtLeast(0),
                summary = summary.take(240)
            )
        )
    }

    suspend fun deleteSecurityAudit(id: Long) = withContext(Dispatchers.IO) {
        dao.deleteSecurityAudit(id)
    }

    suspend fun clearSecurityAudits() = withContext(Dispatchers.IO) {
        dao.clearSecurityAudits()
    }

    suspend fun checkAndRecordGatewayDrift(): GatewayDriftReport = withContext(Dispatchers.IO) {
        val wifi = _wifiConnection.value
        val ssid = wifi.ssid.ifBlank { "Wi-Fi" }
        val gwIp = wifi.gatewayIp
        val bssid = wifi.bssid
        val vendor = wifi.vendor
        val (tlsFp, rttMs) = apexDiagnostics.probeGatewayTlsAndRtt(gwIp)
        val ssidKey = "${ssid.trim()}|${gwIp.trim()}"
        val existing = dao.findGatewayBaseline(ssidKey)
        val report = ApexRfSecurityEngine.evaluateGatewayDrift(
            ssid = ssid,
            gatewayIp = gwIp,
            currentBssid = bssid,
            currentVendor = vendor,
            currentTlsFingerprint = tlsFp,
            currentRttMs = rttMs,
            baseline = existing
        )
        val now = System.currentTimeMillis()
        if (existing == null && wifi.isConnected && gwIp.isNotBlank()) {
            dao.upsertGatewayBaseline(
                GatewayBaselineEntity(
                    ssidKey = ssidKey,
                    gatewayIp = gwIp,
                    bssid = bssid,
                    vendor = vendor,
                    tlsFingerprint = tlsFp,
                    baselineRttMs = rttMs,
                    firstSeenMs = now,
                    updatedAtMs = now
                )
            )
        } else if (report.isSuspicious) {
            dao.insertEvent(
                RfEventEntity(
                    timestampMs = now,
                    category = "GATEWAY_DRIFT",
                    title = "Gateway Identity Drift ($ssid)",
                    details = report.driftTypes.joinToString(", ") { it.name }
                )
            )
        }
        report
    }

    suspend fun resetGatewayBaseline(ssid: String, gatewayIp: String) = withContext(Dispatchers.IO) {
        dao.deleteGatewayBaseline("${ssid.trim()}|${gatewayIp.trim()}")
    }

    suspend fun exportSecurityAuditJsonFile(): File = withContext(Dispatchers.IO) {
        val exportDir = File(context.cacheDir, "exports").apply { mkdirs() }
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val audits = dao.getAllSecurityAudits()
        val file = File(exportDir, "wicelllog_security_audits_$stamp.json")
        FileWriter(file).use { RfDataExporter.exportSecurityAuditHistoryJson(audits, it) }
        file
    }

    suspend fun buildSecurityPostureMarkdown(): String = withContext(Dispatchers.IO) {
        val audits = dao.getAllSecurityAudits()
        RfDataExporter.buildSecurityPostureMarkdownReport(_wifiConnection.value, audits)
    }

    suspend fun logCellAnomalyEvent(riskSummary: String) = withContext(Dispatchers.IO) {
        dao.insertEvent(
            RfEventEntity(
                timestampMs = System.currentTimeMillis(),
                category = "CELL_ANOMALY",
                title = "Cellular Security Anomaly",
                details = riskSummary.take(200)
            )
        )
    }

    suspend fun pruneOldData(retentionDays: Int) = withContext(Dispatchers.IO) {
        val cutoff = System.currentTimeMillis() - retentionDays.toLong() * 86_400_000L
        dao.deleteSamplesOlderThan(cutoff)
        dao.deleteObservationsOlderThan(cutoff)
        dao.deleteEventsOlderThan(cutoff)
        dao.deleteSecurityAuditsOlderThan(cutoff)
    }
}
