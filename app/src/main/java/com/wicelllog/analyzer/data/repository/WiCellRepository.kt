package com.wicelllog.analyzer.data.repository

import android.content.Context
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.local.CellTowerEntity
import com.wicelllog.analyzer.data.local.LogSessionEntity
import com.wicelllog.analyzer.data.local.RfEventEntity
import com.wicelllog.analyzer.data.local.RfSampleEntity
import com.wicelllog.analyzer.data.local.WiCellDao
import com.wicelllog.analyzer.data.local.WolTargetEntity
import com.wicelllog.analyzer.data.model.CellTowerLocation
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import com.wicelllog.analyzer.data.model.DeviceGeoPoint
import com.wicelllog.analyzer.data.model.NeighborCellSnapshot
import com.wicelllog.analyzer.data.model.SignalPoint
import com.wicelllog.analyzer.data.model.ThroughputPoint
import com.wicelllog.analyzer.data.model.TowerBearing
import com.wicelllog.analyzer.data.model.WifiConnectionInfo
import com.wicelllog.analyzer.data.model.WifiScanAp
import com.wicelllog.analyzer.data.model.WifiWalkPoint
import com.wicelllog.analyzer.data.prefs.SettingsRepository
import com.wicelllog.analyzer.domain.CellTowerTriangulator
import com.wicelllog.analyzer.domain.RfDataExporter
import com.wicelllog.analyzer.network.CellTowerLookupService
import com.wicelllog.analyzer.network.CellularAnalyzerEngine
import com.wicelllog.analyzer.network.DeviceLocationProvider
import com.wicelllog.analyzer.network.LanScannerEngine
import com.wicelllog.analyzer.network.NetworkDiagnosticsEngine
import com.wicelllog.analyzer.network.WifiAnalyzerEngine
import com.wicelllog.analyzer.util.AppLocaleManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import java.io.File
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
    val towerLookupService: CellTowerLookupService,
    val lanScanner: LanScannerEngine,
    val diagnostics: NetworkDiagnosticsEngine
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

    val deviceLocation: StateFlow<DeviceGeoPoint?> = locationProvider.location
    val recentGeoSamples: Flow<List<RfSampleEntity>> = dao.observeRecentGeoSamples(300)
    val recentEvents: Flow<List<RfEventEntity>> = dao.observeRecentEvents(100)
    val sessions: Flow<List<LogSessionEntity>> = dao.observeSessions()
    val cachedTowers: Flow<List<CellTowerEntity>> = dao.observeTowers(250)
    val towerCount: Flow<Int> = dao.observeTowerCount()
    val wolTargets: Flow<List<WolTargetEntity>> = dao.observeWolTargets()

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
        }
        _remainingWifiScans.value = wifiEngine.remainingScanQuota()
        _servingCell.value = cellReadout.servingCell
        _neighborCells.value = cellReadout.neighbors
        _simSlotCount.value = cellReadout.simSlotCount
        if (_selectedSimSlot.value >= cellReadout.simSlotCount) {
            _selectedSimSlot.value = 0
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
            else -> "csv"
        }
        val file = File(exportDir, "wicelllog_$stamp.$ext")
        FileWriter(file).use { writer ->
            when (ext) {
                "json" -> RfDataExporter.exportJson(samples, towers, writer)
                "geojson" -> RfDataExporter.exportGeoJson(samples, towers, writer)
                "kml" -> RfDataExporter.exportKml("WiCellLog $stamp", samples, towers, writer)
                else -> RfDataExporter.exportCsv(samples, writer)
            }
        }
        file
    }

    suspend fun pruneOldData(retentionDays: Int) = withContext(Dispatchers.IO) {
        val cutoff = System.currentTimeMillis() - retentionDays.toLong() * 86_400_000L
        dao.deleteSamplesOlderThan(cutoff)
        dao.deleteObservationsOlderThan(cutoff)
        dao.deleteEventsOlderThan(cutoff)
    }
}
