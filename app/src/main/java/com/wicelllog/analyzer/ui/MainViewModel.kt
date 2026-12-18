package com.wicelllog.analyzer.ui

import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import androidx.core.content.FileProvider
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.model.AppThemeMode
import com.wicelllog.analyzer.data.model.BottleneckResult
import com.wicelllog.analyzer.data.model.BufferbloatResult
import com.wicelllog.analyzer.data.model.CidrInfo
import com.wicelllog.analyzer.data.model.DiscoveredService
import com.wicelllog.analyzer.data.model.DnsBenchmarkResult
import com.wicelllog.analyzer.data.model.LanBenchmarkResult
import com.wicelllog.analyzer.data.model.LanHost
import com.wicelllog.analyzer.data.model.MtuDiscoveryResult
import com.wicelllog.analyzer.data.model.NatConnectivityReport
import com.wicelllog.analyzer.data.model.PingSample
import com.wicelllog.analyzer.data.model.PingStats
import com.wicelllog.analyzer.data.model.PortScanPreset
import com.wicelllog.analyzer.data.model.PortScanResult
import com.wicelllog.analyzer.data.model.PublicIpInfo
import com.wicelllog.analyzer.data.model.RdapLookupResult
import com.wicelllog.analyzer.data.model.RouterSecurityAudit
import com.wicelllog.analyzer.data.model.TlsInspectionResult
import com.wicelllog.analyzer.data.model.TracerouteHop
import com.wicelllog.analyzer.data.prefs.WiCellSettings
import com.wicelllog.analyzer.data.repository.WiCellRepository
import com.wicelllog.analyzer.domain.NetworkPortCatalog
import com.wicelllog.analyzer.domain.ProDiagnosticsParser
import com.wicelllog.analyzer.domain.SubnetCidrCalculator
import com.wicelllog.analyzer.monitor.RfMonitorService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.InputStream
import java.util.Locale

class MainViewModel(val repository: WiCellRepository) : ViewModel() {

    val settings = repository.settingsRepository.settingsFlow
        .stateIn(viewModelScope, SharingStarted.Eagerly, WiCellSettings())

    val wifiConnection = repository.wifiConnection
    val wifiScanAps = repository.wifiScanAps
    val remainingWifiScans = repository.remainingWifiScans
    val servingCell = repository.servingCell
    val neighborCells = repository.neighborCells
    val simSlotCount = repository.simSlotCount
    val selectedSimSlot = repository.selectedSimSlot
    val servingTowerLocation = repository.servingTowerLocation
    val servingTowerBearing = repository.servingTowerBearing
    val deviceLocation = repository.deviceLocation
    val compassHeading = repository.compassHeading
    val signalHistory = repository.signalHistory
    val throughputHistory = repository.throughputHistory
    val walkPoints = repository.walkPoints
    val heatmapPoints = repository.heatmapPoints
    val wifiApTimeSeries = repository.wifiApTimeSeries
    val isGeigerActive = repository.isGeigerActive
    val geigerCellMode = repository.geigerCellMode
    val geigerTargetBssid = repository.geigerTargetBssid
    val isLoggingActive = repository.isLoggingActive

    val recentGeoSamples = repository.recentGeoSamples
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())
    val recentEvents = repository.recentEvents
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())
    val sessions = repository.sessions
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())
    val cachedTowers = repository.cachedTowers
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())
    val nearbyTowers = repository.nearbyTowers
    val towerCount = repository.towerCount
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 0)
    val wolTargets = repository.wolTargets
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())
    val knownLanDevices = repository.knownLanDevices
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())
    val watchedHosts = repository.watchedHosts
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    // Network tools UI states
    private val _lanHosts = MutableStateFlow<List<LanHost>>(emptyList())
    val lanHosts: StateFlow<List<LanHost>> = _lanHosts.asStateFlow()

    private val _lanScanProgress = MutableStateFlow(0f)
    val lanScanProgress: StateFlow<Float> = _lanScanProgress.asStateFlow()

    private val _isLanScanning = MutableStateFlow(false)
    val isLanScanning: StateFlow<Boolean> = _isLanScanning.asStateFlow()

    private val _portTarget = MutableStateFlow("")
    val portTarget: StateFlow<String> = _portTarget.asStateFlow()

    private val _portResults = MutableStateFlow<List<PortScanResult>>(emptyList())
    val portResults: StateFlow<List<PortScanResult>> = _portResults.asStateFlow()

    private val _portScanProgress = MutableStateFlow(0f)
    val portScanProgress: StateFlow<Float> = _portScanProgress.asStateFlow()

    private val _isPortScanning = MutableStateFlow(false)
    val isPortScanning: StateFlow<Boolean> = _isPortScanning.asStateFlow()

    private val _discoveredServices = MutableStateFlow<List<DiscoveredService>>(emptyList())
    val discoveredServices: StateFlow<List<DiscoveredService>> = _discoveredServices.asStateFlow()

    private val _isDiscoveringServices = MutableStateFlow(false)
    val isDiscoveringServices: StateFlow<Boolean> = _isDiscoveringServices.asStateFlow()

    private val _pingStats = MutableStateFlow<PingStats?>(null)
    val pingStats: StateFlow<PingStats?> = _pingStats.asStateFlow()

    private val _isPinging = MutableStateFlow(false)
    val isPinging: StateFlow<Boolean> = _isPinging.asStateFlow()

    private val _dnsResults = MutableStateFlow<List<DnsBenchmarkResult>>(emptyList())
    val dnsResults: StateFlow<List<DnsBenchmarkResult>> = _dnsResults.asStateFlow()

    private val _isBenchmarkingDns = MutableStateFlow(false)
    val isBenchmarkingDns: StateFlow<Boolean> = _isBenchmarkingDns.asStateFlow()

    private val _bottleneckResult = MutableStateFlow<BottleneckResult?>(null)
    val bottleneckResult: StateFlow<BottleneckResult?> = _bottleneckResult.asStateFlow()

    private val _isCheckingBottleneck = MutableStateFlow(false)
    val isCheckingBottleneck: StateFlow<Boolean> = _isCheckingBottleneck.asStateFlow()

    private val _cidrInfo = MutableStateFlow<CidrInfo?>(SubnetCidrCalculator.calculate("192.168.1.1/24"))
    val cidrInfo: StateFlow<CidrInfo?> = _cidrInfo.asStateFlow()

    private val _publicIpInfo = MutableStateFlow<PublicIpInfo?>(null)
    val publicIpInfo: StateFlow<PublicIpInfo?> = _publicIpInfo.asStateFlow()

    // Pro v2.0 Diagnostic UI States
    private val _bufferbloatResult = MutableStateFlow(BufferbloatResult())
    val bufferbloatResult: StateFlow<BufferbloatResult> = _bufferbloatResult.asStateFlow()

    private val _isRunningSpeedTest = MutableStateFlow(false)
    val isRunningSpeedTest: StateFlow<Boolean> = _isRunningSpeedTest.asStateFlow()

    private val _tracerouteHops = MutableStateFlow<List<TracerouteHop>>(emptyList())
    val tracerouteHops: StateFlow<List<TracerouteHop>> = _tracerouteHops.asStateFlow()

    private val _isTracerouting = MutableStateFlow(false)
    val isTracerouting: StateFlow<Boolean> = _isTracerouting.asStateFlow()

    private val _mtuResult = MutableStateFlow<MtuDiscoveryResult?>(null)
    val mtuResult: StateFlow<MtuDiscoveryResult?> = _mtuResult.asStateFlow()

    private val _isTestingMtu = MutableStateFlow(false)
    val isTestingMtu: StateFlow<Boolean> = _isTestingMtu.asStateFlow()

    private val _tlsResult = MutableStateFlow<TlsInspectionResult?>(null)
    val tlsResult: StateFlow<TlsInspectionResult?> = _tlsResult.asStateFlow()

    private val _isInspectingTls = MutableStateFlow(false)
    val isInspectingTls: StateFlow<Boolean> = _isInspectingTls.asStateFlow()

    private val _natReport = MutableStateFlow<NatConnectivityReport?>(null)
    val natReport: StateFlow<NatConnectivityReport?> = _natReport.asStateFlow()

    private val _isAuditingNat = MutableStateFlow(false)
    val isAuditingNat: StateFlow<Boolean> = _isAuditingNat.asStateFlow()

    private val _routerAudit = MutableStateFlow<RouterSecurityAudit?>(null)
    val routerAudit: StateFlow<RouterSecurityAudit?> = _routerAudit.asStateFlow()

    private val _isAuditingRouter = MutableStateFlow(false)
    val isAuditingRouter: StateFlow<Boolean> = _isAuditingRouter.asStateFlow()

    private val _lanBenchmark = MutableStateFlow<LanBenchmarkResult?>(null)
    val lanBenchmark: StateFlow<LanBenchmarkResult?> = _lanBenchmark.asStateFlow()

    private val _rdapResult = MutableStateFlow<RdapLookupResult?>(null)
    val rdapResult: StateFlow<RdapLookupResult?> = _rdapResult.asStateFlow()

    private val _isLookingUpRdap = MutableStateFlow(false)
    val isLookingUpRdap: StateFlow<Boolean> = _isLookingUpRdap.asStateFlow()

    private val _isWatcherRunning = MutableStateFlow(false)
    val isWatcherRunning: StateFlow<Boolean> = _isWatcherRunning.asStateFlow()

    private val _floorPlanBitmap = MutableStateFlow<Bitmap?>(null)
    val floorPlanBitmap: StateFlow<Bitmap?> = _floorPlanBitmap.asStateFlow()

    private val _statusBanner = MutableStateFlow<UiMessage?>(null)
    val statusBanner: StateFlow<UiMessage?> = _statusBanner.asStateFlow()

    private var foregroundPollJob: Job? = null
    private var lanScanJob: Job? = null
    private var portScanJob: Job? = null
    private var pingJob: Job? = null
    private var speedTestJob: Job? = null
    private var tracerouteJob: Job? = null
    private var mtuJob: Job? = null
    private var tlsJob: Job? = null
    private var natAuditJob: Job? = null
    private var routerAuditJob: Job? = null
    private var rdapJob: Job? = null
    private var lanBenchJob: Job? = null
    private var watcherJob: Job? = null

    init {
        startForegroundPolling()
    }

    fun startForegroundPolling() {
        if (foregroundPollJob?.isActive == true) return
        foregroundPollJob = viewModelScope.launch {
            while (isActive) {
                // Only poll here while the UI is in foreground AND the foreground service isn't already polling
                if (repository.isAppInForeground.value && !repository.isMonitorServiceRunning.value) {
                    runCatching { repository.pollTelemetry(persistToDb = false) }
                }
                val intervalSec = settings.value.samplingIntervalSec.coerceIn(1, 30)
                delay(intervalSec * 1000L)
            }
        }
    }

    fun refreshNow() {
        viewModelScope.launch {
            runCatching { repository.pollTelemetry(persistToDb = false) }
        }
    }

    fun triggerWifiScan() {
        viewModelScope.launch {
            val ok = repository.triggerWifiScan()
            _statusBanner.value = UiMessage.Text(
                if (ok) R.string.banner_wifi_scan_triggered else R.string.banner_wifi_scan_throttled
            )
        }
    }

    fun selectSimSlot(slot: Int) {
        repository.setSelectedSimSlot(slot)
        refreshNow()
    }

    fun locateServingTowerNow() {
        viewModelScope.launch {
            _statusBanner.value = UiMessage.Text(R.string.banner_tower_resolving)
            val loc = repository.forceResolveServingTower()
            _statusBanner.value = if (loc != null) {
                UiMessage.TowerLocated(loc.source, loc.latitude, loc.longitude)
            } else {
                UiMessage.Text(R.string.banner_tower_not_found)
            }
        }
    }

    fun importOpenCellIdCsvUri(context: Context, uri: Uri) {
        viewModelScope.launch {
            _statusBanner.value = UiMessage.Text(R.string.banner_csv_importing)
            val count = runCatching {
                withContext(Dispatchers.IO) {
                    context.contentResolver.openInputStream(uri)?.use { stream ->
                        repository.importOpenCellIdCsv(stream)
                    } ?: 0
                }
            }.getOrElse { ex ->
                _statusBanner.value = UiMessage.Text(R.string.banner_csv_import_failed, listOf(ex.message.orEmpty()))
                return@launch
            }
            _statusBanner.value = UiMessage.Plural(R.plurals.banner_csv_imported, count)
        }
    }

    fun importOpenCellIdCsv(stream: InputStream) {
        viewModelScope.launch {
            _statusBanner.value = UiMessage.Text(R.string.banner_csv_importing)
            val count = runCatching { repository.importOpenCellIdCsv(stream) }.getOrDefault(0)
            _statusBanner.value = UiMessage.Plural(R.plurals.banner_csv_imported, count)
        }
    }

    fun startDriveTest(context: Context, name: String? = null) {
        RfMonitorService.start(context, sessionName = name, recordSession = true)
    }

    fun stopDriveTest(context: Context) {
        RfMonitorService.stop(context)
    }

    fun toggleFloatingHud(context: Context, enabled: Boolean) {
        viewModelScope.launch {
            repository.settingsRepository.setFloatingHudEnabled(enabled)
            if (enabled) {
                if (!repository.isMonitorServiceRunning.value) {
                    RfMonitorService.start(context, recordSession = false)
                }
            } else {
                if (!repository.isLoggingActive.value && repository.isMonitorServiceRunning.value) {
                    RfMonitorService.stop(context)
                }
            }
        }
    }

    fun addWalkSpot(label: String) = repository.addWalkTestSpot(label)
    fun clearWalkSpots() = repository.clearWalkTestSpots()

    // Floor Plan Wi-Fi Heatmap (#25)
    fun addHeatmapPoint(xNorm: Float, yNorm: Float, label: String = "") =
        repository.addHeatmapPoint(xNorm, yNorm, label)

    fun undoHeatmapPoint() = repository.undoHeatmapPoint()
    fun clearHeatmapPoints() = repository.clearHeatmapPoints()

    fun loadFloorPlanFromUri(context: Context, uri: Uri) {
        viewModelScope.launch {
            val decoded = withContext(Dispatchers.IO) {
                runCatching {
                    val cr = context.contentResolver
                    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                    cr.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
                    val maxDim = maxOf(bounds.outWidth, bounds.outHeight)
                    if (maxDim <= 0) return@runCatching null
                    var sampleSize = 1
                    while (maxDim / sampleSize > 1600) {
                        sampleSize *= 2
                    }
                    val opts = BitmapFactory.Options().apply { inSampleSize = sampleSize }
                    cr.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, opts) }
                }.getOrNull()
            }
            if (decoded != null) {
                _floorPlanBitmap.value = decoded
            } else {
                _statusBanner.value = UiMessage.Text(R.string.banner_floorplan_load_failed)
            }
        }
    }

    fun clearFloorPlanBitmap() {
        _floorPlanBitmap.value = null
    }

    fun exportAndShareHeatmapPng(context: Context, background: Bitmap? = _floorPlanBitmap.value) {
        viewModelScope.launch {
            runCatching {
                val file = repository.exportHeatmapPng(background)
                val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
                val share = Intent(Intent.ACTION_SEND).apply {
                    type = "image/png"
                    putExtra(Intent.EXTRA_STREAM, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                context.startActivity(Intent.createChooser(share, context.getString(R.string.wifi_heatmap_share_title)))
            }.onFailure {
                _statusBanner.value = UiMessage.Text(R.string.banner_export_failed, listOf(it.message.orEmpty()))
            }
        }
    }

    // Geiger Audio Signal Finder (#26)
    fun toggleGeigerAudio(isCellMode: Boolean, targetWifiBssid: String? = null) {
        if (repository.isGeigerActive.value &&
            repository.geigerCellMode.value == isCellMode &&
            repository.geigerTargetBssid.value == targetWifiBssid
        ) {
            repository.stopGeigerAudio()
        } else {
            repository.startGeigerAudio(isCellMode, targetWifiBssid)
        }
    }

    fun stopGeigerAudio() = repository.stopGeigerAudio()

    // Compass lifecycle for Antenna Alignment (#39)
    fun startCompass() = repository.compassProvider.start()
    fun stopCompass() = repository.compassProvider.stop()

    // LAN Scanner + Intruder Watchlist (#30)
    fun startLanScan() {
        lanScanJob?.cancel()
        val wifi = wifiConnection.value
        val ip = wifi.ipAddress.ifBlank { "192.168.1.1" }
        val gw = wifi.gatewayIp
        val prefix = wifi.cidrPrefix
        lanScanJob = viewModelScope.launch {
            _isLanScanning.value = true
            _lanScanProgress.value = 0f
            val rawHosts = repository.lanScanner.scanSubnet(ip, prefix, gw) { p ->
                _lanScanProgress.value = p
            }
            val (enriched, intruderCount) = repository.reconcileLanScanWithWatchlist(rawHosts)
            _lanHosts.value = enriched
            _isLanScanning.value = false
            _statusBanner.value = if (intruderCount > 0) {
                UiMessage.Plural(R.plurals.banner_lan_intruders_found, intruderCount)
            } else {
                UiMessage.Plural(R.plurals.banner_lan_hosts_found, enriched.size)
            }
        }
    }

    fun setLanHostTrusted(host: LanHost, trusted: Boolean) {
        viewModelScope.launch {
            val key = host.macAddress.takeIf { it.isNotBlank() }?.uppercase(Locale.US) ?: "IP:${host.ipAddress}"
            repository.setLanDeviceTrusted(key, trusted)
            _lanHosts.value = _lanHosts.value.map {
                if (it.ipAddress == host.ipAddress) it.copy(isTrusted = trusted, isNewIntruder = if (trusted) false else it.isNewIntruder)
                else it
            }
        }
    }

    fun setLanHostCustomName(host: LanHost, customName: String) {
        viewModelScope.launch {
            val key = host.macAddress.takeIf { it.isNotBlank() }?.uppercase(Locale.US) ?: "IP:${host.ipAddress}"
            repository.setLanDeviceCustomName(key, customName)
            _lanHosts.value = _lanHosts.value.map {
                if (it.ipAddress == host.ipAddress) it.copy(customName = customName.trim()) else it
            }
        }
    }

    // Continuous Host Uptime Watcher (#31)
    fun addWatchedHost(label: String, host: String, portStr: String) {
        val port = portStr.trim().toIntOrNull()?.coerceIn(0, 65535) ?: 0
        viewModelScope.launch {
            repository.addWatchedHost(label, host, port)
        }
    }

    fun deleteWatchedHost(host: String) {
        viewModelScope.launch { repository.deleteWatchedHost(host) }
    }

    fun checkWatchedHostsNow() {
        viewModelScope.launch { repository.checkAllWatchedHosts() }
    }

    fun toggleContinuousWatcher(intervalSec: Int = 15) {
        if (_isWatcherRunning.value) {
            watcherJob?.cancel()
            watcherJob = null
            _isWatcherRunning.value = false
        } else {
            _isWatcherRunning.value = true
            watcherJob?.cancel()
            watcherJob = viewModelScope.launch {
                while (isActive) {
                    runCatching { repository.checkAllWatchedHosts() }
                    delay(intervalSec.coerceIn(5, 120) * 1000L)
                }
            }
        }
    }

    // Bufferbloat & WAN Speed Test (#32)
    fun startBufferbloatSpeedTest() {
        speedTestJob?.cancel()
        speedTestJob = viewModelScope.launch {
            _isRunningSpeedTest.value = true
            try {
                repository.proDiagnostics.runBufferbloatSpeedTest { progress ->
                    _bufferbloatResult.value = progress
                }
            } finally {
                _isRunningSpeedTest.value = false
            }
        }
    }

    fun stopBufferbloatSpeedTest() {
        speedTestJob?.cancel()
        _isRunningSpeedTest.value = false
    }

    // Visual Hop-by-Hop Traceroute (#33)
    fun startTraceroute(target: String) {
        tracerouteJob?.cancel()
        tracerouteJob = viewModelScope.launch {
            _isTracerouting.value = true
            _tracerouteHops.value = emptyList()
            val list = mutableListOf<TracerouteHop>()
            try {
                repository.proDiagnostics.runTraceroute(target) { hop ->
                    list += hop
                    _tracerouteHops.value = list.toList()
                }
            } finally {
                _isTracerouting.value = false
            }
        }
    }

    fun stopTraceroute() {
        tracerouteJob?.cancel()
        _isTracerouting.value = false
    }

    // Path MTU Discovery (#36)
    fun runPathMtuDiscovery(target: String) {
        mtuJob?.cancel()
        mtuJob = viewModelScope.launch {
            _isTestingMtu.value = true
            _mtuResult.value = null
            try {
                _mtuResult.value = repository.proDiagnostics.discoverPathMtu(target)
            } finally {
                _isTestingMtu.value = false
            }
        }
    }

    // SSL/TLS & HTTP Security Header Inspector (#34)
    fun inspectTlsHost(host: String, portStr: String = "443") {
        val port = portStr.trim().toIntOrNull()?.coerceIn(1, 65535) ?: 443
        tlsJob?.cancel()
        tlsJob = viewModelScope.launch {
            _isInspectingTls.value = true
            try {
                _tlsResult.value = repository.proDiagnostics.inspectTlsAndHttp(host, port)
            } finally {
                _isInspectingTls.value = false
            }
        }
    }

    // CGNAT / Double-NAT / IPv6 / Captive Portal Audit (#35)
    fun runNatAudit(context: Context) {
        natAuditJob?.cancel()
        natAuditJob = viewModelScope.launch {
            _isAuditingNat.value = true
            try {
                _natReport.value = repository.proDiagnostics.runNatConnectivityAudit(context, wifiConnection.value)
            } finally {
                _isAuditingNat.value = false
            }
        }
    }

    // Router Security & UPnP Auditor (#37)
    fun runRouterSecurityAudit() {
        routerAuditJob?.cancel()
        routerAuditJob = viewModelScope.launch {
            _isAuditingRouter.value = true
            try {
                val wifi = wifiConnection.value
                val matchedAp = wifiScanAps.value.firstOrNull {
                    wifi.bssid.isNotBlank() && it.bssid.equals(wifi.bssid, ignoreCase = true)
                }
                _routerAudit.value = repository.proDiagnostics.auditRouterSecurity(
                    gatewayIp = wifi.gatewayIp,
                    wifiSecurityLabel = wifi.securityLabel,
                    hasWps = matchedAp?.hasWps == true
                )
            } finally {
                _isAuditingRouter.value = false
            }
        }
    }

    // Local LAN TCP Throughput Benchmark (Mini-iPerf #38)
    fun startLanBenchClient(host: String, portStr: String, streams: Int) {
        lanBenchJob?.cancel()
        val port = portStr.trim().toIntOrNull()?.coerceIn(1024, 65535) ?: 5201
        lanBenchJob = viewModelScope.launch {
            try {
                repository.proDiagnostics.runLanThroughputClient(host, port, streams) { res ->
                    _lanBenchmark.value = res
                }
            } finally {
                _lanBenchmark.value = _lanBenchmark.value?.copy(isRunning = false)
            }
        }
    }

    fun startLanBenchServer(portStr: String) {
        lanBenchJob?.cancel()
        val port = portStr.trim().toIntOrNull()?.coerceIn(1024, 65535) ?: 5201
        lanBenchJob = viewModelScope.launch {
            try {
                repository.proDiagnostics.runLanThroughputServer(port) { res ->
                    _lanBenchmark.value = res
                }
            } finally {
                _lanBenchmark.value = _lanBenchmark.value?.copy(isRunning = false)
            }
        }
    }

    fun stopLanBenchmark() {
        lanBenchJob?.cancel()
        _lanBenchmark.value = _lanBenchmark.value?.copy(isRunning = false)
    }

    // RDAP / WHOIS Lookup (#44)
    fun lookupRdap(query: String) {
        rdapJob?.cancel()
        rdapJob = viewModelScope.launch {
            _isLookingUpRdap.value = true
            try {
                _rdapResult.value = repository.proDiagnostics.lookupRdap(query)
            } finally {
                _isLookingUpRdap.value = false
            }
        }
    }

    // Full Markdown Diagnostic Report Share (#44)
    fun shareDiagnosticReport(context: Context) {
        viewModelScope.launch {
            runCatching {
                val report = ProDiagnosticsParser.buildDiagnosticReportMarkdown(
                    wifi = wifiConnection.value,
                    cell = servingCell.value,
                    pingStats = pingStats.value,
                    bufferbloat = bufferbloatResult.value,
                    dnsResults = dnsResults.value,
                    natReport = natReport.value,
                    routerAudit = routerAudit.value
                )
                val file = repository.exportDiagnosticReport(report)
                val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
                val share = Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_SUBJECT, "WiCellLog Diagnostic Report")
                    putExtra(Intent.EXTRA_TEXT, report)
                    putExtra(Intent.EXTRA_STREAM, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                context.startActivity(Intent.createChooser(share, context.getString(R.string.report_share_title)))
            }.onFailure {
                _statusBanner.value = UiMessage.Text(R.string.banner_export_failed, listOf(it.message.orEmpty()))
            }
        }
    }

    fun stopLanScan() {
        lanScanJob?.cancel()
        _isLanScanning.value = false
    }

    // TCP Port Scanner
    fun setPortTarget(target: String) {
        _portTarget.value = target
    }

    fun startPortScan(target: String, preset: PortScanPreset? = null, customSpec: String = "") {
        portScanJob?.cancel()
        val cleanTarget = target.trim().ifBlank { wifiConnection.value.gatewayIp.ifBlank { "192.168.1.1" } }
        _portTarget.value = cleanTarget
        val ports = if (customSpec.isNotBlank()) {
            NetworkPortCatalog.parseCustomPorts(customSpec)
        } else {
            (preset ?: PortScanPreset.TOP_COMMON).ports
        }
        if (ports.isEmpty()) {
            _statusBanner.value = UiMessage.Text(R.string.banner_ports_invalid)
            return
        }
        portScanJob = viewModelScope.launch {
            _isPortScanning.value = true
            _portScanProgress.value = 0f
            _portResults.value = emptyList()
            val results = repository.diagnostics.scanPorts(cleanTarget, ports) { p ->
                _portScanProgress.value = p
            }
            _portResults.value = results
            _isPortScanning.value = false
            _statusBanner.value = UiMessage.Plural(
                R.plurals.banner_port_scan_done,
                results.size,
                listOf(cleanTarget, results.size)
            )
        }
    }

    fun stopPortScan() {
        portScanJob?.cancel()
        _isPortScanning.value = false
    }

    // mDNS & SSDP
    fun discoverServices() {
        viewModelScope.launch {
            _isDiscoveringServices.value = true
            val found = repository.lanScanner.discoverLocalServices(4_000L)
            _discoveredServices.value = found
            _isDiscoveringServices.value = false
            _statusBanner.value = UiMessage.Plural(R.plurals.banner_services_found, found.size)
        }
    }

    // Ping & Jitter
    fun startPing(target: String, count: Int = 20) {
        pingJob?.cancel()
        val clean = target.trim().ifBlank { "1.1.1.1" }
        pingJob = viewModelScope.launch {
            _isPinging.value = true
            val samples = mutableListOf<PingSample>()
            for (seq in 1..count) {
                if (!isActive) break
                val s = repository.diagnostics.pingOnce(clean, seq)
                samples += s
                _pingStats.value = NetworkPortCatalog.computePingStats(clean, samples.toList())
                delay(650L)
            }
            _isPinging.value = false
        }
    }

    fun stopPing() {
        pingJob?.cancel()
        _isPinging.value = false
    }

    // DNS Benchmark
    fun runDnsBenchmark(domain: String) {
        viewModelScope.launch {
            _isBenchmarkingDns.value = true
            _dnsResults.value = repository.diagnostics.benchmarkDnsResolvers(domain)
            _isBenchmarkingDns.value = false
        }
    }

    // Local vs WAN lag isolator
    fun runBottleneckCheck() {
        viewModelScope.launch {
            _isCheckingBottleneck.value = true
            _bottleneckResult.value = repository.diagnostics.diagnoseLocalVsWanBottleneck(wifiConnection.value.gatewayIp)
            _isCheckingBottleneck.value = false
        }
    }

    // Wake-on-LAN
    fun sendWol(name: String, mac: String, broadcastIp: String, port: Int = 9) {
        viewModelScope.launch {
            val ok = repository.diagnostics.sendWakeOnLan(mac, broadcastIp, port)
            if (ok) {
                repository.saveWolTarget(name, mac, broadcastIp, port)
                _statusBanner.value = UiMessage.Text(R.string.banner_wol_sent, listOf(mac))
            } else {
                _statusBanner.value = UiMessage.Text(R.string.banner_wol_failed)
            }
        }
    }

    fun deleteWolTarget(mac: String) {
        viewModelScope.launch { repository.deleteWolTarget(mac) }
    }

    // CIDR Calculator
    fun calculateCidr(input: String) {
        _cidrInfo.value = SubnetCidrCalculator.calculate(input)
    }

    // On-Demand Public IP
    fun checkPublicIp() {
        viewModelScope.launch {
            _publicIpInfo.value = repository.diagnostics.fetchPublicIpInfo()
        }
    }

    // Export & Share via FileProvider
    fun exportAndShare(context: Context, format: String, sessionId: Long? = null) {
        viewModelScope.launch {
            runCatching {
                val file = repository.exportLogs(format, sessionId)
                val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
                val mime = when (format.lowercase()) {
                    "json", "geojson" -> "application/json"
                    "kml" -> "application/vnd.google-earth.kml+xml"
                    else -> "text/csv"
                }
                val share = Intent(Intent.ACTION_SEND).apply {
                    type = mime
                    putExtra(Intent.EXTRA_STREAM, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                context.startActivity(
                    Intent.createChooser(share, context.getString(R.string.logs_share_chooser, format.uppercase(Locale.US)))
                )
            }.onFailure {
                _statusBanner.value = UiMessage.Text(R.string.banner_export_failed, listOf(it.message.orEmpty()))
            }
        }
    }

    fun deleteSession(sessionId: Long) {
        viewModelScope.launch { repository.deleteSession(sessionId) }
    }

    // Settings updates
    fun setThemeMode(mode: AppThemeMode) = viewModelScope.launch { repository.settingsRepository.setThemeMode(mode) }
    fun setSamplingInterval(sec: Int) = viewModelScope.launch { repository.settingsRepository.setSamplingIntervalSec(sec) }
    fun setSignalDropThreshold(dbm: Int) = viewModelScope.launch { repository.settingsRepository.setSignalDropThresholdDbm(dbm) }
    fun setRetentionDays(days: Int) = viewModelScope.launch { repository.settingsRepository.setRetentionDays(days) }
    fun setBeaconDbEnabled(enabled: Boolean) = viewModelScope.launch { repository.settingsRepository.setBeaconDbEnabled(enabled) }
    fun setOpenCellIdKey(key: String) = viewModelScope.launch { repository.settingsRepository.setOpenCellIdApiKey(key) }
    fun setFloatingHudEnabled(enabled: Boolean) = viewModelScope.launch { repository.settingsRepository.setFloatingHudEnabled(enabled) }
    fun setFloatingHudClickThrough(enabled: Boolean) = viewModelScope.launch { repository.settingsRepository.setFloatingHudClickThrough(enabled) }
    fun completeOnboarding() = viewModelScope.launch { repository.settingsRepository.setOnboardingCompleted(true) }
    fun clearStatusBanner() { _statusBanner.value = null }

    override fun onCleared() {
        repository.stopGeigerAudio()
        repository.compassProvider.stop()
        lanBenchJob?.cancel()
        watcherJob?.cancel()
        speedTestJob?.cancel()
        tracerouteJob?.cancel()
        mtuJob?.cancel()
        tlsJob?.cancel()
        natAuditJob?.cancel()
        routerAuditJob?.cancel()
        rdapJob?.cancel()
        super.onCleared()
    }

    class Factory(private val repository: WiCellRepository) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T = MainViewModel(repository) as T
    }
}
