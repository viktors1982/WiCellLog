package com.wicelllog.analyzer.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.core.content.FileProvider
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.model.AppThemeMode
import com.wicelllog.analyzer.data.model.BottleneckResult
import com.wicelllog.analyzer.data.model.CidrInfo
import com.wicelllog.analyzer.data.model.DiscoveredService
import com.wicelllog.analyzer.data.model.DnsBenchmarkResult
import com.wicelllog.analyzer.data.model.LanHost
import com.wicelllog.analyzer.data.model.PingSample
import com.wicelllog.analyzer.data.model.PingStats
import com.wicelllog.analyzer.data.model.PortScanPreset
import com.wicelllog.analyzer.data.model.PortScanResult
import com.wicelllog.analyzer.data.model.PublicIpInfo
import com.wicelllog.analyzer.data.prefs.WiCellSettings
import com.wicelllog.analyzer.data.repository.WiCellRepository
import com.wicelllog.analyzer.domain.NetworkPortCatalog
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
    val signalHistory = repository.signalHistory
    val throughputHistory = repository.throughputHistory
    val walkPoints = repository.walkPoints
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

    private val _statusBanner = MutableStateFlow<UiMessage?>(null)
    val statusBanner: StateFlow<UiMessage?> = _statusBanner.asStateFlow()

    private var foregroundPollJob: Job? = null
    private var lanScanJob: Job? = null
    private var portScanJob: Job? = null
    private var pingJob: Job? = null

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

    // LAN Scanner
    fun startLanScan() {
        lanScanJob?.cancel()
        val wifi = wifiConnection.value
        val ip = wifi.ipAddress.ifBlank { "192.168.1.1" }
        val gw = wifi.gatewayIp
        val prefix = wifi.cidrPrefix
        lanScanJob = viewModelScope.launch {
            _isLanScanning.value = true
            _lanScanProgress.value = 0f
            val hosts = repository.lanScanner.scanSubnet(ip, prefix, gw) { p ->
                _lanScanProgress.value = p
            }
            _lanHosts.value = hosts
            _isLanScanning.value = false
            _statusBanner.value = UiMessage.Plural(R.plurals.banner_lan_hosts_found, hosts.size)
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

    class Factory(private val repository: WiCellRepository) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T = MainViewModel(repository) as T
    }
}
