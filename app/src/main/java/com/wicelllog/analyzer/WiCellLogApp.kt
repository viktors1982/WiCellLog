package com.wicelllog.analyzer

import android.app.Application
import com.wicelllog.analyzer.data.local.WiCellDatabase
import com.wicelllog.analyzer.data.prefs.SettingsRepository
import com.wicelllog.analyzer.data.repository.WiCellRepository
import com.wicelllog.analyzer.monitor.RetentionWorker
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
import org.osmdroid.config.Configuration
import java.io.File

class AppContainer(app: Application) {
    val database: WiCellDatabase = WiCellDatabase.getInstance(app)
    val settingsRepository: SettingsRepository = SettingsRepository(app)
    val wifiEngine: WifiAnalyzerEngine = WifiAnalyzerEngine(app)
    val cellularEngine: CellularAnalyzerEngine = CellularAnalyzerEngine(app)
    val locationProvider: DeviceLocationProvider = DeviceLocationProvider(app)
    val compassProvider: DeviceCompassProvider = DeviceCompassProvider(app)
    val towerLookupService: CellTowerLookupService = CellTowerLookupService(database.wiCellDao())
    val lanScanner: LanScannerEngine = LanScannerEngine(app)
    val diagnostics: NetworkDiagnosticsEngine = NetworkDiagnosticsEngine()
    val proDiagnostics: ProNetworkDiagnosticsEngine = ProNetworkDiagnosticsEngine(diagnostics)
    val ultraDiagnostics: UltraNetworkDiagnosticsEngine = UltraNetworkDiagnosticsEngine(diagnostics)
    val apexDiagnostics: ApexSecurityDiagnosticsEngine = ApexSecurityDiagnosticsEngine(diagnostics, ultraDiagnostics)
    val bleScanner: BleSecurityScannerEngine = BleSecurityScannerEngine(app)
    val geigerAudio: RfGeigerAudioEngine = RfGeigerAudioEngine()

    val repository: WiCellRepository = WiCellRepository(
        context = app,
        dao = database.wiCellDao(),
        settingsRepository = settingsRepository,
        wifiEngine = wifiEngine,
        cellularEngine = cellularEngine,
        locationProvider = locationProvider,
        compassProvider = compassProvider,
        towerLookupService = towerLookupService,
        lanScanner = lanScanner,
        diagnostics = diagnostics,
        proDiagnostics = proDiagnostics,
        ultraDiagnostics = ultraDiagnostics,
        apexDiagnostics = apexDiagnostics,
        bleScanner = bleScanner,
        geigerAudio = geigerAudio
    )
}

class WiCellLogApp : Application() {

    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()

        // Configure osmdroid strictly inside app cacheDir so it never needs external storage permission
        val osmConfig = Configuration.getInstance()
        osmConfig.userAgentValue = "$packageName/${BuildConfig.VERSION_NAME}"
        val osmBase = File(cacheDir, "osmdroid").apply { mkdirs() }
        osmConfig.osmdroidBasePath = osmBase
        osmConfig.osmdroidTileCache = File(osmBase, "tiles").apply { mkdirs() }

        container = AppContainer(this)
        RetentionWorker.schedule(this)
    }
}
