package com.wicelllog.analyzer.data.model

enum class AppThemeMode(val key: String) {
    SYSTEM("system"),
    DARK("dark"),
    OLED_BLACK("oled_black"),
    LIGHT("light");

    companion object {
        fun fromKey(key: String?): AppThemeMode =
            entries.firstOrNull { it.key == key } ?: OLED_BLACK
    }
}

enum class WifiBand(val label: String, val freqRangeMhz: IntRange) {
    BAND_2_4_GHZ("2.4 GHz", 2400..2500),
    BAND_5_GHZ("5 GHz", 5000..5900),
    BAND_6_GHZ("6 GHz", 5925..7125),
    UNKNOWN("Unknown", 0..0)
}

enum class WifiStandard(val label: String) {
    LEGACY("802.11a/b/g"),
    WIFI_4("Wi-Fi 4 (n)"),
    WIFI_5("Wi-Fi 5 (ac)"),
    WIFI_6("Wi-Fi 6 (ax)"),
    WIFI_6E("Wi-Fi 6E (6 GHz)"),
    WIFI_7("Wi-Fi 7 (be)"),
    UNKNOWN("Wi-Fi")
}

enum class WifiSecurityLevel(val label: String, val riskScore: Int) {
    WPA3_ENTERPRISE("WPA3-Enterprise", 0),
    WPA3_SAE("WPA3-SAE", 5),
    OWE("OWE (Enhanced Open)", 15),
    WPA2_WPA3("WPA2/WPA3", 15),
    WPA2_ENTERPRISE("WPA2-Enterprise", 15),
    WPA2_PSK("WPA2-PSK", 25),
    WPA_PSK("WPA (Legacy)", 70),
    WEP("WEP (Broken)", 95),
    OPEN("Open (Unencrypted)", 90),
    UNKNOWN("Unknown", 50)
}

enum class CellGeneration(val shortLabel: String) {
    NR_5G_SA("5G SA"),
    NR_5G_NSA("5G NSA"),
    LTE_4G("4G LTE"),
    WCDMA_3G("3G"),
    GSM_2G("2G"),
    UNKNOWN("N/A")
}

enum class CellLookupSource(val label: String) {
    LOCAL_CACHE("Cached"),
    OPENCELLID_CSV("OpenCelliD CSV"),
    BEACONDB("BeaconDB"),
    OPENCELLID_API("OpenCelliD API"),
    RF_ESTIMATED("RF Triangulated"),
    UNKNOWN("Unresolved")
}

enum class SignalGrade(val label: String) {
    A_PLUS("A+"),
    A("A"),
    B("B"),
    C("C"),
    D("D")
}

data class WifiConnectionInfo(
    val isConnected: Boolean = false,
    val ssid: String = "",
    val bssid: String = "",
    val rssiDbm: Int = -127,
    val linkSpeedMbps: Int = 0,
    val txLinkSpeedMbps: Int = 0,
    val rxLinkSpeedMbps: Int = 0,
    val frequencyMhz: Int = 0,
    val channel: Int = 0,
    val channelWidthMhz: Int = 20,
    val band: WifiBand = WifiBand.UNKNOWN,
    val standard: WifiStandard = WifiStandard.UNKNOWN,
    val ipAddress: String = "",
    val ipv6Address: String = "",
    val gatewayIp: String = "",
    val subnetMask: String = "",
    val cidrPrefix: Int = 24,
    val dnsServers: List<String> = emptyList(),
    val vendor: String = "",
    val securityLabel: String = "",
    val qualityScore: Int = 0,
    val grade: SignalGrade = SignalGrade.D
)

data class WifiScanAp(
    val ssid: String,
    val bssid: String,
    val rssiDbm: Int,
    val frequencyMhz: Int,
    val centerFreq0Mhz: Int,
    val channel: Int,
    val centerChannel: Int,
    val channelWidthMhz: Int,
    val band: WifiBand,
    val standard: WifiStandard,
    val security: WifiSecurityLevel,
    val capabilities: String,
    val hasWps: Boolean,
    val isHidden: Boolean,
    val vendor: String,
    val isConnected: Boolean = false,
    val timestampMs: Long = System.currentTimeMillis(),
    val supports80211k: Boolean = false,
    val supports80211v: Boolean = false,
    val supports80211r: Boolean = false,
    val supportsPmf: Boolean = false,
    val isDfsChannel: Boolean = false,
    val isWifi7Mlo: Boolean = false,
    val mloLinkCount: Int = 0,
    val qbssStationCount: Int? = null,
    val qbssChannelUtilizationPct: Int? = null,
    val qbssAdmissionCapacity: Int? = null,
    val is80211mcRttResponder: Boolean = false,
    // v4.0 Feature #67: Extended 802.11ax/be Beacon Intelligence
    val bssColor: Int? = null,
    val bssColorDisabled: Boolean = false,
    val supportsTwtResponder: Boolean = false,
    val supportsEht320Mhz: Boolean = false,
    val supports4096Qam: Boolean = false,
    val countryCode: String = "",
    val pmfRequired: Boolean = false,
    val hasLegacyTkipCipher: Boolean = false,
    val vendorIeCount: Int = 0,
    val vendorOuiTags: List<String> = emptyList()
)

data class ChannelScore(
    val band: WifiBand,
    val channel: Int,
    val frequencyMhz: Int,
    val score: Int,
    val overlappingApCount: Int,
    val strongestInterfererDbm: Int?,
    val recommended: Boolean
)

enum class RogueApFindingType {
    MIXED_ENCRYPTION,
    MULTIPLE_VENDORS,
    DEPRECATED_WEP,
    GENERIC
}

data class RogueApFinding(
    val ssid: String,
    val reason: String,
    val severity: String, // HIGH, MEDIUM, LOW
    val affectedBssids: List<String>,
    val type: RogueApFindingType = RogueApFindingType.GENERIC,
    val vendors: List<String> = emptyList()
)

data class MeshGroup(
    val ssid: String,
    val apCount: Int,
    val bands: Set<WifiBand>,
    val strongestRssiDbm: Int,
    val bssids: List<String>
)

data class SecurityAuditSummary(
    val totalAps: Int,
    val wpa3Count: Int,
    val wpa2Count: Int,
    val weakOrOpenCount: Int,
    val wpsEnabledCount: Int,
    val hiddenSsidCount: Int,
    val rogueFindings: List<RogueApFinding>,
    val meshGroups: List<MeshGroup>
)

data class WifiWalkPoint(
    val id: Long,
    val label: String,
    val ssid: String,
    val bssid: String,
    val rssiDbm: Int,
    val band: WifiBand,
    val channel: Int,
    val linkSpeedMbps: Int,
    val timestampMs: Long
)

data class CellBandInfo(
    val bandName: String,
    val downlinkMhz: Double?,
    val frequencyLabel: String
)

data class CellTowerSnapshot(
    val slotIndex: Int = 0,
    val operatorName: String = "",
    val mcc: Int = 0,
    val mnc: Int = 0,
    val generation: CellGeneration = CellGeneration.UNKNOWN,
    val ci: Long = 0L,
    val enbId: Long? = null,
    val sectorId: Int? = null,
    val tacOrLac: Int = 0,
    val pciOrPsc: Int = -1,
    val earfcnOrArfcn: Int = -1,
    val bandInfo: CellBandInfo = CellBandInfo("Unknown", null, "—"),
    val rsrpDbm: Int? = null,
    val rsrqDb: Int? = null,
    val sinrDb: Int? = null,
    val rssiDbm: Int? = null,
    val cqi: Int? = null,
    val timingAdvance: Int? = null,
    val estimatedTaDistanceMeters: Double? = null,
    val bandwidthKhz: Int? = null,
    val isRegistered: Boolean = false,
    val qualityScore: Int = 0,
    val grade: SignalGrade = SignalGrade.D,
    val isNonTerrestrialNetwork: Boolean = false,
    val timestampMs: Long = System.currentTimeMillis()
) {
    val towerKey: String
        get() = "${generation.shortLabel}:$mcc:$mnc:$tacOrLac:$ci"

    val primarySignalDbm: Int
        get() = rsrpDbm ?: rssiDbm ?: -140
}

data class NeighborCellSnapshot(
    val generation: CellGeneration,
    val pciOrPsc: Int,
    val earfcnOrArfcn: Int,
    val bandName: String,
    val rsrpOrRssiDbm: Int,
    val rsrqDb: Int?,
    val ci: Long?,
    val tacOrLac: Int?,
    val deltaFromServingDbm: Int?
)

data class CellTowerLocation(
    val towerKey: String,
    val radio: String,
    val mcc: Int,
    val mnc: Int,
    val lacOrTac: Int,
    val cellId: Long,
    val latitude: Double,
    val longitude: Double,
    val rangeMeters: Int,
    val source: CellLookupSource,
    val sampleCount: Int = 1,
    val updatedAtMs: Long = System.currentTimeMillis()
)

data class TowerBearing(
    val distanceMeters: Double,
    val bearingDegrees: Double,
    val cardinalDirection: String
)

data class DeviceGeoPoint(
    val latitude: Double,
    val longitude: Double,
    val accuracyMeters: Float = 0f,
    val speedMps: Float = 0f,
    val provider: String = "",
    val timestampMs: Long = System.currentTimeMillis()
)

data class LanHost(
    val ipAddress: String,
    val hostname: String = "",
    val macAddress: String = "",
    val vendor: String = "",
    val deviceType: String = "Host",
    val isGateway: Boolean = false,
    val isLocalDevice: Boolean = false,
    val rttMs: Long = 0L,
    val openPorts: List<Int> = emptyList(),
    val discoveryMethod: String = "ICMP/TCP",
    val lastSeenMs: Long = System.currentTimeMillis(),
    val isNewIntruder: Boolean = false,
    val isTrusted: Boolean = false,
    val customName: String = ""
)

enum class PortScanPreset(val label: String, val ports: List<Int>) {
    TOP_COMMON(
        "Top 25 Common",
        listOf(
            21, 22, 23, 25, 53, 67, 80, 110, 123, 139, 143, 161, 443, 445,
            515, 548, 554, 631, 993, 1883, 3306, 3389, 5353, 8080, 8443
        )
    ),
    WEB_ADMIN(
        "Web & Admin",
        listOf(22, 23, 80, 443, 8000, 8080, 8081, 8443, 8888, 9000, 9090, 9443)
    ),
    SMART_HOME_IOT(
        "Smart Home & IoT",
        listOf(80, 443, 554, 1883, 5000, 5353, 5683, 8008, 8009, 8123, 8266, 8883, 9100, 49152)
    ),
    WELL_KNOWN_256(
        "Ports 1–1024",
        (1..1024).toList()
    )
}

data class PortScanResult(
    val port: Int,
    val isOpen: Boolean,
    val serviceName: String,
    val latencyMs: Long,
    val banner: String = ""
)

data class DiscoveredService(
    val name: String,
    val protocol: String, // mDNS or SSDP/UPnP
    val serviceType: String,
    val host: String,
    val port: Int,
    val details: String = ""
)

data class PingSample(
    val sequence: Int,
    val success: Boolean,
    val rttMs: Double?,
    val timestampMs: Long = System.currentTimeMillis()
)

data class PingStats(
    val target: String,
    val sent: Int,
    val received: Int,
    val lossPercent: Double,
    val minMs: Double?,
    val avgMs: Double?,
    val maxMs: Double?,
    val jitterMs: Double?,
    val grade: SignalGrade,
    val samples: List<PingSample>
)

data class DnsBenchmarkResult(
    val resolverName: String,
    val resolverIp: String,
    val domain: String,
    val resolvedIp: String?,
    val latencyMs: Long?,
    val success: Boolean
)

enum class BottleneckStatus {
    NO_WIFI_GATEWAY,
    GATEWAY_UNREACHABLE,
    WAN_DOWN,
    HIGH_LOCAL_WIFI_LATENCY,
    SLOW_WAN_BACKHAUL,
    HEALTHY
}

data class BottleneckResult(
    val gatewayIp: String,
    val gatewayAvgMs: Double?,
    val wanTarget: String,
    val wanAvgMs: Double?,
    val verdict: String,
    val isLocalBottleneck: Boolean,
    val status: BottleneckStatus = BottleneckStatus.HEALTHY
)

data class CidrInfo(
    val input: String,
    val ipAddress: String,
    val prefixLength: Int,
    val subnetMask: String,
    val wildcardMask: String,
    val networkAddress: String,
    val broadcastAddress: String,
    val firstUsableHost: String,
    val lastUsableHost: String,
    val totalAddresses: Long,
    val usableHosts: Long
)

data class ThroughputPoint(
    val rxKbps: Double,
    val txKbps: Double,
    val timestampMs: Long = System.currentTimeMillis()
)

data class SignalPoint(
    val wifiDbm: Int?,
    val cellDbm: Int?,
    val timestampMs: Long = System.currentTimeMillis()
)

data class PublicIpInfo(
    val ip: String,
    val ispOrOrg: String = "",
    val country: String = "",
    val city: String = "",
    val error: String? = null
)
