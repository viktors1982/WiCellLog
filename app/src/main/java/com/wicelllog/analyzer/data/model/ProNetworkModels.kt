package com.wicelllog.analyzer.data.model

/**
 * Data models for WiCellLog v2.0 Pro features (#25–#44):
 * Floor Plan Heatmap, Wi-Fi Time-Series, Wi-Fi QR, Bufferbloat/Speedtest,
 * Traceroute, TLS/HTTP Inspector, CGNAT/IPv6/Captive Portal Audit,
 * Path MTU Discovery, Router Vulnerability Audit, LAN Mini-iPerf,
 * 3GPP CA & Activity Readiness, Antenna Alignment, and RDAP/WHOIS.
 */

data class HeatmapPoint(
    val id: Long,
    val xNorm: Float, // 0f..1f across floor plan width
    val yNorm: Float, // 0f..1f across floor plan height
    val rssiDbm: Int,
    val ssid: String,
    val bssid: String,
    val channel: Int,
    val linkSpeedMbps: Int,
    val label: String = "",
    val timestampMs: Long = System.currentTimeMillis()
)

data class WifiApTimeSeries(
    val bssid: String,
    val ssid: String,
    val band: WifiBand,
    val channel: Int,
    val samples: List<Pair<Long, Int>> // (timestampMs, rssiDbm)
) {
    val latestDbm: Int get() = samples.lastOrNull()?.second ?: -100
    val minDbm: Int get() = samples.minOfOrNull { it.second } ?: -100
    val maxDbm: Int get() = samples.maxOfOrNull { it.second } ?: -100
    val avgDbm: Int get() = if (samples.isEmpty()) -100 else samples.map { it.second }.average().toInt()
}

enum class WifiQrSecurity(val qrToken: String) {
    WPA_WPA2("WPA"),
    WPA3_SAE("SAE"),
    WEP("WEP"),
    OPEN("nopass")
}

enum class BufferbloatGrade(val label: String) {
    A_PLUS("A+"),
    A("A"),
    B("B"),
    C("C"),
    D("D"),
    F("F")
}

enum class SpeedTestPhase {
    IDLE,
    BASELINE_PING,
    DOWNLOAD_LOADED,
    UPLOAD_LOADED,
    COMPLETED,
    FAILED
}

data class BufferbloatResult(
    val idleMedianMs: Double? = null,
    val idleP95Ms: Double? = null,
    val downloadMbps: Double = 0.0,
    val downloadLoadedMs: Double? = null,
    val downloadBloatDeltaMs: Double? = null,
    val uploadMbps: Double = 0.0,
    val uploadLoadedMs: Double? = null,
    val uploadBloatDeltaMs: Double? = null,
    val grade: BufferbloatGrade = BufferbloatGrade.A,
    val phase: SpeedTestPhase = SpeedTestPhase.IDLE,
    val progress: Float = 0f,
    val error: String? = null
)

data class TracerouteHop(
    val ttl: Int,
    val ip: String?,
    val hostname: String? = null,
    val rttMs: Double? = null,
    val reachedTarget: Boolean = false,
    val isPrivate: Boolean = false,
    val isCgnat: Boolean = false
)

data class TlsInspectionResult(
    val host: String,
    val port: Int,
    val tlsProtocol: String = "",
    val cipherSuite: String = "",
    val subjectCn: String = "",
    val issuerCn: String = "",
    val sanDomains: List<String> = emptyList(),
    val sha256Fingerprint: String = "",
    val validFromMs: Long = 0L,
    val validUntilMs: Long = 0L,
    val daysUntilExpiry: Long = 0L,
    val isExpired: Boolean = false,
    val isExpiringSoon: Boolean = false,
    val httpStatusCode: Int? = null,
    val serverHeader: String = "",
    val hasHsts: Boolean = false,
    val hasCsp: Boolean = false,
    val hasXFrameOptions: Boolean = false,
    val securityScore: Int = 0,
    val grade: SignalGrade = SignalGrade.D,
    val error: String? = null
)

enum class NatVerdict {
    DIRECT_PUBLIC,
    SINGLE_NAT_CLEAN,
    CGNAT_DETECTED,
    DOUBLE_NAT_DETECTED,
    CAPTIVE_PORTAL,
    OFFLINE
}

data class NatConnectivityReport(
    val isValidated: Boolean = false,
    val isCaptivePortal: Boolean = false,
    val isMetered: Boolean = false,
    val isVpnActive: Boolean = false,
    val localIpv4: String = "",
    val localIpv6: String = "",
    val hasIpv6Reachability: Boolean = false,
    val isPrivateDnsActive: Boolean = false,
    val privateDnsServer: String = "",
    val publicIpv4: String = "",
    val cgnatDetected: Boolean = false,
    val doubleNatDetected: Boolean = false,
    val privateHopCount: Int = 0,
    val verdict: NatVerdict = NatVerdict.SINGLE_NAT_CLEAN
)

data class MtuProbeStep(
    val payloadBytes: Int,
    val mtuBytes: Int,
    val success: Boolean
)

data class MtuDiscoveryResult(
    val target: String,
    val optimalMtu: Int? = null,
    val steps: List<MtuProbeStep> = emptyList(),
    val error: String? = null
)

enum class RouterFindingCode {
    TELNET_OPEN,
    FTP_OPEN,
    HTTP_ADMIN_OPEN,
    SMB_OPEN,
    UPNP_EXPOSED,
    SNMP_OPEN,
    TR069_OPEN,
    WINBOX_OPEN,
    WEAK_WIFI_SECURITY,
    WPS_ENABLED
}

data class RouterAuditFinding(
    val code: RouterFindingCode,
    val severity: String, // HIGH, MEDIUM, LOW
    val port: Int? = null
)

data class RouterSecurityAudit(
    val gatewayIp: String,
    val score: Int,
    val grade: SignalGrade,
    val openRiskyPorts: List<Int>,
    val wifiSecurity: String,
    val hasWps: Boolean,
    val findings: List<RouterAuditFinding>
)

data class LanBenchmarkResult(
    val isServer: Boolean,
    val peerAddress: String,
    val port: Int,
    val streams: Int,
    val throughputMbps: Double,
    val peakMbps: Double,
    val totalBytes: Long,
    val elapsedSec: Double,
    val samplesMbps: List<Double> = emptyList(),
    val isRunning: Boolean = false,
    val error: String? = null
)

enum class ActivityKind {
    STREAMING_4K,
    ONLINE_GAMING,
    VIDEO_CALL,
    VOIP_CALL
}

data class ActivityReadiness(
    val kind: ActivityKind,
    val score: Int,
    val grade: SignalGrade
)

data class CarrierAggregationEstimate(
    val generation: CellGeneration,
    val primaryBand: String,
    val bandwidthMhz: Int,
    val mimoLayers: Int,
    val modulation: String,
    val estimatedPeakMbps: Double,
    val secondaryBands: List<String>
)

data class RdapLookupResult(
    val query: String,
    val queryType: String, // "DOMAIN" or "IP"
    val handle: String = "",
    val nameOrOrg: String = "",
    val country: String = "",
    val registrarOrNetwork: String = "",
    val cidrBlock: String = "",
    val statusList: List<String> = emptyList(),
    val createdDate: String = "",
    val expiresDate: String = "",
    val nameservers: List<String> = emptyList(),
    val error: String? = null
)

data class GeigerToneParams(
    val frequencyHz: Double,
    val intervalMs: Long,
    val pulseDurationMs: Int,
    val normalizedStrength: Float
)

data class RfPathLossResult(
    val fsplDb: Double,
    val fresnelRadiusMeters: Double,
    val rxPowerDbm: Double
)
