package com.wicelllog.analyzer.data.model

/**
 * Data models for WiCellLog v3.0 Ultra Boost features (#45–#66):
 * - #45: 802.11e QBSS / BSS Load Airtime Utilization & Client Count
 * - #46: Sticky-Client, Band-Steering & CCI/ACI Interference Analyzer
 * - #47: Android Low-Latency Wi-Fi Lock & A/B Jitter Benchmark
 * - #48: 6 GHz PSC & Multi-Band Actionable Router Tuning Advisor
 * - #49: 802.11mc FTM/RTT Hardware Ranging & ITU-R P.1238 Multi-Wall Indoor Propagation
 * - #50: Full Wire-Level Multi-Record DNS Inspector (A/AAAA/MX/TXT/NS/CNAME/SOA/SRV/CAA/PTR)
 * - #51: Encrypted DNS Transport Benchmark (DoH RFC 8484 vs DoT RFC 7858 vs Plain UDP/53)
 * - #52: DNS Hijacking, Transparent Proxy, DNSSEC Validation & Leak Auditor
 * - #53: Domain & Email Auth Security Auditor (SPF / DMARC / CAA / MX / DNSSEC)
 * - #54: STUN RFC 5389 / RFC 5780 Gaming NAT Behavior & Type Classifier
 * - #55: ITU-T G.107 E-Model VoIP MOS & 50-Packet Burst / P95-P99 Stress Tester
 * - #56: HTTP / HTTPS Connection Timing Waterfall & TTFB Breakdown
 * - #57: NTP (RFC 5905) Stratum & Clock Drift Analyzer
 * - #58: BGP / ASN Prefix & RPKI Origin Validation Inspector
 * - #59: IPv6 Dual-Stack CIDR, Modified EUI-64 & TCP BDP / Window Size Calculator
 * - #60: 5G / LTE Tower Congestion & PRB Load Estimator (RSRP–RSRQ–SINR Decoupling)
 * - #61: 5G SA vs NSA Stability, Flap Rate & Handoff Ping-Pong Analyzer
 * - #62: Satellite NTN Indicator & COST-231 Hata Outdoor Propagation Calculator
 * - #63: Dual-SIM Simultaneous Carrier Comparison & Smart Failover Benchmark
 * - #64: Room-Persisted Network Baseline Snapshots & Before/After Delta Comparator
 * - #65: 1-Tap Full-Stack Auto Network Optimizer Audit Wizard
 * - #66: LAN Inventory CSV Export & Opt-In Homelab / Home Assistant JSON Webhook Pusher
 */

data class QbssLoadInfo(
    val stationCount: Int,
    val channelUtilizationRaw: Int, // 0..255
    val channelUtilizationPct: Int, // 0..100
    val availableAdmissionCapacity: Int
)

enum class StickyClientStatus {
    NOT_CONNECTED,
    OPTIMAL,
    BAND_STEERING_AVAILABLE,
    STICKY_CLIENT_DETECTED,
    CONGESTED_AP_ROAM_RECOMMENDED
}

data class InterferenceBreakdown(
    val coChannelCount: Int,
    val adjacentChannelCount: Int,
    val strongestCoChannelDbm: Int?,
    val strongestAdjacentDbm: Int?,
    val qbssUtilizationPct: Int?,
    val qbssStations: Int?
)

data class StickyClientReport(
    val status: StickyClientStatus,
    val currentBssid: String,
    val currentBand: WifiBand,
    val currentChannel: Int,
    val currentRssiDbm: Int,
    val betterCandidateBssid: String? = null,
    val betterCandidateBand: WifiBand? = null,
    val betterCandidateChannel: Int? = null,
    val betterCandidateRssiDbm: Int? = null,
    val gainDb: Int = 0,
    val interference: InterferenceBreakdown = InterferenceBreakdown(0, 0, null, null, null, null)
)

data class LowLatencyBenchResult(
    val lockSupportedLowLatency: Boolean,
    val offAvgMs: Double?,
    val offJitterMs: Double?,
    val onAvgMs: Double?,
    val onJitterMs: Double?,
    val latencyDeltaMs: Double?, // negative = improvement
    val jitterDeltaMs: Double?,  // negative = improvement
    val error: String? = null
)

enum class RecommendationPriority {
    CRITICAL,
    HIGH,
    MEDIUM,
    TIP
}

enum class WifiAdvisorCode {
    BAND_24_WIDE_40MHZ,
    BAND_24_NON_STANDARD_CHANNEL,
    BAND_6_NON_PSC_CHANNEL,
    BAND_5_DFS_ALTERNATIVE,
    MESH_MISSING_FAST_ROAM,
    MISSING_PMF_80211W,
    WPS_ENABLED,
    HIGH_QBSS_AIRTIME_LOAD,
    STICKY_CLIENT_ROAM,
    BAND_STEER_TO_5_OR_6GHZ,
    WEAK_ENCRYPTION,
    HIGH_ADJACENT_INTERFERENCE,
    CHANNEL_CHANGE_RECOMMENDED
}

data class OptimizationRecommendation(
    val code: WifiAdvisorCode,
    val priority: RecommendationPriority,
    val detailArg1: String = "",
    val detailArg2: String = ""
)

data class WifiOptimizationReport(
    val score: Int,
    val grade: SignalGrade,
    val is6GhzPscCompliant: Boolean?,
    val recommendedChannel: Int?,
    val recommendedChannelScore: Int?,
    val recommendations: List<OptimizationRecommendation>
)

enum class IndoorWallMaterial(val attenuationDb24: Double, val attenuationDb5: Double, val attenuationDb6: Double) {
    DRYWALL(3.0, 4.0, 5.0),
    GLASS(2.5, 3.5, 4.5),
    BRICK(6.0, 9.0, 11.0),
    CONCRETE(10.0, 14.0, 17.0),
    REINFORCED_CONCRETE(15.0, 21.0, 25.0),
    METAL_DOOR(12.0, 16.0, 19.0);

    fun lossForFrequencyMhz(freqMhz: Double): Double = when {
        freqMhz >= 5900.0 -> attenuationDb6
        freqMhz >= 4900.0 -> attenuationDb5
        else -> attenuationDb24
    }
}

data class IndoorPropagationResult(
    val totalPathLossDb: Double,
    val freeSpaceAndClutterDb: Double,
    val wallLossDb: Double,
    val floorLossDb: Double,
    val estimatedRxDbm: Double,
    val signalGrade: SignalGrade
)

data class WifiRttRangeResult(
    val bssid: String,
    val ssid: String,
    val distanceMeters: Double,
    val stdDevMeters: Double,
    val rssiDbm: Int,
    val success: Boolean,
    val error: String? = null
)

// --- Pillar B: Advanced DNS Intelligence (#50–#53) ---

enum class DnsRecordType(val qType: Int, val label: String) {
    A(1, "A"),
    NS(2, "NS"),
    CNAME(5, "CNAME"),
    SOA(6, "SOA"),
    PTR(12, "PTR"),
    MX(15, "MX"),
    TXT(16, "TXT"),
    AAAA(28, "AAAA"),
    SRV(33, "SRV"),
    CAA(257, "CAA")
}

data class DnsResourceRecord(
    val name: String,
    val type: String,
    val ttlSeconds: Long,
    val value: String
)

data class DnsInspectResponse(
    val queryDomain: String,
    val recordType: DnsRecordType,
    val resolverIp: String,
    val rcode: Int,
    val rcodeName: String,
    val isAuthoritative: Boolean,
    val isDnssecAuthenticated: Boolean,
    val usedTcpFallback: Boolean,
    val latencyMs: Long,
    val records: List<DnsResourceRecord>,
    val error: String? = null
)

enum class DnsTransportType(val label: String) {
    UDP_53("UDP :53"),
    DOT_853("DoT :853"),
    DOH_443("DoH :443")
}

data class EncryptedDnsResult(
    val providerName: String,
    val transport: DnsTransportType,
    val endpoint: String,
    val dotHostname: String,
    val resolvedIp: String?,
    val latencyMs: Long?,
    val success: Boolean,
    val dnssecAd: Boolean = false
)

enum class DnsHijackStatus {
    CLEAN,
    NXDOMAIN_HIJACKED,
    PORT53_INTERCEPTED,
    DNSSEC_NOT_VALIDATED,
    INCONCLUSIVE
}

data class DnsSecurityAuditResult(
    val domain: String,
    val systemAnswer: String?,
    val udp1111Answer: String?,
    val doh1111Answer: String?,
    val nxdomainHijacked: Boolean,
    val nxdomainProbeIp: String?,
    val port53Intercepted: Boolean,
    val dnssecAdValidated: Boolean,
    val dnssecInvalidBlocked: Boolean,
    val resolverIdentity: String?,
    val status: DnsHijackStatus,
    val score: Int,
    val grade: SignalGrade
)

data class DomainEmailAuditResult(
    val domain: String,
    val mxRecords: List<String> = emptyList(),
    val spfRecord: String? = null,
    val spfStrictness: String = "MISSING", // HARD_FAIL (-all), SOFT_FAIL (~all), PERMISSIVE (+all/?all), MISSING
    val dmarcRecord: String? = null,
    val dmarcPolicy: String = "MISSING", // reject, quarantine, none, MISSING
    val caaRecords: List<String> = emptyList(),
    val dnssecValidated: Boolean = false,
    val score: Int = 0,
    val grade: SignalGrade = SignalGrade.D,
    val error: String? = null
)

// --- Pillar C: Transport, Gaming, Web Waterfall, NTP, BGP & IPv6/BDP (#54–#59) ---

enum class StunNatType {
    OPEN_PUBLIC,
    FULL_CONE,
    RESTRICTED_CONE,
    SYMMETRIC_NAT,
    UDP_BLOCKED
}

data class StunEndpointMapping(
    val server: String,
    val mappedIp: String,
    val mappedPort: Int,
    val rttMs: Long
)

data class StunNatReport(
    val natType: StunNatType,
    val gamingNatLabel: String, // "NAT Type 1 (Open)", "NAT Type 2 (Moderate)", "NAT Type 3 (Strict)"
    val localIpv4: String,
    val localUdpPort: Int,
    val primaryMapping: StunEndpointMapping? = null,
    val secondaryMapping: StunEndpointMapping? = null,
    val error: String? = null
)

enum class VoipCodec(val label: String, val ieBase: Double, val bpl: Double) {
    G711("G.711 (64k)", 0.0, 25.1),
    OPUS("Opus (WebRTC)", 5.0, 20.0),
    G729("G.729 (8k)", 11.0, 19.0)
}

data class BurstMosResult(
    val target: String,
    val codec: VoipCodec,
    val sent: Int,
    val received: Int,
    val lossPercent: Double,
    val maxBurstLossRun: Int,
    val minMs: Double?,
    val p50Ms: Double?,
    val p95Ms: Double?,
    val p99Ms: Double?,
    val maxMs: Double?,
    val jitterMs: Double?,
    val rFactor: Double,
    val mosScore: Double, // 1.0..4.5
    val grade: SignalGrade,
    val samplesMs: List<Double?> = emptyList(),
    val isRunning: Boolean = false
)

data class HttpWaterfallResult(
    val url: String,
    val resolvedIp: String = "",
    val statusCode: Int? = null,
    val tlsProtocol: String = "",
    val dnsMs: Double = 0.0,
    val tcpMs: Double = 0.0,
    val tlsMs: Double = 0.0,
    val ttfbMs: Double = 0.0,
    val transferMs: Double = 0.0,
    val totalMs: Double = 0.0,
    val bytesReceived: Long = 0L,
    val cacheHeader: String = "",
    val supportsHttp3AltSvc: Boolean = false,
    val serverHeader: String = "",
    val error: String? = null
)

data class NtpClockResult(
    val server: String,
    val stratum: Int = 0,
    val referenceId: String = "",
    val offsetMs: Double = 0.0,
    val roundTripDelayMs: Double = 0.0,
    val rootDispersionMs: Double = 0.0,
    val leapIndicator: Int = 0,
    val isDriftWarning: Boolean = false,
    val error: String? = null
)

enum class RpkiStatus {
    VALID,
    INVALID,
    UNKNOWN
}

data class BgpAsnInfo(
    val queryIp: String,
    val asn: String = "",
    val prefix: String = "",
    val holder: String = "",
    val rpkiStatus: RpkiStatus = RpkiStatus.UNKNOWN,
    val error: String? = null
)

data class Ipv6CidrInfo(
    val input: String,
    val compressedAddress: String,
    val expandedAddress: String,
    val prefixLength: Int,
    val networkPrefix: String,
    val firstAddress: String,
    val lastAddress: String,
    val addressScope: String,
    val slash64SubnetsDisplay: String
)

data class TcpBdpResult(
    val bandwidthMbps: Double,
    val rttMs: Double,
    val bdpBytes: Long,
    val bdpKilobytes: Double,
    val recommendedWindowKb: Int,
    val windowScaleShift: Int,
    val maxThroughputAt64KbMbps: Double
)

// --- Pillar D: 5G / LTE Deep Optimization & NTN (#60–#63) ---

enum class CellCongestionCategory {
    CLEAR_UNLOADED,
    MODERATE_LOAD,
    CONGESTED_TOWER,
    INTERFERENCE_LIMITED,
    COVERAGE_LIMITED,
    UNKNOWN
}

data class CellCongestionEstimate(
    val loadPercent: Int, // 0..100
    val category: CellCongestionCategory,
    val rsrpDbm: Int?,
    val rsrqDb: Int?,
    val sinrDb: Int?,
    val grade: SignalGrade
)

data class CellStabilityReport(
    val totalSamples: Int,
    val handoffCount: Int,
    val pingPongCount: Int,
    val genSwitchCount: Int,
    val flapsPerHour: Double,
    val pct5gSa: Int,
    val pct5gNsa: Int,
    val pct4gLte: Int,
    val pctLegacy: Int,
    val stabilityScore: Int,
    val grade: SignalGrade
)

enum class OutdoorClutterType(val label: String) {
    URBAN("Urban"),
    SUBURBAN("Suburban"),
    RURAL("Rural / Open")
}

data class Cost231HataResult(
    val pathLossDb: Double,
    val estimatedRxDbm: Double,
    val clutter: OutdoorClutterType,
    val signalGrade: SignalGrade
)

enum class NtnReasonCode {
    NO_CELL_LINK,
    ANDROID_NTN_SERVICE_STATE,
    NTN_BAND_SIGNATURE,
    SATELLITE_OPERATOR,
    TERRESTRIAL
}

data class NtnStatusReport(
    val isSatelliteActive: Boolean,
    val reason: String,
    val isAndroid15ApiDetected: Boolean,
    val reasonCode: NtnReasonCode = NtnReasonCode.TERRESTRIAL,
    val detailArg: String = ""
)

data class SimSlotTelemetry(
    val slotIndex: Int,
    val servingCell: CellTowerSnapshot?,
    val estimatedPeakMbps: Double,
    val congestion: CellCongestionEstimate
)

data class DualSimComparisonResult(
    val slots: List<SimSlotTelemetry>,
    val recommendedSlotIndex: Int?,
    val advantagePoints: Int
)

// --- Pillar E: Baseline Diff, Full-Stack Optimizer & Webhook (#64–#66) ---

data class SnapshotDiffResult(
    val beforeLabel: String,
    val afterLabel: String,
    val wifiRssiDeltaDb: Int?,
    val wifiLinkDeltaMbps: Int?,
    val cellRsrpDeltaDb: Int?,
    val cellSinrDeltaDb: Int?,
    val pingDeltaMs: Double?,
    val jitterDeltaMs: Double?,
    val downloadDeltaMbps: Double?,
    val uploadDeltaMbps: Double?,
    val scoreDelta: Int
)

enum class FullStackActionCode {
    WIFI_CHANGE_CHANNEL,
    WIFI_SWITCH_TO_5_OR_6GHZ,
    WIFI_ROAM_STICKY_CLIENT,
    WIFI_DISABLE_WPS_OR_WEAK_SEC,
    WIFI_ENABLE_LOW_LATENCY,
    LAN_HIGH_LOCAL_LAG,
    WAN_BUFFERBLOAT_SQM,
    DNS_ENABLE_ENCRYPTED_PRIVATE_DNS,
    DNS_HIJACK_OR_DNSSEC_WARN,
    NAT_STRICT_OR_CGNAT_WARN,
    CELL_TOWER_CONGESTION,
    CELL_WEAK_SIGNAL_ANTENNA,
    ALL_SYSTEMS_OPTIMAL
}

data class AuditActionItem(
    val code: FullStackActionCode,
    val priority: RecommendationPriority,
    val metricBadge: String = ""
)

data class FullStackAuditReport(
    val overallScore: Int,
    val grade: SignalGrade,
    val wifiScore: Int,
    val latencyScore: Int,
    val dnsScore: Int,
    val cellScore: Int,
    val actions: List<AuditActionItem>,
    val completedAtMs: Long = System.currentTimeMillis()
)

data class WebhookPushResult(
    val url: String,
    val success: Boolean,
    val httpCode: Int? = null,
    val error: String? = null
)
