package com.wicelllog.analyzer.data.model

/**
 * Data models for WiCellLog v4.0 "Apex Security, Deep Analysis & Optimization Suite" (#67–#94).
 */

// ======================== #67 & #68: Extended 802.11ax/be Beacon IE & BSS Color Optimizer ========================

enum class PmfComplianceState {
    REQUIRED,
    CAPABLE_ONLY,
    NONE
}

data class BssColorCollisionItem(
    val band: WifiBand,
    val channel: Int,
    val bssColor: Int,
    val collidingBssids: List<String>,
    val collidingSsids: List<String>,
    val recommendedColor: Int
)

data class BssColorReport(
    val totalWifi6PlusAps: Int,
    val apsWithDecodedColor: Int,
    val collisions: List<BssColorCollisionItem>,
    val recommendedColorForConnected: Int?,
    val connectedBssColor: Int?,
    val spatialReuseScore: Int,
    val grade: SignalGrade
)

// ======================== #69: Enterprise Wi-Fi Security Hardening Matrix (75-pt) ========================

enum class WifiAuditCheckCode {
    ENCRYPTION_WPA3_STRICT,
    PMF_REQUIRED_80211W,
    WPS_DISABLED,
    LEGACY_CIPHER_PURGE,
    NO_EVIL_TWIN_CLONES,
    COUNTRY_CODE_CONSISTENT,
    VENDOR_IE_MINIMIZED,
    OWE_OPEN_PROTECTION,
    BEACON_FAST_ROAM_HARDENED
}

enum class CheckOutcome {
    PASS,
    PARTIAL,
    FAIL,
    CRITICAL
}

data class WifiSecurityCheckItem(
    val code: WifiAuditCheckCode,
    val outcome: CheckOutcome,
    val earnedPoints: Int,
    val maxPoints: Int,
    val evidence: String = ""
)

data class WifiEnterpriseSecurityAudit(
    val ssid: String,
    val bssid: String,
    val scorePercent: Int,
    val earnedPoints: Int,
    val maxPoints: Int,
    val grade: SignalGrade,
    val wpa3DowngradeRisk: Boolean,
    val deauthVulnerable: Boolean,
    val checks: List<WifiSecurityCheckItem>
)

// ======================== #70: Public Wi-Fi Zero-Trust MITM / Captive Portal / SSL-Strip Detector ========================

enum class MitmVerdict {
    SAFE,
    CAUTION,
    HOSTILE_MITM_SUSPECTED,
    OFFLINE
}

data class PublicWifiMitmReport(
    val verdict: MitmVerdict,
    val score: Int,
    val grade: SignalGrade,
    val captivePortalDetected: Boolean,
    val captivePortalUrl: String = "",
    val sslStrippingDetected: Boolean,
    val hstsVerified: Boolean,
    val tlsMitmProxySuspected: Boolean,
    val observedLeafIssuer: String = "",
    val systemHttpProxy: String = "",
    val vpnProtectionActive: Boolean,
    val privateDnsActive: Boolean,
    val wifiEncryptionLabel: String = "",
    val notes: List<String> = emptyList(),
    val error: String? = null
)

// ======================== #71: Wi-Fi MCS / SNR / Spatial Streams / EIRP Link-Budget Calculator ========================

data class WifiMcsLinkBudgetResult(
    val eirpDbm: Double,
    val fsplDb: Double,
    val thermalNoiseFloorDbm: Double,
    val expectedRxDbm: Double,
    val snrDb: Double,
    val maxMcsIndex: Int,
    val modulationLabel: String,
    val phyRateMbps: Double,
    val estimatedTcpMbps: Double,
    val fadeMarginDb: Double,
    val grade: SignalGrade
)

// ======================== #72: Multi-AP Enterprise Channel & TX-Power Roaming Overlap Planner ========================

data class ApRadioPlanItem(
    val apIndex: Int,
    val channel24: Int,
    val txPower24Dbm: Int,
    val channel5: Int,
    val width5Mhz: Int,
    val txPower5Dbm: Int,
    val channel6Psc: Int,
    val width6Mhz: Int,
    val bssColor: Int
)

data class MultiApChannelPlan(
    val apCount: Int,
    val items: List<ApRadioPlanItem>,
    val targetRoamingEdgeDbm: Int = -67,
    val bandPowerOffsetDb: Int = 6,
    val detectedNeighborCongestion24: Int = 0,
    val detectedNeighborCongestion5: Int = 0
)

// ======================== #73: MAC Privacy Randomization & Scan Throttling Auditor ========================

data class MacPrivacyAndThrottleReport(
    val localInterfaceMac: String,
    val localMacIsRandomized: Boolean?,
    val connectedBssidRandomized: Boolean,
    val nearbyRandomizedApCount: Int,
    val nearbyHardwareOuiApCount: Int,
    val androidScanThrottleEnabled: Boolean?,
    val remainingScanQuota: Int,
    val privacyScore: Int,
    val grade: SignalGrade
)

// ======================== #74: UPnP IGD Active Port-Forward Enumerator ========================

data class UpnpPortMapping(
    val index: Int,
    val externalPort: Int,
    val protocol: String,
    val internalPort: Int,
    val internalClient: String,
    val enabled: Boolean,
    val description: String,
    val leaseDurationSec: Long,
    val isHighRisk: Boolean,
    val riskReason: String = ""
)

data class UpnpIgdAuditReport(
    val igdDiscovered: Boolean,
    val gatewayControlUrl: String = "",
    val deviceFriendlyName: String = "",
    val externalIpAddress: String = "",
    val mappings: List<UpnpPortMapping> = emptyList(),
    val highRiskCount: Int = 0,
    val securityScore: Int = 100,
    val grade: SignalGrade = SignalGrade.A_PLUS,
    val error: String? = null
)

// ======================== #75: Hidden IP Camera / ONVIF / RTSP Detector ========================

enum class CameraConfidence {
    HIGH,
    MEDIUM
}

data class CameraDetectionFinding(
    val ipAddress: String,
    val vendorOrModel: String,
    val confidence: CameraConfidence,
    val detectedVia: List<String>,
    val rtspBanner: String = "",
    val onvifEndpoint: String = ""
)

data class CameraScanReport(
    val scannedHosts: Int,
    val onvifResponderCount: Int,
    val findings: List<CameraDetectionFinding>,
    val error: String? = null
)

// ======================== #76 & #77: Deep IoT / OT Protocol & Offline CVE Banner Auditor ========================

enum class IotProtocolKind(val label: String, val port: Int) {
    MQTT("MQTT", 1883),
    SNMP("SNMPv2c", 161),
    ADB_WIFI("ADB Wi-Fi", 5555),
    MODBUS("Modbus OT", 502),
    NETBIOS("NetBIOS", 137),
    SMB_V1("SMBv1", 445)
}

enum class RiskSeverity(val label: String) {
    CRITICAL("CRITICAL"),
    HIGH("HIGH"),
    MEDIUM("MEDIUM"),
    LOW("LOW"),
    INFO("INFO")
}

data class IotProtocolFinding(
    val ipAddress: String,
    val protocol: IotProtocolKind,
    val severity: RiskSeverity,
    val summary: String,
    val rawDetails: String = ""
)

data class CveRiskMatch(
    val cveId: String,
    val product: String,
    val severity: RiskSeverity,
    val hostOrSource: String,
    val matchedBanner: String,
    val description: String,
    val remediation: String
)

data class IotProtocolAuditReport(
    val scannedTargets: Int,
    val findings: List<IotProtocolFinding>,
    val cveMatches: List<CveRiskMatch>,
    val securityScore: Int,
    val grade: SignalGrade,
    val error: String? = null
)

// ======================== #78: LAN Gateway Identity Drift / ARP Spoofing Watchdog ========================

enum class GatewayDriftType {
    FIRST_BASELINE_RECORDED,
    STABLE_MATCH,
    BSSID_CHANGED,
    GATEWAY_IP_CHANGED,
    VENDOR_CHANGED,
    TLS_FINGERPRINT_CHANGED,
    RTT_ANOMALY_SPIKE
}

data class GatewayDriftReport(
    val ssid: String,
    val gatewayIp: String,
    val currentBssid: String,
    val currentVendor: String,
    val currentTlsFingerprint: String = "",
    val currentRttMs: Double? = null,
    val baselineBssid: String = "",
    val baselineVendor: String = "",
    val baselineTlsFingerprint: String = "",
    val baselineRttMs: Double? = null,
    val driftTypes: List<GatewayDriftType> = emptyList(),
    val isSuspicious: Boolean = false
)

// ======================== #79: LAN Client Isolation & Lateral Movement Tester ========================

enum class ClientIsolationStatus {
    ISOLATED,
    PARTIAL_MULTICAST_VISIBLE,
    LATERAL_EXPOSED,
    UNKNOWN
}

data class ClientIsolationReport(
    val status: ClientIsolationStatus,
    val reachableSiblingHosts: Int,
    val visibleMulticastServices: Int,
    val exposedSiblingIps: List<String>,
    val score: Int,
    val grade: SignalGrade
)

// ======================== #80: Deep TLS Downgrade, Cert-Chain, CT & OCSP Inspector ========================

data class TlsProtocolSupport(
    val protocol: String,
    val accepted: Boolean,
    val deprecated: Boolean
)

data class TlsDeepAuditResult(
    val host: String,
    val port: Int,
    val protocolMatrix: List<TlsProtocolSupport> = emptyList(),
    val supportsTls13: Boolean = false,
    val acceptsDeprecatedTls: Boolean = false,
    val negotiatedCipher: String = "",
    val hasPerfectForwardSecrecy: Boolean = false,
    val weakCipherDetected: Boolean = false,
    val keyAlgorithmAndBits: String = "",
    val signatureAlgorithm: String = "",
    val hasWeakSha1Signature: Boolean = false,
    val certChainSubjects: List<String> = emptyList(),
    val hasCtSctExtension: Boolean = false,
    val ocspResponderUrl: String = "",
    val hostnameVerified: Boolean = false,
    val score: Int = 0,
    val grade: SignalGrade = SignalGrade.D,
    val error: String? = null
)

// ======================== #81: Domain Deep Security (MTA-STS, BIMI, TLSA/DANE, security.txt) ========================

data class DomainDeepSecurityResult(
    val domain: String,
    val hasMtaStsDns: Boolean = false,
    val mtaStsPolicyMode: String = "",
    val hasBimiRecord: Boolean = false,
    val bimiLogoUrl: String = "",
    val hasTlsaDaneRecord: Boolean = false,
    val tlsaRecordSummary: String = "",
    val hasSecurityTxt: Boolean = false,
    val securityTxtContact: String = "",
    val hasHstsPreload: Boolean = false,
    val hasReferrerPolicy: Boolean = false,
    val hasPermissionsPolicy: Boolean = false,
    val hasCoopHeader: Boolean = false,
    val score: Int = 0,
    val grade: SignalGrade = SignalGrade.D,
    val error: String? = null
)

// ======================== #82: RFC 9657 Network Responsiveness (RPM) Tester ========================

enum class RpmRating(val label: String) {
    HIGH("High"),
    MEDIUM("Medium"),
    LOW("Low")
}

data class ResponsivenessRpmResult(
    val idleRpm: Int = 0,
    val workingRpm: Int = 0,
    val idleAvgMs: Double = 0.0,
    val workingAvgMs: Double = 0.0,
    val downloadLoadMbps: Double = 0.0,
    val rating: RpmRating = RpmRating.LOW,
    val grade: SignalGrade = SignalGrade.D,
    val progress: Float = 0f,
    val error: String? = null
)

// ======================== #83: IPv6 vs IPv4 Happy Eyeballs (RFC 8305) Race ========================

enum class HappyEyeballsVerdict {
    IPV6_FASTER,
    IPV4_FASTER,
    PARITY,
    IPV6_BROKEN,
    IPV4_ONLY,
    OFFLINE
}

data class IpStackProbeTiming(
    val ipAddress: String,
    val reachable: Boolean,
    val tcpConnectMs: Double?,
    val tlsHandshakeMs: Double?,
    val httpTtfbMs: Double?,
    val totalMs: Double?,
    val error: String? = null
)

data class HappyEyeballsResult(
    val host: String,
    val ipv4: IpStackProbeTiming?,
    val ipv6: IpStackProbeTiming?,
    val deltaMs: Double?, // ipv6 - ipv4 (negative = IPv6 faster)
    val rfc8305Winner: String,
    val verdict: HappyEyeballsVerdict,
    val error: String? = null
)

// ======================== #84: HTTP/3 QUIC (UDP:443) Reachability Probe ========================

data class QuicHttp3ProbeResult(
    val host: String,
    val port: Int = 443,
    val quicReachable: Boolean,
    val udpRttMs: Double?,
    val supportedVersions: List<String> = emptyList(),
    val udp443LikelyBlocked: Boolean = false,
    val error: String? = null
)

// ======================== #85: OpenWrt / Router SQM (CAKE / fq_codel) Shaper Calculator ========================

enum class SqmLinkType(val label: String, val overheadBytes: Int, val mpu: Int, val needsAutorate: Boolean) {
    FTTH_DHCP("FTTH / Ethernet (DHCP)", 18, 64, false),
    CABLE_DOCSIS("Cable / DOCSIS", 22, 64, false),
    FIBER_PPPOE("Fiber PPPoE", 26, 64, false),
    VDSL2_PPPOE_VLAN("VDSL2 PPPoE + VLAN", 34, 64, false),
    CELLULAR_5G_FWA("5G / LTE FWA", 44, 0, true),
    STARLINK_LEO("Starlink LEO", 44, 0, true)
}

data class SqmShaperConfig(
    val linkType: SqmLinkType,
    val rawDownloadMbps: Double,
    val rawUploadMbps: Double,
    val shapePercent: Int,
    val ingressKbps: Int,
    val egressKbps: Int,
    val perPacketOverhead: Int,
    val mpu: Int,
    val recommendedQdisc: String,
    val recommendedScript: String,
    val autorateRecommended: Boolean,
    val openWrtSnippet: String,
    val mikroTikSnippet: String
)

// ======================== #86: WireGuard / OpenVPN / IPsec MTU & MSS Optimizer ========================

enum class VpnProtocolType(val label: String, val overheadIpv4: Int, val overheadIpv6: Int) {
    WIREGUARD("WireGuard (UDP)", 60, 80),
    OPENVPN_UDP("OpenVPN (UDP GCM)", 69, 89),
    OPENVPN_TCP("OpenVPN (TCP GCM)", 81, 101),
    IPSEC_IKEV2("IPsec IKEv2 ESP NAT-T", 73, 93),
    GRE_TUNNEL("GRE Tunnel", 24, 44)
}

data class VpnMtuConfig(
    val protocol: VpnProtocolType,
    val underlayMtu: Int,
    val outerIpv6: Boolean,
    val encapsulationOverhead: Int,
    val optimalTunnelMtu: Int,
    val tcpMssIpv4: Int,
    val tcpMssIpv6: Int,
    val efficiencyPercent: Double,
    val configSnippet: String
)

// ======================== #87: VLAN Network Segmentation Planner ========================

data class VlanSegmentEntry(
    val vlanId: Int,
    val nameKey: String,
    val cidr: String,
    val gatewayIp: String,
    val dhcpRange: String,
    val clientIsolation: Boolean,
    val firewallPolicy: String
)

data class VlanPlanReport(
    val baseNetworkFamily: String,
    val segments: List<VlanSegmentEntry>
)

// ======================== #88: 5G NR / LTE PCI Mod-3 / Mod-6 / Mod-30 Collision & Pilot Pollution ========================

enum class PciCollisionType {
    EXACT_COLLISION,
    MOD_3_PSS_COLLISION,
    MOD_6_MIMO_COLLISION,
    MOD_30_UL_DMRS_COLLISION
}

data class PciCollisionFinding(
    val neighborPci: Int,
    val bandName: String,
    val neighborRsrpDbm: Int,
    val deltaDb: Int,
    val collisionType: PciCollisionType
)

data class PciInterferenceReport(
    val servingPci: Int,
    val servingBand: String,
    val sameLayerNeighborCount: Int,
    val exactCollisions: Int,
    val mod3Collisions: Int,
    val mod6Collisions: Int,
    val mod30Collisions: Int,
    val pilotPollutionDetected: Boolean,
    val strongCompetingCells: Int,
    val cleanlinessScore: Int,
    val grade: SignalGrade,
    val findings: List<PciCollisionFinding>
)

// ======================== #89: Cellular Protocol Downgrade & Cell-Site Simulator Heuristic Monitor ========================

enum class AnomalyRiskLevel {
    LOW,
    ELEVATED,
    HIGH
}

enum class CellAnomalyCode {
    FORCED_2G_DOWNGRADE,
    STRONG_UNKNOWN_TOWER,
    ZERO_NEIGHBOR_ISOLATION,
    RAPID_TAC_CYCLING,
    IMPOSSIBLE_VELOCITY_JUMP
}

data class CellAnomalyIndicator(
    val code: CellAnomalyCode,
    val severity: RiskSeverity,
    val detail: String
)

data class CellAnomalyReport(
    val riskLevel: AnomalyRiskLevel,
    val score: Int, // 100 = clean, lower = more anomalies
    val grade: SignalGrade,
    val indicators: List<CellAnomalyIndicator>,
    val nonRootLimitationApplied: Boolean = true
)

// ======================== #90: Directional Antenna Downtilt & Radio Horizon Calculator ========================

data class AntennaDowntiltResult(
    val optimalDowntiltDeg: Double,
    val innerFootprintMeters: Double,
    val outerFootprintMeters: Double,
    val radioHorizonKm: Double,
    val earthBulgeMeters: Double,
    val isWithinRadioHorizon: Boolean
)

// ======================== #91: 5G NR / LTE Thermal Link-Budget & Modulation Margin ========================

data class CellThermalLinkBudgetResult(
    val bandwidthMhz: Double,
    val thermalNoiseFloorDbm: Double,
    val estimatedRssiDbm: Double?,
    val interferencePlusNoiseDbm: Double?,
    val activeModulation: String,
    val nextModulationTarget: String,
    val sinrGainNeededDb: Double?,
    val fadeMarginToDropDb: Double,
    val grade: SignalGrade
)

// ======================== #92: Android Device & Network Hardening Posture Auditor ========================

enum class HardeningCheckCode {
    SECURITY_PATCH_AGE,
    USER_INSTALLED_CA,
    SYSTEM_HTTP_PROXY,
    PRIVATE_DNS_DOT,
    VPN_TUNNEL_ACTIVE,
    ADB_DEBUGGING_STATE,
    WIFI_MAC_RANDOMIZED
}

data class DeviceHardeningCheck(
    val code: HardeningCheckCode,
    val passed: Boolean,
    val severity: RiskSeverity,
    val observedValue: String
)

data class DeviceHardeningReport(
    val securityPatchDate: String,
    val patchAgeDays: Int?,
    val userInstalledCaCount: Int,
    val userCaNames: List<String>,
    val activeProxy: String,
    val privateDnsMode: String,
    val vpnActive: Boolean,
    val adbEnabled: Boolean?,
    val score: Int,
    val grade: SignalGrade,
    val checks: List<DeviceHardeningCheck>
)

// ======================== #93: Non-Root BLE Anti-Tracker & 2.4 GHz Coexistence Scanner ========================

enum class BleTrackerType(val label: String) {
    APPLE_AIRTAG_FINDMY("Apple AirTag / Find My"),
    SAMSUNG_SMARTTAG("Samsung SmartTag"),
    TILE_TRACKER("Tile Tracker"),
    GOOGLE_FIND_MY("Google Find My Device"),
    CHIPOLO_TRACKER("Chipolo Tracker"),
    FLIPPER_ZERO("Flipper Zero"),
    STANDARD_BLE("BLE Device")
}

data class BleScannedDevice(
    val address: String,
    val name: String,
    val rssiDbm: Int,
    val trackerType: BleTrackerType,
    val isSuspiciousTracker: Boolean,
    val isRandomizedAddress: Boolean,
    val manufacturerId: Int?,
    val serviceUuids: List<String> = emptyList(),
    val lastSeenMs: Long = System.currentTimeMillis()
)

data class BleCoexistenceReport(
    val devices: List<BleScannedDevice> = emptyList(),
    val trackerCount: Int = 0,
    val totalBleCount: Int = 0,
    val ism24CongestionImpactPct: Int = 0,
    val bluetoothEnabled: Boolean = true,
    val permissionMissing: Boolean = false,
    val error: String? = null
)

// ======================== #94: Security Audit History Categories ========================

enum class SecurityAuditCategory(val key: String) {
    WIFI_ENTERPRISE("WIFI_ENTERPRISE"),
    PUBLIC_WIFI_MITM("PUBLIC_WIFI_MITM"),
    UPNP_IGD("UPNP_IGD"),
    IOT_PROTOCOLS("IOT_PROTOCOLS"),
    TLS_DEEP("TLS_DEEP"),
    DOMAIN_DEEP("DOMAIN_DEEP"),
    DEVICE_HARDENING("DEVICE_HARDENING"),
    CELL_ANOMALY("CELL_ANOMALY")
}
