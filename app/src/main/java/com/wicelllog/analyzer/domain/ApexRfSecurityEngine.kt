package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.local.GatewayBaselineEntity
import com.wicelllog.analyzer.data.local.RfEventEntity
import com.wicelllog.analyzer.data.local.RfSampleEntity
import com.wicelllog.analyzer.data.model.AnomalyRiskLevel
import com.wicelllog.analyzer.data.model.AntennaDowntiltResult
import com.wicelllog.analyzer.data.model.ApRadioPlanItem
import com.wicelllog.analyzer.data.model.BssColorCollisionItem
import com.wicelllog.analyzer.data.model.BssColorReport
import com.wicelllog.analyzer.data.model.CellAnomalyCode
import com.wicelllog.analyzer.data.model.CellAnomalyIndicator
import com.wicelllog.analyzer.data.model.CellAnomalyReport
import com.wicelllog.analyzer.data.model.CellGeneration
import com.wicelllog.analyzer.data.model.CellThermalLinkBudgetResult
import com.wicelllog.analyzer.data.model.CellTowerLocation
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import com.wicelllog.analyzer.data.model.CheckOutcome
import com.wicelllog.analyzer.data.model.GatewayDriftReport
import com.wicelllog.analyzer.data.model.GatewayDriftType
import com.wicelllog.analyzer.data.model.MacPrivacyAndThrottleReport
import com.wicelllog.analyzer.data.model.MultiApChannelPlan
import com.wicelllog.analyzer.data.model.NeighborCellSnapshot
import com.wicelllog.analyzer.data.model.PciCollisionFinding
import com.wicelllog.analyzer.data.model.PciCollisionType
import com.wicelllog.analyzer.data.model.PciInterferenceReport
import com.wicelllog.analyzer.data.model.RiskSeverity
import com.wicelllog.analyzer.data.model.SignalGrade
import com.wicelllog.analyzer.data.model.SqmLinkType
import com.wicelllog.analyzer.data.model.SqmShaperConfig
import com.wicelllog.analyzer.data.model.VlanPlanReport
import com.wicelllog.analyzer.data.model.VlanSegmentEntry
import com.wicelllog.analyzer.data.model.VpnMtuConfig
import com.wicelllog.analyzer.data.model.VpnProtocolType
import com.wicelllog.analyzer.data.model.WifiAuditCheckCode
import com.wicelllog.analyzer.data.model.WifiBand
import com.wicelllog.analyzer.data.model.WifiConnectionInfo
import com.wicelllog.analyzer.data.model.WifiEnterpriseSecurityAudit
import com.wicelllog.analyzer.data.model.WifiMcsLinkBudgetResult
import com.wicelllog.analyzer.data.model.WifiScanAp
import com.wicelllog.analyzer.data.model.WifiSecurityCheckItem
import com.wicelllog.analyzer.data.model.WifiSecurityLevel
import com.wicelllog.analyzer.data.model.WifiStandard
import java.util.Locale
import kotlin.math.abs
import kotlin.math.atan
import kotlin.math.log10
import kotlin.math.roundToInt
import kotlin.math.sqrt
import kotlin.math.tan

/**
 * Pure-Kotlin RF Engineering, Optimization & Security Scoring Engine powering WiCellLog v4.0:
 * - #68: Wi-Fi 6/6E/7 BSS Color Collision & Spatial Reuse Optimizer
 * - #69: 75-Point Enterprise Wi-Fi Security Hardening & WPA3 Downgrade / Deauth-Resilience Matrix
 * - #71: IEEE 802.11n/ac/ax/be MCS, SNR, Spatial Streams & EIRP Link-Budget Calculator
 * - #72: Multi-AP Enterprise Channel, Width & TX-Power Roaming Overlap Planner
 * - #73: MAC Privacy Randomization (LAA bit) & Scan Throttling Auditor
 * - #78: LAN Gateway Identity Drift / ARP Spoofing Baseline Watchdog
 * - #85: OpenWrt / Router SQM (CAKE / fq_codel) Bandwidth Shaper & Overhead Calculator
 * - #86: WireGuard / OpenVPN / IPsec Exact MTU & TCP MSS Clamping Optimizer
 * - #87: RFC 1918 VLAN Network Segmentation Planner
 * - #88: 5G NR / LTE PCI Exact / Mod-3 / Mod-6 / Mod-30 Collision & Pilot Pollution Analyzer
 * - #89: Cellular Protocol Downgrade (2G) & Cell-Site Simulator Heuristic Anomaly Monitor
 * - #90: Directional FWA / Cellular Antenna Downtilt, 3 dB Footprint & Radio Horizon Calculator
 * - #91: 5G NR / LTE Thermal Link-Budget, SNR Margin & Next-Modulation Gain Diagnostic
 */
object ApexRfSecurityEngine {

    // ======================== #68: Wi-Fi 6/6E/7 BSS Color Collision & Spatial Reuse Optimizer ========================

    fun analyzeBssColorCollisions(
        connected: WifiConnectionInfo,
        aps: List<WifiScanAp>
    ): BssColorReport {
        val wifi6Plus = aps.filter {
            it.standard == WifiStandard.WIFI_6 ||
                it.standard == WifiStandard.WIFI_6E ||
                it.standard == WifiStandard.WIFI_7 ||
                it.bssColor != null
        }
        val decoded = wifi6Plus.filter { it.bssColor != null && it.bssColor in 1..63 && !it.bssColorDisabled }
        val connectedAp = aps.firstOrNull {
            connected.bssid.isNotBlank() && it.bssid.equals(connected.bssid, ignoreCase = true)
        }
        val connectedColor = connectedAp?.bssColor

        val collisions = mutableListOf<BssColorCollisionItem>()
        val byChannel = decoded.groupBy { it.band to it.channel }
        for ((bandCh, groupAps) in byChannel) {
            val usedColors = groupAps.mapNotNull { it.bssColor }.toSet()
            val byColor = groupAps.groupBy { it.bssColor!! }
            for ((color, sameColorAps) in byColor) {
                if (sameColorAps.size >= 2) {
                    val rec = pickCleanestBssColor(usedColors)
                    collisions += BssColorCollisionItem(
                        band = bandCh.first,
                        channel = bandCh.second,
                        bssColor = color,
                        collidingBssids = sameColorAps.map { it.bssid },
                        collidingSsids = sameColorAps.map { it.ssid.ifBlank { "<Hidden>" } },
                        recommendedColor = rec
                    )
                }
            }
        }

        val connectedChannelColors = if (connected.isConnected && connected.channel > 0) {
            decoded
                .filter {
                    it.band == connected.band &&
                        it.channel == connected.channel &&
                        !it.bssid.equals(connected.bssid, ignoreCase = true)
                }
                .mapNotNull { it.bssColor }
                .toSet()
        } else {
            emptySet()
        }

        val recForConnected = if (connected.isConnected && connected.channel > 0) {
            if (connectedColor == null || connectedColor in connectedChannelColors) {
                pickCleanestBssColor(connectedChannelColors + listOfNotNull(connectedColor))
            } else {
                connectedColor
            }
        } else {
            null
        }

        var score = 100
        score -= collisions.size * 18
        if (connectedColor != null && connectedColor in connectedChannelColors) score -= 22
        if (connectedAp?.bssColorDisabled == true) score -= 12
        val clamped = score.coerceIn(0, 100)

        return BssColorReport(
            totalWifi6PlusAps = wifi6Plus.size,
            apsWithDecodedColor = decoded.size,
            collisions = collisions.sortedByDescending { it.collidingBssids.size },
            recommendedColorForConnected = recForConnected,
            connectedBssColor = connectedColor,
            spatialReuseScore = clamped,
            grade = RfFrequencyDecoder.gradeFromScore(clamped)
        )
    }

    private fun pickCleanestBssColor(usedColors: Set<Int>): Int {
        // Prefer well-spaced non-default colors (skip 1 which many routers use as default)
        for (candidate in 2..63) {
            if (candidate !in usedColors) return candidate
        }
        return if (1 !in usedColors) 1 else 63
    }

    // ======================== #69: 75-Point Enterprise Wi-Fi Hardening Matrix ========================

    fun auditWifiEnterpriseSecurity(
        connected: WifiConnectionInfo,
        aps: List<WifiScanAp>
    ): WifiEnterpriseSecurityAudit {
        if (!connected.isConnected) {
            return WifiEnterpriseSecurityAudit(
                ssid = "—",
                bssid = "",
                scorePercent = 0,
                earnedPoints = 0,
                maxPoints = 75,
                grade = SignalGrade.D,
                wpa3DowngradeRisk = false,
                deauthVulnerable = false,
                checks = emptyList()
            )
        }
        val currentAp = aps.firstOrNull {
            connected.bssid.isNotBlank() && it.bssid.equals(connected.bssid, ignoreCase = true)
        }
        val sec = currentAp?.security ?: WifiSpectrumAnalyzer.parseSecurity(connected.securityLabel)
        val checks = mutableListOf<WifiSecurityCheckItem>()

        // 1. Encryption / WPA3-Strict (15 pts)
        val wpa3DowngradeRisk = sec == WifiSecurityLevel.WPA2_WPA3
        val encItem = when (sec) {
            WifiSecurityLevel.WPA3_ENTERPRISE, WifiSecurityLevel.WPA3_SAE ->
                WifiSecurityCheckItem(WifiAuditCheckCode.ENCRYPTION_WPA3_STRICT, CheckOutcome.PASS, 15, 15, sec.label)
            WifiSecurityLevel.WPA2_WPA3 ->
                WifiSecurityCheckItem(WifiAuditCheckCode.ENCRYPTION_WPA3_STRICT, CheckOutcome.PARTIAL, 10, 15, "Transition mode (WPA2 downgrade risk)")
            WifiSecurityLevel.WPA2_ENTERPRISE, WifiSecurityLevel.WPA2_PSK ->
                WifiSecurityCheckItem(WifiAuditCheckCode.ENCRYPTION_WPA3_STRICT, CheckOutcome.PARTIAL, 8, 15, sec.label)
            WifiSecurityLevel.OWE ->
                WifiSecurityCheckItem(WifiAuditCheckCode.ENCRYPTION_WPA3_STRICT, CheckOutcome.PARTIAL, 10, 15, sec.label)
            WifiSecurityLevel.WPA_PSK, WifiSecurityLevel.WEP, WifiSecurityLevel.OPEN ->
                WifiSecurityCheckItem(WifiAuditCheckCode.ENCRYPTION_WPA3_STRICT, CheckOutcome.CRITICAL, 0, 15, sec.label)
            WifiSecurityLevel.UNKNOWN ->
                WifiSecurityCheckItem(WifiAuditCheckCode.ENCRYPTION_WPA3_STRICT, CheckOutcome.FAIL, 4, 15, "Unknown")
        }
        checks += encItem

        // 2. PMF / 802.11w Deauth Protection (12 pts)
        val pmfReq = currentAp?.pmfRequired == true ||
            sec == WifiSecurityLevel.WPA3_SAE ||
            sec == WifiSecurityLevel.WPA3_ENTERPRISE ||
            sec == WifiSecurityLevel.OWE
        val pmfCap = currentAp?.supportsPmf == true
        val deauthVulnerable = !pmfReq
        checks += when {
            pmfReq -> WifiSecurityCheckItem(WifiAuditCheckCode.PMF_REQUIRED_80211W, CheckOutcome.PASS, 12, 12, "MFPR=1 (Required)")
            pmfCap -> WifiSecurityCheckItem(WifiAuditCheckCode.PMF_REQUIRED_80211W, CheckOutcome.PARTIAL, 6, 12, "MFPC=1 Optional (deauth fallback)")
            else -> WifiSecurityCheckItem(WifiAuditCheckCode.PMF_REQUIRED_80211W, CheckOutcome.CRITICAL, 0, 12, "PMF Disabled (deauth exposed)")
        }

        // 3. WPS Disabled (10 pts)
        val hasWps = currentAp?.hasWps == true
        checks += if (!hasWps) {
            WifiSecurityCheckItem(WifiAuditCheckCode.WPS_DISABLED, CheckOutcome.PASS, 10, 10, "WPS Off")
        } else {
            WifiSecurityCheckItem(WifiAuditCheckCode.WPS_DISABLED, CheckOutcome.CRITICAL, 0, 10, "WPS Active (PIN brute-force)")
        }

        // 4. Legacy Cipher Purge (TKIP / WEP) (10 pts)
        val hasTkip = currentAp?.hasLegacyTkipCipher == true ||
            sec == WifiSecurityLevel.WEP || sec == WifiSecurityLevel.WPA_PSK
        checks += if (!hasTkip) {
            WifiSecurityCheckItem(WifiAuditCheckCode.LEGACY_CIPHER_PURGE, CheckOutcome.PASS, 10, 10, "AES-CCMP / GCMP only")
        } else {
            WifiSecurityCheckItem(WifiAuditCheckCode.LEGACY_CIPHER_PURGE, CheckOutcome.CRITICAL, 0, 10, "TKIP/WEP detected")
        }

        // 5. Evil Twin / Clone SSID Anomaly Check (10 pts)
        val rogues = WifiSpectrumAnalyzer.auditSecurity(aps).rogueFindings
        val matchingRogue = rogues.firstOrNull {
            connected.ssid.isNotBlank() && it.ssid.equals(connected.ssid, ignoreCase = false)
        }
        checks += when {
            matchingRogue != null -> WifiSecurityCheckItem(
                WifiAuditCheckCode.NO_EVIL_TWIN_CLONES,
                CheckOutcome.CRITICAL,
                0,
                10,
                matchingRogue.reason
            )
            rogues.isNotEmpty() -> WifiSecurityCheckItem(
                WifiAuditCheckCode.NO_EVIL_TWIN_CLONES,
                CheckOutcome.PARTIAL,
                6,
                10,
                "${rogues.size} nearby SSID anomalies"
            )
            else -> WifiSecurityCheckItem(WifiAuditCheckCode.NO_EVIL_TWIN_CLONES, CheckOutcome.PASS, 10, 10, "No clone APs")
        }

        // 6. Country Code Regulatory Consistency (6 pts)
        val cc = currentAp?.countryCode.orEmpty()
        val distinctCountries = aps.map { it.countryCode }.filter { it.isNotBlank() }.distinct()
        checks += when {
            cc.isNotBlank() && distinctCountries.size <= 1 ->
                WifiSecurityCheckItem(WifiAuditCheckCode.COUNTRY_CODE_CONSISTENT, CheckOutcome.PASS, 6, 6, "Domain: $cc")
            cc.isNotBlank() ->
                WifiSecurityCheckItem(WifiAuditCheckCode.COUNTRY_CODE_CONSISTENT, CheckOutcome.PARTIAL, 4, 6, "$cc (mixed: ${distinctCountries.joinToString()})")
            else ->
                WifiSecurityCheckItem(WifiAuditCheckCode.COUNTRY_CODE_CONSISTENT, CheckOutcome.PARTIAL, 4, 6, "Not advertised")
        }

        // 7. Vendor IE Fingerprinting Surface (4 pts)
        val vCount = currentAp?.vendorIeCount ?: 0
        checks += when {
            vCount <= 4 -> WifiSecurityCheckItem(WifiAuditCheckCode.VENDOR_IE_MINIMIZED, CheckOutcome.PASS, 4, 4, "$vCount Vendor IEs")
            vCount <= 7 -> WifiSecurityCheckItem(WifiAuditCheckCode.VENDOR_IE_MINIMIZED, CheckOutcome.PARTIAL, 2, 4, "$vCount Vendor IEs")
            else -> WifiSecurityCheckItem(WifiAuditCheckCode.VENDOR_IE_MINIMIZED, CheckOutcome.FAIL, 0, 4, "$vCount Vendor IEs (excessive)")
        }

        // 8. OWE Open-Network Protection Check (4 pts)
        val unencryptedOpen = sec == WifiSecurityLevel.OPEN
        checks += if (!unencryptedOpen) {
            WifiSecurityCheckItem(WifiAuditCheckCode.OWE_OPEN_PROTECTION, CheckOutcome.PASS, 4, 4, "Encrypted airlink")
        } else {
            WifiSecurityCheckItem(WifiAuditCheckCode.OWE_OPEN_PROTECTION, CheckOutcome.CRITICAL, 0, 4, "Plaintext Open Wi-Fi")
        }

        // 9. Fast-Roaming & Modern Standard Hygiene (4 pts)
        val modernStd = connected.standard in setOf(WifiStandard.WIFI_6, WifiStandard.WIFI_6E, WifiStandard.WIFI_7)
        val fastRoam = currentAp?.supports80211k == true || currentAp?.supports80211v == true || currentAp?.supports80211r == true
        checks += when {
            modernStd && fastRoam -> WifiSecurityCheckItem(WifiAuditCheckCode.BEACON_FAST_ROAM_HARDENED, CheckOutcome.PASS, 4, 4, "${connected.standard.label} + 11k/v/r")
            modernStd || fastRoam -> WifiSecurityCheckItem(WifiAuditCheckCode.BEACON_FAST_ROAM_HARDENED, CheckOutcome.PARTIAL, 2, 4, connected.standard.label)
            else -> WifiSecurityCheckItem(WifiAuditCheckCode.BEACON_FAST_ROAM_HARDENED, CheckOutcome.FAIL, 1, 4, connected.standard.label)
        }

        val earned = checks.sumOf { it.earnedPoints }
        val maxPts = checks.sumOf { it.maxPoints }.coerceAtLeast(1)
        val pct = ((earned * 100.0) / maxPts).roundToInt().coerceIn(0, 100)

        return WifiEnterpriseSecurityAudit(
            ssid = connected.ssid.ifBlank { "—" },
            bssid = connected.bssid,
            scorePercent = pct,
            earnedPoints = earned,
            maxPoints = maxPts,
            grade = RfFrequencyDecoder.gradeFromScore(pct),
            wpa3DowngradeRisk = wpa3DowngradeRisk,
            deauthVulnerable = deauthVulnerable,
            checks = checks
        )
    }

    // ======================== #71: Wi-Fi 4/5/6/6E/7 MCS, SNR & EIRP Link-Budget Calculator ========================

    private data class McsSpec(
        val index: Int,
        val minSnrDb: Double,
        val modLabel: String,
        val bitsPerSubcarrier: Double,
        val codeRate: Double
    )

    private val WIFI_MCS_TABLE = listOf(
        McsSpec(0, 5.0, "BPSK 1/2", 1.0, 0.5),
        McsSpec(1, 8.0, "QPSK 1/2", 2.0, 0.5),
        McsSpec(2, 11.0, "QPSK 3/4", 2.0, 0.75),
        McsSpec(3, 14.0, "16-QAM 1/2", 4.0, 0.5),
        McsSpec(4, 17.0, "16-QAM 3/4", 4.0, 0.75),
        McsSpec(5, 21.0, "64-QAM 2/3", 6.0, 2.0 / 3.0),
        McsSpec(6, 23.0, "64-QAM 3/4", 6.0, 0.75),
        McsSpec(7, 25.0, "64-QAM 5/6", 6.0, 5.0 / 6.0),
        McsSpec(8, 29.0, "256-QAM 3/4", 8.0, 0.75),
        McsSpec(9, 31.0, "256-QAM 5/6", 8.0, 5.0 / 6.0),
        McsSpec(10, 34.0, "1024-QAM 3/4", 10.0, 0.75),
        McsSpec(11, 36.0, "1024-QAM 5/6", 10.0, 5.0 / 6.0),
        McsSpec(12, 39.0, "4096-QAM 3/4", 12.0, 0.75),
        McsSpec(13, 41.0, "4096-QAM 5/6", 12.0, 5.0 / 6.0)
    )

    /**
     * Computes IEEE 802.11n/ac/ax/be RF Link Budget, Thermal Noise Floor, SNR, max sustainable MCS,
     * Peak PHY Mbps and realistic TCP throughput (~68% MAC/OFDM efficiency).
     */
    fun computeWifiMcsLinkBudget(
        txPowerDbm: Double,
        txGainDbi: Double,
        rxGainDbi: Double,
        cableLossDb: Double,
        frequencyMhz: Double,
        distanceMeters: Double,
        extraObstacleLossDb: Double,
        channelWidthMhz: Int,
        spatialStreams: Int,
        standard: WifiStandard,
        guardIntervalUs: Double = 0.8,
        noiseFigureDb: Double = 6.0
    ): WifiMcsLinkBudgetResult? {
        if (!txPowerDbm.isFinite() || !txGainDbi.isFinite() || !rxGainDbi.isFinite() ||
            !cableLossDb.isFinite() || !frequencyMhz.isFinite() || !distanceMeters.isFinite() ||
            !extraObstacleLossDb.isFinite() || !guardIntervalUs.isFinite() || !noiseFigureDb.isFinite() ||
            frequencyMhz < 900.0 || distanceMeters <= 0.1
        ) {
            return null
        }
        val maxBwForStd = when (standard) {
            WifiStandard.WIFI_7 -> 320
            WifiStandard.WIFI_6, WifiStandard.WIFI_6E, WifiStandard.WIFI_5 -> 160
            WifiStandard.WIFI_4 -> 40
            else -> 20
        }
        val bwMhz = channelWidthMhz.coerceIn(20, maxBwForStd)
        val nss = spatialStreams.coerceIn(1, 4)
        val eirp = txPowerDbm - cableLossDb.coerceAtLeast(0.0) + txGainDbi
        val fspl = 20.0 * log10(distanceMeters / 1000.0) + 20.0 * log10(frequencyMhz) + 32.44
        val totalLoss = fspl + extraObstacleLossDb.coerceAtLeast(0.0)
        val rxDbm = eirp - totalLoss + rxGainDbi

        // Thermal noise floor: -174 dBm/Hz + 10*log10(BW_Hz) + NF
        val noiseFloor = -174.0 + 10.0 * log10(bwMhz * 1_000_000.0) + noiseFigureDb.coerceIn(2.0, 12.0)
        val snr = rxDbm - noiseFloor

        val maxMcsAllowed = when (standard) {
            WifiStandard.WIFI_7 -> 13
            WifiStandard.WIFI_6, WifiStandard.WIFI_6E -> 11
            WifiStandard.WIFI_5 -> 9
            WifiStandard.WIFI_4 -> 7
            else -> 7
        }
        val bestMcs = WIFI_MCS_TABLE
            .filter { it.index <= maxMcsAllowed && snr >= it.minSnrDb }
            .maxByOrNull { it.index }

        val dataSubcarriers = when (standard) {
            WifiStandard.WIFI_6, WifiStandard.WIFI_6E, WifiStandard.WIFI_7 -> when (bwMhz) {
                20 -> 234.0
                40 -> 468.0
                80 -> 980.0
                160 -> 1960.0
                320 -> 3920.0
                else -> 234.0
            }
            else -> when (bwMhz) {
                20 -> 52.0
                40 -> 108.0
                80 -> 234.0
                160 -> 468.0
                else -> 52.0
            }
        }
        val symbolDurationUs = when (standard) {
            WifiStandard.WIFI_6, WifiStandard.WIFI_6E, WifiStandard.WIFI_7 -> 12.8 + guardIntervalUs.coerceIn(0.8, 3.2)
            else -> 3.2 + guardIntervalUs.coerceIn(0.4, 0.8)
        }

        val phyMbps = if (bestMcs != null) {
            (dataSubcarriers * bestMcs.bitsPerSubcarrier * bestMcs.codeRate * nss) / symbolDurationUs
        } else {
            0.0
        }
        val tcpMbps = phyMbps * 0.68
        val fadeMargin = rxDbm - (-82.0)
        val score = when {
            bestMcs == null -> 15
            snr >= 34.0 -> 96
            snr >= 25.0 -> 85
            snr >= 17.0 -> 70
            snr >= 11.0 -> 55
            else -> 35
        }

        return WifiMcsLinkBudgetResult(
            eirpDbm = eirp,
            fsplDb = fspl,
            thermalNoiseFloorDbm = noiseFloor,
            expectedRxDbm = rxDbm,
            snrDb = snr,
            maxMcsIndex = bestMcs?.index ?: -1,
            modulationLabel = bestMcs?.modLabel ?: "Below MCS 0",
            phyRateMbps = phyMbps,
            estimatedTcpMbps = tcpMbps,
            fadeMarginDb = fadeMargin,
            grade = RfFrequencyDecoder.gradeFromScore(score)
        )
    }

    // ======================== #72: Multi-AP Enterprise Channel & TX-Power Planner ========================

    fun buildMultiApChannelPlan(
        aps: List<WifiScanAp>,
        apCount: Int = 3
    ): MultiApChannelPlan {
        val count = apCount.coerceIn(1, 6)
        val width5Mhz = if (count >= 4) 40 else 80
        val scores24 = WifiSpectrumAnalyzer.scoreChannels(aps, WifiBand.BAND_2_4_GHZ)
            .filter { it.channel in setOf(1, 6, 11) }
            .sortedByDescending { it.score }
            .map { it.channel }
            .ifEmpty { listOf(1, 6, 11) }

        val scored5 = WifiSpectrumAnalyzer.scoreChannels(aps, WifiBand.BAND_5_GHZ)
            .associateBy { it.channel }

        // Canonical non-overlapping 5 GHz channel blocks matching the chosen width (prevents AP-to-AP self-overlap)
        val blocks5: List<Pair<Int, List<Int>>> = if (width5Mhz >= 80) {
            listOf(
                36 to listOf(36, 40, 44, 48),       // UNII-1 (non-DFS)
                149 to listOf(149, 153, 157, 161),  // UNII-3 (non-DFS)
                52 to listOf(52, 56, 60, 64),       // UNII-2A (DFS)
                100 to listOf(100, 104, 108, 112),  // UNII-2C (DFS)
                116 to listOf(116, 120, 124, 128),  // UNII-2C (DFS)
                132 to listOf(132, 136, 140, 144)   // UNII-2C (DFS)
            )
        } else {
            listOf(
                36 to listOf(36, 40),
                44 to listOf(44, 48),
                149 to listOf(149, 153),
                157 to listOf(157, 161),
                52 to listOf(52, 56),
                60 to listOf(60, 64),
                100 to listOf(100, 104),
                108 to listOf(108, 112),
                116 to listOf(116, 120),
                132 to listOf(132, 136)
            )
        }
        val nonDfsPrimaries = setOf(36, 44, 149, 157)
        val ranked5 = blocks5
            .sortedByDescending { (primary, members) ->
                val blockScore = members.minOf { scored5[it]?.score ?: 80 }
                blockScore + if (primary in nonDfsPrimaries) 8 else 0
            }
            .map { it.first }

        // Canonical non-overlapping 6 GHz 160 MHz blocks (each 160 MHz block contains 2 PSC channels: e.g. 5+21, 37+53)
        val scored6 = WifiSpectrumAnalyzer.scoreChannels(aps, WifiBand.BAND_6_GHZ)
            .associateBy { it.channel }
        val blocks6 = listOf(
            5 to listOf(5, 21),
            37 to listOf(37, 53),
            69 to listOf(69, 85),
            101 to listOf(101, 117),
            133 to listOf(133, 149),
            165 to listOf(165, 181),
            197 to listOf(197, 213)
        )
        val ranked6 = blocks6
            .sortedByDescending { (_, pair) -> pair.minOf { scored6[it]?.score ?: 95 } }
            .map { it.first }

        val usedBssColors = aps.mapNotNull { it.bssColor }.toMutableSet()
        val items = mutableListOf<ApRadioPlanItem>()
        for (i in 0 until count) {
            val ch24 = scores24[i % scores24.size]
            val ch5 = ranked5[i % ranked5.size]
            val ch6 = ranked6[i % ranked6.size]
            val color = pickCleanestBssColor(usedBssColors)
            usedBssColors += color
            items += ApRadioPlanItem(
                apIndex = i + 1,
                channel24 = ch24,
                txPower24Dbm = if (count >= 2) 12 else 16,
                channel5 = ch5,
                width5Mhz = width5Mhz,
                txPower5Dbm = if (count >= 2) 18 else 20,
                channel6Psc = ch6,
                width6Mhz = 160,
                bssColor = color
            )
        }

        return MultiApChannelPlan(
            apCount = count,
            items = items,
            targetRoamingEdgeDbm = -67,
            bandPowerOffsetDb = 6,
            detectedNeighborCongestion24 = aps.count { it.band == WifiBand.BAND_2_4_GHZ },
            detectedNeighborCongestion5 = aps.count { it.band == WifiBand.BAND_5_GHZ }
        )
    }

    // ======================== #73: MAC Privacy Randomization & Scan Throttling Auditor ========================

    /**
     * Checks IEEE 802 MAC Locally Administered Address (LAA) bit (bit 1 of first octet, mask 0x02).
     * Modern randomized MACs have first octet ending in 2, 6, A, or E (e.g. `DA:...`, `02:...`).
     */
    fun isLocallyAdministeredMac(mac: String): Boolean? {
        val norm = OuiVendorLookup.normalizeMac(mac)
        if (norm.length < 2) return null
        val firstOctet = norm.substring(0, 2).toIntOrNull(16) ?: return null
        // Exclude multicast bit (0x01) and placeholder Android 02:00:00:00:00:00
        if (norm == "02:00:00:00:00:00") return null
        return (firstOctet and 0x02) != 0
    }

    fun auditMacPrivacyAndThrottling(
        localInterfaceMac: String,
        connected: WifiConnectionInfo,
        aps: List<WifiScanAp>,
        scanThrottleEnabled: Boolean?,
        remainingQuota: Int
    ): MacPrivacyAndThrottleReport {
        val localRand = isLocallyAdministeredMac(localInterfaceMac)
        val bssidRand = isLocallyAdministeredMac(connected.bssid) == true
        val nearbyRand = aps.count { isLocallyAdministeredMac(it.bssid) == true }
        val nearbyHw = (aps.size - nearbyRand).coerceAtLeast(0)

        var score = 80
        when (localRand) {
            true -> score += 20
            false -> score -= 25
            null -> score += 10 // Android OS shielded hardware MAC from user-space apps (privacy-preserving!)
        }
        val clamped = score.coerceIn(0, 100)

        return MacPrivacyAndThrottleReport(
            localInterfaceMac = localInterfaceMac.ifBlank { "Shielded by Android OS" },
            localMacIsRandomized = localRand,
            connectedBssidRandomized = bssidRand,
            nearbyRandomizedApCount = nearbyRand,
            nearbyHardwareOuiApCount = nearbyHw,
            androidScanThrottleEnabled = scanThrottleEnabled,
            remainingScanQuota = remainingQuota,
            privacyScore = clamped,
            grade = RfFrequencyDecoder.gradeFromScore(clamped)
        )
    }

    // ======================== #78: Gateway Identity Drift / ARP Spoofing Watchdog ========================

    fun evaluateGatewayDrift(
        ssid: String,
        gatewayIp: String,
        currentBssid: String,
        currentVendor: String,
        currentTlsFingerprint: String,
        currentRttMs: Double?,
        baseline: GatewayBaselineEntity?
    ): GatewayDriftReport {
        if (baseline == null) {
            return GatewayDriftReport(
                ssid = ssid,
                gatewayIp = gatewayIp,
                currentBssid = currentBssid,
                currentVendor = currentVendor,
                currentTlsFingerprint = currentTlsFingerprint,
                currentRttMs = currentRttMs,
                driftTypes = listOf(GatewayDriftType.FIRST_BASELINE_RECORDED),
                isSuspicious = false
            )
        }

        val drifts = mutableListOf<GatewayDriftType>()
        if (baseline.gatewayIp.isNotBlank() && gatewayIp.isNotBlank() && baseline.gatewayIp != gatewayIp) {
            drifts += GatewayDriftType.GATEWAY_IP_CHANGED
        }
        if (baseline.bssid.isNotBlank() && currentBssid.isNotBlank() &&
            !baseline.bssid.equals(currentBssid, ignoreCase = true)
        ) {
            drifts += GatewayDriftType.BSSID_CHANGED
        }
        if (baseline.vendor.isNotBlank() && currentVendor.isNotBlank() &&
            !baseline.vendor.equals(currentVendor, ignoreCase = true)
        ) {
            drifts += GatewayDriftType.VENDOR_CHANGED
        }
        if (baseline.tlsFingerprint.isNotBlank() && currentTlsFingerprint.isNotBlank() &&
            !baseline.tlsFingerprint.equals(currentTlsFingerprint, ignoreCase = true)
        ) {
            drifts += GatewayDriftType.TLS_FINGERPRINT_CHANGED
        }
        if (baseline.baselineRttMs != null && currentRttMs != null &&
            baseline.baselineRttMs > 0.5 &&
            currentRttMs >= baseline.baselineRttMs * 3.5 &&
            currentRttMs - baseline.baselineRttMs >= 15.0
        ) {
            drifts += GatewayDriftType.RTT_ANOMALY_SPIKE
        }

        val suspicious = drifts.any {
            it in setOf(
                GatewayDriftType.VENDOR_CHANGED,
                GatewayDriftType.TLS_FINGERPRINT_CHANGED,
                GatewayDriftType.GATEWAY_IP_CHANGED,
                GatewayDriftType.RTT_ANOMALY_SPIKE
            )
        }

        return GatewayDriftReport(
            ssid = ssid,
            gatewayIp = gatewayIp,
            currentBssid = currentBssid,
            currentVendor = currentVendor,
            currentTlsFingerprint = currentTlsFingerprint,
            currentRttMs = currentRttMs,
            baselineBssid = baseline.bssid,
            baselineVendor = baseline.vendor,
            baselineTlsFingerprint = baseline.tlsFingerprint,
            baselineRttMs = baseline.baselineRttMs,
            driftTypes = if (drifts.isEmpty()) listOf(GatewayDriftType.STABLE_MATCH) else drifts,
            isSuspicious = suspicious
        )
    }

    // ======================== #85: OpenWrt / Router SQM (CAKE / fq_codel) Shaper Calculator ========================

    fun computeSqmShaperConfig(
        rawDownloadMbps: Double,
        rawUploadMbps: Double,
        linkType: SqmLinkType,
        shapePercent: Int = 90
    ): SqmShaperConfig? {
        if (!rawDownloadMbps.isFinite() || !rawUploadMbps.isFinite() || rawDownloadMbps <= 0.5 || rawUploadMbps <= 0.2) {
            return null
        }
        val pct = shapePercent.coerceIn(75, 98)
        val factor = pct / 100.0
        val ingressKbps = (rawDownloadMbps * 1000.0 * factor).roundToInt().coerceAtLeast(256)
        val egressKbps = (rawUploadMbps * 1000.0 * factor).roundToInt().coerceAtLeast(128)
        val qdisc = "cake"
        val script = "piece_of_cake.qos"

        val openWrt = buildString {
            appendLine("config queue 'wan'")
            appendLine("  option enabled '1'")
            appendLine("  option download '$ingressKbps'")
            appendLine("  option upload '$egressKbps'")
            appendLine("  option qdisc '$qdisc'")
            appendLine("  option script '$script'")
            appendLine("  option linklayer 'ethernet'")
            appendLine("  option overhead '${linkType.overheadBytes}'")
            if (linkType.mpu > 0) appendLine("  option qdisc_advanced '1' # mpu ${linkType.mpu}")
        }.trim()

        val mikroTik = "/queue type add name=cake-dl kind=cake cake-bandwidth=${ingressKbps}k cake-overhead=${linkType.overheadBytes} cake-nat=yes\n" +
            "/queue type add name=cake-ul kind=cake cake-bandwidth=${egressKbps}k cake-overhead=${linkType.overheadBytes} cake-nat=yes"

        return SqmShaperConfig(
            linkType = linkType,
            rawDownloadMbps = rawDownloadMbps,
            rawUploadMbps = rawUploadMbps,
            shapePercent = pct,
            ingressKbps = ingressKbps,
            egressKbps = egressKbps,
            perPacketOverhead = linkType.overheadBytes,
            mpu = linkType.mpu,
            recommendedQdisc = qdisc,
            recommendedScript = script,
            autorateRecommended = linkType.needsAutorate,
            openWrtSnippet = openWrt,
            mikroTikSnippet = mikroTik
        )
    }

    // ======================== #86: WireGuard / OpenVPN / IPsec MTU & MSS Optimizer ========================

    fun computeVpnMtuConfig(
        underlayMtu: Int,
        outerIpv6: Boolean,
        protocol: VpnProtocolType
    ): VpnMtuConfig? {
        if (underlayMtu < 576 || underlayMtu > 9000) return null
        val overhead = if (outerIpv6) protocol.overheadIpv6 else protocol.overheadIpv4
        val optimalMtu = (underlayMtu - overhead).coerceAtLeast(576)
        val mssV4 = (optimalMtu - 40).coerceAtLeast(536)
        val mssV6 = (optimalMtu - 60).coerceAtLeast(1220.coerceAtMost(optimalMtu - 60).coerceAtLeast(516))
        val efficiency = ((optimalMtu - 40).coerceAtLeast(0) * 100.0 / underlayMtu).coerceIn(0.0, 100.0)

        val snippet = when (protocol) {
            VpnProtocolType.WIREGUARD -> "[Interface]\nMTU = $optimalMtu\n# TCP MSS Clamp IPv4: $mssV4 | IPv6: $mssV6"
            VpnProtocolType.OPENVPN_UDP, VpnProtocolType.OPENVPN_TCP ->
                "tun-mtu $optimalMtu\nmssfix $mssV4"
            VpnProtocolType.IPSEC_IKEV2 ->
                "ipsec-mtu = $optimalMtu | clamp-mss = $mssV4"
            VpnProtocolType.GRE_TUNNEL ->
                "ip link set gre0 mtu $optimalMtu # TCP MSS $mssV4"
        }

        return VpnMtuConfig(
            protocol = protocol,
            underlayMtu = underlayMtu,
            outerIpv6 = outerIpv6,
            encapsulationOverhead = overhead,
            optimalTunnelMtu = optimalMtu,
            tcpMssIpv4 = mssV4,
            tcpMssIpv6 = mssV6,
            efficiencyPercent = efficiency,
            configSnippet = snippet
        )
    }

    // ======================== #87: VLAN Network Segmentation Planner ========================

    fun buildVlanSegmentationPlan(baseFamily: String = "192.168"): VlanPlanReport {
        val prefix = when {
            baseFamily.startsWith("10.") -> "10.10"
            baseFamily.startsWith("172.") -> "172.16"
            else -> "192.168"
        }
        val segments = listOf(
            VlanSegmentEntry(
                vlanId = 10,
                nameKey = "TRUSTED",
                cidr = "$prefix.10.0/24",
                gatewayIp = "$prefix.10.1",
                dhcpRange = "$prefix.10.50–220",
                clientIsolation = false,
                firewallPolicy = "Allow WAN + Established/Related to IoT & Cameras"
            ),
            VlanSegmentEntry(
                vlanId = 20,
                nameKey = "IOT",
                cidr = "$prefix.20.0/24",
                gatewayIp = "$prefix.20.1",
                dhcpRange = "$prefix.20.50–240",
                clientIsolation = true,
                firewallPolicy = "Block RFC1918 LAN; Allow WAN + mDNS reflector only"
            ),
            VlanSegmentEntry(
                vlanId = 30,
                nameKey = "GUEST",
                cidr = "$prefix.30.0/24",
                gatewayIp = "$prefix.30.1",
                dhcpRange = "$prefix.30.50–240",
                clientIsolation = true,
                firewallPolicy = "Strict Client Isolation; WAN DNS/HTTP/HTTPS only"
            ),
            VlanSegmentEntry(
                vlanId = 40,
                nameKey = "CAMERAS",
                cidr = "$prefix.40.0/24",
                gatewayIp = "$prefix.40.1",
                dhcpRange = "$prefix.40.20–100",
                clientIsolation = true,
                firewallPolicy = "Zero WAN Internet; Local NVR/Home Assistant pull only"
            ),
            VlanSegmentEntry(
                vlanId = 99,
                nameKey = "MGMT",
                cidr = "$prefix.99.0/28",
                gatewayIp = "$prefix.99.1",
                dhcpRange = "$prefix.99.5–12 (Static)",
                clientIsolation = false,
                firewallPolicy = "Admin SSH/HTTPS/WinBox from Trusted Admin IPs only"
            )
        )
        return VlanPlanReport(baseNetworkFamily = prefix, segments = segments)
    }

    // ======================== #88: 5G NR / LTE PCI Mod-3 / Mod-6 / Mod-30 & Pilot Pollution ========================

    fun analyzePciCollisionsAndPilotPollution(
        serving: CellTowerSnapshot?,
        neighbors: List<NeighborCellSnapshot>
    ): PciInterferenceReport {
        if (serving == null || serving.pciOrPsc < 0) {
            return PciInterferenceReport(
                servingPci = -1,
                servingBand = "—",
                sameLayerNeighborCount = 0,
                exactCollisions = 0,
                mod3Collisions = 0,
                mod6Collisions = 0,
                mod30Collisions = 0,
                pilotPollutionDetected = false,
                strongCompetingCells = 0,
                cleanlinessScore = 100,
                grade = SignalGrade.A_PLUS,
                findings = emptyList()
            )
        }

        val sPci = serving.pciOrPsc
        val sRsrp = serving.rsrpDbm ?: serving.primarySignalDbm
        // Same frequency layer: require exact ARFCN match whenever both ARFCNs are known;
        // fall back to generation + band ONLY when ARFCN is unavailable (<= 0).
        val sameLayer = neighbors.filter { n ->
            n.pciOrPsc >= 0 && if (serving.earfcnOrArfcn > 0 && n.earfcnOrArfcn > 0) {
                n.earfcnOrArfcn == serving.earfcnOrArfcn
            } else {
                n.generation == serving.generation && n.bandName == serving.bandInfo.bandName
            }
        }

        val findings = mutableListOf<PciCollisionFinding>()
        var exact = 0
        var mod3 = 0
        var mod6 = 0
        var mod30 = 0
        var strongCompeting = 0

        for (n in sameLayer) {
            val delta = n.rsrpOrRssiDbm - sRsrp
            // Competing neighbor within 6 dB of serving RSRP (and above -108 dBm) contributes to pilot pollution
            if (n.rsrpOrRssiDbm >= -108 && abs(delta) <= 6) {
                strongCompeting++
            }
            val nPci = n.pciOrPsc
            if (nPci == sPci) {
                exact++
                findings += PciCollisionFinding(nPci, n.bandName, n.rsrpOrRssiDbm, delta, PciCollisionType.EXACT_COLLISION)
            } else if ((nPci % 3) == (sPci % 3)) {
                // Note: mod-6 and mod-30 mathematically imply mod-3, so check nested sub-collisions cleanly
                mod3++
                findings += PciCollisionFinding(nPci, n.bandName, n.rsrpOrRssiDbm, delta, PciCollisionType.MOD_3_PSS_COLLISION)
                if ((nPci % 6) == (sPci % 6)) {
                    mod6++
                    findings += PciCollisionFinding(nPci, n.bandName, n.rsrpOrRssiDbm, delta, PciCollisionType.MOD_6_MIMO_COLLISION)
                }
                if ((nPci % 30) == (sPci % 30)) {
                    mod30++
                    findings += PciCollisionFinding(nPci, n.bandName, n.rsrpOrRssiDbm, delta, PciCollisionType.MOD_30_UL_DMRS_COLLISION)
                }
            }
        }

        val pilotPollution = strongCompeting >= 3
        var score = 100
        score -= exact * 35
        score -= mod3 * 16
        score -= mod6 * 6
        score -= mod30 * 5
        if (pilotPollution) score -= 22
        val clamped = score.coerceIn(0, 100)

        return PciInterferenceReport(
            servingPci = sPci,
            servingBand = serving.bandInfo.bandName,
            sameLayerNeighborCount = sameLayer.size,
            exactCollisions = exact,
            mod3Collisions = mod3,
            mod6Collisions = mod6,
            mod30Collisions = mod30,
            pilotPollutionDetected = pilotPollution,
            strongCompetingCells = strongCompeting,
            cleanlinessScore = clamped,
            grade = RfFrequencyDecoder.gradeFromScore(clamped),
            findings = findings.sortedBy { it.collisionType.ordinal }
        )
    }

    // ======================== #89: Cellular Downgrade & Cell-Site Simulator Heuristic Monitor ========================

    /**
     * Non-root Android cellular security anomaly heuristics (inspired by EFF Rayhunter / SnoopSnitch):
     * Explicitly operates on public Android Telephony telemetry and clearly flags that definitive
     * baseband NAS/RRC IMSI-catcher verification is impossible without root/external modem hardware.
     */
    fun analyzeCellSecurityAnomalies(
        serving: CellTowerSnapshot?,
        neighbors: List<NeighborCellSnapshot>,
        towerLocation: CellTowerLocation?,
        recentSamples: List<RfSampleEntity>,
        recentEvents: List<RfEventEntity>
    ): CellAnomalyReport {
        val indicators = mutableListOf<CellAnomalyIndicator>()
        var score = 100

        // 1. Forced 2G GSM downgrade detection
        if (serving?.generation == CellGeneration.GSM_2G) {
            val hadModernBefore = recentSamples.any {
                it.cellGeneration in setOf("5G SA", "5G NSA", "4G LTE")
            }
            indicators += CellAnomalyIndicator(
                code = CellAnomalyCode.FORCED_2G_DOWNGRADE,
                severity = if (hadModernBefore) RiskSeverity.CRITICAL else RiskSeverity.HIGH,
                detail = if (hadModernBefore) {
                    "Dropped from 4G/5G to unauthenticated 2G GSM (MCC ${serving.mcc}/MNC ${serving.mnc}, LAC ${serving.tacOrLac})"
                } else {
                    "Currently latched on legacy 2G GSM (lacks mutual tower authentication)"
                }
            )
            score -= if (hadModernBefore) 40 else 25
        }

        // 2. Strong Unknown / Unresolved Cell Tower with tiny Timing Advance
        if (serving != null && serving.ci > 0) {
            val strongSig = serving.primarySignalDbm >= -72
            val unresolved = towerLocation == null
            val tinyTa = serving.timingAdvance != null && serving.timingAdvance <= 1
            if (strongSig && unresolved) {
                indicators += CellAnomalyIndicator(
                    code = CellAnomalyCode.STRONG_UNKNOWN_TOWER,
                    severity = if (tinyTa) RiskSeverity.HIGH else RiskSeverity.MEDIUM,
                    detail = "Very strong signal (${serving.primarySignalDbm} dBm${if (tinyTa) ", TA=${serving.timingAdvance}" else ""}) from tower CI ${serving.ci} not found in local/BeaconDB cache"
                )
                score -= if (tinyTa) 22 else 12
            }
        }

        // 3. Zero-Neighbor Isolation on strong 4G/5G serving cell
        if (serving != null &&
            serving.generation in setOf(CellGeneration.LTE_4G, CellGeneration.NR_5G_SA, CellGeneration.NR_5G_NSA) &&
            serving.primarySignalDbm >= -80 &&
            neighbors.isEmpty()
        ) {
            indicators += CellAnomalyIndicator(
                code = CellAnomalyCode.ZERO_NEIGHBOR_ISOLATION,
                severity = RiskSeverity.MEDIUM,
                detail = "Strong serving cell (${serving.primarySignalDbm} dBm) reports 0 neighbor cells (may indicate isolated indoor femtocell or rogue beacon)"
            )
            score -= 12
        }

        // 4. Rapid TAC / LAC cycling within recent 10-minute window
        val nowMs = recentSamples.maxOfOrNull { it.timestampMs } ?: System.currentTimeMillis()
        val windowSamples = recentSamples.filter { nowMs - it.timestampMs <= 600_000L }
        val distinctTacs = windowSamples.mapNotNull { it.cellTac?.takeIf { t -> t > 0 } }.distinct()
        if (distinctTacs.size >= 4) {
            indicators += CellAnomalyIndicator(
                code = CellAnomalyCode.RAPID_TAC_CYCLING,
                severity = RiskSeverity.HIGH,
                detail = "${distinctTacs.size} distinct TAC/LAC areas observed within 10 min (${distinctTacs.take(5).joinToString()})"
            )
            score -= 20
        }

        // 5. Impossible GPS velocity jump between consecutive geolocated samples (> 280 km/h while stationary/ground)
        val geoChrono = windowSamples
            .filter { it.latitude != null && it.longitude != null }
            .sortedBy { it.timestampMs }
        for (i in 1 until geoChrono.size) {
            val prev = geoChrono[i - 1]
            val cur = geoChrono[i]
            val dtSec = (cur.timestampMs - prev.timestampMs) / 1000.0
            if (dtSec in 2.0..120.0 && prev.cellCi != cur.cellCi) {
                val distM = CellTowerTriangulator.haversineDistanceMeters(
                    prev.latitude!!, prev.longitude!!, cur.latitude!!, cur.longitude!!
                )
                val kmh = (distM / dtSec) * 3.6
                if (kmh > 280.0 && distM > 1500.0) {
                    indicators += CellAnomalyIndicator(
                        code = CellAnomalyCode.IMPOSSIBLE_VELOCITY_JUMP,
                        severity = RiskSeverity.MEDIUM,
                        detail = "Implied jump of ${"%.1f".format(Locale.US, distM / 1000.0)} km in ${dtSec.toInt()}s (${kmh.toInt()} km/h)"
                    )
                    score -= 15
                    break
                }
            }
        }

        // Also check recent GEN_CHANGE events dropping to 2G
        val recent2gEvent = recentEvents.any {
            it.category == "GEN_CHANGE" &&
                nowMs - it.timestampMs <= 3_600_000L &&
                it.details.contains("→ 2G")
        }
        if (recent2gEvent && indicators.none { it.code == CellAnomalyCode.FORCED_2G_DOWNGRADE }) {
            indicators += CellAnomalyIndicator(
                code = CellAnomalyCode.FORCED_2G_DOWNGRADE,
                severity = RiskSeverity.HIGH,
                detail = "Recent handoff event logged a drop to 2G within the last hour"
            )
            score -= 22
        }

        val clamped = score.coerceIn(0, 100)
        val risk = when {
            clamped < 55 || indicators.any { it.severity == RiskSeverity.CRITICAL } -> AnomalyRiskLevel.HIGH
            clamped < 85 || indicators.isNotEmpty() -> AnomalyRiskLevel.ELEVATED
            else -> AnomalyRiskLevel.LOW
        }

        return CellAnomalyReport(
            riskLevel = risk,
            score = clamped,
            grade = RfFrequencyDecoder.gradeFromScore(clamped),
            indicators = indicators,
            nonRootLimitationApplied = true
        )
    }

    // ======================== #90: Directional Antenna Downtilt & Radio Horizon Calculator ========================

    fun computeAntennaDowntilt(
        towerHeightMeters: Double,
        ueHeightMeters: Double,
        distanceKm: Double,
        verticalBeamwidthDeg: Double = 8.0
    ): AntennaDowntiltResult? {
        if (!towerHeightMeters.isFinite() || !ueHeightMeters.isFinite() ||
            !distanceKm.isFinite() || !verticalBeamwidthDeg.isFinite() ||
            towerHeightMeters <= 0.0 || ueHeightMeters < 0.0 || distanceKm <= 0.02 ||
            verticalBeamwidthDeg !in 1.0..90.0
        ) {
            return null
        }
        val distM = distanceKm * 1000.0
        val deltaH = towerHeightMeters - ueHeightMeters
        val tiltRad = atan(deltaH / distM)
        val tiltDeg = Math.toDegrees(tiltRad)
        val halfBw = verticalBeamwidthDeg / 2.0

        // Radio horizon with standard 4/3 effective Earth radius (k=4/3): d_km = 4.12 * (sqrt(h1) + sqrt(h2))
        val radioHorizonKm = 4.12 * (sqrt(towerHeightMeters) + sqrt(ueHeightMeters.coerceAtLeast(0.1)))
        val horizonMeters = (radioHorizonKm * 1000.0).coerceAtLeast(100.0)
        // Earth curvature bulge at midpoint (effective radius Re*4/3 = 8495 km): h_bulge = d^2 / (8 * Re_eff)
        val earthBulgeM = (distM * distM) / (8.0 * 8_495_000.0)

        val innerFootprint: Double
        val outerFootprint: Double
        if (deltaH > 0.0) {
            val innerAngleDeg = (tiltDeg + halfBw).coerceIn(0.5, 89.0)
            innerFootprint = (deltaH / tan(Math.toRadians(innerAngleDeg))).coerceIn(0.0, horizonMeters)
            val rawOuterAngle = tiltDeg - halfBw
            outerFootprint = if (rawOuterAngle <= 0.05) {
                // Upper -3 dB ray points at or above the horizon -> footprint extends to radio horizon
                horizonMeters
            } else {
                (deltaH / tan(Math.toRadians(rawOuterAngle))).coerceIn(innerFootprint, horizonMeters)
            }
        } else {
            // UE is at or above tower elevation (negative uptilt / 0°): beam illuminates outward to horizon
            innerFootprint = 0.0
            outerFootprint = horizonMeters
        }

        return AntennaDowntiltResult(
            optimalDowntiltDeg = tiltDeg,
            innerFootprintMeters = innerFootprint,
            outerFootprintMeters = outerFootprint,
            radioHorizonKm = radioHorizonKm,
            earthBulgeMeters = earthBulgeM,
            isWithinRadioHorizon = distanceKm <= radioHorizonKm
        )
    }

    // ======================== #91: 5G NR / LTE Thermal Link-Budget & Modulation Margin ========================

    fun computeCellThermalLinkBudget(serving: CellTowerSnapshot): CellThermalLinkBudgetResult {
        val bwMhz = (serving.bandwidthKhz?.toDouble()?.div(1000.0))?.takeIf { it >= 1.4 } ?: when (serving.generation) {
            CellGeneration.NR_5G_SA, CellGeneration.NR_5G_NSA -> 40.0
            CellGeneration.LTE_4G -> 20.0
            CellGeneration.WCDMA_3G -> 5.0
            else -> 0.2
        }
        // Standard UE receiver noise figure ~ 7 dB
        val thermalNoise = -174.0 + 10.0 * log10(bwMhz * 1_000_000.0) + 7.0
        val rsrp = serving.rsrpDbm ?: serving.primarySignalDbm
        val rsrq = serving.rsrqDb
        val sinr = serving.sinrDb

        // Estimate wideband RSSI from RSRP & RSRQ: RSSI = RSRP - RSRQ + 10*log10(N_RB)
        val nRb = (bwMhz * 5.0).coerceAtLeast(6.0)
        val estRssi = if (rsrq != null && serving.rsrpDbm != null) {
            serving.rsrpDbm - rsrq + 10.0 * log10(nRb)
        } else {
            serving.rssiDbm?.toDouble()
        }
        val interferencePlusNoise = if (sinr != null) rsrp - sinr.toDouble() else null

        val effSinr = sinr?.toDouble() ?: ((rsrp + 115) * 0.6)
        val (activeMod, nextMod, nextSinrThreshold) = when {
            effSinr >= 20.0 -> Triple("256-QAM (Peak)", "Max Tier Reached", null)
            effSinr >= 13.0 -> Triple("64-QAM", "256-QAM", 20.0)
            effSinr >= 6.0 -> Triple("16-QAM", "64-QAM", 13.0)
            else -> Triple("QPSK (Robust)", "16-QAM", 6.0)
        }
        val gainNeeded = nextSinrThreshold?.let { (it - effSinr).coerceAtLeast(0.0) }
        val fadeMargin = (rsrp - (-115)).toDouble()
        val score = RfFrequencyDecoder.cellQualityScore(serving.rsrpDbm ?: serving.rssiDbm, serving.sinrDb)

        return CellThermalLinkBudgetResult(
            bandwidthMhz = bwMhz,
            thermalNoiseFloorDbm = thermalNoise,
            estimatedRssiDbm = estRssi,
            interferencePlusNoiseDbm = interferencePlusNoise,
            activeModulation = activeMod,
            nextModulationTarget = nextMod,
            sinrGainNeededDb = gainNeeded,
            fadeMarginToDropDb = fadeMargin,
            grade = RfFrequencyDecoder.gradeFromScore(score)
        )
    }
}
