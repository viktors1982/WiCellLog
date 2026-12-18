package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.ChannelScore
import com.wicelllog.analyzer.data.model.MeshGroup
import com.wicelllog.analyzer.data.model.RogueApFinding
import com.wicelllog.analyzer.data.model.RogueApFindingType
import com.wicelllog.analyzer.data.model.SecurityAuditSummary
import com.wicelllog.analyzer.data.model.WifiBand
import com.wicelllog.analyzer.data.model.WifiScanAp
import com.wicelllog.analyzer.data.model.WifiSecurityLevel
import kotlin.math.abs

/**
 * Pure-Kotlin Wi-Fi spectrum congestion engine, channel recommender,
 * security auditor, rogue/evil-twin AP detector, and mesh group classifier.
 */
object WifiSpectrumAnalyzer {

    private val channels24Ghz = (1..13).toList()
    private val channels5Ghz = listOf(
        36, 40, 44, 48, 52, 56, 60, 64,
        100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
        149, 153, 157, 161, 165
    )
    // Primary 20 MHz PSC (Preferred Scanning Channels) in 6 GHz
    private val channels6GhzPsc = listOf(5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229)

    fun parseSecurity(capabilities: String): WifiSecurityLevel {
        val caps = capabilities.uppercase()
        return when {
            caps.contains("SAE") && (caps.contains("PSK") || caps.contains("WPA2")) -> WifiSecurityLevel.WPA2_WPA3
            caps.contains("SAE") -> WifiSecurityLevel.WPA3_SAE
            caps.contains("SUITE_B") || caps.contains("EAP_WPA3") -> WifiSecurityLevel.WPA3_ENTERPRISE
            caps.contains("OWE") -> WifiSecurityLevel.OWE
            caps.contains("WPA2") && caps.contains("EAP") -> WifiSecurityLevel.WPA2_ENTERPRISE
            caps.contains("WPA2") || caps.contains("RSN") -> WifiSecurityLevel.WPA2_PSK
            caps.contains("WPA") -> WifiSecurityLevel.WPA_PSK
            caps.contains("WEP") -> WifiSecurityLevel.WEP
            caps.contains("ESS") || caps.isBlank() -> WifiSecurityLevel.OPEN
            else -> WifiSecurityLevel.UNKNOWN
        }
    }

    fun hasWps(capabilities: String): Boolean = capabilities.uppercase().contains("WPS")

    /**
     * Scores candidate channels in [band] from 0 (heavily congested) to 100 (clean spectrum)
     * taking into account co-channel and adjacent-channel overlap weighted by AP RSSI.
     */
    fun scoreChannels(aps: List<WifiScanAp>, band: WifiBand): List<ChannelScore> {
        val candidates = when (band) {
            WifiBand.BAND_2_4_GHZ -> channels24Ghz
            WifiBand.BAND_5_GHZ -> channels5Ghz
            WifiBand.BAND_6_GHZ -> channels6GhzPsc
            WifiBand.UNKNOWN -> return emptyList()
        }
        val bandAps = aps.filter { it.band == band }

        val rawScores = candidates.map { ch ->
            val centerFreq = RfFrequencyDecoder.wifiFrequencyFromChannel(band, ch)
            var penalty = 0.0
            var overlappingCount = 0
            var strongestDbm: Int? = null

            for (ap in bandAps) {
                val apCenter = if (ap.centerFreq0Mhz > 0) ap.centerFreq0Mhz else ap.frequencyMhz
                val halfSpan = (ap.channelWidthMhz.coerceAtLeast(20) / 2.0) + 10.0
                val deltaMhz = abs(centerFreq - apCenter).toDouble()

                if (deltaMhz < halfSpan) {
                    overlappingCount++
                    if (strongestDbm == null || ap.rssiDbm > strongestDbm) {
                        strongestDbm = ap.rssiDbm
                    }
                    // Stronger signals create exponentially higher interference penalty
                    val signalWeight = ((ap.rssiDbm + 100).coerceIn(5, 70)) / 70.0
                    val overlapFactor = (1.0 - (deltaMhz / halfSpan)).coerceIn(0.15, 1.0)
                    // Adjacent-channel overlap on 2.4 GHz is worse than co-channel CSMA sharing
                    val adjacentMultiplier = if (band == WifiBand.BAND_2_4_GHZ && deltaMhz in 1.0..19.0) 1.35 else 1.0
                    penalty += 32.0 * signalWeight * overlapFactor * adjacentMultiplier
                }
            }

            // Prefer non-overlapping 1, 6, 11 slightly on 2.4 GHz
            val nonStandardPenalty = if (band == WifiBand.BAND_2_4_GHZ && ch !in setOf(1, 6, 11)) 8.0 else 0.0
            val score = (100.0 - penalty - nonStandardPenalty).toInt().coerceIn(0, 100)

            ChannelScore(
                band = band,
                channel = ch,
                frequencyMhz = centerFreq,
                score = score,
                overlappingApCount = overlappingCount,
                strongestInterfererDbm = strongestDbm,
                recommended = false
            )
        }

        val bestScore = rawScores.maxOfOrNull { it.score } ?: 0
        val topChannels = rawScores
            .filter { it.score >= (bestScore - 5).coerceAtLeast(0) }
            .sortedByDescending { it.score }
            .take(3)
            .map { it.channel }
            .toSet()

        return rawScores.map { it.copy(recommended = it.channel in topChannels) }
    }

    /**
     * Audits scanned APs for weak encryption, WPS exposure, hidden SSIDs,
     * mesh groups, and potential Evil Twin / Rogue AP anomalies.
     */
    fun auditSecurity(aps: List<WifiScanAp>): SecurityAuditSummary {
        var wpa3 = 0
        var wpa2 = 0
        var weakOrOpen = 0
        var wps = 0
        var hidden = 0

        for (ap in aps) {
            when (ap.security) {
                WifiSecurityLevel.WPA3_SAE, WifiSecurityLevel.WPA3_ENTERPRISE,
                WifiSecurityLevel.WPA2_WPA3, WifiSecurityLevel.OWE -> wpa3++
                WifiSecurityLevel.WPA2_PSK, WifiSecurityLevel.WPA2_ENTERPRISE -> wpa2++
                WifiSecurityLevel.WPA_PSK, WifiSecurityLevel.WEP, WifiSecurityLevel.OPEN -> weakOrOpen++
                WifiSecurityLevel.UNKNOWN -> Unit
            }
            if (ap.hasWps) wps++
            if (ap.isHidden) hidden++
        }

        val rogueFindings = mutableListOf<RogueApFinding>()
        val meshGroups = mutableListOf<MeshGroup>()

        val bySsid = aps.filter { !it.isHidden && it.ssid.isNotBlank() }.groupBy { it.ssid }
        for ((ssid, group) in bySsid) {
            if (group.size >= 2) {
                meshGroups += MeshGroup(
                    ssid = ssid,
                    apCount = group.size,
                    bands = group.map { it.band }.toSet(),
                    strongestRssiDbm = group.maxOf { it.rssiDbm },
                    bssids = group.map { it.bssid }
                )

                // Check for Evil Twin: same SSID mixing OPEN/WEP with WPA2/WPA3!
                val hasStrong = group.any {
                    it.security in setOf(
                        WifiSecurityLevel.WPA2_PSK,
                        WifiSecurityLevel.WPA2_ENTERPRISE,
                        WifiSecurityLevel.WPA2_WPA3,
                        WifiSecurityLevel.WPA3_SAE,
                        WifiSecurityLevel.WPA3_ENTERPRISE
                    )
                }
                val hasOpenOrWeak = group.any {
                    it.security in setOf(WifiSecurityLevel.OPEN, WifiSecurityLevel.WEP, WifiSecurityLevel.WPA_PSK)
                }
                if (hasStrong && hasOpenOrWeak) {
                    rogueFindings += RogueApFinding(
                        ssid = ssid,
                        reason = "Mixed encryption on same SSID (secure AP + Open/WEP/WPA AP) — possible Evil Twin",
                        severity = "HIGH",
                        affectedBssids = group.map { it.bssid },
                        type = RogueApFindingType.MIXED_ENCRYPTION
                    )
                }

                // Check for mixed hardware vendors broadcasting the exact same SSID
                val knownVendors = group.map { it.vendor }
                    .filter { it.isNotBlank() && !it.startsWith("Unknown") && !it.startsWith("Randomized") }
                    .toSet()
                if (knownVendors.size >= 2) {
                    val vendorList = knownVendors.sorted()
                    rogueFindings += RogueApFinding(
                        ssid = ssid,
                        reason = "Multiple OUI vendors (${vendorList.joinToString(", ")}) broadcasting identical SSID",
                        severity = "MEDIUM",
                        affectedBssids = group.map { it.bssid },
                        type = RogueApFindingType.MULTIPLE_VENDORS,
                        vendors = vendorList
                    )
                }
            }
        }

        // Flag WEP & WPS exposures explicitly
        aps.filter { it.security == WifiSecurityLevel.WEP }.forEach { ap ->
            rogueFindings += RogueApFinding(
                ssid = ap.ssid.ifBlank { "<Hidden>" },
                reason = "Deprecated WEP encryption is trivially crackable",
                severity = "HIGH",
                affectedBssids = listOf(ap.bssid),
                type = RogueApFindingType.DEPRECATED_WEP
            )
        }

        return SecurityAuditSummary(
            totalAps = aps.size,
            wpa3Count = wpa3,
            wpa2Count = wpa2,
            weakOrOpenCount = weakOrOpen,
            wpsEnabledCount = wps,
            hiddenSsidCount = hidden,
            rogueFindings = rogueFindings,
            meshGroups = meshGroups.sortedByDescending { it.apCount }
        )
    }
}
