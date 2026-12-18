package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.IndoorPropagationResult
import com.wicelllog.analyzer.data.model.IndoorWallMaterial
import com.wicelllog.analyzer.data.model.InterferenceBreakdown
import com.wicelllog.analyzer.data.model.OptimizationRecommendation
import com.wicelllog.analyzer.data.model.RecommendationPriority
import com.wicelllog.analyzer.data.model.StickyClientReport
import com.wicelllog.analyzer.data.model.StickyClientStatus
import com.wicelllog.analyzer.data.model.WifiAdvisorCode
import com.wicelllog.analyzer.data.model.WifiBand
import com.wicelllog.analyzer.data.model.WifiConnectionInfo
import com.wicelllog.analyzer.data.model.WifiOptimizationReport
import com.wicelllog.analyzer.data.model.WifiScanAp
import com.wicelllog.analyzer.data.model.WifiSecurityLevel
import kotlin.math.abs
import kotlin.math.log10
import kotlin.math.pow

/**
 * Pure-Kotlin Enterprise Wi-Fi Optimization & Propagation Engine powering v3.0 features:
 * - #45: QBSS / BSS Load airtime congestion integration
 * - #46: Sticky-Client, Band-Steering & CCI vs ACI Interference Analyzer
 * - #48: 6 GHz PSC & Multi-Band Actionable Router Tuning Advisor
 * - #49: ITU-R P.1238 Multi-Wall Indoor Propagation & Distance Estimator
 */
object WifiOptimizerEngine {

    /**
     * Analyzes the connected Wi-Fi AP against all scanned neighbor APs to detect:
     * - Co-Channel Interference (CCI) vs. destructive Adjacent-Channel Interference (ACI)
     * - Sticky-Client conditions (holding onto a weak/congested AP when a stronger sibling exists)
     * - Band-Steering opportunities (stuck on 2.4 GHz while same-SSID 5/6 GHz is usable)
     */
    fun analyzeStickyClientAndInterference(
        connected: WifiConnectionInfo,
        aps: List<WifiScanAp>
    ): StickyClientReport {
        if (!connected.isConnected || connected.bssid.isBlank()) {
            return StickyClientReport(
                status = StickyClientStatus.NOT_CONNECTED,
                currentBssid = "",
                currentBand = WifiBand.UNKNOWN,
                currentChannel = 0,
                currentRssiDbm = -127
            )
        }

        val currentAp = aps.firstOrNull { it.bssid.equals(connected.bssid, ignoreCase = true) }
        val curCenterFreq = currentAp?.centerFreq0Mhz?.takeIf { it > 0 } ?: connected.frequencyMhz
        val curWidth = (currentAp?.channelWidthMhz ?: connected.channelWidthMhz).coerceAtLeast(20)
        val curRssi = connected.rssiDbm

        // Classify other APs in the same band as Co-Channel (CCI) or Adjacent-Channel (ACI)
        var coCount = 0
        var adjCount = 0
        var strongestCo: Int? = null
        var strongestAdj: Int? = null

        for (ap in aps) {
            if (ap.bssid.equals(connected.bssid, ignoreCase = true)) continue
            if (ap.band != connected.band) continue
            val apCenter = if (ap.centerFreq0Mhz > 0) ap.centerFreq0Mhz else ap.frequencyMhz
            val apWidth = ap.channelWidthMhz.coerceAtLeast(20)
            val deltaMhz = abs(curCenterFreq - apCenter)
            val combinedHalfSpan = (curWidth + apWidth) / 2.0

            if (ap.channel == connected.channel || deltaMhz == 0) {
                coCount++
                if (strongestCo == null || ap.rssiDbm > strongestCo) strongestCo = ap.rssiDbm
            } else if (deltaMhz < combinedHalfSpan) {
                adjCount++
                if (strongestAdj == null || ap.rssiDbm > strongestAdj) strongestAdj = ap.rssiDbm
            }
        }

        val interference = InterferenceBreakdown(
            coChannelCount = coCount,
            adjacentChannelCount = adjCount,
            strongestCoChannelDbm = strongestCo,
            strongestAdjacentDbm = strongestAdj,
            qbssUtilizationPct = currentAp?.qbssChannelUtilizationPct,
            qbssStations = currentAp?.qbssStationCount
        )

        // Find sibling APs sharing the exact same SSID (different BSSID)
        val siblings = if (connected.ssid.isNotBlank() && !connected.ssid.startsWith("Hidden")) {
            aps.filter {
                !it.bssid.equals(connected.bssid, ignoreCase = true) &&
                    it.ssid.equals(connected.ssid, ignoreCase = false)
            }
        } else {
            emptyList()
        }

        val strongestSibling = siblings.maxByOrNull { it.rssiDbm }
        val usableHigherBandSibling = if (connected.band == WifiBand.BAND_2_4_GHZ) {
            siblings
                .filter { (it.band == WifiBand.BAND_5_GHZ || it.band == WifiBand.BAND_6_GHZ) && it.rssiDbm >= -72 }
                .maxByOrNull { it.rssiDbm }
        } else {
            null
        }

        val qbssUtil = currentAp?.qbssChannelUtilizationPct
        val siblingGain = strongestSibling?.let { it.rssiDbm - curRssi } ?: 0

        // Priority 1: Sticky client — weak RSSI or huge +10 dB gain available on sibling
        if (strongestSibling != null && ((curRssi <= -72 && siblingGain >= 8) || siblingGain >= 12)) {
            return StickyClientReport(
                status = StickyClientStatus.STICKY_CLIENT_DETECTED,
                currentBssid = connected.bssid,
                currentBand = connected.band,
                currentChannel = connected.channel,
                currentRssiDbm = curRssi,
                betterCandidateBssid = strongestSibling.bssid,
                betterCandidateBand = strongestSibling.band,
                betterCandidateChannel = strongestSibling.channel,
                betterCandidateRssiDbm = strongestSibling.rssiDbm,
                gainDb = siblingGain,
                interference = interference
            )
        }

        // Priority 2: Congested QBSS airtime (>70%) while a genuinely cleaner sibling exists
        if (qbssUtil != null && qbssUtil >= 70) {
            val cleanerSibling = siblings
                .filter { sib ->
                    val sibUtil = sib.qbssChannelUtilizationPct
                    sib.rssiDbm >= -75 && (
                        (sibUtil != null && sibUtil <= qbssUtil - 20) ||
                            (sibUtil == null && (sib.band != connected.band || sib.channel != connected.channel) && sib.rssiDbm >= -70)
                        )
                }
                .maxByOrNull { it.rssiDbm }
            if (cleanerSibling != null) {
                return StickyClientReport(
                    status = StickyClientStatus.CONGESTED_AP_ROAM_RECOMMENDED,
                    currentBssid = connected.bssid,
                    currentBand = connected.band,
                    currentChannel = connected.channel,
                    currentRssiDbm = curRssi,
                    betterCandidateBssid = cleanerSibling.bssid,
                    betterCandidateBand = cleanerSibling.band,
                    betterCandidateChannel = cleanerSibling.channel,
                    betterCandidateRssiDbm = cleanerSibling.rssiDbm,
                    gainDb = cleanerSibling.rssiDbm - curRssi,
                    interference = interference
                )
            }
        }

        // Priority 3: Band steering opportunity (stuck on 2.4 GHz while 5/6 GHz same-SSID is strong)
        if (usableHigherBandSibling != null) {
            return StickyClientReport(
                status = StickyClientStatus.BAND_STEERING_AVAILABLE,
                currentBssid = connected.bssid,
                currentBand = connected.band,
                currentChannel = connected.channel,
                currentRssiDbm = curRssi,
                betterCandidateBssid = usableHigherBandSibling.bssid,
                betterCandidateBand = usableHigherBandSibling.band,
                betterCandidateChannel = usableHigherBandSibling.channel,
                betterCandidateRssiDbm = usableHigherBandSibling.rssiDbm,
                gainDb = usableHigherBandSibling.rssiDbm - curRssi,
                interference = interference
            )
        }

        return StickyClientReport(
            status = StickyClientStatus.OPTIMAL,
            currentBssid = connected.bssid,
            currentBand = connected.band,
            currentChannel = connected.channel,
            currentRssiDbm = curRssi,
            interference = interference
        )
    }

    /**
     * Generates a prioritized, concrete Wi-Fi optimization report (0..100) for the active Wi-Fi link
     * covering 2.4 GHz channel width/1-6-11 hygiene, 5 GHz DFS avoidance, 6 GHz PSC compliance,
     * QBSS airtime saturation, sticky-client/band-steering, 802.11k/v/r mesh roaming, PMF & WPS.
     */
    fun buildWifiOptimizationPlan(
        connected: WifiConnectionInfo,
        aps: List<WifiScanAp>
    ): WifiOptimizationReport {
        if (!connected.isConnected) {
            return WifiOptimizationReport(
                score = 0,
                grade = RfFrequencyDecoder.gradeFromScore(0),
                is6GhzPscCompliant = null,
                recommendedChannel = null,
                recommendedChannelScore = null,
                recommendations = emptyList()
            )
        }

        val currentAp = aps.firstOrNull {
            connected.bssid.isNotBlank() && it.bssid.equals(connected.bssid, ignoreCase = true)
        }
        val sticky = analyzeStickyClientAndInterference(connected, aps)
        // Exclude the connected AP itself so the user's own router never penalizes its own channel
        val externalAps = aps.filterNot {
            connected.bssid.isNotBlank() && it.bssid.equals(connected.bssid, ignoreCase = true)
        }
        val scores = WifiSpectrumAnalyzer.scoreChannels(externalAps, connected.band)
        val bestChannel = scores.maxByOrNull { it.score }
        val currentChannelScore = scores.firstOrNull { it.channel == connected.channel }?.score

        val recs = mutableListOf<OptimizationRecommendation>()
        var score = 100

        // 1. Weak encryption (match WifiSecurityLevel.label first; never treat blank securityLabel as OPEN)
        val sec = currentAp?.security ?: resolveSecurityLabel(connected.securityLabel)
        if (sec in setOf(WifiSecurityLevel.OPEN, WifiSecurityLevel.WEP, WifiSecurityLevel.WPA_PSK)) {
            recs += OptimizationRecommendation(
                code = WifiAdvisorCode.WEAK_ENCRYPTION,
                priority = RecommendationPriority.CRITICAL,
                detailArg1 = sec.label
            )
            score -= 28
        }

        // 2. WPS enabled
        if (currentAp?.hasWps == true) {
            recs += OptimizationRecommendation(
                code = WifiAdvisorCode.WPS_ENABLED,
                priority = RecommendationPriority.HIGH
            )
            score -= 12
        }

        // 3. 2.4 GHz channel hygiene (40 MHz channel hogging & non-1/6/11 overlapping channels)
        if (connected.band == WifiBand.BAND_2_4_GHZ) {
            if (connected.channelWidthMhz >= 40) {
                recs += OptimizationRecommendation(
                    code = WifiAdvisorCode.BAND_24_WIDE_40MHZ,
                    priority = RecommendationPriority.HIGH,
                    detailArg1 = "${connected.channelWidthMhz} MHz"
                )
                score -= 14
            }
            if (connected.channel !in setOf(1, 6, 11) && connected.channel > 0) {
                val best24 = scores.filter { it.channel in setOf(1, 6, 11) }.maxByOrNull { it.score }?.channel ?: 1
                recs += OptimizationRecommendation(
                    code = WifiAdvisorCode.BAND_24_NON_STANDARD_CHANNEL,
                    priority = RecommendationPriority.HIGH,
                    detailArg1 = connected.channel.toString(),
                    detailArg2 = best24.toString()
                )
                score -= 14
            }
        }

        // 4. 6 GHz PSC compliance
        val is6GhzPsc = if (connected.band == WifiBand.BAND_6_GHZ && connected.channel > 0) {
            val compliant = WifiIeDecoder.is6GhzPscChannel(connected.channel)
            if (!compliant) {
                val nearest = WifiIeDecoder.nearest6GhzPscChannel(connected.channel)
                recs += OptimizationRecommendation(
                    code = WifiAdvisorCode.BAND_6_NON_PSC_CHANNEL,
                    priority = RecommendationPriority.MEDIUM,
                    detailArg1 = connected.channel.toString(),
                    detailArg2 = nearest.toString()
                )
                score -= 10
            }
            compliant
        } else {
            null
        }

        // 5. 5 GHz DFS radar-sharing warning when a clean non-DFS channel exists
        if (connected.band == WifiBand.BAND_5_GHZ &&
            WifiIeDecoder.is5GhzDfsChannel(connected.band, connected.channel, connected.channelWidthMhz)
        ) {
            val bestNonDfs = scores
                .filter { !WifiIeDecoder.is5GhzDfsChannel(WifiBand.BAND_5_GHZ, it.channel) }
                .maxByOrNull { it.score }
            if (bestNonDfs != null && bestNonDfs.score >= 70) {
                recs += OptimizationRecommendation(
                    code = WifiAdvisorCode.BAND_5_DFS_ALTERNATIVE,
                    priority = RecommendationPriority.TIP,
                    detailArg1 = connected.channel.toString(),
                    detailArg2 = bestNonDfs.channel.toString()
                )
                score -= 5
            }
        }

        // 6. Better channel recommendation (when >= 20 pts cleaner, and not already flagged as 2.4 GHz non-1/6/11)
        val alreadyFlaggedNonStd24 = recs.any { it.code == WifiAdvisorCode.BAND_24_NON_STANDARD_CHANNEL }
        if (!alreadyFlaggedNonStd24 &&
            bestChannel != null && currentChannelScore != null &&
            bestChannel.channel != connected.channel &&
            bestChannel.score - currentChannelScore >= 20
        ) {
            recs += OptimizationRecommendation(
                code = WifiAdvisorCode.CHANNEL_CHANGE_RECOMMENDED,
                priority = RecommendationPriority.HIGH,
                detailArg1 = connected.channel.toString(),
                detailArg2 = "${bestChannel.channel} (${bestChannel.score}%)"
            )
            score -= 12
        }

        // 7. Adjacent-channel interference
        if (sticky.interference.adjacentChannelCount >= 2) {
            recs += OptimizationRecommendation(
                code = WifiAdvisorCode.HIGH_ADJACENT_INTERFERENCE,
                priority = RecommendationPriority.MEDIUM,
                detailArg1 = sticky.interference.adjacentChannelCount.toString()
            )
            score -= 10
        }

        // 8. QBSS Airtime Utilization saturation
        val qbssUtil = currentAp?.qbssChannelUtilizationPct
        if (qbssUtil != null && qbssUtil >= 65) {
            recs += OptimizationRecommendation(
                code = WifiAdvisorCode.HIGH_QBSS_AIRTIME_LOAD,
                priority = if (qbssUtil >= 80) RecommendationPriority.HIGH else RecommendationPriority.MEDIUM,
                detailArg1 = "$qbssUtil%",
                detailArg2 = (currentAp.qbssStationCount ?: 0).toString()
            )
            score -= if (qbssUtil >= 80) 16 else 9
        }

        // 9. Sticky Client & Band Steering
        when (sticky.status) {
            StickyClientStatus.STICKY_CLIENT_DETECTED,
            StickyClientStatus.CONGESTED_AP_ROAM_RECOMMENDED -> {
                recs += OptimizationRecommendation(
                    code = WifiAdvisorCode.STICKY_CLIENT_ROAM,
                    priority = RecommendationPriority.HIGH,
                    detailArg1 = sticky.betterCandidateChannel?.toString().orEmpty(),
                    detailArg2 = "+${sticky.gainDb} dB"
                )
                score -= 12
            }
            StickyClientStatus.BAND_STEERING_AVAILABLE -> {
                recs += OptimizationRecommendation(
                    code = WifiAdvisorCode.BAND_STEER_TO_5_OR_6GHZ,
                    priority = RecommendationPriority.MEDIUM,
                    detailArg1 = sticky.betterCandidateBand?.label.orEmpty(),
                    detailArg2 = "${sticky.betterCandidateRssiDbm ?: 0} dBm"
                )
                score -= 8
            }
            else -> Unit
        }

        // 10. Multi-AP Mesh missing 802.11k / 802.11v / 802.11r fast roaming
        val siblingCount = aps.count {
            connected.ssid.isNotBlank() && it.ssid.equals(connected.ssid, ignoreCase = false)
        }
        if (siblingCount >= 2 && currentAp != null &&
            (!currentAp.supports80211k || !currentAp.supports80211v)
        ) {
            recs += OptimizationRecommendation(
                code = WifiAdvisorCode.MESH_MISSING_FAST_ROAM,
                priority = RecommendationPriority.MEDIUM,
                detailArg1 = siblingCount.toString()
            )
            score -= 7
        }

        // 11. Missing PMF (802.11w)
        if (currentAp != null && !currentAp.supportsPmf && sec != WifiSecurityLevel.OPEN) {
            recs += OptimizationRecommendation(
                code = WifiAdvisorCode.MISSING_PMF_80211W,
                priority = RecommendationPriority.TIP
            )
            score -= 5
        }

        val clamped = score.coerceIn(0, 100)
        return WifiOptimizationReport(
            score = clamped,
            grade = RfFrequencyDecoder.gradeFromScore(clamped),
            is6GhzPscCompliant = is6GhzPsc,
            recommendedChannel = bestChannel?.channel,
            recommendedChannelScore = bestChannel?.score,
            recommendations = recs.sortedBy { it.priority.ordinal }
        )
    }

    private fun resolveSecurityLabel(label: String): WifiSecurityLevel {
        val clean = label.trim()
        if (clean.isEmpty()) return WifiSecurityLevel.UNKNOWN
        WifiSecurityLevel.entries.firstOrNull { it.label.equals(clean, ignoreCase = true) }?.let { return it }
        if (clean.startsWith("Open", ignoreCase = true)) return WifiSecurityLevel.OPEN
        return WifiSpectrumAnalyzer.parseSecurity(clean)
    }

    /**
     * ITU-R P.1238-11 Multi-Wall / Multi-Floor Indoor Propagation Model:
     * PL(dB) = 20*log10(f_MHz) + N*log10(d_m) + Lf(n) - 28 + sum(wall_count * wall_loss)
     * Uses residential/office distance power loss coefficient N (28 at 2.4 GHz, 30 at 5 GHz, 31.2 at 6 GHz).
     */
    fun computeIndoorPropagation(
        frequencyMhz: Double,
        distanceMeters: Double,
        txPowerDbm: Double = 20.0,
        walls: Map<IndoorWallMaterial, Int> = emptyMap(),
        floors: Int = 0
    ): IndoorPropagationResult? {
        if (!frequencyMhz.isFinite() || !distanceMeters.isFinite() || !txPowerDbm.isFinite() ||
            frequencyMhz < 100.0 || distanceMeters <= 0.1
        ) {
            return null
        }
        val nCoeff = when {
            frequencyMhz >= 5900.0 -> 31.2
            frequencyMhz >= 4900.0 -> 30.0
            else -> 28.0
        }
        val dSafe = distanceMeters.coerceAtLeast(1.0)
        val baseLoss = 20.0 * log10(frequencyMhz) + nCoeff * log10(dSafe) - 28.0

        var wallLoss = 0.0
        for ((mat, count) in walls) {
            if (count > 0) {
                wallLoss += count * mat.lossForFrequencyMhz(frequencyMhz)
            }
        }

        // ITU-R P.1238 floor penetration loss Lf(n): ~15 + 4*(n-1) dB for 2.4G, ~16 + 4*(n-1) for 5/6G
        val floorCount = floors.coerceAtLeast(0)
        val floorLoss = if (floorCount == 0) {
            0.0
        } else {
            val baseFloor = if (frequencyMhz >= 4900.0) 16.0 else 15.0
            baseFloor + 4.0 * (floorCount - 1)
        }

        val totalLoss = baseLoss + wallLoss + floorLoss
        val rxDbm = txPowerDbm - totalLoss
        val score = RfFrequencyDecoder.wifiQualityScore(rxDbm.toInt())

        return IndoorPropagationResult(
            totalPathLossDb = totalLoss,
            freeSpaceAndClutterDb = baseLoss,
            wallLossDb = wallLoss,
            floorLossDb = floorLoss,
            estimatedRxDbm = rxDbm,
            signalGrade = RfFrequencyDecoder.gradeFromScore(score)
        )
    }

    /**
     * Estimates indoor AP distance in meters from RSSI and frequency using the inverse log-distance model
     * (used as fallback when the AP does not advertise 802.11mc hardware RTT).
     */
    fun estimateDistanceFromRssi(
        rssiDbm: Int,
        frequencyMhz: Int,
        pathLossExponent: Double = 2.7,
        assumedTxPowerDbm: Double = 18.0
    ): Double? {
        if (frequencyMhz < 2400 || rssiDbm <= -120 || rssiDbm >= 0 || pathLossExponent <= 1.0) return null
        // Reference free-space path loss at d0 = 1m: FSPL(1m) = 20*log10(f_MHz) - 27.55
        val pl1m = 20.0 * log10(frequencyMhz.toDouble()) - 27.55
        val measuredLoss = (assumedTxPowerDbm - rssiDbm.toDouble()).coerceAtLeast(pl1m)
        val exponent = (measuredLoss - pl1m) / (10.0 * pathLossExponent)
        return 10.0.pow(exponent).coerceIn(0.5, 150.0)
    }
}
