package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.ActivityKind
import com.wicelllog.analyzer.data.model.ActivityReadiness
import com.wicelllog.analyzer.data.model.BufferbloatResult
import com.wicelllog.analyzer.data.model.CarrierAggregationEstimate
import com.wicelllog.analyzer.data.model.CellGeneration
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import com.wicelllog.analyzer.data.model.NeighborCellSnapshot
import com.wicelllog.analyzer.data.model.PingStats
import com.wicelllog.analyzer.data.model.RfPathLossResult
import com.wicelllog.analyzer.data.model.SpeedTestPhase
import com.wicelllog.analyzer.data.model.WifiConnectionInfo
import kotlin.math.log10
import kotlin.math.roundToInt
import kotlin.math.sqrt

/**
 * Pure-Kotlin RF Engineering Calculator & Real-World Link Quality Suite:
 * - 3GPP Cell ID / eNB / gNB bidirectional conversions
 * - Free-Space Path Loss (FSPL) & 1st Fresnel Zone Radius calculator
 * - 3GPP Carrier Aggregation & Peak PHY Throughput estimator
 * - Real-world Activity Readiness evaluator (4K Streaming, Online Gaming, Video Call, VoIP)
 */
object RfEngineeringCalculator {

    /**
     * Encodes LTE 20-bit eNodeB ID (0..1,048,575) + 8-bit Sector ID (0..255) into 28-bit ECI.
     */
    fun lteEciFromEnbSector(enbId: Long, sectorId: Int): Long? {
        if (enbId !in 0L..1_048_575L || sectorId !in 0..255) return null
        return (enbId shl 8) or (sectorId.toLong() and 0xFFL)
    }

    /**
     * Encodes 5G NR gNodeB ID + Cell Local ID into 36-bit NCI with configurable [gnbBits] (22..32).
     */
    fun nrNciFromGnbSector(gnbId: Long, sectorId: Int, gnbBits: Int = 24): Long? {
        val clampedGnbBits = gnbBits.coerceIn(22, 32)
        val cellBits = 36 - clampedGnbBits
        val maxGnb = (1L shl clampedGnbBits) - 1L
        val maxSector = (1 shl cellBits) - 1
        if (gnbId !in 0L..maxGnb || sectorId !in 0..maxSector) return null
        return (gnbId shl cellBits) or (sectorId.toLong() and maxSector.toLong())
    }

    /**
     * Computes Free-Space Path Loss (dB), 1st Fresnel Zone midpoint clearance radius (m),
     * and estimated isotropic received power (dBm) for outdoor PtP Wi-Fi or 5G FWA links.
     *
     * FSPL(dB) = 20*log10(d_km) + 20*log10(f_MHz) + 32.44
     * R_F1(m)  = 8.656 * sqrt(d_km / f_GHz)
     */
    fun computePathLossAndFresnel(
        distanceKm: Double,
        frequencyMhz: Double,
        txPowerDbm: Double = 23.0,
        txGainDbi: Double = 10.0,
        rxGainDbi: Double = 10.0
    ): RfPathLossResult? {
        if (!distanceKm.isFinite() || !frequencyMhz.isFinite() ||
            !txPowerDbm.isFinite() || !txGainDbi.isFinite() || !rxGainDbi.isFinite() ||
            distanceKm <= 0.0 || frequencyMhz <= 0.0
        ) {
            return null
        }
        val fspl = 20.0 * log10(distanceKm) + 20.0 * log10(frequencyMhz) + 32.44
        val freqGhz = frequencyMhz / 1000.0
        val fresnel = 8.656 * sqrt(distanceKm / freqGhz)
        val rxPower = txPowerDbm + txGainDbi + rxGainDbi - fspl
        return RfPathLossResult(
            fsplDb = fspl,
            fresnelRadiusMeters = fresnel,
            rxPowerDbm = rxPower
        )
    }

    /**
     * Estimates 3GPP theoretical peak PHY downlink throughput from serving cell parameters,
     * SINR/CQI-inferred modulation order, and active/candidate secondary neighbor bands.
     */
    fun estimateCellularThroughput(
        serving: CellTowerSnapshot,
        neighbors: List<NeighborCellSnapshot>,
        mimoLayers: Int = 2
    ): CarrierAggregationEstimate {
        val layers = mimoLayers.coerceIn(1, 4)
        val bwMhz = when {
            serving.bandwidthKhz != null && serving.bandwidthKhz > 0 ->
                (serving.bandwidthKhz / 1000).coerceIn(1, 100)
            serving.generation == CellGeneration.NR_5G_SA -> if (serving.bandInfo.bandName in setOf("n78", "n77", "n41/n7")) 100 else 20
            serving.generation == CellGeneration.NR_5G_NSA -> 20
            serving.generation == CellGeneration.LTE_4G -> 20
            serving.generation == CellGeneration.WCDMA_3G -> 5
            else -> 1
        }

        // Determine highest modulation supported by CQI or SINR
        val sinr = serving.sinrDb
        val cqi = serving.cqi
        val (modLabel, spectralEfficiencyBpsHz) = when {
            (cqi != null && cqi >= 12) || (sinr != null && sinr >= 18) -> "256QAM" to 5.55
            (cqi != null && cqi >= 9) || (sinr != null && sinr >= 11) -> "64QAM" to 4.20
            (cqi != null && cqi >= 6) || (sinr != null && sinr >= 4) -> "16QAM" to 2.40
            else -> "QPSK" to 1.15
        }

        val secondaryBands = neighbors
            .map { it.bandName }
            .filter { it.isNotBlank() && it != "Unknown" && it != serving.bandInfo.bandName }
            .distinct()
            .take(3)

        val peakMbps = when (serving.generation) {
            CellGeneration.NR_5G_SA -> {
                // 3GPP TS 38.306 approximate DL throughput (accounting for ~75% TDD duty cycle on mid-band)
                val tddFactor = if (serving.bandInfo.bandName in setOf("n78", "n77", "n41/n7", "n40")) 0.74 else 0.90
                bwMhz * 0.92 * spectralEfficiencyBpsHz * layers * tddFactor
            }
            CellGeneration.NR_5G_NSA -> {
                // LTE anchor + typical secondary NR carrier boost
                val anchorMbps = bwMhz * 0.85 * spectralEfficiencyBpsHz * layers
                val nrBonus = if (sinr != null && sinr >= 10) 280.0 else 140.0
                anchorMbps + nrBonus
            }
            CellGeneration.LTE_4G -> {
                // Primary LTE carrier + estimated 2CC/3CC CA bonus if distinct neighbor bands exist
                val baseMbps = bwMhz * 0.85 * spectralEfficiencyBpsHz * layers
                val caFactor = 1.0 + (secondaryBands.size.coerceAtMost(2) * 0.45)
                baseMbps * caFactor
            }
            CellGeneration.WCDMA_3G -> 21.0
            CellGeneration.GSM_2G -> 0.24
            CellGeneration.UNKNOWN -> 0.0
        }

        return CarrierAggregationEstimate(
            generation = serving.generation,
            primaryBand = serving.bandInfo.bandName,
            bandwidthMhz = bwMhz,
            mimoLayers = layers,
            modulation = modLabel,
            estimatedPeakMbps = peakMbps.coerceAtLeast(0.0),
            secondaryBands = secondaryBands
        )
    }

    /**
     * Evaluates real-world app readiness scores (4K Streaming, Online Gaming, Video Call, VoIP)
     * from current Wi-Fi / Cellular radio metrics plus optional Ping & Bufferbloat test results.
     */
    fun evaluateActivityReadiness(
        wifi: WifiConnectionInfo,
        cell: CellTowerSnapshot?,
        pingStats: PingStats? = null,
        bufferbloat: BufferbloatResult? = null
    ): List<ActivityReadiness> {
        val validBloat = bufferbloat?.takeIf { it.phase == SpeedTestPhase.COMPLETED && it.error == null }
        val radioScore = when {
            wifi.isConnected -> wifi.qualityScore
            cell != null -> cell.qualityScore
            else -> 0
        }
        val speedMbps = when {
            validBloat != null && validBloat.downloadMbps > 0.0 -> validBloat.downloadMbps
            wifi.isConnected && wifi.rxLinkSpeedMbps > 0 -> wifi.rxLinkSpeedMbps * 0.45
            cell != null -> estimateCellularThroughput(cell, emptyList()).estimatedPeakMbps * 0.35
            else -> 0.0
        }
        val rttMs = pingStats?.avgMs ?: validBloat?.idleMedianMs ?: if (wifi.isConnected) 22.0 else 42.0
        val jitterMs = pingStats?.jitterMs ?: 4.0
        val lossPct = pingStats?.lossPercent ?: 0.0
        val bloatDelta = maxOf(
            validBloat?.downloadBloatDeltaMs ?: 0.0,
            validBloat?.uploadBloatDeltaMs ?: 0.0
        )

        if (radioScore == 0) {
            return ActivityKind.entries.map {
                ActivityReadiness(it, 0, RfFrequencyDecoder.gradeFromScore(0))
            }
        }

        // 4K Streaming (needs >= 25 Mbps steady throughput, tolerates moderate latency)
        val streamSpeedScore = ((speedMbps / 35.0) * 100.0).coerceIn(0.0, 100.0)
        val streamScore = (streamSpeedScore * 0.65 + radioScore * 0.35 - lossPct * 6.0).roundToInt().coerceIn(0, 100)

        // Online Gaming (heavily sensitive to RTT, jitter, packet loss & bufferbloat)
        val latencyPenalty = ((rttMs - 20.0).coerceAtLeast(0.0) * 0.7) +
            (jitterMs * 2.5) + (lossPct * 12.0) + (bloatDelta * 0.35)
        val gamingScore = (radioScore * 0.40 + 60.0 - latencyPenalty).roundToInt().coerceIn(0, 100)

        // HD Video Call (Zoom / Teams — needs symmetric stability + low jitter)
        val videoPenalty = ((rttMs - 40.0).coerceAtLeast(0.0) * 0.4) +
            (jitterMs * 1.8) + (lossPct * 10.0) + (bloatDelta * 0.25)
        val videoSpeedFactor = ((speedMbps / 12.0) * 100.0).coerceIn(0.0, 100.0)
        val videoScore = (videoSpeedFactor * 0.35 + radioScore * 0.65 - videoPenalty).roundToInt().coerceIn(0, 100)

        // VoIP / Wi-Fi Calling (low bandwidth, sensitive to drops & high jitter)
        val voipPenalty = (jitterMs * 1.6) + (lossPct * 12.0) + ((rttMs - 80.0).coerceAtLeast(0.0) * 0.3)
        val voipScore = (radioScore * 0.75 + 25.0 - voipPenalty).roundToInt().coerceIn(0, 100)

        return listOf(
            ActivityReadiness(ActivityKind.STREAMING_4K, streamScore, RfFrequencyDecoder.gradeFromScore(streamScore)),
            ActivityReadiness(ActivityKind.ONLINE_GAMING, gamingScore, RfFrequencyDecoder.gradeFromScore(gamingScore)),
            ActivityReadiness(ActivityKind.VIDEO_CALL, videoScore, RfFrequencyDecoder.gradeFromScore(videoScore)),
            ActivityReadiness(ActivityKind.VOIP_CALL, voipScore, RfFrequencyDecoder.gradeFromScore(voipScore))
        )
    }
}
