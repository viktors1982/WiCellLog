package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.CellBandInfo
import com.wicelllog.analyzer.data.model.CellGeneration
import com.wicelllog.analyzer.data.model.SignalGrade
import com.wicelllog.analyzer.data.model.WifiBand
import java.util.Locale
import kotlin.math.roundToInt

/**
 * Pure-Kotlin RF decoder for Wi-Fi 2.4/5/6 GHz channels and 3GPP cellular
 * EARFCN (LTE), NR-ARFCN (5G NR), UARFCN (3G), and ARFCN (2G) frequency bands.
 */
object RfFrequencyDecoder {

    fun wifiBandFromFrequency(freqMhz: Int): WifiBand = when (freqMhz) {
        in 2400..2500 -> WifiBand.BAND_2_4_GHZ
        in 5000..5900 -> WifiBand.BAND_5_GHZ
        in 5925..7125 -> WifiBand.BAND_6_GHZ
        else -> WifiBand.UNKNOWN
    }

    fun wifiChannelFromFrequency(freqMhz: Int): Int = when {
        freqMhz == 2484 -> 14
        freqMhz in 2412..2472 -> ((freqMhz - 2407) / 5)
        freqMhz in 5170..5885 -> ((freqMhz - 5000) / 5)
        freqMhz == 5935 -> 2
        freqMhz in 5955..7115 -> ((freqMhz - 5950) / 5)
        else -> 0
    }

    fun wifiFrequencyFromChannel(band: WifiBand, channel: Int): Int = when (band) {
        WifiBand.BAND_2_4_GHZ -> if (channel == 14) 2484 else if (channel in 1..13) 2407 + channel * 5 else 0
        WifiBand.BAND_5_GHZ -> if (channel in 32..177) 5000 + channel * 5 else 0
        WifiBand.BAND_6_GHZ -> if (channel == 2) 5935 else if (channel in 1..233) 5950 + channel * 5 else 0
        WifiBand.UNKNOWN -> 0
    }

    /**
     * Converts Wi-Fi RSSI (dBm) into a normalized 0..100 score and A+..D grade.
     * -50 dBm or stronger = 100%, -100 dBm or weaker = 0%.
     */
    fun wifiQualityScore(rssiDbm: Int): Int {
        if (rssiDbm <= -100) return 0
        if (rssiDbm >= -50) return 100
        return ((rssiDbm + 100) * 2).coerceIn(0, 100)
    }

    /**
     * Converts Cellular RSRP (4G/5G) or RSSI (2G/3G) into a normalized 0..100 score.
     * For LTE/NR RSRP: -75 dBm -> 100%, -125 dBm -> 0%.
     */
    fun cellQualityScore(signalDbm: Int?, sinrDb: Int? = null): Int {
        if (signalDbm == null || signalDbm <= -140 || signalDbm == Int.MAX_VALUE) return 0
        val base = (((signalDbm + 125.0) / 50.0) * 100.0).roundToInt().coerceIn(0, 100)
        if (sinrDb == null || sinrDb < -20 || sinrDb > 40) return base
        val sinrBonus = when {
            sinrDb >= 20 -> 8
            sinrDb >= 10 -> 4
            sinrDb < 0 -> -10
            else -> 0
        }
        return (base + sinrBonus).coerceIn(0, 100)
    }

    fun gradeFromScore(score: Int): SignalGrade = when {
        score >= 85 -> SignalGrade.A_PLUS
        score >= 70 -> SignalGrade.A
        score >= 50 -> SignalGrade.B
        score >= 30 -> SignalGrade.C
        else -> SignalGrade.D
    }

    /**
     * Extracts 20-bit eNodeB ID and 8-bit Sector ID from a 28-bit LTE ECI (Cell Identity).
     */
    fun extractLteEnbAndSector(eci: Long): Pair<Long, Int>? {
        if (eci <= 0L || eci > 268_435_455L) return null
        val enbId = eci shr 8
        val sectorId = (eci and 0xFFL).toInt()
        return enbId to sectorId
    }

    /**
     * Extracts gNodeB ID (default 24-bit) and Cell Local ID (12-bit) from 36-bit 5G NR NCI.
     */
    fun extractNrGnbAndSector(nci: Long, gnbBitLength: Int = 24): Pair<Long, Int>? {
        // 36-bit NCI max value is (1L shl 36) - 1 = 68,719,476,735; rejects UNAVAILABLE_LONG (Long.MAX_VALUE)
        if (nci <= 0L || nci > 68_719_476_735L) return null
        val cellIdBits = (36 - gnbBitLength).coerceIn(4, 14)
        val gnbId = nci shr cellIdBits
        val sectorMask = (1L shl cellIdBits) - 1L
        val sector = (nci and sectorMask).toInt()
        return gnbId to sector
    }

    fun decodeCellBand(generation: CellGeneration, arfcn: Int): CellBandInfo {
        if (arfcn < 0 || arfcn == Int.MAX_VALUE) {
            return CellBandInfo("Unknown", null, "—")
        }
        return when (generation) {
            CellGeneration.LTE_4G -> decodeLteEarfcn(arfcn)
            CellGeneration.NR_5G_SA -> decodeNrArfcn(arfcn)
            CellGeneration.NR_5G_NSA -> {
                // 5G NSA serving anchor is an LTE cell (EARFCN <= 68935), whereas secondary NR carriers use NR-ARFCN >= 100000
                if (arfcn >= 100_000) decodeNrArfcn(arfcn) else decodeLteEarfcn(arfcn)
            }
            CellGeneration.WCDMA_3G -> decodeUarfcn(arfcn)
            CellGeneration.GSM_2G -> decodeGsmArfcn(arfcn)
            CellGeneration.UNKNOWN -> CellBandInfo("Unknown", null, "—")
        }
    }

    private data class LteBandRange(
        val band: String,
        val fDlLow: Double,
        val nOffsDl: Int,
        val range: IntRange
    )

    // Common global & European/Baltic 3GPP TS 36.101 LTE downlink EARFCN table
    private val lteBands = listOf(
        LteBandRange("B1", 2110.0, 0, 0..599),
        LteBandRange("B2", 1930.0, 600, 600..1199),
        LteBandRange("B3", 1805.0, 1200, 1200..1949),
        LteBandRange("B4", 2110.0, 1950, 1950..2399),
        LteBandRange("B5", 869.0, 2400, 2400..2649),
        LteBandRange("B7", 2620.0, 2750, 2750..3449),
        LteBandRange("B8", 925.0, 3450, 3450..3799),
        LteBandRange("B12", 729.0, 5010, 5010..5179),
        LteBandRange("B13", 746.0, 5180, 5180..5279),
        LteBandRange("B17", 734.0, 5730, 5730..5849),
        LteBandRange("B20", 791.0, 6150, 6150..6449),
        LteBandRange("B25", 1930.0, 8040, 8040..8689),
        LteBandRange("B26", 859.0, 8690, 8690..9039),
        LteBandRange("B28", 758.0, 9210, 9210..9659),
        LteBandRange("B32", 1452.0, 9920, 9920..10359),
        LteBandRange("B38", 2570.0, 37750, 37750..38249),
        LteBandRange("B40", 2300.0, 38650, 38650..39649),
        LteBandRange("B41", 2496.0, 39650, 39650..41589),
        LteBandRange("B42", 3400.0, 41590, 41590..43589),
        LteBandRange("B66", 2110.0, 66436, 66436..67335),
        LteBandRange("B71", 617.0, 68586, 68586..68935)
    )

    fun decodeLteEarfcn(earfcn: Int): CellBandInfo {
        val match = lteBands.firstOrNull { earfcn in it.range }
            ?: return CellBandInfo("LTE", null, "EARFCN $earfcn")
        val mhz = match.fDlLow + 0.1 * (earfcn - match.nOffsDl)
        return CellBandInfo(
            bandName = match.band,
            downlinkMhz = mhz,
            frequencyLabel = "${match.band} (${"%.1f".format(Locale.US, mhz)} MHz)"
        )
    }

    /**
     * 3GPP TS 38.104 NR-ARFCN global frequency raster conversion + major 5G NR band classification.
     */
    fun decodeNrArfcn(nrarfcn: Int): CellBandInfo {
        val mhz = when (nrarfcn) {
            in 0..599_999 -> nrarfcn * 0.005
            in 600_000..2_016_666 -> 3000.0 + (nrarfcn - 600_000) * 0.015
            in 2_016_667..3_279_165 -> 24250.08 + (nrarfcn - 2_016_667) * 0.06
            else -> return CellBandInfo("NR", null, "ARFCN $nrarfcn")
        }
        val band = when {
            mhz in 617.0..652.0 -> "n71"
            mhz in 758.0..803.0 -> "n28"
            mhz in 791.0..821.0 -> "n20"
            mhz in 869.0..894.0 -> "n5"
            mhz in 925.0..960.0 -> "n8"
            mhz in 1805.0..1880.0 -> "n3"
            mhz in 1930.0..1990.0 -> "n2"
            mhz in 2110.0..2170.0 -> "n1"
            mhz in 2300.0..2400.0 -> "n40"
            mhz in 2496.0..2690.0 -> "n41/n7"
            mhz in 3300.0..3800.0 -> "n78"
            mhz in 3800.0..4200.0 -> "n77"
            mhz in 4400.0..5000.0 -> "n79"
            mhz in 24250.0..29500.0 -> "n258/n257 mmWave"
            else -> "NR"
        }
        return CellBandInfo(
            bandName = band,
            downlinkMhz = mhz,
            frequencyLabel = "$band (${"%.1f".format(Locale.US, mhz)} MHz)"
        )
    }

    fun decodeUarfcn(uarfcn: Int): CellBandInfo {
        val (band, mhz) = when (uarfcn) {
            in 10562..10838 -> "B1 (2100)" to (uarfcn * 0.2)
            in 2937..3088 -> "B8 (900)" to (340.0 + uarfcn * 0.2)
            in 9662..9938 -> "B2 (1900)" to (uarfcn * 0.2)
            in 4357..4458 -> "B5 (850)" to (uarfcn * 0.2)
            else -> return CellBandInfo("3G", null, "UARFCN $uarfcn")
        }
        return CellBandInfo(band, mhz, "$band (${"%.1f".format(Locale.US, mhz)} MHz)")
    }

    fun decodeGsmArfcn(arfcn: Int): CellBandInfo {
        val (band, mhz) = when (arfcn) {
            in 0..124 -> "GSM-900" to (935.0 + 0.2 * arfcn)
            in 975..1023 -> "E-GSM 900" to (935.0 + 0.2 * (arfcn - 1024))
            in 512..885 -> "DCS-1800" to (1805.2 + 0.2 * (arfcn - 512))
            else -> return CellBandInfo("2G", null, "ARFCN $arfcn")
        }
        return CellBandInfo(band, mhz, "$band (${"%.1f".format(Locale.US, mhz)} MHz)")
    }
}
