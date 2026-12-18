package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.QbssLoadInfo
import com.wicelllog.analyzer.data.model.WifiBand
import kotlin.math.abs
import kotlin.math.roundToInt

/**
 * Pure-Kotlin raw 802.11 Beacon / Probe Response Information Element (IE) decoder for:
 * - 802.11e QBSS / BSS Load (IE ID 11 — Station Count, Channel Utilization %, Admission Capacity)
 * - 802.11k (Radio Resource Measurement — IE ID 70)
 * - 802.11v (BSS Transition Management — Extended Capabilities IE ID 127, bit 19)
 * - 802.11r (Fast BSS Transition — Mobility Domain IE ID 54 or capabilities FT)
 * - 802.11w (Protected Management Frames / PMF — RSN IE ID 48 or capabilities)
 * - 5 GHz DFS Radar Channel detection (UNII-2A ch 52–64 & UNII-2C ch 100–144)
 * - 6 GHz Preferred Scanning Channel (PSC) validation
 */
object WifiIeDecoder {

    const val IE_BSS_LOAD = 11
    const val IE_RSN = 48
    const val IE_MOBILITY_DOMAIN = 54
    const val IE_RM_ENABLED_CAPABILITIES = 70
    const val IE_EXTENDED_CAPABILITIES = 127

    val CHANNELS_6GHZ_PSC = listOf(5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229)

    data class RawInformationElement(
        val id: Int,
        val bytes: ByteArray
    )

    data class RoamingAndSpectrumFlags(
        val supports80211k: Boolean = false,
        val supports80211v: Boolean = false,
        val supports80211r: Boolean = false,
        val supportsPmf: Boolean = false,
        val isDfsChannel: Boolean = false,
        val qbssLoad: QbssLoadInfo? = null
    )

    fun is6GhzPscChannel(channel: Int): Boolean = channel in CHANNELS_6GHZ_PSC

    fun nearest6GhzPscChannel(channel: Int): Int =
        CHANNELS_6GHZ_PSC.minByOrNull { abs(it - channel) } ?: 37

    /**
     * Parses IEEE 802.11e BSS Load / QBSS IE (Element ID 11, 5-byte payload):
     * - Bytes 0..1: Station Count (unsigned LE16)
     * - Byte 2: Channel Utilization (0..255 linearly scaled to 0..100%)
     * - Bytes 3..4: Available Admission Capacity (unsigned LE16, 32-us units)
     */
    fun parseQbssLoad(bytes: ByteArray): QbssLoadInfo? {
        if (bytes.size < 5) return null
        val stations = readLe16(bytes, 0)
        val utilRaw = bytes[2].toInt() and 0xFF
        val utilPct = ((utilRaw / 255.0) * 100.0).roundToInt().coerceIn(0, 100)
        val capacity = readLe16(bytes, 3)
        return QbssLoadInfo(
            stationCount = stations,
            channelUtilizationRaw = utilRaw,
            channelUtilizationPct = utilPct,
            availableAdmissionCapacity = capacity
        )
    }

    /**
     * Returns true if [channel] (or the wide 160 MHz channel span around [centerChannel])
     * in 5 GHz overlaps DFS radar-sharing bands (UNII-2A: 52–64, UNII-2C Extended: 100–144).
     */
    fun is5GhzDfsChannel(
        band: WifiBand,
        channel: Int,
        channelWidthMhz: Int = 20,
        centerChannel: Int = channel
    ): Boolean {
        if (band != WifiBand.BAND_5_GHZ) return false
        if (channel in 52..64 || channel in 100..144) return true
        // 5 GHz 160 MHz channel 50 spans ch 36..64 (UNII-1 + UNII-2A DFS) even if primary ch is 36..48
        if (channelWidthMhz >= 160 && (centerChannel == 50 || centerChannel == 114 || channel in 36..64)) {
            return true
        }
        return false
    }

    /**
     * Decodes 802.11k/v/r/w roaming & PMF flags from raw Beacon IEs + Android capability string.
     */
    fun decode(
        elements: List<RawInformationElement>,
        capabilities: String,
        band: WifiBand,
        channel: Int,
        channelWidthMhz: Int = 20,
        centerChannel: Int = channel
    ): RoamingAndSpectrumFlags {
        val capsUpper = capabilities.uppercase()
        var has11k = false
        var has11v = false
        var has11r = capsUpper.contains("FT/") || capsUpper.contains("-FT") || capsUpper.contains("FT-") || capsUpper.contains("[FT")
        var hasPmf = capsUpper.contains("MFPC") || capsUpper.contains("MFPR") || capsUpper.contains("PMF") ||
            capsUpper.contains("SAE") || capsUpper.contains("OWE")
        var qbssLoad: QbssLoadInfo? = null

        for (ie in elements) {
            when (ie.id) {
                IE_BSS_LOAD -> {
                    parseQbssLoad(ie.bytes)?.let { qbssLoad = it }
                }
                IE_MOBILITY_DOMAIN -> {
                    // Presence of MDIE (2-byte MDID + 1-byte FT Capability) advertises 802.11r
                    if (ie.bytes.size >= 2) {
                        has11r = true
                    }
                }
                IE_RM_ENABLED_CAPABILITIES -> {
                    // 5-byte RM Enabled Capabilities IE: bit 1 (Neighbor Report) or any non-zero RM capability
                    if (ie.bytes.isNotEmpty() && ie.bytes.any { it.toInt() != 0 }) {
                        has11k = true
                    }
                }
                IE_EXTENDED_CAPABILITIES -> {
                    // IEEE 802.11-2020 Table 9-153: Bit 19 = BSS Transition (802.11v)
                    // Byte index = 19 / 8 = 2, bit mask = 1 << (19 % 8) = 1 << 3 = 0x08
                    if (ie.bytes.size >= 3 && (ie.bytes[2].toInt() and 0x08) != 0) {
                        has11v = true
                    }
                }
                IE_RSN -> {
                    if (parseRsnHasPmf(ie.bytes)) {
                        hasPmf = true
                    }
                }
            }
        }

        return RoamingAndSpectrumFlags(
            supports80211k = has11k,
            supports80211v = has11v,
            supports80211r = has11r,
            supportsPmf = hasPmf,
            isDfsChannel = is5GhzDfsChannel(band, channel, channelWidthMhz, centerChannel),
            qbssLoad = qbssLoad
        )
    }

    /**
     * Parses IEEE 802.11 RSN IE (ID 48) layout to extract RSN Capabilities bits 6 (MFPR) & 7 (MFPC):
     * Version (2) + Group Cipher (4) + Pairwise Count (2) + 4*N + AKM Count (2) + 4*M + RSN Capabilities (2).
     */
    internal fun parseRsnHasPmf(bytes: ByteArray): Boolean {
        if (bytes.size < 8) return false
        var pos = 2 + 4 // skip version + group data cipher suite
        if (pos + 2 > bytes.size) return false
        val pairwiseCount = readLe16(bytes, pos)
        pos += 2 + pairwiseCount * 4
        if (pos + 2 > bytes.size) return false
        val akmCount = readLe16(bytes, pos)
        pos += 2 + akmCount * 4
        if (pos + 2 > bytes.size) return false
        val rsnCaps = readLe16(bytes, pos)
        // Bit 6 = MFPR (0x40), Bit 7 = MFPC (0x80)
        return (rsnCaps and 0x00C0) != 0
    }

    private fun readLe16(data: ByteArray, offset: Int): Int =
        (data[offset].toInt() and 0xFF) or ((data[offset + 1].toInt() and 0xFF) shl 8)
}
