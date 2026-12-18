package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.WifiBand

/**
 * Pure-Kotlin raw 802.11 Beacon / Probe Response Information Element (IE) decoder for:
 * - 802.11k (Radio Resource Measurement — IE ID 70)
 * - 802.11v (BSS Transition Management — Extended Capabilities IE ID 127, bit 19)
 * - 802.11r (Fast BSS Transition — Mobility Domain IE ID 54 or capabilities FT)
 * - 802.11w (Protected Management Frames / PMF — RSN IE ID 48 or capabilities)
 * - 5 GHz DFS Radar Channel detection (UNII-2A ch 52–64 & UNII-2C ch 100–144)
 */
object WifiIeDecoder {

    const val IE_RSN = 48
    const val IE_MOBILITY_DOMAIN = 54
    const val IE_RM_ENABLED_CAPABILITIES = 70
    const val IE_EXTENDED_CAPABILITIES = 127

    data class RawInformationElement(
        val id: Int,
        val bytes: ByteArray
    )

    data class RoamingAndSpectrumFlags(
        val supports80211k: Boolean = false,
        val supports80211v: Boolean = false,
        val supports80211r: Boolean = false,
        val supportsPmf: Boolean = false,
        val isDfsChannel: Boolean = false
    )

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

        for (ie in elements) {
            when (ie.id) {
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
            isDfsChannel = is5GhzDfsChannel(band, channel, channelWidthMhz, centerChannel)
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
