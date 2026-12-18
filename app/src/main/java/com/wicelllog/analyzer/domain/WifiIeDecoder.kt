package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.QbssLoadInfo
import com.wicelllog.analyzer.data.model.WifiBand
import java.util.Locale
import kotlin.math.abs
import kotlin.math.roundToInt

/**
 * Pure-Kotlin raw 802.11 Beacon / Probe Response Information Element (IE) decoder for:
 * - IE 7: Country Code Regulatory Domain (ISO 3166-1 alpha-2) (#67)
 * - IE 11: 802.11e QBSS / BSS Load (Station Count, Channel Utilization %, Admission Capacity) (#45)
 * - IE 48: RSN Capabilities (PMF Required MFPR vs Capable MFPC, TKIP/WEP legacy cipher check) (#27, #67, #69)
 * - IE 54: 802.11r Mobility Domain IE (#27)
 * - IE 70: 802.11k Radio Resource Measurement (#27)
 * - IE 127: 802.11v BSS Transition Management (bit 19) (#27)
 * - IE 221: Vendor-Specific OUI IE disclosure count & OUI tags (#67, #69)
 * - IE 255 Ext 35: 802.11ax HE Capabilities (TWT Responder support) (#67)
 * - IE 255 Ext 36: 802.11ax HE Operation (BSS Color 1..63 + BSS Color Disabled bit) (#67, #68)
 * - IE 255 Ext 106/108: 802.11be EHT Operation/Capabilities (320 MHz & 4096-QAM) (#67)
 * - 5 GHz DFS Radar Channel detection (UNII-2A ch 52–64 & UNII-2C ch 100–144)
 * - 6 GHz Preferred Scanning Channel (PSC) validation
 */
object WifiIeDecoder {

    const val IE_COUNTRY = 7
    const val IE_BSS_LOAD = 11
    const val IE_RSN = 48
    const val IE_MOBILITY_DOMAIN = 54
    const val IE_RM_ENABLED_CAPABILITIES = 70
    const val IE_EXTENDED_CAPABILITIES = 127
    const val IE_VENDOR_SPECIFIC = 221
    const val IE_EXTENSION = 255

    const val EXT_HE_CAPABILITIES = 35
    const val EXT_HE_OPERATION = 36
    const val EXT_EHT_OPERATION = 106
    const val EXT_EHT_CAPABILITIES = 108

    val CHANNELS_6GHZ_PSC = listOf(5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229)

    private val KNOWN_VENDOR_OUIS = mapOf(
        "00:50:F2" to "Microsoft/WPA",
        "50:6F:9A" to "Wi-Fi Alliance",
        "00:0C:43" to "MediaTek",
        "00:10:18" to "Broadcom",
        "00:03:7F" to "Qualcomm/Atheros",
        "8C:FD:F0" to "Qualcomm",
        "00:0B:86" to "Aruba/HPE",
        "00:40:96" to "Cisco",
        "00:17:F2" to "Apple",
        "00:15:6D" to "Ubiquiti",
        "00:0C:42" to "MikroTik",
        "00:26:86" to "Quantenna",
        "00:90:4C" to "Epigram/Broadcom"
    )

    data class RawInformationElement(
        val id: Int,
        val bytes: ByteArray,
        val idExt: Int = 0
    )

    data class RsnParsedFlags(
        val pmfCapable: Boolean = false,
        val pmfRequired: Boolean = false,
        val hasLegacyTkipOrWep: Boolean = false
    )

    data class RoamingAndSpectrumFlags(
        val supports80211k: Boolean = false,
        val supports80211v: Boolean = false,
        val supports80211r: Boolean = false,
        val supportsPmf: Boolean = false,
        val pmfRequired: Boolean = false,
        val hasLegacyTkipCipher: Boolean = false,
        val isDfsChannel: Boolean = false,
        val qbssLoad: QbssLoadInfo? = null,
        val bssColor: Int? = null,
        val bssColorDisabled: Boolean = false,
        val supportsTwtResponder: Boolean = false,
        val supportsEht320Mhz: Boolean = false,
        val supports4096Qam: Boolean = false,
        val countryCode: String = "",
        val vendorIeCount: Int = 0,
        val vendorOuiTags: List<String> = emptyList()
    )

    fun is6GhzPscChannel(channel: Int): Boolean = channel in CHANNELS_6GHZ_PSC

    fun nearest6GhzPscChannel(channel: Int): Int =
        CHANNELS_6GHZ_PSC.minByOrNull { abs(it - channel) } ?: 37

    /**
     * Parses IEEE 802.11e BSS Load / QBSS IE (Element ID 11, 5-byte payload).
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
     * Parses IEEE 802.11 Country IE (Element ID 7): 2-character ASCII ISO 3166-1 country code.
     */
    fun parseCountryCode(bytes: ByteArray): String {
        if (bytes.size < 2) return ""
        val c0 = (bytes[0].toInt() and 0xFF).toChar()
        val c1 = (bytes[1].toInt() and 0xFF).toChar()
        if (c0 in 'A'..'Z' && c1 in 'A'..'Z') {
            return "$c0$c1"
        }
        return ""
    }

    /**
     * Parses IEEE 802.11ax HE Operation IE (ID 255, Ext ID 36).
     * Payload starts after Ext ID: bytes[0..2] HE Op Params, byte[3] BSS Color Info:
     * bits 0..5 = BSS Color (1..63), bit 7 = BSS Color Disabled.
     */
    fun parseHeOperationBssColor(payload: ByteArray): Pair<Int?, Boolean> {
        if (payload.size < 4) return null to false
        val info = payload[3].toInt() and 0xFF
        val color = info and 0x3F
        val disabled = (info and 0x80) != 0
        return (if (color in 1..63) color else null) to disabled
    }

    /**
     * Parses IEEE 802.11ax HE Capabilities IE (ID 255, Ext ID 35).
     * HE MAC Capabilities Info byte 0 bit 2 (0x04) = TWT Responder Support.
     */
    fun parseHeCapabilitiesTwtResponder(payload: ByteArray): Boolean {
        if (payload.size < 6) return false
        return (payload[0].toInt() and 0x04) != 0
    }

    /**
     * Parses IEEE 802.11be EHT Capabilities IE (ID 255, Ext ID 108).
     * Payload: bytes[0..1] EHT MAC Caps, bytes[2..10] EHT PHY Caps (`phy_cap_info[0..8]`):
     * - `phy_cap_info[0]` (`payload[2]`) bit 1 (`0x02`): `IEEE80211_EHT_PHY_CAP0_320MHZ_IN_6GHZ`
     * - `phy_cap_info[8]` (`payload[10]`) bit 1 (`0x02`): `IEEE80211_EHT_PHY_CAP8_RX_4096QAM_WIDER_BW_DL_OFDMA`
     * - Supported EHT-MCS And NSS Set starting at `payload[11]`:
     *   3-byte maps per BW (<=80 MHz at [11..13], 160 MHz at [14..16], 320 MHz at [17..19]);
     *   the 3rd octet of each map (`payload[13]`, `payload[16]`, `payload[19]`) holds Rx/Tx Max NSS for MCS 12–13 (4096-QAM).
     */
    fun parseEhtCapabilities(payload: ByteArray): Pair<Boolean, Boolean> {
        if (payload.size < 5) return false to false
        val supports320 = (payload[2].toInt() and 0x02) != 0
        val supports4096Ofdma = payload.size >= 11 && (payload[10].toInt() and 0x02) != 0
        val supports4096Mcs80 = payload.size >= 14 && ((payload[13].toInt() and 0xFF) != 0)
        val supports4096Mcs160 = payload.size >= 17 && ((payload[16].toInt() and 0xFF) != 0)
        val supports4096Mcs320 = payload.size >= 20 && ((payload[19].toInt() and 0xFF) != 0)
        return supports320 to (supports4096Ofdma || supports4096Mcs80 || supports4096Mcs160 || supports4096Mcs320)
    }

    fun is5GhzDfsChannel(
        band: WifiBand,
        channel: Int,
        channelWidthMhz: Int = 20,
        centerChannel: Int = channel
    ): Boolean {
        if (band != WifiBand.BAND_5_GHZ) return false
        if (channel in 52..64 || channel in 100..144) return true
        if (channelWidthMhz >= 160 && (centerChannel == 50 || centerChannel == 114 || channel in 36..64)) {
            return true
        }
        return false
    }

    fun decode(
        elements: List<RawInformationElement>,
        capabilities: String,
        band: WifiBand,
        channel: Int,
        channelWidthMhz: Int = 20,
        centerChannel: Int = channel
    ): RoamingAndSpectrumFlags {
        val capsUpper = capabilities.uppercase(Locale.US)
        var has11k = false
        var has11v = false
        var has11r = capsUpper.contains("FT/") || capsUpper.contains("-FT") || capsUpper.contains("FT-") || capsUpper.contains("[FT")
        var hasPmf = capsUpper.contains("MFPC") || capsUpper.contains("MFPR") || capsUpper.contains("PMF") ||
            capsUpper.contains("SAE") || capsUpper.contains("OWE")
        var pmfRequired = capsUpper.contains("MFPR") ||
            ((capsUpper.contains("SAE") || capsUpper.contains("OWE")) && !capsUpper.contains("PSK"))
        var hasLegacyTkip = capsUpper.contains("TKIP") || capsUpper.contains("WEP")
        var qbssLoad: QbssLoadInfo? = null
        var bssColor: Int? = null
        var bssColorDisabled = false
        var supportsTwt = false
        var supportsEht320 = channelWidthMhz >= 320
        var supports4096Qam = false
        var countryCode = ""
        var vendorIeCount = 0
        val vendorOuis = LinkedHashSet<String>()

        for (ie in elements) {
            when (ie.id) {
                IE_COUNTRY -> {
                    val cc = parseCountryCode(ie.bytes)
                    if (cc.isNotEmpty()) countryCode = cc
                }
                IE_BSS_LOAD -> {
                    parseQbssLoad(ie.bytes)?.let { qbssLoad = it }
                }
                IE_MOBILITY_DOMAIN -> {
                    if (ie.bytes.size >= 2) has11r = true
                }
                IE_RM_ENABLED_CAPABILITIES -> {
                    if (ie.bytes.isNotEmpty() && ie.bytes.any { it.toInt() != 0 }) {
                        has11k = true
                    }
                }
                IE_EXTENDED_CAPABILITIES -> {
                    if (ie.bytes.size >= 3 && (ie.bytes[2].toInt() and 0x08) != 0) {
                        has11v = true
                    }
                }
                IE_RSN -> {
                    val rsn = parseRsnFlags(ie.bytes)
                    if (rsn.pmfCapable || rsn.pmfRequired) hasPmf = true
                    if (rsn.pmfRequired) pmfRequired = true
                    if (rsn.hasLegacyTkipOrWep) hasLegacyTkip = true
                }
                IE_VENDOR_SPECIFIC -> {
                    vendorIeCount++
                    if (ie.bytes.size >= 3) {
                        val oui = "%02X:%02X:%02X".format(
                            Locale.US,
                            ie.bytes[0].toInt() and 0xFF,
                            ie.bytes[1].toInt() and 0xFF,
                            ie.bytes[2].toInt() and 0xFF
                        )
                        val label = KNOWN_VENDOR_OUIS[oui] ?: oui
                        vendorOuis += label
                    }
                }
                IE_EXTENSION -> {
                    // Handle both API 33+ (idExt separated) and API 30-32 (extId in bytes[0])
                    val (extId, payload) = if (ie.idExt > 0) {
                        ie.idExt to ie.bytes
                    } else if (ie.bytes.size >= 2) {
                        (ie.bytes[0].toInt() and 0xFF) to ie.bytes.copyOfRange(1, ie.bytes.size)
                    } else {
                        0 to ByteArray(0)
                    }
                    when (extId) {
                        EXT_HE_CAPABILITIES -> {
                            if (parseHeCapabilitiesTwtResponder(payload)) {
                                supportsTwt = true
                            }
                        }
                        EXT_HE_OPERATION -> {
                            val (color, disabled) = parseHeOperationBssColor(payload)
                            if (color != null) bssColor = color
                            bssColorDisabled = disabled
                        }
                        EXT_EHT_CAPABILITIES -> {
                            val (eht320, eht4096) = parseEhtCapabilities(payload)
                            if (eht320) supportsEht320 = true
                            if (eht4096) supports4096Qam = true
                        }
                        EXT_EHT_OPERATION -> {
                            // EHT Operation: if EHT Op Info present (bit 0 of byte 0) and channel width == 4 (320 MHz)
                            if (payload.size >= 6 && (payload[0].toInt() and 0x01) != 0) {
                                val widthBits = payload[5].toInt() and 0x07
                                if (widthBits == 4) supportsEht320 = true
                            }
                        }
                    }
                }
            }
        }

        return RoamingAndSpectrumFlags(
            supports80211k = has11k,
            supports80211v = has11v,
            supports80211r = has11r,
            supportsPmf = hasPmf,
            pmfRequired = pmfRequired,
            hasLegacyTkipCipher = hasLegacyTkip,
            isDfsChannel = is5GhzDfsChannel(band, channel, channelWidthMhz, centerChannel),
            qbssLoad = qbssLoad,
            bssColor = bssColor,
            bssColorDisabled = bssColorDisabled,
            supportsTwtResponder = supportsTwt,
            supportsEht320Mhz = supportsEht320,
            supports4096Qam = supports4096Qam,
            countryCode = countryCode,
            vendorIeCount = vendorIeCount,
            vendorOuiTags = vendorOuis.toList()
        )
    }

    /**
     * Parses IEEE 802.11 RSN IE (ID 48):
     * Version (2) + Group Cipher (4) + Pairwise Count (2) + 4*N + AKM Count (2) + 4*M + RSN Capabilities (2).
     */
    internal fun parseRsnFlags(bytes: ByteArray): RsnParsedFlags {
        if (bytes.size < 8) return RsnParsedFlags()
        var hasLegacy = false
        // Group data cipher suite at bytes[2..5]: IEEE OUI 00:0F:AC, type 1=WEP-40, 2=TKIP, 5=WEP-104
        if (isLegacyCipherSuite(bytes, 2)) hasLegacy = true

        var pos = 6
        if (pos + 2 > bytes.size) return RsnParsedFlags(hasLegacyTkipOrWep = hasLegacy)
        val pairwiseCount = readLe16(bytes, pos)
        pos += 2
        if (pos + pairwiseCount * 4 > bytes.size) return RsnParsedFlags(hasLegacyTkipOrWep = hasLegacy)
        repeat(pairwiseCount) { idx ->
            if (isLegacyCipherSuite(bytes, pos + idx * 4)) hasLegacy = true
        }
        pos += pairwiseCount * 4

        if (pos + 2 > bytes.size) return RsnParsedFlags(hasLegacyTkipOrWep = hasLegacy)
        val akmCount = readLe16(bytes, pos)
        pos += 2 + akmCount * 4
        if (pos + 2 > bytes.size) return RsnParsedFlags(hasLegacyTkipOrWep = hasLegacy)
        val rsnCaps = readLe16(bytes, pos)
        // Bit 6 = MFPR (0x0040), Bit 7 = MFPC (0x0080)
        return RsnParsedFlags(
            pmfRequired = (rsnCaps and 0x0040) != 0,
            pmfCapable = (rsnCaps and 0x0080) != 0,
            hasLegacyTkipOrWep = hasLegacy
        )
    }

    internal fun parseRsnHasPmf(bytes: ByteArray): Boolean {
        val f = parseRsnFlags(bytes)
        return f.pmfCapable || f.pmfRequired
    }

    private fun isLegacyCipherSuite(bytes: ByteArray, offset: Int): Boolean {
        if (offset + 4 > bytes.size) return false
        val b0 = bytes[offset].toInt() and 0xFF
        val b1 = bytes[offset + 1].toInt() and 0xFF
        val b2 = bytes[offset + 2].toInt() and 0xFF
        val type = bytes[offset + 3].toInt() and 0xFF
        val isIeeeOui = b0 == 0x00 && b1 == 0x0F && b2 == 0xAC
        val isWpaOui = b0 == 0x00 && b1 == 0x50 && b2 == 0xF2
        return (isIeeeOui || isWpaOui) && (type == 1 || type == 2 || type == 5)
    }

    private fun readLe16(data: ByteArray, offset: Int): Int =
        (data[offset].toInt() and 0xFF) or ((data[offset + 1].toInt() and 0xFF) shl 8)
}
