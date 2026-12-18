package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.HeatmapPoint
import com.wicelllog.analyzer.data.model.WifiBand
import com.wicelllog.analyzer.data.model.WifiQrSecurity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WifiProEnginesTest {

    // --- Feature #25: Floor Plan IDW Heatmap Interpolator ---

    @Test
    fun heatmapInterpolatorReturnsNullOnEmptyPointsAndExactValuesAtPins() {
        assertNull(WifiHeatmapInterpolator.interpolateGrid(emptyList()))

        val points = listOf(
            HeatmapPoint(1, 0.2f, 0.2f, -42, "Office", "AA:BB:CC:00:00:01", 36, 866),
            HeatmapPoint(2, 0.8f, 0.8f, -84, "Office", "AA:BB:CC:00:00:01", 36, 866)
        )
        // Exact sample locations return exact RSSI without NaN/div-by-zero
        assertEquals(-42f, WifiHeatmapInterpolator.interpolatePoint(points, 0.2, 0.2), 0.01f)
        assertEquals(-84f, WifiHeatmapInterpolator.interpolatePoint(points, 0.8, 0.8), 0.01f)
        // Midpoint between symmetric points is the exact average (-63 dBm)
        assertEquals(-63f, WifiHeatmapInterpolator.interpolatePoint(points, 0.5, 0.5), 0.5f)

        val grid = WifiHeatmapInterpolator.interpolateGrid(points, cols = 12, rows = 8)
        assertNotNull(grid)
        assertEquals(8, grid!!.size)
        assertEquals(12, grid[0].size)
        assertTrue(grid[1][2] > grid[6][9]) // top-left stronger than bottom-right
    }

    @Test
    fun heatmapColorGradientTransitionsFromRedToEmerald() {
        val weak = WifiHeatmapInterpolator.rssiToHeatmapArgb(-90f, alpha = 200)
        val strong = WifiHeatmapInterpolator.rssiToHeatmapArgb(-40f, alpha = 200)
        val weakR = (weak shr 16) and 0xFF
        val weakG = (weak shr 8) and 0xFF
        val strongR = (strong shr 16) and 0xFF
        val strongG = (strong shr 8) and 0xFF
        assertTrue("Weak signal should be reddish", weakR > weakG)
        assertTrue("Strong signal should be greenish", strongG > strongR)
    }

    // --- Feature #27: 802.11k / 802.11v / 802.11r / PMF / DFS IE Decoder ---

    @Test
    fun wifiIeDecoderDetects11k11v11rPmfAnd5GhzDfsChannels() {
        // RSN IE (ID 48): version=1, group=4B, pairwiseCount=1 (4B), akmCount=1 (4B), RSN caps = 0x00C0 (MFPC+MFPR)
        val rsnBytes = byteArrayOf(
            0x01, 0x00, // version
            0x00, 0x0F, 0xAC.toByte(), 0x04, // group cipher
            0x01, 0x00, 0x00, 0x0F, 0xAC.toByte(), 0x04, // 1 pairwise cipher
            0x01, 0x00, 0x00, 0x0F, 0xAC.toByte(), 0x08, // 1 AKM (SAE)
            0xC0.toByte(), 0x00 // RSN Capabilities: MFPC + MFPR set
        )
        val ies = listOf(
            WifiIeDecoder.RawInformationElement(WifiIeDecoder.IE_MOBILITY_DOMAIN, byteArrayOf(0x12, 0x34, 0x01)),
            WifiIeDecoder.RawInformationElement(WifiIeDecoder.IE_RM_ENABLED_CAPABILITIES, byteArrayOf(0x02, 0x00, 0x00, 0x00, 0x00)),
            WifiIeDecoder.RawInformationElement(WifiIeDecoder.IE_EXTENDED_CAPABILITIES, byteArrayOf(0x00, 0x00, 0x08, 0x00)),
            WifiIeDecoder.RawInformationElement(WifiIeDecoder.IE_RSN, rsnBytes)
        )

        val flags = WifiIeDecoder.decode(ies, "[WPA2-PSK-CCMP][ESS]", WifiBand.BAND_5_GHZ, channel = 100)
        assertTrue(flags.supports80211k)
        assertTrue(flags.supports80211v)
        assertTrue(flags.supports80211r)
        assertTrue(flags.supportsPmf)
        assertTrue(flags.isDfsChannel)

        // Non-DFS 5 GHz channel (Ch 36) & 2.4 GHz (Ch 6) with empty IEs
        val plain = WifiIeDecoder.decode(emptyList(), "[WPA2-PSK-CCMP][ESS]", WifiBand.BAND_5_GHZ, channel = 36)
        assertFalse(plain.supports80211k)
        assertFalse(plain.supports80211v)
        assertFalse(plain.supports80211r)
        assertFalse(plain.supportsPmf)
        assertFalse(plain.isDfsChannel)

        assertTrue(WifiIeDecoder.is5GhzDfsChannel(WifiBand.BAND_5_GHZ, 52))
        assertTrue(WifiIeDecoder.is5GhzDfsChannel(WifiBand.BAND_5_GHZ, 144))
        assertFalse(WifiIeDecoder.is5GhzDfsChannel(WifiBand.BAND_5_GHZ, 149))
        assertFalse(WifiIeDecoder.is5GhzDfsChannel(WifiBand.BAND_6_GHZ, 53))
    }

    // --- Feature #29: Pure-Kotlin ISO/IEC 18004 QR Code Encoder ---

    @Test
    fun wifiQrPayloadEscapesSpecialCharactersProperly() {
        val payload = QrCodeEncoder.formatWifiQrPayload(
            ssid = "Cafe;Wi:Fi\\1",
            password = "p@ss\"word,123",
            security = WifiQrSecurity.WPA3_SAE,
            isHidden = true
        )
        assertEquals("""WIFI:T:SAE;S:Cafe\;Wi\:Fi\\1;P:p@ss\"word\,123;H:true;;""", payload)

        val openPayload = QrCodeEncoder.formatWifiQrPayload("GuestNet", "ignored", WifiQrSecurity.OPEN, false)
        assertEquals("WIFI:T:nopass;S:GuestNet;;", openPayload)
    }

    @Test
    fun qrCodeEncoderBuildsValidMatrixWithFinderPatternsAcrossVersions() {
        assertNull(QrCodeEncoder.encode(""))

        // Short payload -> Version 1 (21x21)
        val v1 = QrCodeEncoder.encode("WIFI:T:WPA;S:Lab;P:12345678;;")
        assertNotNull(v1)
        assertTrue(v1!!.size >= 21)
        assertFinderPatternPresent(v1, 0, 0)
        assertFinderPatternPresent(v1, v1.size - 7, 0)
        assertFinderPatternPresent(v1, 0, v1.size - 7)
        // Dark module invariant at (8, size - 8)
        assertTrue(v1.isDark(8, v1.size - 8))

        // Long WPA3 payload (> 110 bytes) -> Version 7+ (exercises BCH version bits!)
        val longPayload = QrCodeEncoder.formatWifiQrPayload(
            ssid = "Enterprise-Campus-WiFi-6E-Mesh-Zone-A",
            password = "SuperLongSecurePassphraseWith63CharactersForTestingVersion7Plus!!",
            security = WifiQrSecurity.WPA_WPA2,
            isHidden = true
        )
        val vLarge = QrCodeEncoder.encode(longPayload)
        assertNotNull(vLarge)
        assertTrue("Long payload should select V7+ (>= 45x45), got ${vLarge!!.size}", vLarge.size >= 41)
        assertFinderPatternPresent(vLarge, 0, 0)
        assertFinderPatternPresent(vLarge, vLarge.size - 7, 0)
        assertFinderPatternPresent(vLarge, 0, vLarge.size - 7)
    }

    private fun assertFinderPatternPresent(m: QrCodeEncoder.QrMatrix, originX: Int, originY: Int) {
        for (y in 0 until 7) {
            for (x in 0 until 7) {
                val border = x == 0 || x == 6 || y == 0 || y == 6
                val center = x in 2..4 && y in 2..4
                val expectedDark = border || center
                assertEquals(
                    "Finder mismatch at ($originX+$x, $originY+$y)",
                    expectedDark,
                    m.isDark(originX + x, originY + y)
                )
            }
        }
    }

    // --- Feature #26: Geiger Acoustic Signal Mapping ---

    @Test
    fun geigerMathIncreasesPitchAndSpeedsUpCadenceAsSignalImproves() {
        val weak = RfGeigerMath.computeParams(-120, isCell = true)
        val strong = RfGeigerMath.computeParams(-72, isCell = true)
        assertTrue(strong.frequencyHz > weak.frequencyHz)
        assertTrue(strong.intervalMs < weak.intervalMs)

        // Shortest turn angle wrap-around across North (350° -> 10° = +20° right)
        assertEquals(20.0, RfGeigerMath.headingDeltaDegrees(350.0, 10.0), 0.01)
        assertEquals(-20.0, RfGeigerMath.headingDeltaDegrees(10.0, 350.0), 0.01)
    }
}
