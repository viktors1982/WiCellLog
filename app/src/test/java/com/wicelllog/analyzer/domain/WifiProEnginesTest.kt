package com.wicelllog.analyzer.domain

import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.BitMatrix
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.decoder.Decoder
import com.wicelllog.analyzer.data.model.HeatmapPoint
import com.wicelllog.analyzer.data.model.WifiBand
import com.wicelllog.analyzer.data.model.WifiQrSecurity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.EnumMap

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
        // 5 GHz 160 MHz channel 36 (center ch 50) overlaps UNII-2A DFS channels 52..64
        assertFalse(WifiIeDecoder.is5GhzDfsChannel(WifiBand.BAND_5_GHZ, 36, channelWidthMhz = 80, centerChannel = 42))
        assertTrue(WifiIeDecoder.is5GhzDfsChannel(WifiBand.BAND_5_GHZ, 36, channelWidthMhz = 160, centerChannel = 50))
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
    fun qrCodeEncoderRoundTripsThroughRealZxingDecoderAcrossVersions1To10Utf8AndEccDamage() {
        assertNull(QrCodeEncoder.encode(""))
        assertNull(QrCodeEncoder.encode("A".repeat(214))) // exceeds V10 byte-mode limit (213 B)

        // Exact test cases spanning V1..V10, including UTF-8 Latvian SSIDs, escaped punctuation,
        // and the exact 86-byte V6 regression payload that previously triggered false finder patterns without Rule 3.
        val cases = listOf(
            "HI" to 1,
            "12345678901234" to 1,
            "123456789012345" to 2,
            "WIFI:T:WPA;S:Lab;P:12345678;;" to 3,
            QrCodeEncoder.formatWifiQrPayload("Māja_5GHz", "Parole;:\"\\,123", WifiQrSecurity.WPA3_SAE, true) to 4,
            QrCodeEncoder.formatWifiQrPayload("ĀČĒĢĪĶĻŅŠŪŽ", "āčēģīķļņšūž", WifiQrSecurity.WPA_WPA2, false) to 4,
            "X".repeat(70) to 5,
            buildString { repeat(86) { append(('!' + (it % 90))) } } to 6,
            QrCodeEncoder.formatWifiQrPayload(
                ssid = "Enterprise-Campus-WiFi-6E-Mesh-Zone-A",
                password = "SuperLongSecurePassphraseWith63CharactersForTestingVersion7Plus!!",
                security = WifiQrSecurity.WPA_WPA2,
                isHidden = true
            ) to 8,
            "B".repeat(120) to 7,
            "C".repeat(165) to 9,
            "D".repeat(213) to 10
        )

        for ((payload, expectedVersion) in cases) {
            val matrix = QrCodeEncoder.encode(payload)
            assertNotNull("Expected non-null matrix for payload len=${payload.length}", matrix)
            assertEquals("Unexpected QR version for payload len=${payload.length}", expectedVersion, matrix!!.version)
            assertFinderPatternPresent(matrix, 0, 0)
            assertFinderPatternPresent(matrix, matrix.size - 7, 0)
            assertFinderPatternPresent(matrix, 0, matrix.size - 7)
            assertTrue(matrix.isDark(8, matrix.size - 8))

            // 1. Direct BitMatrix ISO/IEC 18004 decode
            assertEquals(payload, zxingDecodeDirect(matrix))

            // 2. Full camera-pipeline image decode (Detector + FinderPatternFinder + Alignment + RS Decoder)
            //    with 2 deliberately corrupted modules to verify Reed-Solomon Level M error correction!
            assertEquals(
                "ZXing image decode failed for V${matrix.version} len=${payload.length}",
                payload,
                zxingDecodeImage(matrix, flipModules = 2)
            )
        }
    }

    private fun zxingDecodeDirect(m: QrCodeEncoder.QrMatrix): String {
        val bm = BitMatrix(m.size, m.size)
        for (y in 0 until m.size) {
            for (x in 0 until m.size) {
                if (m.isDark(x, y)) bm.set(x, y)
            }
        }
        return Decoder().decode(bm).text
    }

    private fun zxingDecodeImage(m: QrCodeEncoder.QrMatrix, flipModules: Int = 0): String {
        val qz = 4
        val scale = 6
        val dim = (m.size + qz * 2) * scale
        val grid = Array(m.size) { y -> BooleanArray(m.size) { x -> m.isDark(x, y) } }
        for (f in 0 until flipModules) {
            val fx = m.size - 1 - (f % 4)
            val fy = m.size - 1 - (f / 4)
            grid[fy][fx] = !grid[fy][fx]
        }
        val lum = ByteArray(dim * dim) { 0xFF.toByte() }
        for (y in 0 until m.size) {
            for (x in 0 until m.size) {
                if (grid[y][x]) {
                    for (dy in 0 until scale) {
                        for (dx in 0 until scale) {
                            lum[((y + qz) * scale + dy) * dim + ((x + qz) * scale + dx)] = 0
                        }
                    }
                }
            }
        }
        val source = PlanarYUVLuminanceSource(lum, dim, dim, 0, 0, dim, dim, false)
        val bitmap = BinaryBitmap(HybridBinarizer(source))
        val hints = EnumMap<DecodeHintType, Any>(DecodeHintType::class.java)
        hints[DecodeHintType.TRY_HARDER] = true
        return QRCodeReader().decode(bitmap, hints).text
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
        // Negative / multi-turn & NaN edge cases stay cleanly inside [-180, 180]
        assertEquals(160.0, RfGeigerMath.headingDeltaDegrees(720.0, -200.0), 0.01)
        assertEquals(0.0, RfGeigerMath.headingDeltaDegrees(Double.NaN, 90.0), 0.01)
    }
}
