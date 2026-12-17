package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.CellGeneration
import com.wicelllog.analyzer.data.model.SignalGrade
import com.wicelllog.analyzer.data.model.WifiBand
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RfFrequencyDecoderTest {

    @Test
    fun wifiBandAndChannelDecodingCovers24_5_And6Ghz() {
        assertEquals(WifiBand.BAND_2_4_GHZ, RfFrequencyDecoder.wifiBandFromFrequency(2412))
        assertEquals(1, RfFrequencyDecoder.wifiChannelFromFrequency(2412))
        assertEquals(6, RfFrequencyDecoder.wifiChannelFromFrequency(2437))
        assertEquals(11, RfFrequencyDecoder.wifiChannelFromFrequency(2462))
        assertEquals(14, RfFrequencyDecoder.wifiChannelFromFrequency(2484))

        assertEquals(WifiBand.BAND_5_GHZ, RfFrequencyDecoder.wifiBandFromFrequency(5180))
        assertEquals(36, RfFrequencyDecoder.wifiChannelFromFrequency(5180))
        assertEquals(149, RfFrequencyDecoder.wifiChannelFromFrequency(5745))

        assertEquals(WifiBand.BAND_6_GHZ, RfFrequencyDecoder.wifiBandFromFrequency(5975))
        assertEquals(5, RfFrequencyDecoder.wifiChannelFromFrequency(5975))
        assertEquals(2, RfFrequencyDecoder.wifiChannelFromFrequency(5935))
        assertEquals(229, RfFrequencyDecoder.wifiChannelFromFrequency(7095))

        // Out of range safety
        assertEquals(WifiBand.UNKNOWN, RfFrequencyDecoder.wifiBandFromFrequency(0))
        assertEquals(0, RfFrequencyDecoder.wifiChannelFromFrequency(-1))
    }

    @Test
    fun lteEarfcnDecodesBalticEuropeanBandsAccurately() {
        // B3: EARFCN 1300 -> 1805 + 0.1 * (1300 - 1200) = 1815.0 MHz
        val b3 = RfFrequencyDecoder.decodeLteEarfcn(1300)
        assertEquals("B3", b3.bandName)
        assertEquals(1815.0, b3.downlinkMhz!!, 0.01)

        // B20 (800 MHz rural coverage): EARFCN 6300 -> 791 + 0.1 * (6300 - 6150) = 806.0 MHz
        val b20 = RfFrequencyDecoder.decodeLteEarfcn(6300)
        assertEquals("B20", b20.bandName)
        assertEquals(806.0, b20.downlinkMhz!!, 0.01)

        // B7 (2600 MHz urban): EARFCN 2850 -> 2630.0 MHz
        val b7 = RfFrequencyDecoder.decodeLteEarfcn(2850)
        assertEquals("B7", b7.bandName)
        assertEquals(2630.0, b7.downlinkMhz!!, 0.01)

        // B28 (700 MHz): EARFCN 9360 -> 773.0 MHz
        val b28 = RfFrequencyDecoder.decodeLteEarfcn(9360)
        assertEquals("B28", b28.bandName)
        assertEquals(773.0, b28.downlinkMhz!!, 0.01)
    }

    @Test
    fun nrArfcnDecodes5gSub6AndMmWave() {
        // n78 C-band 3500 MHz: ARFCN 633334 -> 3000 + 33334 * 0.015 = 3500.01 MHz
        val n78 = RfFrequencyDecoder.decodeCellBand(CellGeneration.NR_5G_SA, 633_334)
        assertEquals("n78", n78.bandName)
        assertEquals(3500.01, n78.downlinkMhz!!, 0.1)

        // n28 700 MHz: ARFCN 153600 -> 153600 * 0.005 = 768.0 MHz
        val n28 = RfFrequencyDecoder.decodeCellBand(CellGeneration.NR_5G_NSA, 153_600)
        assertEquals("n28", n28.bandName)
        assertEquals(768.0, n28.downlinkMhz!!, 0.1)

        // Invalid ARFCN
        val invalid = RfFrequencyDecoder.decodeCellBand(CellGeneration.NR_5G_SA, -1)
        assertEquals("Unknown", invalid.bandName)
        assertNull(invalid.downlinkMhz)
    }

    @Test
    fun lteEnbAndSectorExtractionHandlesBoundaries() {
        // eNB = 12345, sector = 3 -> ECI = (12345 << 8) | 3 = 3160323
        val pair = RfFrequencyDecoder.extractLteEnbAndSector(3_160_323L)
        assertNotNull(pair)
        assertEquals(12345L, pair!!.first)
        assertEquals(3, pair.second)

        assertNull(RfFrequencyDecoder.extractLteEnbAndSector(0L))
        assertNull(RfFrequencyDecoder.extractLteEnbAndSector(-5L))
        assertNull(RfFrequencyDecoder.extractLteEnbAndSector(999_999_999L))
    }

    @Test
    fun signalQualityAndGradingBounds() {
        assertEquals(100, RfFrequencyDecoder.wifiQualityScore(-40))
        assertEquals(0, RfFrequencyDecoder.wifiQualityScore(-105))
        assertEquals(50, RfFrequencyDecoder.wifiQualityScore(-75))

        assertEquals(SignalGrade.A_PLUS, RfFrequencyDecoder.gradeFromScore(90))
        assertEquals(SignalGrade.D, RfFrequencyDecoder.gradeFromScore(15))
        assertEquals(0, RfFrequencyDecoder.cellQualityScore(null))
        assertTrue(RfFrequencyDecoder.cellQualityScore(-80, 22) > RfFrequencyDecoder.cellQualityScore(-80, -5))
    }

    @Test
    fun ouiVendorLookupRecognizesRoutersAndRandomizedMacs() {
        assertEquals("MikroTik", OuiVendorLookup.lookupVendor("4C:5E:0C:11:22:33"))
        assertEquals("Ubiquiti", OuiVendorLookup.lookupVendor("78-8a-20-aa-bb-cc"))
        assertEquals("Randomized / Virtual MAC", OuiVendorLookup.lookupVendor("06:11:22:33:44:55"))
        assertEquals("Hidden / OS Restricted", OuiVendorLookup.lookupVendor("02:00:00:00:00:00"))
        assertTrue(OuiVendorLookup.isLocallyAdministered("DA:A1:19:00:11:22"))
    }

    @Test
    fun nrNsaDecodesLteAnchorEarfcnAndNrNciRejectsOverflow() {
        // 5G NSA LTE anchor EARFCN 1300 -> LTE B3 (1815.0 MHz), NOT bogus 6.5 MHz NR
        val anchor = RfFrequencyDecoder.decodeCellBand(CellGeneration.NR_5G_NSA, 1300)
        assertEquals("B3", anchor.bandName)
        assertEquals(1815.0, anchor.downlinkMhz!!, 0.01)

        // Valid 36-bit NR NCI vs CellInfo.UNAVAILABLE_LONG (Long.MAX_VALUE)
        val validNr = RfFrequencyDecoder.extractNrGnbAndSector((1000L shl 12) or 7L)
        assertNotNull(validNr)
        assertEquals(1000L, validNr!!.first)
        assertEquals(7, validNr.second)
        assertNull(RfFrequencyDecoder.extractNrGnbAndSector(Long.MAX_VALUE))
    }
}
