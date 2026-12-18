package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.local.RfSampleEntity
import com.wicelllog.analyzer.data.model.ActivityKind
import com.wicelllog.analyzer.data.model.BufferbloatResult
import com.wicelllog.analyzer.data.model.CellBandInfo
import com.wicelllog.analyzer.data.model.CellGeneration
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import com.wicelllog.analyzer.data.model.DeviceGeoPoint
import com.wicelllog.analyzer.data.model.NeighborCellSnapshot
import com.wicelllog.analyzer.data.model.SignalGrade
import com.wicelllog.analyzer.data.model.SpeedTestPhase
import com.wicelllog.analyzer.data.model.WifiBand
import com.wicelllog.analyzer.data.model.WifiConnectionInfo
import com.wicelllog.analyzer.data.model.WifiScanAp
import com.wicelllog.analyzer.data.model.WifiSecurityLevel
import com.wicelllog.analyzer.data.model.WifiStandard
import com.wicelllog.analyzer.ui.cell.buildOrderedMapOverlays
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.StringWriter

class RfEngineeringAndMapTest {

    // --- Feature #42: RF Engineering Calculator ---

    @Test
    fun lteAndNrCellIdRoundTripAndFsplFresnelCalculationsAreAccurate() {
        val eci = RfEngineeringCalculator.lteEciFromEnbSector(12345L, 3)
        assertEquals(3160323L, eci)
        assertEquals(12345L to 3, RfFrequencyDecoder.extractLteEnbAndSector(eci!!))

        val nci = RfEngineeringCalculator.nrNciFromGnbSector(54321L, 12, gnbBits = 24)
        assertNotNull(nci)
        assertEquals(54321L to 12, RfFrequencyDecoder.extractNrGnbAndSector(nci!!, gnbBitLength = 24))

        // Invalid bounds rejected
        assertNull(RfEngineeringCalculator.lteEciFromEnbSector(-1L, 0))
        assertNull(RfEngineeringCalculator.lteEciFromEnbSector(100L, 256))
        assertNull(RfEngineeringCalculator.computePathLossAndFresnel(0.0, 3500.0))
        assertNull(RfEngineeringCalculator.computePathLossAndFresnel(1.0, 3500.0, txPowerDbm = Double.NaN))

        // FSPL at 1 km & 2400 MHz: 20*log10(1) + 20*log10(2400) + 32.44 ≈ 100.04 dB
        val pl = RfEngineeringCalculator.computePathLossAndFresnel(1.0, 2400.0)
        assertNotNull(pl)
        assertEquals(100.04, pl!!.fsplDb, 0.15)
        // 1st Fresnel radius at 1 km, 2.4 GHz: 8.656 * sqrt(1 / 2.4) ≈ 5.59 m
        assertEquals(5.59, pl.fresnelRadiusMeters, 0.1)
    }

    // --- Feature #40: Carrier Aggregation & Activity Readiness ---

    @Test
    fun carrierAggregationAndActivityReadinessScaleWithRadioQuality() {
        val cell5g = CellTowerSnapshot(
            generation = CellGeneration.NR_5G_SA,
            bandInfo = CellBandInfo("n78", 3500.0, "n78 (3500.0 MHz)"),
            rsrpDbm = -78,
            sinrDb = 22,
            bandwidthKhz = 100_000,
            qualityScore = 96,
            grade = SignalGrade.A_PLUS
        )
        val neighbors = listOf(
            NeighborCellSnapshot(CellGeneration.LTE_4G, 12, 1850, "B3", -88, -9, null, null, -10),
            NeighborCellSnapshot(CellGeneration.NR_5G_SA, 24, 154570, "n28", -85, -8, null, null, -7)
        )
        val ca2x2 = RfEngineeringCalculator.estimateCellularThroughput(cell5g, neighbors, mimoLayers = 2)
        val ca4x4 = RfEngineeringCalculator.estimateCellularThroughput(cell5g, neighbors, mimoLayers = 4)
        assertEquals("256QAM", ca2x2.modulation)
        assertEquals(listOf("B3", "n28"), ca2x2.secondaryBands)
        assertTrue("4x4 MIMO peak should exceed 2x2 MIMO", ca4x4.estimatedPeakMbps > ca2x2.estimatedPeakMbps * 1.8)

        val goodWifi = WifiConnectionInfo(
            isConnected = true,
            rssiDbm = -52,
            rxLinkSpeedMbps = 866,
            qualityScore = 96,
            grade = SignalGrade.A_PLUS
        )
        val readiness = RfEngineeringCalculator.evaluateActivityReadiness(goodWifi, cell5g)
        assertEquals(4, readiness.size)
        assertTrue(readiness.first { it.kind == ActivityKind.STREAMING_4K }.score >= 85)
        assertTrue(readiness.first { it.kind == ActivityKind.ONLINE_GAMING }.score >= 80)

        // Failed / incomplete bufferbloat results must NOT pollute activity readiness scores
        val failedBloat = BufferbloatResult(
            idleMedianMs = 0.0,
            downloadMbps = 0.0,
            downloadBloatDeltaMs = 500.0,
            phase = SpeedTestPhase.FAILED,
            error = "Offline"
        )
        val readinessWithFailedBloat = RfEngineeringCalculator.evaluateActivityReadiness(
            wifi = goodWifi,
            cell = cell5g,
            bufferbloat = failedBloat
        )
        assertEquals(readiness, readinessWithFailedBloat)
    }

    // --- Feature #41: Sector Cone Polygon & Map Overlay Z-Order ---

    @Test
    fun sectorConePolygonStartsAndClosesAtTowerWithExpectedBearingDistance() {
        val towerLat = 56.9496
        val towerLon = 24.1052
        val cone = CellTowerTriangulator.buildSectorConePolygon(
            towerLat = towerLat,
            towerLon = towerLon,
            azimuthDeg = 90.0, // East
            radiusMeters = 1000.0,
            beamWidthDeg = 60.0,
            arcSteps = 6
        )
        assertEquals(9, cone.size) // apex + 7 arc vertices + closing apex
        assertEquals(towerLat, cone.first().first, 1e-6)
        assertEquals(towerLon, cone.first().second, 1e-6)
        assertEquals(cone.first(), cone.last())

        // Mid-arc vertex (index 4) should be ~1000m due East
        val mid = cone[4]
        val dist = CellTowerTriangulator.haversineDistanceMeters(towerLat, towerLon, mid.first, mid.second)
        val brng = CellTowerTriangulator.bearingDegrees(towerLat, towerLon, mid.first, mid.second)
        assertEquals(1000.0, dist, 15.0)
        assertEquals(90.0, brng, 1.5)

        assertEquals(0.0, CellTowerTriangulator.estimateSectorAzimuthFromId(0), 0.01)
        assertEquals(120.0, CellTowerTriangulator.estimateSectorAzimuthFromId(1), 0.01)
        assertEquals(240.0, CellTowerTriangulator.estimateSectorAzimuthFromId(2), 0.01)
    }

    @Test
    fun proMapOverlaysKeepSectorConeAndRsrpDotsBelowServingAndDeviceMarkers() {
        val ordered = buildOrderedMapOverlays(
            trackLines = listOf("track"),
            rangeCircle = "range",
            taCircle = "ta",
            linkLine = "link",
            nearbyMarkers = listOf("nearby"),
            servingTowerMarker = "serving",
            deviceMarker = "device",
            sectorCone = "sector-cone",
            rsrpDots = listOf("dot-1", "dot-2")
        )
        assertEquals(
            listOf("dot-1", "dot-2", "track", "range", "sector-cone", "ta", "link", "nearby", "serving", "device"),
            ordered
        )
    }

    // --- Feature #44: WiGLE v1.4 Wardriving CSV Exporter ---

    @Test
    fun wigleCsvExportProducesStandardHeaderAndWifiAndCellularRows() {
        val sample = RfSampleEntity(
            id = 1,
            timestampMs = 1_750_000_000_000L,
            wifiSsid = "OfficeWiFi",
            wifiBssid = "AA:BB:CC:11:22:33",
            wifiRssiDbm = -58,
            wifiChannel = 36,
            cellGeneration = "5G SA",
            cellOperator = "LMT",
            cellMcc = 247,
            cellMnc = 1,
            cellTac = 1024,
            cellCi = 3160323L,
            cellPci = 120,
            cellBand = "n78",
            cellRsrpDbm = -84,
            latitude = 56.9496,
            longitude = 24.1052,
            accuracyMeters = 5f
        )
        val scanAp = WifiScanAp(
            ssid = "NeighborAP",
            bssid = "11:22:33:44:55:66",
            rssiDbm = -72,
            frequencyMhz = 2437,
            centerFreq0Mhz = 2437,
            channel = 6,
            centerChannel = 6,
            channelWidthMhz = 20,
            band = WifiBand.BAND_2_4_GHZ,
            standard = WifiStandard.WIFI_6,
            security = WifiSecurityLevel.WPA3_SAE,
            capabilities = "[WPA2-SAE-CCMP][ESS]",
            hasWps = false,
            isHidden = false,
            vendor = "Ubiquiti"
        )
        val sw = StringWriter()
        RfDataExporter.exportWigleCsv(
            samples = listOf(sample),
            scanAps = listOf(scanAp),
            deviceGeo = DeviceGeoPoint(56.9496, 24.1052, 5f),
            writer = sw
        )
        val out = sw.toString()
        assertTrue(out.startsWith("WigleWifi-1.4,"))
        assertTrue(out.contains("MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,CurrentLatitude,CurrentLongitude,AltitudeMeters,AccuracyMeters,Type"))
        assertTrue(out.contains("AA:BB:CC:11:22:33,OfficeWiFi"))
        assertTrue(out.contains("247_1_1024_3160323,LMT,n78"))
        assertTrue(out.contains("11:22:33:44:55:66,NeighborAP"))
    }
}
