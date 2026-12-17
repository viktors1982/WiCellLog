package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.CellGeneration
import com.wicelllog.analyzer.data.model.CellLookupSource
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CellTowerTriangulatorTest {

    @Test
    fun haversineAndAzimuthBearingComputeAccurateGeography() {
        // Riga Old Town -> 1 degree due North (~111.19 km)
        val bearing = CellTowerTriangulator.computeBearing(56.9496, 24.1052, 57.9496, 24.1052)
        assertEquals(111_195.0, bearing.distanceMeters, 300.0)
        assertEquals(0.0, bearing.bearingDegrees, 0.5)
        assertEquals("N", bearing.cardinalDirection)

        // Due East
        val east = CellTowerTriangulator.computeBearing(56.9496, 24.1052, 56.9496, 24.2052)
        assertEquals("E", east.cardinalDirection)
        assertTrue(east.distanceMeters in 5_500.0..6_500.0)
    }

    @Test
    fun timingAdvanceDistanceFollows3gppSpecs() {
        // LTE TA=10 -> (10.5 * 78.12) = 820.26 m
        val lteDist = CellTowerTriangulator.estimateDistanceFromTimingAdvance(CellGeneration.LTE_4G, 10)
        assertNotNull(lteDist)
        assertEquals(820.26, lteDist!!, 1.0)

        // GSM TA=2 -> (2.5 * 553.85) = 1384.62 m
        val gsmDist = CellTowerTriangulator.estimateDistanceFromTimingAdvance(CellGeneration.GSM_2G, 2)
        assertNotNull(gsmDist)
        assertEquals(1384.62, gsmDist!!, 1.0)

        // Invalid negative or out-of-range TA
        assertNull(CellTowerTriangulator.estimateDistanceFromTimingAdvance(CellGeneration.LTE_4G, -1))
        assertNull(CellTowerTriangulator.estimateDistanceFromTimingAdvance(CellGeneration.GSM_2G, 99))
    }

    @Test
    fun signalWeightedCentroidPullsTowardStrongestObservation() {
        val obs = listOf(
            SignalGeoObservation(56.9500, 24.1000, signalDbm = -110, timingAdvance = 12),
            SignalGeoObservation(56.9600, 24.1200, signalDbm = -68, timingAdvance = 2)
        )
        val est = CellTowerTriangulator.estimateTowerLocationFromObservations(
            towerKey = "4G LTE:247:1:100:555",
            radio = "LTE",
            mcc = 247,
            mnc = 1,
            lacOrTac = 100,
            cellId = 555L,
            observations = obs
        )
        assertNotNull(est)
        assertEquals(CellLookupSource.RF_ESTIMATED, est!!.source)
        // Strongly weighted toward the -68 dBm observation (56.9600, 24.1200)
        assertTrue(est.latitude > 56.958)
        assertTrue(est.longitude > 24.116)
        assertEquals(2, est.sampleCount)
    }

    @Test
    fun beaconDbJsonRequestAndResponseCodecWorks() {
        val snap = CellTowerSnapshot(
            mcc = 247,
            mnc = 1,
            generation = CellGeneration.LTE_4G,
            ci = 3160323L,
            tacOrLac = 1042,
            pciOrPsc = 120,
            rsrpDbm = -84
        )
        val req = CellTowerTriangulator.buildBeaconDbRequestJson(snap)
        assertNotNull(req)
        assertTrue(req!!.contains(""""radioType":"lte""""))
        assertTrue(req.contains(""""mobileCountryCode":247"""))
        assertTrue(req.contains(""""cellId":3160323"""))

        val parsed = CellTowerTriangulator.parseBeaconDbResponse(
            """{"location":{"lat":56.9496,"lng":24.1052},"accuracy":420.5}"""
        )
        assertNotNull(parsed)
        assertEquals(56.9496, parsed!!.first, 0.0001)
        assertEquals(24.1052, parsed.second, 0.0001)
        assertEquals(420, parsed.third)

        assertNull(CellTowerTriangulator.parseBeaconDbResponse("""{"error":"not_found"}"""))
    }

    @Test
    fun openCellIdCsvParserSupportsBoth14ColBulkAnd8ColApiFormats() {
        // Header skipped
        assertNull(CellTowerTriangulator.parseOpenCellIdCsvLine("radio,mcc,net,area,cell,unit,lon,lat,range"))

        // 14-column OpenCelliD bulk CSV (Latvia MCC 247 LMT MNC 1)
        val bulk = CellTowerTriangulator.parseOpenCellIdCsvLine(
            "LTE,247,1,1024,3160323,120,24.1052,56.9496,1200,42,1,1700000000,1710000000,-85"
        )
        assertNotNull(bulk)
        assertEquals(247, bulk!!.mcc)
        assertEquals(1, bulk.mnc)
        assertEquals(1024, bulk.lacOrTac)
        assertEquals(3160323L, bulk.cellId)
        assertEquals(56.9496, bulk.latitude, 0.0001)
        assertEquals(24.1052, bulk.longitude, 0.0001)
        assertEquals(1200, bulk.rangeMeters)
        assertEquals(42, bulk.sampleCount)

        // 8-column OpenCelliD getInArea API CSV
        val compact = CellTowerTriangulator.parseOpenCellIdCsvLine(
            "GSM,247,2,500,98765,24.1200,56.9550,800"
        )
        assertNotNull(compact)
        assertEquals(56.9550, compact!!.latitude, 0.0001)
        assertEquals(24.1200, compact.longitude, 0.0001)
        assertEquals(800, compact.rangeMeters)

        // Malformed / invalid coordinates rejected
        assertNull(CellTowerTriangulator.parseOpenCellIdCsvLine("LTE,247,1,10,20,0,999.0,999.0,500"))
        // Null Island rejected
        assertNull(CellTowerTriangulator.parseOpenCellIdCsvLine("LTE,247,1,10,20,0,0.0,0.0,500"))
        // Quoted CSV fields accepted
        val quoted = CellTowerTriangulator.parseOpenCellIdCsvLine(
            "\"LTE\",\"247\",\"1\",\"1024\",\"3160323\",\"120\",\"24.1052\",\"56.9496\",\"1200\",\"42\""
        )
        assertNotNull(quoted)
        assertEquals(56.9496, quoted!!.latitude, 0.0001)
    }

    @Test
    fun timingAdvanceHandles5gNrMicrosAnd5gNsaLteAnchorAccurately() {
        // 5G SA Android API 34 timingAdvanceMicros = 5 us -> (5.5 * 299.792) = 1648.86 m
        val nrDist = CellTowerTriangulator.estimateDistanceFromTimingAdvance(CellGeneration.NR_5G_SA, 5)
        assertNotNull(nrDist)
        assertEquals(1648.86, nrDist!!, 1.0)
        assertNull(CellTowerTriangulator.estimateDistanceFromTimingAdvance(CellGeneration.NR_5G_SA, 2000))

        // 5G NSA anchor is CellInfoLte -> LTE TA units (10.5 * 78.12 = 820.26 m)
        val nsaDist = CellTowerTriangulator.estimateDistanceFromTimingAdvance(CellGeneration.NR_5G_NSA, 10)
        assertNotNull(nsaDist)
        assertEquals(820.26, nsaDist!!, 1.0)
    }

    @Test
    fun beaconDbMaps5gNsaToLteAnd5gSaToNrAndDisablesLacfFallback() {
        val nsaCell = CellTowerSnapshot(
            mcc = 247, mnc = 1, generation = CellGeneration.NR_5G_NSA,
            ci = 3160323L, tacOrLac = 1042, rsrpDbm = -88
        )
        val nsaReq = CellTowerTriangulator.buildBeaconDbRequestJson(nsaCell)!!
        assertTrue(nsaReq.contains(""""radioType":"lte""""))
        assertTrue(nsaReq.contains(""""lacf":false"""))

        val saCell = CellTowerSnapshot(
            mcc = 247, mnc = 1, generation = CellGeneration.NR_5G_SA,
            ci = 987654321L, tacOrLac = 0, rsrpDbm = -84
        )
        val saReq = CellTowerTriangulator.buildBeaconDbRequestJson(saCell)!!
        assertTrue(saReq.contains(""""radioType":"nr""""))
        assertTrue(!saReq.contains("locationAreaCode"))

        // Reject Null Island in response
        assertNull(CellTowerTriangulator.parseBeaconDbResponse("""{"location":{"lat":0.0,"lng":0.0},"accuracy":500}"""))
    }

    @Test
    fun rfTriangulationAppliesTimingAdvanceForDisplayRadioLabels() {
        val singleObs = listOf(SignalGeoObservation(56.9500, 24.1000, signalDbm = -95, timingAdvance = 25))
        val est = CellTowerTriangulator.estimateTowerLocationFromObservations(
            towerKey = "4G LTE:247:1:100:777",
            radio = "4G LTE",
            mcc = 247,
            mnc = 1,
            lacOrTac = 100,
            cellId = 777L,
            observations = singleObs
        )
        assertNotNull(est)
        // TA=25 on LTE -> (25.5 * 78.12) ≈ 1992m > default 350m
        assertTrue("Expected TA range ~1992m, got ${est!!.rangeMeters}", est.rangeMeters >= 1900)
    }
}
