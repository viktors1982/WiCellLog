package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.local.CellTowerEntity
import com.wicelllog.analyzer.data.local.RfSampleEntity
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.StringWriter

class RfDataExporterTest {

    private val sampleList = listOf(
        RfSampleEntity(
            id = 1,
            sessionId = 10,
            timestampMs = 1_750_000_000_000L,
            wifiSsid = "Office, \"Main\" & Lab",
            wifiBssid = "78:8A:20:11:22:33",
            wifiRssiDbm = -54,
            wifiFreqMhz = 5180,
            wifiChannel = 36,
            wifiLinkMbps = 866,
            cellGeneration = "5G SA",
            cellOperator = "LMT",
            cellMcc = 247,
            cellMnc = 1,
            cellTac = 1024,
            cellCi = 3160323L,
            cellPci = 120,
            cellBand = "n78",
            cellRsrpDbm = -82,
            cellRsrqDb = -8,
            cellSinrDb = 18,
            cellTa = 4,
            latitude = 56.9496,
            longitude = 24.1052,
            accuracyMeters = 6.5f
        ),
        RfSampleEntity(
            id = 2,
            sessionId = 10,
            timestampMs = 1_750_000_005_000L,
            cellGeneration = "4G LTE",
            cellBand = "B3",
            cellCi = 3160324L,
            cellRsrpDbm = -108,
            latitude = 56.9502,
            longitude = 24.1060
        )
    )

    private val towerList = listOf(
        CellTowerEntity(
            towerKey = "5G SA:247:1:1024:3160323",
            radio = "NR",
            mcc = 247,
            mnc = 1,
            lacOrTac = 1024,
            cellId = 3160323L,
            latitude = 56.9510,
            longitude = 24.1080,
            rangeMeters = 600,
            source = "BEACONDB",
            sampleCount = 3,
            updatedAtMs = 1_750_000_000_000L
        )
    )

    @Test
    fun csvExportProperlyEscapesQuotesAndCommas() {
        val sw = StringWriter()
        RfDataExporter.exportCsv(sampleList, sw)
        val csv = sw.toString()
        assertTrue(csv.startsWith("timestamp_iso,timestamp_ms,session_id"))
        assertTrue(csv.contains("\"Office, \"\"Main\"\" & Lab\""))
        assertTrue(csv.contains("56.9496,24.1052"))
    }

    @Test
    fun jsonAndGeoJsonContainSamplesAndTowers() {
        val jsonSw = StringWriter()
        RfDataExporter.exportJson(sampleList, towerList, jsonSw)
        val json = jsonSw.toString()
        assertTrue(json.contains(""""sampleCount":2"""))
        assertTrue(json.contains(""""towerCount":1"""))
        assertTrue(json.contains(""""Office, \"Main\" & Lab""""))

        val geoSw = StringWriter()
        RfDataExporter.exportGeoJson(sampleList, towerList, geoSw)
        val geo = geoSw.toString()
        assertTrue(geo.contains(""""type":"FeatureCollection""""))
        assertTrue(geo.contains("[24.1052,56.9496]"))
        assertTrue(geo.contains(""""kind":"tower""""))
    }

    @Test
    fun kmlExportEscapesXmlAndBuildsTrackLineAndPins() {
        val kmlSw = StringWriter()
        RfDataExporter.exportKml("Riga Drive <Test> & Check", sampleList, towerList, kmlSw)
        val kml = kmlSw.toString()
        assertTrue(kml.contains("<kml xmlns=\"http://www.opengis.net/kml/2.2\">"))
        assertTrue(kml.contains("Riga Drive &lt;Test&gt; &amp; Check"))
        assertTrue(kml.contains("<LineString>"))
        assertTrue(kml.contains("#sigStrong"))
        assertTrue(kml.contains("#sigWeak"))
        assertTrue(kml.contains("#towerPin"))
    }

    @Test
    fun jsonAndGeoJsonEscapeControlCharsAndGuardNonFiniteCoordinates() {
        val tricky = listOf(
            RfSampleEntity(
                id = 9,
                timestampMs = 1_750_000_010_000L,
                wifiSsid = "Tab\tBell\u0007Net",
                latitude = Double.NaN,
                longitude = Double.POSITIVE_INFINITY
            )
        )
        val swJson = StringWriter()
        RfDataExporter.exportJson(tricky, emptyList(), swJson)
        val json = swJson.toString()
        assertTrue(json.contains("""Tab\tBell\u0007Net"""))
        assertTrue(json.contains(""""lat":null,"lon":null"""))

        val swGeo = StringWriter()
        RfDataExporter.exportGeoJson(tricky, emptyList(), swGeo)
        assertTrue(swGeo.toString().contains(""""features":[]"""))
    }
}
