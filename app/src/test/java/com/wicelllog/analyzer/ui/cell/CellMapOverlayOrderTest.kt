package com.wicelllog.analyzer.ui.cell

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Verifies deterministic bottom-to-top OSM map overlay ordering so late-arriving polygons
 * and nearby tower pins never render on top of the serving tower or device markers.
 */
class CellMapOverlayOrderTest {

    @Test
    fun overlaysMaintainDeterministicZOrderFromTrackUpToDeviceMarker() {
        val ordered = buildOrderedMapOverlays(
            trackLines = listOf("track-1", "track-2"),
            rangeCircle = "range-circle",
            taCircle = "ta-circle",
            linkLine = "link-line",
            nearbyMarkers = listOf("nearby-a", "nearby-b"),
            servingTowerMarker = "serving-tower",
            deviceMarker = "device-dot"
        )

        assertEquals(
            listOf(
                "track-1",
                "track-2",
                "range-circle",
                "ta-circle",
                "link-line",
                "nearby-a",
                "nearby-b",
                "serving-tower",
                "device-dot"
            ),
            ordered
        )
    }

    @Test
    fun overlaysOmitAbsentOptionalLayersCleanly() {
        val ordered = buildOrderedMapOverlays(
            trackLines = emptyList(),
            rangeCircle = null,
            taCircle = "ta-circle",
            linkLine = null,
            nearbyMarkers = listOf("nearby-a"),
            servingTowerMarker = null,
            deviceMarker = "device-dot"
        )

        assertEquals(listOf("ta-circle", "nearby-a", "device-dot"), ordered)
    }
}
