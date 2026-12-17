package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.PingSample
import com.wicelllog.analyzer.data.model.SignalGrade
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkPortCatalogTest {

    @Test
    fun parsesCustomPortRangesAndDeduplicates() {
        val parsed = NetworkPortCatalog.parseCustomPorts("443, 22, 80-82, 22, invalid, 70000")
        assertEquals(listOf(22, 80, 81, 82, 443), parsed)
    }

    @Test
    fun classifiesCommonHomeAndEnterpriseDevices() {
        assertEquals(
            "Router / Gateway",
            NetworkPortCatalog.classifyDeviceType(true, false, "", "", listOf(53, 80))
        )
        assertEquals(
            "Smart Home / IoT",
            NetworkPortCatalog.classifyDeviceType(false, false, "homeassistant", "", listOf(8123))
        )
        assertEquals(
            "Network Gear",
            NetworkPortCatalog.classifyDeviceType(false, false, "", "MikroTik", listOf(8291))
        )
        assertEquals(
            "NAS / Storage",
            NetworkPortCatalog.classifyDeviceType(false, false, "", "Synology NAS", listOf(5000, 5001))
        )
    }

    @Test
    fun wakeOnLanMagicPacketHasExact102ByteStructure() {
        val packet = NetworkPortCatalog.buildWolMagicPacket("AA:BB:CC:DD:EE:FF")
        assertNotNull(packet)
        assertEquals(102, packet!!.size)
        for (i in 0 until 6) {
            assertEquals(0xFF.toByte(), packet[i])
        }
        for (rep in 0 until 16) {
            val base = 6 + rep * 6
            assertEquals(0xAA.toByte(), packet[base])
            assertEquals(0xFF.toByte(), packet[base + 5])
        }

        // Dash-separated valid, malformed rejected
        assertNotNull(NetworkPortCatalog.buildWolMagicPacket("11-22-33-44-55-66"))
        assertNull(NetworkPortCatalog.buildWolMagicPacket("GG:BB:CC:DD:EE:FF"))
        assertNull(NetworkPortCatalog.buildWolMagicPacket("AA:BB:CC"))
    }

    @Test
    fun pingStatsComputesJitterLossAndGrade() {
        val cleanSamples = listOf(
            PingSample(1, true, 10.0),
            PingSample(2, true, 12.0),
            PingSample(3, true, 11.0),
            PingSample(4, true, 13.0)
        )
        val clean = NetworkPortCatalog.computePingStats("1.1.1.1", cleanSamples)
        assertEquals(0.0, clean.lossPercent, 0.01)
        assertEquals(11.5, clean.avgMs!!, 0.01)
        // |12-10| + |11-12| + |13-11| = 2 + 1 + 2 = 5 / 3 = 1.666...
        assertEquals(1.67, clean.jitterMs!!, 0.05)
        assertEquals(SignalGrade.A_PLUS, clean.grade)

        val lossy = NetworkPortCatalog.computePingStats(
            "1.1.1.1",
            listOf(PingSample(1, false, null), PingSample(2, false, null))
        )
        assertEquals(100.0, lossy.lossPercent, 0.01)
        assertNull(lossy.avgMs)
        assertEquals(SignalGrade.D, lossy.grade)
        assertTrue(NetworkPortCatalog.serviceName(8123).contains("Home Assistant"))
    }
}
