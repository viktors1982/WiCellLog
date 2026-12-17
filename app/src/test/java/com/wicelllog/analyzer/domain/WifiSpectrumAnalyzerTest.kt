package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.WifiBand
import com.wicelllog.analyzer.data.model.WifiScanAp
import com.wicelllog.analyzer.data.model.WifiSecurityLevel
import com.wicelllog.analyzer.data.model.WifiStandard
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class WifiSpectrumAnalyzerTest {

    private fun fakeAp(
        ssid: String,
        bssid: String,
        rssi: Int,
        freq: Int,
        width: Int = 20,
        security: WifiSecurityLevel = WifiSecurityLevel.WPA2_PSK,
        wps: Boolean = false,
        vendor: String = "Ubiquiti"
    ): WifiScanAp {
        val band = RfFrequencyDecoder.wifiBandFromFrequency(freq)
        val ch = RfFrequencyDecoder.wifiChannelFromFrequency(freq)
        return WifiScanAp(
            ssid = ssid,
            bssid = bssid,
            rssiDbm = rssi,
            frequencyMhz = freq,
            centerFreq0Mhz = freq,
            channel = ch,
            centerChannel = ch,
            channelWidthMhz = width,
            band = band,
            standard = WifiStandard.WIFI_6,
            security = security,
            capabilities = security.label,
            hasWps = wps,
            isHidden = ssid.isBlank(),
            vendor = vendor
        )
    }

    @Test
    fun channelRecommenderAvoidsCongested24GhzChannels() {
        val congestedAps = listOf(
            fakeAp("Net1", "AA:00:00:00:00:01", -45, 2412), // Ch 1 strong
            fakeAp("Net2", "AA:00:00:00:00:02", -50, 2412), // Ch 1 strong
            fakeAp("Net3", "AA:00:00:00:00:03", -48, 2437), // Ch 6 strong
            fakeAp("Net4", "AA:00:00:00:00:04", -55, 2437)  // Ch 6 strong
        )
        val scores = WifiSpectrumAnalyzer.scoreChannels(congestedAps, WifiBand.BAND_2_4_GHZ)
        val ch1 = scores.first { it.channel == 1 }
        val ch6 = scores.first { it.channel == 6 }
        val ch11 = scores.first { it.channel == 11 }

        assertTrue("Ch 11 should score higher than congested Ch 1", ch11.score > ch1.score)
        assertTrue("Ch 11 should score higher than congested Ch 6", ch11.score > ch6.score)
        assertTrue("Ch 11 should be recommended", ch11.recommended)
    }

    @Test
    fun channelScoringWorksWithEmptyScanAnd6GhzBand() {
        val scores6g = WifiSpectrumAnalyzer.scoreChannels(emptyList(), WifiBand.BAND_6_GHZ)
        assertTrue(scores6g.isNotEmpty())
        assertTrue(scores6g.all { it.score == 100 })
        assertEquals(0, WifiSpectrumAnalyzer.scoreChannels(emptyList(), WifiBand.UNKNOWN).size)
    }

    @Test
    fun securityAuditDetectsEvilTwinWepAndMeshGroups() {
        val aps = listOf(
            fakeAp("CorpWiFi", "78:8A:20:00:00:01", -52, 5180, security = WifiSecurityLevel.WPA3_SAE, vendor = "Ubiquiti"),
            fakeAp("CorpWiFi", "78:8A:20:00:00:02", -58, 5220, security = WifiSecurityLevel.OPEN, vendor = "TP-Link"),
            fakeAp("OldRouter", "00:1D:0F:00:00:03", -65, 2437, security = WifiSecurityLevel.WEP, wps = true, vendor = "TP-Link"),
            fakeAp("", "4C:5E:0C:00:00:04", -72, 2462, security = WifiSecurityLevel.WPA2_PSK, vendor = "MikroTik")
        )
        val audit = WifiSpectrumAnalyzer.auditSecurity(aps)
        assertEquals(4, audit.totalAps)
        assertEquals(1, audit.wpa3Count)
        assertEquals(1, audit.wpa2Count)
        assertEquals(2, audit.weakOrOpenCount) // OPEN + WEP
        assertEquals(1, audit.wpsEnabledCount)
        assertEquals(1, audit.hiddenSsidCount)
        assertEquals(1, audit.meshGroups.size)
        assertEquals("CorpWiFi", audit.meshGroups.first().ssid)
        assertTrue(audit.rogueFindings.any { it.ssid == "CorpWiFi" && it.severity == "HIGH" })
        assertTrue(audit.rogueFindings.any { it.ssid == "OldRouter" && it.severity == "HIGH" })
    }

    @Test
    fun capabilityParsingDetectsWpa3OweWepAndOpen() {
        assertEquals(WifiSecurityLevel.WPA3_SAE, WifiSpectrumAnalyzer.parseSecurity("[WPA3-SAE-CCMP][ESS]"))
        assertEquals(WifiSecurityLevel.WPA2_WPA3, WifiSpectrumAnalyzer.parseSecurity("[WPA2-PSK+SAE-CCMP][ESS]"))
        assertEquals(WifiSecurityLevel.OWE, WifiSpectrumAnalyzer.parseSecurity("[OWE-CCMP][ESS]"))
        assertEquals(WifiSecurityLevel.WEP, WifiSpectrumAnalyzer.parseSecurity("[WEP][ESS]"))
        assertEquals(WifiSecurityLevel.OPEN, WifiSpectrumAnalyzer.parseSecurity("[ESS]"))
        assertTrue(WifiSpectrumAnalyzer.hasWps("[WPA2-PSK-CCMP][WPS][ESS]"))
    }
}
