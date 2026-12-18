package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.local.GatewayBaselineEntity
import com.wicelllog.analyzer.data.local.RfSampleEntity
import com.wicelllog.analyzer.data.local.SecurityAuditHistoryEntity
import com.wicelllog.analyzer.data.model.AnomalyRiskLevel
import com.wicelllog.analyzer.data.model.CellAnomalyCode
import com.wicelllog.analyzer.data.model.CellBandInfo
import com.wicelllog.analyzer.data.model.CellGeneration
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import com.wicelllog.analyzer.data.model.GatewayDriftType
import com.wicelllog.analyzer.data.model.NeighborCellSnapshot
import com.wicelllog.analyzer.data.model.PciCollisionType
import com.wicelllog.analyzer.data.model.SqmLinkType
import com.wicelllog.analyzer.data.model.VpnProtocolType
import com.wicelllog.analyzer.data.model.WifiBand
import com.wicelllog.analyzer.data.model.WifiConnectionInfo
import com.wicelllog.analyzer.data.model.WifiScanAp
import com.wicelllog.analyzer.data.model.WifiSecurityLevel
import com.wicelllog.analyzer.data.model.WifiStandard
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.StringWriter

class ApexRfSecurityEngineTest {

    @Test
    fun wifiIeDecoderExtractsBssColorTwtEhtCountryPmfRequiredAndVendorOuis() {
        // Country IE (ID 7): "LV "
        val countryIe = WifiIeDecoder.RawInformationElement(WifiIeDecoder.IE_COUNTRY, byteArrayOf('L'.code.toByte(), 'V'.code.toByte(), ' '.code.toByte()))
        // HE Capabilities (ID 255, Ext 35): byte 0 bit 2 (0x04) = TWT Responder
        val heCaps = WifiIeDecoder.RawInformationElement(WifiIeDecoder.IE_EXTENSION, byteArrayOf(0x04, 0, 0, 0, 0, 0), idExt = WifiIeDecoder.EXT_HE_CAPABILITIES)
        // HE Operation (ID 255, Ext 36): bytes 0..2 params, byte 3 = BSS Color 27 (0x1B)
        val heOp = WifiIeDecoder.RawInformationElement(WifiIeDecoder.IE_EXTENSION, byteArrayOf(0, 0, 0, 27), idExt = WifiIeDecoder.EXT_HE_OPERATION)
        // EHT Capabilities (ID 255, Ext 108): bytes 0..1 MAC, bytes 2..10 PHY (phy_cap_info[0..8]):
        // payload[2] bit 1 (0x02) = 320 MHz in 6 GHz; payload[10] bit 1 (0x02) = 4096-QAM wider-BW DL OFDMA
        val ehtCaps = WifiIeDecoder.RawInformationElement(
            WifiIeDecoder.IE_EXTENSION,
            byteArrayOf(0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0x02),
            idExt = WifiIeDecoder.EXT_EHT_CAPABILITIES
        )
        // RSN IE (ID 48): Version 1, Group CCMP (00:0F:AC:04), 1 pairwise CCMP, 1 AKM SAE, RSN Caps = 0x00C0 (MFPR+MFPC)
        val rsnBytes = byteArrayOf(
            0x01, 0x00,
            0x00, 0x0F, 0xAC.toByte(), 0x04,
            0x01, 0x00, 0x00, 0x0F, 0xAC.toByte(), 0x04,
            0x01, 0x00, 0x00, 0x0F, 0xAC.toByte(), 0x08,
            0xC0.toByte(), 0x00
        )
        val rsnIe = WifiIeDecoder.RawInformationElement(WifiIeDecoder.IE_RSN, rsnBytes)
        // Vendor IE (ID 221): Ubiquiti OUI 00:15:6D
        val vendorIe = WifiIeDecoder.RawInformationElement(WifiIeDecoder.IE_VENDOR_SPECIFIC, byteArrayOf(0x00, 0x15, 0x6D, 0x01))

        val flags = WifiIeDecoder.decode(
            elements = listOf(countryIe, heCaps, heOp, ehtCaps, rsnIe, vendorIe),
            capabilities = "[WPA3-SAE-CCMP][ESS]",
            band = WifiBand.BAND_6_GHZ,
            channel = 37,
            channelWidthMhz = 320
        )
        assertEquals("LV", flags.countryCode)
        assertEquals(27, flags.bssColor)
        assertFalse(flags.bssColorDisabled)
        assertTrue(flags.supportsTwtResponder)
        assertTrue(flags.supportsEht320Mhz)
        assertTrue(flags.supports4096Qam)
        assertTrue(flags.supportsPmf)
        assertTrue(flags.pmfRequired)
        assertFalse(flags.hasLegacyTkipCipher)
        assertEquals(1, flags.vendorIeCount)
        assertTrue(flags.vendorOuiTags.contains("Ubiquiti"))

        // Regression test: payload[8] = 0x01 (phy_cap_info[6] bit 0) MUST NOT false-positive as 4096-QAM,
        // and payload[10] = 0x01 (1024-QAM bit) MUST NOT false-positive as 4096-QAM; MCS 12-13 byte [13] MUST trigger.
        val ehtNo4k = WifiIeDecoder.parseEhtCapabilities(byteArrayOf(0, 0, 0x02, 0, 0, 0, 0, 0, 0x01, 0, 0x01, 0x22, 0x22, 0x00))
        assertTrue(ehtNo4k.first)
        assertFalse("phy_cap_info[6] bit 0 / 1024-QAM bit must not trigger 4096-QAM", ehtNo4k.second)

        val ehtMcs4k = WifiIeDecoder.parseEhtCapabilities(byteArrayOf(0, 0, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x22, 0x22, 0x22))
        assertFalse(ehtMcs4k.first)
        assertTrue("Non-zero EHT-MCS 12-13 NSS octet at payload[13] must trigger 4096-QAM", ehtMcs4k.second)
    }

    @Test
    fun bssColorCollisionOptimizerDetectsConflictsAndRecommendsCleanColor() {
        val ap1 = sampleAp("HomeWiFi", "AA:BB:CC:00:00:01", 36, WifiBand.BAND_5_GHZ, WifiStandard.WIFI_6, bssColor = 12)
        val ap2 = sampleAp("Neighbor6", "AA:BB:CC:00:00:02", 36, WifiBand.BAND_5_GHZ, WifiStandard.WIFI_6, bssColor = 12)
        val connected = WifiConnectionInfo(isConnected = true, ssid = "HomeWiFi", bssid = "AA:BB:CC:00:00:01", band = WifiBand.BAND_5_GHZ, channel = 36)

        val rep = ApexRfSecurityEngine.analyzeBssColorCollisions(connected, listOf(ap1, ap2))
        assertEquals(1, rep.collisions.size)
        assertEquals(12, rep.collisions.first().bssColor)
        assertTrue(rep.collisions.first().recommendedColor in 1..63 && rep.collisions.first().recommendedColor != 12)
        assertTrue(rep.recommendedColorForConnected != null && rep.recommendedColorForConnected != 12)
        assertTrue(rep.spatialReuseScore < 80)
    }

    @Test
    fun enterpriseWifiSecurityAuditScoresWpa3HardenedVsWeakOpen() {
        val strongAp = sampleAp(
            "CorpWiFi", "00:15:6D:11:22:33", 36, WifiBand.BAND_5_GHZ, WifiStandard.WIFI_6,
            security = WifiSecurityLevel.WPA3_SAE, pmfRequired = true, supportsPmf = true, countryCode = "LV"
        )
        val connStrong = WifiConnectionInfo(isConnected = true, ssid = "CorpWiFi", bssid = "00:15:6D:11:22:33", standard = WifiStandard.WIFI_6, securityLabel = "WPA3-SAE")
        val strongRes = ApexRfSecurityEngine.auditWifiEnterpriseSecurity(connStrong, listOf(strongAp))
        assertTrue("Expected >= 85% for hardened WPA3+PMF, got ${strongRes.scorePercent}", strongRes.scorePercent >= 85)
        assertFalse(strongRes.deauthVulnerable)
        assertFalse(strongRes.wpa3DowngradeRisk)

        val weakAp = sampleAp(
            "CafeFree", "00:15:6D:99:88:77", 6, WifiBand.BAND_2_4_GHZ, WifiStandard.WIFI_4,
            security = WifiSecurityLevel.OPEN, hasWps = true, pmfRequired = false, supportsPmf = false
        )
        val connWeak = WifiConnectionInfo(isConnected = true, ssid = "CafeFree", bssid = "00:15:6D:99:88:77", standard = WifiStandard.WIFI_4, securityLabel = "Open")
        val weakRes = ApexRfSecurityEngine.auditWifiEnterpriseSecurity(connWeak, listOf(weakAp))
        assertTrue("Expected < 50% for Open+WPS AP, got ${weakRes.scorePercent}", weakRes.scorePercent < 50)
        assertTrue(weakRes.deauthVulnerable)

        // Regression test: disconnected Wi-Fi must score 0 with empty checks (not a fake 63% Grade C)
        val disconnRes = ApexRfSecurityEngine.auditWifiEnterpriseSecurity(WifiConnectionInfo(isConnected = false), listOf(strongAp))
        assertEquals(0, disconnRes.scorePercent)
        assertTrue(disconnRes.checks.isEmpty())
    }

    @Test
    fun wifiMcsLinkBudgetAndMultiApPlannerAndMacPrivacy() {
        val mcs = ApexRfSecurityEngine.computeWifiMcsLinkBudget(
            txPowerDbm = 20.0, txGainDbi = 3.0, rxGainDbi = 0.0, cableLossDb = 0.5,
            frequencyMhz = 5200.0, distanceMeters = 6.0, extraObstacleLossDb = 4.0,
            channelWidthMhz = 80, spatialStreams = 2, standard = WifiStandard.WIFI_6
        )
        assertNotNull(mcs)
        assertTrue(mcs!!.maxMcsIndex >= 8)
        assertTrue(mcs.phyRateMbps > 600.0)
        assertTrue(mcs.estimatedTcpMbps > 400.0)
        assertNull(ApexRfSecurityEngine.computeWifiMcsLinkBudget(20.0, 0.0, 0.0, 0.0, 5200.0, -5.0, 0.0, 80, 2, WifiStandard.WIFI_6))
        assertNull(ApexRfSecurityEngine.computeWifiMcsLinkBudget(20.0, Double.NaN, 0.0, 0.0, 5200.0, 10.0, 0.0, 80, 2, WifiStandard.WIFI_6))

        // Regression test: Wi-Fi 5 with 320 MHz requested must clamp cleanly to 160 MHz (not fall back to 20 MHz!)
        val wifi5Clamped = ApexRfSecurityEngine.computeWifiMcsLinkBudget(
            20.0, 3.0, 0.0, 0.5, 5200.0, 4.0, 0.0, 320, 2, WifiStandard.WIFI_5
        )
        val wifi5At160 = ApexRfSecurityEngine.computeWifiMcsLinkBudget(
            20.0, 3.0, 0.0, 0.5, 5200.0, 4.0, 0.0, 160, 2, WifiStandard.WIFI_5
        )
        assertNotNull(wifi5Clamped)
        assertEquals(wifi5At160!!.phyRateMbps, wifi5Clamped!!.phyRateMbps, 0.1)

        // Regression test: Multi-AP 3-AP plan (80 MHz on 5 GHz, 160 MHz on 6 GHz) MUST assign strictly non-overlapping blocks
        val plan = ApexRfSecurityEngine.buildMultiApChannelPlan(emptyList(), apCount = 3)
        assertEquals(3, plan.items.size)
        assertEquals(3, plan.items.map { it.channel24 }.distinct().size)
        assertEquals(3, plan.items.map { it.bssColor }.distinct().size)
        val block80Ids = plan.items.map { ch ->
            when (ch.channel5) {
                in 36..48 -> 1
                in 52..64 -> 2
                in 100..112 -> 3
                in 116..128 -> 4
                in 132..144 -> 5
                in 149..161 -> 6
                else -> ch.channel5
            }
        }
        assertEquals("80 MHz 5 GHz channels must not overlap across APs: ${plan.items.map { it.channel5 }}", 3, block80Ids.distinct().size)
        val plan5 = ApexRfSecurityEngine.buildMultiApChannelPlan(emptyList(), apCount = 5)
        assertEquals(40, plan5.items.first().width5Mhz)
        assertEquals("5 APs on 40 MHz must all get distinct 40 MHz blocks", 5, plan5.items.map { it.channel5 }.distinct().size)
        assertEquals("5 APs on 6 GHz 160 MHz must get 5 distinct 160 MHz blocks", 5, plan5.items.map { it.channel6Psc / 32 }.distinct().size)

        assertEquals(true, ApexRfSecurityEngine.isLocallyAdministeredMac("DA:A1:19:44:55:66"))
        assertEquals(false, ApexRfSecurityEngine.isLocallyAdministeredMac("00:15:6D:44:55:66"))
        assertNull(ApexRfSecurityEngine.isLocallyAdministeredMac("02:00:00:00:00:00"))
    }

    @Test
    fun gatewayDriftWatchdogDetectsSpoofedVendorAndTlsChange() {
        val base = GatewayBaselineEntity(
            ssidKey = "Home|192.168.1.1", gatewayIp = "192.168.1.1", bssid = "00:0C:42:11:22:33",
            vendor = "MikroTik", tlsFingerprint = "AA:BB", baselineRttMs = 2.0, firstSeenMs = 1L, updatedAtMs = 1L
        )
        val ok = ApexRfSecurityEngine.evaluateGatewayDrift("Home", "192.168.1.1", "00:0C:42:11:22:33", "MikroTik", "AA:BB", 2.5, base)
        assertFalse(ok.isSuspicious)
        assertTrue(GatewayDriftType.STABLE_MATCH in ok.driftTypes)

        val spoof = ApexRfSecurityEngine.evaluateGatewayDrift("Home", "192.168.1.1", "DE:AD:BE:EF:00:01", "Espressif", "FF:EE", 35.0, base)
        assertTrue(spoof.isSuspicious)
        assertTrue(GatewayDriftType.VENDOR_CHANGED in spoof.driftTypes)
        assertTrue(GatewayDriftType.TLS_FINGERPRINT_CHANGED in spoof.driftTypes)
        assertTrue(GatewayDriftType.RTT_ANOMALY_SPIKE in spoof.driftTypes)
    }

    @Test
    fun sqmCakeCalculatorVpnMtuAndVlanPlanner() {
        val sqm = ApexRfSecurityEngine.computeSqmShaperConfig(300.0, 100.0, SqmLinkType.FIBER_PPPOE, 90)
        assertNotNull(sqm)
        assertEquals(270_000, sqm!!.ingressKbps)
        assertEquals(90_000, sqm.egressKbps)
        assertEquals(26, sqm.perPacketOverhead)
        assertTrue(sqm.openWrtSnippet.contains("option qdisc 'cake'"))
        assertNull(ApexRfSecurityEngine.computeSqmShaperConfig(0.0, 10.0, SqmLinkType.FTTH_DHCP))

        val wgV4 = ApexRfSecurityEngine.computeVpnMtuConfig(1500, outerIpv6 = false, VpnProtocolType.WIREGUARD)
        assertEquals(1440, wgV4!!.optimalTunnelMtu)
        assertEquals(1400, wgV4.tcpMssIpv4)
        val wgV6 = ApexRfSecurityEngine.computeVpnMtuConfig(1500, outerIpv6 = true, VpnProtocolType.WIREGUARD)
        assertEquals(1420, wgV6!!.optimalTunnelMtu)

        val vlan = ApexRfSecurityEngine.buildVlanSegmentationPlan("10.10")
        assertEquals(5, vlan.segments.size)
        assertTrue(vlan.segments.any { it.vlanId == 40 && it.clientIsolation })
    }

    @Test
    fun cellularPciModCollisionsPilotPollutionAnomalyDowntiltAndThermalBudget() {
        val serving = CellTowerSnapshot(
            operatorName = "LMT", mcc = 247, mnc = 1, generation = CellGeneration.NR_5G_SA,
            ci = 123456L, tacOrLac = 100, pciOrPsc = 12, earfcnOrArfcn = 632000,
            bandInfo = CellBandInfo("n78", 3500.0, "3500 MHz"),
            rsrpDbm = -84, rsrqDb = -10, sinrDb = 15, bandwidthKhz = 80_000
        )
        val neighbors = listOf(
            NeighborCellSnapshot(CellGeneration.NR_5G_SA, 15, 632000, "n78", -86, -11, null, null, -2), // Mod-3 (15%3==12%3)
            NeighborCellSnapshot(CellGeneration.NR_5G_SA, 18, 632000, "n78", -87, -11, null, null, -3), // Mod-3 & Mod-6
            NeighborCellSnapshot(CellGeneration.NR_5G_SA, 42, 632000, "n78", -88, -12, null, null, -4)  // Mod-3, Mod-6 & Mod-30
        )
        val pci = ApexRfSecurityEngine.analyzePciCollisionsAndPilotPollution(serving, neighbors)
        assertEquals(3, pci.mod3Collisions)
        assertEquals(2, pci.mod6Collisions)
        assertEquals(1, pci.mod30Collisions)
        assertTrue(pci.pilotPollutionDetected)
        assertTrue(pci.findings.any { it.collisionType == PciCollisionType.MOD_30_UL_DMRS_COLLISION })

        // Regression test: neighbor in same band (n78) but DIFFERENT ARFCN carrier MUST NOT cause PCI collision or pilot pollution!
        val diffCarrierNeighbors = listOf(
            NeighborCellSnapshot(CellGeneration.NR_5G_SA, 12, 650000, "n78", -84, -10, null, null, 0),
            NeighborCellSnapshot(CellGeneration.NR_5G_SA, 15, 650000, "n78", -85, -10, null, null, -1),
            NeighborCellSnapshot(CellGeneration.NR_5G_SA, 18, 650000, "n78", -86, -10, null, null, -2)
        )
        val pciDiffArfcn = ApexRfSecurityEngine.analyzePciCollisionsAndPilotPollution(serving, diffCarrierNeighbors)
        assertEquals(0, pciDiffArfcn.sameLayerNeighborCount)
        assertEquals(0, pciDiffArfcn.exactCollisions)
        assertEquals(0, pciDiffArfcn.mod3Collisions)
        assertFalse(pciDiffArfcn.pilotPollutionDetected)

        // Forced 2G downgrade anomaly check
        val gsmServing = serving.copy(generation = CellGeneration.GSM_2G, rsrpDbm = null, rssiDbm = -68, timingAdvance = 0)
        val prior5g = listOf(RfSampleEntity(timestampMs = 1_000_000L, cellGeneration = "5G SA", cellTac = 100))
        val anom = ApexRfSecurityEngine.analyzeCellSecurityAnomalies(gsmServing, emptyList(), null, prior5g, emptyList())
        assertEquals(AnomalyRiskLevel.HIGH, anom.riskLevel)
        assertTrue(anom.indicators.any { it.code == CellAnomalyCode.FORCED_2G_DOWNGRADE })
        assertTrue(anom.indicators.any { it.code == CellAnomalyCode.STRONG_UNKNOWN_TOWER })

        // Antenna downtilt & radio horizon
        val tilt = ApexRfSecurityEngine.computeAntennaDowntilt(towerHeightMeters = 40.0, ueHeightMeters = 5.0, distanceKm = 2.0, verticalBeamwidthDeg = 8.0)
        assertNotNull(tilt)
        assertEquals(1.00, tilt!!.optimalDowntiltDeg, 0.05)
        assertTrue(tilt.isWithinRadioHorizon)
        assertTrue(tilt.radioHorizonKm > 30.0)
        assertTrue("Outer footprint must not exceed radio horizon", tilt.outerFootprintMeters <= tilt.radioHorizonKm * 1000.0 + 1.0)

        // Regression test: UE higher than tower (e.g. high-rise floor) produces negative uptilt gracefully
        val uptilt = ApexRfSecurityEngine.computeAntennaDowntilt(towerHeightMeters = 20.0, ueHeightMeters = 45.0, distanceKm = 1.0, verticalBeamwidthDeg = 8.0)
        assertNotNull(uptilt)
        assertTrue(uptilt!!.optimalDowntiltDeg < 0.0)

        // Thermal Link Budget
        val budget = ApexRfSecurityEngine.computeCellThermalLinkBudget(serving)
        assertEquals(80.0, budget.bandwidthMhz, 0.1)
        assertEquals("64-QAM", budget.activeModulation)
        assertEquals("256-QAM", budget.nextModulationTarget)
        assertEquals(5.0, budget.sinrGainNeededDb!!, 0.1)
    }

    @Test
    fun securityAuditHistoryJsonAndMarkdownExport() {
        val audits = listOf(
            SecurityAuditHistoryEntity(
                id = 1, timestampMs = 1750000000000L, category = "PUBLIC_WIFI_MITM",
                targetLabel = "HotelWiFi", score = 72, grade = "B", criticalCount = 0, summary = "Captive portal active"
            )
        )
        val jsonOut = StringWriter()
        RfDataExporter.exportSecurityAuditHistoryJson(audits, jsonOut)
        assertTrue(jsonOut.toString().contains("WiCellLog-SecurityAudit-1.0"))
        assertTrue(jsonOut.toString().contains("HotelWiFi"))

        val md = RfDataExporter.buildSecurityPostureMarkdownReport(WifiConnectionInfo(isConnected = true, ssid = "HotelWiFi"), audits)
        assertTrue(md.contains("WiCellLog v4.0 Security & Hardening Posture Report"))
        assertTrue(md.contains("PUBLIC_WIFI_MITM"))
    }

    @Test
    fun boundaryAndEmptyInputsHandledSafely() {
        // Empty Wi-Fi scan / disconnected states
        val emptyBss = ApexRfSecurityEngine.analyzeBssColorCollisions(WifiConnectionInfo(), emptyList())
        assertEquals(0, emptyBss.collisions.size)
        assertEquals(100, emptyBss.spatialReuseScore)

        // NaN / out-of-range link budget & downtilt & VPN & SQM
        assertNull(ApexRfSecurityEngine.computeWifiMcsLinkBudget(Double.NaN, 0.0, 0.0, 0.0, 5200.0, 10.0, 0.0, 80, 2, WifiStandard.WIFI_6))
        assertNull(ApexRfSecurityEngine.computeAntennaDowntilt(30.0, 2.0, 0.0, 8.0))
        assertNull(ApexRfSecurityEngine.computeAntennaDowntilt(30.0, 2.0, 1.0, 0.0))
        assertNull(ApexRfSecurityEngine.computeVpnMtuConfig(400, false, VpnProtocolType.WIREGUARD))
        assertNull(ApexRfSecurityEngine.computeSqmShaperConfig(-10.0, 5.0, SqmLinkType.STARLINK_LEO))

        // Beyond radio horizon flag
        val farTilt = ApexRfSecurityEngine.computeAntennaDowntilt(20.0, 1.5, 45.0, 8.0)
        assertNotNull(farTilt)
        assertFalse(farTilt!!.isWithinRadioHorizon)

        // Exact PCI collision + null serving cell
        val nullPci = ApexRfSecurityEngine.analyzePciCollisionsAndPilotPollution(null, emptyList())
        assertEquals(100, nullPci.cleanlinessScore)

        // Clean 5G cell anomaly baseline -> LOW risk, score 100
        val cleanServing = CellTowerSnapshot(
            operatorName = "LMT", mcc = 247, mnc = 1, generation = CellGeneration.NR_5G_SA,
            ci = 999L, tacOrLac = 10, pciOrPsc = 100, earfcnOrArfcn = 632000,
            bandInfo = CellBandInfo("n78", 3500.0, "3500 MHz"), rsrpDbm = -92, sinrDb = 16
        )
        val cleanAnom = ApexRfSecurityEngine.analyzeCellSecurityAnomalies(
            serving = cleanServing,
            neighbors = listOf(NeighborCellSnapshot(CellGeneration.NR_5G_SA, 101, 632000, "n78", -105, -12, null, null, -13)),
            towerLocation = com.wicelllog.analyzer.data.model.CellTowerLocation(
                towerKey = cleanServing.towerKey, radio = "NR", mcc = 247, mnc = 1, lacOrTac = 10, cellId = 999L,
                latitude = 56.95, longitude = 24.10, rangeMeters = 1000, source = com.wicelllog.analyzer.data.model.CellLookupSource.BEACONDB
            ),
            recentSamples = emptyList(),
            recentEvents = emptyList()
        )
        assertEquals(AnomalyRiskLevel.LOW, cleanAnom.riskLevel)
        assertEquals(100, cleanAnom.score)
    }

    private fun sampleAp(
        ssid: String,
        bssid: String,
        ch: Int,
        band: WifiBand,
        std: WifiStandard,
        security: WifiSecurityLevel = WifiSecurityLevel.WPA2_PSK,
        hasWps: Boolean = false,
        pmfRequired: Boolean = false,
        supportsPmf: Boolean = false,
        bssColor: Int? = null,
        countryCode: String = ""
    ): WifiScanAp = WifiScanAp(
        ssid = ssid, bssid = bssid, rssiDbm = -55, frequencyMhz = if (band == WifiBand.BAND_5_GHZ) 5180 else 2437,
        centerFreq0Mhz = if (band == WifiBand.BAND_5_GHZ) 5180 else 2437, channel = ch, centerChannel = ch,
        channelWidthMhz = 80, band = band, standard = std, security = security, capabilities = "",
        hasWps = hasWps, isHidden = false, vendor = "Ubiquiti", supportsPmf = supportsPmf,
        pmfRequired = pmfRequired, bssColor = bssColor, countryCode = countryCode
    )
}
