package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.local.KnownLanDeviceEntity
import com.wicelllog.analyzer.data.local.NetworkSnapshotEntity
import com.wicelllog.analyzer.data.local.RfEventEntity
import com.wicelllog.analyzer.data.local.RfSampleEntity
import com.wicelllog.analyzer.data.model.BottleneckResult
import com.wicelllog.analyzer.data.model.BottleneckStatus
import com.wicelllog.analyzer.data.model.CellBandInfo
import com.wicelllog.analyzer.data.model.CellCongestionCategory
import com.wicelllog.analyzer.data.model.CellGeneration
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import com.wicelllog.analyzer.data.model.DnsHijackStatus
import com.wicelllog.analyzer.data.model.DnsSecurityAuditResult
import com.wicelllog.analyzer.data.model.FullStackActionCode
import com.wicelllog.analyzer.data.model.OutdoorClutterType
import com.wicelllog.analyzer.data.model.RpkiStatus
import com.wicelllog.analyzer.data.model.SignalGrade
import com.wicelllog.analyzer.data.model.SimSlotTelemetry
import com.wicelllog.analyzer.data.model.StunNatReport
import com.wicelllog.analyzer.data.model.StunNatType
import com.wicelllog.analyzer.data.model.VoipCodec
import com.wicelllog.analyzer.data.model.WifiBand
import com.wicelllog.analyzer.data.model.WifiConnectionInfo
import com.wicelllog.analyzer.data.model.WifiSecurityLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.StringWriter

class UltraRfAndCalcEngineTest {

    // ======================== #55: ITU-T G.107 E-Model VoIP MOS & Burst Stress ========================

    @Test
    fun voipMosEModelAndBurstPercentilesReflectLatencyAndLossAccurately() {
        val (rClean, mosClean) = UltraRfAndCalcEngine.computeVoipMos(rttMs = 20.0, jitterMs = 2.0, lossPercent = 0.0, codec = VoipCodec.G711)
        val (rBad, mosBad) = UltraRfAndCalcEngine.computeVoipMos(rttMs = 350.0, jitterMs = 45.0, lossPercent = 8.0, codec = VoipCodec.G729)
        assertTrue("Clean G.711 MOS should be >= 4.2, got $mosClean", mosClean >= 4.2)
        assertTrue("Clean R-factor should be > 85, got $rClean", rClean > 85.0)
        assertTrue("Degraded link MOS should be < 2.8, got $mosBad", mosBad < 2.8)
        assertTrue(rClean > rBad)

        // Burst stress stats with a 3-packet consecutive loss run
        val samples = listOf(12.0, 14.0, null, null, null, 18.0, 22.0, 95.0, 15.0, 16.0)
        val burst = UltraRfAndCalcEngine.computeBurstMosStats("1.1.1.1", samples, VoipCodec.OPUS)
        assertEquals(10, burst.sent)
        assertEquals(7, burst.received)
        assertEquals(30.0, burst.lossPercent, 0.1)
        assertEquals(3, burst.maxBurstLossRun)
        assertEquals(12.0, burst.minMs!!, 0.01)
        assertEquals(95.0, burst.maxMs!!, 0.01)
        assertTrue(burst.p95Ms!! >= burst.p50Ms!!)

        // 100% loss edge case must not crash or produce NaN
        val allLost = UltraRfAndCalcEngine.computeBurstMosStats("1.1.1.1", listOf(null, null, null))
        assertEquals(1.0, allLost.mosScore, 0.01)
        assertEquals(100.0, allLost.lossPercent, 0.01)
    }

    // ======================== #58: RIPEstat BGP / ASN & RPKI Parser ========================

    @Test
    fun ripestatBgpAndRpkiJsonParsesAsnPrefixHolderAndStatus() {
        val netJson = """{"status":"ok","data":{"asns":["13335"],"prefix":"1.1.1.0/24"}}"""
        val rpkiJson = """{"status":"ok","data":{"status":"valid"}}"""
        val parsed = UltraRfAndCalcEngine.parseRipestatBgpAndRpki("1.1.1.1", netJson, rpkiJson)
        assertNull(parsed.error)
        assertEquals("AS13335", parsed.asn)
        assertEquals("1.1.1.0/24", parsed.prefix)
        assertEquals(RpkiStatus.VALID, parsed.rpkiStatus)

        val invalidRpki = UltraRfAndCalcEngine.parseRipestatBgpAndRpki(
            "1.1.1.1", netJson, """{"status":"ok","data":{"validating_roas":[],"status":"invalid_asn"}}"""
        )
        assertEquals(RpkiStatus.INVALID, invalidRpki.rpkiStatus)

        val unknownRpki = UltraRfAndCalcEngine.parseRipestatBgpAndRpki(
            "1.1.1.1", netJson, """{"status":"ok","data":{"status":"unknown"}}"""
        )
        assertEquals(RpkiStatus.UNKNOWN, unknownRpki.rpkiStatus)

        val empty = UltraRfAndCalcEngine.parseRipestatBgpAndRpki("192.168.1.1", """{"data":{}}""")
        assertNotNull(empty.error)

        // Real RIPEstat payload order (outer "status":"ok" AFTER "data", numeric ASNs, IPv6 prefix, nested ROA status)
        val realNetV6 = """{"messages":[],"data":{"asns":[13335,13336],"prefix":"2606:4700:4700::/48"},"status":"ok","status_code":200}"""
        val realRpki = """{"data":{"validating_roas":[{"origin":"13335","validity":"valid","status":"valid"}],"status":"invalid_asn"},"status":"ok"}"""
        val v6Parsed = UltraRfAndCalcEngine.parseRipestatBgpAndRpki("2606:4700:4700::1111", realNetV6, realRpki)
        assertNull(v6Parsed.error)
        assertEquals("AS13335", v6Parsed.asn)
        assertEquals("2606:4700:4700::/48", v6Parsed.prefix)
        assertEquals(
            "Must read top-level data.status (invalid_asn), NOT nested ROA status (valid)!",
            RpkiStatus.INVALID,
            v6Parsed.rpkiStatus
        )

        // AST holder parser reads data.holder even when unrelated keys exist
        val asOverview = """{"holder":"WRONG_OUTER","data":{"resource":"13335","holder":"CLOUDFLARENET, US"},"status":"ok"}"""
        assertEquals("CLOUDFLARENET, US", UltraRfAndCalcEngine.parseRipestatAsHolder(asOverview))
        assertNotNull(UltraRfAndCalcEngine.parseRipestatBgpAndRpki("1.1.1.1", "not-json").error)
    }

    // ======================== #59: IPv6 CIDR, Modified EUI-64 & TCP BDP ========================

    @Test
    fun ipv6CidrEui64AndTcpBdpCalculatorsComputeExactRfcValues() {
        val v6 = UltraRfAndCalcEngine.calculateIpv6Cidr("2001:0db8:0000:0000::abcd/48")
        assertNotNull(v6)
        assertEquals("2001:db8::abcd", v6!!.compressedAddress)
        assertEquals("2001:0db8:0000:0000:0000:0000:0000:abcd", v6.expandedAddress)
        assertEquals("2001:db8::/48", v6.networkPrefix)
        assertEquals("65536", v6.slash64SubnetsDisplay)
        assertTrue(v6.addressScope.contains("Documentation"))

        assertEquals("Global Unicast / GUA (2000::/3)", UltraRfAndCalcEngine.calculateIpv6Cidr("2606:4700:4700::1111/64")!!.addressScope)
        assertEquals("Unique Local / ULA (fc00::/7)", UltraRfAndCalcEngine.calculateIpv6Cidr("fd12:3456::1/64")!!.addressScope)
        assertEquals("Link-Local (fe80::/10)", UltraRfAndCalcEngine.calculateIpv6Cidr("fe80::1/64")!!.addressScope)
        assertNull(UltraRfAndCalcEngine.calculateIpv6Cidr("not-an-ipv6/64"))
        assertNull(UltraRfAndCalcEngine.calculateIpv6Cidr("2001:db8::1/129"))
        assertNull("Signed hex token +1 must be rejected", UltraRfAndCalcEngine.parseIpv6Bytes("2001:+db8::+1"))

        // RFC 4291 IPv4-mapped IPv6 & NAT64 well-known prefix
        val v4Mapped = UltraRfAndCalcEngine.calculateIpv6Cidr("::ffff:192.0.2.128/96")
        assertNotNull(v4Mapped)
        assertTrue(v4Mapped!!.addressScope.contains("IPv4-Mapped"))
        val nat64 = UltraRfAndCalcEngine.calculateIpv6Cidr("64:ff9b::1.1.1.1/96")
        assertNotNull(nat64)
        assertTrue(nat64!!.addressScope.contains("NAT64"))

        // Modified EUI-64: AA (10101010) XOR 0x02 = A8 (10101000)
        assertEquals("fe80::a8bb:ccff:fedd:eeff", UltraRfAndCalcEngine.macToEui64Ipv6("AA:BB:CC:DD:EE:FF"))
        assertNull(UltraRfAndCalcEngine.macToEui64Ipv6("INVALID-MAC"))

        // TCP BDP: 1000 Mbps * 40 ms = 5,000,000 bytes (~4882.8 KB), needs Window Scale shift >= 7
        val bdp = UltraRfAndCalcEngine.calculateTcpBdp(1000.0, 40.0)!!
        assertEquals(5_000_000L, bdp.bdpBytes)
        assertTrue(bdp.windowScaleShift >= 7)
        assertTrue(bdp.maxThroughputAt64KbMbps in 12.0..14.0)
        assertNull(UltraRfAndCalcEngine.calculateTcpBdp(-10.0, 20.0))
    }

    // ======================== #60, #61, #62, #63: Cellular Congestion, Stability, Hata, NTN & Dual-SIM ========================

    @Test
    fun cellularCongestionDecouplesCoverageFromTowerPrbLoad() {
        val congested = CellTowerSnapshot(
            generation = CellGeneration.LTE_4G,
            rsrpDbm = -82, // Strong coverage
            rsrqDb = -16,  // Very poor quality -> PRB congestion!
            sinrDb = 5,
            qualityScore = 82
        )
        val congEst = UltraRfAndCalcEngine.estimateCellCongestion(congested)
        assertEquals(CellCongestionCategory.CONGESTED_TOWER, congEst.category)
        assertTrue("Expected high load >= 75%, got ${congEst.loadPercent}", congEst.loadPercent >= 75)

        val edgeWeak = CellTowerSnapshot(
            generation = CellGeneration.NR_5G_SA,
            rsrpDbm = -118,
            rsrqDb = -14,
            sinrDb = -2,
            qualityScore = 25
        )
        assertEquals(CellCongestionCategory.COVERAGE_LIMITED, UltraRfAndCalcEngine.estimateCellCongestion(edgeWeak).category)

        val clean = CellTowerSnapshot(
            generation = CellGeneration.NR_5G_SA,
            rsrpDbm = -80,
            rsrqDb = -5,
            sinrDb = 24,
            qualityScore = 95
        )
        assertEquals(CellCongestionCategory.CLEAR_UNLOADED, UltraRfAndCalcEngine.estimateCellCongestion(clean).category)
    }

    @Test
    fun cellularStabilityDetectsPingPongHandoffsAndGenMix() {
        val base = 1_750_000_000_000L
        val events = listOf(
            RfEventEntity(1, base, "CELL_HANDOFF", "Cell Handoff → CI 1001", ""),
            RfEventEntity(2, base + 30_000L, "CELL_HANDOFF", "Cell Handoff → CI 2002", ""),
            RfEventEntity(3, base + 60_000L, "CELL_HANDOFF", "Cell Handoff → CI 1001", ""), // Ping-pong #1
            RfEventEntity(4, base + 90_000L, "GEN_CHANGE", "5G NSA → 4G LTE", "")
        )
        val samples = listOf(
            RfSampleEntity(1, null, base, cellGeneration = "5G SA"),
            RfSampleEntity(2, null, base + 10_000L, cellGeneration = "5G NSA"),
            RfSampleEntity(3, null, base + 20_000L, cellGeneration = "4G LTE"),
            RfSampleEntity(4, null, base + 30_000L, cellGeneration = "4G LTE")
        )
        val report = UltraRfAndCalcEngine.analyzeCellStability(events, samples)
        assertEquals(1, report.pingPongCount)
        assertEquals(1, report.genSwitchCount)
        assertEquals(25, report.pct5gSa)
        assertEquals(25, report.pct5gNsa)
        assertEquals(50, report.pct4gLte)
        assertTrue(report.stabilityScore < 90)

        // Short 1–2 digit Cell IDs (e.g., GSM/private cells CI 12 -> CI 45 -> CI 12) must still detect ping-pong
        val shortCiEvents = listOf(
            RfEventEntity(1, base, "CELL_HANDOFF", "Cell Handoff → CI 12", ""),
            RfEventEntity(2, base + 20_000L, "CELL_HANDOFF", "Cell Handoff → CI 45", ""),
            RfEventEntity(3, base + 40_000L, "CELL_HANDOFF", "Cell Handoff → CI 12", "")
        )
        assertEquals(1, UltraRfAndCalcEngine.analyzeCellStability(shortCiEvents, emptyList()).pingPongCount)
    }

    @Test
    fun cost231HataNtnAndDualSimComparisonProduceConsistentResults() {
        val urban = UltraRfAndCalcEngine.computeCost231Hata(1800.0, 2.0, 30.0, 1.5, OutdoorClutterType.URBAN)!!
        val suburban = UltraRfAndCalcEngine.computeCost231Hata(1800.0, 2.0, 30.0, 1.5, OutdoorClutterType.SUBURBAN)!!
        val rural = UltraRfAndCalcEngine.computeCost231Hata(1800.0, 2.0, 30.0, 1.5, OutdoorClutterType.RURAL)!!
        assertTrue(urban.pathLossDb > suburban.pathLossDb)
        assertTrue(suburban.pathLossDb > rural.pathLossDb)
        assertNull(UltraRfAndCalcEngine.computeCost231Hata(50.0, 2.0))

        // NTN detection
        val ntnCell = CellTowerSnapshot(
            operatorName = "T-Mobile Starlink",
            bandInfo = CellBandInfo("n256", 2180.0, "n256"),
            isNonTerrestrialNetwork = true
        )
        assertTrue(UltraRfAndCalcEngine.evaluateNtnStatus(ntnCell).isSatelliteActive)
        assertFalse(UltraRfAndCalcEngine.evaluateNtnStatus(CellTowerSnapshot(operatorName = "LMT", bandInfo = CellBandInfo("n78", 3500.0, "n78"))).isSatelliteActive)

        // Dual-SIM comparison prefers strong unloaded 5G SA over congested weak LTE
        val sim1Cell = CellTowerSnapshot(slotIndex = 0, generation = CellGeneration.LTE_4G, rsrpDbm = -112, rsrqDb = -16, qualityScore = 35)
        val sim2Cell = CellTowerSnapshot(slotIndex = 1, generation = CellGeneration.NR_5G_SA, rsrpDbm = -82, rsrqDb = -6, sinrDb = 22, qualityScore = 92)
        val comp = UltraRfAndCalcEngine.compareDualSim(
            listOf(
                SimSlotTelemetry(0, sim1Cell, 30.0, UltraRfAndCalcEngine.estimateCellCongestion(sim1Cell)),
                SimSlotTelemetry(1, sim2Cell, 650.0, UltraRfAndCalcEngine.estimateCellCongestion(sim2Cell))
            )
        )
        assertEquals(1, comp.recommendedSlotIndex)
        assertTrue(comp.advantagePoints >= 30)
    }

    // ======================== #64, #65, #66: Snapshot Diff, Full-Stack Audit & Exports ========================

    @Test
    fun snapshotDiffFullStackAuditAndHomelabExportsWorkEndToEnd() {
        val before = NetworkSnapshotEntity(
            id = 1, label = "Before", timestampMs = 1000L,
            wifiRssiDbm = -74, wifiLinkMbps = 144, cellRsrpDbm = -105, cellSinrDb = 4,
            pingAvgMs = 34.0, pingJitterMs = 12.0, downloadMbps = 65.0, uploadMbps = 18.0, overallScore = 54
        )
        val after = NetworkSnapshotEntity(
            id = 2, label = "After", timestampMs = 2000L,
            wifiRssiDbm = -56, wifiLinkMbps = 866, cellRsrpDbm = -89, cellSinrDb = 16,
            pingAvgMs = 14.0, pingJitterMs = 2.0, downloadMbps = 380.0, uploadMbps = 95.0, overallScore = 91
        )
        val diff = UltraRfAndCalcEngine.computeSnapshotDiff(before, after)
        assertEquals(18, diff.wifiRssiDeltaDb)
        assertEquals(-20.0, diff.pingDeltaMs!!, 0.01)
        assertEquals(315.0, diff.downloadDeltaMbps!!, 0.01)
        assertEquals(37, diff.scoreDelta)

        // Full-Stack Audit flags DNS hijack + Strict NAT + High Local Latency
        val audit = UltraRfAndCalcEngine.synthesizeFullStackAudit(
            wifi = WifiConnectionInfo(isConnected = true, ssid = "Home", bssid = "AA:BB:CC:DD:EE:FF", rssiDbm = -60, band = WifiBand.BAND_5_GHZ, channel = 36, qualityScore = 82),
            aps = emptyList(),
            cell = null,
            neighbors = emptyList(),
            bottleneck = BottleneckResult("192.168.1.1", 42.0, "1.1.1.1", 55.0, "High local", true, BottleneckStatus.HIGH_LOCAL_WIFI_LATENCY),
            bufferbloat = null,
            dnsAudit = DnsSecurityAuditResult("cloudflare.com", "1.1.1.1", "9.9.9.9", "1.1.1.1", true, "10.0.0.1", false, false, false, null, DnsHijackStatus.NXDOMAIN_HIJACKED, 30, SignalGrade.D),
            stunNat = StunNatReport(StunNatType.SYMMETRIC_NAT, "NAT Type 3", "192.168.1.5", 44444),
            isLowLatencyLockOn = false
        )
        val actionCodes = audit.actions.map { it.code }.toSet()
        assertTrue(FullStackActionCode.LAN_HIGH_LOCAL_LAG in actionCodes)
        assertTrue(FullStackActionCode.DNS_HIJACK_OR_DNSSEC_WARN in actionCodes)
        assertTrue(FullStackActionCode.NAT_STRICT_OR_CGNAT_WARN in actionCodes)

        // 2.4 GHz 40 MHz badge must NOT say "Ch 40 MHz"
        val audit24 = UltraRfAndCalcEngine.synthesizeFullStackAudit(
            wifi = WifiConnectionInfo(
                isConnected = true, ssid = "Wide24", bssid = "AA:BB:CC:DD:EE:01",
                rssiDbm = -58, band = WifiBand.BAND_2_4_GHZ, channel = 1, channelWidthMhz = 40,
                securityLabel = WifiSecurityLevel.WPA2_PSK.label, qualityScore = 80
            ),
            aps = emptyList(),
            cell = null,
            neighbors = emptyList(),
            bottleneck = null,
            bufferbloat = null,
            dnsAudit = null,
            stunNat = null,
            isLowLatencyLockOn = true
        )
        val chAction = audit24.actions.firstOrNull { it.code == FullStackActionCode.WIFI_CHANGE_CHANNEL }
        assertNotNull(chAction)
        assertFalse("Badge must not say 'Ch 40 MHz', got ${chAction!!.metricBadge}", chAction.metricBadge.startsWith("Ch "))
        assertEquals("2.4G 40 MHz", chAction.metricBadge)

        // #66 LAN Inventory CSV & Homelab JSON
        val csvOut = StringWriter()
        RfDataExporter.exportLanInventoryCsv(
            listOf(
                KnownLanDeviceEntity(
                    deviceKey = "AA:BB:CC:DD:EE:FF",
                    ipAddress = "192.168.1.10",
                    macAddress = "AA:BB:CC:DD:EE:FF",
                    hostname = "nas.local",
                    vendor = "Synology, Inc.",
                    deviceType = "NAS / Storage",
                    customName = "Home \"Main\" NAS",
                    isTrusted = true,
                    firstSeenMs = 1_750_000_000_000L,
                    lastSeenMs = 1_750_000_060_000L,
                    seenCount = 4
                )
            ),
            csvOut
        )
        val csvText = csvOut.toString()
        assertTrue(csvText.contains("\"Synology, Inc.\""))
        assertTrue(csvText.contains("\"Home \"\"Main\"\" NAS\""))

        val json = RfDataExporter.buildHomelabTelemetryJson(
            wifi = WifiConnectionInfo(isConnected = true, ssid = "Lab\"WiFi", rssiDbm = -55, band = WifiBand.BAND_5_GHZ, channel = 36),
            cell = null,
            congestion = null,
            lanDeviceCount = 7
        )
        assertTrue(json.contains(""""version":"3.0.0""""))
        assertTrue(json.contains(""""knownDeviceCount":7"""))
        assertTrue(json.contains("""Lab\"WiFi"""))
    }
}
