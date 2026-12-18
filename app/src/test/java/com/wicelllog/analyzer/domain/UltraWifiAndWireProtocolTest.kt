package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.DnsRecordType
import com.wicelllog.analyzer.data.model.IndoorWallMaterial
import com.wicelllog.analyzer.data.model.SignalGrade
import com.wicelllog.analyzer.data.model.StickyClientStatus
import com.wicelllog.analyzer.data.model.StunEndpointMapping
import com.wicelllog.analyzer.data.model.StunNatType
import com.wicelllog.analyzer.data.model.WifiAdvisorCode
import com.wicelllog.analyzer.data.model.WifiBand
import com.wicelllog.analyzer.data.model.WifiConnectionInfo
import com.wicelllog.analyzer.data.model.WifiScanAp
import com.wicelllog.analyzer.data.model.WifiSecurityLevel
import com.wicelllog.analyzer.data.model.WifiStandard
import com.wicelllog.analyzer.network.NetworkDiagnosticsEngine
import com.wicelllog.analyzer.network.UltraNetworkDiagnosticsEngine
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import kotlin.math.abs

class UltraWifiAndWireProtocolTest {

    // ======================== #45: QBSS / BSS Load IE 11 ========================

    @Test
    fun qbssLoadIe11DecodesStationCountUtilizationAndCapacity() {
        // 18 stations (0x0012 LE), util 191/255 (~75%), admission capacity 0x1234 (4660)
        val raw = byteArrayOf(0x12, 0x00, 0xBF.toByte(), 0x34, 0x12)
        val parsed = WifiIeDecoder.parseQbssLoad(raw)
        assertNotNull(parsed)
        assertEquals(18, parsed!!.stationCount)
        assertEquals(191, parsed.channelUtilizationRaw)
        assertEquals(75, parsed.channelUtilizationPct)
        assertEquals(0x1234, parsed.availableAdmissionCapacity)

        // Truncated IE must return null cleanly
        assertNull(WifiIeDecoder.parseQbssLoad(byteArrayOf(0x01, 0x02, 0x03)))

        // End-to-end WifiIeDecoder.decode wires IE 11 into RoamingAndSpectrumFlags
        val flags = WifiIeDecoder.decode(
            elements = listOf(WifiIeDecoder.RawInformationElement(WifiIeDecoder.IE_BSS_LOAD, raw)),
            capabilities = "[WPA2-PSK-CCMP][ESS]",
            band = WifiBand.BAND_5_GHZ,
            channel = 36
        )
        assertEquals(18, flags.qbssLoad?.stationCount)
        assertEquals(75, flags.qbssLoad?.channelUtilizationPct)
    }

    // ======================== #46 & #48: Sticky-Client, CCI/ACI & 6 GHz PSC Advisor ========================

    @Test
    fun stickyClientAndInterferenceSeparatesCciAciAndDetectsBetterSibling() {
        val connected = WifiConnectionInfo(
            isConnected = true,
            ssid = "OfficeMesh",
            bssid = "AA:BB:CC:00:00:01",
            rssiDbm = -78,
            frequencyMhz = 2437,
            channel = 6,
            channelWidthMhz = 40,
            band = WifiBand.BAND_2_4_GHZ,
            qualityScore = 36
        )
        val aps = listOf(
            sampleAp("OfficeMesh", "AA:BB:CC:00:00:01", -78, 2437, 6, 40, WifiBand.BAND_2_4_GHZ, qbssUtil = 72, qbssSta = 14, hasWps = true),
            sampleAp("OfficeMesh", "AA:BB:CC:00:00:02", -54, 5180, 36, 80, WifiBand.BAND_5_GHZ),
            sampleAp("NeighborSame", "11:22:33:44:55:01", -68, 2437, 6, 20, WifiBand.BAND_2_4_GHZ), // CCI
            sampleAp("NeighborAdj1", "11:22:33:44:55:02", -62, 2427, 4, 20, WifiBand.BAND_2_4_GHZ), // ACI
            sampleAp("NeighborAdj2", "11:22:33:44:55:03", -65, 2447, 8, 20, WifiBand.BAND_2_4_GHZ)  // ACI
        )

        val sticky = WifiOptimizerEngine.analyzeStickyClientAndInterference(connected, aps)
        assertEquals(StickyClientStatus.STICKY_CLIENT_DETECTED, sticky.status)
        assertEquals("AA:BB:CC:00:00:02", sticky.betterCandidateBssid)
        assertEquals(24, sticky.gainDb)
        assertEquals(1, sticky.interference.coChannelCount)
        assertEquals(2, sticky.interference.adjacentChannelCount)
        assertEquals(72, sticky.interference.qbssUtilizationPct)

        val plan = WifiOptimizerEngine.buildWifiOptimizationPlan(connected, aps)
        val codes = plan.recommendations.map { it.code }.toSet()
        assertTrue(WifiAdvisorCode.BAND_24_WIDE_40MHZ in codes)
        assertTrue(WifiAdvisorCode.WPS_ENABLED in codes)
        assertTrue(WifiAdvisorCode.HIGH_QBSS_AIRTIME_LOAD in codes)
        assertTrue(WifiAdvisorCode.STICKY_CLIENT_ROAM in codes)
        assertTrue(WifiAdvisorCode.HIGH_ADJACENT_INTERFERENCE in codes)
        assertTrue(plan.score < 60)
    }

    @Test
    fun wifi6GhzPscComplianceFlagsNonPscChannelAndSuggestsNearestPsc() {
        assertTrue(WifiIeDecoder.is6GhzPscChannel(37))
        assertFalse(WifiIeDecoder.is6GhzPscChannel(41))
        assertEquals(37, WifiIeDecoder.nearest6GhzPscChannel(41))

        val conn6g = WifiConnectionInfo(
            isConnected = true,
            ssid = "Home6E",
            bssid = "DE:AD:BE:EF:00:01",
            rssiDbm = -58,
            frequencyMhz = 6155,
            channel = 41,
            channelWidthMhz = 160,
            band = WifiBand.BAND_6_GHZ,
            qualityScore = 88
        )
        val ap6g = sampleAp("Home6E", "DE:AD:BE:EF:00:01", -58, 6155, 41, 160, WifiBand.BAND_6_GHZ, security = WifiSecurityLevel.WPA3_SAE, pmf = true)
        val report = WifiOptimizerEngine.buildWifiOptimizationPlan(conn6g, listOf(ap6g))
        assertEquals(false, report.is6GhzPscCompliant)
        assertTrue(report.recommendations.any { it.code == WifiAdvisorCode.BAND_6_NON_PSC_CHANNEL && it.detailArg2 == "37" })
    }

    // ======================== #49: ITU-R P.1238 Multi-Wall Indoor Propagation ========================

    @Test
    fun indoorMultiWallModelIncreasesLossWithConcreteWallsAndFloors() {
        val openRoom = WifiOptimizerEngine.computeIndoorPropagation(5200.0, 10.0, 20.0)!!
        val withDrywall = WifiOptimizerEngine.computeIndoorPropagation(
            5200.0, 10.0, 20.0, walls = mapOf(IndoorWallMaterial.DRYWALL to 1)
        )!!
        val withConcreteAndFloor = WifiOptimizerEngine.computeIndoorPropagation(
            5200.0, 10.0, 20.0, walls = mapOf(IndoorWallMaterial.CONCRETE to 2), floors = 1
        )!!

        assertTrue(withDrywall.totalPathLossDb > openRoom.totalPathLossDb)
        assertTrue(withConcreteAndFloor.totalPathLossDb > withDrywall.totalPathLossDb + 30.0)
        assertTrue(withConcreteAndFloor.estimatedRxDbm < withDrywall.estimatedRxDbm)
        assertNull(WifiOptimizerEngine.computeIndoorPropagation(50.0, 10.0))
        assertNull(WifiOptimizerEngine.computeIndoorPropagation(5200.0, 0.0))

        val dNear = WifiOptimizerEngine.estimateDistanceFromRssi(-45, 5200)!!
        val dFar = WifiOptimizerEngine.estimateDistanceFromRssi(-75, 5200)!!
        assertTrue(dFar > dNear * 5.0)
    }

    // ======================== #50, #52, #53: Full DNS Wire Codec & Email Auth Audit ========================

    @Test
    fun dnsWireCodecBuildsEdns0QueryAndDecodesMultiRecordTypesWithCompression() {
        assertEquals("1.1.1.1.in-addr.arpa", WireProtocolCodec.toPtrNameIfIp("1.1.1.1"))
        assertTrue(WireProtocolCodec.toPtrNameIfIp("2001:db8::1").endsWith(".ip6.arpa"))

        val q = WireProtocolCodec.buildDnsQuery("example.com", DnsRecordType.MX.qType, txId = 0x1234, enableDnssecEdns0 = true)
        assertNotNull(q)
        // ARCOUNT = 1 (EDNS0 OPT record appended)
        assertEquals(1, ((q!![10].toInt() and 0xFF) shl 8) or (q[11].toInt() and 0xFF))

        // Build synthetic DNS response with compression pointer (0xC00C) containing A + MX + TXT + CAA + AD=1
        val resp = buildSyntheticMultiRrDnsResponse(txId = 0x1234, adBit = true)
        val parsed = WireProtocolCodec.parseDnsResponse(resp, resp.size, expectedTxId = 0x1234)
        assertNotNull(parsed)
        assertEquals(0, parsed!!.rcode)
        assertTrue(parsed.isDnssecAuthenticated)
        assertEquals(4, parsed.records.size)
        assertEquals("A", parsed.records[0].type)
        assertEquals("93.184.216.34", parsed.records[0].value)
        assertEquals("MX", parsed.records[1].type)
        assertEquals("10 mail.example.com", parsed.records[1].value)
        assertEquals("TXT", parsed.records[2].type)
        assertEquals("v=spf1 -all", parsed.records[2].value)
        assertEquals("CAA", parsed.records[3].type)
        assertEquals("""0 issue "letsencrypt.org"""", parsed.records[3].value)
    }

    @Test
    fun domainEmailSecurityAuditGradesHardenedVsWeakDomains() {
        val strong = WireProtocolCodec.evaluateDomainEmailAudit(
            domain = "secure.org",
            mxRecords = listOf("10 mx1.secure.org", "20 mx2.secure.org"),
            txtRecords = listOf("v=spf1 include:_spf.secure.org -all"),
            dmarcTxtRecords = listOf("v=DMARC1; p=reject; rua=mailto:dmarc@secure.org"),
            caaRecords = listOf("""0 issue "letsencrypt.org""""),
            dnssecValidated = true
        )
        assertEquals(100, strong.score)
        assertEquals(SignalGrade.A_PLUS, strong.grade)
        assertEquals("HARD_FAIL", strong.spfStrictness)
        assertEquals("reject", strong.dmarcPolicy)

        val weak = WireProtocolCodec.evaluateDomainEmailAudit(
            domain = "weak.test",
            mxRecords = emptyList(),
            txtRecords = emptyList(),
            dmarcTxtRecords = emptyList(),
            caaRecords = emptyList(),
            dnssecValidated = false
        )
        assertEquals(0, weak.score)
        assertEquals(SignalGrade.D, weak.grade)
    }

    @Test
    fun dnsQueryFallsBackToTcpWhenUdpReturnsTruncatedTcFlag() = runBlocking {
        val txSeen = java.util.concurrent.atomic.AtomicInteger(0)
        // Start local UDP server that always replies with TC=1 (truncated) and 0 answers
        val udpServer = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val tcpServer = ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))
        // Bind both? Note: port numbers differ, so test sendUdpDnsRaw + sendTcpDnsRaw directly and full queryDnsRecords on same port if possible
        val port = tcpServer.localPort
        udpServer.close()
        val samePortUdp = runCatching { DatagramSocket(port, InetAddress.getByName("127.0.0.1")) }.getOrNull()

        if (samePortUdp != null) {
            val udpThread = Thread {
                runCatching {
                    samePortUdp.soTimeout = 3000
                    val buf = ByteArray(512)
                    val pkt = DatagramPacket(buf, buf.size)
                    samePortUdp.receive(pkt)
                    val txId = ((pkt.data[0].toInt() and 0xFF) shl 8) or (pkt.data[1].toInt() and 0xFF)
                    txSeen.set(txId)
                    // Reply with QR=1, TC=1 (0x8200), QDCOUNT=0, ANCOUNT=0
                    val tcResp = byteArrayOf(
                        (txId ushr 8).toByte(), (txId and 0xFF).toByte(),
                        0x82.toByte(), 0x00, 0, 0, 0, 0, 0, 0, 0, 0
                    )
                    samePortUdp.send(DatagramPacket(tcResp, tcResp.size, pkt.address, pkt.port))
                }
            }.apply { isDaemon = true; start() }

            val tcpThread = Thread {
                runCatching {
                    tcpServer.soTimeout = 3000
                    tcpServer.accept().use { client ->
                        val dis = DataInputStream(client.getInputStream())
                        val len = dis.readUnsignedShort()
                        val req = ByteArray(len)
                        dis.readFully(req)
                        val txId = ((req[0].toInt() and 0xFF) shl 8) or (req[1].toInt() and 0xFF)
                        val fullResp = buildSyntheticMultiRrDnsResponse(txId, adBit = true)
                        val dos = DataOutputStream(client.getOutputStream())
                        dos.writeShort(fullResp.size)
                        dos.write(fullResp)
                        dos.flush()
                    }
                }
            }.apply { isDaemon = true; start() }

            try {
                val engine = UltraNetworkDiagnosticsEngine(NetworkDiagnosticsEngine())
                val result = engine.queryDnsRecords("example.com", DnsRecordType.TXT, "127.0.0.1", port = port, timeoutMs = 2000)
                assertNull(result.error)
                assertTrue("Expected automatic TCP fallback on TC=1", result.usedTcpFallback)
                assertTrue(result.isDnssecAuthenticated)
                assertTrue(result.records.any { it.type == "TXT" && it.value == "v=spf1 -all" })
            } finally {
                samePortUdp.close()
                tcpServer.close()
                udpThread.join(500)
                tcpThread.join(500)
            }
        } else {
            tcpServer.close()
        }
    }

    // ======================== #54: STUN RFC 5389 / 5780 Codec & Loopback Test ========================

    @Test
    fun stunCodecRoundTripsXorMappedIpv4AndClassifiesNatTypes() = runBlocking {
        val txId = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)
        val req = WireProtocolCodec.buildStunBindingRequest(txId, changeIp = true, changePort = true)
        assertEquals(28, req.size)

        // Start 2 local STUN loopback servers returning different mapped ports -> Symmetric NAT
        fun startMockStun(mappedIp: ByteArray, mappedPort: Int): Pair<DatagramSocket, Thread> {
            val sock = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
            val t = Thread {
                runCatching {
                    sock.soTimeout = 3000
                    val buf = ByteArray(256)
                    val dp = DatagramPacket(buf, buf.size)
                    sock.receive(dp)
                    val resp = buildMockStunSuccess(dp.data.copyOfRange(8, 20), mappedIp, mappedPort)
                    sock.send(DatagramPacket(resp, resp.size, dp.address, dp.port))
                }
            }.apply { isDaemon = true; start() }
            return sock to t
        }

        val ipBytes = byteArrayOf(203.toByte(), 0, 113, 42)
        val (s1, t1) = startMockStun(ipBytes, 51001)
        val (s2, t2) = startMockStun(ipBytes, 52002)
        try {
            val engine = UltraNetworkDiagnosticsEngine(NetworkDiagnosticsEngine())
            val report = engine.runStunNatTest(
                localIpv4 = "192.168.1.50",
                servers = listOf("127.0.0.1" to s1.localPort, "127.0.0.1" to s2.localPort)
            )
            assertEquals(StunNatType.SYMMETRIC_NAT, report.natType)
            assertEquals("203.0.113.42", report.primaryMapping?.mappedIp)
            assertEquals(51001, report.primaryMapping?.mappedPort)
            assertEquals(52002, report.secondaryMapping?.mappedPort)
        } finally {
            s1.close(); s2.close(); t1.join(500); t2.join(500)
        }

        // Verify Cone & Open Public classifiers
        val mSame1 = StunEndpointMapping("s1", "203.0.113.42", 40000, 12)
        val mSame2 = StunEndpointMapping("s2", "203.0.113.42", 40000, 14)
        assertEquals(StunNatType.FULL_CONE, WireProtocolCodec.classifyStunNat("192.168.1.50", mSame1, mSame2, true).first)
        assertEquals(StunNatType.RESTRICTED_CONE, WireProtocolCodec.classifyStunNat("192.168.1.50", mSame1, mSame2, false).first)
        assertEquals(StunNatType.OPEN_PUBLIC, WireProtocolCodec.classifyStunNat("203.0.113.42", mSame1, mSame2, false).first)
        assertEquals(StunNatType.UDP_BLOCKED, WireProtocolCodec.classifyStunNat("192.168.1.50", null, null, false).first)
    }

    // ======================== #57: NTPv4 (RFC 5905) Codec & Loopback Test ========================

    @Test
    fun ntpCodecComputesExactClockOffsetDelayAndStratumOverLoopback() = runBlocking {
        // Synthetic unit check: client clock is 250ms behind server, 40ms symmetric RTT
        val t1 = 1_750_000_000_000L
        val t2 = t1 + 270L // server received 20ms network + 250ms ahead
        val t3 = t2 + 2L   // 2ms server processing
        val t4 = t1 + 42L  // client received 42ms after t1
        val pkt = ByteArray(48)
        pkt[0] = 0x24 // LI=0, VN=4, Mode=4 (Server)
        pkt[1] = 1    // Stratum 1
        "GPS\u0000".toByteArray(Charsets.US_ASCII).copyInto(pkt, 12)
        WireProtocolCodec.writeNtpTimestamp(pkt, 32, t2)
        WireProtocolCodec.writeNtpTimestamp(pkt, 40, t3)

        val res = WireProtocolCodec.parseNtpResponse("time.test", pkt, 48, t1, t4)
        assertNull(res.error)
        assertEquals(1, res.stratum)
        assertEquals("GPS", res.referenceId)
        assertTrue("Expected ~+250 ms offset, got ${res.offsetMs}", abs(res.offsetMs - 250.0) < 2.0)
        assertTrue("Expected ~40 ms delay, got ${res.roundTripDelayMs}", abs(res.roundTripDelayMs - 40.0) < 2.0)
        assertFalse(res.isDriftWarning)

        // Loopback UDP NTP server smoke test
        val serverSock = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val t = Thread {
            runCatching {
                serverSock.soTimeout = 3000
                val buf = ByteArray(64)
                val dp = DatagramPacket(buf, buf.size)
                serverSock.receive(dp)
                val now = System.currentTimeMillis()
                val resp = ByteArray(48)
                resp[0] = 0x24
                resp[1] = 2
                resp[12] = 10; resp[13] = 0; resp[14] = 0; resp[15] = 1
                WireProtocolCodec.writeNtpTimestamp(resp, 32, now)
                WireProtocolCodec.writeNtpTimestamp(resp, 40, now)
                serverSock.send(DatagramPacket(resp, resp.size, dp.address, dp.port))
            }
        }.apply { isDaemon = true; start() }

        try {
            val engine = UltraNetworkDiagnosticsEngine(NetworkDiagnosticsEngine())
            val live = engine.queryNtpClock("127.0.0.1", port = serverSock.localPort, timeoutMs = 2000)
            assertNull(live.error)
            assertEquals(2, live.stratum)
            assertEquals("10.0.0.1", live.referenceId)
            assertTrue(abs(live.offsetMs) < 500.0)
        } finally {
            serverSock.close()
            t.join(500)
        }
    }

    // ======================== #56 & #66: HTTP Timing Waterfall & Webhook Loopback ========================

    @Test
    fun httpWaterfallAndHomelabWebhookWorkAgainstLocalLoopbackServer() = runBlocking {
        val httpServer = ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))
        val port = httpServer.localPort
        val receivedBody = java.util.concurrent.atomic.AtomicReference("")
        val t = Thread {
            repeat(2) {
                runCatching {
                    httpServer.soTimeout = 4000
                    httpServer.accept().use { sock ->
                        val reader = sock.getInputStream().bufferedReader()
                        val reqLine = reader.readLine().orEmpty()
                        var contentLen = 0
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                            if (line.startsWith("Content-Length:", ignoreCase = true)) {
                                contentLen = line.substringAfter(":").trim().toIntOrNull() ?: 0
                            }
                        }
                        if (contentLen > 0) {
                            val chars = CharArray(contentLen)
                            reader.read(chars)
                            receivedBody.set(String(chars))
                        }
                        val payload = if (reqLine.startsWith("POST")) """{"ok":true}""" else "hello-wicelllog-waterfall"
                        val resp = "HTTP/1.1 200 OK\r\n" +
                            "Server: TestEdge\r\n" +
                            "CF-Cache-Status: HIT\r\n" +
                            "Alt-Svc: h3=\":443\"; ma=86400\r\n" +
                            "Content-Length: ${payload.length}\r\n" +
                            "Connection: close\r\n\r\n" +
                            payload
                        sock.getOutputStream().write(resp.toByteArray(Charsets.US_ASCII))
                        sock.getOutputStream().flush()
                    }
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            val engine = UltraNetworkDiagnosticsEngine(NetworkDiagnosticsEngine())
            val wf = engine.measureHttpWaterfall("http://127.0.0.1:$port/ping")
            assertNull(wf.error)
            assertEquals(200, wf.statusCode)
            assertEquals("HIT", wf.cacheHeader)
            assertTrue(wf.supportsHttp3AltSvc)
            assertTrue(wf.totalMs > 0.0)

            val push = engine.pushHomelabWebhook("http://127.0.0.1:$port/webhook", """{"source":"WiCellLog"}""")
            assertTrue(push.success)
            assertEquals(200, push.httpCode)
            assertEquals("""{"source":"WiCellLog"}""", receivedBody.get())

            // Reject non-HTTP webhook URLs
            val invalid = engine.pushHomelabWebhook("ftp://192.168.1.5/hook", "{}")
            assertFalse(invalid.success)
        } finally {
            httpServer.close()
            t.join(500)
        }
    }

    // ======================== Helpers ========================

    private fun sampleAp(
        ssid: String,
        bssid: String,
        rssi: Int,
        freq: Int,
        ch: Int,
        width: Int,
        band: WifiBand,
        security: WifiSecurityLevel = WifiSecurityLevel.WPA2_PSK,
        hasWps: Boolean = false,
        pmf: Boolean = false,
        qbssUtil: Int? = null,
        qbssSta: Int? = null
    ) = WifiScanAp(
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
        capabilities = "[WPA2-PSK]",
        hasWps = hasWps,
        isHidden = false,
        vendor = "Ubiquiti",
        supportsPmf = pmf,
        qbssChannelUtilizationPct = qbssUtil,
        qbssStationCount = qbssSta
    )

    private fun buildSyntheticMultiRrDnsResponse(txId: Int, adBit: Boolean): ByteArray {
        val baos = ByteArrayOutputStream()
        val dos = DataOutputStream(baos)
        dos.writeShort(txId)
        dos.writeShort(if (adBit) 0x81A0 else 0x8180) // QR=1, RD=1, RA=1, optional AD=1
        dos.writeShort(1) // QDCOUNT=1
        dos.writeShort(4) // ANCOUNT=4 (A, MX, TXT, CAA)
        dos.writeShort(0)
        dos.writeShort(0)

        // Question at offset 12: example.com
        dos.writeByte(7); dos.writeBytes("example")
        dos.writeByte(3); dos.writeBytes("com")
        dos.writeByte(0)
        dos.writeShort(1); dos.writeShort(1)

        // 1. A record using compression pointer 0xC00C -> 93.184.216.34
        dos.writeShort(0xC00C); dos.writeShort(1); dos.writeShort(1); dos.writeInt(300); dos.writeShort(4)
        dos.write(byteArrayOf(93, 184.toByte(), 216.toByte(), 34))

        // 2. MX record -> 10 mail.example.com (using pointer 0xC00C for example.com)
        dos.writeShort(0xC00C); dos.writeShort(15); dos.writeShort(1); dos.writeInt(600); dos.writeShort(9)
        dos.writeShort(10)
        dos.writeByte(4); dos.writeBytes("mail"); dos.writeShort(0xC00C)

        // 3. TXT record split into two chunks: "v=spf1 " + "-all"
        dos.writeShort(0xC00C); dos.writeShort(16); dos.writeShort(1); dos.writeInt(300); dos.writeShort(13)
        dos.writeByte(7); dos.writeBytes("v=spf1 ")
        dos.writeByte(4); dos.writeBytes("-all")

        // 4. CAA record -> 0 issue "letsencrypt.org"
        val caaTag = "issue"
        val caaVal = "letsencrypt.org"
        dos.writeShort(0xC00C); dos.writeShort(257); dos.writeShort(1); dos.writeInt(3600)
        dos.writeShort(2 + caaTag.length + caaVal.length)
        dos.writeByte(0); dos.writeByte(caaTag.length); dos.writeBytes(caaTag); dos.writeBytes(caaVal)

        return baos.toByteArray()
    }

    private fun buildMockStunSuccess(txId12: ByteArray, ip4: ByteArray, port: Int): ByteArray {
        val out = ByteArray(32)
        // Type 0x0101 Binding Success, Length 12, Magic Cookie 0x2112A442
        out[0] = 0x01; out[1] = 0x01
        out[2] = 0x00; out[3] = 0x0C
        out[4] = 0x21; out[5] = 0x12; out[6] = 0xA4.toByte(); out[7] = 0x42
        System.arraycopy(txId12, 0, out, 8, 12)
        // Attr 0x0020 XOR-MAPPED-ADDRESS, len 8
        out[20] = 0x00; out[21] = 0x20
        out[22] = 0x00; out[23] = 0x08
        out[24] = 0x00; out[25] = 0x01 // IPv4
        val xPort = port xor 0x2112
        out[26] = ((xPort ushr 8) and 0xFF).toByte()
        out[27] = (xPort and 0xFF).toByte()
        out[28] = (ip4[0].toInt() xor 0x21).toByte()
        out[29] = (ip4[1].toInt() xor 0x12).toByte()
        out[30] = (ip4[2].toInt() xor 0xA4).toByte()
        out[31] = (ip4[3].toInt() xor 0x42).toByte()
        return out
    }
}
