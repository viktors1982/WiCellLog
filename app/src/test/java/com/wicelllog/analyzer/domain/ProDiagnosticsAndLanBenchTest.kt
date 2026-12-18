package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.BufferbloatGrade
import com.wicelllog.analyzer.data.model.BufferbloatResult
import com.wicelllog.analyzer.data.model.RouterFindingCode
import com.wicelllog.analyzer.data.model.SignalGrade
import com.wicelllog.analyzer.data.model.WifiBand
import com.wicelllog.analyzer.data.model.WifiConnectionInfo
import com.wicelllog.analyzer.data.model.WifiStandard
import com.wicelllog.analyzer.network.NetworkDiagnosticsEngine
import com.wicelllog.analyzer.network.ProNetworkDiagnosticsEngine
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket

class ProDiagnosticsAndLanBenchTest {

    // --- Feature #32: Bufferbloat Grading & Percentiles ---

    @Test
    fun bufferbloatGradesFollowWaveformScale() {
        assertEquals(BufferbloatGrade.A_PLUS, ProDiagnosticsParser.gradeBufferbloat(2.5, 4.1))
        assertEquals(BufferbloatGrade.A, ProDiagnosticsParser.gradeBufferbloat(12.0, 24.0))
        assertEquals(BufferbloatGrade.B, ProDiagnosticsParser.gradeBufferbloat(45.0, 15.0))
        assertEquals(BufferbloatGrade.C, ProDiagnosticsParser.gradeBufferbloat(20.0, 140.0))
        assertEquals(BufferbloatGrade.D, ProDiagnosticsParser.gradeBufferbloat(280.0, 100.0))
        assertEquals(BufferbloatGrade.F, ProDiagnosticsParser.gradeBufferbloat(450.0, 25.0))
        assertEquals(20.0, ProDiagnosticsParser.median(listOf(40.0, 10.0, 20.0))!!, 0.01)
    }

    // --- Features #33 & #35: Traceroute Parser & CGNAT/Private IP Detection ---

    @Test
    fun tracerouteParserHandlesIputilsToyboxCgnatAndTimeouts() {
        val lanHop = ProDiagnosticsParser.parsePingTracerouteHop(
            ttl = 1,
            targetIp = "1.1.1.1",
            stdout = "From 192.168.1.1 icmp_seq=1 Time to live exceeded",
            fallbackElapsedMs = 2.4
        )
        assertEquals("192.168.1.1", lanHop.ip)
        assertTrue(lanHop.isPrivate)
        assertFalse(lanHop.isCgnat)
        assertFalse(lanHop.reachedTarget)

        val cgnatHop = ProDiagnosticsParser.parsePingTracerouteHop(
            ttl = 2,
            targetIp = "1.1.1.1",
            stdout = "From cgnat-gw.isp.lv (100.64.25.1): icmp_seq=1 Time to live exceeded",
            fallbackElapsedMs = 8.9
        )
        assertEquals("100.64.25.1", cgnatHop.ip)
        assertEquals("cgnat-gw.isp.lv", cgnatHop.hostname)
        assertTrue(cgnatHop.isCgnat)
        assertFalse(cgnatHop.isPrivate)

        val targetHop = ProDiagnosticsParser.parsePingTracerouteHop(
            ttl = 6,
            targetIp = "1.1.1.1",
            stdout = "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=11.7 ms",
            fallbackElapsedMs = 20.0
        )
        assertEquals("1.1.1.1", targetHop.ip)
        assertEquals(11.7, targetHop.rttMs!!, 0.01)
        assertTrue(targetHop.reachedTarget)

        val ipv6ReplyHop = ProDiagnosticsParser.parsePingTracerouteHop(
            ttl = 7,
            targetIp = "2606:4700:4700::1111",
            stdout = "64 bytes from 2606:4700:4700::1111: icmp_seq=1 ttl=57 time=9.3 ms",
            fallbackElapsedMs = 15.0
        )
        assertEquals("2606:4700:4700::1111", ipv6ReplyHop.ip)
        assertEquals(9.3, ipv6ReplyHop.rttMs!!, 0.01)
        assertTrue(ipv6ReplyHop.reachedTarget)

        val hostParenReplyHop = ProDiagnosticsParser.parsePingTracerouteHop(
            ttl = 8,
            targetIp = "8.8.8.8",
            stdout = "64 bytes from dns.google (8.8.8.8): icmp_seq=1 ttl=57 time=8.2 ms",
            fallbackElapsedMs = 12.0
        )
        assertEquals("8.8.8.8", hostParenReplyHop.ip)
        assertEquals(8.2, hostParenReplyHop.rttMs!!, 0.01)
        assertTrue(hostParenReplyHop.reachedTarget)

        val ipv6TrailingDoubleColon = ProDiagnosticsParser.parsePingTracerouteHop(
            ttl = 9,
            targetIp = "2001:db8::",
            stdout = "64 bytes from 2001:db8::: icmp_seq=1 ttl=57 time=7.5 ms",
            fallbackElapsedMs = 12.0
        )
        assertEquals("2001:db8::", ipv6TrailingDoubleColon.ip)
        assertEquals(7.5, ipv6TrailingDoubleColon.rttMs!!, 0.01)

        val ipv6BareNoColon = ProDiagnosticsParser.parsePingTracerouteHop(
            ttl = 9,
            targetIp = "2001:db8::",
            stdout = "64 bytes from 2001:db8:: icmp_seq=1 ttl=57 time=6.1 ms",
            fallbackElapsedMs = 12.0
        )
        assertEquals("2001:db8::", ipv6BareNoColon.ip)
        assertEquals(6.1, ipv6BareNoColon.rttMs!!, 0.01)

        // Intermediate IPv6 hops ending in :: (must NOT strip valid :: into invalid 2001:db8)
        val ipv6FromPlain = ProDiagnosticsParser.parsePingTracerouteHop(
            ttl = 2,
            targetIp = "2606:4700:4700::1111",
            stdout = "From 2001:db8::: icmp_seq=1 Time exceeded: Hop limit",
            fallbackElapsedMs = 5.0
        )
        assertEquals("2001:db8::", ipv6FromPlain.ip)
        assertFalse(ipv6FromPlain.reachedTarget)

        val ipv6FromParen = ProDiagnosticsParser.parsePingTracerouteHop(
            ttl = 2,
            targetIp = "2606:4700:4700::1111",
            stdout = "From gw.isp.net (2001:db8::): icmp_seq=1 Time exceeded: Hop limit",
            fallbackElapsedMs = 5.0
        )
        assertEquals("2001:db8::", ipv6FromParen.ip)
        assertEquals("gw.isp.net", ipv6FromParen.hostname)

        val timeoutHop = ProDiagnosticsParser.parsePingTracerouteHop(
            ttl = 4,
            targetIp = "1.1.1.1",
            stdout = "1 packets transmitted, 0 received, 100% packet loss",
            fallbackElapsedMs = 2000.0
        )
        assertNull(timeoutHop.ip)
        assertFalse(timeoutHop.reachedTarget)

        assertTrue(ProDiagnosticsParser.isCgnatIpv4("100.64.0.1"))
        assertTrue(ProDiagnosticsParser.isCgnatIpv4("100.127.255.254"))
        assertFalse(ProDiagnosticsParser.isCgnatIpv4("100.128.0.1"))
        assertTrue(ProDiagnosticsParser.isPrivateIpv4("10.0.0.1"))
        assertTrue(ProDiagnosticsParser.isPrivateIpv4("172.20.1.5"))
        assertFalse(ProDiagnosticsParser.isPrivateIpv4("172.32.0.1"))
    }

    // --- Features #34 & #37: Router Security & TLS Scorer ---

    @Test
    fun routerSecurityAndTlsEvaluatorsPenalizeExposuresAccurately() {
        val clean = ProDiagnosticsParser.evaluateRouterSecurity("192.168.1.1", listOf(443), "WPA3-SAE", hasWps = false)
        assertEquals(100, clean.score)
        assertEquals(SignalGrade.A_PLUS, clean.grade)
        assertTrue(clean.findings.isEmpty())

        val risky = ProDiagnosticsParser.evaluateRouterSecurity("192.168.1.1", listOf(23, 80, 7547, 1900), "Open (Unencrypted)", hasWps = true)
        assertTrue(risky.score < 30)
        assertEquals(SignalGrade.D, risky.grade)
        assertTrue(risky.findings.any { it.code == RouterFindingCode.TELNET_OPEN })
        assertTrue(risky.findings.any { it.code == RouterFindingCode.TR069_OPEN })
        assertTrue(risky.findings.any { it.code == RouterFindingCode.WPS_ENABLED })

        val (tlsGood, gradeGood) = ProDiagnosticsParser.evaluateTlsScore("TLSv1.3", 120, true, true, true)
        assertEquals(100, tlsGood)
        assertEquals(SignalGrade.A_PLUS, gradeGood)

        val (tlsBad, gradeBad) = ProDiagnosticsParser.evaluateTlsScore("TLSv1.1", -5, false, false, false)
        assertTrue(tlsBad <= 20)
        assertEquals(SignalGrade.D, gradeBad)
    }

    // --- Feature #44: RDAP JSON Parser & Diagnostic Markdown Report ---

    @Test
    fun rdapParserExtractsDomainAndIpMetadataAndBuildsMarkdownReport() {
        val sampleRdap = """
            {
              "handle": "1542998887_DOMAIN_COM-VRSN",
              "ldhName": "CLOUDFLARE.COM",
              "country": "US",
              "status": ["client delete prohibited", "server transfer prohibited"],
              "events": [
                {"eventAction": "registration", "eventDate": "2009-02-17T22:07:54Z"},
                {"eventAction": "expiration", "eventDate": "2033-02-17T22:07:54Z"}
              ],
              "entities": [
                {"vcardArray": ["vcard", [["fn", {}, "text", "Cloudflare, Inc."]]]}
              ],
              "nameservers": [
                {"objectClassName": "nameserver", "ldhName": "NS3.CLOUDFLARE.COM"},
                {"objectClassName": "nameserver", "ldhName": "NS4.CLOUDFLARE.COM"}
              ]
            }
        """.trimIndent()
        val parsed = ProDiagnosticsParser.parseRdapJson("cloudflare.com", "DOMAIN", sampleRdap)
        assertEquals("CLOUDFLARE.COM", parsed.nameOrOrg)
        assertEquals("Cloudflare, Inc.", parsed.registrarOrNetwork)
        assertEquals("2009-02-17", parsed.createdDate)
        assertEquals("2033-02-17", parsed.expiresDate)
        assertEquals(listOf("ns3.cloudflare.com", "ns4.cloudflare.com"), parsed.nameservers)

        // Realistic ARIN IPv6 RDAP JSON where alphabetically-sorted "entities" (with nested abuse POC)
        // precedes top-level "handle", "events" use reversed key order, and "v6prefix" carries CIDR!
        val arinIpv6Rdap = """
            {
              "cidr0_cidrs": [
                {"length": 32, "v6prefix": "2606:4700::"}
              ],
              "entities": [
                {
                  "handle": "CLOUD14",
                  "roles": ["registrant"],
                  "vcardArray": ["vcard", [["fn", {}, "text", "Cloudflare, \"Inc.\""]]],
                  "entities": [
                    {
                      "handle": "ABUSE2916-ARIN",
                      "roles": ["abuse"],
                      "events": [{"eventDate": "2011-02-14T19:00:47-05:00", "eventAction": "registration"}],
                      "vcardArray": ["vcard", [["fn", {}, "text", "Abuse Team"]]]
                    }
                  ]
                }
              ],
              "events": [
                {"eventDate": "2011-11-01T10:00:00Z", "eventAction": "registration"}
              ],
              "handle": "NET6-2606-4700-1",
              "name": "CLOUDFLARENET",
              "nameservers": [
                {"links": [{"href": "https://example.com"}], "ldhName": "NS1.EXAMPLE.NET", "objectClassName": "nameserver"}
              ]
            }
        """.trimIndent()
        val parsedArin = ProDiagnosticsParser.parseRdapJson("2606:4700:4700::1111", "IP", arinIpv6Rdap)
        assertEquals("NET6-2606-4700-1", parsedArin.handle)
        assertEquals("2606:4700::/32", parsedArin.cidrBlock)
        assertEquals("CLOUDFLARENET", parsedArin.nameOrOrg)
        assertEquals("Cloudflare, \"Inc.\"", parsedArin.registrarOrNetwork)
        assertEquals("2011-11-01", parsedArin.createdDate)
        assertEquals(listOf("ns1.example.net"), parsedArin.nameservers)

        val report = ProDiagnosticsParser.buildDiagnosticReportMarkdown(
            wifi = WifiConnectionInfo(
                isConnected = true,
                ssid = "HomeLab6E",
                rssiDbm = -54,
                band = WifiBand.BAND_6_GHZ,
                channel = 37,
                channelWidthMhz = 160,
                standard = WifiStandard.WIFI_6E,
                qualityScore = 92,
                grade = SignalGrade.A_PLUS
            ),
            cell = null,
            pingStats = null,
            bufferbloat = BufferbloatResult(
                idleMedianMs = 11.0,
                downloadMbps = 420.5,
                downloadBloatDeltaMs = 3.2,
                uploadMbps = 380.1,
                uploadBloatDeltaMs = 4.1,
                grade = BufferbloatGrade.A_PLUS
            ),
            dnsResults = emptyList(),
            natReport = null,
            routerAudit = null
        )
        assertTrue(report.contains("HomeLab6E"))
        assertTrue(report.contains("Bufferbloat Grade**: A+"))
        assertTrue(report.contains("420.5"))
    }

    // --- Feature #38: Real Loopback End-to-End LAN Mini-iPerf Socket Benchmark ---

    @Test
    fun lanMiniIperfClientAndServerTransferRealDataOverLoopbackSocket() = runBlocking {
        val freePort = ServerSocket(0).use { it.localPort }
        val engine = ProNetworkDiagnosticsEngine(NetworkDiagnosticsEngine())

        val serverJob = async {
            engine.runLanThroughputServer(port = freePort, listenDurationSec = 3)
        }
        delay(250L)
        val clientRes = engine.runLanThroughputClient(
            host = "127.0.0.1",
            port = freePort,
            streams = 2,
            durationSec = 2
        )
        val serverRes = serverJob.await()

        assertNull("Client should complete without error: ${clientRes.error}", clientRes.error)
        assertNull("Server should complete without error: ${serverRes.error}", serverRes.error)
        assertTrue("Client should transfer real bytes (> 1 MB), got ${clientRes.totalBytes}", clientRes.totalBytes > 1_000_000L)
        assertTrue("Server should receive real bytes (> 1 MB), got ${serverRes.totalBytes}", serverRes.totalBytes > 1_000_000L)
        assertTrue("Measured Mbps should be positive", clientRes.throughputMbps > 1.0)
        assertTrue("Server should track parallel streams >= 2, got ${serverRes.streams}", serverRes.streams >= 2)
        assertNotNull(serverRes.peerAddress)
    }

    @Test
    fun hostAndRdapInputSanitizationAndLoopbackUdpProbesWorkAccurately() = runBlocking {
        val engine = ProNetworkDiagnosticsEngine(NetworkDiagnosticsEngine())

        // TLS host:port & IPv6 parsing
        assertEquals("cloudflare.com" to 8443, engine.parseHostAndPort("https://cloudflare.com:8443/path", 443))
        assertEquals("2606:4700:4700::1111" to 8443, engine.parseHostAndPort("[2606:4700:4700::1111]:8443", 443))
        assertEquals("2606:4700:4700::1111" to 443, engine.parseHostAndPort("2606:4700:4700::1111", 443))

        // RDAP domain:port vs IPv6 bracket classification
        assertEquals("cloudflare.com" to "DOMAIN", engine.normalizeRdapQuery("https://cloudflare.com:443/test"))
        assertEquals("2606:4700:4700::1111" to "IP", engine.normalizeRdapQuery("[2606:4700:4700::1111]"))
        assertEquals("1.1.1.1" to "IP", engine.normalizeRdapQuery("1.1.1.1"))

        // Real loopback UDP SSDP responder probe
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { ssdpMock ->
            val ssdpJob = launch(Dispatchers.IO) {
                val buf = ByteArray(512)
                val req = DatagramPacket(buf, buf.size)
                ssdpMock.soTimeout = 1_500
                ssdpMock.receive(req)
                val reply = "HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.1/rootDesc.xml\r\n\r\n".toByteArray()
                ssdpMock.send(DatagramPacket(reply, reply.size, req.address, req.port))
            }
            assertTrue(engine.probeUdpSsdp("127.0.0.1", ssdpMock.localPort, timeoutMs = 800))
            ssdpJob.join()
        }

        // Real loopback UDP SNMPv1 responder probe
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { snmpMock ->
            val snmpJob = launch(Dispatchers.IO) {
                val buf = ByteArray(512)
                val req = DatagramPacket(buf, buf.size)
                snmpMock.soTimeout = 1_500
                snmpMock.receive(req)
                val reply = byteArrayOf(0x30, 0x0C, 0x02, 0x01, 0x00, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6C, 0x69, 0x63, 0x00)
                snmpMock.send(DatagramPacket(reply, reply.size, req.address, req.port))
            }
            assertTrue(engine.probeUdpSnmp("127.0.0.1", snmpMock.localPort, timeoutMs = 800))
            snmpJob.join()
        }

        // Verify Mini-iPerf server propagates CancellationException cleanly (does not swallow it into error result)
        val freePort = ServerSocket(0).use { it.localPort }
        var caughtCancel = false
        val serverJob = launch(Dispatchers.IO) {
            try {
                engine.runLanThroughputServer(port = freePort, listenDurationSec = 10)
            } catch (_: CancellationException) {
                caughtCancel = true
            }
        }
        delay(200L)
        serverJob.cancelAndJoin()
        assertTrue("Cancelling Mini-iPerf server must propagate CancellationException", caughtCancel)
    }
}
