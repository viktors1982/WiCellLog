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
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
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
        assertNotNull(serverRes.peerAddress)
    }
}
