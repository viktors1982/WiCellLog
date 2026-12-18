package com.wicelllog.analyzer.network

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import kotlin.concurrent.thread

/**
 * Real live-socket and wire-protocol tests verifying NetworkDiagnosticsEngine's
 * TCP Port Scanner, Banner Grabber, Ping timing, and RFC 1035 DNS wire parser.
 */
class NetworkDiagnosticsEngineTest {

    @Test
    fun portScannerDetectsLiveLocalPortAndGrabsBanner() = runBlocking {
        val server = ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))
        val openPort = server.localPort

        // Pick a closed ephemeral port by opening and immediately closing a socket
        val closedServer = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val closedPort = closedServer.localPort
        closedServer.close()

        val acceptThread = thread(start = true) {
            runCatching {
                server.soTimeout = 5000
                server.accept().use { client ->
                    client.getOutputStream().write("SSH-2.0-WiCellLogTestServer\r\n".toByteArray())
                    client.getOutputStream().flush()
                }
            }
        }

        try {
            val engine = NetworkDiagnosticsEngine()
            val results = engine.scanPorts(
                targetHost = "127.0.0.1",
                ports = listOf(openPort, closedPort),
                timeoutMs = 1000,
                grabBanners = true
            )

            assertEquals(1, results.size)
            assertEquals(openPort, results[0].port)
            assertTrue(results[0].isOpen)
            assertTrue("Expected SSH banner, got: '${results[0].banner}'", results[0].banner.contains("SSH-2.0-WiCellLogTestServer"))
        } finally {
            server.close()
            acceptThread.join(1000)
        }
    }

    @Test
    fun dnsWireParserHandlesMixedLabelPointerAndCnameBeforeARecord() {
        // Craft RFC 1035 response: TxID=0x1337, QDCOUNT=1, ANCOUNT=2
        // Question: www.example.com (offset 12)
        // Answer 1: CNAME with mixed label "cdn" + compression pointer 0xC0 0x10 ("example.com")
        // Answer 2: TYPE A with pointer 0xC0 0x0C -> 93.184.216.34
        val baos = ByteArrayOutputStream()
        val dos = DataOutputStream(baos)
        dos.writeShort(0x1337) // TxID
        dos.writeShort(0x8180) // Response, RD+RA
        dos.writeShort(1)      // QDCOUNT
        dos.writeShort(2)      // ANCOUNT
        dos.writeShort(0)      // NSCOUNT
        dos.writeShort(0)      // ARCOUNT
        // QNAME at offset 12: 3www7example3com0 (17 bytes, "example" starts at offset 16 = 0x10)
        dos.writeByte(3); dos.writeBytes("www")
        dos.writeByte(7); dos.writeBytes("example")
        dos.writeByte(3); dos.writeBytes("com")
        dos.writeByte(0)
        dos.writeShort(1); dos.writeShort(1) // QTYPE A, QCLASS IN

        // Answer 1: mixed label + pointer NAME ("cdn" + ptr to offset 16), TYPE CNAME (5), RDLENGTH 2
        dos.writeByte(3); dos.writeBytes("cdn")
        dos.writeShort(0xC010)
        dos.writeShort(5) // TYPE CNAME
        dos.writeShort(1) // CLASS IN
        dos.writeInt(300) // TTL
        dos.writeShort(2) // RDLENGTH
        dos.writeShort(0xC00C) // RDATA pointer

        // Answer 2: pointer NAME 0xC00C, TYPE A (1), RDLENGTH 4 -> 93.184.216.34
        dos.writeShort(0xC00C)
        dos.writeShort(1) // TYPE A
        dos.writeShort(1) // CLASS IN
        dos.writeInt(300)
        dos.writeShort(4)
        dos.writeByte(93); dos.writeByte(184); dos.writeByte(216); dos.writeByte(34)

        val packet = baos.toByteArray()
        val engine = NetworkDiagnosticsEngine()
        assertEquals("93.184.216.34", engine.extractFirstIpv4FromDnsResponse(packet, packet.size, expectedTxId = 0x1337))
        assertNull(engine.extractFirstIpv4FromDnsResponse(packet, packet.size, expectedTxId = 0x9999))
    }

    @Test
    fun dnsWireParserHandlesIpv6AaaaRecordAfterCname() {
        val baos = ByteArrayOutputStream()
        val dos = DataOutputStream(baos)
        dos.writeShort(0x4242) // TxID
        dos.writeShort(0x8180) // Response, RD+RA, NOERROR
        dos.writeShort(1)      // QDCOUNT
        dos.writeShort(2)      // ANCOUNT
        dos.writeShort(0)      // NSCOUNT
        dos.writeShort(0)      // ARCOUNT
        // QNAME at offset 12: 4ipv67example3com0 (offset 17 = 0x11 is "example")
        dos.writeByte(4); dos.writeBytes("ipv6")
        dos.writeByte(7); dos.writeBytes("example")
        dos.writeByte(3); dos.writeBytes("com")
        dos.writeByte(0)
        dos.writeShort(28); dos.writeShort(1) // QTYPE AAAA, QCLASS IN

        // Answer 1: CNAME with mixed label + pointer
        dos.writeByte(2); dos.writeBytes("v6")
        dos.writeShort(0xC011)
        dos.writeShort(5) // CNAME
        dos.writeShort(1) // IN
        dos.writeInt(120)
        dos.writeShort(2)
        dos.writeShort(0xC00C)

        // Answer 2: TYPE AAAA (28), RDLENGTH 16 -> 2001:0db8:0000:0000:0000:0000:0000:0042
        dos.writeShort(0xC00C)
        dos.writeShort(28) // TYPE AAAA
        dos.writeShort(1)  // IN
        dos.writeInt(120)
        dos.writeShort(16)
        dos.write(
            byteArrayOf(
                0x20, 0x01, 0x0d, 0xb8.toByte(),
                0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x42
            )
        )

        val packet = baos.toByteArray()
        val engine = NetworkDiagnosticsEngine()
        assertEquals("2001:db8::42", engine.extractFirstIpv6FromDnsResponse(packet, packet.size, expectedTxId = 0x4242))
        assertEquals("2001:db8::42", engine.extractFirstIpFromDnsResponse(packet, packet.size, expectedTxId = 0x4242))
        assertNull(engine.extractFirstIpv4FromDnsResponse(packet, packet.size, expectedTxId = 0x4242))
        assertNull(engine.extractFirstIpv6FromDnsResponse(packet, packet.size, expectedTxId = 0x1111))
    }

    @Test
    fun formatIpv6AddressFollowsRfc5952CompressionRules() {
        val engine = NetworkDiagnosticsEngine()
        // ::1
        assertEquals(
            "::1",
            engine.formatIpv6Address(byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1))
        )
        // ::
        assertEquals(
            "::",
            engine.formatIpv6Address(ByteArray(16))
        )
        // Longest zero run wins: 2001:db8:0:1::2
        assertEquals(
            "2001:db8:0:1::2",
            engine.formatIpv6Address(
                byteArrayOf(
                    0x20, 0x01, 0x0d, 0xb8.toByte(),
                    0x00, 0x00, 0x00, 0x01,
                    0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x02
                )
            )
        )
        // Single zero field must NOT be shortened per RFC 5952 §4.2.2
        assertEquals(
            "2001:db8:0:1:2:3:4:5",
            engine.formatIpv6Address(
                byteArrayOf(
                    0x20, 0x01, 0x0d, 0xb8.toByte(),
                    0x00, 0x00, 0x00, 0x01,
                    0x00, 0x02, 0x00, 0x03,
                    0x00, 0x04, 0x00, 0x05
                )
            )
        )
    }

    @Test
    fun udpDnsQueryFallsBackToAaaaForIpv6OnlyDomain() {
        val serverSocket = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val serverPort = serverSocket.localPort
        val observedQTypes = mutableListOf<Int>()

        val serverThread = thread(start = true) {
            runCatching {
                serverSocket.soTimeout = 4000
                repeat(2) {
                    val reqBuf = ByteArray(512)
                    val reqPkt = DatagramPacket(reqBuf, reqBuf.size)
                    serverSocket.receive(reqPkt)

                    val txId = ((reqBuf[0].toInt() and 0xFF) shl 8) or (reqBuf[1].toInt() and 0xFF)
                    val qTypeOffset = reqPkt.length - 4
                    val qType = ((reqBuf[qTypeOffset].toInt() and 0xFF) shl 8) or (reqBuf[qTypeOffset + 1].toInt() and 0xFF)
                    observedQTypes += qType

                    val questionSection = reqBuf.copyOfRange(12, reqPkt.length)
                    val resp = ByteArrayOutputStream()
                    val dos = DataOutputStream(resp)
                    dos.writeShort(txId)
                    dos.writeShort(0x8180) // NOERROR
                    dos.writeShort(1)      // QDCOUNT
                    if (qType == NetworkDiagnosticsEngine.DNS_TYPE_A) {
                        // IPv6-only domain: NOERROR with 0 A records
                        dos.writeShort(0) // ANCOUNT
                        dos.writeShort(0)
                        dos.writeShort(0)
                        dos.write(questionSection)
                    } else {
                        // Reply with AAAA record 2606:4700:4700::1111
                        dos.writeShort(1) // ANCOUNT
                        dos.writeShort(0)
                        dos.writeShort(0)
                        dos.write(questionSection)
                        dos.writeShort(0xC00C)
                        dos.writeShort(NetworkDiagnosticsEngine.DNS_TYPE_AAAA)
                        dos.writeShort(1)
                        dos.writeInt(300)
                        dos.writeShort(16)
                        dos.write(
                            byteArrayOf(
                                0x26, 0x06, 0x47, 0x00,
                                0x47, 0x00, 0x00, 0x00,
                                0x00, 0x00, 0x00, 0x00,
                                0x00, 0x00, 0x11, 0x11
                            )
                        )
                    }
                    val respBytes = resp.toByteArray()
                    serverSocket.send(DatagramPacket(respBytes, respBytes.size, reqPkt.address, reqPkt.port))
                }
            }
        }

        try {
            val engine = NetworkDiagnosticsEngine()
            val (ip, latencyMs) = engine.queryUdpDnsWithIpv6Fallback(
                dnsServerIp = "127.0.0.1",
                domain = "ipv6only.example.com",
                timeoutMs = 1500,
                port = serverPort
            )
            assertEquals("2606:4700:4700::1111", ip)
            assertTrue("Expected positive latency, got $latencyMs", (latencyMs ?: 0L) >= 1L)
            assertEquals(listOf(NetworkDiagnosticsEngine.DNS_TYPE_A, NetworkDiagnosticsEngine.DNS_TYPE_AAAA), observedQTypes)
        } finally {
            serverSocket.close()
            serverThread.join(1000)
        }
    }

    @Test
    fun udpDnsQueryDoesNotFallbackToAaaaOnNxdomain() {
        val serverSocket = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val serverPort = serverSocket.localPort
        var queryCount = 0

        val serverThread = thread(start = true) {
            runCatching {
                serverSocket.soTimeout = 1000
                val reqBuf = ByteArray(512)
                val reqPkt = DatagramPacket(reqBuf, reqBuf.size)
                serverSocket.receive(reqPkt)
                queryCount++

                val txId = ((reqBuf[0].toInt() and 0xFF) shl 8) or (reqBuf[1].toInt() and 0xFF)
                val questionSection = reqBuf.copyOfRange(12, reqPkt.length)
                val resp = ByteArrayOutputStream()
                val dos = DataOutputStream(resp)
                dos.writeShort(txId)
                dos.writeShort(0x8183) // RCODE = 3 (NXDOMAIN)
                dos.writeShort(1)
                dos.writeShort(0)
                dos.writeShort(0)
                dos.writeShort(0)
                dos.write(questionSection)
                val respBytes = resp.toByteArray()
                serverSocket.send(DatagramPacket(respBytes, respBytes.size, reqPkt.address, reqPkt.port))
            }
        }

        try {
            val engine = NetworkDiagnosticsEngine()
            val (ip, latencyMs) = engine.queryUdpDnsWithIpv6Fallback(
                dnsServerIp = "127.0.0.1",
                domain = "nonexistent.invalid",
                timeoutMs = 1500,
                port = serverPort
            )
            assertNull(ip)
            assertNull(latencyMs)
            serverThread.join(1000)
            assertEquals(1, queryCount)
        } finally {
            serverSocket.close()
        }
    }

    @Test
    fun formatIpv6AddressHandlesEqualZeroRunTieBreakerAndTrailingZeros() {
        val engine = NetworkDiagnosticsEngine()
        // RFC 5952 §4.2.3: first longest zero run wins on tie -> 2001:db8::1:0:0:1
        assertEquals(
            "2001:db8::1:0:0:1",
            engine.formatIpv6Address(
                byteArrayOf(
                    0x20, 0x01, 0x0d, 0xb8.toByte(),
                    0x00, 0x00, 0x00, 0x00,
                    0x00, 0x01, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x01
                )
            )
        )
        // Trailing zeros: fe80::
        assertEquals(
            "fe80::",
            engine.formatIpv6Address(
                byteArrayOf(
                    0xfe.toByte(), 0x80.toByte(), 0, 0,
                    0, 0, 0, 0,
                    0, 0, 0, 0,
                    0, 0, 0, 0
                )
            )
        )
    }

    @Test
    fun buildDnsQueryPacketValidatesLabelsAndEncodesLatvianIdnPunycode() {
        val engine = NetworkDiagnosticsEngine()
        // Empty interior label / leading dot / >63 label / >255 wire length rejected
        assertNull(engine.buildDnsQueryPacket("foo..bar.com", NetworkDiagnosticsEngine.DNS_TYPE_A, 0x1234))
        assertNull(engine.buildDnsQueryPacket(".example.com", NetworkDiagnosticsEngine.DNS_TYPE_A, 0x1234))
        assertNull(engine.buildDnsQueryPacket("${"a".repeat(64)}.com", NetworkDiagnosticsEngine.DNS_TYPE_A, 0x1234))
        assertNull(
            engine.buildDnsQueryPacket(
                List(5) { "a".repeat(55) }.joinToString("."),
                NetworkDiagnosticsEngine.DNS_TYPE_A,
                0x1234
            )
        )

        // Latvian IDN "māja.lv" -> Punycode "xn--mja-1oa.lv"
        val idnPacket = engine.buildDnsQueryPacket("māja.lv", NetworkDiagnosticsEngine.DNS_TYPE_AAAA, 0x5678)
        assertNotNull(idnPacket)
        val asciiView = String(idnPacket!!, Charsets.US_ASCII)
        assertTrue("Expected Punycode xn--mja-1oa in DNS query, got: $asciiView", asciiView.contains("xn--mja-1oa"))
    }

    @Test
    fun dnsWireParserRejectsQueryPacketsAndNonInClassRecords() {
        val engine = NetworkDiagnosticsEngine()
        // Packet with QR=0 (query, not response) must be rejected
        val queryFlags = ByteArrayOutputStream().apply {
            val dos = DataOutputStream(this)
            dos.writeShort(0x2222)
            dos.writeShort(0x0100) // QR=0
            dos.writeShort(1)
            dos.writeShort(1)
            dos.writeShort(0)
            dos.writeShort(0)
            dos.writeByte(1); dos.writeBytes("a"); dos.writeByte(0)
            dos.writeShort(1); dos.writeShort(1)
            dos.writeShort(0xC00C)
            dos.writeShort(1); dos.writeShort(1); dos.writeInt(60); dos.writeShort(4)
            dos.writeByte(1); dos.writeByte(2); dos.writeByte(3); dos.writeByte(4)
        }.toByteArray()
        assertNull(engine.extractFirstIpv4FromDnsResponse(queryFlags, queryFlags.size, expectedTxId = 0x2222))

        // Answer 1 has CLASS=CH (3) -> skipped; Answer 2 has CLASS=IN (1) -> extracted
        val mixedClass = ByteArrayOutputStream().apply {
            val dos = DataOutputStream(this)
            dos.writeShort(0x3333)
            dos.writeShort(0x8180) // QR=1, NOERROR
            dos.writeShort(1)
            dos.writeShort(2)
            dos.writeShort(0)
            dos.writeShort(0)
            dos.writeByte(1); dos.writeBytes("a"); dos.writeByte(0)
            dos.writeShort(1); dos.writeShort(1)
            // Answer 1: CLASS CH (3)
            dos.writeShort(0xC00C)
            dos.writeShort(1); dos.writeShort(3); dos.writeInt(60); dos.writeShort(4)
            dos.writeByte(9); dos.writeByte(9); dos.writeByte(9); dos.writeByte(9)
            // Answer 2: CLASS IN (1)
            dos.writeShort(0xC00C)
            dos.writeShort(1); dos.writeShort(1); dos.writeInt(60); dos.writeShort(4)
            dos.writeByte(1); dos.writeByte(1); dos.writeByte(1); dos.writeByte(1)
        }.toByteArray()
        assertEquals("1.1.1.1", engine.extractFirstIpv4FromDnsResponse(mixedClass, mixedClass.size, expectedTxId = 0x3333))
    }

    @Test
    fun udpDnsQuerySkipsStrayMismatchedTxIdAndResolvesValidAaaaResponse() {
        val serverSocket = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val serverPort = serverSocket.localPort

        val serverThread = thread(start = true) {
            runCatching {
                serverSocket.soTimeout = 4000
                repeat(2) {
                    val reqBuf = ByteArray(512)
                    val reqPkt = DatagramPacket(reqBuf, reqBuf.size)
                    serverSocket.receive(reqPkt)

                    val txId = ((reqBuf[0].toInt() and 0xFF) shl 8) or (reqBuf[1].toInt() and 0xFF)
                    val qTypeOffset = reqPkt.length - 4
                    val qType = ((reqBuf[qTypeOffset].toInt() and 0xFF) shl 8) or (reqBuf[qTypeOffset + 1].toInt() and 0xFF)
                    val questionSection = reqBuf.copyOfRange(12, reqPkt.length)

                    // First send a stray packet with wrong TxID before the legitimate reply
                    val stray = ByteArrayOutputStream().apply {
                        val dos = DataOutputStream(this)
                        dos.writeShort((txId xor 0x00FF) and 0xFFFF)
                        dos.writeShort(0x8180)
                        dos.writeShort(1); dos.writeShort(0); dos.writeShort(0); dos.writeShort(0)
                        dos.write(questionSection)
                    }.toByteArray()
                    serverSocket.send(DatagramPacket(stray, stray.size, reqPkt.address, reqPkt.port))

                    // Now send the legitimate response
                    val resp = ByteArrayOutputStream().apply {
                        val dos = DataOutputStream(this)
                        dos.writeShort(txId)
                        dos.writeShort(0x8180)
                        dos.writeShort(1)
                        if (qType == NetworkDiagnosticsEngine.DNS_TYPE_A) {
                            dos.writeShort(0); dos.writeShort(0); dos.writeShort(0)
                            dos.write(questionSection)
                        } else {
                            dos.writeShort(1); dos.writeShort(0); dos.writeShort(0)
                            dos.write(questionSection)
                            dos.writeShort(0xC00C)
                            dos.writeShort(NetworkDiagnosticsEngine.DNS_TYPE_AAAA)
                            dos.writeShort(1)
                            dos.writeInt(300)
                            dos.writeShort(16)
                            dos.write(
                                byteArrayOf(
                                    0x20, 0x01, 0x48, 0x60,
                                    0x48, 0x60, 0x00, 0x00,
                                    0x00, 0x00, 0x00, 0x00,
                                    0x00, 0x00, 0x88.toByte(), 0x88.toByte()
                                )
                            )
                        }
                    }.toByteArray()
                    serverSocket.send(DatagramPacket(resp, resp.size, reqPkt.address, reqPkt.port))
                }
            }
        }

        try {
            val engine = NetworkDiagnosticsEngine()
            val (ip, latencyMs) = engine.queryUdpDnsWithIpv6Fallback(
                dnsServerIp = "127.0.0.1",
                domain = "ipv6.google.com",
                timeoutMs = 1500,
                port = serverPort
            )
            assertEquals("2001:4860:4860::8888", ip)
            assertTrue((latencyMs ?: 0L) >= 1L)
        } finally {
            serverSocket.close()
            serverThread.join(1000)
        }
    }

    @Test
    fun udpDnsQueryDoesNotFallbackToAaaaOnServfail() {
        val serverSocket = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val serverPort = serverSocket.localPort
        var queryCount = 0

        val serverThread = thread(start = true) {
            runCatching {
                serverSocket.soTimeout = 1000
                val reqBuf = ByteArray(512)
                val reqPkt = DatagramPacket(reqBuf, reqBuf.size)
                serverSocket.receive(reqPkt)
                queryCount++

                val txId = ((reqBuf[0].toInt() and 0xFF) shl 8) or (reqBuf[1].toInt() and 0xFF)
                val questionSection = reqBuf.copyOfRange(12, reqPkt.length)
                val resp = ByteArrayOutputStream().apply {
                    val dos = DataOutputStream(this)
                    dos.writeShort(txId)
                    dos.writeShort(0x8182) // RCODE = 2 (SERVFAIL)
                    dos.writeShort(1); dos.writeShort(0); dos.writeShort(0); dos.writeShort(0)
                    dos.write(questionSection)
                }.toByteArray()
                serverSocket.send(DatagramPacket(resp, resp.size, reqPkt.address, reqPkt.port))
            }
        }

        try {
            val engine = NetworkDiagnosticsEngine()
            val (ip, latencyMs) = engine.queryUdpDnsWithIpv6Fallback(
                dnsServerIp = "127.0.0.1",
                domain = "broken.example",
                timeoutMs = 1500,
                port = serverPort
            )
            assertNull(ip)
            assertNull(latencyMs)
            serverThread.join(1000)
            assertEquals(1, queryCount)
        } finally {
            serverSocket.close()
        }
    }

    @Test
    fun pingOnceSucceedsOnLocalhostWithRealisticRtt() = runBlocking {
        val engine = NetworkDiagnosticsEngine()
        val sample = engine.pingOnce("127.0.0.1", seq = 1, timeoutMs = 1000)
        assertTrue(sample.success)
        assertTrue((sample.rttMs ?: 9999.0) < 500.0)
    }
}
