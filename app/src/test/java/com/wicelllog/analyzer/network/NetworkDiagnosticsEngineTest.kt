package com.wicelllog.analyzer.network

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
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
    fun pingOnceSucceedsOnLocalhostWithRealisticRtt() = runBlocking {
        val engine = NetworkDiagnosticsEngine()
        val sample = engine.pingOnce("127.0.0.1", seq = 1, timeoutMs = 1000)
        assertTrue(sample.success)
        assertTrue((sample.rttMs ?: 9999.0) < 500.0)
    }
}
