package com.wicelllog.analyzer.network

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import kotlin.concurrent.thread

/**
 * Real live-socket test verifying NetworkDiagnosticsEngine's TCP Port Scanner
 * and Banner Grabber against an actual local ServerSocket on 127.0.0.1.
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
}
