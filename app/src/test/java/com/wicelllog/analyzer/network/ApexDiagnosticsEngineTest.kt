package com.wicelllog.analyzer.network

import com.wicelllog.analyzer.domain.ApexProtocolCodec
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import kotlin.concurrent.thread

/**
 * Real local loopback TCP/UDP socket verification tests for WiCellLog v4.0 wire probes:
 * MQTT (:1883), RTSP OPTIONS (:554), ADB CNXN (:5555), Modbus MBAP (:502), SMBv1 (:445),
 * SNMPv2c UDP (:161) & QUIC Version Negotiation UDP (:443).
 */
class ApexDiagnosticsEngineTest {

    private fun newEngine(): ApexSecurityDiagnosticsEngine {
        val base = NetworkDiagnosticsEngine()
        val ultra = UltraNetworkDiagnosticsEngine(base)
        return ApexSecurityDiagnosticsEngine(base, ultra)
    }

    @Test
    fun mqttAnonymousProbeOverRealLoopbackSocket() {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val t = thread {
                server.accept().use { client ->
                    val buf = ByteArray(128)
                    val n = client.getInputStream().read(buf)
                    if (n > 0 && (buf[0].toInt() and 0xFF) == 0x10) {
                        client.getOutputStream().write(byteArrayOf(0x20, 0x02, 0x00, 0x00))
                        client.getOutputStream().flush()
                    }
                }
            }
            val status = newEngine().probeMqttBroker("127.0.0.1", server.localPort, timeoutMs = 1_500)
            t.join(2_000)
            assertEquals(ApexProtocolCodec.MqttConnAckStatus.ANONYMOUS_ACCEPTED, status)
        }
    }

    @Test
    fun rtspAndAdbAndModbusAndSmbV1ProbesOverRealLoopbackSockets() {
        val engine = newEngine()

        // 1. RTSP OPTIONS
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val t = thread {
                server.accept().use { client ->
                    client.getInputStream().read(ByteArray(256))
                    client.getOutputStream().write(
                        "RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Reolink/2.0\r\nPublic: OPTIONS, DESCRIBE\r\n\r\n"
                            .toByteArray(StandardCharsets.US_ASCII)
                    )
                    client.getOutputStream().flush()
                }
            }
            val banner = engine.probeRtspOptions("127.0.0.1", server.localPort, timeoutMs = 1_500)
            t.join(2_000)
            assertNotNull(banner)
            assertTrue(banner!!.contains("Reolink"))
        }

        // 2. ADB CNXN
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val t = thread {
                server.accept().use { client ->
                    client.getInputStream().read(ByteArray(256))
                    val resp = ByteArray(24)
                    System.arraycopy("CNXN".toByteArray(), 0, resp, 0, 4)
                    client.getOutputStream().write(resp)
                    client.getOutputStream().flush()
                }
            }
            val adb = engine.probeAdbWifi("127.0.0.1", server.localPort, timeoutMs = 1_500)
            t.join(2_000)
            assertEquals("UNAUTHENTICATED", adb)
        }

        // 3. Modbus TCP
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val t = thread {
                server.accept().use { client ->
                    client.getInputStream().read(ByteArray(64))
                    client.getOutputStream().write(byteArrayOf(0, 1, 0, 0, 0, 4, 1, 0x2B, 0x0E))
                    client.getOutputStream().flush()
                }
            }
            val mb = engine.probeModbusTcp("127.0.0.1", server.localPort, timeoutMs = 1_500)
            t.join(2_000)
            assertTrue(mb)
        }

        // 4. SMBv1 Negotiate
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val t = thread {
                server.accept().use { client ->
                    client.getInputStream().read(ByteArray(256))
                    val smbResp = ByteArray(45)
                    smbResp[4] = 0xFF.toByte(); smbResp[5] = 'S'.code.toByte(); smbResp[6] = 'M'.code.toByte(); smbResp[7] = 'B'.code.toByte()
                    smbResp[8] = 0x72; smbResp[36] = 17
                    client.getOutputStream().write(smbResp)
                    client.getOutputStream().flush()
                }
            }
            val smb1 = engine.probeSmbV1Enabled("127.0.0.1", server.localPort, timeoutMs = 1_500)
            t.join(2_000)
            assertTrue(smb1)
        }
    }

    @Test
    fun snmpAndQuicProbesOverRealLoopbackUdpSockets() = runBlocking {
        val engine = newEngine()

        // 1. SNMPv2c UDP loopback
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 2_000
            val t = thread {
                val buf = ByteArray(512)
                val req = DatagramPacket(buf, buf.size)
                server.receive(req)
                val desc = "Linux OpenWrt 24.10".toByteArray(StandardCharsets.UTF_8)
                val oid = byteArrayOf(0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00)
                val oct = byteArrayOf(0x04, desc.size.toByte()) + desc
                val vb = byteArrayOf(0x30, (oid.size + oct.size).toByte()) + oid + oct
                val vbl = byteArrayOf(0x30, vb.size.toByte()) + vb
                val pduBody = byteArrayOf(0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00) + vbl
                val pdu = byteArrayOf(0xA2.toByte(), pduBody.size.toByte()) + pduBody
                val body = byteArrayOf(0x02, 0x01, 0x01, 0x04, 0x06) + "public".toByteArray() + pdu
                val msg = byteArrayOf(0x30, body.size.toByte()) + body
                server.send(DatagramPacket(msg, msg.size, req.address, req.port))
            }
            val sysDescr = engine.probeSnmpSysDescr("127.0.0.1", "public", server.localPort, timeoutMs = 1_500)
            t.join(2_000)
            assertEquals("Linux OpenWrt 24.10", sysDescr)
        }

        // 2. QUIC Version Negotiation UDP loopback
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 2_000
            val t = thread {
                val buf = ByteArray(1500)
                val req = DatagramPacket(buf, buf.size)
                server.receive(req)
                val vn = byteArrayOf(
                    0x80.toByte(), 0, 0, 0, 0,
                    0x04, 1, 2, 3, 4,
                    0x04, 5, 6, 7, 8,
                    0x00, 0x00, 0x00, 0x01
                )
                server.send(DatagramPacket(vn, vn.size, req.address, req.port))
            }
            val quic = engine.probeHttp3Quic("127.0.0.1", port = server.localPort)
            t.join(2_000)
            assertTrue(quic.quicReachable)
            assertTrue(quic.supportedVersions.contains("QUIC v1 (RFC 9000)"))
        }
    }
}
