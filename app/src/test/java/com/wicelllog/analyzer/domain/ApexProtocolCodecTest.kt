package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.BleTrackerType
import com.wicelllog.analyzer.data.model.RiskSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets

class ApexProtocolCodecTest {

    @Test
    fun upnpIgdDescriptorAndSoapPortMappingParsing() {
        val ssdp = "HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n"
        assertEquals("http://192.168.1.1:5000/rootDesc.xml", ApexProtocolCodec.extractSsdpLocation(ssdp))

        val descXml = """
            <root><device><friendlyName>MikroTik RB5009</friendlyName>
            <serviceList><service>
              <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
              <controlURL>/upnp/control/WANIPConn1</controlURL>
            </service></serviceList></device></root>
        """.trimIndent()
        val parsed = ApexProtocolCodec.parseUpnpIgdDescriptor(descXml, "http://192.168.1.1:5000/rootDesc.xml")
        assertNotNull(parsed)
        assertEquals("MikroTik RB5009", parsed!!.friendlyName)
        assertEquals("http://192.168.1.1:5000/upnp/control/WANIPConn1", parsed.controlUrl)

        val extXml = "<u:GetExternalIPAddressResponse><NewExternalIPAddress>203.0.113.42</NewExternalIPAddress></u:GetExternalIPAddressResponse>"
        assertEquals("203.0.113.42", ApexProtocolCodec.parseSoapExternalIp(extXml))

        val mapXml = """
            <u:GetGenericPortMappingEntryResponse>
              <NewExternalPort>3389</NewExternalPort>
              <NewProtocol>TCP</NewProtocol>
              <NewInternalPort>3389</NewInternalPort>
              <NewInternalClient>192.168.1.50</NewInternalClient>
              <NewEnabled>1</NewEnabled>
              <NewPortMappingDescription>Workstation RDP</NewPortMappingDescription>
              <NewLeaseDuration>0</NewLeaseDuration>
            </u:GetGenericPortMappingEntryResponse>
        """.trimIndent()
        val entry = ApexProtocolCodec.parseSoapPortMappingEntry(mapXml, 0)
        assertNotNull(entry)
        assertEquals(3389, entry!!.externalPort)
        assertEquals("192.168.1.50", entry.internalClient)
        assertTrue(entry.isHighRisk)
        assertTrue(entry.riskReason.contains("RDP"))
    }

    @Test
    fun onvifWsDiscoveryAndRtspParsing() {
        val onvifXml = """
            <s:Envelope><s:Body><d:ProbeMatches><d:ProbeMatch>
              <d:Scopes>onvif://www.onvif.org/hardware/DS-2CD2143G2 onvif://www.onvif.org/name/Hikvision%20Cam</d:Scopes>
              <d:XAddrs>http://192.168.1.77/onvif/device_service</d:XAddrs>
            </d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>
        """.trimIndent()
        val match = ApexProtocolCodec.parseOnvifProbeMatch(onvifXml)
        assertNotNull(match)
        assertEquals("http://192.168.1.77/onvif/device_service", match!!.xAddr)
        assertTrue(match.hardwareOrModel.contains("Hikvision"))

        val rtspResp = "RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Hikvision/1.0\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY\r\n\r\n"
        val rtspParsed = ApexProtocolCodec.parseRtspOptionsResponse(rtspResp)
        assertNotNull(rtspParsed)
        assertTrue(rtspParsed!!.contains("Hikvision"))
        assertTrue(ApexProtocolCodec.isKnownCameraSignature("Reolink RLC-810A"))
        assertFalse(ApexProtocolCodec.isKnownCameraSignature("Apple MacBook Pro"))
    }

    @Test
    fun mqttConnectAndConnAckParsing() {
        val pkt = ApexProtocolCodec.buildMqttConnectPacket("test-id")
        assertEquals(0x10, pkt[0].toInt() and 0xFF)
        assertEquals(ApexProtocolCodec.MqttConnAckStatus.ANONYMOUS_ACCEPTED, ApexProtocolCodec.parseMqttConnAck(byteArrayOf(0x20, 0x02, 0x00, 0x00)))
        assertEquals(ApexProtocolCodec.MqttConnAckStatus.AUTH_REQUIRED, ApexProtocolCodec.parseMqttConnAck(byteArrayOf(0x20, 0x02, 0x00, 0x05)))
        assertEquals(ApexProtocolCodec.MqttConnAckStatus.NOT_MQTT, ApexProtocolCodec.parseMqttConnAck(byteArrayOf(0x48, 0x54)))
    }

    @Test
    fun snmpV2cGetRequestAndResponseDecoding() {
        val req = ApexProtocolCodec.buildSnmpV2cGetSysDescr("public")
        assertEquals(0x30, req[0].toInt() and 0xFF)
        assertTrue(String(req, StandardCharsets.US_ASCII).contains("public"))

        // Build synthetic SNMPv2c GetResponse containing sysDescr "RouterOS RB5009"
        val valBytes = "RouterOS RB5009".toByteArray(StandardCharsets.UTF_8)
        val oid = byteArrayOf(0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00)
        val oct = byteArrayOf(0x04, valBytes.size.toByte()) + valBytes
        val vb = byteArrayOf(0x30, (oid.size + oct.size).toByte()) + oid + oct
        val vbl = byteArrayOf(0x30, vb.size.toByte()) + vb
        val pduContent = byteArrayOf(0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00) + vbl
        val pdu = byteArrayOf(0xA2.toByte(), pduContent.size.toByte()) + pduContent
        val msgContent = byteArrayOf(0x02, 0x01, 0x01, 0x04, 0x06) + "public".toByteArray() + pdu
        val msg = byteArrayOf(0x30, msgContent.size.toByte()) + msgContent

        assertEquals("RouterOS RB5009", ApexProtocolCodec.parseSnmpSysDescrResponse(msg))
        assertNull(ApexProtocolCodec.parseSnmpSysDescrResponse(byteArrayOf(0x01, 0x02)))
    }

    @Test
    fun netBiosAdbModbusAndSmbV1BinaryParsers() {
        // NetBIOS query + synthetic response
        val nbq = ApexProtocolCodec.buildNetBiosStatusQuery(0x1234)
        assertEquals(50, nbq.size)
        val nbResp = ByteArrayOutputStream().apply {
            write(byteArrayOf(0x12, 0x34, 0x84.toByte(), 0x00, 0, 0, 0, 1, 0, 0, 0, 0))
            write(0x20); write('C'.code); write('K'.code); repeat(30) { write('A'.code) }; write(0x00)
            write(byteArrayOf(0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0, 0x00, 0x13))
            write(0x01) // 1 name
            write("SYNOLOGY-NAS   ".toByteArray(StandardCharsets.US_ASCII))
            write(0x20) // Server service suffix
            write(byteArrayOf(0x04, 0x00)) // unique name
        }.toByteArray()
        assertEquals("SYNOLOGY-NAS", ApexProtocolCodec.parseNetBiosStatusResponse(nbResp))

        // ADB CNXN & AUTH
        val adbReq = ApexProtocolCodec.buildAdbConnectProbe()
        assertEquals("CNXN", String(adbReq, 0, 4, StandardCharsets.US_ASCII))
        val adbCnxnResp = ByteArray(24)
        System.arraycopy("CNXN".toByteArray(), 0, adbCnxnResp, 0, 4)
        assertEquals("UNAUTHENTICATED", ApexProtocolCodec.parseAdbProbeResponse(adbCnxnResp))
        val adbAuthResp = ByteArray(24)
        System.arraycopy("AUTH".toByteArray(), 0, adbAuthResp, 0, 4)
        assertEquals("AUTH_PROMPT_EXPOSED", ApexProtocolCodec.parseAdbProbeResponse(adbAuthResp))

        // Modbus MBAP
        val mbReq = ApexProtocolCodec.buildModbusReadDeviceIdProbe(7)
        assertEquals(11, mbReq.size)
        assertTrue(ApexProtocolCodec.isModbusTcpResponse(byteArrayOf(0, 7, 0, 0, 0, 4, 1, 0x2B, 0x0E), expectedTxId = 7))
        assertFalse(ApexProtocolCodec.isModbusTcpResponse(byteArrayOf(0, 8, 0, 0, 0, 4, 1, 0x2B, 0x0E), expectedTxId = 7))

        // SMBv1 Negotiate response
        val smbResp = ByteArray(45)
        smbResp[4] = 0xFF.toByte(); smbResp[5] = 'S'.code.toByte(); smbResp[6] = 'M'.code.toByte(); smbResp[7] = 'B'.code.toByte()
        smbResp[8] = 0x72
        smbResp[36] = 17 // word count
        smbResp[37] = 0; smbResp[38] = 0 // dialect index 0 accepted
        assertTrue(ApexProtocolCodec.isSmbV1AcceptedResponse(smbResp))
        smbResp[37] = 0xFF.toByte(); smbResp[38] = 0xFF.toByte() // rejected
        assertFalse(ApexProtocolCodec.isSmbV1AcceptedResponse(smbResp))
    }

    @Test
    fun offlineCveBannerCorrelatorMatchesCriticalAndSafeBanners() {
        val sshHit = ApexProtocolCodec.matchBannerCves("192.168.1.10:22", "SSH-2.0-OpenSSH_9.6p1 Ubuntu")
        assertTrue(sshHit.any { it.cveId == "CVE-2024-6387" && it.severity == RiskSeverity.CRITICAL })

        val sshPatched = ApexProtocolCodec.matchBannerCves("192.168.1.10:22", "SSH-2.0-OpenSSH_9.9p1 Debian")
        assertTrue(sshPatched.isEmpty())

        val mikrotikOld = ApexProtocolCodec.matchBannerCves("192.168.1.1", "MikroTik RouterOS 6.40.5")
        assertTrue(mikrotikOld.any { it.cveId == "CVE-2018-14847" })

        val romPager = ApexProtocolCodec.matchBannerCves("192.168.1.1:80", "Server: RomPager/4.07 UPnP/1.0")
        assertTrue(romPager.any { it.cveId == "CVE-2014-9222" })
    }

    @Test
    fun quicVersionNegotiationEncoderAndParser() {
        val probe = ApexProtocolCodec.buildQuicVersionNegotiationProbe()
        assertEquals(1200, probe.size)
        assertEquals(0xC0, probe[0].toInt() and 0xFF)

        // Synthetic QUIC Version Negotiation reply advertising v1 (0x00000001) + v2 (0x6B3343CF) + grease
        val vn = byteArrayOf(
            0x80.toByte(),
            0x00, 0x00, 0x00, 0x00, // version 0 = VN
            0x04, 1, 2, 3, 4,       // DCID len 4
            0x04, 5, 6, 7, 8,       // SCID len 4
            0x00, 0x00, 0x00, 0x01, // QUIC v1
            0x6B, 0x33, 0x43, 0xCF.toByte(), // QUIC v2
            0x1A, 0x2A, 0x3A, 0x4A  // grease (should be filtered)
        )
        val versions = ApexProtocolCodec.parseQuicVersionNegotiation(vn)
        assertNotNull(versions)
        assertTrue(versions!!.contains("QUIC v1 (RFC 9000)"))
        assertTrue(versions.contains("QUIC v2 (RFC 9369)"))
        assertEquals(2, versions.size)
    }

    @Test
    fun bleAntiTrackerClassifierDetectsMajorTrackers() {
        val (airtagType, airtagSusp) = ApexProtocolCodec.classifyBleAdvertisement(
            deviceName = "",
            manufacturerId = 0x004C,
            manufacturerData = byteArrayOf(0x12, 0x19, 0x10),
            serviceUuids16Hex = emptyList()
        )
        assertEquals(BleTrackerType.APPLE_AIRTAG_FINDMY, airtagType)
        assertTrue(airtagSusp)

        val (smartTag, stSusp) = ApexProtocolCodec.classifyBleAdvertisement("", null, null, listOf("FD5A"))
        assertEquals(BleTrackerType.SAMSUNG_SMARTTAG, smartTag)
        assertTrue(stSusp)

        val (tile, tileSusp) = ApexProtocolCodec.classifyBleAdvertisement("", null, null, listOf("FEED"))
        assertEquals(BleTrackerType.TILE_TRACKER, tile)
        assertTrue(tileSusp)

        val (gFind, gSusp) = ApexProtocolCodec.classifyBleAdvertisement("", null, null, listOf("FEAA"), feaaServiceDataFirstByte = 0x40)
        assertEquals(BleTrackerType.GOOGLE_FIND_MY, gFind)
        assertTrue(gSusp)

        val (flipper, flipSusp) = ApexProtocolCodec.classifyBleAdvertisement("Flipper Zero", null, null, listOf("3081"))
        assertEquals(BleTrackerType.FLIPPER_ZERO, flipper)
        assertTrue(flipSusp)

        val (normal, normalSusp) = ApexProtocolCodec.classifyBleAdvertisement("Sony WH-1000XM5", 0x012D, byteArrayOf(0x01), emptyList())
        assertEquals(BleTrackerType.STANDARD_BLE, normal)
        assertFalse(normalSusp)

        assertTrue(ApexProtocolCodec.estimateBle24GhzCoexistenceImpactPct(listOf(-55, -60, -75, -80)) > 15)
        assertEquals(0, ApexProtocolCodec.estimateBle24GhzCoexistenceImpactPct(emptyList()))
    }

    @Test
    fun malformedAndEmptyPacketsNeverThrow() {
        val empty = ByteArray(0)
        val tiny = byteArrayOf(0x00, 0x01)
        assertNull(ApexProtocolCodec.extractSsdpLocation(""))
        assertNull(ApexProtocolCodec.parseUpnpIgdDescriptor("<invalid/>", "http://192.168.1.1"))
        assertNull(ApexProtocolCodec.parseSoapExternalIp(""))
        assertNull(ApexProtocolCodec.parseSoapPortMappingEntry("<empty/>", 0))
        assertNull(ApexProtocolCodec.parseOnvifProbeMatch("not xml"))
        assertNull(ApexProtocolCodec.parseRtspOptionsResponse("HTTP/1.1 200 OK"))
        assertEquals(ApexProtocolCodec.MqttConnAckStatus.NOT_MQTT, ApexProtocolCodec.parseMqttConnAck(empty))
        assertNull(ApexProtocolCodec.parseSnmpSysDescrResponse(empty))
        assertNull(ApexProtocolCodec.parseNetBiosStatusResponse(tiny))
        assertNull(ApexProtocolCodec.parseAdbProbeResponse(tiny))
        assertFalse(ApexProtocolCodec.isModbusTcpResponse(tiny))
        assertFalse(ApexProtocolCodec.isSmbV1AcceptedResponse(tiny))
        assertNull(ApexProtocolCodec.parseQuicVersionNegotiation(tiny))
        assertTrue(ApexProtocolCodec.matchBannerCves("host", "").isEmpty())
    }
}
