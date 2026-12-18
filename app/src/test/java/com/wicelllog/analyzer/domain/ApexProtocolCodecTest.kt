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

        // Regression test: <URLBase> + relative controlURL without leading slash resolves per RFC 3986
        val relXml = """
            <root><URLBase>http://192.168.1.1:49152/igd/</URLBase><device><friendlyName>OpenWrt</friendlyName>
            <serviceList><service>
              <serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>
              <controlURL>ctl/IPConn</controlURL>
            </service></serviceList></device></root>
        """.trimIndent()
        val relParsed = ApexProtocolCodec.parseUpnpIgdDescriptor(relXml, "http://192.168.1.1:49152/rootDesc.xml")
        assertEquals("http://192.168.1.1:49152/igd/ctl/IPConn", relParsed!!.controlUrl)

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
        // Single-digit minor version regression check
        val mikrotikSingleDigit = ApexProtocolCodec.matchBannerCves("192.168.1.1", "MikroTik RouterOS 6.7")
        assertTrue(mikrotikSingleDigit.any { it.cveId == "CVE-2018-14847" })

        // Verified real CVE mappings (Dropbear Terrapin, nginx DNS resolver, lighttpd overflow, CUPS)
        val dropbear = ApexProtocolCodec.matchBannerCves("192.168.1.1:22", "SSH-2.0-dropbear_2022.83")
        assertTrue(dropbear.any { it.cveId == "CVE-2023-48795" })
        val nginxOld = ApexProtocolCodec.matchBannerCves("192.168.1.10:80", "Server: nginx/1.18.0")
        assertTrue(nginxOld.any { it.cveId == "CVE-2021-23017" })
        val lighttpdOld = ApexProtocolCodec.matchBannerCves("192.168.1.1:80", "Server: lighttpd/1.4.9")
        assertTrue(lighttpdOld.any { it.cveId == "CVE-2019-11072" })
        val cupsOld = ApexProtocolCodec.matchBannerCves("192.168.1.20:631", "Server: CUPS/2.4.5")
        assertTrue(cupsOld.any { it.cveId == "CVE-2023-4504" })

        val romPager = ApexProtocolCodec.matchBannerCves("192.168.1.1:80", "Server: RomPager/4.07 UPnP/1.0")
        assertTrue(romPager.any { it.cveId == "CVE-2014-9222" })
    }

    @Test
    fun quicVersionNegotiationEncoderAndParser() {
        val probe = ApexProtocolCodec.buildQuicVersionNegotiationProbe()
        assertEquals(1200, probe.size)
        assertEquals(0xC0, probe[0].toInt() and 0xFF)
        // Regression test: short DCID (< 8 bytes) must be padded safely without ArrayIndexOutOfBoundsException
        val shortDcidProbe = ApexProtocolCodec.buildQuicVersionNegotiationProbe(dcid = byteArrayOf(1, 2), scid = ByteArray(0))
        assertEquals(1200, shortDcidProbe.size)
        assertEquals(8, shortDcidProbe[5].toInt() and 0xFF)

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

        // Regression test: nearby Apple iPhone/Mac/iPad (0x12, length 0x02) MUST NOT trigger AirTag stalker alert!
        val (nearbyIphone, nearbySusp) = ApexProtocolCodec.classifyBleAdvertisement(
            deviceName = "",
            manufacturerId = 0x004C,
            manufacturerData = byteArrayOf(0x12, 0x02, 0x00, 0x00),
            serviceUuids16Hex = emptyList()
        )
        assertEquals(BleTrackerType.STANDARD_BLE, nearbyIphone)
        assertFalse(nearbySusp)

        // BLE random address classification (RPA 0x40..0x7F and Static Random 0xC0..0xFF)
        assertTrue(ApexProtocolCodec.isBleRandomAddress("52:11:22:33:44:55"))
        assertTrue(ApexProtocolCodec.isBleRandomAddress("41:11:22:33:44:55")) // RPA without Ethernet LAA bit
        assertTrue(ApexProtocolCodec.isBleRandomAddress("D4:AA:BB:CC:DD:EE"))
        assertFalse(ApexProtocolCodec.isBleRandomAddress("00:0C:42:11:22:33")) // MikroTik public OUI
        assertFalse(ApexProtocolCodec.isBleRandomAddress("D4:01:C3:11:22:33")) // MikroTik registered public OUI despite 0xD4 MSB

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
        assertNull(ApexProtocolCodec.parseTlsServerHelloVersion(tiny))
        assertEquals("", ApexProtocolCodec.extractOcspUriFromAiaDer(empty))
    }

    @Test
    fun legacyTlsWireProbeAndAiaOcspOidParserAndDnsTlsaDecoder() {
        // Legacy TLS 1.0 ClientHello record structure
        val ch10 = ApexProtocolCodec.buildLegacyTlsClientHello("example.com", minorVersion = 1)
        assertEquals(0x16, ch10[0].toInt() and 0xFF)
        assertEquals(0x01, ch10[5].toInt() and 0xFF) // ClientHello
        assertEquals(0x03, ch10[9].toInt() and 0xFF)
        assertEquals(0x01, ch10[10].toInt() and 0xFF) // TLS 1.0

        val serverHello10 = byteArrayOf(0x16, 0x03, 0x01, 0x00, 0x30, 0x02, 0x00, 0x00, 0x2C, 0x03, 0x01)
        assertEquals("TLSv1", ApexProtocolCodec.parseTlsServerHelloVersion(serverHello10))
        val alertReject = byteArrayOf(0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46)
        assertNull(ApexProtocolCodec.parseTlsServerHelloVersion(alertReject))

        // AIA DER containing caIssuers (48.2) BEFORE id-ad-ocsp (48.1): must return ONLY OCSP URI!
        val caUrl = "http://r10.i.lencr.org/".toByteArray(StandardCharsets.US_ASCII)
        val ocspUrl = "http://r10.o.lencr.org".toByteArray(StandardCharsets.US_ASCII)
        val aiaDer = ByteArrayOutputStream().apply {
            // caIssuers OID 1.3.6.1.5.5.7.48.2 + [6] URI
            write(byteArrayOf(0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02))
            write(0x86); write(caUrl.size); write(caUrl)
            // id-ad-ocsp OID 1.3.6.1.5.5.7.48.1 + [6] URI
            write(byteArrayOf(0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01))
            write(0x86); write(ocspUrl.size); write(ocspUrl)
        }.toByteArray()
        assertEquals("http://r10.o.lencr.org", ApexProtocolCodec.extractOcspUriFromAiaDer(aiaDer))

        // AIA DER with ONLY caIssuers and NO OCSP must return empty string (not caIssuers!)
        val caOnlyDer = ByteArrayOutputStream().apply {
            write(byteArrayOf(0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02))
            write(0x86); write(caUrl.size); write(caUrl)
        }.toByteArray()
        assertEquals("", ApexProtocolCodec.extractOcspUriFromAiaDer(caOnlyDer))

        // WireProtocolCodec RFC 6698 TLSA (QTYPE 52) DNS RDATA decoder test
        val dnsResp = ByteArrayOutputStream().apply {
            // Header: txId=0x1122, flags=0x8180 (response), QD=0, AN=1, NS=0, AR=0
            write(byteArrayOf(0x11, 0x22, 0x81.toByte(), 0x80.toByte(), 0, 0, 0, 1, 0, 0, 0, 0))
            // Name: _443._tcp.ietf.org
            write(4); write("_443".toByteArray())
            write(4); write("_tcp".toByteArray())
            write(4); write("ietf".toByteArray())
            write(3); write("org".toByteArray())
            write(0)
            // TYPE=52 (TLSA), CLASS=1, TTL=3600, RDLEN=7
            write(byteArrayOf(0x00, 0x34, 0x00, 0x01, 0x00, 0x00, 0x0E, 0x10, 0x00, 0x07))
            // RDATA: usage=3 (DANE-EE), selector=1 (SPKI), matching=1 (SHA-256), 4 bytes hash
            write(byteArrayOf(0x03, 0x01, 0x01, 0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte()))
        }.toByteArray()
        val parsedDns = WireProtocolCodec.parseDnsResponse(dnsResp, expectedTxId = 0x1122)
        assertNotNull(parsedDns)
        assertEquals(1, parsedDns!!.records.size)
        assertEquals("TLSA", parsedDns.records[0].type)
        assertTrue(parsedDns.records[0].value.contains("DANE-EE/SPKI/SHA-256"))
        assertTrue(parsedDns.records[0].value.contains("deadbeef"))
    }
}
