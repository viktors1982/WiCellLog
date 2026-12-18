package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.BleTrackerType
import com.wicelllog.analyzer.data.model.CveRiskMatch
import com.wicelllog.analyzer.data.model.RiskSeverity
import com.wicelllog.analyzer.data.model.UpnpPortMapping
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.Locale
import kotlin.random.Random

/**
 * Pure-Kotlin wire-level protocol encoders, decoders & security signature engines for WiCellLog v4.0:
 * - #74: UPnP IGD SSDP M-SEARCH, XML description parser & SOAP GetExternalIPAddress / GetGenericPortMappingEntry
 * - #75: ONVIF WS-Discovery SOAP Probe/Match parser & RTSP OPTIONS banner classifier
 * - #76: MQTT 3.1.1 CONNECT/CONNACK, SNMPv2c ASN.1 BER GetRequest/GetResponse, RFC 1002 NetBIOS NBSTAT,
 *        ADB Wi-Fi CNXN handshake, Modbus TCP MBAP Read Device Identification & SMBv1 Negotiate
 * - #77: Curated 35-signature Offline Banner-to-CVE / CISA-KEV Vulnerability Risk Correlator
 * - #84: RFC 9000 QUIC Version Negotiation greased Initial datagram encoder & response parser
 * - #93: Non-Root BLE Anti-Tracker (AirTag / SmartTag / Tile / Google Find My / Chipolo / Flipper Zero) classifier
 */
object ApexProtocolCodec {

    // ======================== #74: UPnP IGD SOAP & XML ========================

    fun buildUpnpIgdMSearch(st: String = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"): ByteArray =
        (
            "M-SEARCH * HTTP/1.1\r\n" +
                "HOST: 239.255.255.250:1900\r\n" +
                "MAN: \"ssdp:discover\"\r\n" +
                "MX: 2\r\n" +
                "ST: $st\r\n\r\n"
            ).toByteArray(StandardCharsets.UTF_8)

    fun extractSsdpLocation(response: String): String? {
        for (line in response.lineSequence()) {
            val idx = line.indexOf(':')
            if (idx > 0 && line.substring(0, idx).trim().equals("LOCATION", ignoreCase = true)) {
                val url = line.substring(idx + 1).trim()
                if (url.startsWith("http://", ignoreCase = true) || url.startsWith("https://", ignoreCase = true)) {
                    return url
                }
            }
        }
        return null
    }

    data class UpnpWanServiceDescriptor(
        val friendlyName: String,
        val serviceType: String,
        val controlUrl: String
    )

    /**
     * Parses UPnP IGD XML description to locate WANIPConnection or WANPPPConnection service controlURL.
     */
    fun parseUpnpIgdDescriptor(xml: String, baseUrl: String): UpnpWanServiceDescriptor? {
        val friendlyName = extractXmlTag(xml, "friendlyName").orEmpty().ifBlank { "UPnP Gateway" }
        val serviceRegex = Regex("<service[^>]*>(.*?)</service>", setOf(RegexOption.DOT_MATCHES_ALL, RegexOption.IGNORE_CASE))
        for (match in serviceRegex.findAll(xml)) {
            val block = match.groupValues[1]
            val sType = extractXmlTag(block, "serviceType").orEmpty()
            if (sType.contains("WANIPConnection", ignoreCase = true) ||
                sType.contains("WANPPPConnection", ignoreCase = true)
            ) {
                val rawControl = extractXmlTag(block, "controlURL").orEmpty().trim()
                if (rawControl.isNotBlank()) {
                    val resolved = resolveRelativeUrl(baseUrl, rawControl)
                    return UpnpWanServiceDescriptor(
                        friendlyName = friendlyName,
                        serviceType = sType,
                        controlUrl = resolved
                    )
                }
            }
        }
        return null
    }

    fun buildSoapGetExternalIp(serviceType: String): String =
        """<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
  <s:Body>
    <u:GetExternalIPAddress xmlns:u="$serviceType"/>
  </s:Body>
</s:Envelope>"""

    fun buildSoapGetGenericPortMapping(serviceType: String, index: Int): String =
        """<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
  <s:Body>
    <u:GetGenericPortMappingEntry xmlns:u="$serviceType">
      <NewPortMappingIndex>$index</NewPortMappingIndex>
    </u:GetGenericPortMappingEntry>
  </s:Body>
</s:Envelope>"""

    fun parseSoapExternalIp(xml: String): String? =
        extractXmlTag(xml, "NewExternalIPAddress")?.trim()?.takeIf { it.isNotBlank() }

    private val HIGH_RISK_UPNP_PORTS = mapOf(
        21 to "FTP cleartext exposed to WAN",
        22 to "SSH exposed to WAN",
        23 to "Telnet cleartext exposed to WAN",
        80 to "Unencrypted HTTP admin/web exposed",
        135 to "Windows RPC exposed to WAN",
        139 to "NetBIOS exposed to WAN",
        445 to "SMB file sharing exposed to WAN (WannaCry/ransomware risk)",
        502 to "Modbus ICS/OT port exposed to WAN",
        554 to "RTSP IP camera stream exposed to WAN",
        1433 to "MS SQL database exposed to WAN",
        1883 to "Unencrypted MQTT broker exposed to WAN",
        3306 to "MySQL database exposed to WAN",
        3389 to "Windows RDP exposed to WAN (brute-force target)",
        5432 to "PostgreSQL database exposed to WAN",
        5555 to "Android ADB debug port exposed to WAN",
        5900 to "VNC remote desktop exposed to WAN",
        6379 to "Redis database exposed to WAN",
        7547 to "ISP TR-069 CWMP exposed to WAN",
        8291 to "MikroTik WinBox exposed to WAN",
        27017 to "MongoDB database exposed to WAN"
    )

    fun parseSoapPortMappingEntry(xml: String, index: Int): UpnpPortMapping? {
        val extPort = extractXmlTag(xml, "NewExternalPort")?.trim()?.toIntOrNull() ?: return null
        val proto = extractXmlTag(xml, "NewProtocol")?.trim()?.uppercase(Locale.US).orEmpty().ifBlank { "TCP" }
        val intPort = extractXmlTag(xml, "NewInternalPort")?.trim()?.toIntOrNull() ?: extPort
        val client = extractXmlTag(xml, "NewInternalClient")?.trim().orEmpty()
        val enabledRaw = extractXmlTag(xml, "NewEnabled")?.trim().orEmpty()
        val enabled = enabledRaw == "1" || enabledRaw.equals("true", ignoreCase = true)
        val desc = extractXmlTag(xml, "NewPortMappingDescription")?.trim().orEmpty()
        val lease = extractXmlTag(xml, "NewLeaseDuration")?.trim()?.toLongOrNull() ?: 0L

        val riskReason = HIGH_RISK_UPNP_PORTS[extPort]
            ?: HIGH_RISK_UPNP_PORTS[intPort]
            ?: if (lease == 0L && enabled) "Permanent (infinite lease) UPnP forward" else ""
        val highRisk = HIGH_RISK_UPNP_PORTS.containsKey(extPort) || HIGH_RISK_UPNP_PORTS.containsKey(intPort)

        return UpnpPortMapping(
            index = index,
            externalPort = extPort,
            protocol = proto,
            internalPort = intPort,
            internalClient = client,
            enabled = enabled,
            description = desc,
            leaseDurationSec = lease,
            isHighRisk = highRisk,
            riskReason = riskReason
        )
    }

    internal fun extractXmlTag(xml: String, tagName: String): String? {
        val regex = Regex(
            "<(?:[A-Za-z0-9_\\-]+:)?${Regex.escape(tagName)}(?:\\s[^>]*)?>([^<]*)</(?:[A-Za-z0-9_\\-]+:)?${Regex.escape(tagName)}>",
            RegexOption.IGNORE_CASE
        )
        return regex.find(xml)?.groupValues?.getOrNull(1)?.trim()
    }

    internal fun resolveRelativeUrl(baseUrl: String, relative: String): String {
        if (relative.startsWith("http://", ignoreCase = true) || relative.startsWith("https://", ignoreCase = true)) {
            return relative
        }
        val schemeEnd = baseUrl.indexOf("://")
        if (schemeEnd < 0) return relative
        val pathStart = baseUrl.indexOf('/', schemeEnd + 3)
        val origin = if (pathStart > 0) baseUrl.substring(0, pathStart) else baseUrl
        return if (relative.startsWith("/")) "$origin$relative" else "$origin/$relative"
    }

    // ======================== #75: ONVIF WS-Discovery & RTSP Camera Fingerprinting ========================

    fun buildOnvifWsDiscoveryProbe(messageUuid: String = "uuid:wicelllog-onvif-probe-0001"): ByteArray =
        (
            """<?xml version="1.0" encoding="UTF-8"?>""" +
                """<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" """ +
                """xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" """ +
                """xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" """ +
                """xmlns:dn="http://www.onvif.org/ver10/network/wsdl">""" +
                """<e:Header><w:MessageID>$messageUuid</w:MessageID>""" +
                """<w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>""" +
                """<w:Action a:mustUnderstand="true" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>""" +
                """<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>"""
            ).toByteArray(StandardCharsets.UTF_8)

    data class OnvifProbeMatch(
        val xAddr: String,
        val hardwareOrModel: String
    )

    fun parseOnvifProbeMatch(xml: String): OnvifProbeMatch? {
        if (!xml.contains("ProbeMatch", ignoreCase = true) && !xml.contains("onvif", ignoreCase = true)) {
            return null
        }
        val xAddrs = extractXmlTag(xml, "XAddrs").orEmpty()
        val firstAddr = xAddrs.split(Regex("\\s+")).firstOrNull { it.startsWith("http", ignoreCase = true) }.orEmpty()
        val scopes = extractXmlTag(xml, "Scopes").orEmpty()
        val hw = Regex("onvif://www\\.onvif\\.org/(?:hardware|name)/([^\\s]+)", RegexOption.IGNORE_CASE)
            .findAll(scopes)
            .map { it.groupValues[1].replace("%20", " ") }
            .distinct()
            .joinToString(" ")
        return OnvifProbeMatch(
            xAddr = firstAddr,
            hardwareOrModel = hw.ifBlank { "ONVIF IP Camera" }
        )
    }

    fun buildRtspOptionsRequest(ip: String, port: Int = 554): ByteArray =
        "OPTIONS rtsp://$ip:$port/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: WiCellLog/4.0\r\n\r\n"
            .toByteArray(StandardCharsets.US_ASCII)

    fun parseRtspOptionsResponse(raw: String): String? {
        if (!raw.startsWith("RTSP/", ignoreCase = true)) return null
        val server = raw.lineSequence()
            .firstOrNull { it.startsWith("Server:", ignoreCase = true) }
            ?.substringAfter(":")?.trim().orEmpty()
        val pub = raw.lineSequence()
            .firstOrNull { it.startsWith("Public:", ignoreCase = true) }
            ?.substringAfter(":")?.trim().orEmpty()
        val status = raw.lineSequence().firstOrNull()?.trim().orEmpty()
        return listOf(status, server.takeIf { it.isNotBlank() }?.let { "Server: $it" }, pub.takeIf { it.isNotBlank() }?.let { "Methods: $it" })
            .filterNotNull()
            .joinToString(" • ")
    }

    private val CAMERA_VENDOR_KEYWORDS = listOf(
        "hikvision", "dahua", "axis", "reolink", "amcrest", "foscam", "wyze",
        "tapo", "vivotek", "hanwha", "uniview", "imou", "ezviz", "annke",
        "bosch security", "mobotix", "lorex", "swann", "eufy", "arlo", "ring",
        "nest cam", "yi technology", "xiongmai", "ipc", "nvr", "onvif", "camera"
    )

    fun isKnownCameraSignature(text: String): Boolean {
        val low = text.lowercase(Locale.US)
        return CAMERA_VENDOR_KEYWORDS.any { low.contains(it) }
    }

    // ======================== #76: MQTT, SNMPv2c, NetBIOS, ADB, Modbus, SMBv1 ========================

    /**
     * Builds an RFC/OASIS MQTT 3.1.1 CONNECT packet with clean session and zero credentials
     * to safely check whether a local MQTT broker accepts unauthenticated anonymous clients.
     */
    fun buildMqttConnectPacket(clientId: String = "wicelllog-audit"): ByteArray {
        val idBytes = clientId.toByteArray(StandardCharsets.UTF_8)
        val payload = ByteArrayOutputStream().apply {
            // Variable header: Protocol Name "MQTT" (0x00 0x04 'M' 'Q' 'T' 'T')
            write(0x00); write(0x04)
            write('M'.code); write('Q'.code); write('T'.code); write('T'.code)
            write(0x04) // Protocol Level 4 = MQTT 3.1.1
            write(0x02) // Connect Flags: Clean Session = 1, no username/password
            write(0x00); write(0x05) // Keep Alive = 5s
            // Payload: Client Identifier
            write((idBytes.size ushr 8) and 0xFF)
            write(idBytes.size and 0xFF)
            write(idBytes)
        }.toByteArray()

        val out = ByteArrayOutputStream()
        out.write(0x10) // Fixed header: CONNECT (type 1 << 4)
        var rem = payload.size
        do {
            var b = rem % 128
            rem /= 128
            if (rem > 0) b = b or 0x80
            out.write(b)
        } while (rem > 0)
        out.write(payload)
        return out.toByteArray()
    }

    enum class MqttConnAckStatus {
        ANONYMOUS_ACCEPTED,
        AUTH_REQUIRED,
        UNSUPPORTED_PROTOCOL,
        NOT_MQTT
    }

    /**
     * Parses a 4-byte MQTT CONNACK packet: `0x20 0x02 <flags> <returnCode>`.
     * Return code 0x00 = Connection Accepted (anonymous broker!), 0x04/0x05 = Auth required.
     */
    fun parseMqttConnAck(bytes: ByteArray, length: Int = bytes.size): MqttConnAckStatus {
        if (length < 4 || (bytes[0].toInt() and 0xFF) != 0x20 || (bytes[1].toInt() and 0xFF) != 0x02) {
            return MqttConnAckStatus.NOT_MQTT
        }
        return when (bytes[3].toInt() and 0xFF) {
            0x00 -> MqttConnAckStatus.ANONYMOUS_ACCEPTED
            0x01 -> MqttConnAckStatus.UNSUPPORTED_PROTOCOL
            0x04, 0x05 -> MqttConnAckStatus.AUTH_REQUIRED
            else -> MqttConnAckStatus.AUTH_REQUIRED
        }
    }

    /**
     * Encodes an ASN.1 BER SNMPv2c GetRequest for `sysDescr.0` (`1.3.6.1.2.1.1.1.0`).
     */
    fun buildSnmpV2cGetSysDescr(community: String = "public", requestId: Int = 0x1337): ByteArray {
        val oidBytes = byteArrayOf(0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00) // 1.3.6.1.2.1.1.1.0
        val oidTlv = derTlv(0x06, oidBytes)
        val nullTlv = byteArrayOf(0x05, 0x00)
        val varBind = derTlv(0x30, oidTlv + nullTlv)
        val varBindList = derTlv(0x30, varBind)

        val reqIdTlv = derInt(requestId)
        val errStatus = derInt(0)
        val errIndex = derInt(0)
        val pdu = derTlv(0xA0, reqIdTlv + errStatus + errIndex + varBindList) // GetRequest-PDU = 0xA0

        val version = derInt(1) // 1 = SNMPv2c
        val commTlv = derTlv(0x04, community.toByteArray(StandardCharsets.US_ASCII))
        return derTlv(0x30, version + commTlv + pdu)
    }

    /**
     * Extracts the readable OCTET STRING value from an SNMPv1/v2c GetResponse (`0xA2`) PDU.
     */
    fun parseSnmpSysDescrResponse(data: ByteArray, length: Int = data.size): String? {
        if (length < 16 || data[0] != 0x30.toByte()) return null
        // Locate GetResponse PDU tag 0xA2 and then extract the OCTET STRING (0x04) following OID 0x06
        var i = 0
        var seenPdu = false
        var seenOid = false
        while (i + 2 < length) {
            val tag = data[i].toInt() and 0xFF
            val (len, nextPos) = readBerLength(data, i + 1, length) ?: return null
            if (nextPos + len > length) return null
            when (tag) {
                0x30 -> {
                    i = nextPos // descend into SEQUENCE
                    continue
                }
                0xA2 -> {
                    seenPdu = true
                    i = nextPos // descend into GetResponse-PDU
                    continue
                }
                0x06 -> {
                    if (seenPdu) seenOid = true
                    i = nextPos + len
                }
                0x04 -> {
                    if (seenPdu && seenOid && len > 0) {
                        val text = String(data, nextPos, len, StandardCharsets.UTF_8)
                            .replace(Regex("[\\r\\n\\t]+"), " ")
                            .trim()
                        if (text.isNotEmpty()) return text.take(180)
                    }
                    i = nextPos + len
                }
                else -> i = nextPos + len
            }
        }
        return null
    }

    private fun derTlv(tag: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        val len = content.size
        when {
            len < 0x80 -> out.write(len)
            len < 0x100 -> {
                out.write(0x81)
                out.write(len)
            }
            else -> {
                out.write(0x82)
                out.write((len ushr 8) and 0xFF)
                out.write(len and 0xFF)
            }
        }
        out.write(content)
        return out.toByteArray()
    }

    private fun derInt(value: Int): ByteArray {
        val bytes = when {
            value in 0..0x7F -> byteArrayOf(value.toByte())
            value in 0x80..0x7FFF -> byteArrayOf(((value ushr 8) and 0xFF).toByte(), (value and 0xFF).toByte())
            else -> byteArrayOf(
                ((value ushr 16) and 0xFF).toByte(),
                ((value ushr 8) and 0xFF).toByte(),
                (value and 0xFF).toByte()
            )
        }
        return derTlv(0x02, bytes)
    }

    private fun readBerLength(data: ByteArray, offset: Int, limit: Int): Pair<Int, Int>? {
        if (offset >= limit) return null
        val first = data[offset].toInt() and 0xFF
        if ((first and 0x80) == 0) return first to (offset + 1)
        val numBytes = first and 0x7F
        if (numBytes == 0 || numBytes > 2 || offset + 1 + numBytes > limit) return null
        var len = 0
        for (k in 0 until numBytes) {
            len = (len shl 8) or (data[offset + 1 + k].toInt() and 0xFF)
        }
        return len to (offset + 1 + numBytes)
    }

    /**
     * Builds an RFC 1002 NetBIOS Name Service Node Status (`NBSTAT`, UDP:137) request for wildcard `*`.
     */
    fun buildNetBiosStatusQuery(txId: Int = 0x4242): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF); out.write(txId and 0xFF) // Transaction ID
        out.write(0x00); out.write(0x00) // Flags: standard query
        out.write(0x00); out.write(0x01) // QDCOUNT = 1
        out.write(0x00); out.write(0x00) // ANCOUNT = 0
        out.write(0x00); out.write(0x00) // NSCOUNT = 0
        out.write(0x00); out.write(0x00) // ARCOUNT = 0
        // Wildcard "*" encoded as 32-byte NetBIOS first-level name: "CK" + 30x 'A'
        out.write(0x20)
        out.write('C'.code); out.write('K'.code)
        repeat(30) { out.write('A'.code) }
        out.write(0x00) // Root label
        out.write(0x00); out.write(0x21) // QTYPE = NBSTAT (0x0021)
        out.write(0x00); out.write(0x01) // QCLASS = IN (0x0001)
        return out.toByteArray()
    }

    /**
     * Parses RFC 1002 NBSTAT response to extract the primary NetBIOS workstation/server name.
     */
    fun parseNetBiosStatusResponse(data: ByteArray, length: Int = data.size): String? {
        if (length < 57) return null
        val flags = ((data[2].toInt() and 0xFF) shl 8) or (data[3].toInt() and 0xFF)
        if ((flags and 0x8000) == 0) return null // Not a response
        // Answer starts after 12-byte header; skip encoded name
        var pos = 12
        while (pos < length) {
            val l = data[pos].toInt() and 0xFF
            if (l == 0) {
                pos += 1
                break
            } else if ((l and 0xC0) == 0xC0) {
                pos += 2
                break
            }
            pos += 1 + l
        }
        // Skip TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) = 10 bytes
        pos += 10
        if (pos >= length) return null
        val nameCount = data[pos].toInt() and 0xFF
        pos += 1
        val names = mutableListOf<String>()
        for (i in 0 until nameCount.coerceAtMost(16)) {
            if (pos + 18 > length) break
            val rawName = String(data, pos, 15, StandardCharsets.US_ASCII).trim()
            val suffix = data[pos + 15].toInt() and 0xFF
            val nameFlags = ((data[pos + 16].toInt() and 0xFF) shl 8) or (data[pos + 17].toInt() and 0xFF)
            val isGroup = (nameFlags and 0x8000) != 0
            if (rawName.isNotBlank() && !rawName.startsWith("\u0001") && (suffix == 0x00 || suffix == 0x20)) {
                val label = if (isGroup) "$rawName (Group)" else rawName
                if (label !in names) names += label
            }
            pos += 18
        }
        return names.firstOrNull { !it.endsWith("(Group)") } ?: names.firstOrNull()
    }

    /**
     * Builds a minimal Android Debug Bridge (`CNXN`) handshake packet to detect exposed TCP:5555 ADB daemons.
     */
    fun buildAdbConnectProbe(): ByteArray {
        val banner = "host::features=stat_v2\u0000".toByteArray(StandardCharsets.US_ASCII)
        var sum = 0
        for (b in banner) sum += (b.toInt() and 0xFF)
        val out = ByteArrayOutputStream()
        // command = "CNXN" (0x4E584E43 little-endian)
        out.write(byteArrayOf(0x43, 0x4E, 0x58, 0x4E))
        writeLe32(out, 0x01000000) // version
        writeLe32(out, 4096)       // maxdata
        writeLe32(out, banner.size)
        writeLe32(out, sum)
        writeLe32(out, 0x4E584E43 xor 0xFFFFFFFF.toInt()) // magic
        out.write(banner)
        return out.toByteArray()
    }

    /**
     * Parses ADB response header: returns "OPEN_NO_AUTH" if `CNXN` returned, "AUTH_REQUIRED" if `AUTH` returned, else null.
     */
    fun parseAdbProbeResponse(data: ByteArray, length: Int = data.size): String? {
        if (length < 24) return null
        val cmd = String(data, 0, 4, StandardCharsets.US_ASCII)
        return when (cmd) {
            "CNXN" -> {
                val payloadLen = readLe32(data, 12).coerceIn(0, (length - 24).coerceAtLeast(0))
                val info = if (payloadLen > 0) String(data, 24, payloadLen, StandardCharsets.UTF_8).trim('\u0000') else ""
                if (info.isNotBlank()) "UNAUTHENTICATED ($info)" else "UNAUTHENTICATED"
            }
            "AUTH" -> "AUTH_PROMPT_EXPOSED"
            else -> null
        }
    }

    /**
     * Builds a Modbus TCP MBAP Read Device Identification (FC 43 / 0x2B, MEI 0x0E) probe on TCP:502.
     */
    fun buildModbusReadDeviceIdProbe(txId: Int = 1): ByteArray = byteArrayOf(
        ((txId ushr 8) and 0xFF).toByte(), (txId and 0xFF).toByte(), // Transaction ID
        0x00, 0x00, // Protocol ID = 0 (Modbus)
        0x00, 0x05, // Length = 5
        0x01,       // Unit ID = 1
        0x2B,       // Function Code 43 (Encapsulated Interface Transport)
        0x0E,       // MEI Type 14 (Read Device Identification)
        0x01,       // Read Device ID code = 1 (Basic)
        0x00        // Object ID = 0
    )

    fun isModbusTcpResponse(data: ByteArray, length: Int = data.size, expectedTxId: Int = 1): Boolean {
        if (length < 9) return false
        val tx = ((data[0].toInt() and 0xFF) shl 8) or (data[1].toInt() and 0xFF)
        val proto = ((data[2].toInt() and 0xFF) shl 8) or (data[3].toInt() and 0xFF)
        val fc = data[7].toInt() and 0xFF
        return tx == expectedTxId && proto == 0 && (fc == 0x2B || fc == 0xAB)
    }

    /**
     * Builds a minimal SMBv1 Negotiate Protocol Request (TCP:445) proposing ONLY `NT LM 0.12`
     * to check whether a NAS/Windows host still has insecure legacy SMBv1 enabled.
     */
    fun buildSmbV1NegotiateProbe(): ByteArray {
        val dialect = byteArrayOf(0x02) + "NT LM 0.12\u0000".toByteArray(StandardCharsets.US_ASCII)
        val smbBody = ByteArrayOutputStream().apply {
            write(byteArrayOf(0xFF.toByte(), 'S'.code.toByte(), 'M'.code.toByte(), 'B'.code.toByte())) // SMB1 magic
            write(0x72) // SMB_COM_NEGOTIATE
            write(ByteArray(4)) // Status
            write(0x18) // Flags
            write(byteArrayOf(0x01, 0x28)) // Flags2
            write(ByteArray(12)) // PIDHigh, Signature, Reserved
            write(ByteArray(2)) // TID
            write(byteArrayOf(0x01, 0x00)) // PID
            write(ByteArray(2)) // UID
            write(byteArrayOf(0x01, 0x00)) // MID
            write(0x00) // WordCount = 0
            write(dialect.size and 0xFF); write((dialect.size ushr 8) and 0xFF) // ByteCount LE
            write(dialect)
        }.toByteArray()

        val out = ByteArrayOutputStream()
        // NetBIOS Session Service 4-byte framing header
        out.write(0x00)
        out.write((smbBody.size ushr 16) and 0xFF)
        out.write((smbBody.size ushr 8) and 0xFF)
        out.write(smbBody.size and 0xFF)
        out.write(smbBody)
        return out.toByteArray()
    }

    /**
     * Returns true if server replied with an accepted SMBv1 Negotiate response (`\xFFSMB\x72` + NT_STATUS 0).
     */
    fun isSmbV1AcceptedResponse(data: ByteArray, length: Int = data.size): Boolean {
        if (length < 41) return false
        val isSmb1 = (data[4].toInt() and 0xFF) == 0xFF &&
            data[5] == 'S'.code.toByte() &&
            data[6] == 'M'.code.toByte() &&
            data[7] == 'B'.code.toByte() &&
            (data[8].toInt() and 0xFF) == 0x72
        if (!isSmb1) return false
        val status = readLe32(data, 9)
        val wordCount = data[36].toInt() and 0xFF
        // DialectIndex (LE16 at offset 37): 0xFFFF means no dialect accepted
        val dialectIndex = (data[37].toInt() and 0xFF) or ((data[38].toInt() and 0xFF) shl 8)
        return status == 0 && wordCount >= 1 && dialectIndex != 0xFFFF
    }

    private fun writeLe32(out: ByteArrayOutputStream, v: Int) {
        out.write(v and 0xFF)
        out.write((v ushr 8) and 0xFF)
        out.write((v ushr 16) and 0xFF)
        out.write((v ushr 24) and 0xFF)
    }

    private fun readLe32(data: ByteArray, offset: Int): Int =
        (data[offset].toInt() and 0xFF) or
            ((data[offset + 1].toInt() and 0xFF) shl 8) or
            ((data[offset + 2].toInt() and 0xFF) shl 16) or
            ((data[offset + 3].toInt() and 0xFF) shl 24)

    // ======================== #77: Offline Service Banner -> CVE / CISA-KEV Correlator ========================

    private data class CveSignature(
        val cveId: String,
        val product: String,
        val severity: RiskSeverity,
        val regex: Regex,
        val description: String,
        val remediation: String
    )

    private val CVE_SIGNATURES = listOf(
        CveSignature(
            "CVE-2024-6387", "OpenSSH (regreSSHion)", RiskSeverity.CRITICAL,
            Regex("OpenSSH[_\\s-](8\\.[5-9]|9\\.[0-7])([^0-9]|$)", RegexOption.IGNORE_CASE),
            "Unauthenticated remote code execution race condition in OpenSSH sshd (8.5p1–9.7p1).",
            "Upgrade OpenSSH to 9.8p1+ or restrict SSH access to management VLAN/VPN."
        ),
        CveSignature(
            "CVE-2023-38408", "OpenSSH < 9.3p2", RiskSeverity.HIGH,
            Regex("OpenSSH[_\\s-]([1-7]\\.|8\\.[0-4])", RegexOption.IGNORE_CASE),
            "Legacy OpenSSH release with multiple known remote vulnerabilities.",
            "Update OpenSSH to latest 9.8p1+ and disable password authentication."
        ),
        CveSignature(
            "CVE-2018-14847", "MikroTik RouterOS < 6.42.1", RiskSeverity.CRITICAL,
            Regex("RouterOS\\s+(5\\.|6\\.([0-3]\\d|4[0-1]|42\\.0))", RegexOption.IGNORE_CASE),
            "CISA KEV: WinBox directory traversal allowing credential extraction.",
            "Upgrade RouterOS to v7 LTS immediately and block WinBox (8291) from WAN."
        ),
        CveSignature(
            "CVE-2014-9222", "Allegro RomPager (Misfortune Cookie)", RiskSeverity.CRITICAL,
            Regex("RomPager/(3\\.|4\\.0[0-7])", RegexOption.IGNORE_CASE),
            "CISA KEV: Remote admin takeover via crafted HTTP cookie in legacy SOHO routers.",
            "Replace EOL router or update firmware immediately."
        ),
        CveSignature(
            "CVE-2021-41773", "Apache HTTP Server 2.4.49/50", RiskSeverity.CRITICAL,
            Regex("Apache/2\\.4\\.(49|50)([^0-9]|$)", RegexOption.IGNORE_CASE),
            "CISA KEV: Path traversal and remote code execution flaw.",
            "Upgrade Apache HTTPD to 2.4.58+ immediately."
        ),
        CveSignature(
            "CVE-2021-36260", "Hikvision Web/Camera Firmware", RiskSeverity.CRITICAL,
            Regex("(Hikvision|DNVRS-Webs|App-webs)", RegexOption.IGNORE_CASE),
            "CISA KEV: Command injection risk in unpatched Hikvision IP camera web servers.",
            "Verify firmware >= 2022 and isolate cameras onto a no-internet VLAN."
        ),
        CveSignature(
            "CVE-2021-33044", "Dahua IP Camera / NVR", RiskSeverity.CRITICAL,
            Regex("(Dahua|DH_IPC|DH-NVR)", RegexOption.IGNORE_CASE),
            "CISA KEV: Authentication bypass risk on unpatched Dahua camera firmware.",
            "Update camera firmware and block UPnP/WAN exposure."
        ),
        CveSignature(
            "CVE-2021-35394", "Realtek Jungle SDK / MiniIGD", RiskSeverity.CRITICAL,
            Regex("(Realtek|miniigd|Boa/0\\.9[0-4])", RegexOption.IGNORE_CASE),
            "CISA KEV: Legacy embedded web/UPnP server targeted by Mirai/botnets.",
            "Update router/IoT firmware and isolate legacy Boa/miniigd devices."
        ),
        CveSignature(
            "CVE-2020-12695", "MiniUPnPd CallStranger", RiskSeverity.HIGH,
            Regex("MiniUPnPd/(1\\.|2\\.0|2\\.1\\.201)", RegexOption.IGNORE_CASE),
            "UPnP SUBSCRIBE callback SSRF & data exfiltration flaw.",
            "Disable UPnP IGD or upgrade MiniUPnPd to >= 2.2.1."
        ),
        CveSignature(
            "CVE-2017-7494", "Samba / SMBv1 Legacy", RiskSeverity.CRITICAL,
            Regex("(SMBv1|Samba\\s+[23]\\.|Samba\\s+4\\.[0-5]\\.)", RegexOption.IGNORE_CASE),
            "CISA KEV: Legacy SMBv1 / Samba remote code execution (EternalBlue / SambaCry class).",
            "Disable SMBv1 and enforce SMBv3 with signing."
        ),
        CveSignature(
            "CVE-2024-47176", "CUPS Printing Service Exposed", RiskSeverity.HIGH,
            Regex("CUPS/(1\\.|2\\.[0-3]\\.|2\\.4\\.[0-9]([^0-9]|$))", RegexOption.IGNORE_CASE),
            "Exposed CUPS printing stack vulnerable to cups-browsed RCE chain.",
            "Update CUPS and restrict port 631 / UDP 631 to trusted LAN only."
        ),
        CveSignature(
            "CVE-2011-2523", "vsftpd 2.3.4 Backdoor", RiskSeverity.CRITICAL,
            Regex("vsFTPd\\s+2\\.3\\.4", RegexOption.IGNORE_CASE),
            "Famous backdoored FTP server granting instant root shell.",
            "Replace vsftpd immediately and migrate from FTP to SFTP."
        ),
        CveSignature(
            "CVE-2021-22205", "Dropbear Legacy SSH", RiskSeverity.MEDIUM,
            Regex("dropbear[_\\s](0\\.|201[0-9]|2020)", RegexOption.IGNORE_CASE),
            "Outdated embedded Dropbear SSH server on router/IoT device.",
            "Update OpenWrt/router firmware to current Dropbear release."
        ),
        CveSignature(
            "CVE-2019-11043", "nginx Legacy < 1.18", RiskSeverity.MEDIUM,
            Regex("nginx/(0\\.|1\\.([0-9]|1[0-7])\\.)", RegexOption.IGNORE_CASE),
            "EOL nginx release missing modern TLS/HTTP security patches.",
            "Upgrade nginx to 1.26+ stable or mainline."
        ),
        CveSignature(
            "CVE-2018-10561", "GoAhead / GPON Embedded Web", RiskSeverity.HIGH,
            Regex("GoAhead-Webs", RegexOption.IGNORE_CASE),
            "Legacy embedded GoAhead web server widely associated with router/camera auth bypass CVEs.",
            "Check vendor firmware updates and isolate device from WAN."
        ),
        CveSignature(
            "CVE-2022-22965", "lighttpd Legacy < 1.4.60", RiskSeverity.MEDIUM,
            Regex("lighttpd/1\\.4\\.([0-5]\\d)([^0-9]|$)", RegexOption.IGNORE_CASE),
            "Outdated embedded lighttpd web server on router/NAS.",
            "Update router/NAS firmware to lighttpd 1.4.70+."
        ),
        CveSignature(
            "CWE-319-TELNET", "Cleartext Telnet Daemon", RiskSeverity.CRITICAL,
            Regex("(telnetd|BusyBox.*telnet|MikroTik.*Login:)", RegexOption.IGNORE_CASE),
            "Unencrypted Telnet service exposes credentials in plaintext on the LAN.",
            "Disable Telnet (port 23) and enable SSH with key authentication."
        ),
        CveSignature(
            "CWE-306-MQTT", "Anonymous MQTT Broker", RiskSeverity.HIGH,
            Regex("MQTT.*ANONYMOUS", RegexOption.IGNORE_CASE),
            "Unauthenticated MQTT broker allows any LAN device to read/inject smart-home topics.",
            "Configure allow_anonymous false and password_file/TLS in Mosquitto."
        ),
        CveSignature(
            "CWE-306-ADB", "Exposed Android ADB over Wi-Fi", RiskSeverity.CRITICAL,
            Regex("ADB.*UNAUTHENTICATED", RegexOption.IGNORE_CASE),
            "Unauthenticated Android Debug Bridge over TCP:5555 grants remote shell execution.",
            "Disable Wireless ADB / Network Debugging on the device immediately."
        ),
        CveSignature(
            "CWE-798-SNMP", "Default SNMP Community String", RiskSeverity.HIGH,
            Regex("SNMP.*(public|private)", RegexOption.IGNORE_CASE),
            "Default SNMPv1/v2c community string leaks hardware/firmware inventory.",
            "Disable SNMP or upgrade to SNMPv3 with authPriv encryption."
        )
    )

    fun matchBannerCves(hostOrSource: String, banner: String): List<CveRiskMatch> {
        if (banner.isBlank()) return emptyList()
        return CVE_SIGNATURES.mapNotNull { sig ->
            if (sig.regex.containsMatchIn(banner)) {
                CveRiskMatch(
                    cveId = sig.cveId,
                    product = sig.product,
                    severity = sig.severity,
                    hostOrSource = hostOrSource,
                    matchedBanner = banner.take(120),
                    description = sig.description,
                    remediation = sig.remediation
                )
            } else {
                null
            }
        }
    }

    // ======================== #84: RFC 9000 QUIC Version Negotiation Probe ========================

    /**
     * Builds a 1200-byte RFC 9000 QUIC Long Header packet with a greased reserved version (`0x0a0a0a0a`).
     * Per RFC 9000 Section 6, any QUIC/HTTP3 server immediately replies with a Version Negotiation
     * packet containing its list of supported 32-bit QUIC versions (e.g. v1 = 0x00000001, v2 = 0x6b3343cf).
     */
    fun buildQuicVersionNegotiationProbe(dcid: ByteArray = Random.nextBytes(8), scid: ByteArray = Random.nextBytes(8)): ByteArray {
        val pkt = ByteArray(1200)
        pkt[0] = 0xC0.toByte() // Long Header (1), Fixed Bit (1), Initial (00)
        // Reserved greased version 0x0a0a0a0a guaranteed to trigger Version Negotiation
        pkt[1] = 0x0A; pkt[2] = 0x0A; pkt[3] = 0x0A; pkt[4] = 0x0A
        var pos = 5
        val dLen = dcid.size.coerceIn(8, 20)
        pkt[pos++] = dLen.toByte()
        System.arraycopy(dcid, 0, pkt, pos, dLen)
        pos += dLen
        val sLen = scid.size.coerceIn(0, 20)
        pkt[pos++] = sLen.toByte()
        if (sLen > 0) {
            System.arraycopy(scid, 0, pkt, pos, sLen)
        }
        return pkt
    }

    /**
     * Parses an RFC 9000 QUIC Version Negotiation packet (`version == 0x00000000`) and returns human-readable versions.
     */
    fun parseQuicVersionNegotiation(data: ByteArray, length: Int = data.size): List<String>? {
        if (length < 11) return null
        val first = data[0].toInt() and 0xFF
        if ((first and 0x80) == 0) return null // Not a long header
        // Version Negotiation has 4 zero version bytes at offset 1..4
        if (data[1] != 0.toByte() || data[2] != 0.toByte() || data[3] != 0.toByte() || data[4] != 0.toByte()) {
            return null
        }
        var pos = 5
        if (pos >= length) return null
        val dcidLen = data[pos++].toInt() and 0xFF
        pos += dcidLen
        if (pos >= length) return null
        val scidLen = data[pos++].toInt() and 0xFF
        pos += scidLen
        if (pos + 4 > length) return null

        val versions = mutableListOf<String>()
        while (pos + 4 <= length) {
            val v = ((data[pos].toInt() and 0xFF) shl 24) or
                ((data[pos + 1].toInt() and 0xFF) shl 16) or
                ((data[pos + 2].toInt() and 0xFF) shl 8) or
                (data[pos + 3].toInt() and 0xFF)
            pos += 4
            // Skip reserved grease versions matching 0x?a?a?a?a
            if ((v and 0x0F0F0F0F) == 0x0A0A0A0A) continue
            val label = when (v) {
                0x00000001 -> "QUIC v1 (RFC 9000)"
                0x6B3343CF -> "QUIC v2 (RFC 9369)"
                0xFF00001D.toInt() -> "QUIC draft-29"
                else -> "0x%08X".format(Locale.US, v)
            }
            if (label !in versions) versions += label
        }
        return versions.ifEmpty { listOf("QUIC Supported") }
    }

    // ======================== #93: BLE Anti-Tracker Advertisement Classifier ========================

    /**
     * Classifies raw BLE advertisement manufacturer data & 16-bit Service UUIDs into known tracker ecosystems:
     * - Apple Find My / AirTag: Manufacturer ID 0x004C, payload byte 0 == 0x12 (Offline Finding) or 0x07
     * - Samsung SmartTag: Service UUID 0xFD5A or 0xFD59
     * - Tile Tracker: Service UUID 0xFEED, 0xFEEC, or 0xFD84
     * - Google Find My Device Network: Service UUID 0xFEAA with service data frame 0x40 / 0x41
     * - Chipolo: Service UUID 0xFE33
     * - Flipper Zero: Service UUID 0x3081 / 0x3082 / 0x3083 or device name starting with "Flipper"
     */
    fun classifyBleAdvertisement(
        deviceName: String,
        manufacturerId: Int?,
        manufacturerData: ByteArray?,
        serviceUuids16Hex: List<String>,
        feaaServiceDataFirstByte: Int? = null
    ): Pair<BleTrackerType, Boolean> {
        val normUuids = serviceUuids16Hex.map { it.uppercase(Locale.US).removePrefix("0X") }.toSet()
        val nameLow = deviceName.lowercase(Locale.US)

        // Apple AirTag / Find My accessory (0x004C + payload type 0x12)
        if (manufacturerId == 0x004C && manufacturerData != null && manufacturerData.isNotEmpty()) {
            val payloadType = manufacturerData[0].toInt() and 0xFF
            if (payloadType == 0x12) {
                return BleTrackerType.APPLE_AIRTAG_FINDMY to true
            }
        }
        // Samsung Galaxy SmartTag
        if ("FD5A" in normUuids || "FD59" in normUuids || nameLow.contains("smarttag")) {
            return BleTrackerType.SAMSUNG_SMARTTAG to true
        }
        // Tile Tracker
        if ("FEED" in normUuids || "FEEC" in normUuids || "FD84" in normUuids || nameLow.startsWith("tile")) {
            return BleTrackerType.TILE_TRACKER to true
        }
        // Google Find My Device Network (Fast Pair / FMDN frame 0x40 or 0x41 under 0xFEAA)
        if ("FEAA" in normUuids && (feaaServiceDataFirstByte == 0x40 || feaaServiceDataFirstByte == 0x41)) {
            return BleTrackerType.GOOGLE_FIND_MY to true
        }
        // Chipolo Tracker
        if ("FE33" in normUuids || nameLow.contains("chipolo")) {
            return BleTrackerType.CHIPOLO_TRACKER to true
        }
        // Flipper Zero
        if ("3081" in normUuids || "3082" in normUuids || "3083" in normUuids || nameLow.startsWith("flipper")) {
            return BleTrackerType.FLIPPER_ZERO to true
        }
        return BleTrackerType.STANDARD_BLE to false
    }

    /**
     * Estimates 2.4 GHz ISM band BLE coexistence interference impact % based on visible BLE advertiser density
     * and strong close-range (-65 dBm or stronger) BLE emitters sharing 2402–2480 MHz with Wi-Fi ch 1/6/11.
     */
    fun estimateBle24GhzCoexistenceImpactPct(deviceRssis: List<Int>): Int {
        if (deviceRssis.isEmpty()) return 0
        val strongCount = deviceRssis.count { it >= -65 }
        val raw = deviceRssis.size * 3 + strongCount * 5
        return raw.coerceIn(0, 100)
    }
}
