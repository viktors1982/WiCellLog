package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.DnsRecordType
import com.wicelllog.analyzer.data.model.DnsResourceRecord
import com.wicelllog.analyzer.data.model.DomainEmailAuditResult
import com.wicelllog.analyzer.data.model.NtpClockResult
import com.wicelllog.analyzer.data.model.StunEndpointMapping
import com.wicelllog.analyzer.data.model.StunNatType
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.net.IDN
import java.util.Locale
import kotlin.math.abs

/**
 * Pure-Kotlin binary wire-protocol codecs & security parsers powering WiCellLog v3.0:
 * - RFC 1035 / 3596 / 6844 / 4035 Full DNS Wire Encoder & Multi-Record Decoder (10 RR types + EDNS0 DO/AD) (#50–#53)
 * - SPF / DMARC / CAA / MX / DNSSEC Domain & Email Security Evaluator (#53)
 * - RFC 5389 / RFC 5780 STUN Binary Codec & NAT Type Classifier (#54)
 * - RFC 5905 NTPv4 48-Byte Binary Packet Codec & Precision Clock Offset / Delay Math (#57)
 */
object WireProtocolCodec {

    // ======================== DNS (RFC 1035 / 3596 / 4035 / 6844) ========================

    data class ParsedDnsPacket(
        val txId: Int,
        val rcode: Int,
        val isAuthoritative: Boolean,
        val isTruncated: Boolean,
        val isDnssecAuthenticated: Boolean,
        val records: List<DnsResourceRecord>
    )

    fun rcodeName(rcode: Int): String = when (rcode) {
        0 -> "NOERROR"
        1 -> "FORMERR"
        2 -> "SERVFAIL"
        3 -> "NXDOMAIN"
        4 -> "NOTIMP"
        5 -> "REFUSED"
        else -> "RCODE_$rcode"
    }

    /**
     * Converts an IPv4 or IPv6 literal into its canonical reverse DNS PTR name
     * (`.in-addr.arpa` / `.ip6.arpa`), or returns the domain unchanged if already a hostname.
     */
    fun toPtrNameIfIp(input: String): String {
        val clean = input.trim().trimEnd('.')
        val ipv4 = SubnetCidrCalculator.parseIpv4ToLong(clean)
        if (ipv4 != null) {
            val parts = clean.split(".")
            return "${parts[3]}.${parts[2]}.${parts[1]}.${parts[0]}.in-addr.arpa"
        }
        val ipv6Bytes = UltraRfAndCalcEngine.parseIpv6Bytes(clean)
        if (ipv6Bytes != null) {
            val nibbles = buildList {
                for (b in ipv6Bytes) {
                    val v = b.toInt() and 0xFF
                    add((v ushr 4).toString(16))
                    add((v and 0x0F).toString(16))
                }
            }.reversed()
            return nibbles.joinToString(".") + ".ip6.arpa"
        }
        return clean
    }

    /**
     * Encodes an RFC 1035 DNS wire query with optional EDNS0 OPT pseudo-record (type 41)
     * advertising 1232-byte UDP payload and DO (DNSSEC OK) flag, plus AD request bit.
     */
    fun buildDnsQuery(
        domain: String,
        qType: Int,
        txId: Int,
        qClass: Int = 1, // IN = 1, CH (CHAOS) = 3
        enableDnssecEdns0: Boolean = true
    ): ByteArray? {
        val rawTrimmed = domain.trim()
        if (rawTrimmed.isEmpty() || rawTrimmed.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F }) {
            return null
        }
        val encodedLabels: List<ByteArray> = if (rawTrimmed == ".") {
            emptyList()
        } else {
            val trimmed = rawTrimmed.trimEnd('.')
            if (trimmed.isEmpty()) return null
            val ascii = runCatching { IDN.toASCII(trimmed, IDN.ALLOW_UNASSIGNED) }.getOrNull() ?: return null
            val labels = ascii.split(".")
            if (labels.isEmpty() || labels.any { it.isEmpty() }) return null
            val bytes = labels.map { it.toByteArray(Charsets.US_ASCII) }
            if (bytes.any { it.size !in 1..63 }) return null
            val wireLen = bytes.sumOf { 1 + it.size } + 1
            if (wireLen > 255) return null
            bytes
        }

        val baos = ByteArrayOutputStream()
        val dos = DataOutputStream(baos)
        dos.writeShort(txId and 0xFFFF)
        // Flags: RD=1 (0x0100), plus AD=1 (0x0020) when requesting DNSSEC status (RFC 6840)
        val flags = if (enableDnssecEdns0) 0x0120 else 0x0100
        dos.writeShort(flags)
        dos.writeShort(1) // QDCOUNT
        dos.writeShort(0) // ANCOUNT
        dos.writeShort(0) // NSCOUNT
        dos.writeShort(if (enableDnssecEdns0) 1 else 0) // ARCOUNT (OPT RR)

        for (lbl in encodedLabels) {
            dos.writeByte(lbl.size)
            dos.write(lbl)
        }
        dos.writeByte(0)
        dos.writeShort(qType and 0xFFFF)
        dos.writeShort(qClass and 0xFFFF)

        if (enableDnssecEdns0) {
            // RFC 6891 EDNS0 OPT pseudo-RR: root name (0), TYPE=41, CLASS=1232 UDP size, TTL=0x00008000 (DO=1), RDLEN=0
            dos.writeByte(0)
            dos.writeShort(41)
            dos.writeShort(1232)
            dos.writeInt(0x00008000)
            dos.writeShort(0)
        }
        return baos.toByteArray()
    }

    /**
     * Decodes a wire-format RFC 1035 / 3596 / 6844 DNS response packet including compression pointers
     * across A, AAAA, MX, TXT, NS, CNAME, SOA, SRV, CAA, and PTR resource records.
     */
    fun parseDnsResponse(data: ByteArray, length: Int = data.size, expectedTxId: Int? = null): ParsedDnsPacket? {
        if (length < 12 || length > data.size) return null
        val txId = readBe16(data, 0)
        if (expectedTxId != null && txId != (expectedTxId and 0xFFFF)) return null
        val flags = readBe16(data, 2)
        val isResponse = (flags and 0x8000) != 0
        if (!isResponse) return null

        val isAa = (flags and 0x0400) != 0
        val isTc = (flags and 0x0200) != 0
        val isAd = (flags and 0x0020) != 0
        val rcode = flags and 0x000F

        val qdCount = readBe16(data, 4)
        val anCount = readBe16(data, 6)

        var pos = 12
        for (i in 0 until qdCount) {
            val (_, nextPos) = readDnsName(data, length, pos) ?: return null
            if (nextPos + 4 > length) return null
            pos = nextPos + 4
        }

        val records = mutableListOf<DnsResourceRecord>()
        for (i in 0 until anCount) {
            if (pos >= length) break
            val (rrName, afterName) = readDnsName(data, length, pos) ?: break
            if (afterName + 10 > length) break
            val type = readBe16(data, afterName)
            val ttl = readBe32Unsigned(data, afterName + 4)
            val rdLength = readBe16(data, afterName + 8)
            val rdataStart = afterName + 10
            if (rdataStart + rdLength > length) break

            val (typeLabel, formattedValue) = decodeRdata(data, length, type, rdataStart, rdLength)
            records += DnsResourceRecord(
                name = rrName.ifBlank { "." },
                type = typeLabel,
                ttlSeconds = ttl,
                value = formattedValue
            )
            pos = rdataStart + rdLength
        }

        return ParsedDnsPacket(
            txId = txId,
            rcode = rcode,
            isAuthoritative = isAa,
            isTruncated = isTc,
            isDnssecAuthenticated = isAd,
            records = records
        )
    }

    private fun decodeRdata(
        packet: ByteArray,
        packetLen: Int,
        type: Int,
        offset: Int,
        rdLen: Int
    ): Pair<String, String> = when (type) {
        DnsRecordType.A.qType -> {
            val v = if (rdLen == 4) {
                "${packet[offset].toInt() and 0xFF}.${packet[offset + 1].toInt() and 0xFF}.${packet[offset + 2].toInt() and 0xFF}.${packet[offset + 3].toInt() and 0xFF}"
            } else {
                "(${rdLen}B)"
            }
            "A" to v
        }
        DnsRecordType.AAAA.qType -> {
            val v = if (rdLen == 16) {
                UltraRfAndCalcEngine.formatIpv6Canonical(packet, offset)
            } else {
                "(${rdLen}B)"
            }
            "AAAA" to v
        }
        DnsRecordType.NS.qType -> "NS" to (readDnsName(packet, packetLen, offset)?.first ?: "")
        DnsRecordType.CNAME.qType -> "CNAME" to (readDnsName(packet, packetLen, offset)?.first ?: "")
        DnsRecordType.PTR.qType -> "PTR" to (readDnsName(packet, packetLen, offset)?.first ?: "")
        DnsRecordType.MX.qType -> {
            val v = if (rdLen >= 3) {
                val pref = readBe16(packet, offset)
                val exch = readDnsName(packet, packetLen, offset + 2)?.first.orEmpty()
                "$pref $exch"
            } else {
                ""
            }
            "MX" to v
        }
        DnsRecordType.TXT.qType -> {
            val sb = StringBuilder()
            var p = offset
            val end = offset + rdLen
            while (p < end) {
                val segLen = packet[p].toInt() and 0xFF
                p++
                if (p + segLen > end) break
                sb.append(String(packet, p, segLen, Charsets.UTF_8))
                p += segLen
            }
            "TXT" to sb.toString()
        }
        DnsRecordType.SOA.qType -> {
            val mRes = readDnsName(packet, packetLen, offset)
            val rRes = if (mRes != null) readDnsName(packet, packetLen, mRes.second) else null
            val v = if (mRes != null && rRes != null && rRes.second + 20 <= offset + rdLen) {
                val serial = readBe32Unsigned(packet, rRes.second)
                val refresh = readBe32Unsigned(packet, rRes.second + 4)
                val retry = readBe32Unsigned(packet, rRes.second + 8)
                val expire = readBe32Unsigned(packet, rRes.second + 12)
                val minTtl = readBe32Unsigned(packet, rRes.second + 16)
                "${mRes.first} ${rRes.first} (serial=$serial refresh=$refresh retry=$retry expire=$expire min=$minTtl)"
            } else {
                mRes?.first.orEmpty()
            }
            "SOA" to v
        }
        DnsRecordType.SRV.qType -> {
            val v = if (rdLen >= 7) {
                val prio = readBe16(packet, offset)
                val weight = readBe16(packet, offset + 2)
                val port = readBe16(packet, offset + 4)
                val target = readDnsName(packet, packetLen, offset + 6)?.first.orEmpty()
                "$prio $weight $port $target"
            } else {
                ""
            }
            "SRV" to v
        }
        DnsRecordType.CAA.qType -> {
            val v = if (rdLen >= 2) {
                val flags = packet[offset].toInt() and 0xFF
                val tagLen = packet[offset + 1].toInt() and 0xFF
                if (2 + tagLen <= rdLen) {
                    val tag = String(packet, offset + 2, tagLen, Charsets.US_ASCII)
                    val value = String(packet, offset + 2 + tagLen, rdLen - 2 - tagLen, Charsets.UTF_8)
                    "$flags $tag \"$value\""
                } else {
                    ""
                }
            } else {
                ""
            }
            "CAA" to v
        }
        52 -> {
            // RFC 6698 TLSA (DANE): Usage(1) + Selector(1) + MatchingType(1) + CertificateAssociationData(N)
            val v = if (rdLen >= 4) {
                val usage = packet[offset].toInt() and 0xFF
                val selector = packet[offset + 1].toInt() and 0xFF
                val matching = packet[offset + 2].toInt() and 0xFF
                val dataLen = (rdLen - 3).coerceAtMost(16)
                val hex = buildString(dataLen * 2) {
                    for (k in 0 until dataLen) {
                        append("%02x".format(Locale.US, packet[offset + 3 + k].toInt() and 0xFF))
                    }
                }
                val usageLabel = when (usage) {
                    0 -> "PKIX-TA"
                    1 -> "PKIX-EE"
                    2 -> "DANE-TA"
                    3 -> "DANE-EE"
                    else -> "U$usage"
                }
                val selLabel = if (selector == 1) "SPKI" else "Cert"
                val matchLabel = when (matching) {
                    0 -> "Full"
                    1 -> "SHA-256"
                    2 -> "SHA-512"
                    else -> "M$matching"
                }
                "$usage $selector $matching ($usageLabel/$selLabel/$matchLabel) ${hex}${if (rdLen - 3 > 16) "…" else ""}"
            } else {
                ""
            }
            "TLSA" to v
        }
        else -> "TYPE$type" to "${rdLen} bytes"
    }

    /**
     * Reads a DNS domain name starting at [startPos], following RFC 1035 compression pointers (`0xC0xx`)
     * safely with cycle detection, returning `(decodedDomain, nextPositionAfterOriginalName)`.
     */
    internal fun readDnsName(data: ByteArray, length: Int, startPos: Int): Pair<String, Int>? {
        val labels = mutableListOf<String>()
        var pos = startPos
        var endPosAfterFirstJump = -1
        var jumps = 0
        var safety = 0

        while (pos < length && safety < 128) {
            safety++
            val len = data[pos].toInt() and 0xFF
            if (len == 0) {
                val finalNext = if (endPosAfterFirstJump >= 0) endPosAfterFirstJump else pos + 1
                return labels.joinToString(".") to finalNext
            }
            val topBits = len and 0xC0
            if (topBits == 0xC0) {
                if (pos + 1 >= length) return null
                val ptr = ((len and 0x3F) shl 8) or (data[pos + 1].toInt() and 0xFF)
                if (ptr >= length || jumps > 16) return null
                if (endPosAfterFirstJump < 0) endPosAfterFirstJump = pos + 2
                pos = ptr
                jumps++
                continue
            }
            if (topBits != 0) return null
            if (pos + 1 + len > length) return null
            labels += String(data, pos + 1, len, Charsets.US_ASCII)
            pos += 1 + len
        }
        return null
    }

    // ======================== Domain & Email Auth Evaluator (#53) ========================

    fun evaluateDomainEmailAudit(
        domain: String,
        mxRecords: List<String>,
        txtRecords: List<String>,
        dmarcTxtRecords: List<String>,
        caaRecords: List<String>,
        dnssecValidated: Boolean
    ): DomainEmailAuditResult {
        val spfPrefixRegex = Regex("""^v=spf1(?:\s|$)""", RegexOption.IGNORE_CASE)
        val spf = txtRecords.firstOrNull { spfPrefixRegex.containsMatchIn(it.trim()) }?.trim()
        val spfStrictness = when {
            spf == null -> "MISSING"
            Regex("""(?:^|\s)-all(?:\s|$)""", RegexOption.IGNORE_CASE).containsMatchIn(spf) -> "HARD_FAIL"
            Regex("""(?:^|\s)~all(?:\s|$)""", RegexOption.IGNORE_CASE).containsMatchIn(spf) -> "SOFT_FAIL"
            else -> "PERMISSIVE"
        }

        val dmarcPrefixRegex = Regex("""^v=DMARC1(?:\s*;|$)""", RegexOption.IGNORE_CASE)
        val dmarc = dmarcTxtRecords.firstOrNull { dmarcPrefixRegex.containsMatchIn(it.trim()) }?.trim()
        val dmarcPolicy = if (dmarc != null) {
            Regex("""(?:^|;\s*)p\s*=\s*([a-zA-Z]+)""", RegexOption.IGNORE_CASE)
                .find(dmarc)?.groupValues?.get(1)?.lowercase(Locale.US) ?: "none"
        } else {
            "MISSING"
        }

        var score = 0
        // SPF (up to 30 pts)
        score += when (spfStrictness) {
            "HARD_FAIL" -> 30
            "SOFT_FAIL" -> 22
            "PERMISSIVE" -> 10
            else -> 0
        }
        // DMARC (up to 35 pts)
        score += when (dmarcPolicy) {
            "reject" -> 35
            "quarantine" -> 28
            "none" -> 12
            else -> 0
        }
        // CAA (up to 15 pts)
        if (caaRecords.isNotEmpty()) score += 15
        // DNSSEC (up to 12 pts)
        if (dnssecValidated) score += 12
        // MX present/redundant (up to 8 pts)
        score += when {
            mxRecords.size >= 2 -> 8
            mxRecords.size == 1 -> 5
            else -> 0
        }

        val clamped = score.coerceIn(0, 100)
        return DomainEmailAuditResult(
            domain = domain,
            mxRecords = mxRecords,
            spfRecord = spf,
            spfStrictness = spfStrictness,
            dmarcRecord = dmarc,
            dmarcPolicy = dmarcPolicy,
            caaRecords = caaRecords,
            dnssecValidated = dnssecValidated,
            score = clamped,
            grade = RfFrequencyDecoder.gradeFromScore(clamped)
        )
    }

    // ======================== STUN (RFC 5389 / RFC 5780) (#54) ========================

    private const val STUN_MAGIC_COOKIE: Int = 0x2112A442
    private const val STUN_BINDING_REQUEST: Int = 0x0001
    private const val STUN_BINDING_SUCCESS: Int = 0x0101
    private const val STUN_ATTR_MAPPED_ADDRESS: Int = 0x0001
    private const val STUN_ATTR_CHANGE_REQUEST: Int = 0x0003
    private const val STUN_ATTR_XOR_MAPPED_ADDRESS: Int = 0x0020

    /**
     * Builds an RFC 5389 STUN Binding Request with optional RFC 5780 CHANGE-REQUEST flags.
     */
    fun buildStunBindingRequest(
        txId12: ByteArray,
        changeIp: Boolean = false,
        changePort: Boolean = false
    ): ByteArray {
        require(txId12.size == 12) { "STUN transaction ID must be 12 bytes" }
        val includeChangeReq = changeIp || changePort
        val attrLen = if (includeChangeReq) 8 else 0
        val out = ByteArray(20 + attrLen)
        writeBe16(out, 0, STUN_BINDING_REQUEST)
        writeBe16(out, 2, attrLen)
        writeBe32(out, 4, STUN_MAGIC_COOKIE)
        System.arraycopy(txId12, 0, out, 8, 12)
        if (includeChangeReq) {
            writeBe16(out, 20, STUN_ATTR_CHANGE_REQUEST)
            writeBe16(out, 22, 4)
            val flags = (if (changeIp) 0x04 else 0) or (if (changePort) 0x02 else 0)
            writeBe32(out, 24, flags)
        }
        return out
    }

    /**
     * Parses an RFC 5389 STUN Binding Success Response, extracting `(mappedIp, mappedPort)` from
     * `XOR-MAPPED-ADDRESS` (preferred) or `MAPPED-ADDRESS`.
     */
    fun parseStunBindingResponse(
        data: ByteArray,
        length: Int = data.size,
        expectedTxId12: ByteArray? = null
    ): Pair<String, Int>? {
        if (length < 20 || length > data.size) return null
        val msgType = readBe16(data, 0)
        if (msgType != STUN_BINDING_SUCCESS) return null
        val msgLen = readBe16(data, 2)
        if (20 + msgLen > length) return null
        val cookie = readBe32(data, 4)
        if (cookie != STUN_MAGIC_COOKIE) return null
        if (expectedTxId12 != null) {
            if (expectedTxId12.size != 12) return null
            for (i in 0 until 12) {
                if (data[8 + i] != expectedTxId12[i]) return null
            }
        }

        var fallbackMapped: Pair<String, Int>? = null
        var pos = 20
        val end = 20 + msgLen
        while (pos + 4 <= end) {
            val attrType = readBe16(data, pos)
            val attrLen = readBe16(data, pos + 2)
            val valPos = pos + 4
            if (valPos + attrLen > end) break

            if (attrType == STUN_ATTR_XOR_MAPPED_ADDRESS && attrLen >= 8) {
                val family = data[valPos + 1].toInt() and 0xFF
                val xPort = readBe16(data, valPos + 2) xor (STUN_MAGIC_COOKIE ushr 16)
                if (family == 0x01 && attrLen >= 8) {
                    val xIp = readBe32(data, valPos + 4) xor STUN_MAGIC_COOKIE
                    val ipStr = "${(xIp ushr 24) and 0xFF}.${(xIp ushr 16) and 0xFF}.${(xIp ushr 8) and 0xFF}.${xIp and 0xFF}"
                    return ipStr to xPort
                } else if (family == 0x02 && attrLen >= 20) {
                    val ipBytes = ByteArray(16)
                    for (i in 0 until 16) {
                        val maskByte = if (i < 4) data[4 + i] else data[8 + (i - 4)]
                        ipBytes[i] = (data[valPos + 4 + i].toInt() xor maskByte.toInt()).toByte()
                    }
                    return UltraRfAndCalcEngine.formatIpv6Canonical(ipBytes, 0) to xPort
                }
            } else if (attrType == STUN_ATTR_MAPPED_ADDRESS && attrLen >= 8) {
                val family = data[valPos + 1].toInt() and 0xFF
                val port = readBe16(data, valPos + 2)
                if (family == 0x01) {
                    val ip = readBe32(data, valPos + 4)
                    val ipStr = "${(ip ushr 24) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 8) and 0xFF}.${ip and 0xFF}"
                    fallbackMapped = ipStr to port
                } else if (family == 0x02 && attrLen >= 20) {
                    fallbackMapped = UltraRfAndCalcEngine.formatIpv6Canonical(data, valPos + 4) to port
                }
            }

            // STUN attributes are padded to 4-byte boundaries
            val paddedLen = (attrLen + 3) and 3.inv()
            pos = valPos + paddedLen
        }
        return fallbackMapped
    }

    /**
     * Classifies RFC 5780 NAT mapping & gaming NAT type from two independent STUN server replies
     * probed via the exact same local UDP socket. Supports both IPv4 and IPv6 mappings without
     * misclassifying mixed-family or direct IPv6 links as Symmetric NAT.
     */
    fun classifyStunNat(
        localIpv4: String,
        mapping1: StunEndpointMapping?,
        mapping2: StunEndpointMapping?,
        openFilteringReply: Boolean = false,
        localIpv6: String = ""
    ): Pair<StunNatType, String> {
        if (mapping1 == null && mapping2 == null) {
            return StunNatType.UDP_BLOCKED to "NAT Type 3 (UDP Blocked)"
        }
        val m1 = mapping1 ?: mapping2!!
        val normLocalV4 = localIpv4.trim()
        val normLocalV6 = localIpv6.trim().substringBefore("%").let { raw ->
            if (raw.contains(":")) {
                UltraRfAndCalcEngine.parseIpv6Bytes(raw)?.let { UltraRfAndCalcEngine.formatIpv6Canonical(it) } ?: raw
            } else {
                ""
            }
        }
        val m1IsV6 = m1.mappedIp.contains(":")
        if ((!m1IsV6 && normLocalV4.isNotBlank() && m1.mappedIp == normLocalV4) ||
            (m1IsV6 && normLocalV6.isNotBlank() && m1.mappedIp.equals(normLocalV6, ignoreCase = true))
        ) {
            return StunNatType.OPEN_PUBLIC to "NAT Type 1 (Open)"
        }
        if (mapping1 != null && mapping2 != null) {
            val sameFamily = mapping1.mappedIp.contains(":") == mapping2.mappedIp.contains(":")
            if (!sameFamily) {
                return StunNatType.RESTRICTED_CONE to "NAT Type 2 (Cone / Moderate)"
            }
            val sameMapping = mapping1.mappedIp.equals(mapping2.mappedIp, ignoreCase = true) &&
                mapping1.mappedPort == mapping2.mappedPort
            if (!sameMapping) {
                return StunNatType.SYMMETRIC_NAT to "NAT Type 3 (Strict / Symmetric)"
            }
            return if (openFilteringReply) {
                StunNatType.FULL_CONE to "NAT Type 2 (Full Cone / Moderate)"
            } else {
                StunNatType.RESTRICTED_CONE to "NAT Type 2 (Cone / Moderate)"
            }
        }
        return StunNatType.RESTRICTED_CONE to "NAT Type 2 (Cone / Moderate)"
    }

    // ======================== NTPv4 (RFC 5905) (#57) ========================

    private const val NTP_EPOCH_OFFSET_SEC: Long = 2_208_988_800L

    /**
     * Builds a 48-byte RFC 5905 NTPv4 client request packet (LI=0, VN=4, Mode=3 -> 0x23)
     * with the client's transmit timestamp [t1EpochMs] encoded at bytes 40..47.
     */
    fun buildNtpRequest(t1EpochMs: Long): ByteArray {
        val pkt = ByteArray(48)
        pkt[0] = 0x23 // LI=0 (00), VN=4 (100), Mode=3 Client (011)
        writeNtpTimestamp(pkt, 40, t1EpochMs)
        return pkt
    }

    /**
     * Parses a 48-byte RFC 5905 NTPv4 server response and computes exact clock offset `theta`
     * and network round-trip delay `delta` in milliseconds:
     * - `theta = ((T2 - T1) + (T3 - T4)) / 2`
     * - `delta = (T4 - T1) - (T3 - T2)`
     */
    fun parseNtpResponse(
        server: String,
        data: ByteArray,
        length: Int,
        t1EpochMs: Long,
        t4EpochMs: Long
    ): NtpClockResult {
        if (length < 48 || length > data.size) {
            return NtpClockResult(server = server, error = "Truncated NTP response ($length B)")
        }
        val b0 = data[0].toInt() and 0xFF
        val leap = (b0 ushr 6) and 0x03
        val mode = b0 and 0x07
        if (mode != 4 && mode != 5) {
            return NtpClockResult(server = server, error = "Unexpected NTP mode $mode")
        }
        val stratum = data[1].toInt() and 0xFF
        if (stratum == 0) {
            return NtpClockResult(server = server, error = "NTP Kiss-o'-Death (Stratum 0)")
        }
        if (leap == 3 || stratum >= 16) {
            return NtpClockResult(server = server, stratum = stratum, leapIndicator = leap, error = "NTP server unsynchronized (LI=$leap, Stratum=$stratum)")
        }
        // RFC 5905: Transmit timestamp (bytes 40..47) must be non-zero for a valid server reply
        val txSec = readBe32Unsigned(data, 40)
        val txFrac = readBe32Unsigned(data, 44)
        if (txSec == 0L && txFrac == 0L) {
            return NtpClockResult(server = server, stratum = stratum, leapIndicator = leap, error = "NTP response has zero transmit timestamp")
        }

        // Root dispersion (bytes 8..11): 16-bit integer seconds + 16-bit fraction
        val dispSec = readBe16(data, 8)
        val dispFrac = readBe16(data, 10)
        val rootDispMs = (dispSec + dispFrac / 65536.0) * 1000.0

        // Reference ID (bytes 12..15): ASCII for stratum 1, IPv4 address for stratum >= 2
        val refId = if (stratum == 1) {
            String(data, 12, 4, Charsets.US_ASCII).trim { it <= ' ' || it == '\u0000' }
        } else {
            "${data[12].toInt() and 0xFF}.${data[13].toInt() and 0xFF}.${data[14].toInt() and 0xFF}.${data[15].toInt() and 0xFF}"
        }

        val t2Ms = readNtpTimestampMs(data, 32)
        val t3Ms = readNtpTimestampMs(data, 40)

        val offsetMs = ((t2Ms - t1EpochMs) + (t3Ms - t4EpochMs)) / 2.0
        val delayMs = ((t4EpochMs - t1EpochMs) - (t3Ms - t2Ms)).coerceAtLeast(0.0)

        return NtpClockResult(
            server = server,
            stratum = stratum,
            referenceId = refId,
            offsetMs = offsetMs,
            roundTripDelayMs = delayMs,
            rootDispersionMs = rootDispMs,
            leapIndicator = leap,
            isDriftWarning = abs(offsetMs) >= 500.0
        )
    }

    internal fun writeNtpTimestamp(buf: ByteArray, offset: Int, epochMs: Long) {
        val sec = (epochMs / 1000L) + NTP_EPOCH_OFFSET_SEC
        val remMs = epochMs % 1000L
        val frac = (remMs * 0x1_0000_0000L) / 1000L
        writeBe32(buf, offset, sec.toInt())
        writeBe32(buf, offset + 4, frac.toInt())
    }

    internal fun readNtpTimestampMs(buf: ByteArray, offset: Int): Double {
        val sec = readBe32Unsigned(buf, offset)
        val frac = readBe32Unsigned(buf, offset + 4)
        val unixSec = sec - NTP_EPOCH_OFFSET_SEC
        val fracMs = (frac.toDouble() / 4_294_967_296.0) * 1000.0
        return unixSec * 1000.0 + fracMs
    }

    // ======================== Big-Endian Helpers ========================

    private fun readBe16(b: ByteArray, o: Int): Int =
        ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)

    private fun readBe32(b: ByteArray, o: Int): Int =
        ((b[o].toInt() and 0xFF) shl 24) or
            ((b[o + 1].toInt() and 0xFF) shl 16) or
            ((b[o + 2].toInt() and 0xFF) shl 8) or
            (b[o + 3].toInt() and 0xFF)

    private fun readBe32Unsigned(b: ByteArray, o: Int): Long =
        readBe32(b, o).toLong() and 0xFFFF_FFFFL

    private fun writeBe16(b: ByteArray, o: Int, v: Int) {
        b[o] = ((v ushr 8) and 0xFF).toByte()
        b[o + 1] = (v and 0xFF).toByte()
    }

    private fun writeBe32(b: ByteArray, o: Int, v: Int) {
        b[o] = ((v ushr 24) and 0xFF).toByte()
        b[o + 1] = ((v ushr 16) and 0xFF).toByte()
        b[o + 2] = ((v ushr 8) and 0xFF).toByte()
        b[o + 3] = (v and 0xFF).toByte()
    }
}
