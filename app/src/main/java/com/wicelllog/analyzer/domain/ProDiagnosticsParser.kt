package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.BufferbloatGrade
import com.wicelllog.analyzer.data.model.BufferbloatResult
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import com.wicelllog.analyzer.data.model.DnsBenchmarkResult
import com.wicelllog.analyzer.data.model.NatConnectivityReport
import com.wicelllog.analyzer.data.model.PingStats
import com.wicelllog.analyzer.data.model.RdapLookupResult
import com.wicelllog.analyzer.data.model.RouterAuditFinding
import com.wicelllog.analyzer.data.model.RouterFindingCode
import com.wicelllog.analyzer.data.model.RouterSecurityAudit
import com.wicelllog.analyzer.data.model.SignalGrade
import com.wicelllog.analyzer.data.model.TracerouteHop
import com.wicelllog.analyzer.data.model.WifiConnectionInfo
import java.util.Locale

/**
 * Pure-Kotlin parsing, scoring, and formatting logic for WiCellLog v2.0 Pro diagnostics:
 * - Waveform-aligned Bufferbloat A+–F grading
 * - Non-root Android/Linux ping TTL Traceroute output parser
 * - RFC 6598 CGNAT (`100.64.0.0/10`) & RFC 1918 Private IPv4 classifiers
 * - Router Security & UPnP Exposure Auditor
 * - TLS / HTTP Security Score calculator
 * - RDAP (modern WHOIS) JSON response parser
 * - Full Markdown Support / Reddit Diagnostic Report generator
 */
object ProDiagnosticsParser {

    /**
     * Waveform Bufferbloat grading scale based on worst loaded latency increase (delta ms):
     * - A+: < 5 ms
     * - A:  < 30 ms
     * - B:  < 60 ms
     * - C:  < 200 ms
     * - D:  < 400 ms
     * - F:  >= 400 ms
     */
    fun gradeBufferbloat(dlDeltaMs: Double, ulDeltaMs: Double): BufferbloatGrade {
        val worst = maxOf(dlDeltaMs.coerceAtLeast(0.0), ulDeltaMs.coerceAtLeast(0.0))
        return when {
            worst < 5.0 -> BufferbloatGrade.A_PLUS
            worst < 30.0 -> BufferbloatGrade.A
            worst < 60.0 -> BufferbloatGrade.B
            worst < 200.0 -> BufferbloatGrade.C
            worst < 400.0 -> BufferbloatGrade.D
            else -> BufferbloatGrade.F
        }
    }

    fun median(values: List<Double>): Double? {
        if (values.isEmpty()) return null
        val sorted = values.sorted()
        val mid = sorted.size / 2
        return if (sorted.size % 2 == 1) sorted[mid] else (sorted[mid - 1] + sorted[mid]) / 2.0
    }

    fun percentile95(values: List<Double>): Double? {
        if (values.isEmpty()) return null
        val sorted = values.sorted()
        val idx = ((sorted.size - 1) * 0.95).toInt().coerceIn(0, sorted.lastIndex)
        return sorted[idx]
    }

    /**
     * Checks RFC 6598 Shared Address Space (Carrier-Grade NAT: `100.64.0.0/10` -> `100.64.0.0`..`100.127.255.255`).
     */
    fun isCgnatIpv4(ip: String?): Boolean {
        val num = SubnetCidrCalculator.parseIpv4ToLong(ip.orEmpty()) ?: return false
        val start = SubnetCidrCalculator.parseIpv4ToLong("100.64.0.0") ?: return false
        val end = SubnetCidrCalculator.parseIpv4ToLong("100.127.255.255") ?: return false
        return num in start..end
    }

    /**
     * Checks RFC 1918 Private IPv4 ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).
     */
    fun isPrivateIpv4(ip: String?): Boolean {
        val parts = ip?.trim()?.split(".") ?: return false
        if (parts.size != 4) return false
        val a = parts[0].toIntOrNull() ?: return false
        val b = parts[1].toIntOrNull() ?: return false
        val c = parts[2].toIntOrNull() ?: return false
        val d = parts[3].toIntOrNull() ?: return false
        if (a !in 0..255 || b !in 0..255 || c !in 0..255 || d !in 0..255) return false
        return a == 10 || (a == 172 && b in 16..31) || (a == 192 && b == 168)
    }

    /**
     * Strips a single ping output separator colon (e.g. `1.1.1.1:`, `2606:...::1111:`, `2001:db8:::`)
     * while preserving valid trailing IPv6 `::` (e.g. `2001:db8::` stays `2001:db8::`).
     */
    internal fun stripPingSeparatorColon(token: String): String = when {
        token.endsWith(":::") -> token.dropLast(1)
        token.endsWith(":") && !token.endsWith("::") -> token.dropLast(1)
        else -> token
    }

    /**
     * Parses stdout from `/system/bin/ping -c 1 -t <ttl> -W 2 <targetIp>` across Android toybox & iputils formats:
     * - `From 192.168.1.1 icmp_seq=1 Time to live exceeded`
     * - `From gw.isp.net (100.64.12.1): icmp_seq=1 Time to live exceeded`
     * - `From 2001:db8::: icmp_seq=1 Time exceeded: Hop limit`
     * - `64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.4 ms`
     */
    fun parsePingTracerouteHop(
        ttl: Int,
        targetIp: String,
        stdout: String,
        fallbackElapsedMs: Double
    ): TracerouteHop {
        // 1. Reached target: paren form (`bytes from host (ip): ... time=X ms`) or bare form (`bytes from ip: ... time=X ms`)
        val replyParen = Regex(
            """bytes from\s+[^\s(]+\s+\(([0-9a-fA-F:.]+)\).*?time=([0-9.]+)\s*ms""",
            RegexOption.IGNORE_CASE
        ).find(stdout)
        val replyBare = if (replyParen == null) {
            Regex(
                """bytes from\s+([0-9a-fA-F:.]+)\s+.*?time=([0-9.]+)\s*ms""",
                RegexOption.IGNORE_CASE
            ).find(stdout)
        } else {
            null
        }
        val replyMatch = replyParen ?: replyBare
        if (replyMatch != null) {
            val ip = if (replyParen != null) {
                replyMatch.groupValues[1]
            } else {
                stripPingSeparatorColon(replyMatch.groupValues[1])
            }
            val rtt = replyMatch.groupValues[2].toDoubleOrNull() ?: fallbackElapsedMs
            return TracerouteHop(
                ttl = ttl,
                ip = ip,
                rttMs = rtt,
                reachedTarget = true,
                isPrivate = isPrivateIpv4(ip),
                isCgnat = isCgnatIpv4(ip)
            )
        }

        // 2. Intermediate hop (`From <host> (<ip>) ... Time to live exceeded` or `From <ip> ...`)
        val ttlExceededParen = Regex(
            """From\s+([^\s(:]+)\s+\(([0-9a-fA-F:.]+)\)""",
            RegexOption.IGNORE_CASE
        ).find(stdout)
        if (ttlExceededParen != null) {
            val host = ttlExceededParen.groupValues[1]
            val ip = ttlExceededParen.groupValues[2]
            return TracerouteHop(
                ttl = ttl,
                ip = ip,
                hostname = host.takeIf { it != ip },
                rttMs = fallbackElapsedMs,
                reachedTarget = ip.equals(targetIp, ignoreCase = true),
                isPrivate = isPrivateIpv4(ip),
                isCgnat = isCgnatIpv4(ip)
            )
        }

        val ttlExceededPlain = Regex(
            """From\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:?|[0-9a-fA-F:]*:[0-9a-fA-F:]*)(?=\s|$)""",
            RegexOption.IGNORE_CASE
        ).find(stdout)
        if (ttlExceededPlain != null) {
            val ip = stripPingSeparatorColon(ttlExceededPlain.groupValues[1])
            if (ip.isNotBlank() && (ip.contains('.') || ip.contains(':'))) {
                return TracerouteHop(
                    ttl = ttl,
                    ip = ip,
                    rttMs = fallbackElapsedMs,
                    reachedTarget = ip.equals(targetIp, ignoreCase = true),
                    isPrivate = isPrivateIpv4(ip),
                    isCgnat = isCgnatIpv4(ip)
                )
            }
        }

        return TracerouteHop(ttl = ttl, ip = null, rttMs = null, reachedTarget = false)
    }

    /**
     * Evaluates router vulnerability findings from open gateway ports + Wi-Fi security profile.
     */
    fun evaluateRouterSecurity(
        gatewayIp: String,
        openPorts: List<Int>,
        wifiSecurityLabel: String,
        hasWps: Boolean
    ): RouterSecurityAudit {
        val findings = mutableListOf<RouterAuditFinding>()
        var score = 100
        val portSet = openPorts.toSet()

        if (23 in portSet) {
            findings += RouterAuditFinding(RouterFindingCode.TELNET_OPEN, "HIGH", 23)
            score -= 30
        }
        if (21 in portSet) {
            findings += RouterAuditFinding(RouterFindingCode.FTP_OPEN, "MEDIUM", 21)
            score -= 15
        }
        if (445 in portSet) {
            findings += RouterAuditFinding(RouterFindingCode.SMB_OPEN, "MEDIUM", 445)
            score -= 12
        }
        if (7547 in portSet) {
            findings += RouterAuditFinding(RouterFindingCode.TR069_OPEN, "HIGH", 7547)
            score -= 22
        }
        if (161 in portSet) {
            findings += RouterAuditFinding(RouterFindingCode.SNMP_OPEN, "MEDIUM", 161)
            score -= 12
        }
        if (1900 in portSet || 5000 in portSet || 49152 in portSet) {
            val upnpPort = listOf(1900, 49152, 5000).first { it in portSet }
            findings += RouterAuditFinding(RouterFindingCode.UPNP_EXPOSED, "LOW", upnpPort)
            score -= 8
        }
        if (80 in portSet && 443 !in portSet) {
            findings += RouterAuditFinding(RouterFindingCode.HTTP_ADMIN_OPEN, "LOW", 80)
            score -= 8
        }
        if (8291 in portSet) {
            findings += RouterAuditFinding(RouterFindingCode.WINBOX_OPEN, "LOW", 8291)
            score -= 5
        }

        val secUpper = wifiSecurityLabel.uppercase(Locale.US)
        if (secUpper.contains("OPEN") || secUpper.contains("WEP") || secUpper == "WPA (LEGACY)") {
            findings += RouterAuditFinding(RouterFindingCode.WEAK_WIFI_SECURITY, "HIGH", null)
            score -= 35
        }
        if (hasWps) {
            findings += RouterAuditFinding(RouterFindingCode.WPS_ENABLED, "MEDIUM", null)
            score -= 15
        }

        val finalScore = score.coerceIn(0, 100)
        return RouterSecurityAudit(
            gatewayIp = gatewayIp,
            score = finalScore,
            grade = RfFrequencyDecoder.gradeFromScore(finalScore),
            openRiskyPorts = openPorts.sorted(),
            wifiSecurity = wifiSecurityLabel,
            hasWps = hasWps,
            findings = findings
        )
    }

    /**
     * Scores TLS protocol + certificate expiry + HTTP security headers (0..100).
     */
    fun evaluateTlsScore(
        protocol: String,
        daysUntilExpiry: Long,
        hasHsts: Boolean,
        hasCsp: Boolean,
        hasXFrameOptions: Boolean
    ): Pair<Int, SignalGrade> {
        var score = 100
        val proto = protocol.uppercase(Locale.US)
        when {
            proto.contains("1.3") -> Unit
            proto.contains("1.2") -> score -= 8
            else -> score -= 40
        }
        when {
            daysUntilExpiry < 0 -> score -= 50
            daysUntilExpiry < 14 -> score -= 20
            daysUntilExpiry < 30 -> score -= 10
        }
        if (!hasHsts) score -= 12
        if (!hasCsp) score -= 8
        if (!hasXFrameOptions) score -= 5
        val clamped = score.coerceIn(0, 100)
        return clamped to RfFrequencyDecoder.gradeFromScore(clamped)
    }

    @Suppress("UNCHECKED_CAST")
    internal fun parseJsonObject(json: String): Map<String, Any?>? =
        runCatching { MiniJsonParser(json).parseValue() as? Map<String, Any?> }.getOrNull()

    /**
     * Parses keyless RDAP JSON responses (`https://rdap.org/domain/...` or `/ip/...`) across
     * Verisign, ARIN, RIPE, APNIC, LACNIC, and ccTLD registries using a pure-Kotlin JSON AST parser
     * (handles arbitrary key order, nested entities, IPv4 & IPv6 `cidr0_cidrs`, and JSON string escapes).
     */
    @Suppress("UNCHECKED_CAST")
    fun parseRdapJson(query: String, queryType: String, json: String): RdapLookupResult {
        val root = parseJsonObject(json)
            ?: return RdapLookupResult(query = query, queryType = queryType, error = "Invalid RDAP JSON")

        val handle = (root["handle"] as? String).orEmpty().trim()
        val topName = (root["name"] as? String).orEmpty().trim()
        val ldhName = (root["ldhName"] as? String).orEmpty().trim()
        val name = topName.ifBlank { ldhName }
        val country = (root["country"] as? String).orEmpty().trim()

        // RFC 9083 cidr0_cidrs extension supports both IPv4 ("v4prefix") and IPv6 ("v6prefix")
        val cidrList = (root["cidr0_cidrs"] as? List<*>)?.mapNotNull { entry ->
            val obj = entry as? Map<String, Any?> ?: return@mapNotNull null
            val prefix = (obj["v4prefix"] as? String) ?: (obj["v6prefix"] as? String) ?: return@mapNotNull null
            val len = (obj["length"] as? Number)?.toInt() ?: return@mapNotNull null
            "$prefix/$len"
        }.orEmpty()
        val startAddr = (root["startAddress"] as? String).orEmpty().trim()
        val endAddr = (root["endAddress"] as? String).orEmpty().trim()
        val cidr = when {
            cidrList.isNotEmpty() -> cidrList.first()
            startAddr.isNotBlank() && endAddr.isNotBlank() -> "$startAddr – $endAddr"
            else -> ""
        }

        val statuses = (root["status"] as? List<*>)
            ?.mapNotNull { (it as? String)?.trim()?.takeIf { s -> s.isNotEmpty() } }
            ?.distinct()
            ?.take(4)
            .orEmpty()

        // Top-level events only (so nested POC/abuse entity timestamps never overwrite domain/IP dates)
        var created = ""
        var expires = ""
        val events = root["events"] as? List<*>
        if (events != null) {
            for (ev in events) {
                val obj = ev as? Map<String, Any?> ?: continue
                val action = (obj["eventAction"] as? String)?.trim()?.lowercase(Locale.US).orEmpty()
                val date = (obj["eventDate"] as? String)?.trim()?.take(10).orEmpty()
                if (date.isBlank()) continue
                if (action == "registration" && created.isBlank()) created = date
                if (action == "expiration" && expires.isBlank()) expires = date
            }
        }

        // Top-level nameservers (independent of JSON key order or nested ipAddresses/links)
        val nameservers = (root["nameservers"] as? List<*>)
            ?.mapNotNull { ns ->
                val obj = ns as? Map<String, Any?> ?: return@mapNotNull null
                (obj["ldhName"] as? String)?.trim()?.lowercase(Locale.US)?.takeIf { it.isNotEmpty() }
            }
            ?.distinct()
            ?.take(6)
            .orEmpty()

        // Role-prioritized entity vCard extraction (registrar / registrant / administrative before abuse)
        val entityCandidates = mutableListOf<Pair<Int, String>>()
        fun collectEntityOrgs(list: List<*>?, depth: Int) {
            if (list == null || depth > 4) return
            for (item in list) {
                val ent = item as? Map<String, Any?> ?: continue
                val roles = (ent["roles"] as? List<*>)
                    ?.mapNotNull { (it as? String)?.lowercase(Locale.US) }
                    ?.toSet()
                    .orEmpty()
                val priority = when {
                    "registrar" in roles -> 0
                    "registrant" in roles -> 1
                    "administrative" in roles -> 2
                    "technical" in roles || "noc" in roles -> 3
                    "abuse" in roles -> 6
                    else -> 4
                } + depth * 2
                val fn = extractVcardFn(ent["vcardArray"])
                if (!fn.isNullOrBlank()) {
                    entityCandidates += priority to fn
                }
                collectEntityOrgs(ent["entities"] as? List<*>, depth + 1)
            }
        }
        collectEntityOrgs(root["entities"] as? List<*>, depth = 0)
        val registrarOrOrg = entityCandidates.minByOrNull { it.first }?.second.orEmpty()

        return RdapLookupResult(
            query = query,
            queryType = queryType,
            handle = handle,
            nameOrOrg = name.ifBlank { registrarOrOrg },
            country = country,
            registrarOrNetwork = registrarOrOrg,
            cidrBlock = cidr,
            statusList = statuses,
            createdDate = created,
            expiresDate = expires,
            nameservers = nameservers
        )
    }

    private fun extractVcardFn(vcardArray: Any?): String? {
        val outer = vcardArray as? List<*> ?: return null
        if (outer.size < 2) return null
        val props = outer[1] as? List<*> ?: return null
        for (prop in props) {
            val arr = prop as? List<*> ?: continue
            if (arr.size < 4) continue
            val propName = (arr[0] as? String)?.lowercase(Locale.US) ?: continue
            if (propName == "fn" || propName == "org") {
                val raw = arr[3]
                val text = when (raw) {
                    is String -> raw.trim()
                    is List<*> -> raw.firstOrNull()?.toString()?.trim().orEmpty()
                    else -> ""
                }
                if (text.isNotBlank()) return text
            }
        }
        return null
    }

    /**
     * Compact, zero-dependency RFC 8259 JSON parser for pure JVM & Android execution.
     */
    private class MiniJsonParser(private val src: String) {
        private var pos = 0

        fun parseValue(depth: Int = 0): Any? {
            if (depth > 32) throw IllegalArgumentException("JSON nesting too deep")
            skipWs()
            if (pos >= src.length) return null
            return when (val ch = src[pos]) {
                '{' -> parseObject(depth + 1)
                '[' -> parseArray(depth + 1)
                '"' -> parseString()
                't' -> expectLiteral("true", true)
                'f' -> expectLiteral("false", false)
                'n' -> expectLiteral("null", null)
                '-', in '0'..'9' -> parseNumber()
                else -> throw IllegalArgumentException("Unexpected char '$ch' at $pos")
            }
        }

        private fun parseObject(depth: Int): Map<String, Any?> {
            pos++ // '{'
            val map = LinkedHashMap<String, Any?>()
            skipWs()
            if (pos < src.length && src[pos] == '}') {
                pos++
                return map
            }
            while (pos < src.length) {
                skipWs()
                if (pos >= src.length || src[pos] != '"') throw IllegalArgumentException("Expected key at $pos")
                val key = parseString()
                skipWs()
                if (pos >= src.length || src[pos] != ':') throw IllegalArgumentException("Expected ':' at $pos")
                pos++
                map[key] = parseValue(depth)
                skipWs()
                if (pos < src.length && src[pos] == ',') {
                    pos++
                } else if (pos < src.length && src[pos] == '}') {
                    pos++
                    return map
                } else {
                    throw IllegalArgumentException("Expected ',' or '}' at $pos")
                }
            }
            return map
        }

        private fun parseArray(depth: Int): List<Any?> {
            pos++ // '['
            val list = ArrayList<Any?>()
            skipWs()
            if (pos < src.length && src[pos] == ']') {
                pos++
                return list
            }
            while (pos < src.length) {
                list += parseValue(depth)
                skipWs()
                if (pos < src.length && src[pos] == ',') {
                    pos++
                } else if (pos < src.length && src[pos] == ']') {
                    pos++
                    return list
                } else {
                    throw IllegalArgumentException("Expected ',' or ']' at $pos")
                }
            }
            return list
        }

        private fun parseString(): String {
            pos++ // opening '"'
            val sb = StringBuilder()
            while (pos < src.length) {
                val ch = src[pos++]
                when (ch) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (pos >= src.length) break
                        when (val esc = src[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 <= src.length) {
                                    val code = src.substring(pos, pos + 4).toIntOrNull(16)
                                    if (code != null) sb.append(code.toChar())
                                    pos += 4
                                }
                            }
                            else -> sb.append(esc)
                        }
                    }
                    else -> sb.append(ch)
                }
            }
            return sb.toString()
        }

        private fun parseNumber(): Number {
            val start = pos
            if (pos < src.length && src[pos] == '-') pos++
            while (pos < src.length && src[pos] in '0'..'9') pos++
            var isFloat = false
            if (pos < src.length && src[pos] == '.') {
                isFloat = true
                pos++
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }
            if (pos < src.length && (src[pos] == 'e' || src[pos] == 'E')) {
                isFloat = true
                pos++
                if (pos < src.length && (src[pos] == '+' || src[pos] == '-')) pos++
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }
            val raw = src.substring(start, pos)
            return if (isFloat) raw.toDouble() else raw.toLongOrNull() ?: raw.toDouble()
        }

        private fun expectLiteral(lit: String, value: Any?): Any? {
            if (src.startsWith(lit, pos)) {
                pos += lit.length
                return value
            }
            throw IllegalArgumentException("Expected $lit at $pos")
        }

        private fun skipWs() {
            while (pos < src.length && src[pos] <= ' ') pos++
        }
    }

    /**
     * Generates a clean, privacy-respecting Markdown Network Diagnostic Report
     * ready to paste into Reddit r/HomeNetworking, homelab forums, or ISP tickets.
     */
    fun buildDiagnosticReportMarkdown(
        wifi: WifiConnectionInfo,
        cell: CellTowerSnapshot?,
        pingStats: PingStats?,
        bufferbloat: BufferbloatResult?,
        dnsResults: List<DnsBenchmarkResult>,
        natReport: NatConnectivityReport?,
        routerAudit: RouterSecurityAudit?
    ): String = buildString {
        appendLine("# WiCellLog Network Diagnostic Report")
        appendLine()
        appendLine("## Wi-Fi Link")
        if (wifi.isConnected) {
            appendLine("- **SSID**: ${wifi.ssid} (${wifi.standard.label})")
            appendLine("- **Signal**: ${wifi.rssiDbm} dBm (Grade ${wifi.grade.label}, ${wifi.qualityScore}/100)")
            appendLine("- **Band / Channel**: ${wifi.band.label} • Ch ${wifi.channel} (${wifi.channelWidthMhz} MHz)")
            appendLine("- **Link Speed**: Tx ${wifi.txLinkSpeedMbps} Mbps / Rx ${wifi.rxLinkSpeedMbps} Mbps")
            appendLine("- **IP / Gateway**: ${wifi.ipAddress}/${wifi.cidrPrefix} • GW ${wifi.gatewayIp}")
            appendLine("- **Vendor / Security**: ${wifi.vendor} • ${wifi.securityLabel.ifBlank { "—" }}")
        } else {
            appendLine("- Disconnected")
        }
        appendLine()
        appendLine("## Cellular Radio")
        if (cell != null) {
            appendLine("- **Carrier / Gen**: ${cell.operatorName} • ${cell.generation.shortLabel} • ${cell.bandInfo.frequencyLabel}")
            appendLine("- **Signal**: RSRP ${cell.primarySignalDbm} dBm | RSRQ ${cell.rsrqDb ?: "—"} dB | SINR ${cell.sinrDb ?: "—"} dB (Grade ${cell.grade.label})")
            appendLine("- **Cell Identity**: MCC-MNC ${cell.mcc}-${cell.mnc} • TAC ${cell.tacOrLac} • CI ${cell.ci} • PCI ${cell.pciOrPsc}")
            cell.estimatedTaDistanceMeters?.let {
                appendLine("- **Timing Advance**: ~${it.toInt()} m")
            }
        } else {
            appendLine("- No cellular lock")
        }
        if (bufferbloat != null && bufferbloat.idleMedianMs != null) {
            appendLine()
            appendLine("## Speed & Bufferbloat")
            appendLine("- **Bufferbloat Grade**: ${bufferbloat.grade.label}")
            appendLine("- **Download / Upload**: ${"%.1f".format(Locale.US, bufferbloat.downloadMbps)} / ${"%.1f".format(Locale.US, bufferbloat.uploadMbps)} Mbps")
            appendLine("- **Idle Latency**: ${"%.1f".format(Locale.US, bufferbloat.idleMedianMs)} ms (DL +${"%.1f".format(Locale.US, bufferbloat.downloadBloatDeltaMs ?: 0.0)} ms, UL +${"%.1f".format(Locale.US, bufferbloat.uploadBloatDeltaMs ?: 0.0)} ms)")
        }
        if (pingStats != null && pingStats.sent > 0) {
            appendLine()
            appendLine("## Ping & Jitter (${pingStats.target})")
            appendLine("- **Avg / Jitter / Loss**: ${pingStats.avgMs?.let { "%.1f ms".format(Locale.US, it) } ?: "—"} / ${pingStats.jitterMs?.let { "%.1f ms".format(Locale.US, it) } ?: "—"} / ${"%.1f%%".format(Locale.US, pingStats.lossPercent)} (Grade ${pingStats.grade.label})")
        }
        if (dnsResults.isNotEmpty()) {
            appendLine()
            appendLine("## DNS Benchmark")
            dnsResults.take(5).forEach {
                appendLine("- ${it.resolverName} (${it.resolverIp}): ${it.latencyMs?.let { ms -> "$ms ms" } ?: "ERR"}")
            }
        }
        if (natReport != null) {
            appendLine()
            appendLine("## WAN / NAT / IPv6 Audit")
            appendLine("- **Verdict**: ${natReport.verdict.name}")
            appendLine("- **CGNAT / Double-NAT**: ${natReport.cgnatDetected} / ${natReport.doubleNatDetected}")
            appendLine("- **IPv6 Reachable / Private DNS**: ${natReport.hasIpv6Reachability} / ${natReport.isPrivateDnsActive} (${natReport.privateDnsServer.ifBlank { "Auto" }})")
        }
        if (routerAudit != null) {
            appendLine()
            appendLine("## Router Security Audit (${routerAudit.gatewayIp})")
            appendLine("- **Score**: ${routerAudit.score}/100 (Grade ${routerAudit.grade.label}) • Open risky ports: ${routerAudit.openRiskyPorts.ifEmpty { listOf("None") }.joinToString(", ")}")
        }
    }
}
