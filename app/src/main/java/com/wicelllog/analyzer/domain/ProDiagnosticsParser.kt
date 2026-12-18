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
     * Parses stdout from `/system/bin/ping -c 1 -t <ttl> -W 2 <targetIp>` across Android toybox & iputils formats:
     * - `From 192.168.1.1 icmp_seq=1 Time to live exceeded`
     * - `From gw.isp.net (100.64.12.1): icmp_seq=1 Time to live exceeded`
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
                """bytes from\s+([0-9a-fA-F:.]+?):?\s+.*?time=([0-9.]+)\s*ms""",
                RegexOption.IGNORE_CASE
            ).find(stdout)
        } else {
            null
        }
        val replyMatch = replyParen ?: replyBare
        if (replyMatch != null) {
            val ip = replyMatch.groupValues[1]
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
            val ip = ttlExceededParen.groupValues[2].trimEnd(':')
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
            """From\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|[0-9a-fA-F:]+:[0-9a-fA-F:]+)""",
            RegexOption.IGNORE_CASE
        ).find(stdout)
        if (ttlExceededPlain != null) {
            val ip = ttlExceededPlain.groupValues[1].trimEnd(':')
            return TracerouteHop(
                ttl = ttl,
                ip = ip,
                rttMs = fallbackElapsedMs,
                reachedTarget = ip.equals(targetIp, ignoreCase = true),
                isPrivate = isPrivateIpv4(ip),
                isCgnat = isCgnatIpv4(ip)
            )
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

    /**
     * Parses keyless RDAP JSON response (`https://rdap.org/domain/...` or `/ip/...`) without org.json.
     */
    fun parseRdapJson(query: String, queryType: String, json: String): RdapLookupResult {
        val handle = Regex(""""handle"\s*:\s*"([^"]+)"""").find(json)?.groupValues?.get(1).orEmpty()
        val name = Regex(""""name"\s*:\s*"([^"]+)"""").find(json)?.groupValues?.get(1)
            ?: Regex(""""ldhName"\s*:\s*"([^"]+)"""").find(json)?.groupValues?.get(1).orEmpty()
        val country = Regex(""""country"\s*:\s*"([^"]+)"""").find(json)?.groupValues?.get(1).orEmpty()
        val startAddr = Regex(""""startAddress"\s*:\s*"([^"]+)"""").find(json)?.groupValues?.get(1)
        val endAddr = Regex(""""endAddress"\s*:\s*"([^"]+)"""").find(json)?.groupValues?.get(1)
        val cidrPrefix = Regex(""""v4prefix"\s*:\s*"([^"]+)"""").find(json)?.groupValues?.get(1)
        val cidrLength = Regex(""""length"\s*:\s*(\d+)""").find(json)?.groupValues?.get(1)
        val cidr = when {
            cidrPrefix != null && cidrLength != null -> "$cidrPrefix/$cidrLength"
            startAddr != null && endAddr != null -> "$startAddr – $endAddr"
            else -> ""
        }

        // Extract registrar / org fn from vCard array: ["fn",{},"text","Org Name"]
        val orgMatches = Regex("""\["fn"\s*,\s*\{[^}]*\}\s*,\s*"text"\s*,\s*"([^"]+)"""").findAll(json)
            .map { it.groupValues[1] }
            .distinct()
            .toList()
        val registrarOrOrg = orgMatches.firstOrNull().orEmpty()

        val statusBlock = Regex(""""status"\s*:\s*\[([^\]]+)]""").find(json)?.groupValues?.get(1).orEmpty()
        val statuses = Regex(""""([^"]+)"""").findAll(statusBlock).map { it.groupValues[1] }.distinct().take(4).toList()

        val created = Regex(""""eventAction"\s*:\s*"registration"[^}]*"eventDate"\s*:\s*"([^"]+)"""").find(json)
            ?.groupValues?.get(1)?.take(10).orEmpty()
        val expires = Regex(""""eventAction"\s*:\s*"expiration"[^}]*"eventDate"\s*:\s*"([^"]+)"""").find(json)
            ?.groupValues?.get(1)?.take(10).orEmpty()

        val nameservers = Regex(""""objectClassName"\s*:\s*"nameserver"[^}]*"ldhName"\s*:\s*"([^"]+)"""").findAll(json)
            .map { it.groupValues[1].lowercase(Locale.US) }
            .distinct()
            .take(6)
            .toList()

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
