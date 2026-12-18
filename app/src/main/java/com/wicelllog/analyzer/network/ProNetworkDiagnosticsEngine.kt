package com.wicelllog.analyzer.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import com.wicelllog.analyzer.data.model.BufferbloatGrade
import com.wicelllog.analyzer.data.model.BufferbloatResult
import com.wicelllog.analyzer.data.model.LanBenchmarkResult
import com.wicelllog.analyzer.data.model.MtuDiscoveryResult
import com.wicelllog.analyzer.data.model.MtuProbeStep
import com.wicelllog.analyzer.data.model.NatConnectivityReport
import com.wicelllog.analyzer.data.model.NatVerdict
import com.wicelllog.analyzer.data.model.RdapLookupResult
import com.wicelllog.analyzer.data.model.RouterSecurityAudit
import com.wicelllog.analyzer.data.model.SpeedTestPhase
import com.wicelllog.analyzer.data.model.TlsInspectionResult
import com.wicelllog.analyzer.data.model.TracerouteHop
import com.wicelllog.analyzer.data.model.WifiConnectionInfo
import com.wicelllog.analyzer.domain.ProDiagnosticsParser
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.random.Random

/**
 * Pro Network Diagnostics Suite powering WiCellLog v2.0 features:
 * - Bufferbloat Grade (A+–F) & Multi-Stream WAN Speed Test (Idle vs Loaded Latency)
 * - Non-Root Visual Hop-by-Hop Traceroute (`/system/bin/ping -t <ttl>`)
 * - SSL/TLS Certificate, Cipher Suite & HTTP Security Header Inspector
 * - CGNAT / Double-NAT / IPv6 / Private DNS & Captive Portal Detector
 * - Path MTU Discovery (PMTUD) via DF-bit binary search
 * - Router Vulnerability & UPnP Exposed Port Auditor
 * - Local LAN TCP Throughput Benchmark (Mini-iPerf Client & Server)
 * - Keyless RDAP / WHOIS Domain & IP Lookup
 * - Host / Port Uptime Probe for Continuous Watcher
 */
class ProNetworkDiagnosticsEngine(
    private val baseDiagnostics: NetworkDiagnosticsEngine
) {

    /**
     * Strictly user-triggered 3-phase Bufferbloat & WAN Speed Test using Cloudflare's public edge endpoints:
     * 1. Unloaded baseline RTT (8 probes)
     * 2. Multi-stream Download throughput + concurrent loaded RTT measurement (4.5s)
     * 3. Multi-stream Upload throughput + concurrent loaded RTT measurement (4.5s)
     */
    suspend fun runBufferbloatSpeedTest(
        onUpdate: (BufferbloatResult) -> Unit
    ): BufferbloatResult = withContext(Dispatchers.IO) {
        var state = BufferbloatResult(phase = SpeedTestPhase.BASELINE_PING, progress = 0.08f)
        onUpdate(state)

        // Phase 1: Baseline unloaded RTT via Cloudflare edge tiny HEAD/GET
        val baselineRtts = mutableListOf<Double>()
        repeat(8) { idx ->
            if (!currentCoroutineContext().isActive) return@withContext state
            probeHttpRttMs("https://speed.cloudflare.com/__down?bytes=0")?.let { baselineRtts += it }
            state = state.copy(progress = 0.08f + (idx + 1) * 0.02f)
            onUpdate(state)
            delay(80L)
        }
        val idleMedian = ProDiagnosticsParser.median(baselineRtts)
        val idleP95 = ProDiagnosticsParser.percentile95(baselineRtts)
        if (idleMedian == null) {
            val failed = state.copy(phase = SpeedTestPhase.FAILED, error = "Unable to reach test server (offline or blocked)")
            onUpdate(failed)
            return@withContext failed
        }

        // Phase 2: Multi-stream Download + Concurrent Loaded Latency
        state = state.copy(
            idleMedianMs = idleMedian,
            idleP95Ms = idleP95,
            phase = SpeedTestPhase.DOWNLOAD_LOADED,
            progress = 0.28f
        )
        onUpdate(state)

        val dlBytes = AtomicLong(0L)
        val dlLoadedRtts = Collections.synchronizedList(mutableListOf<Double>())
        val dlStartNs = System.nanoTime()
        val dlDeadlineMs = System.currentTimeMillis() + 4_500L

        coroutineScope {
            val probeJob = launch(Dispatchers.IO) {
                while (isActive && System.currentTimeMillis() < dlDeadlineMs) {
                    probeHttpRttMs("https://speed.cloudflare.com/__down?bytes=0", timeoutMs = 2_000)?.let {
                        dlLoadedRtts += it
                    }
                    val elapsedSec = ((System.nanoTime() - dlStartNs) / 1_000_000_000.0).coerceAtLeast(0.2)
                    val curMbps = (dlBytes.get() * 8.0 / 1_000_000.0) / elapsedSec
                    val pct = (1f - ((dlDeadlineMs - System.currentTimeMillis()).coerceAtLeast(0L) / 4500f)).coerceIn(0f, 1f)
                    state = state.copy(
                        downloadMbps = curMbps,
                        downloadLoadedMs = ProDiagnosticsParser.median(dlLoadedRtts.toList()),
                        progress = 0.28f + pct * 0.34f
                    )
                    onUpdate(state)
                    delay(220L)
                }
            }

            val streamJobs = List(3) {
                launch(Dispatchers.IO) {
                    val buf = ByteArray(32_768)
                    while (isActive && System.currentTimeMillis() < dlDeadlineMs) {
                        runCatching {
                            // Cloudflare speed worker accepts standard sizes (10 MB = 10000000); arbitrary sizes like 15000000 return HTTP 403
                            val conn = (URL("https://speed.cloudflare.com/__down?bytes=10000000").openConnection() as HttpsURLConnection).apply {
                                requestMethod = "GET"
                                connectTimeout = 3_500
                                readTimeout = 3_500
                                useCaches = false
                                setRequestProperty("User-Agent", "WiCellLog/2.0")
                            }
                            try {
                                if (conn.responseCode !in 200..299) {
                                    delay(150L)
                                    return@runCatching
                                }
                                conn.inputStream.use { input ->
                                    while (isActive && System.currentTimeMillis() < dlDeadlineMs) {
                                        val n = input.read(buf)
                                        if (n <= 0) break
                                        dlBytes.addAndGet(n.toLong())
                                    }
                                }
                            } finally {
                                conn.disconnect()
                            }
                        }
                    }
                }
            }
            streamJobs.forEach { it.join() }
            probeJob.cancelAndJoin()
        }

        val dlElapsedSec = ((System.nanoTime() - dlStartNs) / 1_000_000_000.0).coerceAtLeast(0.3)
        val totalDlBytes = dlBytes.get()
        if (totalDlBytes <= 0L) {
            val failed = state.copy(
                phase = SpeedTestPhase.FAILED,
                error = "Download test blocked or unreachable"
            )
            onUpdate(failed)
            return@withContext failed
        }
        val finalDlMbps = (totalDlBytes * 8.0 / 1_000_000.0) / dlElapsedSec
        val dlLoadedMed = ProDiagnosticsParser.median(dlLoadedRtts.toList()) ?: idleMedian
        val dlDelta = (dlLoadedMed - idleMedian).coerceAtLeast(0.0)

        // Phase 3: Multi-stream Upload + Concurrent Loaded Latency
        state = state.copy(
            downloadMbps = finalDlMbps,
            downloadLoadedMs = dlLoadedMed,
            downloadBloatDeltaMs = dlDelta,
            phase = SpeedTestPhase.UPLOAD_LOADED,
            progress = 0.64f
        )
        onUpdate(state)

        val ulBytes = AtomicLong(0L)
        val ulLoadedRtts = Collections.synchronizedList(mutableListOf<Double>())
        val ulStartNs = System.nanoTime()
        val ulDeadlineMs = System.currentTimeMillis() + 4_500L
        val payloadChunk = ByteArray(65_536) { (it and 0x7F).toByte() }

        coroutineScope {
            val probeJob = launch(Dispatchers.IO) {
                while (isActive && System.currentTimeMillis() < ulDeadlineMs) {
                    probeHttpRttMs("https://speed.cloudflare.com/__down?bytes=0", timeoutMs = 2_000)?.let {
                        ulLoadedRtts += it
                    }
                    val elapsedSec = ((System.nanoTime() - ulStartNs) / 1_000_000_000.0).coerceAtLeast(0.2)
                    val curMbps = (ulBytes.get() * 8.0 / 1_000_000.0) / elapsedSec
                    val pct = (1f - ((ulDeadlineMs - System.currentTimeMillis()).coerceAtLeast(0L) / 4500f)).coerceIn(0f, 1f)
                    state = state.copy(
                        uploadMbps = curMbps,
                        uploadLoadedMs = ProDiagnosticsParser.median(ulLoadedRtts.toList()),
                        progress = 0.64f + pct * 0.34f
                    )
                    onUpdate(state)
                    delay(220L)
                }
            }

            val streamJobs = List(3) {
                launch(Dispatchers.IO) {
                    // Adaptive chunk size (256 KB -> 2 MB) so slow LTE uploads confirm accurately and fiber saturates cleanly
                    var chunkSize = 262_144
                    while (isActive && System.currentTimeMillis() < ulDeadlineMs) {
                        val reqStartMs = System.currentTimeMillis()
                        runCatching {
                            val conn = (URL("https://speed.cloudflare.com/__up").openConnection() as HttpsURLConnection).apply {
                                requestMethod = "POST"
                                doOutput = true
                                connectTimeout = 3_500
                                readTimeout = 4_000
                                useCaches = false
                                setFixedLengthStreamingMode(chunkSize)
                                setRequestProperty("Content-Type", "application/octet-stream")
                                setRequestProperty("User-Agent", "WiCellLog/2.0")
                            }
                            try {
                                conn.outputStream.use { out ->
                                    var remaining = chunkSize
                                    while (remaining > 0 && isActive) {
                                        val toWrite = minOf(remaining, payloadChunk.size)
                                        out.write(payloadChunk, 0, toWrite)
                                        remaining -= toWrite
                                    }
                                    out.flush()
                                }
                                if (conn.responseCode in 200..299) {
                                    ulBytes.addAndGet(chunkSize.toLong())
                                    runCatching { conn.inputStream.use { it.readBytes() } }
                                    val durMs = System.currentTimeMillis() - reqStartMs
                                    if (durMs < 220L && chunkSize < 2_097_152) {
                                        chunkSize = (chunkSize * 2).coerceAtMost(2_097_152)
                                    }
                                }
                            } finally {
                                conn.disconnect()
                            }
                        }
                    }
                }
            }
            streamJobs.forEach { it.join() }
            probeJob.cancelAndJoin()
        }

        val ulElapsedSec = ((System.nanoTime() - ulStartNs) / 1_000_000_000.0).coerceAtLeast(0.3)
        val finalUlMbps = (ulBytes.get() * 8.0 / 1_000_000.0) / ulElapsedSec
        val ulLoadedMed = ProDiagnosticsParser.median(ulLoadedRtts.toList()) ?: idleMedian
        val ulDelta = (ulLoadedMed - idleMedian).coerceAtLeast(0.0)
        val grade = ProDiagnosticsParser.gradeBufferbloat(dlDelta, ulDelta)

        val completed = state.copy(
            uploadMbps = finalUlMbps,
            uploadLoadedMs = ulLoadedMed,
            uploadBloatDeltaMs = ulDelta,
            grade = grade,
            phase = SpeedTestPhase.COMPLETED,
            progress = 1f,
            error = null
        )
        onUpdate(completed)
        completed
    }

    private fun probeHttpRttMs(urlStr: String, timeoutMs: Int = 2_500): Double? = runCatching {
        val startNs = System.nanoTime()
        val conn = (URL(urlStr).openConnection() as HttpsURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            useCaches = false
            setRequestProperty("User-Agent", "WiCellLog/2.0")
        }
        try {
            val code = conn.responseCode
            if (code in 200..399) {
                runCatching { conn.inputStream.use { it.read() } }
                ((System.nanoTime() - startNs) / 1_000_000.0).coerceAtLeast(0.5)
            } else {
                null
            }
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    /**
     * Non-root Hop-by-Hop Traceroute using Android's `/system/bin/ping` (IPv4) or `/system/bin/ping6` (IPv6).
     */
    suspend fun runTraceroute(
        targetHost: String,
        maxHops: Int = 24,
        onHop: (TracerouteHop) -> Unit
    ): List<TracerouteHop> = withContext(Dispatchers.IO) {
        val clean = targetHost.trim().removePrefix("[").removeSuffix("]").ifBlank { "1.1.1.1" }
        val resolvedAddr = runCatching { InetAddress.getByName(clean) }.getOrNull() ?: return@withContext emptyList()
        val targetIp = resolvedAddr.hostAddress.orEmpty().substringBefore("%")
        if (targetIp.isBlank()) return@withContext emptyList()
        val isIpv6 = resolvedAddr is Inet6Address

        val hops = mutableListOf<TracerouteHop>()
        var consecutiveTimeouts = 0

        for (ttl in 1..maxHops.coerceIn(1, 30)) {
            if (!currentCoroutineContext().isActive) break
            val startNs = System.nanoTime()
            val output = executePingCommand(listOf("-c", "1", "-t", ttl.toString(), "-W", "2", targetIp), isIpv6 = isIpv6)
            val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000.0).coerceAtLeast(0.5)
            var hop = ProDiagnosticsParser.parsePingTracerouteHop(ttl, targetIp, output, elapsedMs)

            // Best-effort reverse DNS on discovered hop IP (short timeout so trace never stalls)
            if (hop.ip != null && hop.hostname.isNullOrBlank()) {
                val ptr = withTimeoutOrNull(350L) {
                    runCatching {
                        val h = InetAddress.getByName(hop.ip).canonicalHostName
                        if (h != hop.ip) h else null
                    }.getOrNull()
                }
                if (ptr != null) {
                    hop = hop.copy(hostname = ptr)
                }
            }

            hops += hop
            onHop(hop)

            if (hop.reachedTarget) break
            if (hop.ip == null) {
                consecutiveTimeouts++
                if (ttl >= 12 && consecutiveTimeouts >= 4) break
            } else {
                consecutiveTimeouts = 0
            }
        }
        hops
    }

    /**
     * Path MTU Discovery (PMTUD) via binary search with DF-bit ping (`-M do -s <payload>`).
     * Prefers IPv4 (28B header overhead, min 576B MTU) for dual-stack hosts, with IPv6 support
     * (48B header overhead, min 1280B MTU) when targeting IPv6-only hosts.
     */
    suspend fun discoverPathMtu(
        targetHost: String,
        onStep: (MtuProbeStep) -> Unit = {}
    ): MtuDiscoveryResult = withContext(Dispatchers.IO) {
        val clean = targetHost.trim().removePrefix("[").removeSuffix("]").ifBlank { "1.1.1.1" }
        val allAddrs = runCatching { InetAddress.getAllByName(clean) }.getOrNull()
        val chosenAddr = allAddrs?.firstOrNull { it is Inet4Address } ?: allAddrs?.firstOrNull()
            ?: return@withContext MtuDiscoveryResult(clean, error = "Cannot resolve host")
        val targetIp = chosenAddr.hostAddress.orEmpty().substringBefore("%")
        val isIpv6 = chosenAddr is Inet6Address
        val headerOverhead = if (isIpv6) 48 else 28
        val minPayload = if (isIpv6) 1280 - headerOverhead else 576 - headerOverhead
        val maxStdPayload = 1500 - headerOverhead

        val steps = mutableListOf<MtuProbeStep>()
        var unsupportedFlag = false

        fun probePayload(payload: Int): Boolean {
            val out = executePingCommand(
                listOf("-c", "1", "-M", "do", "-s", payload.toString(), "-W", "2", targetIp),
                isIpv6 = isIpv6
            )
            if (out.contains("invalid option", ignoreCase = true) || out.contains("Usage:", ignoreCase = true)) {
                unsupportedFlag = true
            }
            val ok = out.contains("bytes from", ignoreCase = true) &&
                !out.contains("Frag needed", ignoreCase = true) &&
                !out.contains("Message too long", ignoreCase = true) &&
                !out.contains("Packet too big", ignoreCase = true)
            val step = MtuProbeStep(payloadBytes = payload, mtuBytes = payload + headerOverhead, success = ok)
            steps += step
            onStep(step)
            return ok
        }

        // Verify baseline reachability at minimum MTU (576 IPv4 / 1280 IPv6)
        if (!probePayload(minPayload)) {
            val msg = if (unsupportedFlag) {
                "Device ping binary does not support DF-bit (-M do) probing"
            } else {
                "ICMP blocked or host unreachable"
            }
            return@withContext MtuDiscoveryResult(
                target = clean,
                steps = steps,
                error = msg
            )
        }

        // Fast-path test standard 1500 Ethernet MTU
        if (probePayload(maxStdPayload)) {
            return@withContext MtuDiscoveryResult(target = clean, optimalMtu = 1500, steps = steps)
        }

        // Binary search between minPayload and maxStdPayload - 1
        var low = minPayload
        var high = maxStdPayload - 1
        while (low < high && currentCoroutineContext().isActive) {
            val mid = (low + high + 1) / 2
            if (probePayload(mid)) {
                low = mid
            } else {
                high = mid - 1
            }
        }
        MtuDiscoveryResult(target = clean, optimalMtu = low + headerOverhead, steps = steps)
    }

    private fun executePingCommand(args: List<String>, isIpv6: Boolean = false): String {
        val candidates: List<List<String>> = if (isIpv6) {
            listOf(
                listOf("/system/bin/ping6") + args,
                listOf("/system/bin/ping", "-6") + args,
                listOf("ping6") + args,
                listOf("ping", "-6") + args
            )
        } else {
            listOf(
                listOf("/system/bin/ping") + args,
                listOf("ping") + args
            )
        }
        for (cmd in candidates) {
            val res = runCatching {
                val proc = ProcessBuilder(cmd)
                    .redirectErrorStream(true)
                    .start()
                val buf = StringBuilder()
                val readerThread = Thread {
                    runCatching {
                        BufferedReader(InputStreamReader(proc.inputStream)).use { br ->
                            val chars = CharArray(1024)
                            while (true) {
                                val n = br.read(chars)
                                if (n <= 0) break
                                if (buf.length < 16_384) buf.append(chars, 0, n)
                            }
                        }
                    }
                }.apply { isDaemon = true; start() }
                val finished = proc.waitFor(3_000L, TimeUnit.MILLISECONDS)
                if (!finished) {
                    proc.destroyForcibly()
                }
                readerThread.join(400L)
                buf.toString()
            }.getOrNull()
            if (res != null) return res
        }
        return ""
    }

    /**
     * Parses a user-supplied host/URL into `(cleanHost, effectivePort)`.
     * Supports `cloudflare.com`, `https://example.com:8443/path`, `[2606:4700:4700::1111]:8443`, etc.
     */
    internal fun parseHostAndPort(hostInput: String, defaultPort: Int): Pair<String, Int> {
        val trimmed = hostInput.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore("/")
            .substringBefore("?")
            .substringBefore("#")
        if (trimmed.isBlank()) return "" to defaultPort
        // Bracketed IPv6 literal: [2606:4700:4700::1111] or [2606:4700:4700::1111]:8443
        if (trimmed.startsWith("[")) {
            val endBracket = trimmed.indexOf(']')
            if (endBracket > 1) {
                val ipv6 = trimmed.substring(1, endBracket)
                val portPart = trimmed.substring(endBracket + 1).removePrefix(":")
                val parsedPort = portPart.toIntOrNull()?.takeIf { it in 1..65535 } ?: defaultPort
                return ipv6 to parsedPort
            }
        }
        // Raw IPv6 address (contains 2+ colons without brackets)
        if (trimmed.count { it == ':' } >= 2) {
            return trimmed to defaultPort
        }
        // Hostname or IPv4 with optional :port
        val colonIdx = trimmed.lastIndexOf(':')
        if (colonIdx > 0) {
            val parsedPort = trimmed.substring(colonIdx + 1).toIntOrNull()?.takeIf { it in 1..65535 }
            if (parsedPort != null) {
                return trimmed.substring(0, colonIdx) to parsedPort
            }
        }
        return trimmed to defaultPort
    }

    /**
     * Connects via SNI-enabled SSLSocket + HTTPS HEAD to inspect TLS protocol, cipher suite,
     * X.509 certificate chain/expiry/SHA-256 fingerprint, and HTTP security headers (HSTS/CSP/XFO).
     */
    suspend fun inspectTlsAndHttp(hostInput: String, port: Int = 443): TlsInspectionResult =
        withContext(Dispatchers.IO) {
            val (cleanHost, effectivePort) = parseHostAndPort(hostInput, port.coerceIn(1, 65535))
            if (cleanHost.isBlank()) {
                return@withContext TlsInspectionResult(hostInput, effectivePort, error = "Invalid host")
            }

            runCatching {
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val sslSocket = factory.createSocket() as SSLSocket
                sslSocket.use { sock ->
                    val params = sock.sslParameters
                    val isIpLiteral = cleanHost.matches(Regex("""^\d{1,3}(\.\d{1,3}){3}$""")) || cleanHost.contains(":")
                    if (!isIpLiteral) {
                        runCatching { params.serverNames = listOf(SNIHostName(cleanHost)) }
                    }
                    sock.sslParameters = params
                    sock.connect(InetSocketAddress(cleanHost, effectivePort), 5_000)
                    sock.soTimeout = 5_000
                    sock.startHandshake()

                    val session = sock.session
                    val protocol = session.protocol.orEmpty()
                    val cipher = session.cipherSuite.orEmpty()
                    val cert = session.peerCertificates.firstOrNull() as? X509Certificate
                        ?: return@runCatching TlsInspectionResult(cleanHost, effectivePort, error = "No X.509 peer certificate")

                    val subjectCn = extractCn(cert.subjectX500Principal.name)
                    val issuerCn = extractCn(cert.issuerX500Principal.name)
                    val sans = runCatching {
                        cert.subjectAlternativeNames.orEmpty()
                            .filter { it.size >= 2 && it[0] == 2 }
                            .mapNotNull { it[1]?.toString() }
                            .distinct()
                            .take(10)
                    }.getOrDefault(emptyList())

                    val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
                    val sha256 = digest.joinToString(":") { "%02X".format(Locale.US, it) }

                    val nowMs = System.currentTimeMillis()
                    val validFrom = cert.notBefore.time
                    val validUntil = cert.notAfter.time
                    val isExpired = validUntil < nowMs
                    val daysLeft = Math.floorDiv(validUntil - nowMs, 86_400_000L)

                    // Lightweight HTTPS HEAD to inspect HTTP security headers
                    var httpCode: Int? = null
                    var serverHdr = ""
                    var hasHsts = false
                    var hasCsp = false
                    var hasXfo = false
                    runCatching {
                        val urlHost = if (cleanHost.contains(":")) "[$cleanHost]" else cleanHost
                        val url = if (effectivePort == 443) "https://$urlHost/" else "https://$urlHost:$effectivePort/"
                        val conn = (URL(url).openConnection() as HttpsURLConnection).apply {
                            requestMethod = "HEAD"
                            instanceFollowRedirects = false
                            connectTimeout = 4_000
                            readTimeout = 4_000
                            setRequestProperty("User-Agent", "WiCellLog/2.0")
                        }
                        try {
                            httpCode = conn.responseCode
                            serverHdr = conn.getHeaderField("Server").orEmpty()
                            hasHsts = !conn.getHeaderField("Strict-Transport-Security").isNullOrBlank()
                            hasCsp = !conn.getHeaderField("Content-Security-Policy").isNullOrBlank()
                            hasXfo = !conn.getHeaderField("X-Frame-Options").isNullOrBlank()
                        } finally {
                            conn.disconnect()
                        }
                    }

                    val (score, grade) = ProDiagnosticsParser.evaluateTlsScore(
                        protocol = protocol,
                        daysUntilExpiry = daysLeft,
                        hasHsts = hasHsts,
                        hasCsp = hasCsp,
                        hasXFrameOptions = hasXfo
                    )

                    TlsInspectionResult(
                        host = cleanHost,
                        port = effectivePort,
                        tlsProtocol = protocol,
                        cipherSuite = cipher,
                        subjectCn = subjectCn,
                        issuerCn = issuerCn,
                        sanDomains = sans,
                        sha256Fingerprint = sha256,
                        validFromMs = validFrom,
                        validUntilMs = validUntil,
                        daysUntilExpiry = daysLeft,
                        isExpired = isExpired,
                        isExpiringSoon = !isExpired && daysLeft in 0L..29L,
                        httpStatusCode = httpCode,
                        serverHeader = serverHdr,
                        hasHsts = hasHsts,
                        hasCsp = hasCsp,
                        hasXFrameOptions = hasXfo,
                        securityScore = score,
                        grade = grade
                    )
                }
            }.getOrElse { ex ->
                TlsInspectionResult(cleanHost, effectivePort, error = ex.message ?: "TLS handshake failed")
            }
        }

    private fun extractCn(dn: String): String {
        val cn = Regex("""(?:^|,\s*)CN=((?:\\,|[^,])+)""", RegexOption.IGNORE_CASE)
            .find(dn)?.groupValues?.get(1)?.replace("\\,", ",")?.trim()
        if (!cn.isNullOrBlank()) return cn
        val org = Regex("""(?:^|,\s*)O=((?:\\,|[^,])+)""", RegexOption.IGNORE_CASE)
            .find(dn)?.groupValues?.get(1)?.replace("\\,", ",")?.trim()
        return org ?: dn
    }

    /**
     * Comprehensive WAN / CGNAT / Double-NAT / IPv6 / Private DNS / Captive Portal Audit.
     */
    suspend fun runNatConnectivityAudit(
        context: Context,
        wifi: WifiConnectionInfo
    ): NatConnectivityReport = withContext(Dispatchers.IO) {
        val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val activeNet = cm?.activeNetwork
        val caps = activeNet?.let { cm.getNetworkCapabilities(it) }
        val linkProps = activeNet?.let { cm.getLinkProperties(it) }

        val isValidated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
        val isCaptive = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true
        val isMetered = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
        val isVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true

        val localIpv4 = linkProps?.linkAddresses
            ?.firstOrNull { !it.address.isLoopbackAddress && it.address is java.net.Inet4Address }
            ?.address?.hostAddress.orEmpty()
            .ifBlank { wifi.ipAddress }

        val localIpv6 = linkProps?.linkAddresses
            ?.firstOrNull {
                val a = it.address
                a is Inet6Address && !a.isLoopbackAddress && !a.isLinkLocalAddress
            }
            ?.address?.hostAddress.orEmpty().substringBefore("%")
            .ifBlank { wifi.ipv6Address }

        val isPrivateDns = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            linkProps?.isPrivateDnsActive == true
        } else {
            false
        }
        val privateDnsServer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            linkProps?.privateDnsServerName.orEmpty()
        } else {
            ""
        }

        // Check live IPv6 global reachability to Cloudflare IPv6 (2606:4700:4700::1111:443)
        val ipv6Reachable = runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress(InetAddress.getByName("2606:4700:4700::1111"), 443), 1_800)
                true
            }
        }.getOrDefault(false)

        // Probe hops 1..3 to detect CGNAT (100.64.0.0/10) or Double-NAT (>=2 RFC1918 hops)
        val earlyHops = mutableListOf<TracerouteHop>()
        for (ttl in 1..3) {
            val out = executePingCommand(listOf("-c", "1", "-t", ttl.toString(), "-W", "2", "1.1.1.1"))
            val hop = ProDiagnosticsParser.parsePingTracerouteHop(ttl, "1.1.1.1", out, 10.0)
            earlyHops += hop
            if (hop.reachedTarget) break
        }

        val pubInfo = baseDiagnostics.fetchPublicIpInfo()
        val publicIp = pubInfo.ip

        val cgnat = ProDiagnosticsParser.isCgnatIpv4(localIpv4) || earlyHops.any { it.isCgnat }
        val privateHopCount = earlyHops.filter { it.isPrivate }.mapNotNull { it.ip }.distinct().size
        val doubleNat = privateHopCount >= 2

        val verdict = when {
            activeNet == null -> NatVerdict.OFFLINE
            isCaptive -> NatVerdict.CAPTIVE_PORTAL
            !isValidated && publicIp.isBlank() && !ipv6Reachable -> NatVerdict.OFFLINE
            cgnat -> NatVerdict.CGNAT_DETECTED
            doubleNat -> NatVerdict.DOUBLE_NAT_DETECTED
            localIpv4.isNotBlank() && localIpv4 == publicIp -> NatVerdict.DIRECT_PUBLIC
            else -> NatVerdict.SINGLE_NAT_CLEAN
        }

        NatConnectivityReport(
            isValidated = isValidated,
            isCaptivePortal = isCaptive,
            isMetered = isMetered,
            isVpnActive = isVpn,
            localIpv4 = localIpv4,
            localIpv6 = localIpv6,
            hasIpv6Reachability = ipv6Reachable,
            isPrivateDnsActive = isPrivateDns,
            privateDnsServer = privateDnsServer,
            publicIpv4 = publicIp,
            cgnatDetected = cgnat,
            doubleNatDetected = doubleNat,
            privateHopCount = privateHopCount,
            verdict = verdict
        )
    }

    /**
     * Scans the local gateway router for exposed legacy/risky TCP ports (Telnet, FTP, SMB, UPnP HTTP, TR-069, WinBox)
     * plus real UDP probes for SSDP/UPnP (UDP 1900) and SNMPv1 (UDP 161), combined with Wi-Fi security & WPS status.
     */
    suspend fun auditRouterSecurity(
        gatewayIp: String,
        wifiSecurityLabel: String,
        hasWps: Boolean
    ): RouterSecurityAudit = withContext(Dispatchers.IO) {
        val target = gatewayIp.trim()
        val tcpRiskyPorts = listOf(21, 22, 23, 53, 80, 443, 445, 5000, 7547, 8291, 49152)
        val openPorts = if (target.isNotBlank()) {
            coroutineScope {
                val tcpTasks = tcpRiskyPorts.map { port ->
                    async {
                        val open = runCatching {
                            Socket().use { s ->
                                s.connect(InetSocketAddress(target, port), 350)
                                true
                            }
                        }.getOrDefault(false)
                        if (open) port else null
                    }
                }
                val udpUpnpTask = async { if (probeUdpSsdp(target, 1900)) 1900 else null }
                val udpSnmpTask = async { if (probeUdpSnmp(target, 161)) 161 else null }
                (tcpTasks.awaitAll() + listOf(udpUpnpTask.await(), udpSnmpTask.await())).filterNotNull()
            }
        } else {
            emptyList()
        }
        ProDiagnosticsParser.evaluateRouterSecurity(
            gatewayIp = target,
            openPorts = openPorts,
            wifiSecurityLabel = wifiSecurityLabel,
            hasWps = hasWps
        )
    }

    /**
     * Sends a unicast UDP SSDP M-SEARCH probe to check whether UPnP is responding on [target]:[port].
     */
    internal fun probeUdpSsdp(target: String, port: Int = 1900, timeoutMs: Int = 450): Boolean = runCatching {
        val msg = "M-SEARCH * HTTP/1.1\r\n" +
            "HOST: $target:$port\r\n" +
            "MAN: \"ssdp:discover\"\r\n" +
            "MX: 1\r\n" +
            "ST: upnp:rootdevice\r\n\r\n"
        val reqBytes = msg.toByteArray(Charsets.US_ASCII)
        DatagramSocket().use { sock ->
            sock.soTimeout = timeoutMs
            val addr = InetAddress.getByName(target)
            sock.send(DatagramPacket(reqBytes, reqBytes.size, addr, port))
            val recvBuf = ByteArray(1024)
            val resp = DatagramPacket(recvBuf, recvBuf.size)
            sock.receive(resp)
            val text = String(resp.data, 0, resp.length, Charsets.UTF_8)
            text.contains("HTTP/1.", ignoreCase = true) ||
                text.contains("LOCATION:", ignoreCase = true) ||
                text.contains("USN:", ignoreCase = true)
        }
    }.getOrDefault(false)

    /**
     * Sends a minimal RFC 1157 SNMPv1 GetRequest (community "public", OID 1.3.6.1.2.1.1.1.0 sysDescr.0)
     * to check whether UDP SNMP is exposed on [target]:[port].
     */
    internal fun probeUdpSnmp(target: String, port: Int = 161, timeoutMs: Int = 450): Boolean = runCatching {
        val snmpGetSysDescr = byteArrayOf(
            0x30, 0x29, // SEQUENCE (41 bytes)
            0x02, 0x01, 0x00, // version: v1 (0)
            0x04, 0x06, 0x70, 0x75, 0x62, 0x6C, 0x69, 0x63, // community: "public"
            0xA0.toByte(), 0x1C, // GetRequest-PDU (28 bytes)
            0x02, 0x04, 0x00, 0x00, 0x00, 0x01, // request-id: 1
            0x02, 0x01, 0x00, // error-status: 0
            0x02, 0x01, 0x00, // error-index: 0
            0x30, 0x0E, // VarBindList (14 bytes)
            0x30, 0x0C, // VarBind (12 bytes)
            0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, // OID 1.3.6.1.2.1.1.1.0
            0x05, 0x00 // NULL
        )
        DatagramSocket().use { sock ->
            sock.soTimeout = timeoutMs
            val addr = InetAddress.getByName(target)
            sock.send(DatagramPacket(snmpGetSysDescr, snmpGetSysDescr.size, addr, port))
            val recvBuf = ByteArray(512)
            val resp = DatagramPacket(recvBuf, recvBuf.size)
            sock.receive(resp)
            resp.length >= 10 && resp.data[0] == 0x30.toByte()
        }
    }.getOrDefault(false)

    /**
     * Built-in Local LAN TCP Throughput Benchmark (Mini-iPerf Client):
     * Streams payload over [streams] parallel TCP sockets to [host]:[port] for [durationSec] seconds.
     * Compatible with another WiCellLog device in Server Mode OR `nc -l -p 5201 > /dev/null`.
     */
    suspend fun runLanThroughputClient(
        host: String,
        port: Int = 5201,
        streams: Int = 2,
        durationSec: Int = 5,
        onProgress: (LanBenchmarkResult) -> Unit = {}
    ): LanBenchmarkResult = withContext(Dispatchers.IO) {
        val cleanHost = host.trim()
        val safePort = port.coerceIn(1024, 65535)
        val safeStreams = streams.coerceIn(1, 4)
        val safeDuration = durationSec.coerceIn(2, 15)
        if (cleanHost.isBlank()) {
            return@withContext LanBenchmarkResult(false, cleanHost, safePort, safeStreams, 0.0, 0.0, 0L, 0.0, error = "Target IP required")
        }

        val totalBytes = AtomicLong(0L)
        val samples = Collections.synchronizedList(mutableListOf<Double>())
        val startNs = System.nanoTime()
        val deadlineMs = System.currentTimeMillis() + safeDuration * 1_000L
        val payload = Random.nextBytes(65_536)
        val firstError = AtomicReference<String?>(null)

        coroutineScope {
            val monitorJob = launch(Dispatchers.IO) {
                var prevBytes = 0L
                var prevTimeNs = startNs
                while (isActive && System.currentTimeMillis() < deadlineMs) {
                    delay(500L)
                    val nowNs = System.nanoTime()
                    val curBytes = totalBytes.get()
                    val dtSec = ((nowNs - prevTimeNs) / 1_000_000_000.0).coerceAtLeast(0.1)
                    val instantMbps = ((curBytes - prevBytes) * 8.0 / 1_000_000.0) / dtSec
                    samples += instantMbps
                    prevBytes = curBytes
                    prevTimeNs = nowNs

                    val elapsed = ((nowNs - startNs) / 1_000_000_000.0).coerceAtLeast(0.1)
                    val avgMbps = (curBytes * 8.0 / 1_000_000.0) / elapsed
                    onProgress(
                        LanBenchmarkResult(
                            isServer = false,
                            peerAddress = cleanHost,
                            port = safePort,
                            streams = safeStreams,
                            throughputMbps = avgMbps,
                            peakMbps = samples.maxOrNull() ?: avgMbps,
                            totalBytes = curBytes,
                            elapsedSec = elapsed,
                            samplesMbps = samples.toList(),
                            isRunning = true
                        )
                    )
                }
            }

            val workers = List(safeStreams) {
                launch(Dispatchers.IO) {
                    runCatching {
                        Socket().use { socket ->
                            socket.tcpNoDelay = true
                            socket.sendBufferSize = 262_144
                            socket.connect(InetSocketAddress(cleanHost, safePort), 3_000)
                            val out = socket.getOutputStream()
                            while (isActive && System.currentTimeMillis() < deadlineMs) {
                                out.write(payload)
                                totalBytes.addAndGet(payload.size.toLong())
                            }
                            out.flush()
                        }
                    }.onFailure { ex ->
                        if (ex is CancellationException) throw ex
                        firstError.compareAndSet(null, ex.message ?: "Connection refused")
                    }
                }
            }
            workers.forEach { it.join() }
            monitorJob.cancelAndJoin()
        }

        val elapsed = ((System.nanoTime() - startNs) / 1_000_000_000.0).coerceAtLeast(0.1)
        val bytes = totalBytes.get()
        val avgMbps = (bytes * 8.0 / 1_000_000.0) / elapsed
        val finalResult = LanBenchmarkResult(
            isServer = false,
            peerAddress = cleanHost,
            port = safePort,
            streams = safeStreams,
            throughputMbps = avgMbps,
            peakMbps = maxOf(avgMbps, samples.maxOrNull() ?: 0.0),
            totalBytes = bytes,
            elapsedSec = elapsed,
            samplesMbps = samples.toList(),
            isRunning = false,
            error = if (bytes == 0L) firstError.get() ?: "No data transferred" else null
        )
        onProgress(finalResult)
        finalResult
    }

    /**
     * Built-in Local LAN TCP Throughput Benchmark Server (Mini-iPerf Server):
     * Listens on TCP [port] for up to [listenDurationSec] seconds, accepts incoming client streams,
     * and measures aggregate receive throughput in Mbps.
     */
    suspend fun runLanThroughputServer(
        port: Int = 5201,
        listenDurationSec: Int = 20,
        onProgress: (LanBenchmarkResult) -> Unit = {}
    ): LanBenchmarkResult = withContext(Dispatchers.IO) {
        val safePort = port.coerceIn(1024, 65535)
        val totalBytes = AtomicLong(0L)
        val samples = Collections.synchronizedList(mutableListOf<Double>())
        val peerIpRef = AtomicReference("Listening :$safePort")
        val firstDataNs = AtomicLong(0L)
        val peakStreams = AtomicInteger(1)
        val deadlineMs = System.currentTimeMillis() + listenDurationSec.coerceIn(3, 60) * 1_000L

        try {
            ServerSocket().use { server ->
                server.reuseAddress = true
                server.bind(InetSocketAddress(safePort))
                server.soTimeout = 500

                coroutineScope {
                    val activeClients = Collections.synchronizedList(mutableListOf<Socket>())
                    val monitorJob = launch(Dispatchers.IO) {
                        var prevBytes = 0L
                        var prevNs = System.nanoTime()
                        while (isActive && System.currentTimeMillis() < deadlineMs) {
                            delay(500L)
                            val nowNs = System.nanoTime()
                            val curBytes = totalBytes.get()
                            val dtSec = ((nowNs - prevNs) / 1_000_000_000.0).coerceAtLeast(0.1)
                            val instantMbps = ((curBytes - prevBytes) * 8.0 / 1_000_000.0) / dtSec
                            if (curBytes > 0L) samples += instantMbps
                            prevBytes = curBytes
                            prevNs = nowNs

                            val startData = firstDataNs.get()
                            val elapsed = if (startData > 0L) ((nowNs - startData) / 1_000_000_000.0).coerceAtLeast(0.1) else 0.0
                            val avgMbps = if (elapsed > 0.0) (curBytes * 8.0 / 1_000_000.0) / elapsed else 0.0
                            onProgress(
                                LanBenchmarkResult(
                                    isServer = true,
                                    peerAddress = peerIpRef.get(),
                                    port = safePort,
                                    streams = activeClients.size.coerceAtLeast(1),
                                    throughputMbps = avgMbps,
                                    peakMbps = samples.maxOrNull() ?: avgMbps,
                                    totalBytes = curBytes,
                                    elapsedSec = elapsed,
                                    samplesMbps = samples.toList(),
                                    isRunning = true
                                )
                            )
                        }
                    }

                    val clientJobs = mutableListOf<kotlinx.coroutines.Job>()
                    try {
                        while (isActive && System.currentTimeMillis() < deadlineMs) {
                            val client = runCatching { server.accept() }.getOrNull() ?: continue
                            activeClients += client
                            val curActive = activeClients.size
                            peakStreams.updateAndGet { maxOf(it, curActive) }
                            client.inetAddress?.hostAddress?.let { peerIpRef.set(it) }
                            firstDataNs.compareAndSet(0L, System.nanoTime())
                            clientJobs += launch(Dispatchers.IO) {
                                val buf = ByteArray(65_536)
                                try {
                                    client.use { sock ->
                                        sock.soTimeout = 2_000
                                        val inp = sock.getInputStream()
                                        while (isActive && System.currentTimeMillis() < deadlineMs) {
                                            val n = inp.read(buf)
                                            if (n <= 0) break
                                            totalBytes.addAndGet(n.toLong())
                                        }
                                    }
                                } catch (ce: CancellationException) {
                                    throw ce
                                } catch (_: Exception) {
                                    // Peer closed or timed out
                                } finally {
                                    activeClients.remove(client)
                                }
                            }
                        }
                    } finally {
                        activeClients.toList().forEach { runCatching { it.close() } }
                        clientJobs.forEach { it.cancel() }
                        monitorJob.cancelAndJoin()
                    }
                }
            }
            val startData = firstDataNs.get()
            val elapsed = if (startData > 0L) ((System.nanoTime() - startData) / 1_000_000_000.0).coerceAtLeast(0.1) else 0.0
            val bytes = totalBytes.get()
            val avgMbps = if (elapsed > 0.0) (bytes * 8.0 / 1_000_000.0) / elapsed else 0.0
            val res = LanBenchmarkResult(
                isServer = true,
                peerAddress = peerIpRef.get(),
                port = safePort,
                streams = peakStreams.get(),
                throughputMbps = avgMbps,
                peakMbps = maxOf(avgMbps, samples.maxOrNull() ?: 0.0),
                totalBytes = bytes,
                elapsedSec = elapsed,
                samplesMbps = samples.toList(),
                isRunning = false
            )
            onProgress(res)
            res
        } catch (ce: CancellationException) {
            throw ce
        } catch (ex: Exception) {
            LanBenchmarkResult(true, peerIpRef.get(), safePort, 1, 0.0, 0.0, 0L, 0.0, isRunning = false, error = ex.message ?: "Bind error")
        }
    }

    /**
     * Sanitizes an RDAP query (strips URL scheme, path, `:port`, and IPv6 `[...]` brackets)
     * and classifies it strictly as `"IP"` (IPv4 or IPv6) or `"DOMAIN"`.
     */
    internal fun normalizeRdapQuery(queryInput: String): Pair<String, String> {
        val (host, _) = parseHostAndPort(queryInput.trim().substringBefore(" "), defaultPort = 443)
        val clean = host.trim().trimEnd('.')
        val isIpv4 = clean.matches(Regex("""^\d{1,3}(\.\d{1,3}){3}$"""))
        val isIpv6 = clean.count { it == ':' } >= 2 && clean.matches(Regex("""^[0-9a-fA-F:.]+$"""))
        val type = if (isIpv4 || isIpv6) "IP" else "DOMAIN"
        return clean to type
    }

    /**
     * Keyless RDAP / WHOIS lookup for domains (`example.com`) and IPv4/IPv6 addresses (`1.1.1.1`, `2606:4700:4700::1111`).
     */
    suspend fun lookupRdap(queryInput: String): RdapLookupResult = withContext(Dispatchers.IO) {
        val (clean, type) = normalizeRdapQuery(queryInput)
        if (clean.isBlank()) {
            return@withContext RdapLookupResult(queryInput, "DOMAIN", error = "Enter a domain or IP address")
        }
        val pathSegment = if (type == "IP") clean else URLEncoder.encode(clean, "UTF-8")
        var currentUrl = if (type == "IP") "https://rdap.org/ip/$pathSegment" else "https://rdap.org/domain/$pathSegment"

        runCatching {
            // Follow up to 5 HTTP redirects manually (handles cross-host / scheme redirects reliably)
            for (hop in 0..5) {
                val conn = (URL(currentUrl).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    instanceFollowRedirects = false
                    connectTimeout = 6_000
                    readTimeout = 6_000
                    setRequestProperty("Accept", "application/rdap+json, application/json")
                    setRequestProperty("User-Agent", "WiCellLog/2.0")
                }
                try {
                    val code = conn.responseCode
                    if (code in listOf(301, 302, 303, 307, 308)) {
                        val location = conn.getHeaderField("Location")
                            ?: return@runCatching RdapLookupResult(clean, type, error = "RDAP redirect missing Location")
                        currentUrl = URL(URL(currentUrl), location).toString()
                        continue
                    }
                    if (code !in 200..299) {
                        return@runCatching RdapLookupResult(clean, type, error = "RDAP HTTP $code")
                    }
                    val body = conn.inputStream.bufferedReader().use { it.readText() }
                    return@runCatching ProDiagnosticsParser.parseRdapJson(clean, type, body)
                } finally {
                    conn.disconnect()
                }
            }
            RdapLookupResult(clean, type, error = "Too many RDAP redirects")
        }.getOrElse { ex ->
            RdapLookupResult(clean, type, error = ex.message ?: "RDAP lookup failed")
        }
    }

    /**
     * Probes a single watched host via explicit TCP port (when [port] > 0) or ICMP+TCP ping fallback.
     * Returns `(isUp, rttMs)`.
     */
    suspend fun probeWatchedHost(host: String, port: Int): Pair<Boolean, Double?> = withContext(Dispatchers.IO) {
        if (port in 1..65535) {
            val startNs = System.nanoTime()
            val ok = runCatching {
                Socket().use { s ->
                    s.connect(InetSocketAddress(host.trim(), port), 1_800)
                    true
                }
            }.getOrDefault(false)
            val rtt = if (ok) ((System.nanoTime() - startNs) / 1_000_000.0).coerceAtLeast(0.5) else null
            ok to rtt
        } else {
            val sample = baseDiagnostics.pingOnce(host, seq = 1, timeoutMs = 1_500)
            sample.success to sample.rttMs
        }
    }
}
