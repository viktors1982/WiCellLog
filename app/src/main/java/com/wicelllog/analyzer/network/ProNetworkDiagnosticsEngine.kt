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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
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
                            val conn = (URL("https://speed.cloudflare.com/__down?bytes=15000000").openConnection() as HttpsURLConnection).apply {
                                requestMethod = "GET"
                                connectTimeout = 3_500
                                readTimeout = 3_500
                                setRequestProperty("User-Agent", "WiCellLog/2.0")
                            }
                            try {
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
            probeJob.cancel()
        }

        val dlElapsedSec = ((System.nanoTime() - dlStartNs) / 1_000_000_000.0).coerceAtLeast(0.3)
        val finalDlMbps = (dlBytes.get() * 8.0 / 1_000_000.0) / dlElapsedSec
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

            val streamJobs = List(2) {
                launch(Dispatchers.IO) {
                    while (isActive && System.currentTimeMillis() < ulDeadlineMs) {
                        runCatching {
                            val chunkSize = 2_097_152 // 2 MB POST burst
                            val conn = (URL("https://speed.cloudflare.com/__up").openConnection() as HttpsURLConnection).apply {
                                requestMethod = "POST"
                                doOutput = true
                                connectTimeout = 3_500
                                readTimeout = 3_500
                                setFixedLengthStreamingMode(chunkSize)
                                setRequestProperty("Content-Type", "application/octet-stream")
                                setRequestProperty("User-Agent", "WiCellLog/2.0")
                            }
                            try {
                                conn.outputStream.use { out ->
                                    var remaining = chunkSize
                                    while (remaining > 0 && isActive && System.currentTimeMillis() < ulDeadlineMs) {
                                        val toWrite = minOf(remaining, payloadChunk.size)
                                        out.write(payloadChunk, 0, toWrite)
                                        ulBytes.addAndGet(toWrite.toLong())
                                        remaining -= toWrite
                                    }
                                    out.flush()
                                }
                                runCatching { conn.responseCode }
                            } finally {
                                conn.disconnect()
                            }
                        }
                    }
                }
            }
            streamJobs.forEach { it.join() }
            probeJob.cancel()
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
            requestMethod = "HEAD"
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            useCaches = false
            setRequestProperty("User-Agent", "WiCellLog/2.0")
        }
        try {
            val code = conn.responseCode
            if (code in 200..399) {
                ((System.nanoTime() - startNs) / 1_000_000.0).coerceAtLeast(0.5)
            } else {
                null
            }
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    /**
     * Non-root Hop-by-Hop Traceroute using Android's `/system/bin/ping -c 1 -t <ttl> -W 2`.
     */
    suspend fun runTraceroute(
        targetHost: String,
        maxHops: Int = 24,
        onHop: (TracerouteHop) -> Unit
    ): List<TracerouteHop> = withContext(Dispatchers.IO) {
        val clean = targetHost.trim().ifBlank { "1.1.1.1" }
        val resolvedAddr = runCatching { InetAddress.getByName(clean) }.getOrNull() ?: return@withContext emptyList()
        val targetIp = resolvedAddr.hostAddress.orEmpty()
        if (targetIp.isBlank()) return@withContext emptyList()

        val hops = mutableListOf<TracerouteHop>()
        var consecutiveTimeouts = 0

        for (ttl in 1..maxHops.coerceIn(1, 30)) {
            if (!currentCoroutineContext().isActive) break
            val startNs = System.nanoTime()
            val output = executePingCommand(listOf("-c", "1", "-t", ttl.toString(), "-W", "2", targetIp))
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
     * IPv4 MTU = ICMP payload + 28 bytes (20 IP + 8 ICMP header).
     */
    suspend fun discoverPathMtu(
        targetHost: String,
        onStep: (MtuProbeStep) -> Unit = {}
    ): MtuDiscoveryResult = withContext(Dispatchers.IO) {
        val clean = targetHost.trim().ifBlank { "1.1.1.1" }
        val targetIp = runCatching { InetAddress.getByName(clean).hostAddress }.getOrNull()
            ?: return@withContext MtuDiscoveryResult(clean, error = "Cannot resolve host")

        val steps = mutableListOf<MtuProbeStep>()

        fun probePayload(payload: Int): Boolean {
            val out = executePingCommand(listOf("-c", "1", "-M", "do", "-s", payload.toString(), "-W", "2", targetIp))
            val ok = out.contains("bytes from", ignoreCase = true) && !out.contains("Frag needed", ignoreCase = true) &&
                !out.contains("Message too long", ignoreCase = true)
            val step = MtuProbeStep(payloadBytes = payload, mtuBytes = payload + 28, success = ok)
            steps += step
            onStep(step)
            return ok
        }

        // Verify baseline reachability at minimum 576 MTU (payload 548)
        if (!probePayload(548)) {
            return@withContext MtuDiscoveryResult(
                target = clean,
                steps = steps,
                error = "ICMP blocked or host unreachable"
            )
        }

        // Fast-path test standard 1500 Ethernet MTU (payload 1472)
        if (probePayload(1472)) {
            return@withContext MtuDiscoveryResult(target = clean, optimalMtu = 1500, steps = steps)
        }

        // Binary search between 548 and 1471
        var low = 548
        var high = 1471
        while (low < high && currentCoroutineContext().isActive) {
            val mid = (low + high + 1) / 2
            if (probePayload(mid)) {
                low = mid
            } else {
                high = mid - 1
            }
        }
        MtuDiscoveryResult(target = clean, optimalMtu = low + 28, steps = steps)
    }

    private fun executePingCommand(args: List<String>): String {
        val candidates = listOf("/system/bin/ping", "ping")
        for (bin in candidates) {
            val res = runCatching {
                val proc = ProcessBuilder(listOf(bin) + args)
                    .redirectErrorStream(true)
                    .start()
                val finished = proc.waitFor(3_000L, TimeUnit.MILLISECONDS)
                val out = BufferedReader(InputStreamReader(proc.inputStream)).use { it.readText() }
                if (!finished) proc.destroyForcibly()
                out
            }.getOrNull()
            if (res != null) return res
        }
        return ""
    }

    /**
     * Connects via SNI-enabled SSLSocket + HTTPS HEAD to inspect TLS protocol, cipher suite,
     * X.509 certificate chain/expiry/SHA-256 fingerprint, and HTTP security headers (HSTS/CSP/XFO).
     */
    suspend fun inspectTlsAndHttp(hostInput: String, port: Int = 443): TlsInspectionResult =
        withContext(Dispatchers.IO) {
            val cleanHost = hostInput.trim()
                .removePrefix("https://")
                .removePrefix("http://")
                .substringBefore("/")
                .substringBefore(":")
            if (cleanHost.isBlank()) {
                return@withContext TlsInspectionResult(hostInput, port, error = "Invalid host")
            }

            runCatching {
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val sslSocket = factory.createSocket() as SSLSocket
                sslSocket.use { sock ->
                    val params = sock.sslParameters
                    runCatching { params.serverNames = listOf(SNIHostName(cleanHost)) }
                    sock.sslParameters = params
                    sock.connect(InetSocketAddress(cleanHost, port.coerceIn(1, 65535)), 5_000)
                    sock.soTimeout = 5_000
                    sock.startHandshake()

                    val session = sock.session
                    val protocol = session.protocol.orEmpty()
                    val cipher = session.cipherSuite.orEmpty()
                    val cert = session.peerCertificates.firstOrNull() as? X509Certificate
                        ?: return@runCatching TlsInspectionResult(cleanHost, port, error = "No X.509 peer certificate")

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
                    val daysLeft = (validUntil - nowMs) / 86_400_000L

                    // Lightweight HTTPS HEAD to inspect HTTP security headers
                    var httpCode: Int? = null
                    var serverHdr = ""
                    var hasHsts = false
                    var hasCsp = false
                    var hasXfo = false
                    runCatching {
                        val url = if (port == 443) "https://$cleanHost/" else "https://$cleanHost:$port/"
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
                        port = port,
                        tlsProtocol = protocol,
                        cipherSuite = cipher,
                        subjectCn = subjectCn,
                        issuerCn = issuerCn,
                        sanDomains = sans,
                        sha256Fingerprint = sha256,
                        validFromMs = validFrom,
                        validUntilMs = validUntil,
                        daysUntilExpiry = daysLeft,
                        isExpired = daysLeft < 0L,
                        isExpiringSoon = daysLeft in 0L..29L,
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
                TlsInspectionResult(cleanHost, port, error = ex.message ?: "TLS handshake failed")
            }
        }

    private fun extractCn(dn: String): String =
        Regex("""CN=([^,]+)""", RegexOption.IGNORE_CASE).find(dn)?.groupValues?.get(1)?.trim() ?: dn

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
        val privateHopCount = earlyHops.count { it.isPrivate }
        val doubleNat = privateHopCount >= 2

        val verdict = when {
            activeNet == null -> NatVerdict.OFFLINE
            isCaptive -> NatVerdict.CAPTIVE_PORTAL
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
     * Scans the local gateway router for exposed legacy/risky ports (Telnet, FTP, SMB, UPnP, TR-069, WinBox, SNMP)
     * and combines with Wi-Fi security & WPS status into a 0–100 Router Security Audit.
     */
    suspend fun auditRouterSecurity(
        gatewayIp: String,
        wifiSecurityLabel: String,
        hasWps: Boolean
    ): RouterSecurityAudit = withContext(Dispatchers.IO) {
        val target = gatewayIp.trim()
        val riskyPorts = listOf(21, 22, 23, 53, 80, 161, 443, 445, 1900, 5000, 7547, 8291, 49152)
        val openPorts = if (target.isNotBlank()) {
            coroutineScope {
                riskyPorts.map { port ->
                    async {
                        val open = runCatching {
                            Socket().use { s ->
                                s.connect(InetSocketAddress(target, port), 350)
                                true
                            }
                        }.getOrDefault(false)
                        if (open) port else null
                    }
                }.awaitAll().filterNotNull()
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
        var firstError: String? = null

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
                        if (firstError == null) firstError = ex.message ?: "Connection refused"
                    }
                }
            }
            workers.forEach { it.join() }
            monitorJob.cancel()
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
            error = if (bytes == 0L) firstError ?: "No data transferred" else null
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
        var peerIp = "Listening :$safePort"
        var firstDataNs = 0L
        val deadlineMs = System.currentTimeMillis() + listenDurationSec.coerceIn(3, 60) * 1_000L

        runCatching {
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

                            val elapsed = if (firstDataNs > 0L) ((nowNs - firstDataNs) / 1_000_000_000.0).coerceAtLeast(0.1) else 0.0
                            val avgMbps = if (elapsed > 0.0) (curBytes * 8.0 / 1_000_000.0) / elapsed else 0.0
                            onProgress(
                                LanBenchmarkResult(
                                    isServer = true,
                                    peerAddress = peerIp,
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
                    while (isActive && System.currentTimeMillis() < deadlineMs) {
                        val client = runCatching { server.accept() }.getOrNull() ?: continue
                        activeClients += client
                        peerIp = client.inetAddress?.hostAddress ?: peerIp
                        if (firstDataNs == 0L) firstDataNs = System.nanoTime()
                        clientJobs += launch(Dispatchers.IO) {
                            val buf = ByteArray(65_536)
                            runCatching {
                                client.use { sock ->
                                    sock.soTimeout = 2_000
                                    val inp = sock.getInputStream()
                                    while (isActive && System.currentTimeMillis() < deadlineMs) {
                                        val n = inp.read(buf)
                                        if (n <= 0) break
                                        totalBytes.addAndGet(n.toLong())
                                    }
                                }
                            }
                            activeClients.remove(client)
                        }
                    }
                    activeClients.toList().forEach { runCatching { it.close() } }
                    clientJobs.forEach { it.cancel() }
                    monitorJob.cancel()
                }
            }
            val elapsed = if (firstDataNs > 0L) ((System.nanoTime() - firstDataNs) / 1_000_000_000.0).coerceAtLeast(0.1) else 0.0
            val bytes = totalBytes.get()
            val avgMbps = if (elapsed > 0.0) (bytes * 8.0 / 1_000_000.0) / elapsed else 0.0
            val res = LanBenchmarkResult(
                isServer = true,
                peerAddress = peerIp,
                port = safePort,
                streams = 1,
                throughputMbps = avgMbps,
                peakMbps = maxOf(avgMbps, samples.maxOrNull() ?: 0.0),
                totalBytes = bytes,
                elapsedSec = elapsed,
                samplesMbps = samples.toList(),
                isRunning = false
            )
            onProgress(res)
            res
        }.getOrElse { ex ->
            LanBenchmarkResult(true, peerIp, safePort, 1, 0.0, 0.0, 0L, 0.0, isRunning = false, error = ex.message ?: "Bind error")
        }
    }

    /**
     * Keyless RDAP / WHOIS lookup for domains (`example.com`) and IPv4/IPv6 addresses (`1.1.1.1`).
     */
    suspend fun lookupRdap(queryInput: String): RdapLookupResult = withContext(Dispatchers.IO) {
        val clean = queryInput.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore("/")
            .substringBefore(" ")
        if (clean.isBlank()) {
            return@withContext RdapLookupResult(queryInput, "DOMAIN", error = "Enter a domain or IP address")
        }
        val isIp = clean.matches(Regex("""^\d{1,3}(\.\d{1,3}){3}$""")) || clean.contains(":")
        val type = if (isIp) "IP" else "DOMAIN"
        val endpoint = if (isIp) "https://rdap.org/ip/$clean" else "https://rdap.org/domain/$clean"

        runCatching {
            val conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                instanceFollowRedirects = true
                connectTimeout = 6_000
                readTimeout = 6_000
                setRequestProperty("Accept", "application/rdap+json, application/json")
                setRequestProperty("User-Agent", "WiCellLog/2.0")
            }
            try {
                if (conn.responseCode !in 200..299) {
                    return@runCatching RdapLookupResult(clean, type, error = "RDAP HTTP ${conn.responseCode}")
                }
                val body = conn.inputStream.bufferedReader().use { it.readText() }
                ProDiagnosticsParser.parseRdapJson(clean, type, body)
            } finally {
                conn.disconnect()
            }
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
