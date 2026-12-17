package com.wicelllog.analyzer.network

import android.net.TrafficStats
import com.wicelllog.analyzer.data.model.BottleneckResult
import com.wicelllog.analyzer.data.model.DnsBenchmarkResult
import com.wicelllog.analyzer.data.model.PingSample
import com.wicelllog.analyzer.data.model.PortScanResult
import com.wicelllog.analyzer.data.model.PublicIpInfo
import com.wicelllog.analyzer.data.model.ThroughputPoint
import com.wicelllog.analyzer.domain.NetworkPortCatalog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.util.Locale
import java.util.concurrent.ThreadLocalRandom
import java.util.concurrent.atomic.AtomicInteger

/**
 * Non-root Network Diagnostics Suite:
 * - Concurrent TCP Port Scanner with HTTP/SSH Banner Grabber
 * - ICMP + TCP Fallback Ping Probe
 * - Local Gateway vs WAN Bottleneck Isolator
 * - Real UDP Wire-Level DNS Resolver Latency Benchmark (System, 1.1.1.1, 8.8.8.8, 9.9.9.9)
 * - Wake-on-LAN Magic Packet Sender
 * - TrafficStats Live Throughput Sampler
 * - Opt-in On-Demand Public IP / ISP Checker
 */
class NetworkDiagnosticsEngine {

    private var prevRxBytes: Long = -1L
    private var prevTxBytes: Long = -1L
    private var prevTrafficTimeMs: Long = 0L

    @Synchronized
    fun sampleThroughput(): ThroughputPoint {
        val now = System.currentTimeMillis()
        val rx = TrafficStats.getTotalRxBytes()
        val tx = TrafficStats.getTotalTxBytes()

        if (rx == TrafficStats.UNSUPPORTED.toLong() || tx == TrafficStats.UNSUPPORTED.toLong()) {
            return ThroughputPoint(0.0, 0.0, now)
        }
        if (prevRxBytes < 0L || prevTrafficTimeMs <= 0L) {
            prevRxBytes = rx
            prevTxBytes = tx
            prevTrafficTimeMs = now
            return ThroughputPoint(0.0, 0.0, now)
        }

        val elapsedSec = ((now - prevTrafficTimeMs) / 1000.0).coerceAtLeast(0.2)
        val rxKbps = (((rx - prevRxBytes).coerceAtLeast(0L) * 8.0) / 1000.0) / elapsedSec
        val txKbps = (((tx - prevTxBytes).coerceAtLeast(0L) * 8.0) / 1000.0) / elapsedSec
        prevRxBytes = rx
        prevTxBytes = tx
        prevTrafficTimeMs = now
        return ThroughputPoint(rxKbps, txKbps, now)
    }

    suspend fun scanPorts(
        targetHost: String,
        ports: List<Int>,
        timeoutMs: Int = 350,
        grabBanners: Boolean = true,
        onProgress: (Float) -> Unit = {}
    ): List<PortScanResult> = withContext(Dispatchers.IO) {
        if (targetHost.isBlank() || ports.isEmpty()) return@withContext emptyList()
        val resolvedIp = runCatching { InetAddress.getByName(targetHost.trim()).hostAddress }.getOrNull()
            ?: return@withContext emptyList()

        val semaphore = Semaphore(48)
        val completed = AtomicInteger(0)
        val total = ports.size.coerceAtLeast(1)

        val openResults = coroutineScope {
            ports.map { port ->
                async {
                    semaphore.withPermit {
                        val res = probeTcpPort(resolvedIp, port, timeoutMs, grabBanners)
                        val done = completed.incrementAndGet()
                        onProgress(done.toFloat() / total.toFloat())
                        res
                    }
                }
            }.awaitAll().filterNotNull()
        }

        openResults.sortedBy { it.port }
    }

    private fun probeTcpPort(
        ip: String,
        port: Int,
        timeoutMs: Int,
        grabBanner: Boolean
    ): PortScanResult? {
        val startNs = System.nanoTime()
        return runCatching {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(ip, port), timeoutMs)
                val latency = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
                val banner = if (grabBanner) readBanner(socket, port, ip) else ""
                PortScanResult(
                    port = port,
                    isOpen = true,
                    serviceName = NetworkPortCatalog.serviceName(port),
                    latencyMs = latency,
                    banner = banner
                )
            }
        }.getOrNull()
    }

    private fun readBanner(socket: Socket, port: Int, host: String): String =
        runCatching {
            socket.soTimeout = 350
            if (port in setOf(80, 8000, 8080, 8081, 8123, 8888, 9000)) {
                val req = "HEAD / HTTP/1.0\r\nHost: $host\r\n\r\n"
                socket.getOutputStream().write(req.toByteArray(Charsets.US_ASCII))
                socket.getOutputStream().flush()
            }
            val buf = ByteArray(256)
            val n = socket.getInputStream().read(buf)
            if (n <= 0) return ""
            val text = String(buf, 0, n, Charsets.UTF_8)
                .replace("\r", "")
                .lines()
                .firstOrNull { it.startsWith("Server:", ignoreCase = true) || it.startsWith("SSH-") || it.startsWith("HTTP/") || it.isNotBlank() }
                .orEmpty()
                .trim()
            text.take(72)
        }.getOrDefault("")

    suspend fun pingOnce(target: String, seq: Int, timeoutMs: Int = 1500): PingSample =
        withContext(Dispatchers.IO) {
            val addr = runCatching { InetAddress.getByName(target.trim()) }.getOrNull()
                ?: return@withContext PingSample(sequence = seq, success = false, rttMs = null)

            // Time ICMP independently from DNS resolution
            val icmpStartNs = System.nanoTime()
            val icmpOk = runCatching { addr.isReachable(timeoutMs) }.getOrDefault(false)
            if (icmpOk) {
                val rttMs = ((System.nanoTime() - icmpStartNs) / 1_000_000.0).coerceAtLeast(0.1)
                return@withContext PingSample(sequence = seq, success = true, rttMs = rttMs)
            }

            // Fallback TCP handshake probe timed individually per port so ICMP timeout is never added to RTT
            val tcpTimeout = (timeoutMs / 2).coerceAtLeast(300)
            for (port in listOf(443, 80, 53)) {
                val tcpStartNs = System.nanoTime()
                val tcpOk = runCatching {
                    Socket().use { it.connect(InetSocketAddress(addr, port), tcpTimeout) }
                    true
                }.getOrDefault(false)
                if (tcpOk) {
                    val rttMs = ((System.nanoTime() - tcpStartNs) / 1_000_000.0).coerceAtLeast(0.1)
                    return@withContext PingSample(sequence = seq, success = true, rttMs = rttMs)
                }
            }

            PingSample(sequence = seq, success = false, rttMs = null)
        }

    /**
     * Separates local Wi-Fi/Router latency from WAN/ISP latency to pinpoint lag causes.
     */
    suspend fun diagnoseLocalVsWanBottleneck(gatewayIp: String, wanTarget: String = "1.1.1.1"): BottleneckResult =
        withContext(Dispatchers.IO) {
            val gwSamples = if (gatewayIp.isNotBlank()) {
                (1..4).map { pingOnce(gatewayIp, it, timeoutMs = 1000) }
            } else {
                emptyList()
            }
            val wanSamples = (1..4).map { pingOnce(wanTarget, it, timeoutMs = 1500) }

            val gwAvg = gwSamples.mapNotNull { it.rttMs }.takeIf { it.isNotEmpty() }?.average()
            val wanAvg = wanSamples.mapNotNull { it.rttMs }.takeIf { it.isNotEmpty() }?.average()

            val (verdict, isLocal) = when {
                gatewayIp.isBlank() -> "No Wi-Fi Gateway — measuring direct cellular WAN (${wanAvg?.let { "%.1f ms".format(Locale.US, it) } ?: "unreachable"})" to false
                gwAvg == null -> "Local router unreachable — check Wi-Fi link or AP congestion" to true
                wanAvg == null -> "Router responds (${"%.1f".format(Locale.US, gwAvg)} ms) but WAN is down — ISP / modem issue" to false
                gwAvg > 25.0 && gwAvg > wanAvg * 0.45 -> "High local Wi-Fi latency (${"%.1f".format(Locale.US, gwAvg)} ms to router) — Wi-Fi interference / weak signal" to true
                wanAvg - gwAvg > 60.0 -> "Clean Wi-Fi (${"%.1f".format(Locale.US, gwAvg)} ms), slow WAN (${"%.1f".format(Locale.US, wanAvg)} ms) — ISP / backhaul lag" to false
                else -> "Healthy path: Local ${"%.1f".format(Locale.US, gwAvg)} ms • WAN ${"%.1f".format(Locale.US, wanAvg)} ms" to false
            }

            BottleneckResult(
                gatewayIp = gatewayIp,
                gatewayAvgMs = gwAvg,
                wanTarget = wanTarget,
                wanAvgMs = wanAvg,
                verdict = verdict,
                isLocalBottleneck = isLocal
            )
        }

    /**
     * Benchmarks System DNS and major public resolvers via raw UDP port-53 A-record queries.
     */
    suspend fun benchmarkDnsResolvers(domain: String = "example.com"): List<DnsBenchmarkResult> =
        withContext(Dispatchers.IO) {
            val cleanDomain = domain.trim().ifBlank { "example.com" }
            val results = mutableListOf<DnsBenchmarkResult>()

            // System DNS
            val sysStart = System.nanoTime()
            val sysIp = runCatching { InetAddress.getByName(cleanDomain).hostAddress }.getOrNull()
            val sysMs = ((System.nanoTime() - sysStart) / 1_000_000L).coerceAtLeast(1L)
            results += DnsBenchmarkResult(
                resolverName = "System DNS",
                resolverIp = "Auto",
                domain = cleanDomain,
                resolvedIp = sysIp,
                latencyMs = if (sysIp != null) sysMs else null,
                success = sysIp != null
            )

            val resolvers = listOf(
                "Cloudflare" to "1.1.1.1",
                "Google DNS" to "8.8.8.8",
                "Quad9" to "9.9.9.9",
                "AdGuard" to "94.140.14.14"
            )

            for ((name, serverIp) in resolvers) {
                val startNs = System.nanoTime()
                val resolved = queryUdpDnsARecord(serverIp, cleanDomain, timeoutMs = 2000)
                val elapsed = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
                results += DnsBenchmarkResult(
                    resolverName = name,
                    resolverIp = serverIp,
                    domain = cleanDomain,
                    resolvedIp = resolved,
                    latencyMs = if (resolved != null) elapsed else null,
                    success = resolved != null
                )
            }

            results.sortedWith(compareByDescending<DnsBenchmarkResult> { it.success }.thenBy { it.latencyMs ?: Long.MAX_VALUE })
        }

    private fun queryUdpDnsARecord(dnsServerIp: String, domain: String, timeoutMs: Int): String? =
        runCatching {
            val labels = domain.trim().trimEnd('.').split(".").filter { it.isNotEmpty() }
            if (labels.isEmpty() || labels.any { it.toByteArray(Charsets.US_ASCII).size !in 1..63 }) {
                return null
            }
            val txId = ThreadLocalRandom.current().nextInt(1, 0xFFFF)
            val baos = ByteArrayOutputStream()
            val dos = DataOutputStream(baos)
            dos.writeShort(txId)   // Random Tx ID
            dos.writeShort(0x0100) // Standard query, RD=1
            dos.writeShort(1)      // QDCOUNT=1
            dos.writeShort(0)      // ANCOUNT
            dos.writeShort(0)      // NSCOUNT
            dos.writeShort(0)      // ARCOUNT
            for (label in labels) {
                val bytes = label.toByteArray(Charsets.US_ASCII)
                dos.writeByte(bytes.size)
                dos.write(bytes)
            }
            dos.writeByte(0)       // Root terminator
            dos.writeShort(1)      // QTYPE = A
            dos.writeShort(1)      // QCLASS = IN
            val query = baos.toByteArray()

            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                val addr = InetAddress.getByName(dnsServerIp)
                socket.send(DatagramPacket(query, query.size, addr, 53))
                val respBuf = ByteArray(512)
                val respPacket = DatagramPacket(respBuf, respBuf.size)
                socket.receive(respPacket)
                extractFirstIpv4FromDnsResponse(respPacket.data, respPacket.length, expectedTxId = txId)
            }
        }.getOrNull()

    /**
     * Parses a wire-format RFC 1035 DNS response and extracts the first IPv4 (TYPE A) answer record.
     * Supports full label sequences, compression pointers (0xC0xx), and mixed label+pointer names.
     */
    internal fun extractFirstIpv4FromDnsResponse(
        data: ByteArray,
        length: Int,
        expectedTxId: Int? = null
    ): String? {
        if (length < 12) return null
        if (expectedTxId != null) {
            val respTxId = ((data[0].toInt() and 0xFF) shl 8) or (data[1].toInt() and 0xFF)
            if (respTxId != expectedTxId) return null
        }
        val qdCount = ((data[4].toInt() and 0xFF) shl 8) or (data[5].toInt() and 0xFF)
        val anCount = ((data[6].toInt() and 0xFF) shl 8) or (data[7].toInt() and 0xFF)
        if (anCount <= 0) return null

        fun skipDnsName(startPos: Int): Int {
            var pos = startPos
            var safety = 0
            while (pos < length && safety < 128) {
                safety++
                val len = data[pos].toInt() and 0xFF
                if (len == 0) return pos + 1
                if ((len and 0xC0) == 0xC0) {
                    return if (pos + 2 <= length) pos + 2 else length
                }
                pos += 1 + len
            }
            return length
        }

        var pos = 12
        for (q in 0 until qdCount) {
            pos = skipDnsName(pos)
            pos += 4 // QTYPE + QCLASS
            if (pos > length) return null
        }

        // Parse answer records looking for TYPE A (1) with RDLENGTH 4
        for (i in 0 until anCount) {
            if (pos >= length) break
            pos = skipDnsName(pos)
            if (pos + 10 > length) break
            val type = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
            val rdLength = ((data[pos + 8].toInt() and 0xFF) shl 8) or (data[pos + 9].toInt() and 0xFF)
            pos += 10
            if (type == 1 && rdLength == 4 && pos + 4 <= length) {
                return "${data[pos].toInt() and 0xFF}.${data[pos + 1].toInt() and 0xFF}.${data[pos + 2].toInt() and 0xFF}.${data[pos + 3].toInt() and 0xFF}"
            }
            pos += rdLength
        }
        return null
    }

    suspend fun sendWakeOnLan(
        macAddress: String,
        broadcastIp: String = "255.255.255.255",
        port: Int = 9
    ): Boolean = withContext(Dispatchers.IO) {
        val packetBytes = NetworkPortCatalog.buildWolMagicPacket(macAddress) ?: return@withContext false
        runCatching {
            DatagramSocket().use { socket ->
                socket.broadcast = true
                val addr = InetAddress.getByName(broadcastIp.trim().ifBlank { "255.255.255.255" })
                val dp = DatagramPacket(packetBytes, packetBytes.size, addr, port.coerceIn(1, 65535))
                socket.send(dp)
            }
            true
        }.getOrDefault(false)
    }

    /**
     * Explicitly user-triggered public IP & ISP check. Never called in background.
     */
    suspend fun fetchPublicIpInfo(): PublicIpInfo = withContext(Dispatchers.IO) {
        runCatching {
            val conn = (URL("https://ipwho.is/").openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 5_000
                readTimeout = 5_000
                setRequestProperty("User-Agent", "WiCellLog/1.0")
            }
            if (conn.responseCode !in 200..299) {
                conn.disconnect()
                return@runCatching PublicIpInfo("", error = "HTTP ${conn.responseCode}")
            }
            val body = conn.inputStream.bufferedReader().use { it.readText() }
            conn.disconnect()
            if (Regex(""""success"\s*:\s*false""").containsMatchIn(body)) {
                val msg = Regex(""""message"\s*:\s*"([^"]+)"""").find(body)?.groupValues?.get(1) ?: "Lookup rejected"
                return@runCatching PublicIpInfo("", error = msg)
            }
            val ip = Regex(""""ip"\s*:\s*"([^"]+)"""").find(body)?.groupValues?.get(1).orEmpty()
            val country = Regex(""""country"\s*:\s*"([^"]+)"""").find(body)?.groupValues?.get(1).orEmpty()
            val city = Regex(""""city"\s*:\s*"([^"]+)"""").find(body)?.groupValues?.get(1).orEmpty()
            val isp = Regex(""""isp"\s*:\s*"([^"]+)"""").find(body)?.groupValues?.get(1)
                ?: Regex(""""org"\s*:\s*"([^"]+)"""").find(body)?.groupValues?.get(1).orEmpty()
            if (ip.isBlank()) PublicIpInfo("", error = "Could not parse public IP response")
            else PublicIpInfo(ip = ip, ispOrOrg = isp, country = country, city = city)
        }.getOrElse { ex ->
            PublicIpInfo("", error = ex.message ?: "Network error")
        }
    }
}
