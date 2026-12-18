package com.wicelllog.analyzer.network

import com.wicelllog.analyzer.data.model.BgpAsnInfo
import com.wicelllog.analyzer.data.model.BurstMosResult
import com.wicelllog.analyzer.data.model.DnsHijackStatus
import com.wicelllog.analyzer.data.model.DnsInspectResponse
import com.wicelllog.analyzer.data.model.DnsRecordType
import com.wicelllog.analyzer.data.model.DnsSecurityAuditResult
import com.wicelllog.analyzer.data.model.DnsTransportType
import com.wicelllog.analyzer.data.model.DomainEmailAuditResult
import com.wicelllog.analyzer.data.model.EncryptedDnsResult
import com.wicelllog.analyzer.data.model.HttpWaterfallResult
import com.wicelllog.analyzer.data.model.LowLatencyBenchResult
import com.wicelllog.analyzer.data.model.NtpClockResult
import com.wicelllog.analyzer.data.model.StunEndpointMapping
import com.wicelllog.analyzer.data.model.StunNatReport
import com.wicelllog.analyzer.data.model.VoipCodec
import com.wicelllog.analyzer.data.model.WebhookPushResult
import com.wicelllog.analyzer.domain.NetworkPortCatalog
import com.wicelllog.analyzer.domain.RfFrequencyDecoder
import com.wicelllog.analyzer.domain.UltraRfAndCalcEngine
import com.wicelllog.analyzer.domain.WireProtocolCodec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import java.util.Locale
import java.util.concurrent.ThreadLocalRandom
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.random.Random

/**
 * WiCellLog v3.0 Ultra Network Diagnostics Engine:
 * - #47: Android Low-Latency Wi-Fi Lock A/B Latency & Jitter Comparator
 * - #50: Full Wire-Level Multi-Record DNS Inspector (UDP + TCP TC=1 fallback)
 * - #51: Encrypted DNS Transport Benchmark (UDP :53 vs DoT RFC 7858 :853 vs DoH RFC 8484 :443)
 * - #52: DNS Hijacking, Transparent Proxy, DNSSEC Validation & Leak Auditor
 * - #53: Domain & Email Auth Auditor (SPF / DMARC / CAA / MX / DNSSEC)
 * - #54: STUN RFC 5389 / RFC 5780 Gaming NAT Behavior & Type Classifier
 * - #55: 50-Packet Burst Stress & ITU-T G.107 E-Model VoIP MOS Tester
 * - #56: HTTP / HTTPS Socket-Level Timing Waterfall & TTFB Breakdown
 * - #57: NTP (RFC 5905) Stratum & Clock Drift Analyzer
 * - #58: RIPEstat Keyless BGP / ASN Prefix & RPKI Origin Lookup
 * - #66: Opt-In Homelab / Home Assistant JSON Webhook Snapshot Pusher
 */
class UltraNetworkDiagnosticsEngine(
    private val baseDiagnostics: NetworkDiagnosticsEngine
) {

    // ======================== #50: Multi-Record DNS Inspector (UDP + TCP fallback) ========================

    suspend fun queryDnsRecords(
        domainInput: String,
        recordType: DnsRecordType,
        resolverIp: String = "1.1.1.1",
        port: Int = 53,
        qClass: Int = 1,
        timeoutMs: Int = 2_500
    ): DnsInspectResponse = withContext(Dispatchers.IO) {
        val raw = domainInput.trim()
        val effectiveDomain = if (recordType == DnsRecordType.PTR) {
            WireProtocolCodec.toPtrNameIfIp(raw)
        } else {
            raw
        }
        val txId = ThreadLocalRandom.current().nextInt(1, 0xFFFF)
        val query = WireProtocolCodec.buildDnsQuery(
            domain = effectiveDomain,
            qType = recordType.qType,
            txId = txId,
            qClass = qClass,
            enableDnssecEdns0 = (qClass == 1)
        ) ?: return@withContext DnsInspectResponse(
            queryDomain = raw,
            recordType = recordType,
            resolverIp = resolverIp,
            rcode = -1,
            rcodeName = "INVALID",
            isAuthoritative = false,
            isDnssecAuthenticated = false,
            usedTcpFallback = false,
            latencyMs = 0L,
            records = emptyList(),
            error = "Invalid domain name"
        )

        val startNs = System.nanoTime()
        val udpPacket = sendUdpDnsRaw(resolverIp, port, query, txId, timeoutMs)
        var usedTcp = false
        val parsed = if (udpPacket != null && udpPacket.isTruncated) {
            usedTcp = true
            sendTcpDnsRaw(resolverIp, port, query, txId, timeoutMs) ?: udpPacket
        } else {
            udpPacket
        }
        val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)

        if (parsed == null) {
            return@withContext DnsInspectResponse(
                queryDomain = effectiveDomain,
                recordType = recordType,
                resolverIp = resolverIp,
                rcode = -1,
                rcodeName = "TIMEOUT",
                isAuthoritative = false,
                isDnssecAuthenticated = false,
                usedTcpFallback = usedTcp,
                latencyMs = elapsedMs,
                records = emptyList(),
                error = "No response from $resolverIp:$port"
            )
        }

        DnsInspectResponse(
            queryDomain = effectiveDomain,
            recordType = recordType,
            resolverIp = resolverIp,
            rcode = parsed.rcode,
            rcodeName = WireProtocolCodec.rcodeName(parsed.rcode),
            isAuthoritative = parsed.isAuthoritative,
            isDnssecAuthenticated = parsed.isDnssecAuthenticated,
            usedTcpFallback = usedTcp,
            latencyMs = elapsedMs,
            records = parsed.records
        )
    }

    internal fun sendUdpDnsRaw(
        serverIp: String,
        port: Int,
        query: ByteArray,
        expectedTxId: Int,
        timeoutMs: Int
    ): WireProtocolCodec.ParsedDnsPacket? = runCatching {
        DatagramSocket().use { sock ->
            val addr = InetAddress.getByName(serverIp)
            sock.connect(addr, port)
            val deadlineNs = System.nanoTime() + timeoutMs.coerceAtLeast(200) * 1_000_000L
            sock.send(DatagramPacket(query, query.size))
            val buf = ByteArray(2048)
            while (true) {
                val remMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).toInt()
                if (remMs <= 0) return@runCatching null
                sock.soTimeout = remMs
                val dp = DatagramPacket(buf, buf.size)
                sock.receive(dp)
                val parsed = WireProtocolCodec.parseDnsResponse(dp.data, dp.length, expectedTxId)
                if (parsed != null) return@runCatching parsed
            }
            @Suppress("UNREACHABLE_CODE")
            null
        }
    }.getOrNull()

    internal fun sendTcpDnsRaw(
        serverIp: String,
        port: Int,
        query: ByteArray,
        expectedTxId: Int,
        timeoutMs: Int
    ): WireProtocolCodec.ParsedDnsPacket? = runCatching {
        Socket().use { sock ->
            sock.connect(InetSocketAddress(InetAddress.getByName(serverIp), port), timeoutMs)
            sock.soTimeout = timeoutMs
            val dos = DataOutputStream(sock.getOutputStream())
            dos.writeShort(query.size)
            dos.write(query)
            dos.flush()
            val dis = DataInputStream(sock.getInputStream())
            val respLen = dis.readUnsignedShort()
            if (respLen < 12 || respLen > 65_535) return@runCatching null
            val resp = ByteArray(respLen)
            dis.readFully(resp)
            WireProtocolCodec.parseDnsResponse(resp, respLen, expectedTxId)
        }
    }.getOrNull()

    // ======================== #51: Encrypted DNS Benchmark (UDP vs DoT vs DoH) ========================

    internal fun queryDotDns(
        serverIp: String,
        sniHostname: String,
        domain: String,
        qType: Int = DnsRecordType.A.qType,
        port: Int = 853,
        timeoutMs: Int = 3_000
    ): Pair<WireProtocolCodec.ParsedDnsPacket?, Long?> {
        val txId = ThreadLocalRandom.current().nextInt(1, 0xFFFF)
        val query = WireProtocolCodec.buildDnsQuery(domain, qType, txId, enableDnssecEdns0 = true)
            ?: return null to null
        val startNs = System.nanoTime()
        val parsed = runCatching {
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            (factory.createSocket() as SSLSocket).use { sock ->
                val params = sock.sslParameters
                if (sniHostname.isNotBlank()) {
                    runCatching { params.serverNames = listOf(SNIHostName(sniHostname)) }
                }
                sock.sslParameters = params
                sock.connect(InetSocketAddress(InetAddress.getByName(serverIp), port), timeoutMs)
                sock.soTimeout = timeoutMs
                sock.startHandshake()

                // RFC 7858: 2-byte big-endian length prefix followed by wire DNS query
                val dos = DataOutputStream(sock.outputStream)
                dos.writeShort(query.size)
                dos.write(query)
                dos.flush()

                val dis = DataInputStream(sock.inputStream)
                val respLen = dis.readUnsignedShort()
                if (respLen < 12 || respLen > 65_535) return@runCatching null
                val resp = ByteArray(respLen)
                dis.readFully(resp)
                WireProtocolCodec.parseDnsResponse(resp, respLen, txId)
            }
        }.getOrNull()
        val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
        return parsed to (if (parsed != null) elapsedMs else null)
    }

    internal fun queryDohDns(
        dohUrl: String,
        domain: String,
        qType: Int = DnsRecordType.A.qType,
        timeoutMs: Int = 3_500
    ): Pair<WireProtocolCodec.ParsedDnsPacket?, Long?> {
        val txId = ThreadLocalRandom.current().nextInt(1, 0xFFFF)
        val query = WireProtocolCodec.buildDnsQuery(domain, qType, txId, enableDnssecEdns0 = true)
            ?: return null to null
        val startNs = System.nanoTime()
        val parsed = runCatching {
            val conn = (URL(dohUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                useCaches = false
                setRequestProperty("Content-Type", "application/dns-message")
                setRequestProperty("Accept", "application/dns-message")
                setRequestProperty("User-Agent", "WiCellLog/3.0")
            }
            try {
                conn.outputStream.use { it.write(query) }
                if (conn.responseCode !in 200..299) return@runCatching null
                val body = conn.inputStream.use { it.readBytes() }
                WireProtocolCodec.parseDnsResponse(body, body.size, txId)
            } finally {
                conn.disconnect()
            }
        }.getOrNull()
        val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
        return parsed to (if (parsed != null) elapsedMs else null)
    }

    /**
     * Benchmarks UDP :53, DoT (RFC 7858 TLS :853), and DoH (RFC 8484 HTTPS :443) across
     * Cloudflare, Google, Quad9, and AdGuard concurrently.
     */
    suspend fun benchmarkEncryptedDns(domainInput: String = "cloudflare.com"): List<EncryptedDnsResult> =
        withContext(Dispatchers.IO) {
            val domain = domainInput.trim().ifBlank { "cloudflare.com" }
            data class ProviderSpec(val name: String, val ip: String, val dotHost: String, val dohUrl: String)

            val providers = listOf(
                ProviderSpec("Cloudflare", "1.1.1.1", "one.one.one.one", "https://cloudflare-dns.com/dns-query"),
                ProviderSpec("Google", "8.8.8.8", "dns.google", "https://dns.google/dns-query"),
                ProviderSpec("Quad9", "9.9.9.9", "dns.quad9.net", "https://dns.quad9.net/dns-query"),
                ProviderSpec("AdGuard", "94.140.14.14", "dns.adguard-dns.com", "https://dns.adguard-dns.com/dns-query")
            )

            coroutineScope {
                providers.flatMap { p ->
                    listOf(
                        async {
                            val resp = queryDnsRecords(domain, DnsRecordType.A, p.ip, port = 53, timeoutMs = 2_200)
                            val ip = resp.records.firstOrNull { it.type == "A" }?.value
                            EncryptedDnsResult(
                                providerName = p.name,
                                transport = DnsTransportType.UDP_53,
                                endpoint = "${p.ip}:53",
                                dotHostname = p.dotHost,
                                resolvedIp = ip,
                                latencyMs = if (ip != null) resp.latencyMs else null,
                                success = ip != null,
                                dnssecAd = resp.isDnssecAuthenticated
                            )
                        },
                        async {
                            val (pkt, ms) = queryDotDns(p.ip, p.dotHost, domain)
                            val ip = pkt?.records?.firstOrNull { it.type == "A" }?.value
                            EncryptedDnsResult(
                                providerName = p.name,
                                transport = DnsTransportType.DOT_853,
                                endpoint = "${p.dotHost}:853",
                                dotHostname = p.dotHost,
                                resolvedIp = ip,
                                latencyMs = if (ip != null) ms else null,
                                success = ip != null,
                                dnssecAd = pkt?.isDnssecAuthenticated == true
                            )
                        },
                        async {
                            val (pkt, ms) = queryDohDns(p.dohUrl, domain)
                            val ip = pkt?.records?.firstOrNull { it.type == "A" }?.value
                            EncryptedDnsResult(
                                providerName = p.name,
                                transport = DnsTransportType.DOH_443,
                                endpoint = p.dohUrl.removePrefix("https://"),
                                dotHostname = p.dotHost,
                                resolvedIp = ip,
                                latencyMs = if (ip != null) ms else null,
                                success = ip != null,
                                dnssecAd = pkt?.isDnssecAuthenticated == true
                            )
                        }
                    )
                }.awaitAll().sortedWith(
                    compareByDescending<EncryptedDnsResult> { it.success }.thenBy { it.latencyMs ?: Long.MAX_VALUE }
                )
            }
        }

    // ======================== #52: DNS Hijacking, DNSSEC & Leak Auditor ========================

    suspend fun runDnsSecurityAudit(domainInput: String = "cloudflare.com"): DnsSecurityAuditResult =
        withContext(Dispatchers.IO) {
            val domain = domainInput.trim().ifBlank { "cloudflare.com" }
            val randomNonce = Random.nextInt(100_000, 999_999)
            val invalidDomain = "wicelllog-nx-$randomNonce.invalid"

            coroutineScope {
                val sysJob = async {
                    runCatching { InetAddress.getByName(domain).hostAddress }.getOrNull()
                }
                val nxProbeJob = async {
                    runCatching { InetAddress.getByName(invalidDomain).hostAddress }.getOrNull()
                }
                val udpJob = async {
                    queryDnsRecords(domain, DnsRecordType.A, "1.1.1.1", timeoutMs = 2_500)
                }
                val dohJob = async {
                    queryDohDns("https://cloudflare-dns.com/dns-query", domain).first
                }
                val dnssecBadJob = async {
                    // Validating DNSSEC resolvers must refuse dnssec-failed.org with SERVFAIL (rcode 2)
                    queryDnsRecords("dnssec-failed.org", DnsRecordType.A, "1.1.1.1", timeoutMs = 2_500)
                }
                val whoamiJob = async {
                    runCatching { InetAddress.getByName("whoami.akamai.net").hostAddress }.getOrNull()
                }

                val sysIp = sysJob.await()
                val nxIp = nxProbeJob.await()
                val udpResp = udpJob.await()
                val dohPkt = dohJob.await()
                val dnssecBadResp = dnssecBadJob.await()
                val resolverId = whoamiJob.await()

                val udpIp = udpResp.records.firstOrNull { it.type == "A" }?.value
                val dohIp = dohPkt?.records?.firstOrNull { it.type == "A" }?.value

                // Check if UDP port-53 answer belongs to a completely different /16 prefix than encrypted DoH to the SAME Cloudflare 1.1.1.1
                val port53Intercepted = if (udpIp != null && dohIp != null) {
                    val udpPrefix16 = udpIp.split(".").take(2).joinToString(".")
                    val dohPrefix16 = dohIp.split(".").take(2).joinToString(".")
                    udpPrefix16 != dohPrefix16 && udpResp.records.none { it.value == dohIp }
                } else {
                    false
                }

                val nxHijacked = !nxIp.isNullOrBlank()
                val dnssecAd = udpResp.isDnssecAuthenticated || dohPkt?.isDnssecAuthenticated == true
                val dnssecBadBlocked = dnssecBadResp.rcode == 2 || (dnssecBadResp.error == null && dnssecBadResp.records.isEmpty())

                val status = when {
                    nxHijacked -> DnsHijackStatus.NXDOMAIN_HIJACKED
                    port53Intercepted -> DnsHijackStatus.PORT53_INTERCEPTED
                    sysIp == null && dohIp == null -> DnsHijackStatus.INCONCLUSIVE
                    !dnssecAd && !dnssecBadBlocked -> DnsHijackStatus.DNSSEC_NOT_VALIDATED
                    else -> DnsHijackStatus.CLEAN
                }

                var score = 100
                if (nxHijacked) score -= 45
                if (port53Intercepted) score -= 40
                if (!dnssecAd) score -= 12
                if (!dnssecBadBlocked) score -= 12
                if (sysIp == null && dohIp == null) score = 0
                val clamped = score.coerceIn(0, 100)

                DnsSecurityAuditResult(
                    domain = domain,
                    systemAnswer = sysIp,
                    udp1111Answer = udpIp,
                    doh1111Answer = dohIp,
                    nxdomainHijacked = nxHijacked,
                    nxdomainProbeIp = nxIp,
                    port53Intercepted = port53Intercepted,
                    dnssecAdValidated = dnssecAd,
                    dnssecInvalidBlocked = dnssecBadBlocked,
                    resolverIdentity = resolverId,
                    status = status,
                    score = clamped,
                    grade = RfFrequencyDecoder.gradeFromScore(clamped)
                )
            }
        }

    // ======================== #53: Domain & Email Auth Auditor ========================

    suspend fun auditDomainEmailSecurity(domainInput: String): DomainEmailAuditResult =
        withContext(Dispatchers.IO) {
            val clean = domainInput.trim()
                .removePrefix("https://")
                .removePrefix("http://")
                .substringBefore("/")
                .lowercase(Locale.US)
            if (clean.isBlank() || !clean.contains(".")) {
                return@withContext DomainEmailAuditResult(domain = domainInput, error = "Invalid domain")
            }

            coroutineScope {
                val mxJob = async { queryDnsRecords(clean, DnsRecordType.MX, "1.1.1.1") }
                val txtJob = async { queryDnsRecords(clean, DnsRecordType.TXT, "1.1.1.1") }
                val dmarcJob = async { queryDnsRecords("_dmarc.$clean", DnsRecordType.TXT, "1.1.1.1") }
                val caaJob = async { queryDnsRecords(clean, DnsRecordType.CAA, "1.1.1.1") }

                val mxResp = mxJob.await()
                val txtResp = txtJob.await()
                val dmarcResp = dmarcJob.await()
                val caaResp = caaJob.await()

                if (mxResp.error != null && txtResp.error != null && dmarcResp.error != null) {
                    return@coroutineScope DomainEmailAuditResult(domain = clean, error = mxResp.error)
                }

                WireProtocolCodec.evaluateDomainEmailAudit(
                    domain = clean,
                    mxRecords = mxResp.records.filter { it.type == "MX" }.map { it.value },
                    txtRecords = txtResp.records.filter { it.type == "TXT" }.map { it.value },
                    dmarcTxtRecords = dmarcResp.records.filter { it.type == "TXT" }.map { it.value },
                    caaRecords = caaResp.records.filter { it.type == "CAA" }.map { it.value },
                    dnssecValidated = mxResp.isDnssecAuthenticated || txtResp.isDnssecAuthenticated
                )
            }
        }

    // ======================== #54: STUN RFC 5389 / 5780 Gaming NAT Classifier ========================

    suspend fun runStunNatTest(
        localIpv4: String,
        servers: List<Pair<String, Int>> = listOf(
            "stun.cloudflare.com" to 3478,
            "stun.l.google.com" to 19302,
            "stun.stunprotocol.org" to 3478
        )
    ): StunNatReport = withContext(Dispatchers.IO) {
        runCatching {
            DatagramSocket().use { sock ->
                sock.soTimeout = 2_200
                val localPort = sock.localPort
                val mappings = mutableListOf<StunEndpointMapping>()
                var openFilteringReply = false

                for ((host, port) in servers) {
                    if (mappings.size >= 2) break
                    val mapping = probeStunOnSharedSocket(sock, host, port, changeIp = false, changePort = false)
                    if (mapping != null) {
                        mappings += mapping
                    }
                }

                // Optional RFC 5780 Change-IP+Port filtering check on stunprotocol.org if primary succeeded
                if (mappings.isNotEmpty()) {
                    val filterProbe = probeStunOnSharedSocket(
                        sock,
                        "stun.stunprotocol.org",
                        3478,
                        changeIp = true,
                        changePort = true,
                        timeoutMs = 1_100
                    )
                    openFilteringReply = filterProbe != null
                }

                val m1 = mappings.getOrNull(0)
                val m2 = mappings.getOrNull(1)
                val (natType, gamingLabel) = WireProtocolCodec.classifyStunNat(
                    localIpv4 = localIpv4,
                    mapping1 = m1,
                    mapping2 = m2,
                    openFilteringReply = openFilteringReply
                )

                StunNatReport(
                    natType = natType,
                    gamingNatLabel = gamingLabel,
                    localIpv4 = localIpv4,
                    localUdpPort = localPort,
                    primaryMapping = m1,
                    secondaryMapping = m2
                )
            }
        }.getOrElse { ex ->
            StunNatReport(
                natType = com.wicelllog.analyzer.data.model.StunNatType.UDP_BLOCKED,
                gamingNatLabel = "Error",
                localIpv4 = localIpv4,
                localUdpPort = 0,
                error = ex.message ?: "STUN probe failed"
            )
        }
    }

    internal fun probeStunOnSharedSocket(
        sock: DatagramSocket,
        host: String,
        port: Int,
        changeIp: Boolean,
        changePort: Boolean,
        timeoutMs: Int = 2_000
    ): StunEndpointMapping? = runCatching {
        val addr = InetAddress.getByName(host)
        val txId = ByteArray(12).also { Random.nextBytes(it) }
        val req = WireProtocolCodec.buildStunBindingRequest(txId, changeIp, changePort)
        val startNs = System.nanoTime()
        sock.soTimeout = timeoutMs
        sock.send(DatagramPacket(req, req.size, addr, port))

        val buf = ByteArray(512)
        val deadlineNs = startNs + timeoutMs * 1_000_000L
        while (true) {
            val remMs = ((deadlineNs - System.nanoTime()) / 1_000_000L).toInt()
            if (remMs <= 0) return@runCatching null
            sock.soTimeout = remMs
            val resp = DatagramPacket(buf, buf.size)
            sock.receive(resp)
            val parsed = WireProtocolCodec.parseStunBindingResponse(resp.data, resp.length, txId)
            if (parsed != null) {
                val rttMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
                return@runCatching StunEndpointMapping(
                    server = "$host:$port",
                    mappedIp = parsed.first,
                    mappedPort = parsed.second,
                    rttMs = rttMs
                )
            }
        }
        @Suppress("UNREACHABLE_CODE")
        null
    }.getOrNull()

    // ======================== #55: 50-Packet Burst Stress & VoIP MOS ========================

    suspend fun runBurstStressTest(
        target: String,
        codec: VoipCodec = VoipCodec.OPUS,
        packetCount: Int = 50,
        cadenceMs: Long = 100L,
        onUpdate: (BurstMosResult) -> Unit
    ): BurstMosResult = withContext(Dispatchers.IO) {
        val clean = target.trim().ifBlank { "1.1.1.1" }
        val samples = mutableListOf<Double?>()
        val count = packetCount.coerceIn(10, 100)

        for (seq in 1..count) {
            if (!currentCoroutineContext().isActive) break
            val p = baseDiagnostics.pingOnce(clean, seq, timeoutMs = 900)
            samples += if (p.success) p.rttMs else null
            val partial = UltraRfAndCalcEngine.computeBurstMosStats(clean, samples.toList(), codec, isRunning = seq < count)
            onUpdate(partial)
            if (seq < count) delay(cadenceMs)
        }
        val finalRes = UltraRfAndCalcEngine.computeBurstMosStats(clean, samples.toList(), codec, isRunning = false)
        onUpdate(finalRes)
        finalRes
    }

    // ======================== #56: HTTP / HTTPS Socket-Level Timing Waterfall ========================

    suspend fun measureHttpWaterfall(urlInput: String): HttpWaterfallResult = withContext(Dispatchers.IO) {
        val trimmed = urlInput.trim().ifBlank { "https://cloudflare.com/" }
        val normalizedUrl = if (trimmed.startsWith("http://", ignoreCase = true) || trimmed.startsWith("https://", ignoreCase = true)) {
            trimmed
        } else {
            "https://$trimmed"
        }

        runCatching {
            val url = URL(normalizedUrl)
            val isHttps = url.protocol.equals("https", ignoreCase = true)
            val host = url.host
            val port = if (url.port > 0) url.port else if (isHttps) 443 else 80
            val path = buildString {
                append(url.path.ifBlank { "/" })
                if (!url.query.isNullOrBlank()) append("?${url.query}")
            }

            // Phase 1: DNS Resolution
            val dnsStartNs = System.nanoTime()
            val addr = InetAddress.getByName(host)
            val dnsMs = (System.nanoTime() - dnsStartNs) / 1_000_000.0
            val resolvedIp = addr.hostAddress.orEmpty()

            // Phase 2: Raw TCP Connect
            val tcpStartNs = System.nanoTime()
            val rawSocket = Socket()
            rawSocket.connect(InetSocketAddress(addr, port), 5_000)
            rawSocket.soTimeout = 6_000
            val tcpMs = (System.nanoTime() - tcpStartNs) / 1_000_000.0

            var tlsMs = 0.0
            var tlsProtocol = "Plain HTTP"
            val activeSocket: Socket = if (isHttps) {
                val tlsStartNs = System.nanoTime()
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val sslSock = factory.createSocket(rawSocket, host, port, true) as SSLSocket
                val params = sslSock.sslParameters
                val isIpLiteral = host.matches(Regex("""^\d{1,3}(\.\d{1,3}){3}$""")) || host.contains(":")
                if (!isIpLiteral) {
                    runCatching { params.serverNames = listOf(SNIHostName(host)) }
                }
                sslSock.sslParameters = params
                sslSock.soTimeout = 6_000
                sslSock.startHandshake()
                tlsMs = (System.nanoTime() - tlsStartNs) / 1_000_000.0
                tlsProtocol = sslSock.session.protocol.orEmpty()
                sslSock
            } else {
                rawSocket
            }

            activeSocket.use { sock ->
                val hostHeader = if ((isHttps && port == 443) || (!isHttps && port == 80)) host else "$host:$port"
                val req = "GET $path HTTP/1.1\r\n" +
                    "Host: $hostHeader\r\n" +
                    "User-Agent: WiCellLog/3.0\r\n" +
                    "Accept: */*\r\n" +
                    "Accept-Encoding: identity\r\n" +
                    "Connection: close\r\n\r\n"

                // Phase 3: Request write & wait for First Byte (TTFB)
                val ttfbStartNs = System.nanoTime()
                val out = sock.getOutputStream()
                out.write(req.toByteArray(Charsets.US_ASCII))
                out.flush()

                val input = sock.getInputStream()
                val firstByte = input.read()
                val ttfbMs = (System.nanoTime() - ttfbStartNs) / 1_000_000.0
                if (firstByte < 0) {
                    return@runCatching HttpWaterfallResult(
                        url = normalizedUrl,
                        resolvedIp = resolvedIp,
                        tlsProtocol = tlsProtocol,
                        dnsMs = dnsMs,
                        tcpMs = tcpMs,
                        tlsMs = tlsMs,
                        ttfbMs = ttfbMs,
                        error = "Server closed connection without HTTP response"
                    )
                }

                // Phase 4: Read headers + up to 256 KB body to measure transfer time
                val transferStartNs = System.nanoTime()
                val headerBuf = java.io.ByteArrayOutputStream()
                headerBuf.write(firstByte)
                val chunk = ByteArray(8192)
                var totalRead = 1L
                var headerEnded = false
                var bodyBytesCap = 262_144L
                while (totalRead < bodyBytesCap) {
                    val n = input.read(chunk)
                    if (n <= 0) break
                    totalRead += n
                    if (!headerEnded) {
                        headerBuf.write(chunk, 0, n)
                        if (headerBuf.size() > 16_384 || headerBuf.toString("ISO-8859-1").contains("\r\n\r\n")) {
                            headerEnded = true
                        }
                    }
                }
                val transferMs = (System.nanoTime() - transferStartNs) / 1_000_000.0
                val rawHeaderBlock = headerBuf.toString("ISO-8859-1").substringBefore("\r\n\r\n")
                val headerLines = rawHeaderBlock.lines()
                val statusCode = headerLines.firstOrNull()?.split(" ")?.getOrNull(1)?.toIntOrNull()
                val headers = headerLines.drop(1).associate { line ->
                    line.substringBefore(":").trim().lowercase(Locale.US) to line.substringAfter(":", "").trim()
                }
                val cacheHeader = headers["cf-cache-status"]
                    ?: headers["x-cache"]
                    ?: headers["x-vercel-cache"]
                    ?: headers["age"]?.let { "Age ${it}s" }
                    ?: ""
                val altSvc = headers["alt-svc"].orEmpty()
                val supportsH3 = altSvc.contains("h3", ignoreCase = true) || altSvc.contains("quic", ignoreCase = true)

                HttpWaterfallResult(
                    url = normalizedUrl,
                    resolvedIp = resolvedIp,
                    statusCode = statusCode,
                    tlsProtocol = tlsProtocol,
                    dnsMs = dnsMs,
                    tcpMs = tcpMs,
                    tlsMs = tlsMs,
                    ttfbMs = ttfbMs,
                    transferMs = transferMs,
                    totalMs = dnsMs + tcpMs + tlsMs + ttfbMs + transferMs,
                    bytesReceived = totalRead,
                    cacheHeader = cacheHeader,
                    supportsHttp3AltSvc = supportsH3,
                    serverHeader = headers["server"].orEmpty()
                )
            }
        }.getOrElse { ex ->
            HttpWaterfallResult(url = normalizedUrl, error = ex.message ?: "HTTP timing probe failed")
        }
    }

    // ======================== #57: NTPv4 (RFC 5905) Stratum & Clock Drift ========================

    suspend fun queryNtpClock(
        server: String = "time.cloudflare.com",
        port: Int = 123,
        timeoutMs: Int = 2_500
    ): NtpClockResult = withContext(Dispatchers.IO) {
        val clean = server.trim().ifBlank { "time.cloudflare.com" }
        runCatching {
            DatagramSocket().use { sock ->
                sock.soTimeout = timeoutMs
                val addr = InetAddress.getByName(clean)
                val t1 = System.currentTimeMillis()
                val req = WireProtocolCodec.buildNtpRequest(t1)
                sock.send(DatagramPacket(req, req.size, addr, port))
                val buf = ByteArray(64)
                val resp = DatagramPacket(buf, buf.size)
                sock.receive(resp)
                val t4 = System.currentTimeMillis()
                WireProtocolCodec.parseNtpResponse(clean, resp.data, resp.length, t1, t4)
            }
        }.getOrElse { ex ->
            NtpClockResult(server = clean, error = ex.message ?: "NTP UDP:123 timeout or blocked")
        }
    }

    // ======================== #58: RIPEstat Keyless BGP / ASN & RPKI Lookup ========================

    suspend fun lookupBgpAsn(ipInput: String): BgpAsnInfo = withContext(Dispatchers.IO) {
        val clean = ipInput.trim()
        if (clean.isBlank()) return@withContext BgpAsnInfo(ipInput, error = "Enter an IPv4 or IPv6 address")
        runCatching {
            val encoded = URLEncoder.encode(clean, "UTF-8")
            val netJson = httpGetText("https://stat.ripe.net/data/network-info/data.json?resource=$encoded")
                ?: return@runCatching BgpAsnInfo(clean, error = "RIPEstat unreachable")
            val initial = UltraRfAndCalcEngine.parseRipestatBgpAndRpki(clean, netJson)
            if (initial.error != null || initial.asn.isBlank() || initial.prefix.isBlank()) {
                return@runCatching initial
            }
            val asnDigits = initial.asn.removePrefix("AS")
            val prefixEnc = URLEncoder.encode(initial.prefix, "UTF-8")
            val rpkiJson = httpGetText(
                "https://stat.ripe.net/data/rpki-validation/data.json?resource=$asnDigits&prefix=$prefixEnc"
            )
            // Also fetch AS holder name if absent
            val asOverviewJson = if (initial.holder.isBlank()) {
                httpGetText("https://stat.ripe.net/data/as-overview/data.json?resource=$asnDigits")
            } else {
                null
            }
            val holder = initial.holder.ifBlank {
                Regex(""""holder"\s*:\s*"([^"]+)"""").find(asOverviewJson.orEmpty())?.groupValues?.get(1).orEmpty()
            }
            UltraRfAndCalcEngine.parseRipestatBgpAndRpki(clean, netJson, rpkiJson).copy(holder = holder)
        }.getOrElse { ex ->
            BgpAsnInfo(clean, error = ex.message ?: "BGP lookup failed")
        }
    }

    private fun httpGetText(urlStr: String, timeoutMs: Int = 5_000): String? = runCatching {
        val conn = (URL(urlStr).openConnection() as HttpsURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            setRequestProperty("User-Agent", "WiCellLog/3.0")
        }
        try {
            if (conn.responseCode !in 200..299) null
            else conn.inputStream.bufferedReader().use { it.readText() }
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    // ======================== #47: Wi-Fi Low-Latency Lock A/B Benchmark ========================

    suspend fun benchmarkWifiLowLatencyLock(
        wifiEngine: WifiAnalyzerEngine,
        gatewayIp: String
    ): LowLatencyBenchResult = withContext(Dispatchers.IO) {
        val target = gatewayIp.trim()
        if (target.isBlank()) {
            return@withContext LowLatencyBenchResult(
                lockSupportedLowLatency = wifiEngine.isLowLatencyApiSupported(),
                offAvgMs = null,
                offJitterMs = null,
                onAvgMs = null,
                onJitterMs = null,
                latencyDeltaMs = null,
                jitterDeltaMs = null,
                error = "Connect to Wi-Fi with a valid gateway first"
            )
        }

        val wasHeld = wifiEngine.isLowLatencyLockActive()
        try {
            // Phase A: Lock OFF (8 pings)
            wifiEngine.setLowLatencyLockEnabled(false)
            delay(180L)
            val offSamples = (1..8).map { seq ->
                val s = baseDiagnostics.pingOnce(target, seq, timeoutMs = 900)
                delay(110L)
                s
            }
            val offStats = NetworkPortCatalog.computePingStats(target, offSamples)

            // Phase B: Lock ON (8 pings)
            wifiEngine.setLowLatencyLockEnabled(true)
            delay(180L)
            val onSamples = (1..8).map { seq ->
                val s = baseDiagnostics.pingOnce(target, seq, timeoutMs = 900)
                delay(110L)
                s
            }
            val onStats = NetworkPortCatalog.computePingStats(target, onSamples)

            val latDelta = if (offStats.avgMs != null && onStats.avgMs != null) onStats.avgMs - offStats.avgMs else null
            val jitDelta = if (offStats.jitterMs != null && onStats.jitterMs != null) onStats.jitterMs - offStats.jitterMs else null

            LowLatencyBenchResult(
                lockSupportedLowLatency = wifiEngine.isLowLatencyApiSupported(),
                offAvgMs = offStats.avgMs,
                offJitterMs = offStats.jitterMs,
                onAvgMs = onStats.avgMs,
                onJitterMs = onStats.jitterMs,
                latencyDeltaMs = latDelta,
                jitterDeltaMs = jitDelta
            )
        } finally {
            wifiEngine.setLowLatencyLockEnabled(wasHeld)
        }
    }

    // ======================== #66: Opt-In Homelab / Home Assistant JSON Webhook Pusher ========================

    suspend fun pushHomelabWebhook(urlInput: String, jsonPayload: String): WebhookPushResult =
        withContext(Dispatchers.IO) {
            val clean = urlInput.trim()
            if (!clean.startsWith("http://", ignoreCase = true) && !clean.startsWith("https://", ignoreCase = true)) {
                return@withContext WebhookPushResult(clean, success = false, error = "URL must start with http:// or https://")
            }
            runCatching {
                val conn = (URL(clean).openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    doOutput = true
                    connectTimeout = 5_000
                    readTimeout = 5_000
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                    setRequestProperty("User-Agent", "WiCellLog/3.0")
                }
                try {
                    val bytes = jsonPayload.toByteArray(Charsets.UTF_8)
                    conn.setFixedLengthStreamingMode(bytes.size)
                    conn.outputStream.use { it.write(bytes) }
                    val code = conn.responseCode
                    runCatching { conn.inputStream.use { it.readBytes() } }
                    WebhookPushResult(
                        url = clean,
                        success = code in 200..299,
                        httpCode = code,
                        error = if (code in 200..299) null else "HTTP $code"
                    )
                } finally {
                    conn.disconnect()
                }
            }.getOrElse { ex ->
                WebhookPushResult(clean, success = false, error = ex.message ?: "Webhook failed")
            }
        }
}
