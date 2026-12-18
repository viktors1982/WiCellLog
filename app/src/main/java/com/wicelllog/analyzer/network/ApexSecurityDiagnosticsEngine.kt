package com.wicelllog.analyzer.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.os.Build
import android.provider.Settings
import com.wicelllog.analyzer.data.model.CameraConfidence
import com.wicelllog.analyzer.data.model.CameraDetectionFinding
import com.wicelllog.analyzer.data.model.CameraScanReport
import com.wicelllog.analyzer.data.model.ClientIsolationReport
import com.wicelllog.analyzer.data.model.ClientIsolationStatus
import com.wicelllog.analyzer.data.model.CveRiskMatch
import com.wicelllog.analyzer.data.model.DeviceHardeningCheck
import com.wicelllog.analyzer.data.model.DeviceHardeningReport
import com.wicelllog.analyzer.data.model.DiscoveredService
import com.wicelllog.analyzer.data.model.DnsRecordType
import com.wicelllog.analyzer.data.model.DomainDeepSecurityResult
import com.wicelllog.analyzer.data.model.HappyEyeballsResult
import com.wicelllog.analyzer.data.model.HappyEyeballsVerdict
import com.wicelllog.analyzer.data.model.HardeningCheckCode
import com.wicelllog.analyzer.data.model.IotProtocolAuditReport
import com.wicelllog.analyzer.data.model.IotProtocolFinding
import com.wicelllog.analyzer.data.model.IotProtocolKind
import com.wicelllog.analyzer.data.model.IpStackProbeTiming
import com.wicelllog.analyzer.data.model.LanHost
import com.wicelllog.analyzer.data.model.MitmVerdict
import com.wicelllog.analyzer.data.model.PublicWifiMitmReport
import com.wicelllog.analyzer.data.model.QuicHttp3ProbeResult
import com.wicelllog.analyzer.data.model.ResponsivenessRpmResult
import com.wicelllog.analyzer.data.model.RiskSeverity
import com.wicelllog.analyzer.data.model.RpmRating
import com.wicelllog.analyzer.data.model.SignalGrade
import com.wicelllog.analyzer.data.model.TlsDeepAuditResult
import com.wicelllog.analyzer.data.model.TlsProtocolSupport
import com.wicelllog.analyzer.data.model.UpnpIgdAuditReport
import com.wicelllog.analyzer.data.model.UpnpPortMapping
import com.wicelllog.analyzer.data.model.WifiConnectionInfo
import com.wicelllog.analyzer.domain.ApexProtocolCodec
import com.wicelllog.analyzer.domain.ApexRfSecurityEngine
import com.wicelllog.analyzer.domain.OuiVendorLookup
import com.wicelllog.analyzer.domain.RfFrequencyDecoder
import com.wicelllog.analyzer.domain.WireProtocolCodec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URL
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.time.LocalDate
import java.time.temporal.ChronoUnit
import java.util.Collections
import java.util.Locale
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.X509TrustManager

/**
 * WiCellLog v4.0 Apex Security, Deep Analysis & Transport Optimization Engine:
 * - #70: Public Wi-Fi Zero-Trust MITM, Captive Portal, SSL-Stripping & TLS-Proxy Detector
 * - #73: Android Scan Throttling & Local MAC Privacy helper
 * - #74: UPnP IGD Active SOAP Port-Forward & External IP Enumerator
 * - #75: Hidden IP Camera, ONVIF WS-Discovery (UDP:3702) & RTSP (TCP:554) Detector
 * - #76 & #77: Deep IoT/OT Protocol Auditor (MQTT/SNMP/ADB/Modbus/NetBIOS/SMBv1) + Offline CVE Correlator
 * - #78: Gateway HTTPS TLS Fingerprint & RTT helper for ARP/Gateway Drift Watchdog
 * - #79: LAN Client Isolation & Lateral-Movement Risk Auditor
 * - #80: Deep TLS 1.0–1.3 Protocol Downgrade, Weak Cipher, Cert-Chain, CT SCT & OCSP Inspector
 * - #81: Domain Deep Security Auditor (MTA-STS, BIMI, TLSA/DANE, security.txt, COOP/HSTS-Preload)
 * - #82: IETF RFC 9657 Responsiveness (RPM — Round-Trips Per Minute Under Working Conditions)
 * - #83: Dual-Stack IPv6 vs IPv4 Happy Eyeballs (RFC 8305) Race & Path Parity Analyzer
 * - #84: HTTP/3 QUIC (UDP:443) Initial Version-Negotiation Reachability & RTT Probe
 * - #92: Android Device & Network Hardening Posture Auditor (Patch Age, User CAs, Proxy, DNS, VPN, ADB)
 */
class ApexSecurityDiagnosticsEngine(
    private val baseDiagnostics: NetworkDiagnosticsEngine,
    private val ultraDiagnostics: UltraNetworkDiagnosticsEngine
) {

    // ======================== #70: Public Wi-Fi Zero-Trust MITM / Captive Portal / SSL-Strip Detector ========================

    suspend fun runPublicWifiMitmAudit(
        context: Context,
        wifi: WifiConnectionInfo
    ): PublicWifiMitmReport = withContext(Dispatchers.IO) {
        val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val activeNet = cm?.activeNetwork
        val caps = activeNet?.let { cm.getNetworkCapabilities(it) }
        val linkProps = activeNet?.let { cm.getLinkProperties(it) }

        val vpnActive = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        val privateDnsActive = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && linkProps?.isPrivateDnsActive == true
        val osCaptiveFlag = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true
        val proxyStr = detectSystemHttpProxy(cm)

        val notes = mutableListOf<String>()
        var score = 100

        // 1. Captive Portal HTTP 204 probe
        var captiveDetected = osCaptiveFlag
        var captiveUrl = ""
        val portalRes = runCatching {
            val conn = (URL("http://connectivitycheck.gstatic.com/generate_204").openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = false
                connectTimeout = 3_000
                readTimeout = 3_000
                useCaches = false
                setRequestProperty("User-Agent", "WiCellLog/4.0")
            }
            try {
                val code = conn.responseCode
                val loc = conn.getHeaderField("Location").orEmpty()
                code to loc
            } finally {
                conn.disconnect()
            }
        }.getOrNull()

        if (portalRes == null) {
            return@withContext PublicWifiMitmReport(
                verdict = MitmVerdict.OFFLINE,
                score = 0,
                grade = SignalGrade.D,
                captivePortalDetected = osCaptiveFlag,
                sslStrippingDetected = false,
                hstsVerified = false,
                tlsMitmProxySuspected = false,
                systemHttpProxy = proxyStr,
                vpnProtectionActive = vpnActive,
                privateDnsActive = privateDnsActive,
                wifiEncryptionLabel = wifi.securityLabel,
                error = "No WAN connectivity to run MITM probes"
            )
        }
        if (portalRes.first != 204) {
            captiveDetected = true
            captiveUrl = portalRes.second.ifBlank { "HTTP ${portalRes.first}" }
            notes += "Captive portal intercepted generate_204 (HTTP ${portalRes.first})"
            score -= 22
        }

        // 2. SSL Stripping / HTTP -> HTTPS Upgrade & HSTS Verification
        var sslStripping = false
        var hstsOk = false
        runCatching {
            val httpConn = (URL("http://cloudflare.com/").openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = false
                connectTimeout = 3_000
                readTimeout = 3_000
                useCaches = false
                setRequestProperty("User-Agent", "WiCellLog/4.0")
            }
            try {
                val code = httpConn.responseCode
                val loc = httpConn.getHeaderField("Location").orEmpty()
                if (code in 301..308 && loc.startsWith("https://", ignoreCase = true)) {
                    // Clean HTTPS upgrade redirect
                } else if (code == 200 && !captiveDetected) {
                    // Server returned 200 OK over plaintext HTTP for an HSTS-preloaded host -> strong SSL stripping indicator!
                    sslStripping = true
                    notes += "Plaintext HTTP 200 returned for cloudflare.com without HTTPS redirect (SSL Stripping risk)"
                    score -= 45
                }
            } finally {
                httpConn.disconnect()
            }
        }

        // 3. Transparent TLS Proxy / Unexpected CA Issuer Canary on cloudflare.com:443
        var tlsMitm = false
        var leafIssuer = ""
        runCatching {
            val httpsConn = (URL("https://cloudflare.com/").openConnection() as HttpsURLConnection).apply {
                requestMethod = "HEAD"
                connectTimeout = 3_500
                readTimeout = 3_500
                useCaches = false
                setRequestProperty("User-Agent", "WiCellLog/4.0")
            }
            try {
                httpsConn.connect()
                val hsts = httpsConn.getHeaderField("Strict-Transport-Security").orEmpty()
                hstsOk = hsts.contains("max-age=", ignoreCase = true)
                val certs = httpsConn.serverCertificates.filterIsInstance<X509Certificate>()
                val leaf = certs.firstOrNull()
                if (leaf != null) {
                    leafIssuer = leaf.issuerX500Principal.name
                    val issuerLower = leafIssuer.lowercase(Locale.US)
                    val selfSigned = leaf.subjectX500Principal == leaf.issuerX500Principal
                    val suspiciousInterceptor = selfSigned ||
                        listOf("mitm", "charles", "fiddler", "burp", "zscaler", "fortinet", "palo alto", "proxy", "firewall", "netskope", "intercept")
                            .any { issuerLower.contains(it) }
                    if (suspiciousInterceptor) {
                        tlsMitm = true
                        notes += "Suspicious TLS certificate issuer detected: $leafIssuer"
                        score -= 45
                    }
                }
            } finally {
                httpsConn.disconnect()
            }
        }.onFailure { err ->
            if (!captiveDetected) {
                val isTlsFailure = err is SSLException || err is CertificateException ||
                    err.cause is SSLException || err.cause is CertificateException
                if (isTlsFailure) {
                    tlsMitm = true
                    notes += "TLS certificate/handshake verification failed on canary (${err.javaClass.simpleName})"
                    score -= 40
                } else {
                    notes += "HTTPS canary timed out or unreachable (${err.javaClass.simpleName}) — re-run to confirm"
                    score -= 12
                }
            }
        }

        // 4. Proxy, Wi-Fi Encryption & VPN Hygiene
        if (proxyStr.isNotBlank()) {
            notes += "Active system HTTP proxy configured: $proxyStr"
            score -= 18
        }
        if (wifi.isConnected && wifi.securityLabel.contains("Open", ignoreCase = true) && !wifi.securityLabel.contains("OWE", ignoreCase = true)) {
            notes += if (vpnActive) {
                "Open Wi-Fi mitigated by active VPN tunnel"
            } else {
                "Unencrypted Open Wi-Fi without VPN protection"
            }
            score -= if (vpnActive) 8 else 25
        }
        if (!hstsOk && !captiveDetected) {
            notes += "HSTS header missing on HTTPS canary response"
            score -= 15
        }
        if (vpnActive) score = (score + 6).coerceAtMost(100)

        val clamped = score.coerceIn(0, 100)
        val verdict = when {
            sslStripping || tlsMitm -> MitmVerdict.HOSTILE_MITM_SUSPECTED
            captiveDetected || proxyStr.isNotBlank() || clamped < 75 -> MitmVerdict.CAUTION
            else -> MitmVerdict.SAFE
        }

        PublicWifiMitmReport(
            verdict = verdict,
            score = clamped,
            grade = RfFrequencyDecoder.gradeFromScore(clamped),
            captivePortalDetected = captiveDetected,
            captivePortalUrl = captiveUrl,
            sslStrippingDetected = sslStripping,
            hstsVerified = hstsOk,
            tlsMitmProxySuspected = tlsMitm,
            observedLeafIssuer = leafIssuer,
            systemHttpProxy = proxyStr,
            vpnProtectionActive = vpnActive,
            privateDnsActive = privateDnsActive,
            wifiEncryptionLabel = wifi.securityLabel.ifBlank { if (wifi.isConnected) "Wi-Fi" else "Cellular" },
            notes = notes
        )
    }

    // ======================== #73: Scan Throttling & Local MAC Privacy Helper ========================

    fun readScanThrottleAndLocalMac(context: Context): Pair<Boolean?, String> {
        val throttleEnabled = runCatching {
            val v = Settings.Global.getInt(context.contentResolver, "wifi_scan_throttle_enabled", -1)
            if (v == -1) null else (v != 0)
        }.getOrNull()

        val localMac = runCatching {
            val ifaces = Collections.list(NetworkInterface.getNetworkInterfaces())
            val wlan = ifaces.firstOrNull { it.name.equals("wlan0", ignoreCase = true) }
                ?: ifaces.firstOrNull { it.name.startsWith("wlan", ignoreCase = true) }
            val hw = wlan?.hardwareAddress
            if (hw != null && hw.size == 6) {
                hw.joinToString(":") { "%02X".format(Locale.US, it.toInt() and 0xFF) }
            } else {
                ""
            }
        }.getOrDefault("")

        return throttleEnabled to localMac
    }

    // ======================== #74: UPnP IGD Active SOAP Port-Forward Enumerator ========================

    suspend fun auditUpnpIgdPortForwards(
        context: Context,
        gatewayIp: String
    ): UpnpIgdAuditReport = withContext(Dispatchers.IO) {
        val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val lock = runCatching { wm?.createMulticastLock("WiCellLog:UpnpIgd")?.apply { setReferenceCounted(false); acquire() } }.getOrNull()

        val locationUrls = LinkedHashSet<String>()
        try {
            val searchTargets = listOf(
                "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
                "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
                "urn:schemas-upnp-org:service:WANIPConnection:1"
            )
            DatagramSocket().use { sock ->
                sock.soTimeout = 700
                val group = InetAddress.getByName("239.255.255.250")
                for (st in searchTargets) {
                    val req = ApexProtocolCodec.buildUpnpIgdMSearch(st)
                    runCatching { sock.send(DatagramPacket(req, req.size, group, 1900)) }
                    if (gatewayIp.isNotBlank()) {
                        runCatching {
                            sock.send(DatagramPacket(req, req.size, InetAddress.getByName(gatewayIp), 1900))
                        }
                    }
                }
                val buf = ByteArray(4096)
                val deadline = System.currentTimeMillis() + 2_200L
                while (System.currentTimeMillis() < deadline && currentCoroutineContext().isActive) {
                    val remaining = (deadline - System.currentTimeMillis()).toInt().coerceAtLeast(100)
                    sock.soTimeout = remaining.coerceAtMost(800)
                    val dp = DatagramPacket(buf, buf.size)
                    try {
                        sock.receive(dp)
                        val resp = String(dp.data, 0, dp.length, StandardCharsets.UTF_8)
                        ApexProtocolCodec.extractSsdpLocation(resp)?.let { url ->
                            if (isPrivateLanUrl(url)) locationUrls += url
                        }
                    } catch (_: SocketTimeoutException) {
                        continue
                    } catch (_: Exception) {
                        break
                    }
                }
            }
        } finally {
            runCatching { if (lock?.isHeld == true) lock.release() }
        }

        if (locationUrls.isEmpty()) {
            return@withContext UpnpIgdAuditReport(
                igdDiscovered = false,
                securityScore = 100,
                grade = SignalGrade.A_PLUS
            )
        }

        // Fetch XML descriptor from first valid private LAN IGD endpoint
        var descriptor: ApexProtocolCodec.UpnpWanServiceDescriptor? = null
        for (loc in locationUrls) {
            val xml = fetchLanText(loc, timeoutMs = 2_500) ?: continue
            val parsed = ApexProtocolCodec.parseUpnpIgdDescriptor(xml, loc)
            if (parsed != null && isPrivateLanUrl(parsed.controlUrl)) {
                descriptor = parsed
                break
            }
        }

        if (descriptor == null) {
            return@withContext UpnpIgdAuditReport(
                igdDiscovered = true,
                gatewayControlUrl = locationUrls.first(),
                securityScore = 88,
                grade = SignalGrade.A
            )
        }

        // SOAP Action 1: GetExternalIPAddress
        val extIpXml = postUpnpSoap(
            controlUrl = descriptor.controlUrl,
            serviceType = descriptor.serviceType,
            action = "GetExternalIPAddress",
            body = ApexProtocolCodec.buildSoapGetExternalIp(descriptor.serviceType)
        )
        val extIp = extIpXml?.let { ApexProtocolCodec.parseSoapExternalIp(it) }.orEmpty()

        // SOAP Action 2: Enumerate GetGenericPortMappingEntry (0..31)
        val mappings = mutableListOf<UpnpPortMapping>()
        for (idx in 0 until 32) {
            if (!currentCoroutineContext().isActive) break
            val respXml = postUpnpSoap(
                controlUrl = descriptor.controlUrl,
                serviceType = descriptor.serviceType,
                action = "GetGenericPortMappingEntry",
                body = ApexProtocolCodec.buildSoapGetGenericPortMapping(descriptor.serviceType, idx)
            ) ?: break
            val entry = ApexProtocolCodec.parseSoapPortMappingEntry(respXml, idx) ?: break
            mappings += entry
        }

        val highRisk = mappings.count { it.isHighRisk }
        var score = 88 // UPnP IGD active itself is a minor hardening finding
        score -= (mappings.size.coerceAtMost(8) * 3)
        score -= highRisk * 18
        val clamped = score.coerceIn(0, 100)

        UpnpIgdAuditReport(
            igdDiscovered = true,
            gatewayControlUrl = descriptor.controlUrl,
            deviceFriendlyName = descriptor.friendlyName,
            externalIpAddress = extIp,
            mappings = mappings,
            highRiskCount = highRisk,
            securityScore = clamped,
            grade = RfFrequencyDecoder.gradeFromScore(clamped)
        )
    }

    private fun isPrivateLanAddress(addr: InetAddress): Boolean {
        if (addr.isSiteLocalAddress || addr.isLinkLocalAddress || addr.isLoopbackAddress) return true
        if (addr is Inet6Address) {
            val b = addr.address
            // RFC 4193 IPv6 Unique Local Address (fc00::/7)
            if (b.isNotEmpty() && ((b[0].toInt() and 0xFE) == 0xFC)) return true
        }
        return false
    }

    private fun isPrivateLanUrl(rawUrl: String): Boolean = runCatching {
        val u = URL(rawUrl)
        if (u.protocol != "http" && u.protocol != "https") return false
        val addr = InetAddress.getByName(u.host)
        isPrivateLanAddress(addr)
    }.getOrDefault(false)

    private fun fetchLanText(urlStr: String, timeoutMs: Int = 2_500): String? = runCatching {
        if (!isPrivateLanUrl(urlStr)) return@runCatching null
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            instanceFollowRedirects = false
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            useCaches = false
            setRequestProperty("User-Agent", "WiCellLog/4.0")
        }
        try {
            if (conn.responseCode !in 200..299) return@runCatching null
            conn.inputStream.bufferedReader().use { it.readText().take(65_536) }
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    private fun postUpnpSoap(controlUrl: String, serviceType: String, action: String, body: String): String? = runCatching {
        if (!isPrivateLanUrl(controlUrl)) return@runCatching null
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        val conn = (URL(controlUrl).openConnection() as HttpURLConnection).apply {
            instanceFollowRedirects = false
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 2_000
            readTimeout = 2_000
            useCaches = false
            setRequestProperty("User-Agent", "WiCellLog/4.0")
            setRequestProperty("Content-Type", "text/xml; charset=\"utf-8\"")
            setRequestProperty("SOAPAction", "\"$serviceType#$action\"")
            setFixedLengthStreamingMode(bytes.size)
        }
        try {
            conn.outputStream.use { it.write(bytes) }
            if (conn.responseCode !in 200..299) return@runCatching null
            conn.inputStream.bufferedReader().use { it.readText().take(16_384) }
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    // ======================== #75: Hidden IP Camera, ONVIF WS-Discovery & RTSP Detector ========================

    suspend fun scanHiddenCamerasAndOnvif(
        context: Context,
        lanHosts: List<LanHost>
    ): CameraScanReport = withContext(Dispatchers.IO) {
        val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val lock = runCatching { wm?.createMulticastLock("WiCellLog:Onvif")?.apply { setReferenceCounted(false); acquire() } }.getOrNull()

        val onvifByIp = LinkedHashMap<String, ApexProtocolCodec.OnvifProbeMatch>()
        try {
            DatagramSocket().use { sock ->
                sock.soTimeout = 600
                val probe = ApexProtocolCodec.buildOnvifWsDiscoveryProbe()
                val group = InetAddress.getByName("239.255.255.250")
                runCatching { sock.send(DatagramPacket(probe, probe.size, group, 3702)) }
                val buf = ByteArray(8192)
                val deadline = System.currentTimeMillis() + 2_000L
                while (System.currentTimeMillis() < deadline && currentCoroutineContext().isActive) {
                    val remaining = (deadline - System.currentTimeMillis()).toInt().coerceAtLeast(100)
                    sock.soTimeout = remaining.coerceAtMost(700)
                    val dp = DatagramPacket(buf, buf.size)
                    try {
                        sock.receive(dp)
                        val xml = String(dp.data, 0, dp.length, StandardCharsets.UTF_8)
                        val parsed = ApexProtocolCodec.parseOnvifProbeMatch(xml)
                        val ip = dp.address?.hostAddress.orEmpty()
                        if (parsed != null && ip.isNotBlank()) {
                            onvifByIp[ip] = parsed
                        }
                    } catch (_: SocketTimeoutException) {
                        continue
                    } catch (_: Exception) {
                        break
                    }
                }
            }
        } finally {
            runCatching { if (lock?.isHeld == true) lock.release() }
        }

        // Probe candidate hosts for RTSP (554 & 8554) + vendor/hostname camera fingerprints
        val hostMap = lanHosts.associateBy { it.ipAddress }
        val allIps = (lanHosts.filterNot { it.isLocalDevice }.map { it.ipAddress } + onvifByIp.keys).distinct().take(48)
        val sem = Semaphore(16)

        val findings = coroutineScope {
            allIps.map { ip ->
                async(Dispatchers.IO) {
                    sem.withPermit {
                        val host = hostMap[ip]
                        val onvif = onvifByIp[ip]
                        val methods = mutableListOf<String>()
                        var rtspBanner = ""

                        if (onvif != null) methods += "ONVIF WS-Discovery (:3702)"

                        // Active RTSP OPTIONS probe on 554, then 8554
                        val rtsp554 = probeRtspOptions(ip, 554)
                        if (rtsp554 != null) {
                            rtspBanner = rtsp554
                            methods += "RTSP :554"
                        } else {
                            val rtsp8554 = probeRtspOptions(ip, 8554)
                            if (rtsp8554 != null) {
                                rtspBanner = rtsp8554
                                methods += "RTSP :8554"
                            }
                        }

                        // Check Hikvision (8000) / Dahua (37777) ports or known camera OUI/type
                        val hasCamVendor = host != null && (
                            host.deviceType == "IP Camera / NVR" ||
                                ApexProtocolCodec.isKnownCameraSignature("${host.vendor} ${host.hostname} ${host.customName}")
                            )
                        if (hasCamVendor) methods += "Vendor/OUI Match"
                        if (host?.openPorts?.any { it in setOf(8000, 37777) } == true) {
                            methods += "NVR Control Port"
                        }

                        if (methods.isEmpty()) return@withPermit null

                        val confidence = if (onvif != null || rtspBanner.isNotBlank()) {
                            CameraConfidence.HIGH
                        } else {
                            CameraConfidence.MEDIUM
                        }
                        val vendorLabel = onvif?.hardwareOrModel
                            ?.takeIf { it.isNotBlank() }
                            ?: host?.vendor?.takeIf { it.isNotBlank() && it != "Unknown" }
                            ?: host?.hostname?.takeIf { it.isNotBlank() }
                            ?: "IP Camera / Streamer"

                        CameraDetectionFinding(
                            ipAddress = ip,
                            vendorOrModel = vendorLabel,
                            confidence = confidence,
                            detectedVia = methods,
                            rtspBanner = rtspBanner,
                            onvifEndpoint = onvif?.xAddr.orEmpty()
                        )
                    }
                }
            }.awaitAll().filterNotNull()
        }.sortedBy { it.confidence.ordinal }

        CameraScanReport(
            scannedHosts = allIps.size,
            onvifResponderCount = onvifByIp.size,
            findings = findings
        )
    }

    internal fun probeRtspOptions(ip: String, port: Int, timeoutMs: Int = 900): String? = runCatching {
        Socket().use { sock ->
            sock.connect(InetSocketAddress(ip, port), timeoutMs)
            sock.soTimeout = timeoutMs
            sock.getOutputStream().write(ApexProtocolCodec.buildRtspOptionsRequest(ip, port))
            sock.getOutputStream().flush()
            val buf = ByteArray(1024)
            val n = sock.getInputStream().read(buf)
            if (n <= 0) return@runCatching null
            ApexProtocolCodec.parseRtspOptionsResponse(String(buf, 0, n, StandardCharsets.UTF_8))
        }
    }.getOrNull()

    // ======================== #76 & #77: Deep IoT/OT Protocol & Offline CVE Banner Auditor ========================

    suspend fun runDeepIotProtocolAudit(
        targetIps: List<String>,
        existingBanners: List<Pair<String, String>> = emptyList()
    ): IotProtocolAuditReport = withContext(Dispatchers.IO) {
        val ips = targetIps.map { it.trim() }.filter { it.isNotBlank() }.distinct().take(24)
        val findings = Collections.synchronizedList(mutableListOf<IotProtocolFinding>())
        val collectedBanners = Collections.synchronizedList(existingBanners.toMutableList())
        val sem = Semaphore(12)

        coroutineScope {
            ips.map { ip ->
                async(Dispatchers.IO) {
                    sem.withPermit {
                        // 1. MQTT Anonymous Broker (:1883)
                        val mqtt = probeMqttBroker(ip, 1883)
                        if (mqtt == ApexProtocolCodec.MqttConnAckStatus.ANONYMOUS_ACCEPTED) {
                            findings += IotProtocolFinding(
                                ipAddress = ip,
                                protocol = IotProtocolKind.MQTT,
                                severity = RiskSeverity.HIGH,
                                summary = "Anonymous MQTT broker accepts unauthenticated clients",
                                rawDetails = "CONNACK return code 0x00"
                            )
                            collectedBanners += (ip to "MQTT ANONYMOUS 1883")
                        } else if (mqtt == ApexProtocolCodec.MqttConnAckStatus.AUTH_REQUIRED) {
                            findings += IotProtocolFinding(
                                ipAddress = ip,
                                protocol = IotProtocolKind.MQTT,
                                severity = RiskSeverity.INFO,
                                summary = "MQTT broker requires authentication (good)",
                                rawDetails = "CONNACK auth rejected"
                            )
                        }

                        // 2. SNMPv2c Default Community (:161 UDP)
                        for (comm in listOf("public", "private")) {
                            val sysDescr = probeSnmpSysDescr(ip, comm)
                            if (sysDescr != null) {
                                findings += IotProtocolFinding(
                                    ipAddress = ip,
                                    protocol = IotProtocolKind.SNMP,
                                    severity = if (comm == "private") RiskSeverity.CRITICAL else RiskSeverity.HIGH,
                                    summary = "SNMPv2c '$comm' community exposed",
                                    rawDetails = sysDescr
                                )
                                collectedBanners += (ip to "SNMP $comm $sysDescr")
                                break
                            }
                        }

                        // 3. ADB over Wi-Fi (:5555 TCP)
                        val adbRes = probeAdbWifi(ip, 5555)
                        if (adbRes != null) {
                            val unauth = adbRes.startsWith("UNAUTHENTICATED")
                            findings += IotProtocolFinding(
                                ipAddress = ip,
                                protocol = IotProtocolKind.ADB_WIFI,
                                severity = if (unauth) RiskSeverity.CRITICAL else RiskSeverity.HIGH,
                                summary = if (unauth) "Unauthenticated ADB over Wi-Fi shell exposed!" else "ADB over Wi-Fi daemon exposed",
                                rawDetails = adbRes
                            )
                            collectedBanners += (ip to "ADB $adbRes")
                        }

                        // 4. Modbus TCP OT/ICS (:502 TCP)
                        if (probeModbusTcp(ip, 502)) {
                            findings += IotProtocolFinding(
                                ipAddress = ip,
                                protocol = IotProtocolKind.MODBUS,
                                severity = RiskSeverity.HIGH,
                                summary = "Unauthenticated Modbus TCP ICS/OT controller exposed",
                                rawDetails = "MBAP FC 43 response received on :502"
                            )
                        }

                        // 5. NetBIOS NBSTAT (:137 UDP)
                        val nbName = probeNetBiosName(ip)
                        if (nbName != null) {
                            findings += IotProtocolFinding(
                                ipAddress = ip,
                                protocol = IotProtocolKind.NETBIOS,
                                severity = RiskSeverity.LOW,
                                summary = "NetBIOS name broadcast: $nbName",
                                rawDetails = "UDP:137 NBSTAT"
                            )
                        }

                        // 6. SMBv1 Legacy Dialect Check (:445 TCP)
                        if (probeSmbV1Enabled(ip, 445)) {
                            findings += IotProtocolFinding(
                                ipAddress = ip,
                                protocol = IotProtocolKind.SMB_V1,
                                severity = RiskSeverity.CRITICAL,
                                summary = "Insecure legacy SMBv1 enabled (EternalBlue/WannaCry risk)",
                                rawDetails = "NT LM 0.12 accepted on :445"
                            )
                            collectedBanners += (ip to "SMBv1 NT LM 0.12")
                        }
                    }
                }
            }.awaitAll()
        }

        // Correlate all collected banners + findings against offline CVE / CISA-KEV signatures
        val cves = collectedBanners
            .flatMap { (host, banner) -> ApexProtocolCodec.matchBannerCves(host, banner) }
            .distinctBy { "${it.cveId}:${it.hostOrSource}" }
            .sortedBy { it.severity.ordinal }

        val sortedFindings = findings.sortedBy { it.severity.ordinal }
        var score = 100
        for (f in sortedFindings) {
            score -= when (f.severity) {
                RiskSeverity.CRITICAL -> 26
                RiskSeverity.HIGH -> 16
                RiskSeverity.MEDIUM -> 8
                RiskSeverity.LOW -> 2
                RiskSeverity.INFO -> 0
            }
        }
        score -= cves.count { it.severity == RiskSeverity.CRITICAL } * 12
        score -= cves.count { it.severity == RiskSeverity.HIGH } * 6
        val clamped = score.coerceIn(0, 100)

        IotProtocolAuditReport(
            scannedTargets = ips.size,
            findings = sortedFindings,
            cveMatches = cves,
            securityScore = clamped,
            grade = RfFrequencyDecoder.gradeFromScore(clamped)
        )
    }

    internal fun probeMqttBroker(ip: String, port: Int = 1883, timeoutMs: Int = 900): ApexProtocolCodec.MqttConnAckStatus =
        runCatching {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(ip, port), timeoutMs)
                sock.soTimeout = timeoutMs
                sock.getOutputStream().write(ApexProtocolCodec.buildMqttConnectPacket())
                sock.getOutputStream().flush()
                val buf = ByteArray(16)
                val n = sock.getInputStream().read(buf)
                if (n <= 0) return@runCatching ApexProtocolCodec.MqttConnAckStatus.NOT_MQTT
                ApexProtocolCodec.parseMqttConnAck(buf, n)
            }
        }.getOrDefault(ApexProtocolCodec.MqttConnAckStatus.NOT_MQTT)

    internal fun probeSnmpSysDescr(ip: String, community: String = "public", port: Int = 161, timeoutMs: Int = 850): String? =
        runCatching {
            DatagramSocket().use { sock ->
                sock.soTimeout = timeoutMs
                val req = ApexProtocolCodec.buildSnmpV2cGetSysDescr(community)
                sock.send(DatagramPacket(req, req.size, InetAddress.getByName(ip), port))
                val buf = ByteArray(1024)
                val dp = DatagramPacket(buf, buf.size)
                sock.receive(dp)
                ApexProtocolCodec.parseSnmpSysDescrResponse(dp.data, dp.length)
            }
        }.getOrNull()

    internal fun probeAdbWifi(ip: String, port: Int = 5555, timeoutMs: Int = 900): String? =
        runCatching {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(ip, port), timeoutMs)
                sock.soTimeout = timeoutMs
                sock.getOutputStream().write(ApexProtocolCodec.buildAdbConnectProbe())
                sock.getOutputStream().flush()
                val buf = ByteArray(256)
                val n = sock.getInputStream().read(buf)
                if (n <= 0) return@runCatching null
                ApexProtocolCodec.parseAdbProbeResponse(buf, n)
            }
        }.getOrNull()

    internal fun probeModbusTcp(ip: String, port: Int = 502, timeoutMs: Int = 900): Boolean =
        runCatching {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(ip, port), timeoutMs)
                sock.soTimeout = timeoutMs
                sock.getOutputStream().write(ApexProtocolCodec.buildModbusReadDeviceIdProbe(1))
                sock.getOutputStream().flush()
                val buf = ByteArray(128)
                val n = sock.getInputStream().read(buf)
                n > 0 && ApexProtocolCodec.isModbusTcpResponse(buf, n, 1)
            }
        }.getOrDefault(false)

    internal fun probeNetBiosName(ip: String, port: Int = 137, timeoutMs: Int = 700): String? =
        runCatching {
            DatagramSocket().use { sock ->
                sock.soTimeout = timeoutMs
                val req = ApexProtocolCodec.buildNetBiosStatusQuery()
                sock.send(DatagramPacket(req, req.size, InetAddress.getByName(ip), port))
                val buf = ByteArray(512)
                val dp = DatagramPacket(buf, buf.size)
                sock.receive(dp)
                ApexProtocolCodec.parseNetBiosStatusResponse(dp.data, dp.length)
            }
        }.getOrNull()

    internal fun probeSmbV1Enabled(ip: String, port: Int = 445, timeoutMs: Int = 900): Boolean =
        runCatching {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(ip, port), timeoutMs)
                sock.soTimeout = timeoutMs
                sock.getOutputStream().write(ApexProtocolCodec.buildSmbV1NegotiateProbe())
                sock.getOutputStream().flush()
                val buf = ByteArray(512)
                val n = sock.getInputStream().read(buf)
                n > 0 && ApexProtocolCodec.isSmbV1AcceptedResponse(buf, n)
            }
        }.getOrDefault(false)

    // ======================== #78: Gateway TLS Fingerprint & RTT Helper ========================

    suspend fun probeGatewayTlsAndRtt(gatewayIp: String): Pair<String, Double?> = withContext(Dispatchers.IO) {
        if (gatewayIp.isBlank()) return@withContext "" to null
        val ping = baseDiagnostics.pingOnce(gatewayIp, 1, 1_200)
        val sha256 = probeGatewayTlsFingerprint(gatewayIp, 443, 1_200)
        sha256 to ping.rttMs
    }

    /**
     * Captures the leaf X.509 certificate SHA-256 fingerprint of a private LAN gateway (including
     * self-signed SOHO/OpenWrt/MikroTik router certificates) using a strictly fail-closed pinning
     * TrustManager that records `chain[0]` and immediately aborts the handshake without ever trusting
     * the connection or transmitting any application data.
     */
    internal fun probeGatewayTlsFingerprint(gatewayIp: String, port: Int = 443, timeoutMs: Int = 1_200): String {
        val addr = runCatching { InetAddress.getByName(gatewayIp) }.getOrNull() ?: return ""
        if (!isPrivateLanAddress(addr)) return ""
        val capturedLeaf = AtomicReference<X509Certificate?>(null)
        val failClosedPinningTm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                throw CertificateException("Client auth unsupported in gateway pinning probe")
            }

            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                capturedLeaf.set(chain?.firstOrNull())
                throw CertificateException("Gateway certificate captured for SHA-256 pinning only")
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        runCatching {
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, arrayOf(failClosedPinningTm), SecureRandom())
            (ctx.socketFactory.createSocket() as SSLSocket).use { sock ->
                sock.connect(InetSocketAddress(addr, port), timeoutMs)
                sock.soTimeout = timeoutMs
                sock.startHandshake()
            }
        }
        return capturedLeaf.get()?.let { sha256Hex(it.encoded) }.orEmpty()
    }

    // ======================== #79: LAN Client Isolation & Lateral-Movement Tester ========================

    fun auditLanClientIsolation(
        wifi: WifiConnectionInfo,
        lanHosts: List<LanHost>,
        discoveredServices: List<DiscoveredService>
    ): ClientIsolationReport {
        if (!wifi.isConnected) {
            return ClientIsolationReport(
                status = ClientIsolationStatus.UNKNOWN,
                reachableSiblingHosts = 0,
                visibleMulticastServices = 0,
                exposedSiblingIps = emptyList(),
                score = 50,
                grade = SignalGrade.C
            )
        }
        val siblings = lanHosts.filterNot { it.isGateway || it.isLocalDevice }
        val nonGwServices = discoveredServices.filter { it.host.isNotBlank() && it.host != wifi.gatewayIp }

        val (status, score) = when {
            siblings.isEmpty() && nonGwServices.isEmpty() -> ClientIsolationStatus.ISOLATED to 98
            siblings.isEmpty() && nonGwServices.isNotEmpty() -> ClientIsolationStatus.PARTIAL_MULTICAST_VISIBLE to 72
            else -> ClientIsolationStatus.LATERAL_EXPOSED to (62 - siblings.size.coerceAtMost(10) * 4).coerceAtLeast(25)
        }

        return ClientIsolationReport(
            status = status,
            reachableSiblingHosts = siblings.size,
            visibleMulticastServices = nonGwServices.size,
            exposedSiblingIps = siblings.take(8).map { it.ipAddress },
            score = score,
            grade = RfFrequencyDecoder.gradeFromScore(score)
        )
    }

    // ======================== #80: Deep TLS 1.0–1.3 Protocol Downgrade, Chain, CT & OCSP Inspector ========================

    suspend fun runDeepTlsProtocolAudit(
        hostInput: String,
        port: Int = 443
    ): TlsDeepAuditResult = withContext(Dispatchers.IO) {
        val (host, resolvedPort) = parseHostAndPort(hostInput, port)
        if (host.isBlank()) {
            return@withContext TlsDeepAuditResult(host = hostInput, port = port, error = "Invalid host")
        }

        val candidates = listOf(
            "TLSv1.3" to false,
            "TLSv1.2" to false,
            "TLSv1.1" to true,
            "TLSv1" to true
        )
        val matrix = candidates.map { (proto, deprecated) ->
            val accepted = when (proto) {
                "TLSv1" -> probeLegacyTlsWire(host, resolvedPort, minorVersion = 1)
                "TLSv1.1" -> probeLegacyTlsWire(host, resolvedPort, minorVersion = 2)
                else -> probeSingleTlsProtocol(host, resolvedPort, proto)
            }
            TlsProtocolSupport(protocol = proto, accepted = accepted, deprecated = deprecated)
        }

        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val details = runCatching {
            (factory.createSocket() as SSLSocket).use { sock ->
                val params = sock.sslParameters
                if (!host.contains(":") && host.any { it.isLetter() }) {
                    runCatching { params.serverNames = listOf(SNIHostName(host)) }
                }
                sock.sslParameters = params
                sock.connect(InetSocketAddress(host, resolvedPort), 4_000)
                sock.soTimeout = 4_000
                sock.startHandshake()

                val session = sock.session
                val verified = HttpsURLConnection.getDefaultHostnameVerifier().verify(host, session)
                val cipher = session.cipherSuite.orEmpty()
                val certs = session.peerCertificates.filterIsInstance<X509Certificate>()
                val leaf = certs.firstOrNull()
                val keyDesc = when (val pk = leaf?.publicKey) {
                    is RSAPublicKey -> "RSA ${pk.modulus.bitLength()}-bit"
                    is ECPublicKey -> "ECDSA ${pk.params.order.bitLength()}-bit"
                    else -> pk?.algorithm ?: "—"
                }
                val sigAlg = leaf?.sigAlgName.orEmpty()
                // OID 1.3.6.1.4.1.11129.2.4.2 = RFC 6962 Certificate Transparency Embedded SCTs
                val hasCt = leaf?.getExtensionValue("1.3.6.1.4.1.11129.2.4.2") != null
                // OID 1.3.6.1.5.5.7.1.1 = Authority Information Access -> extract ONLY id-ad-ocsp (48.1)
                val ocspUrl = leaf?.getExtensionValue("1.3.6.1.5.5.7.1.1")
                    ?.let { ApexProtocolCodec.extractOcspUriFromAiaDer(it) }
                    .orEmpty()
                val chain = certs.map { c ->
                    c.subjectX500Principal.name.substringAfter("CN=", c.subjectX500Principal.name).substringBefore(",")
                }

                TlsHandshakeDetail(verified, cipher, keyDesc, sigAlg, hasCt, ocspUrl, chain)
            }
        }.getOrElse { err ->
            return@withContext TlsDeepAuditResult(
                host = host,
                port = resolvedPort,
                protocolMatrix = matrix,
                error = err.message ?: err.javaClass.simpleName
            )
        }

        val supports13 = matrix.any { it.protocol == "TLSv1.3" && it.accepted }
        val acceptsDeprecated = matrix.any { it.deprecated && it.accepted }
        val cipherUpper = details.cipher.uppercase(Locale.US)
        val hasPfs = supports13 || cipherUpper.contains("ECDHE") || cipherUpper.contains("DHE") || cipherUpper.startsWith("TLS_AES_") || cipherUpper.startsWith("TLS_CHACHA20_")
        val weakCipher = listOf("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5", "_CBC_").any { cipherUpper.contains(it) }
        val weakSha1 = details.sigAlg.contains("SHA1", ignoreCase = true) || details.sigAlg.contains("MD5", ignoreCase = true)

        var score = 100
        if (!details.verified) score -= 35
        if (!supports13) score -= 10
        if (acceptsDeprecated) score -= 28
        if (!hasPfs) score -= 18
        if (weakCipher) score -= 25
        if (weakSha1) score -= 25
        if (!details.hasCt) score -= 5
        val clamped = score.coerceIn(0, 100)

        TlsDeepAuditResult(
            host = host,
            port = resolvedPort,
            protocolMatrix = matrix,
            supportsTls13 = supports13,
            acceptsDeprecatedTls = acceptsDeprecated,
            negotiatedCipher = details.cipher,
            hasPerfectForwardSecrecy = hasPfs,
            weakCipherDetected = weakCipher,
            keyAlgorithmAndBits = details.keyDesc,
            signatureAlgorithm = details.sigAlg,
            hasWeakSha1Signature = weakSha1,
            certChainSubjects = details.chain,
            hasCtSctExtension = details.hasCt,
            ocspResponderUrl = details.ocspUrl,
            hostnameVerified = details.verified,
            score = clamped,
            grade = RfFrequencyDecoder.gradeFromScore(clamped)
        )
    }

    private data class TlsHandshakeDetail(
        val verified: Boolean,
        val cipher: String,
        val keyDesc: String,
        val sigAlg: String,
        val hasCt: Boolean,
        val ocspUrl: String,
        val chain: List<String>
    )

    internal fun probeLegacyTlsWire(host: String, port: Int, minorVersion: Int, timeoutMs: Int = 2_500): Boolean =
        runCatching {
            val expected = if (minorVersion == 1) "TLSv1" else "TLSv1.1"
            Socket().use { sock ->
                sock.connect(InetSocketAddress(host, port), timeoutMs)
                sock.soTimeout = timeoutMs
                sock.getOutputStream().write(ApexProtocolCodec.buildLegacyTlsClientHello(host, minorVersion))
                sock.getOutputStream().flush()
                val buf = ByteArray(128)
                val n = sock.getInputStream().read(buf)
                if (n < 11) return@runCatching false
                ApexProtocolCodec.parseTlsServerHelloVersion(buf, n) == expected
            }
        }.getOrDefault(false)

    private fun probeSingleTlsProtocol(host: String, port: Int, protocol: String): Boolean = runCatching {
        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        (factory.createSocket() as SSLSocket).use { sock ->
            if (protocol !in sock.supportedProtocols) return@runCatching false
            sock.enabledProtocols = arrayOf(protocol)
            val params = sock.sslParameters
            if (!host.contains(":") && host.any { it.isLetter() }) {
                runCatching { params.serverNames = listOf(SNIHostName(host)) }
            }
            sock.sslParameters = params
            sock.connect(InetSocketAddress(host, port), 2_500)
            sock.soTimeout = 2_500
            sock.startHandshake()
            sock.session.protocol.equals(protocol, ignoreCase = true)
        }
    }.getOrDefault(false)

    internal fun parseHostAndPort(rawInput: String, defaultPort: Int): Pair<String, Int> {
        val stripped = rawInput.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore("/")
            .substringBefore("?")
            .trim()
        if (stripped.isBlank()) return "" to defaultPort
        // Bracketed IPv6 literal e.g. [2606:4700::1111]:8443
        if (stripped.startsWith("[")) {
            val endBracket = stripped.indexOf(']')
            if (endBracket > 1) {
                val host = stripped.substring(1, endBracket)
                val portStr = stripped.substring(endBracket + 1).removePrefix(":")
                val p = portStr.toIntOrNull()?.takeIf { it in 1..65535 } ?: defaultPort
                return host to p
            }
        }
        // Unbracketed IPv6 literal (multiple colons)
        if (stripped.count { it == ':' } > 1) {
            return stripped to defaultPort
        }
        val colon = stripped.lastIndexOf(':')
        if (colon > 0) {
            val portCandidate = stripped.substring(colon + 1).toIntOrNull()
            if (portCandidate != null && portCandidate in 1..65535) {
                return stripped.substring(0, colon) to portCandidate
            }
        }
        return stripped to defaultPort
    }

    // ======================== #81: Domain Deep Security (MTA-STS, BIMI, TLSA/DANE, security.txt) ========================

    suspend fun auditDomainDeepSecurity(domainInput: String): DomainDeepSecurityResult = withContext(Dispatchers.IO) {
        val domain = domainInput.trim()
            .removePrefix("https://").removePrefix("http://")
            .substringBefore("/").lowercase(Locale.US)
        if (domain.isBlank() || !domain.contains(".")) {
            return@withContext DomainDeepSecurityResult(domain = domainInput, error = "Invalid domain")
        }

        coroutineScope {
            val mtaStsDnsJob = async { ultraDiagnostics.queryDnsRecords("_mta-sts.$domain", DnsRecordType.TXT, "1.1.1.1") }
            val bimiJob = async { ultraDiagnostics.queryDnsRecords("default._bimi.$domain", DnsRecordType.TXT, "1.1.1.1") }
            val tlsaJob = async { queryTlsaDaneRecord(domain) }
            val mtaStsPolicyJob = async { fetchHttpsText("https://mta-sts.$domain/.well-known/mta-sts.txt") }
            val secTxtJob = async {
                fetchHttpsText("https://$domain/.well-known/security.txt")
                    ?: fetchHttpsText("https://$domain/security.txt")
            }
            val headersJob = async { fetchHttpsHeaders("https://$domain/") }

            val mtaResp = mtaStsDnsJob.await()
            val bimiResp = bimiJob.await()
            val mtaTxt = mtaResp.records.firstOrNull { it.value.contains("v=STSv1", ignoreCase = true) }
            val bimiTxt = bimiResp.records.firstOrNull { it.value.contains("v=BIMI1", ignoreCase = true) }
            val tlsaSummary = tlsaJob.await()
            val mtaPolicyText = mtaStsPolicyJob.await().orEmpty()
            val secTxt = secTxtJob.await().orEmpty()
            val headers = headersJob.await()

            val domainResolves = runCatching { InetAddress.getByName(domain) }.isSuccess
            if (headers.isEmpty() && !domainResolves && mtaTxt == null && bimiTxt == null && tlsaSummary.isBlank()) {
                return@coroutineScope DomainDeepSecurityResult(
                    domain = domain,
                    error = "Domain unreachable or offline"
                )
            }

            val mtaMode = Regex("mode:\\s*(enforce|testing|none)", RegexOption.IGNORE_CASE)
                .find(mtaPolicyText)?.groupValues?.getOrNull(1)?.lowercase(Locale.US).orEmpty()
            val bimiLogo = Regex("l=([^;\\s]+)", RegexOption.IGNORE_CASE)
                .find(bimiTxt?.value.orEmpty())?.groupValues?.getOrNull(1).orEmpty()
            val secContact = Regex("Contact:\\s*([^\\r\\n]+)", RegexOption.IGNORE_CASE)
                .find(secTxt)?.groupValues?.getOrNull(1)?.trim().orEmpty()

            val hsts = headers["strict-transport-security"].orEmpty()
            val hstsPreload = hsts.contains("preload", ignoreCase = true) && hsts.contains("includesubdomains", ignoreCase = true)
            val hasReferrer = headers.containsKey("referrer-policy")
            val hasPerms = headers.containsKey("permissions-policy")
            val hasCoop = headers.containsKey("cross-origin-opener-policy")

            var score = 20 // base
            if (mtaTxt != null) score += 16
            if (mtaMode == "enforce") score += 12 else if (mtaMode == "testing") score += 6
            if (bimiTxt != null) score += 8
            if (tlsaSummary.isNotBlank()) score += 14
            if (secContact.isNotBlank()) score += 10
            if (hstsPreload) score += 8
            if (hasReferrer) score += 4
            if (hasPerms) score += 4
            if (hasCoop) score += 4
            val clamped = score.coerceIn(0, 100)

            DomainDeepSecurityResult(
                domain = domain,
                hasMtaStsDns = mtaTxt != null,
                mtaStsPolicyMode = mtaMode,
                hasBimiRecord = bimiTxt != null,
                bimiLogoUrl = bimiLogo,
                hasTlsaDaneRecord = tlsaSummary.isNotBlank(),
                tlsaRecordSummary = tlsaSummary,
                hasSecurityTxt = secContact.isNotBlank(),
                securityTxtContact = secContact,
                hasHstsPreload = hstsPreload,
                hasReferrerPolicy = hasReferrer,
                hasPermissionsPolicy = hasPerms,
                hasCoopHeader = hasCoop,
                score = clamped,
                grade = RfFrequencyDecoder.gradeFromScore(clamped)
            )
        }
    }

    private fun queryTlsaDaneRecord(domain: String): String {
        val txId = (System.nanoTime() and 0x7FFF).toInt().coerceAtLeast(1)
        val q = WireProtocolCodec.buildDnsQuery("_443._tcp.$domain", qType = 52, txId = txId, enableDnssecEdns0 = true)
            ?: return ""
        val parsed = ultraDiagnostics.sendUdpDnsRaw("1.1.1.1", 53, q, txId, 2_200) ?: return ""
        val rec = parsed.records.firstOrNull { it.type == "TLSA" } ?: return ""
        return "TLSA TTL ${rec.ttlSeconds}s: ${rec.value.take(64)}"
    }

    private fun fetchHttpsText(urlStr: String): String? = runCatching {
        val conn = (URL(urlStr).openConnection() as HttpsURLConnection).apply {
            connectTimeout = 3_000
            readTimeout = 3_000
            instanceFollowRedirects = true
            useCaches = false
            setRequestProperty("User-Agent", "WiCellLog/4.0")
        }
        try {
            if (conn.responseCode !in 200..299) return@runCatching null
            conn.inputStream.bufferedReader().use { it.readText().take(8_192) }
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    private fun fetchHttpsHeaders(urlStr: String): Map<String, String> = runCatching {
        val conn = (URL(urlStr).openConnection() as HttpsURLConnection).apply {
            requestMethod = "HEAD"
            connectTimeout = 3_000
            readTimeout = 3_000
            instanceFollowRedirects = true
            useCaches = false
            setRequestProperty("User-Agent", "WiCellLog/4.0")
        }
        try {
            conn.connect()
            val out = LinkedHashMap<String, String>()
            conn.headerFields.forEach { (k, v) ->
                if (k != null && !v.isNullOrEmpty()) {
                    out[k.lowercase(Locale.US)] = v.joinToString("; ")
                }
            }
            out
        } finally {
            conn.disconnect()
        }
    }.getOrDefault(emptyMap())

    // ======================== #82: IETF RFC 9657 Responsiveness (RPM) Tester ========================

    /**
     * Measures Idle RPM and Working-Conditions RPM (Round-Trips Per Minute under saturated downlink load)
     * following the IETF RFC 9657 / Apple networkQuality responsiveness methodology.
     */
    suspend fun runResponsivenessRpmTest(
        onUpdate: (ResponsivenessRpmResult) -> Unit
    ): ResponsivenessRpmResult = withContext(Dispatchers.IO) {
        onUpdate(ResponsivenessRpmResult(progress = 0.08f))

        // Phase 1: Idle transaction baseline (6 sequential HTTP requests)
        val idleTimes = mutableListOf<Double>()
        repeat(6) { idx ->
            if (!currentCoroutineContext().isActive) return@withContext ResponsivenessRpmResult()
            measureTinyHttpsTxMs()?.let { idleTimes += it }
            onUpdate(ResponsivenessRpmResult(progress = 0.1f + idx * 0.04f))
        }
        if (idleTimes.isEmpty()) {
            val fail = ResponsivenessRpmResult(error = "Unable to reach Cloudflare edge for RPM test")
            onUpdate(fail)
            return@withContext fail
        }
        val idleAvg = idleTimes.average().coerceAtLeast(1.0)
        val idleRpm = (60_000.0 / idleAvg).toInt().coerceAtLeast(1)

        // Phase 2: Working-conditions RPM under 3 concurrent downlink streams for 4.5s
        val dlBytes = AtomicLong(0L)
        val loadedTimes = Collections.synchronizedList(mutableListOf<Double>())
        val startNs = System.nanoTime()
        val deadlineMs = System.currentTimeMillis() + 4_500L

        coroutineScope {
            val loadJobs = List(3) {
                launch(Dispatchers.IO) {
                    val buf = ByteArray(32_768)
                    while (isActive && System.currentTimeMillis() < deadlineMs) {
                        runCatching {
                            val conn = (URL("https://speed.cloudflare.com/__down?bytes=10000000").openConnection() as HttpsURLConnection).apply {
                                connectTimeout = 3_000
                                readTimeout = 3_000
                                useCaches = false
                                setRequestProperty("User-Agent", "WiCellLog/4.0")
                            }
                            try {
                                if (conn.responseCode in 200..299) {
                                    conn.inputStream.use { ins ->
                                        while (isActive && System.currentTimeMillis() < deadlineMs) {
                                            val n = ins.read(buf)
                                            if (n <= 0) break
                                            dlBytes.addAndGet(n.toLong())
                                        }
                                    }
                                }
                            } finally {
                                conn.disconnect()
                            }
                        }
                    }
                }
            }

            val txJob = launch(Dispatchers.IO) {
                delay(400L) // let load flows ramp up
                while (isActive && System.currentTimeMillis() < deadlineMs) {
                    measureTinyHttpsTxMs(timeoutMs = 2_500)?.let { loadedTimes += it }
                    val elapsedSec = ((System.nanoTime() - startNs) / 1_000_000_000.0).coerceAtLeast(0.2)
                    val curMbps = (dlBytes.get() * 8.0 / 1_000_000.0) / elapsedSec
                    val curAvg = if (loadedTimes.isNotEmpty()) loadedTimes.average() else idleAvg
                    val curRpm = (60_000.0 / curAvg.coerceAtLeast(1.0)).toInt()
                    val pct = (1f - ((deadlineMs - System.currentTimeMillis()).coerceAtLeast(0L) / 4500f)).coerceIn(0f, 1f)
                    onUpdate(
                        ResponsivenessRpmResult(
                            idleRpm = idleRpm,
                            workingRpm = curRpm,
                            idleAvgMs = idleAvg,
                            workingAvgMs = curAvg,
                            downloadLoadMbps = curMbps,
                            rating = classifyRpmRating(curRpm),
                            grade = gradeRpm(curRpm),
                            progress = 0.35f + pct * 0.6f
                        )
                    )
                }
            }

            loadJobs.forEach { it.join() }
            txJob.cancelAndJoin()
        }

        val elapsedSec = ((System.nanoTime() - startNs) / 1_000_000_000.0).coerceAtLeast(0.3)
        val mbps = (dlBytes.get() * 8.0 / 1_000_000.0) / elapsedSec
        val workAvg = if (loadedTimes.isNotEmpty()) loadedTimes.average().coerceAtLeast(1.0) else idleAvg
        val workRpm = (60_000.0 / workAvg).toInt().coerceAtLeast(1)

        val finalRes = ResponsivenessRpmResult(
            idleRpm = idleRpm,
            workingRpm = workRpm,
            idleAvgMs = idleAvg,
            workingAvgMs = workAvg,
            downloadLoadMbps = mbps,
            rating = classifyRpmRating(workRpm),
            grade = gradeRpm(workRpm),
            progress = 1f
        )
        onUpdate(finalRes)
        finalRes
    }

    private fun measureTinyHttpsTxMs(timeoutMs: Int = 2_500): Double? = runCatching {
        val t0 = System.nanoTime()
        val conn = (URL("https://speed.cloudflare.com/__down?bytes=0").openConnection() as HttpsURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            useCaches = false
            setRequestProperty("User-Agent", "WiCellLog/4.0")
            setRequestProperty("Connection", "close")
        }
        try {
            val code = conn.responseCode
            if (code in 200..399) (System.nanoTime() - t0) / 1_000_000.0 else null
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    internal fun classifyRpmRating(rpm: Int): RpmRating = when {
        rpm >= 1000 -> RpmRating.HIGH
        rpm >= 300 -> RpmRating.MEDIUM
        else -> RpmRating.LOW
    }

    internal fun gradeRpm(rpm: Int): SignalGrade = when {
        rpm >= 1200 -> SignalGrade.A_PLUS
        rpm >= 800 -> SignalGrade.A
        rpm >= 400 -> SignalGrade.B
        rpm >= 200 -> SignalGrade.C
        else -> SignalGrade.D
    }

    // ======================== #83: IPv6 vs IPv4 Happy Eyeballs (RFC 8305) Race ========================

    suspend fun runHappyEyeballsRace(hostInput: String = "cloudflare.com"): HappyEyeballsResult =
        withContext(Dispatchers.IO) {
            val (host, _) = parseHostAndPort(hostInput, 443)
            if (host.isBlank()) {
                return@withContext HappyEyeballsResult(
                    host = hostInput, ipv4 = null, ipv6 = null, deltaMs = null,
                    rfc8305Winner = "—", verdict = HappyEyeballsVerdict.OFFLINE, error = "Invalid host"
                )
            }

            val allAddrs = runCatching { InetAddress.getAllByName(host).toList() }.getOrDefault(emptyList())
            val v4Addr = allAddrs.firstOrNull { it is Inet4Address }
            val v6Addr = allAddrs.firstOrNull { it is Inet6Address }

            if (v4Addr == null && v6Addr == null) {
                return@withContext HappyEyeballsResult(
                    host = host, ipv4 = null, ipv6 = null, deltaMs = null,
                    rfc8305Winner = "—", verdict = HappyEyeballsVerdict.OFFLINE, error = "DNS resolution failed"
                )
            }

            coroutineScope {
                val v4Job = async { v4Addr?.let { probeStackTiming(host, it) } }
                val v6Job = async { v6Addr?.let { probeStackTiming(host, it) } }
                val r4 = v4Job.await()
                val r6 = v6Job.await()

                val v4Ok = r4?.reachable == true && r4.totalMs != null
                val v6Ok = r6?.reachable == true && r6.totalMs != null

                val (verdict, winner, delta) = when {
                    v4Ok && v6Ok -> {
                        val d = r6!!.totalMs!! - r4!!.totalMs!!
                        when {
                            d <= -8.0 -> Triple(HappyEyeballsVerdict.IPV6_FASTER, "IPv6", d)
                            d >= 8.0 -> Triple(HappyEyeballsVerdict.IPV4_FASTER, "IPv4", d)
                            else -> Triple(HappyEyeballsVerdict.PARITY, "IPv6 (RFC 8305 preferred)", d)
                        }
                    }
                    v4Ok && v6Addr != null && !v6Ok -> Triple(HappyEyeballsVerdict.IPV6_BROKEN, "IPv4 Fallback", null)
                    v4Ok && v6Addr == null -> Triple(HappyEyeballsVerdict.IPV4_ONLY, "IPv4", null)
                    v6Ok && !v4Ok -> Triple(HappyEyeballsVerdict.IPV6_FASTER, "IPv6", null)
                    else -> Triple(HappyEyeballsVerdict.OFFLINE, "None", null)
                }

                HappyEyeballsResult(
                    host = host,
                    ipv4 = r4,
                    ipv6 = r6,
                    deltaMs = delta,
                    rfc8305Winner = winner,
                    verdict = verdict
                )
            }
        }

    private fun probeStackTiming(sniHost: String, addr: InetAddress): IpStackProbeTiming {
        val ip = addr.hostAddress.orEmpty()
        return runCatching {
            val t0 = System.nanoTime()
            val raw = Socket()
            val tTcp: Long
            val ssl: SSLSocket
            try {
                raw.connect(InetSocketAddress(addr, 443), 3_000)
                tTcp = System.nanoTime()
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                ssl = factory.createSocket(raw, sniHost, 443, true) as SSLSocket
            } catch (e: Throwable) {
                runCatching { raw.close() }
                throw e
            }
            ssl.use { sock ->
                val params = sock.sslParameters
                if (!sniHost.contains(":") && sniHost.any { it.isLetter() }) {
                    runCatching { params.serverNames = listOf(SNIHostName(sniHost)) }
                }
                sock.sslParameters = params
                sock.soTimeout = 3_000
                sock.startHandshake()
                val tTls = System.nanoTime()
                val req = "HEAD / HTTP/1.1\r\nHost: $sniHost\r\nUser-Agent: WiCellLog/4.0\r\nConnection: close\r\n\r\n"
                sock.outputStream.write(req.toByteArray(StandardCharsets.US_ASCII))
                sock.outputStream.flush()
                val br = BufferedReader(InputStreamReader(sock.inputStream))
                br.readLine()
                val tTtfb = System.nanoTime()
                val tcpMs = (tTcp - t0) / 1_000_000.0
                val tlsMs = (tTls - tTcp) / 1_000_000.0
                val ttfbMs = (tTtfb - tTls) / 1_000_000.0
                IpStackProbeTiming(
                    ipAddress = ip,
                    reachable = true,
                    tcpConnectMs = tcpMs,
                    tlsHandshakeMs = tlsMs,
                    httpTtfbMs = ttfbMs,
                    totalMs = tcpMs + tlsMs + ttfbMs
                )
            }
        }.getOrElse { err ->
            IpStackProbeTiming(
                ipAddress = ip,
                reachable = false,
                tcpConnectMs = null,
                tlsHandshakeMs = null,
                httpTtfbMs = null,
                totalMs = null,
                error = err.javaClass.simpleName
            )
        }
    }

    // ======================== #84: HTTP/3 QUIC (UDP:443) Reachability Probe ========================

    suspend fun probeHttp3Quic(hostInput: String = "cloudflare.com", port: Int = 443): QuicHttp3ProbeResult =
        withContext(Dispatchers.IO) {
            val (host, resolvedPort) = parseHostAndPort(hostInput, port)
            if (host.isBlank()) {
                return@withContext QuicHttp3ProbeResult(host = hostInput, port = port, quicReachable = false, udpRttMs = null, error = "Invalid host")
            }
            val addr = runCatching { InetAddress.getByName(host) }.getOrNull()
                ?: return@withContext QuicHttp3ProbeResult(host = host, port = resolvedPort, quicReachable = false, udpRttMs = null, error = "DNS lookup failed")

            val probe = ApexProtocolCodec.buildQuicVersionNegotiationProbe()
            val result = runCatching {
                DatagramSocket().use { sock ->
                    sock.soTimeout = 2_200
                    val t0 = System.nanoTime()
                    sock.send(DatagramPacket(probe, probe.size, addr, resolvedPort))
                    val buf = ByteArray(1500)
                    val dp = DatagramPacket(buf, buf.size)
                    sock.receive(dp)
                    val rttMs = (System.nanoTime() - t0) / 1_000_000.0
                    val versions = ApexProtocolCodec.parseQuicVersionNegotiation(dp.data, dp.length)
                    val isLongHeader = dp.length >= 7 && (dp.data[0].toInt() and 0x80) != 0
                    if (versions != null) {
                        QuicHttp3ProbeResult(
                            host = host,
                            port = resolvedPort,
                            quicReachable = true,
                            udpRttMs = rttMs,
                            supportedVersions = versions,
                            udp443LikelyBlocked = false
                        )
                    } else if (isLongHeader) {
                        QuicHttp3ProbeResult(
                            host = host,
                            port = resolvedPort,
                            quicReachable = true,
                            udpRttMs = rttMs,
                            supportedVersions = listOf("QUIC Long-Header Reply"),
                            udp443LikelyBlocked = false
                        )
                    } else {
                        null
                    }
                }
            }.getOrNull()

            result ?: QuicHttp3ProbeResult(
                host = host,
                port = resolvedPort,
                quicReachable = false,
                udpRttMs = null,
                udp443LikelyBlocked = true,
                error = "No UDP:$resolvedPort QUIC response (UDP/$resolvedPort may be blocked or host has no HTTP/3)"
            )
        }

    // ======================== #92: Android Device & Network Hardening Posture Auditor ========================

    suspend fun auditAndroidDeviceHardening(
        context: Context,
        wifi: WifiConnectionInfo
    ): DeviceHardeningReport = withContext(Dispatchers.IO) {
        val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val activeNet = cm?.activeNetwork
        val caps = activeNet?.let { cm.getNetworkCapabilities(it) }
        val linkProps = activeNet?.let { cm.getLinkProperties(it) }

        val checks = mutableListOf<DeviceHardeningCheck>()
        var score = 100

        // 1. Android Security Patch Level Age
        val patchStr = Build.VERSION.SECURITY_PATCH.orEmpty()
        val patchAgeDays = runCatching {
            val d = LocalDate.parse(patchStr)
            ChronoUnit.DAYS.between(d, LocalDate.now()).toInt().coerceAtLeast(0)
        }.getOrNull()
        val patchOk = patchAgeDays != null && patchAgeDays <= 180
        checks += DeviceHardeningCheck(
            code = HardeningCheckCode.SECURITY_PATCH_AGE,
            passed = patchOk,
            severity = if ((patchAgeDays ?: 0) > 365) RiskSeverity.HIGH else if (!patchOk) RiskSeverity.MEDIUM else RiskSeverity.INFO,
            observedValue = if (patchAgeDays != null) "$patchStr (${patchAgeDays}d ago)" else patchStr.ifBlank { "Unknown" }
        )
        if (!patchOk) score -= if ((patchAgeDays ?: 0) > 365) 18 else 10

        // 2. User-Installed Root CA Certificates (MITM interception risk!)
        val userCas = mutableListOf<String>()
        runCatching {
            val ks = KeyStore.getInstance("AndroidCAStore")
            ks.load(null, null)
            val aliases = ks.aliases()
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement()
                if (alias.startsWith("user:")) {
                    val cert = ks.getCertificate(alias) as? X509Certificate
                    val cn = cert?.subjectX500Principal?.name?.substringAfter("CN=", alias)?.substringBefore(",") ?: alias
                    userCas += cn
                }
            }
        }
        val noUserCas = userCas.isEmpty()
        checks += DeviceHardeningCheck(
            code = HardeningCheckCode.USER_INSTALLED_CA,
            passed = noUserCas,
            severity = if (noUserCas) RiskSeverity.INFO else RiskSeverity.CRITICAL,
            observedValue = if (noUserCas) "0 User CAs" else "${userCas.size} User CA(s): ${userCas.take(3).joinToString()}"
        )
        if (!noUserCas) score -= 28

        // 3. System HTTP Proxy Detection
        val proxy = detectSystemHttpProxy(cm)
        val noProxy = proxy.isBlank()
        checks += DeviceHardeningCheck(
            code = HardeningCheckCode.SYSTEM_HTTP_PROXY,
            passed = noProxy,
            severity = if (noProxy) RiskSeverity.INFO else RiskSeverity.HIGH,
            observedValue = if (noProxy) "None" else proxy
        )
        if (!noProxy) score -= 18

        // 4. Private DNS (DoT) Status
        val privateDnsActive = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && linkProps?.isPrivateDnsActive == true
        val privateDnsServer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            linkProps?.privateDnsServerName.orEmpty()
        } else {
            ""
        }
        val dnsMode = when {
            privateDnsActive && privateDnsServer.isNotBlank() -> "Strict ($privateDnsServer)"
            privateDnsActive -> "Automatic DoT"
            else -> "Off (Plain UDP :53)"
        }
        checks += DeviceHardeningCheck(
            code = HardeningCheckCode.PRIVATE_DNS_DOT,
            passed = privateDnsActive,
            severity = if (privateDnsActive) RiskSeverity.INFO else RiskSeverity.MEDIUM,
            observedValue = dnsMode
        )
        if (!privateDnsActive) score -= 12

        // 5. VPN Tunnel Status
        val vpnActive = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        checks += DeviceHardeningCheck(
            code = HardeningCheckCode.VPN_TUNNEL_ACTIVE,
            passed = vpnActive,
            severity = if (vpnActive) RiskSeverity.INFO else RiskSeverity.LOW,
            observedValue = if (vpnActive) "Active VPN" else "No VPN"
        )
        if (!vpnActive && wifi.securityLabel.contains("Open", ignoreCase = true)) score -= 10

        // 6. USB / Wireless ADB Debugging State
        val adbEnabled = runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) != 0
        }.getOrNull()
        checks += DeviceHardeningCheck(
            code = HardeningCheckCode.ADB_DEBUGGING_STATE,
            passed = adbEnabled != true,
            severity = if (adbEnabled == true) RiskSeverity.MEDIUM else RiskSeverity.INFO,
            observedValue = when (adbEnabled) {
                true -> "ADB Enabled"
                false -> "ADB Off"
                null -> "Unavailable"
            }
        )
        if (adbEnabled == true) score -= 8

        // 7. Wi-Fi MAC Randomization Privacy
        val (_, localMac) = readScanThrottleAndLocalMac(context)
        val macRand = ApexRfSecurityEngine.isLocallyAdministeredMac(localMac)
        val macPassed = macRand != false
        checks += DeviceHardeningCheck(
            code = HardeningCheckCode.WIFI_MAC_RANDOMIZED,
            passed = macPassed,
            severity = if (macPassed) RiskSeverity.INFO else RiskSeverity.MEDIUM,
            observedValue = when (macRand) {
                true -> "Randomized LAA ($localMac)"
                false -> "Hardware OUI Exposed ($localMac)"
                null -> "OS-Shielded (Private)"
            }
        )
        if (!macPassed) score -= 12

        val clamped = score.coerceIn(0, 100)
        DeviceHardeningReport(
            securityPatchDate = patchStr.ifBlank { "Unknown" },
            patchAgeDays = patchAgeDays,
            userInstalledCaCount = userCas.size,
            userCaNames = userCas,
            activeProxy = proxy,
            privateDnsMode = dnsMode,
            vpnActive = vpnActive,
            adbEnabled = adbEnabled,
            score = clamped,
            grade = RfFrequencyDecoder.gradeFromScore(clamped),
            checks = checks
        )
    }

    private fun detectSystemHttpProxy(cm: ConnectivityManager?): String {
        val defaultProxy = cm?.defaultProxy
        if (defaultProxy != null && !defaultProxy.host.isNullOrBlank()) {
            return "${defaultProxy.host}:${defaultProxy.port}"
        }
        val propHost = System.getProperty("http.proxyHost").orEmpty().trim()
        val propPort = System.getProperty("http.proxyPort").orEmpty().trim()
        return if (propHost.isNotBlank()) "$propHost:$propPort" else ""
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString(":") { "%02X".format(Locale.US, it.toInt() and 0xFF) }
}
