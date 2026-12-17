package com.wicelllog.analyzer.network

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import com.wicelllog.analyzer.data.model.DiscoveredService
import com.wicelllog.analyzer.data.model.LanHost
import com.wicelllog.analyzer.domain.NetworkPortCatalog
import com.wicelllog.analyzer.domain.OuiVendorLookup
import com.wicelllog.analyzer.domain.SubnetCidrCalculator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.resume

/**
 * Non-root LAN Device Discovery + mDNS/Bonjour + SSDP/UPnP Service Browser
 * compatible with Android 10–16 without requiring root or /proc/net/arp access.
 */
class LanScannerEngine(private val context: Context) {

    private val wifiManager: WifiManager? =
        context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
    private val nsdManager: NsdManager? =
        context.applicationContext.getSystemService(Context.NSD_SERVICE) as? NsdManager

    private val quickProbePorts = listOf(80, 443, 22, 445, 139, 53, 8080, 8123, 631, 62078)

    suspend fun scanSubnet(
        localIp: String,
        prefixLength: Int,
        gatewayIp: String,
        onProgress: (Float) -> Unit = {}
    ): List<LanHost> = withContext(Dispatchers.IO) {
        val targets = SubnetCidrCalculator.generateScanTargets(localIp, prefixLength, maxHosts = 254)
        if (targets.isEmpty()) return@withContext emptyList()

        // Best-effort legacy ARP cache read (works on Android 8–9; safely returns empty on Android 10+)
        val arpMap = readLegacyArpTable()
        val semaphore = Semaphore(40)
        val completed = AtomicInteger(0)
        val total = targets.size.coerceAtLeast(1)

        val discovered = coroutineScope {
            targets.map { ip ->
                async {
                    semaphore.withPermit {
                        val host = probeHost(
                            ip = ip,
                            localIp = localIp,
                            gatewayIp = gatewayIp,
                            macFromArp = arpMap[ip].orEmpty()
                        )
                        val done = completed.incrementAndGet()
                        onProgress(done.toFloat() / total.toFloat())
                        host
                    }
                }
            }.awaitAll().filterNotNull()
        }

        discovered.sortedWith(
            compareByDescending<LanHost> { it.isGateway }
                .thenByDescending { it.isLocalDevice }
                .thenBy { SubnetCidrCalculator.parseIpv4ToLong(it.ipAddress) ?: Long.MAX_VALUE }
        )
    }

    private fun probeHost(
        ip: String,
        localIp: String,
        gatewayIp: String,
        macFromArp: String
    ): LanHost? {
        val isSelf = ip == localIp
        val isGateway = ip == gatewayIp
        val startNs = System.nanoTime()

        val addr = runCatching { InetAddress.getByName(ip) }.getOrNull() ?: return null
        var reachable = isSelf
        var method = if (isSelf) "Local Interface" else ""

        if (!reachable) {
            reachable = runCatching { addr.isReachable(280) }.getOrDefault(false)
            if (reachable) method = "ICMP"
        }

        val openPorts = mutableListOf<Int>()
        // Probe key ports on responsive hosts OR fallback TCP connect probe for hosts blocking ICMP
        val portsToCheck = if (reachable || isGateway) quickProbePorts else listOf(80, 443, 22, 445, 8080, 62078)
        for (port in portsToCheck) {
            val open = tryTcpConnect(ip, port, timeoutMs = if (reachable) 180 else 130)
            if (open) {
                openPorts += port
                if (!reachable) {
                    reachable = true
                    method = "TCP:$port"
                }
            }
        }

        if (!reachable && !isGateway) return null

        val rttMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
        val rawHost = runCatching { addr.canonicalHostName }.getOrDefault("")
        val hostname = if (rawHost == ip) "" else rawHost
        val vendor = if (macFromArp.isNotBlank()) OuiVendorLookup.lookupVendor(macFromArp) else ""
        val type = NetworkPortCatalog.classifyDeviceType(
            isGateway = isGateway,
            isLocalDevice = isSelf,
            hostname = hostname,
            vendor = vendor,
            openPorts = openPorts
        )

        return LanHost(
            ipAddress = ip,
            hostname = hostname,
            macAddress = macFromArp,
            vendor = vendor,
            deviceType = type,
            isGateway = isGateway,
            isLocalDevice = isSelf,
            rttMs = rttMs,
            openPorts = openPorts.sorted(),
            discoveryMethod = method.ifBlank { "Gateway" }
        )
    }

    private fun tryTcpConnect(ip: String, port: Int, timeoutMs: Int): Boolean =
        runCatching {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(ip, port), timeoutMs)
                true
            }
        }.getOrDefault(false)

    private fun readLegacyArpTable(): Map<String, String> {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) return emptyMap()
        return runCatching {
            val file = File("/proc/net/arp")
            if (!file.canRead()) return emptyMap()
            val result = mutableMapOf<String, String>()
            file.readLines().drop(1).forEach { line ->
                val parts = line.trim().split(Regex("\\s+"))
                if (parts.size >= 4) {
                    val ip = parts[0]
                    val mac = OuiVendorLookup.normalizeMac(parts[3])
                    if (mac != "00:00:00:00:00:00" && mac.length == 17) {
                        result[ip] = mac
                    }
                }
            }
            result
        }.getOrDefault(emptyMap())
    }

    /**
     * Runs simultaneous mDNS/Bonjour (NsdManager) + SSDP/UPnP multicast discovery
     * for [durationMs] while holding a non-reference-counted MulticastLock.
     */
    suspend fun discoverLocalServices(durationMs: Long = 4_000L): List<DiscoveredService> =
        withContext(Dispatchers.IO) {
            val found = Collections.synchronizedList(mutableListOf<DiscoveredService>())
            val multicastLock = runCatching {
                wifiManager?.createMulticastLock("WiCellLogMulticast")?.apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }.getOrNull()

            try {
                coroutineScope {
                    val ssdpJob = async { discoverSsdp(found, timeoutMs = (durationMs - 400L).coerceAtLeast(1500L)) }
                    val mdnsJob = async { discoverMdns(found, durationMs = durationMs) }
                    ssdpJob.await()
                    mdnsJob.await()
                }
            } finally {
                runCatching {
                    if (multicastLock?.isHeld == true) multicastLock.release()
                }
            }

            found.distinctBy { "${it.protocol}:${it.host}:${it.port}:${it.name}" }
                .sortedWith(compareBy({ it.protocol }, { it.name }))
        }

    private fun discoverSsdp(out: MutableList<DiscoveredService>, timeoutMs: Long) {
        val mSearch = (
            "M-SEARCH * HTTP/1.1\r\n" +
                "HOST: 239.255.255.250:1900\r\n" +
                "MAN: \"ssdp:discover\"\r\n" +
                "MX: 2\r\n" +
                "ST: ssdp:all\r\n\r\n"
            ).toByteArray(Charsets.UTF_8)

        runCatching {
            DatagramSocket().use { socket ->
                socket.soTimeout = 600
                val group = InetAddress.getByName("239.255.255.250")
                socket.send(DatagramPacket(mSearch, mSearch.size, group, 1900))
                val deadline = System.currentTimeMillis() + timeoutMs
                val buf = ByteArray(2048)

                while (System.currentTimeMillis() < deadline) {
                    val packet = DatagramPacket(buf, buf.size)
                    val received = runCatching {
                        socket.receive(packet)
                        true
                    }.getOrDefault(false)
                    if (!received) continue

                    val payload = String(packet.data, 0, packet.length, Charsets.UTF_8)
                    val headers = payload.lines()
                        .mapNotNull { line ->
                            val idx = line.indexOf(':')
                            if (idx > 0) line.substring(0, idx).trim().lowercase() to line.substring(idx + 1).trim()
                            else null
                        }.toMap()

                    val server = headers["server"].orEmpty()
                    val st = headers["st"] ?: headers["nt"] ?: "upnp:device"
                    val location = headers["location"].orEmpty()
                    val host = packet.address?.hostAddress.orEmpty()
                    val port = runCatching { URL(location).port.takeIf { it > 0 } }.getOrNull() ?: 1900

                    out += DiscoveredService(
                        name = server.ifBlank { st }.take(48),
                        protocol = "SSDP/UPnP",
                        serviceType = st.take(42),
                        host = host,
                        port = port,
                        details = location.take(80)
                    )
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private suspend fun discoverMdns(out: MutableList<DiscoveredService>, durationMs: Long) {
        val manager = nsdManager ?: return
        val serviceTypes = listOf(
            "_http._tcp.",
            "_ssh._tcp.",
            "_smb._tcp.",
            "_ipp._tcp.",
            "_googlecast._tcp.",
            "_hap._tcp.",
            "_home-assistant._tcp."
        )
        val activeListeners = Collections.synchronizedList(mutableListOf<NsdManager.DiscoveryListener>())
        val resolveQueue = Channel<NsdServiceInfo>(capacity = Channel.UNLIMITED)
        val seenKeys = Collections.synchronizedSet(mutableSetOf<String>())

        coroutineScope {
            // Single sequential resolver avoids NsdManager.FAILURE_ALREADY_ACTIVE on Android <14
            val resolverJob = launch(Dispatchers.IO) {
                for (serviceInfo in resolveQueue) {
                    val resolved = resolveMdnsServiceSequentially(manager, serviceInfo)
                    if (resolved != null) {
                        out += resolved
                    }
                }
            }

            try {
                for (type in serviceTypes) {
                    val listener = object : NsdManager.DiscoveryListener {
                        override fun onStartDiscoveryFailed(serviceType: String?, errorCode: Int) = Unit
                        override fun onStopDiscoveryFailed(serviceType: String?, errorCode: Int) = Unit
                        override fun onDiscoveryStarted(regType: String?) = Unit
                        override fun onDiscoveryStopped(serviceType: String?) = Unit
                        override fun onServiceLost(serviceInfo: NsdServiceInfo?) = Unit

                        override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                            val key = "${serviceInfo.serviceType}:${serviceInfo.serviceName}"
                            if (seenKeys.add(key)) {
                                resolveQueue.trySend(serviceInfo)
                            }
                        }
                    }
                    val ok = runCatching {
                        manager.discoverServices(type, NsdManager.PROTOCOL_DNS_SD, listener)
                        true
                    }.getOrDefault(false)
                    if (ok) activeListeners += listener
                }

                delay(durationMs)
            } finally {
                // Always tear down discovery listeners even if the coroutine is cancelled
                activeListeners.forEach { listener ->
                    runCatching { manager.stopServiceDiscovery(listener) }
                }
                resolveQueue.close()
                resolverJob.cancel()
            }
        }
    }

    @Suppress("DEPRECATION")
    private suspend fun resolveMdnsServiceSequentially(
        manager: NsdManager,
        serviceInfo: NsdServiceInfo
    ): DiscoveredService? = withTimeoutOrNull(1_200L) {
        suspendCancellableCoroutine { cont ->
            try {
                manager.resolveService(
                    serviceInfo,
                    object : NsdManager.ResolveListener {
                        override fun onResolveFailed(info: NsdServiceInfo?, errorCode: Int) {
                            if (cont.isActive) cont.resume(null)
                        }

                        override fun onServiceResolved(info: NsdServiceInfo) {
                            val hostAddr = info.host?.hostAddress.orEmpty()
                            val svc = DiscoveredService(
                                name = info.serviceName.orEmpty(),
                                protocol = "mDNS",
                                serviceType = info.serviceType.orEmpty().trimEnd('.'),
                                host = hostAddr,
                                port = info.port,
                                details = "${info.serviceName} (${info.port})"
                            )
                            if (cont.isActive) cont.resume(svc)
                        }
                    }
                )
            } catch (_: Throwable) {
                if (cont.isActive) cont.resume(null)
            }
        }
    }
}
