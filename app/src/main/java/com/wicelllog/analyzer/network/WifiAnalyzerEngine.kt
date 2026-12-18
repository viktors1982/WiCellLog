package com.wicelllog.analyzer.network

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.net.wifi.ScanResult
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import androidx.core.content.ContextCompat
import com.wicelllog.analyzer.data.model.WifiBand
import com.wicelllog.analyzer.data.model.WifiConnectionInfo
import com.wicelllog.analyzer.data.model.WifiScanAp
import com.wicelllog.analyzer.data.model.WifiStandard
import com.wicelllog.analyzer.domain.OuiVendorLookup
import com.wicelllog.analyzer.domain.RfFrequencyDecoder
import com.wicelllog.analyzer.domain.SubnetCidrCalculator
import com.wicelllog.analyzer.domain.WifiIeDecoder
import com.wicelllog.analyzer.domain.WifiSpectrumAnalyzer
import java.net.Inet4Address
import java.net.Inet6Address

class WifiAnalyzerEngine(private val context: Context) {

    private val wifiManager: WifiManager? =
        context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
    private val connectivityManager: ConnectivityManager? =
        context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager

    // Tracks foreground scan timestamps to display Android's 4 scans / 2 min quota transparently
    private val scanTimestamps = ArrayDeque<Long>()

    fun hasLocationPermission(): Boolean =
        ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) ==
            PackageManager.PERMISSION_GRANTED

    fun remainingScanQuota(nowMs: Long = System.currentTimeMillis()): Int {
        synchronized(scanTimestamps) {
            while (scanTimestamps.isNotEmpty() && nowMs - scanTimestamps.first() > 120_000L) {
                scanTimestamps.removeFirst()
            }
            return (4 - scanTimestamps.size).coerceAtLeast(0)
        }
    }

    @Suppress("DEPRECATION")
    fun triggerScan(): Boolean {
        val wm = wifiManager ?: return false
        val started = runCatching { wm.startScan() }.getOrDefault(false)
        if (started) {
            val now = System.currentTimeMillis()
            synchronized(scanTimestamps) {
                while (scanTimestamps.isNotEmpty() && now - scanTimestamps.first() > 120_000L) {
                    scanTimestamps.removeFirst()
                }
                scanTimestamps.addLast(now)
            }
        }
        return started
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    fun readConnectionInfo(preScannedAps: List<WifiScanAp>? = null): WifiConnectionInfo {
        val cm = connectivityManager
        val wm = wifiManager ?: return WifiConnectionInfo()

        val activeNetwork = cm?.activeNetwork
        val activeCaps = activeNetwork?.let { cm.getNetworkCapabilities(it) }
        // Find the Wi-Fi network even if a VPN is active or Wi-Fi has no WAN route (local-only AP)
        val wifiNetwork = when {
            activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> activeNetwork
            cm != null -> runCatching {
                cm.allNetworks.firstOrNull { net ->
                    cm.getNetworkCapabilities(net)?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
                }
            }.getOrNull()
            else -> null
        }
        val wifiCaps = wifiNetwork?.let { cm?.getNetworkCapabilities(it) }
        val isWifiTransport = wifiCaps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true

        val wifiInfo: WifiInfo? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && wifiCaps != null) {
            (wifiCaps.transportInfo as? WifiInfo) ?: runCatching { wm.connectionInfo }.getOrNull()
        } else {
            runCatching { wm.connectionInfo }.getOrNull()
        }

        val hasValidLink = isWifiTransport ||
            (wifiInfo != null && (wifiInfo.networkId != -1 || (wifiInfo.rssi > -120 && wifiInfo.frequency > 2000)))
        if (!hasValidLink || wifiInfo == null) {
            return WifiConnectionInfo(isConnected = false)
        }

        val linkProps: LinkProperties? = (wifiNetwork ?: activeNetwork)?.let { cm?.getLinkProperties(it) }
        val rawSsid = wifiInfo.ssid?.removePrefix("\"")?.removeSuffix("\"") ?: ""
        val cleanSsid = if (rawSsid == "<unknown ssid>") "Hidden / Location Off" else rawSsid
        val bssid = OuiVendorLookup.normalizeMac(wifiInfo.bssid)
        val rssi = wifiInfo.rssi
        val freq = wifiInfo.frequency
        val band = RfFrequencyDecoder.wifiBandFromFrequency(freq)
        val channel = RfFrequencyDecoder.wifiChannelFromFrequency(freq)

        val standard = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            mapWifiStandard(wifiInfo.wifiStandard, band)
        } else {
            WifiStandard.UNKNOWN
        }

        val txSpeed = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            wifiInfo.txLinkSpeedMbps.takeIf { it > 0 } ?: wifiInfo.linkSpeed
        } else {
            wifiInfo.linkSpeed
        }
        val rxSpeed = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            wifiInfo.rxLinkSpeedMbps.takeIf { it > 0 } ?: wifiInfo.linkSpeed
        } else {
            wifiInfo.linkSpeed
        }

        var ipv4 = ""
        var ipv6 = ""
        var prefix = 24
        linkProps?.linkAddresses?.forEach { la ->
            val addr = la.address
            if (addr is Inet4Address && !addr.isLoopbackAddress) {
                ipv4 = addr.hostAddress.orEmpty()
                prefix = la.prefixLength
            } else if (addr is Inet6Address && !addr.isLoopbackAddress && ipv6.isEmpty()) {
                ipv6 = addr.hostAddress.orEmpty().substringBefore("%")
            }
        }

        val gateway = linkProps?.routes
            ?.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
            ?.gateway?.hostAddress.orEmpty()
            .ifBlank {
                val dhcpGw = runCatching { wm.dhcpInfo?.gateway ?: 0 }.getOrDefault(0)
                if (dhcpGw != 0) intToLittleEndianIp(dhcpGw) else ""
            }

        val dns = linkProps?.dnsServers
            ?.mapNotNull { it.hostAddress }
            ?.distinct()
            ?: emptyList()

        val subnetMask = SubnetCidrCalculator.calculate("0.0.0.0/$prefix")?.subnetMask ?: "255.255.255.0"
        val score = RfFrequencyDecoder.wifiQualityScore(rssi)

        // Attempt to match connected BSSID in scan results to obtain channel width & security label
        val scanPool = preScannedAps ?: readScanResults(connectedBssid = bssid)
        val matchedAp = scanPool.firstOrNull {
            bssid.isNotBlank() && it.bssid.equals(bssid, ignoreCase = true)
        }

        return WifiConnectionInfo(
            isConnected = true,
            ssid = cleanSsid.ifBlank { "Connected Wi-Fi" },
            bssid = bssid,
            rssiDbm = rssi,
            linkSpeedMbps = wifiInfo.linkSpeed.coerceAtLeast(0),
            txLinkSpeedMbps = txSpeed.coerceAtLeast(0),
            rxLinkSpeedMbps = rxSpeed.coerceAtLeast(0),
            frequencyMhz = freq,
            channel = channel,
            channelWidthMhz = matchedAp?.channelWidthMhz ?: 20,
            band = band,
            standard = if (standard == WifiStandard.UNKNOWN && matchedAp != null) matchedAp.standard else standard,
            ipAddress = ipv4,
            ipv6Address = ipv6,
            gatewayIp = gateway,
            subnetMask = subnetMask,
            cidrPrefix = prefix,
            dnsServers = dns,
            vendor = OuiVendorLookup.lookupVendor(bssid),
            securityLabel = matchedAp?.security?.label ?: "",
            qualityScore = score,
            grade = RfFrequencyDecoder.gradeFromScore(score)
        )
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    fun readScanResults(connectedBssid: String? = null): List<WifiScanAp> {
        val wm = wifiManager ?: return emptyList()
        if (!hasLocationPermission()) return emptyList()
        val results: List<ScanResult> = runCatching { wm.scanResults }.getOrDefault(emptyList())
        val normConnected = OuiVendorLookup.normalizeMac(connectedBssid)

        return results.mapNotNull { sr ->
            val bssid = OuiVendorLookup.normalizeMac(sr.BSSID)
            if (bssid.isBlank()) return@mapNotNull null

            val ssid = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                sr.wifiSsid?.toString()?.removePrefix("\"")?.removeSuffix("\"") ?: sr.SSID.orEmpty()
            } else {
                sr.SSID.orEmpty()
            }
            val freq = sr.frequency
            val band = RfFrequencyDecoder.wifiBandFromFrequency(freq)
            val widthMhz = mapChannelWidth(sr.channelWidth)
            val centerFreq = if (sr.centerFreq0 > 0) sr.centerFreq0 else freq
            val channel = RfFrequencyDecoder.wifiChannelFromFrequency(freq)
            val centerChannel = RfFrequencyDecoder.wifiChannelFromFrequency(centerFreq).takeIf { it > 0 } ?: channel
            val standard = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                mapWifiStandard(sr.wifiStandard, band)
            } else {
                WifiStandard.UNKNOWN
            }
            val caps = sr.capabilities.orEmpty()
            val rawIes = extractRawInformationElements(sr)
            val ieFlags = WifiIeDecoder.decode(rawIes, caps, band, channel, widthMhz, centerChannel)
            val (isMlo, mloLinks) = extractWifi7MloInfo(sr)

            WifiScanAp(
                ssid = ssid,
                bssid = bssid,
                rssiDbm = sr.level,
                frequencyMhz = freq,
                centerFreq0Mhz = centerFreq,
                channel = channel,
                centerChannel = centerChannel,
                channelWidthMhz = widthMhz,
                band = band,
                standard = standard,
                security = WifiSpectrumAnalyzer.parseSecurity(caps),
                capabilities = caps,
                hasWps = WifiSpectrumAnalyzer.hasWps(caps),
                isHidden = ssid.isBlank(),
                vendor = OuiVendorLookup.lookupVendor(bssid),
                isConnected = normConnected.isNotBlank() && bssid.equals(normConnected, ignoreCase = true),
                supports80211k = ieFlags.supports80211k,
                supports80211v = ieFlags.supports80211v,
                supports80211r = ieFlags.supports80211r,
                supportsPmf = ieFlags.supportsPmf,
                isDfsChannel = ieFlags.isDfsChannel,
                isWifi7Mlo = isMlo,
                mloLinkCount = mloLinks
            )
        }.sortedByDescending { it.rssiDbm }
            .distinctBy { "${it.bssid.uppercase()}_${it.frequencyMhz}" }
    }

    private fun mapChannelWidth(widthCode: Int): Int = when (widthCode) {
        ScanResult.CHANNEL_WIDTH_20MHZ -> 20
        ScanResult.CHANNEL_WIDTH_40MHZ -> 40
        ScanResult.CHANNEL_WIDTH_80MHZ -> 80
        ScanResult.CHANNEL_WIDTH_160MHZ, ScanResult.CHANNEL_WIDTH_80MHZ_PLUS_MHZ -> 160
        else -> {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                widthCode == ScanResult.CHANNEL_WIDTH_320MHZ
            ) {
                320
            } else {
                20
            }
        }
    }

    private fun mapWifiStandard(std: Int, band: WifiBand): WifiStandard {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return WifiStandard.UNKNOWN
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && std == ScanResult.WIFI_STANDARD_11BE) {
            return WifiStandard.WIFI_7
        }
        return when (std) {
            ScanResult.WIFI_STANDARD_11AX -> if (band == WifiBand.BAND_6_GHZ) WifiStandard.WIFI_6E else WifiStandard.WIFI_6
            ScanResult.WIFI_STANDARD_11AC -> WifiStandard.WIFI_5
            ScanResult.WIFI_STANDARD_11N -> WifiStandard.WIFI_4
            ScanResult.WIFI_STANDARD_LEGACY -> WifiStandard.LEGACY
            else -> WifiStandard.UNKNOWN
        }
    }

    private fun extractRawInformationElements(sr: ScanResult): List<WifiIeDecoder.RawInformationElement> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return emptyList()
        return runCatching {
            sr.informationElements.map { ie ->
                val buf = ie.bytes
                val dup = buf.duplicate()
                val arr = ByteArray(dup.remaining())
                dup.get(arr)
                WifiIeDecoder.RawInformationElement(id = ie.id, bytes = arr)
            }
        }.getOrDefault(emptyList())
    }

    private fun extractWifi7MloInfo(sr: ScanResult): Pair<Boolean, Int> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false to 0
        return runCatching {
            val mldMac = sr.apMldMacAddress
            val links = sr.affiliatedMloLinks
            val hasMlo = mldMac != null || links.isNotEmpty()
            hasMlo to links.size
        }.getOrDefault(false to 0)
    }

    private fun intToLittleEndianIp(ip: Int): String =
        "${ip and 0xFF}.${(ip shr 8) and 0xFF}.${(ip shr 16) and 0xFF}.${(ip shr 24) and 0xFF}"
}
