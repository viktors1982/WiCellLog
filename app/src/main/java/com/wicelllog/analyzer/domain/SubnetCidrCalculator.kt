package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.CidrInfo

/**
 * Pure-Kotlin IPv4 CIDR & subnet calculator + safe host enumeration for LAN scanning.
 */
object SubnetCidrCalculator {

    fun parseIpv4ToLong(ip: String): Long? {
        val parts = ip.trim().split(".")
        if (parts.size != 4) return null
        var result = 0L
        for (part in parts) {
            if (part.isEmpty() || !part.all { it.isDigit() }) return null
            val octet = part.toIntOrNull() ?: return null
            if (octet !in 0..255) return null
            result = (result shl 8) or octet.toLong()
        }
        return result
    }

    fun longToIpv4(value: Long): String {
        val v = value and 0xFFFF_FFFFL
        return "${(v shr 24) and 0xFF}.${(v shr 16) and 0xFF}.${(v shr 8) and 0xFF}.${v and 0xFF}"
    }

    fun prefixFromNetmask(mask: String): Int? {
        val m = parseIpv4ToLong(mask) ?: return null
        // Validate contiguous leading 1s followed by 0s
        val inv = (m xor 0xFFFF_FFFFL) and 0xFFFF_FFFFL
        if ((inv and (inv + 1L)) != 0L) return null
        return java.lang.Long.bitCount(m)
    }

    fun calculate(cidrInput: String): CidrInfo? {
        val trimmed = cidrInput.trim()
        val parts = trimmed.split("/")
        if (parts.size > 2) return null
        val ipStr = parts[0].trim()
        val prefix = if (parts.size == 2) {
            val prefixPart = parts[1].trim()
            if (prefixPart.isEmpty() || !prefixPart.all { it.isDigit() }) return null
            prefixPart.toIntOrNull() ?: return null
        } else {
            24
        }
        if (prefix !in 0..32) return null
        val ipLong = parseIpv4ToLong(ipStr) ?: return null

        val maskLong = if (prefix == 0) 0L else (0xFFFF_FFFFL shl (32 - prefix)) and 0xFFFF_FFFFL
        val wildcardLong = maskLong xor 0xFFFF_FFFFL
        val networkLong = ipLong and maskLong
        val broadcastLong = networkLong or wildcardLong

        val total = 1L shl (32 - prefix)
        val (firstUsable, lastUsable, usableCount) = when (prefix) {
            32 -> Triple(networkLong, networkLong, 1L)
            31 -> Triple(networkLong, broadcastLong, 2L)
            else -> Triple(networkLong + 1L, broadcastLong - 1L, (total - 2L).coerceAtLeast(0L))
        }

        return CidrInfo(
            input = "$ipStr/$prefix",
            ipAddress = ipStr,
            prefixLength = prefix,
            subnetMask = longToIpv4(maskLong),
            wildcardMask = longToIpv4(wildcardLong),
            networkAddress = longToIpv4(networkLong),
            broadcastAddress = longToIpv4(broadcastLong),
            firstUsableHost = longToIpv4(firstUsable),
            lastUsableHost = longToIpv4(lastUsable),
            totalAddresses = total,
            usableHosts = usableCount
        )
    }

    /**
     * Generates scannable host IPv4 addresses around [localIp] within [prefixLength].
     * For networks larger than /24 (e.g. /16 corporate Wi-Fi), safely narrows to the
     * local /24 neighborhood (max 254 hosts) so mobile scanning stays fast and polite.
     */
    fun generateScanTargets(localIp: String, prefixLength: Int = 24, maxHosts: Int = 254): List<String> {
        val effectivePrefix = prefixLength.coerceIn(24, 30)
        val info = calculate("$localIp/$effectivePrefix") ?: return emptyList()
        val start = parseIpv4ToLong(info.firstUsableHost) ?: return emptyList()
        val end = parseIpv4ToLong(info.lastUsableHost) ?: return emptyList()
        val count = ((end - start) + 1L).coerceAtMost(maxHosts.toLong()).toInt()
        return (0 until count).map { idx -> longToIpv4(start + idx) }
    }
}
