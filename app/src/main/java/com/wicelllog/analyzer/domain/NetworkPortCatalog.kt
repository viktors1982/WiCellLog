package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.PingSample
import com.wicelllog.analyzer.data.model.PingStats
import com.wicelllog.analyzer.data.model.SignalGrade
import kotlin.math.abs

/**
 * Pure-Kotlin catalog of TCP/UDP services, port-range parser, device type classifier,
 * Wake-on-LAN magic packet generator, and RFC-3550 ping/jitter statistics engine.
 */
object NetworkPortCatalog {

    private val portServices: Map<Int, String> = mapOf(
        20 to "FTP-Data",
        21 to "FTP",
        22 to "SSH",
        23 to "Telnet",
        25 to "SMTP",
        53 to "DNS",
        67 to "DHCP",
        68 to "DHCP-Client",
        80 to "HTTP",
        110 to "POP3",
        123 to "NTP",
        135 to "MS-RPC",
        137 to "NetBIOS-NS",
        139 to "NetBIOS-SSN",
        143 to "IMAP",
        161 to "SNMP",
        389 to "LDAP",
        443 to "HTTPS",
        445 to "SMB",
        515 to "LPD Printer",
        548 to "AFP",
        554 to "RTSP Camera",
        631 to "IPP Printer",
        853 to "DNS-over-TLS",
        993 to "IMAPS",
        995 to "POP3S",
        1433 to "MSSQL",
        1883 to "MQTT",
        3306 to "MySQL/MariaDB",
        3389 to "RDP",
        5000 to "UPnP / Synology",
        5001 to "Synology HTTPS",
        5353 to "mDNS / Bonjour",
        5432 to "PostgreSQL",
        5683 to "CoAP",
        5900 to "VNC",
        6379 to "Redis",
        8000 to "HTTP-Alt",
        8008 to "Chromecast",
        8009 to "Chromecast-TLS",
        8080 to "HTTP-Proxy",
        8081 to "HTTP-Admin",
        8123 to "Home Assistant",
        8266 to "ESP8266 OTA",
        8291 to "MikroTik WinBox",
        8443 to "HTTPS-Alt",
        8883 to "MQTT-TLS",
        8888 to "HTTP-Alt",
        9000 to "Portainer / Admin",
        9090 to "Prometheus / Cockpit",
        9100 to "Raw Printer (JetDirect)",
        9443 to "HTTPS-Admin",
        32400 to "Plex Media Server",
        49152 to "UPnP",
        62078 to "Apple iOS Lockdownd"
    )

    fun serviceName(port: Int): String = portServices[port] ?: "TCP/$port"

    /**
     * Parses custom port expressions such as `"22, 80, 443, 8000-8010"`.
     * Safely caps output size to [maxPorts] to prevent accidental huge allocations.
     */
    fun parseCustomPorts(spec: String, maxPorts: Int = 2048): List<Int> {
        val out = linkedSetOf<Int>()
        for (token in spec.split(",", ";", " ")) {
            val part = token.trim()
            if (part.isEmpty()) continue
            if (part.contains("-")) {
                val bounds = part.split("-")
                if (bounds.size == 2) {
                    val start = bounds[0].trim().toIntOrNull()
                    val end = bounds[1].trim().toIntOrNull()
                    if (start != null && end != null && start in 1..65535 && end in 1..65535 && start <= end) {
                        for (p in start..end) {
                            out += p
                            if (out.size >= maxPorts) return out.toList().sorted()
                        }
                    }
                }
            } else {
                val p = part.toIntOrNull()
                if (p != null && p in 1..65535) {
                    out += p
                    if (out.size >= maxPorts) return out.toList().sorted()
                }
            }
        }
        return out.toList().sorted()
    }

    fun classifyDeviceType(
        isGateway: Boolean,
        isLocalDevice: Boolean,
        hostname: String,
        vendor: String,
        openPorts: List<Int>
    ): String {
        if (isGateway) return "Router / Gateway"
        if (isLocalDevice) return "This Android Device"
        val hostLower = hostname.lowercase()
        val vendorLower = vendor.lowercase()
        val portSet = openPorts.toSet()

        return when {
            62078 in portSet || vendorLower.contains("apple") -> "Apple Device"
            8291 in portSet || vendorLower.contains("mikrotik") || vendorLower.contains("ubiquiti") -> "Network Gear"
            8123 in portSet || 1883 in portSet || vendorLower.contains("espressif") || vendorLower.contains("hue") -> "Smart Home / IoT"
            631 in portSet || 9100 in portSet || 515 in portSet || hostLower.contains("print") -> "Network Printer"
            554 in portSet || hostLower.contains("cam") -> "IP Camera / NVR"
            5000 in portSet || 5001 in portSet || vendorLower.contains("synology") || vendorLower.contains("qnap") -> "NAS / Storage"
            8008 in portSet || 8009 in portSet || hostLower.contains("tv") || vendorLower.contains("roku") -> "Smart TV / Cast"
            3389 in portSet || 445 in portSet || 139 in portSet -> "PC / Windows / SMB"
            22 in portSet || vendorLower.contains("raspberry") || vendorLower.contains("proxmox") -> "Linux / Server"
            80 in portSet || 443 in portSet || 8080 in portSet -> "Web Device"
            else -> "LAN Host"
        }
    }

    /**
     * Validates a MAC address (`AA:BB:CC:DD:EE:FF` or `AA-BB-CC-DD-EE-FF`) and builds
     * a standard 102-byte Wake-on-LAN Magic Packet (`6×0xFF` + `16×MAC`).
     */
    fun buildWolMagicPacket(macAddress: String): ByteArray? {
        val clean = macAddress.trim().replace("-", ":").uppercase()
        val parts = clean.split(":")
        if (parts.size != 6) return null
        val macBytes = ByteArray(6)
        for (i in 0 until 6) {
            if (parts[i].length != 2) return null
            val b = parts[i].toIntOrNull(16) ?: return null
            if (b !in 0..255) return null
            macBytes[i] = b.toByte()
        }
        val packet = ByteArray(6 + 16 * 6)
        for (i in 0 until 6) {
            packet[i] = 0xFF.toByte()
        }
        for (rep in 0 until 16) {
            System.arraycopy(macBytes, 0, packet, 6 + rep * 6, 6)
        }
        return packet
    }

    /**
     * Computes Ping summary statistics including RFC-3550 mean inter-sample jitter & stability grade.
     */
    fun computePingStats(target: String, samples: List<PingSample>): PingStats {
        val sent = samples.size
        val rtts = samples.mapNotNull { if (it.success) it.rttMs else null }
        val received = rtts.size
        val loss = if (sent == 0) 0.0 else ((sent - received).toDouble() / sent.toDouble()) * 100.0
        val min = rtts.minOrNull()
        val max = rtts.maxOrNull()
        val avg = if (rtts.isNotEmpty()) rtts.average() else null
        val jitter = if (rtts.size >= 2) {
            var diffSum = 0.0
            for (i in 1 until rtts.size) {
                diffSum += abs(rtts[i] - rtts[i - 1])
            }
            diffSum / (rtts.size - 1)
        } else {
            0.0
        }

        val grade = when {
            sent == 0 || received == 0 -> SignalGrade.D
            loss == 0.0 && (avg ?: 999.0) < 25.0 && jitter < 5.0 -> SignalGrade.A_PLUS
            loss <= 1.0 && (avg ?: 999.0) < 55.0 && jitter < 12.0 -> SignalGrade.A
            loss <= 5.0 && (avg ?: 999.0) < 110.0 -> SignalGrade.B
            loss <= 15.0 -> SignalGrade.C
            else -> SignalGrade.D
        }

        return PingStats(
            target = target,
            sent = sent,
            received = received,
            lossPercent = loss,
            minMs = min,
            avgMs = avg,
            maxMs = max,
            jitterMs = if (rtts.isNotEmpty()) jitter else null,
            grade = grade,
            samples = samples
        )
    }
}
