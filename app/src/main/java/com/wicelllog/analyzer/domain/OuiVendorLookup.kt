package com.wicelllog.analyzer.domain

import java.util.Locale

/**
 * Offline IEEE OUI MAC vendor lookup with randomized/locally-administered MAC detection.
 * Covers major router, AP, smartphone, SBC, NAS, and smart-home IoT vendors with zero network calls.
 */
object OuiVendorLookup {

    private val ouiMap: Map<String, String> = mapOf(
        // Networking & Routers (Baltic/EU & Global favorites)
        "00:0C:42" to "MikroTik",
        "4C:5E:0C" to "MikroTik",
        "6C:3B:6B" to "MikroTik",
        "B8:69:F4" to "MikroTik",
        "C4:AD:34" to "MikroTik",
        "D4:01:C3" to "MikroTik",
        "DC:2C:6E" to "MikroTik",
        "E4:8D:8C" to "MikroTik",
        "48:A9:8A" to "MikroTik",
        "78:9A:18" to "MikroTik",
        "00:27:22" to "Ubiquiti",
        "04:18:D6" to "Ubiquiti",
        "18:E8:29" to "Ubiquiti",
        "24:5A:4C" to "Ubiquiti",
        "44:D9:E7" to "Ubiquiti",
        "68:72:51" to "Ubiquiti",
        "74:83:C2" to "Ubiquiti",
        "78:8A:20" to "Ubiquiti",
        "80:2A:A8" to "Ubiquiti",
        "B4:FB:E4" to "Ubiquiti",
        "DC:9F:DB" to "Ubiquiti",
        "E0:63:DA" to "Ubiquiti",
        "F0:9F:C2" to "Ubiquiti",
        "FC:EC:DA" to "Ubiquiti",
        "AC:8B:A9" to "Ubiquiti",
        "00:1D:0F" to "TP-Link",
        "14:CC:20" to "TP-Link",
        "18:D6:C7" to "TP-Link",
        "30:B5:C2" to "TP-Link",
        "50:C7:BF" to "TP-Link",
        "60:E3:27" to "TP-Link",
        "74:DA:88" to "TP-Link",
        "98:DA:C4" to "TP-Link",
        "A4:2B:B0" to "TP-Link",
        "B0:BE:76" to "TP-Link",
        "C0:06:C3" to "TP-Link",
        "D8:07:B6" to "TP-Link",
        "E8:94:F6" to "TP-Link",
        "F4:F2:6D" to "TP-Link",
        "04:D4:C4" to "ASUS",
        "10:7B:44" to "ASUS",
        "1C:87:2C" to "ASUS",
        "2C:FD:A1" to "ASUS",
        "38:D5:47" to "ASUS",
        "50:46:5D" to "ASUS",
        "60:45:CB" to "ASUS",
        "74:D0:2B" to "ASUS",
        "AC:9E:17" to "ASUS",
        "B0:6E:BF" to "ASUS",
        "F8:32:E4" to "ASUS",
        "00:14:6C" to "Netgear",
        "20:4E:7F" to "Netgear",
        "28:C6:8E" to "Netgear",
        "44:94:FC" to "Netgear",
        "84:1B:5E" to "Netgear",
        "A0:04:60" to "Netgear",
        "C0:3F:0E" to "Netgear",
        "E0:46:9A" to "Netgear",
        "00:1B:2F" to "Netgear",
        "00:0E:8E" to "Cisco",
        "00:1A:A1" to "Cisco",
        "00:26:0B" to "Cisco",
        "3C:CE:73" to "Cisco",
        "68:BD:AB" to "Cisco",
        "C8:9C:1D" to "Cisco",
        "00:18:E7" to "D-Link",
        "1C:7E:E5" to "D-Link",
        "B8:A3:86" to "D-Link",
        "C8:BE:19" to "D-Link",
        "00:1F:33" to "Netgear",
        "20:AA:4B" to "Linksys",
        "68:7F:74" to "Linksys",
        "C0:56:27" to "Linksys",
        "00:24:FE" to "AVM FRITZ!Box",
        "34:31:C4" to "AVM FRITZ!Box",
        "9C:C7:A6" to "AVM FRITZ!Box",
        "C8:0E:14" to "AVM FRITZ!Box",
        "E0:28:6D" to "AVM FRITZ!Box",
        "00:1E:42" to "Teltonika",
        "20:97:27" to "Teltonika",
        "00:E0:FC" to "Huawei",
        "24:09:95" to "Huawei",
        "48:46:FB" to "Huawei",
        "70:72:3C" to "Huawei",
        "AC:E2:15" to "Huawei",
        "D4:6A:A8" to "Huawei",
        "F4:55:9C" to "Huawei",
        "00:25:9E" to "Huawei",
        "58:D5:6E" to "Zyxel",
        "A0:E4:CB" to "Zyxel",
        "CC:5D:4E" to "Zyxel",
        "00:19:CB" to "Zyxel",
        "78:D2:94" to "Netgear",
        "50:2B:73" to "Keenetic",
        "E8:37:7A" to "Keenetic",
        "54:04:A6" to "ASUS",
        "E4:F0:42" to "Google",
        "F4:F5:D8" to "Google",
        "54:60:09" to "Google",
        "3C:5A:B4" to "Google",
        "94:EB:2C" to "Google",
        "A4:77:33" to "Google",
        "D8:6C:63" to "Google",

        // Mobile, PCs & Smart Home / IoT
        "00:03:93" to "Apple",
        "14:10:9F" to "Apple",
        "28:CF:E9" to "Apple",
        "3C:07:54" to "Apple",
        "60:F8:1D" to "Apple",
        "88:66:A5" to "Apple",
        "A4:83:E7" to "Apple",
        "D0:03:4B" to "Apple",
        "F0:18:98" to "Apple",
        "00:12:FB" to "Samsung",
        "14:49:E0" to "Samsung",
        "34:23:BA" to "Samsung",
        "5C:0A:5B" to "Samsung",
        "8C:77:12" to "Samsung",
        "B4:79:A7" to "Samsung",
        "CC:07:AB" to "Samsung",
        "E4:92:FB" to "Samsung",
        "04:CF:8C" to "Xiaomi",
        "28:6C:07" to "Xiaomi",
        "34:CE:00" to "Xiaomi",
        "64:09:80" to "Xiaomi",
        "78:11:DC" to "Xiaomi",
        "F8:A4:5F" to "Xiaomi",
        "B8:27:EB" to "Raspberry Pi",
        "DC:A6:32" to "Raspberry Pi",
        "E4:5F:01" to "Raspberry Pi",
        "2C:CF:67" to "Raspberry Pi",
        "D8:3A:DD" to "Raspberry Pi",
        "24:0A:C4" to "Espressif (ESP32/8266)",
        "30:AE:A4" to "Espressif (ESP32/8266)",
        "7C:9E:BD" to "Espressif (ESP32/8266)",
        "A4:CF:12" to "Espressif (ESP32/8266)",
        "CC:50:E3" to "Espressif (ESP32/8266)",
        "EC:FA:BC" to "Espressif (ESP32/8266)",
        "00:11:32" to "Synology NAS",
        "90:09:D0" to "Synology NAS",
        "24:5E:BE" to "QNAP NAS",
        "00:08:9B" to "QNAP NAS",
        "00:17:88" to "Philips Hue",
        "EC:B5:FA" to "Philips Hue",
        "B0:C5:54" to "D-Link",
        "D0:73:D5" to "LIFX",
        "18:B4:30" to "Nest",
        "44:07:0B" to "Google Nest",
        "F0:27:2D" to "Amazon",
        "40:B4:CD" to "Amazon",
        "74:C2:46" to "Amazon",
        "00:0D:4B" to "Roku",
        "00:1A:79" to "Sonos",
        "5C:AA:FD" to "Sonos",
        "94:9F:3E" to "Sonos",
        "00:1B:21" to "Intel",
        "3C:A9:F4" to "Intel",
        "8C:8D:28" to "Intel",
        "A4:4C:C8" to "Dell",
        "F8:B1:56" to "Dell",
        "00:21:5A" to "HP",
        "3C:D9:2B" to "HP",
        "00:50:56" to "VMware",
        "08:00:27" to "VirtualBox",
        "52:54:00" to "QEMU/KVM",
        "BC:24:11" to "Proxmox VE"
    )

    fun normalizeMac(mac: String?): String {
        if (mac.isNullOrBlank()) return ""
        val clean = mac.trim().replace("-", ":").uppercase(Locale.ROOT)
        val parts = clean.split(":")
        if (parts.size != 6) return clean
        return parts.joinToString(":") { it.padStart(2, '0').take(2) }
    }

    /**
     * Checks IEEE 802 locally-administered bit (bit 1 of first octet).
     * Modern phones/AP guest SSIDs often use randomized MACs with this bit set.
     */
    fun isLocallyAdministered(mac: String?): Boolean {
        val norm = normalizeMac(mac)
        if (norm.length < 2) return false
        val firstByte = norm.substring(0, 2).toIntOrNull(16) ?: return false
        return (firstByte and 0x02) != 0
    }

    fun lookupVendor(mac: String?): String {
        val norm = normalizeMac(mac)
        if (norm.length < 8) return "Unknown"
        if (norm == "02:00:00:00:00:00" || norm == "00:00:00:00:00:00") return "Hidden / OS Restricted"
        val prefix = norm.substring(0, 8)
        ouiMap[prefix]?.let { return it }
        if (isLocallyAdministered(norm)) return "Randomized / Virtual MAC"
        return "Unknown Vendor"
    }
}
