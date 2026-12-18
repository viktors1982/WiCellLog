package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.local.CellTowerEntity
import com.wicelllog.analyzer.data.local.KnownLanDeviceEntity
import com.wicelllog.analyzer.data.local.RfSampleEntity
import com.wicelllog.analyzer.data.local.SecurityAuditHistoryEntity
import com.wicelllog.analyzer.data.model.CellCongestionEstimate
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import com.wicelllog.analyzer.data.model.DeviceGeoPoint
import com.wicelllog.analyzer.data.model.WifiConnectionInfo
import com.wicelllog.analyzer.data.model.WifiScanAp
import java.io.Writer
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale

/**
 * Pure-Kotlin multi-format RF telemetry exporter supporting:
 * - CSV (spreadsheet / Python pandas analysis)
 * - JSON (structured archive)
 * - GeoJSON (QGIS / Kepler.gl / Mapbox coverage visualization)
 * - Google Earth KML (color-coded RSRP pins + drive-test track + tower markers)
 */
object RfDataExporter {

    private val isoFormatter: DateTimeFormatter =
        DateTimeFormatter.ISO_OFFSET_DATE_TIME.withZone(ZoneOffset.UTC)
    private val wigleTimeFormatter: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", Locale.US).withZone(ZoneOffset.UTC)

    /**
     * Exports logged samples and currently scanned Wi-Fi APs in standard WiGLE v1.4 CSV format
     * compatible with WiGLE.net wardriving uploads and GIS import tools.
     */
    fun exportWigleCsv(
        samples: List<RfSampleEntity>,
        scanAps: List<WifiScanAp>,
        deviceGeo: DeviceGeoPoint?,
        writer: Writer
    ) {
        writer.appendLine("WigleWifi-1.4,appRelease=4.0.0,model=Android,release=16,device=WiCellLog,display=WiCellLog,board=Android,brand=WiCellLog")
        writer.appendLine("MAC,SSID,AuthMode,FirstSeen,Channel,RSSI,CurrentLatitude,CurrentLongitude,AltitudeMeters,AccuracyMeters,Type")

        val capsByBssid = scanAps.associate { it.bssid.uppercase(Locale.US) to it.capabilities.ifBlank { "[${it.security.label}]" } }
        val emittedKeys = HashSet<String>()
        for (s in samples) {
            val lat = s.latitude?.takeIf { it.isFinite() } ?: continue
            val lon = s.longitude?.takeIf { it.isFinite() } ?: continue
            val seen = wigleTimeFormatter.format(Instant.ofEpochMilli(s.timestampMs))
            val acc = s.accuracyMeters ?: 10f

            if (!s.wifiBssid.isNullOrBlank() && s.wifiRssiDbm != null) {
                val key = "W:${s.wifiBssid}:${s.timestampMs / 10_000L}"
                if (emittedKeys.add(key)) {
                    val authMode = capsByBssid[s.wifiBssid.uppercase(Locale.US)] ?: "[ESS]"
                    writer.appendLine(
                        listOf(
                            csvEscape(s.wifiBssid),
                            csvEscape(s.wifiSsid.orEmpty()),
                            csvEscape(authMode),
                            seen,
                            (s.wifiChannel ?: 0).toString(),
                            s.wifiRssiDbm.toString(),
                            lat.toString(),
                            lon.toString(),
                            "0",
                            acc.toString(),
                            "WIFI"
                        ).joinToString(",")
                    )
                }
            }

            if (s.cellCi != null && s.cellMcc != null && s.cellMnc != null && s.cellRsrpDbm != null) {
                val wigleType = when (s.cellGeneration) {
                    "5G SA" -> "NR"
                    "4G LTE", "5G NSA" -> "LTE"
                    "3G" -> "WCDMA"
                    "2G" -> "GSM"
                    else -> "LTE"
                }
                val cellMac = "${s.cellMcc}_${s.cellMnc}_${s.cellTac ?: 0}_${s.cellCi}"
                val key = "C:$cellMac:${s.timestampMs / 10_000L}"
                if (emittedKeys.add(key)) {
                    writer.appendLine(
                        listOf(
                            cellMac,
                            csvEscape(s.cellOperator.orEmpty()),
                            csvEscape(s.cellBand.orEmpty()),
                            seen,
                            (s.cellPci ?: 0).toString(),
                            s.cellRsrpDbm.toString(),
                            lat.toString(),
                            lon.toString(),
                            "0",
                            acc.toString(),
                            wigleType
                        ).joinToString(",")
                    )
                }
            }
        }

        // Also include latest scanned nearby Wi-Fi APs anchored at current GPS fix if available
        if (deviceGeo != null && deviceGeo.latitude.isFinite() && deviceGeo.longitude.isFinite()) {
            for (ap in scanAps) {
                val seen = wigleTimeFormatter.format(Instant.ofEpochMilli(ap.timestampMs))
                val key = "SCAN:${ap.bssid.uppercase(Locale.US)}:${ap.channel}"
                if (emittedKeys.add(key)) {
                    writer.appendLine(
                        listOf(
                            csvEscape(ap.bssid),
                            csvEscape(ap.ssid),
                            csvEscape(ap.capabilities.ifBlank { "[${ap.security.label}]" }),
                            seen,
                            ap.channel.toString(),
                            ap.rssiDbm.toString(),
                            deviceGeo.latitude.toString(),
                            deviceGeo.longitude.toString(),
                            "0",
                            deviceGeo.accuracyMeters.toString(),
                            "WIFI"
                        ).joinToString(",")
                    )
                }
            }
        }
        writer.flush()
    }

    fun exportCsv(samples: List<RfSampleEntity>, writer: Writer) {
        writer.appendLine(
            "timestamp_iso,timestamp_ms,session_id,wifi_ssid,wifi_bssid,wifi_rssi_dbm,wifi_freq_mhz,wifi_channel,wifi_link_mbps,cell_gen,cell_operator,cell_mcc,cell_mnc,cell_tac,cell_ci,cell_pci,cell_band,cell_rsrp_dbm,cell_rsrq_db,cell_sinr_db,cell_ta,latitude,longitude,accuracy_m"
        )
        for (s in samples) {
            val iso = isoFormatter.format(Instant.ofEpochMilli(s.timestampMs))
            writer.appendLine(
                listOf(
                    iso,
                    s.timestampMs.toString(),
                    s.sessionId?.toString().orEmpty(),
                    csvEscape(s.wifiSsid.orEmpty()),
                    csvEscape(s.wifiBssid.orEmpty()),
                    s.wifiRssiDbm?.toString().orEmpty(),
                    s.wifiFreqMhz?.toString().orEmpty(),
                    s.wifiChannel?.toString().orEmpty(),
                    s.wifiLinkMbps?.toString().orEmpty(),
                    csvEscape(s.cellGeneration.orEmpty()),
                    csvEscape(s.cellOperator.orEmpty()),
                    s.cellMcc?.toString().orEmpty(),
                    s.cellMnc?.toString().orEmpty(),
                    s.cellTac?.toString().orEmpty(),
                    s.cellCi?.toString().orEmpty(),
                    s.cellPci?.toString().orEmpty(),
                    csvEscape(s.cellBand.orEmpty()),
                    s.cellRsrpDbm?.toString().orEmpty(),
                    s.cellRsrqDb?.toString().orEmpty(),
                    s.cellSinrDb?.toString().orEmpty(),
                    s.cellTa?.toString().orEmpty(),
                    s.latitude?.toString().orEmpty(),
                    s.longitude?.toString().orEmpty(),
                    s.accuracyMeters?.toString().orEmpty()
                ).joinToString(",")
            )
        }
        writer.flush()
    }

    fun exportJson(
        samples: List<RfSampleEntity>,
        towers: List<CellTowerEntity>,
        writer: Writer
    ) {
        writer.append("""{"app":"WiCellLog","exportedAt":"${isoFormatter.format(Instant.now())}","sampleCount":${samples.size},"towerCount":${towers.size},"samples":[""")
        samples.forEachIndexed { idx, s ->
            if (idx > 0) writer.append(",")
            val latJson = s.latitude?.takeIf { it.isFinite() }?.toString() ?: "null"
            val lonJson = s.longitude?.takeIf { it.isFinite() }?.toString() ?: "null"
            writer.append(
                """{"timestampMs":${s.timestampMs},"wifiSsid":${jsonStr(s.wifiSsid)},"wifiRssiDbm":${s.wifiRssiDbm ?: "null"},"wifiFreqMhz":${s.wifiFreqMhz ?: "null"},"cellGen":${jsonStr(s.cellGeneration)},"cellBand":${jsonStr(s.cellBand)},"cellCi":${s.cellCi ?: "null"},"cellRsrpDbm":${s.cellRsrpDbm ?: "null"},"cellSinrDb":${s.cellSinrDb ?: "null"},"lat":$latJson,"lon":$lonJson}"""
            )
        }
        writer.append("""],"towers":[""")
        var firstTower = true
        towers.forEach { t ->
            if (!t.latitude.isFinite() || !t.longitude.isFinite()) return@forEach
            if (!firstTower) writer.append(",")
            firstTower = false
            writer.append(
                """{"towerKey":${jsonStr(t.towerKey)},"radio":${jsonStr(t.radio)},"mcc":${t.mcc},"mnc":${t.mnc},"lac":${t.lacOrTac},"cellId":${t.cellId},"lat":${t.latitude},"lon":${t.longitude},"rangeMeters":${t.rangeMeters},"source":${jsonStr(t.source)}}"""
            )
        }
        writer.append("]}")
        writer.flush()
    }

    fun exportGeoJson(
        samples: List<RfSampleEntity>,
        towers: List<CellTowerEntity>,
        writer: Writer
    ) {
        writer.append("""{"type":"FeatureCollection","features":[""")
        var first = true

        for (s in samples) {
            val lat = s.latitude?.takeIf { it.isFinite() } ?: continue
            val lon = s.longitude?.takeIf { it.isFinite() } ?: continue
            if (!first) writer.append(",")
            first = false
            val signal = s.cellRsrpDbm ?: s.wifiRssiDbm ?: -120
            writer.append(
                """{"type":"Feature","geometry":{"type":"Point","coordinates":[$lon,$lat]},"properties":{"kind":"sample","timestampMs":${s.timestampMs},"wifiSsid":${jsonStr(s.wifiSsid)},"wifiRssiDbm":${s.wifiRssiDbm ?: "null"},"cellGen":${jsonStr(s.cellGeneration)},"cellBand":${jsonStr(s.cellBand)},"cellRsrpDbm":${s.cellRsrpDbm ?: "null"},"cellCi":${s.cellCi ?: "null"},"color":${jsonStr(signalHexColor(signal))}}}"""
            )
        }

        for (t in towers) {
            if (!t.latitude.isFinite() || !t.longitude.isFinite()) continue
            if (!first) writer.append(",")
            first = false
            writer.append(
                """{"type":"Feature","geometry":{"type":"Point","coordinates":[${t.longitude},${t.latitude}]},"properties":{"kind":"tower","towerKey":${jsonStr(t.towerKey)},"radio":${jsonStr(t.radio)},"mcc":${t.mcc},"mnc":${t.mnc},"lac":${t.lacOrTac},"cellId":${t.cellId},"rangeMeters":${t.rangeMeters},"source":${jsonStr(t.source)}}}"""
            )
        }

        writer.append("]}")
        writer.flush()
    }

    fun exportKml(
        sessionName: String,
        samples: List<RfSampleEntity>,
        towers: List<CellTowerEntity>,
        writer: Writer
    ) {
        writer.appendLine("""<?xml version="1.0" encoding="UTF-8"?>""")
        writer.appendLine("""<kml xmlns="http://www.opengis.net/kml/2.2">""")
        writer.appendLine("<Document>")
        writer.appendLine("  <name>${xmlEscape(sessionName)}</name>")
        writer.appendLine("""  <Style id="sigStrong"><IconStyle><color>ff9de52e</color></IconStyle></Style>""")
        writer.appendLine("""  <Style id="sigMid"><IconStyle><color>ff4db7ff</color></IconStyle></Style>""")
        writer.appendLine("""  <Style id="sigWeak"><IconStyle><color>ff5053ef</color></IconStyle></Style>""")
        writer.appendLine("""  <Style id="towerPin"><IconStyle><color>fff8bd38</color><scale>1.2</scale></IconStyle></Style>""")
        writer.appendLine("""  <Style id="rfTrack"><LineStyle><color>ff9de52e</color><width>3</width></LineStyle></Style>""")

        val geoSamples = samples.filter {
            val lat = it.latitude
            val lon = it.longitude
            lat != null && lon != null && lat.isFinite() && lon.isFinite()
        }
        if (geoSamples.size >= 2) {
            writer.appendLine("  <Placemark>")
            writer.appendLine("    <name>RF Drive-Test Track</name>")
            writer.appendLine("    <styleUrl>#rfTrack</styleUrl>")
            writer.appendLine("    <LineString><tessellate>1</tessellate><coordinates>")
            for (s in geoSamples) {
                writer.append("${s.longitude},${s.latitude},0 ")
            }
            writer.appendLine("</coordinates></LineString>")
            writer.appendLine("  </Placemark>")
        }

        for (s in geoSamples) {
            val sig = s.cellRsrpDbm ?: s.wifiRssiDbm ?: -120
            val style = when {
                sig >= -85 -> "#sigStrong"
                sig >= -105 -> "#sigMid"
                else -> "#sigWeak"
            }
            val title = "${s.cellGeneration ?: "RF"} ${s.cellBand ?: ""} ${sig} dBm".trim()
            val desc = "Wi-Fi: ${s.wifiSsid ?: "-"} (${s.wifiRssiDbm ?: "-"} dBm) | Cell CI: ${s.cellCi ?: "-"} RSRP: ${s.cellRsrpDbm ?: "-"} dBm"
            writer.appendLine("  <Placemark>")
            writer.appendLine("    <name>${xmlEscape(title)}</name>")
            writer.appendLine("    <description>${xmlEscape(desc)}</description>")
            writer.appendLine("    <styleUrl>$style</styleUrl>")
            writer.appendLine("    <Point><coordinates>${s.longitude},${s.latitude},0</coordinates></Point>")
            writer.appendLine("  </Placemark>")
        }

        for (t in towers) {
            if (!t.latitude.isFinite() || !t.longitude.isFinite()) continue
            writer.appendLine("  <Placemark>")
            writer.appendLine("    <name>${xmlEscape("Tower ${t.radio} CI ${t.cellId}")}</name>")
            writer.appendLine("    <description>${xmlEscape("MCC/MNC ${t.mcc}/${t.mnc} LAC ${t.lacOrTac} Range ${t.rangeMeters}m (${t.source})")}</description>")
            writer.appendLine("    <styleUrl>#towerPin</styleUrl>")
            writer.appendLine("    <Point><coordinates>${t.longitude},${t.latitude},0</coordinates></Point>")
            writer.appendLine("  </Placemark>")
        }

        writer.appendLine("</Document>")
        writer.appendLine("</kml>")
        writer.flush()
    }

    /**
     * Feature #66: Exports discovered & watched LAN device inventory to RFC-4180 CSV
     * for homelab documentation, DHCP reservations, or spreadsheet auditing.
     */
    fun exportLanInventoryCsv(devices: List<KnownLanDeviceEntity>, writer: Writer) {
        writer.appendLine("device_key,ip_address,mac_address,hostname,custom_name,vendor,device_type,trusted,seen_count,first_seen_iso,last_seen_iso")
        for (d in devices) {
            writer.appendLine(
                listOf(
                    csvEscape(d.deviceKey),
                    csvEscape(d.ipAddress),
                    csvEscape(d.macAddress),
                    csvEscape(d.hostname),
                    csvEscape(d.customName),
                    csvEscape(d.vendor),
                    csvEscape(d.deviceType),
                    d.isTrusted.toString(),
                    d.seenCount.toString(),
                    isoFormatter.format(Instant.ofEpochMilli(d.firstSeenMs)),
                    isoFormatter.format(Instant.ofEpochMilli(d.lastSeenMs))
                ).joinToString(",")
            )
        }
        writer.flush()
    }

    /**
     * Feature #66: Builds a clean JSON telemetry snapshot payload ready for Home Assistant webhooks,
     * Node-RED, Grafana, or InfluxDB ingestion (strictly user-triggered).
     */
    fun buildHomelabTelemetryJson(
        wifi: WifiConnectionInfo,
        cell: CellTowerSnapshot?,
        congestion: CellCongestionEstimate?,
        lanDeviceCount: Int,
        timestampMs: Long = System.currentTimeMillis()
    ): String = buildString {
        append("{")
        append(""""source":"WiCellLog","version":"3.0.0","timestampMs":$timestampMs,"timestampIso":${jsonStr(isoFormatter.format(Instant.ofEpochMilli(timestampMs)))},""")
        append(""""wifi":{"connected":${wifi.isConnected},"ssid":${jsonStr(wifi.ssid)},"bssid":${jsonStr(wifi.bssid)},"rssiDbm":${wifi.rssiDbm},"band":${jsonStr(wifi.band.label)},"channel":${wifi.channel},"widthMhz":${wifi.channelWidthMhz},"txMbps":${wifi.txLinkSpeedMbps},"rxMbps":${wifi.rxLinkSpeedMbps},"ip":${jsonStr(wifi.ipAddress)},"gateway":${jsonStr(wifi.gatewayIp)},"score":${wifi.qualityScore}},""")
        append(""""cellular":{"connected":${cell != null},"operator":${jsonStr(cell?.operatorName.orEmpty())},"gen":${jsonStr(cell?.generation?.shortLabel.orEmpty())},"band":${jsonStr(cell?.bandInfo?.bandName.orEmpty())},"rsrpDbm":${cell?.primarySignalDbm ?: "null"},"rsrqDb":${cell?.rsrqDb ?: "null"},"sinrDb":${cell?.sinrDb ?: "null"},"ci":${cell?.ci ?: "null"},"pci":${cell?.pciOrPsc ?: "null"},"ntn":${cell?.isNonTerrestrialNetwork == true},"congestionLoadPct":${congestion?.loadPercent ?: "null"}},""")
        append(""""lan":{"knownDeviceCount":$lanDeviceCount}""")
        append("}")
    }

    /**
     * Feature #94: Exports persisted Room v4 Security Audit History to structured JSON.
     */
    fun exportSecurityAuditHistoryJson(
        audits: List<SecurityAuditHistoryEntity>,
        writer: Writer
    ) {
        writer.append("{\"schema\":\"WiCellLog-SecurityAudit-1.0\",\"count\":${audits.size},\"audits\":[")
        audits.forEachIndexed { idx, a ->
            if (idx > 0) writer.append(',')
            writer.append(
                """{"id":${a.id},"timestampMs":${a.timestampMs},"timestampIso":${jsonStr(isoFormatter.format(Instant.ofEpochMilli(a.timestampMs)))},"category":${jsonStr(a.category)},"target":${jsonStr(a.targetLabel)},"score":${a.score},"grade":${jsonStr(a.grade)},"criticalCount":${a.criticalCount},"summary":${jsonStr(a.summary)}}"""
            )
        }
        writer.append("]}\n")
        writer.flush()
    }

    /**
     * Feature #94: Generates a shareable Markdown Security Posture & Audit Trail report.
     */
    fun buildSecurityPostureMarkdownReport(
        wifi: WifiConnectionInfo,
        audits: List<SecurityAuditHistoryEntity>
    ): String = buildString {
        appendLine("# WiCellLog v4.0 Security & Hardening Posture Report")
        appendLine()
        if (wifi.isConnected) {
            appendLine("- **Active Wi-Fi:** `${wifi.ssid}` (${wifi.band.label} Ch ${wifi.channel}, ${wifi.securityLabel.ifBlank { "—" }})")
            appendLine("- **Gateway / IP:** `${wifi.gatewayIp.ifBlank { "—" }}` / `${wifi.ipAddress.ifBlank { "—" }}`")
        }
        val avgScore = if (audits.isNotEmpty()) audits.map { it.score }.average().toInt() else null
        val totalCrit = audits.sumOf { it.criticalCount }
        appendLine("- **Recorded Audits:** ${audits.size} | **Avg Score:** ${avgScore?.let { "$it/100" } ?: "—"} | **Critical Findings:** $totalCrit")
        appendLine()
        if (audits.isNotEmpty()) {
            appendLine("## Recent Security Audits")
            appendLine("| Time (UTC) | Category | Target | Score | Critical | Summary |")
            appendLine("|---|---|---|---:|---:|---|")
            audits.take(25).forEach { a ->
                val ts = isoFormatter.format(Instant.ofEpochMilli(a.timestampMs)).take(19).replace('T', ' ')
                appendLine("| $ts | `${a.category}` | ${a.targetLabel.replace("|", "/")} | **${a.score}** (${a.grade}) | ${a.criticalCount} | ${a.summary.replace("|", "/")} |")
            }
        }
    }

    private fun signalHexColor(dbm: Int): String = when {
        dbm >= -85 -> "#2EE59D"
        dbm >= -105 -> "#FFB74D"
        else -> "#EF5350"
    }

    private fun csvEscape(value: String): String {
        if (value.contains(",") || value.contains("\"") || value.contains("\n") || value.contains("\r")) {
            return "\"${value.replace("\"", "\"\"")}\""
        }
        return value
    }

    private fun jsonStr(value: String?): String {
        if (value == null) return "null"
        val sb = StringBuilder(value.length + 2)
        sb.append('"')
        for (ch in value) {
            when (ch) {
                '\\' -> sb.append("\\\\")
                '"' -> sb.append("\\\"")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                else -> if (ch.code < 0x20) {
                    sb.append("\\u%04x".format(java.util.Locale.US, ch.code))
                } else {
                    sb.append(ch)
                }
            }
        }
        sb.append('"')
        return sb.toString()
    }

    private fun xmlEscape(value: String): String = value
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")
        .replace("'", "&apos;")
}
