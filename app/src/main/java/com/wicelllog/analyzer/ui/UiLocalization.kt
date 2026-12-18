package com.wicelllog.analyzer.ui

import android.content.Context
import androidx.annotation.PluralsRes
import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.model.BottleneckResult
import com.wicelllog.analyzer.data.model.BottleneckStatus
import com.wicelllog.analyzer.data.model.CellLookupSource
import com.wicelllog.analyzer.data.model.RogueApFinding
import com.wicelllog.analyzer.data.model.RogueApFindingType
import com.wicelllog.analyzer.data.model.WifiSecurityLevel
import java.util.Locale

sealed class UiMessage {
    data class Text(@StringRes val resId: Int, val args: List<Any> = emptyList()) : UiMessage()
    data class Plural(@PluralsRes val resId: Int, val quantity: Int, val args: List<Any> = emptyList()) : UiMessage()
    data class TowerLocated(val source: CellLookupSource, val lat: Double, val lon: Double) : UiMessage()

    fun resolve(context: Context): String = when (this) {
        is Text -> if (args.isEmpty()) context.getString(resId) else context.getString(resId, *args.toTypedArray())
        is Plural -> if (args.isEmpty()) {
            context.resources.getQuantityString(resId, quantity, quantity)
        } else {
            context.resources.getQuantityString(resId, quantity, *args.toTypedArray())
        }
        is TowerLocated -> context.getString(
            R.string.banner_tower_located,
            localizedCellSource(context, source),
            "%.5f".format(Locale.US, lat),
            "%.5f".format(Locale.US, lon)
        )
    }
}

@StringRes
fun cellSourceResId(source: CellLookupSource): Int = when (source) {
    CellLookupSource.LOCAL_CACHE -> R.string.cell_source_cache
    CellLookupSource.OPENCELLID_CSV -> R.string.cell_source_ocid_csv
    CellLookupSource.BEACONDB -> R.string.cell_source_beacondb
    CellLookupSource.OPENCELLID_API -> R.string.cell_source_ocid_api
    CellLookupSource.RF_ESTIMATED -> R.string.cell_source_rf_est
    CellLookupSource.UNKNOWN -> R.string.cell_source_unknown
}

fun parseCellSourceOrNull(rawSource: String): CellLookupSource? =
    runCatching { CellLookupSource.valueOf(rawSource.trim().uppercase(Locale.US)) }.getOrNull()

fun localizedCellSource(context: Context, source: CellLookupSource): String =
    context.getString(cellSourceResId(source))

fun localizedCellSourceFromKey(context: Context, rawSource: String): String =
    parseCellSourceOrNull(rawSource)?.let { localizedCellSource(context, it) } ?: rawSource

@Composable
fun localizedCellSource(source: CellLookupSource): String =
    stringResource(cellSourceResId(source))

@Composable
fun localizedCellSourceFromKey(rawSource: String): String =
    parseCellSourceOrNull(rawSource)?.let { localizedCellSource(it) } ?: rawSource

@Composable
fun localizedWifiSecurity(level: WifiSecurityLevel): String = when (level) {
    WifiSecurityLevel.OWE -> stringResource(R.string.wifi_sec_level_owe)
    WifiSecurityLevel.WPA_PSK -> stringResource(R.string.wifi_sec_level_wpa)
    WifiSecurityLevel.WEP -> stringResource(R.string.wifi_sec_level_wep)
    WifiSecurityLevel.OPEN -> stringResource(R.string.wifi_sec_level_open)
    WifiSecurityLevel.UNKNOWN -> stringResource(R.string.wifi_sec_level_unknown)
    else -> level.label
}

@Composable
fun localizedRogueSeverity(severity: String): String = when (severity.uppercase(Locale.US)) {
    "HIGH" -> stringResource(R.string.wifi_rogue_sev_high)
    "MEDIUM" -> stringResource(R.string.wifi_rogue_sev_medium)
    "LOW" -> stringResource(R.string.wifi_rogue_sev_low)
    else -> severity
}

@Composable
fun localizedRogueReason(finding: RogueApFinding): String = when (finding.type) {
    RogueApFindingType.MIXED_ENCRYPTION -> stringResource(R.string.wifi_rogue_mixed_enc)
    RogueApFindingType.MULTIPLE_VENDORS -> stringResource(
        R.string.wifi_rogue_multi_vendor,
        finding.vendors.joinToString(", ")
    )
    RogueApFindingType.DEPRECATED_WEP -> stringResource(R.string.wifi_rogue_wep)
    RogueApFindingType.GENERIC -> finding.reason
}

@Composable
fun localizedBottleneckVerdict(res: BottleneckResult): String {
    val gw = res.gatewayAvgMs?.let { "%.1f".format(Locale.US, it) } ?: "—"
    val wan = res.wanAvgMs?.let { "%.1f".format(Locale.US, it) } ?: "—"
    return when (res.status) {
        BottleneckStatus.NO_WIFI_GATEWAY -> {
            val wanPart = res.wanAvgMs?.let { "${"%.1f".format(Locale.US, it)} ms" }
                ?: stringResource(R.string.bottleneck_unreachable)
            stringResource(R.string.bottleneck_no_gw, wanPart)
        }
        BottleneckStatus.GATEWAY_UNREACHABLE -> stringResource(R.string.bottleneck_gw_unreachable)
        BottleneckStatus.WAN_DOWN -> stringResource(R.string.bottleneck_wan_down, gw)
        BottleneckStatus.HIGH_LOCAL_WIFI_LATENCY -> stringResource(R.string.bottleneck_high_local, gw)
        BottleneckStatus.SLOW_WAN_BACKHAUL -> stringResource(R.string.bottleneck_slow_wan, gw, wan)
        BottleneckStatus.HEALTHY -> stringResource(R.string.bottleneck_healthy, gw, wan)
    }
}

@Composable
fun localizedDeviceType(deviceType: String): String = when (deviceType) {
    "Router / Gateway" -> stringResource(R.string.lan_dev_router)
    "This Android Device" -> stringResource(R.string.lan_dev_this_device)
    "Apple Device" -> stringResource(R.string.lan_dev_apple)
    "Network Gear" -> stringResource(R.string.lan_dev_network_gear)
    "Smart Home / IoT" -> stringResource(R.string.lan_dev_iot)
    "Network Printer" -> stringResource(R.string.lan_dev_printer)
    "IP Camera / NVR" -> stringResource(R.string.lan_dev_camera)
    "NAS / Storage" -> stringResource(R.string.lan_dev_nas)
    "Smart TV / Cast" -> stringResource(R.string.lan_dev_tv)
    "PC / Windows / SMB" -> stringResource(R.string.lan_dev_pc)
    "Linux / Server" -> stringResource(R.string.lan_dev_linux)
    "Web Device" -> stringResource(R.string.lan_dev_web)
    "LAN Host", "Host" -> stringResource(R.string.lan_dev_host)
    else -> deviceType
}
