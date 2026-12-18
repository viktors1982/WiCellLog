package com.wicelllog.analyzer.ui.live

import android.content.Intent
import android.provider.Settings
import androidx.core.net.toUri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AutoFixHigh
import androidx.compose.material.icons.filled.CellTower
import androidx.compose.material.icons.filled.Layers
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.model.RecommendationPriority
import com.wicelllog.analyzer.domain.RfEngineeringCalculator
import com.wicelllog.analyzer.ui.MainViewModel
import com.wicelllog.analyzer.ui.localizedActivityKind
import com.wicelllog.analyzer.ui.localizedBottleneckVerdict
import com.wicelllog.analyzer.ui.localizedCellSource
import com.wicelllog.analyzer.ui.localizedFullStackAction
import com.wicelllog.analyzer.ui.components.DualSignalWaveformChart
import com.wicelllog.analyzer.ui.components.GradeBadge
import com.wicelllog.analyzer.ui.components.MetricPill
import com.wicelllog.analyzer.ui.components.SectionCard
import com.wicelllog.analyzer.ui.components.gradeColor
import com.wicelllog.analyzer.ui.components.signalColorForDbm
import com.wicelllog.analyzer.ui.theme.SignalCritical
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.WifiCyan
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun LiveDashboardScreen(
    viewModel: MainViewModel,
    hasRequiredPermissions: Boolean,
    onRequestPermissions: () -> Unit
) {
    val context = LocalContext.current
    val wifi by viewModel.wifiConnection.collectAsStateWithLifecycle()
    val cell by viewModel.servingCell.collectAsStateWithLifecycle()
    val towerLoc by viewModel.servingTowerLocation.collectAsStateWithLifecycle()
    val bearing by viewModel.servingTowerBearing.collectAsStateWithLifecycle()
    val signalHistory by viewModel.signalHistory.collectAsStateWithLifecycle()
    val throughput by viewModel.throughputHistory.collectAsStateWithLifecycle()
    val bottleneck by viewModel.bottleneckResult.collectAsStateWithLifecycle()
    val isCheckingBottleneck by viewModel.isCheckingBottleneck.collectAsStateWithLifecycle()
    val isLogging by viewModel.isLoggingActive.collectAsStateWithLifecycle()
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val events by viewModel.recentEvents.collectAsStateWithLifecycle()
    val pingStats by viewModel.pingStats.collectAsStateWithLifecycle()
    val bufferbloat by viewModel.bufferbloatResult.collectAsStateWithLifecycle()
    val fullAudit by viewModel.fullStackAudit.collectAsStateWithLifecycle()
    val isRunningFullAudit by viewModel.isRunningFullAudit.collectAsStateWithLifecycle()
    val securityAudits by viewModel.securityAuditHistory.collectAsStateWithLifecycle()
    val mitmReport by viewModel.publicWifiMitm.collectAsStateWithLifecycle()
    val isAuditingMitm by viewModel.isAuditingMitm.collectAsStateWithLifecycle()
    val deviceHardening by viewModel.deviceHardening.collectAsStateWithLifecycle()
    val isAuditingHardening by viewModel.isAuditingDeviceHardening.collectAsStateWithLifecycle()

    val latestTp = throughput.lastOrNull()
    val activityScores = remember(wifi, cell, pingStats, bufferbloat) {
        RfEngineeringCalculator.evaluateActivityReadiness(wifi, cell, pingStats, bufferbloat)
    }
    val eventTimeFmt = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (!hasRequiredPermissions) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = SignalFair.copy(alpha = 0.14f))
                ) {
                    Column(Modifier.padding(14.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.Warning, contentDescription = null, tint = SignalFair)
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = stringResource(R.string.permission_needed_title),
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold
                            )
                        }
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = stringResource(R.string.permission_needed_desc),
                            style = MaterialTheme.typography.bodySmall
                        )
                        Spacer(Modifier.height(10.dp))
                        Button(onClick = onRequestPermissions) {
                            Text(stringResource(R.string.grant_permissions))
                        }
                    }
                }
            }
        }

        // Quick Action Controls: Drive-Test Logging + Floating HUD + Refresh
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Button(
                    onClick = {
                        if (isLogging) viewModel.stopDriveTest(context)
                        else viewModel.startDriveTest(context)
                    },
                    modifier = Modifier.weight(1f),
                    colors = if (isLogging) {
                        ButtonDefaults.buttonColors(containerColor = SignalCritical)
                    } else {
                        ButtonDefaults.buttonColors()
                    }
                ) {
                    Icon(
                        if (isLogging) Icons.Default.Stop else Icons.Default.PlayArrow,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        if (isLogging) stringResource(R.string.live_drive_test_stop)
                        else stringResource(R.string.live_drive_test_start),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                FilledTonalButton(
                    onClick = {
                        if (!Settings.canDrawOverlays(context)) {
                            val intent = Intent(
                                Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                                "package:${context.packageName}".toUri()
                            )
                            context.startActivity(intent)
                        } else {
                            viewModel.toggleFloatingHud(context, !settings.floatingHudEnabled)
                        }
                    }
                ) {
                    Icon(Icons.Default.Layers, contentDescription = stringResource(R.string.live_hud_toggle), modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(
                        if (settings.floatingHudEnabled) stringResource(R.string.live_hud_on)
                        else stringResource(R.string.live_hud_off),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                OutlinedButton(onClick = { viewModel.refreshNow() }) {
                    Icon(Icons.Default.Refresh, contentDescription = stringResource(R.string.refresh), modifier = Modifier.size(18.dp))
                }

                OutlinedButton(onClick = { viewModel.shareDiagnosticReport(context) }) {
                    Icon(Icons.Default.Share, contentDescription = stringResource(R.string.live_share_report), modifier = Modifier.size(18.dp))
                }
            }
        }

        // Feature #65: 1-Tap Full-Stack Auto Network Optimizer Audit Wizard
        item {
            SectionCard(
                title = stringResource(R.string.live_auto_opt_title),
                subtitle = stringResource(R.string.live_auto_opt_subtitle),
                trailing = {
                    fullAudit?.let { GradeBadge(it.grade) }
                        ?: Icon(Icons.Default.AutoFixHigh, contentDescription = null, tint = SignalExcellent)
                }
            ) {
                Button(
                    onClick = { viewModel.runFullStackAutoAudit() },
                    enabled = !isRunningFullAudit,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        if (isRunningFullAudit) stringResource(R.string.live_auto_opt_running)
                        else stringResource(R.string.live_auto_opt_run)
                    )
                }
                fullAudit?.let { rep ->
                    Spacer(Modifier.height(10.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        MetricPill(stringResource(R.string.live_auto_opt_wifi), "${rep.wifiScore}", if (rep.wifiScore >= 75) SignalExcellent else SignalFair, Modifier.weight(1f))
                        MetricPill(stringResource(R.string.live_auto_opt_latency), "${rep.latencyScore}", if (rep.latencyScore >= 75) SignalExcellent else SignalFair, Modifier.weight(1f))
                        MetricPill(stringResource(R.string.live_auto_opt_dns), "${rep.dnsScore}", if (rep.dnsScore >= 75) SignalExcellent else SignalFair, Modifier.weight(1f))
                        MetricPill(stringResource(R.string.live_auto_opt_cell), "${rep.cellScore}", if (rep.cellScore >= 75) SignalExcellent else SignalFair, Modifier.weight(1f))
                    }
                    Spacer(Modifier.height(8.dp))
                    rep.actions.take(5).forEach { act ->
                        val col = when (act.priority) {
                            RecommendationPriority.CRITICAL -> SignalCritical
                            RecommendationPriority.HIGH -> SignalFair
                            RecommendationPriority.MEDIUM -> WifiCyan
                            RecommendationPriority.TIP -> SignalExcellent
                        }
                        val badge = if (act.metricBadge.isNotBlank()) " (${act.metricBadge})" else ""
                        Text(
                            text = "• ${localizedFullStackAction(act.code)}$badge",
                            style = MaterialTheme.typography.bodySmall,
                            color = col,
                            modifier = Modifier.padding(vertical = 2.dp)
                        )
                    }
                }
            }
        }

        // v4.0 Security & Hardening Posture Quick Strip (#70, #92, #94)
        item {
            val latestAudit = securityAudits.firstOrNull()
            SectionCard(
                title = stringResource(R.string.live_sec_posture_title),
                subtitle = stringResource(R.string.live_sec_posture_subtitle),
                trailing = { Icon(Icons.Default.Security, contentDescription = null, tint = WifiCyan) }
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    MetricPill(
                        label = stringResource(R.string.live_sec_last_score),
                        value = latestAudit?.let { "${it.score}/100 (${it.grade})" } ?: "—",
                        accent = when {
                            latestAudit == null -> MaterialTheme.colorScheme.onSurface
                            latestAudit.score >= 80 -> SignalExcellent
                            latestAudit.score >= 55 -> SignalFair
                            else -> SignalCritical
                        },
                        modifier = Modifier.weight(1.2f)
                    )
                    MetricPill(
                        label = stringResource(R.string.live_sec_audits_count),
                        value = "${securityAudits.size}",
                        accent = WifiCyan,
                        modifier = Modifier.weight(0.8f)
                    )
                }
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilledTonalButton(
                        onClick = { viewModel.runPublicWifiMitmAudit(context) },
                        enabled = !isAuditingMitm,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(if (isAuditingMitm) "…" else stringResource(R.string.live_sec_run_mitm), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    OutlinedButton(
                        onClick = { viewModel.runDeviceHardeningAudit(context) },
                        enabled = !isAuditingHardening,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(if (isAuditingHardening) "…" else stringResource(R.string.live_sec_run_hardening), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
                mitmReport?.let { m ->
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = stringResource(R.string.live_sec_mitm_line_fmt, m.verdict.name, m.score, if (m.vpnProtectionActive) "ON" else "OFF"),
                        style = MaterialTheme.typography.labelSmall,
                        color = if (m.score >= 80) SignalExcellent else SignalFair
                    )
                }
                deviceHardening?.let { h ->
                    Text(
                        text = stringResource(R.string.live_sec_device_line_fmt, h.score, h.grade.label, h.userInstalledCaCount, h.privateDnsMode),
                        style = MaterialTheme.typography.labelSmall,
                        color = if (h.score >= 80) SignalExcellent else SignalFair
                    )
                }
            }
        }

        // Real-World Activity Readiness (4K Stream / Gaming / Video Call / VoIP) in clean 2x2 grid
        item {
            SectionCard(
                title = stringResource(R.string.live_readiness_title),
                subtitle = stringResource(R.string.live_readiness_subtitle)
            ) {
                activityScores.chunked(2).forEachIndexed { rowIdx, pair ->
                    if (rowIdx > 0) Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        pair.forEach { act ->
                            MetricPill(
                                label = localizedActivityKind(act.kind),
                                value = "${act.grade.label} (${act.score}%)",
                                accent = gradeColor(act.grade),
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }
            }
        }

        // Wi-Fi Live Telemetry Card
        item {
            SectionCard(
                title = stringResource(R.string.live_wifi_card),
                subtitle = if (wifi.isConnected) "${wifi.ssid} • ${wifi.standard.label}" else stringResource(R.string.not_connected),
                trailing = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Wifi, contentDescription = null, tint = WifiCyan)
                        Spacer(Modifier.width(6.dp))
                        if (wifi.isConnected) GradeBadge(wifi.grade)
                    }
                }
            ) {
                if (wifi.isConnected) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        MetricPill(
                            label = "RSSI",
                            value = "${wifi.rssiDbm} dBm",
                            accent = signalColorForDbm(wifi.rssiDbm, isCell = false),
                            modifier = Modifier.weight(1f)
                        )
                        MetricPill(
                            label = stringResource(R.string.metric_band_ch),
                            value = stringResource(R.string.wifi_band_channel_fmt, wifi.band.label, wifi.channel),
                            accent = WifiCyan,
                            modifier = Modifier.weight(1f)
                        )
                        MetricPill(
                            label = stringResource(R.string.metric_width),
                            value = "${wifi.channelWidthMhz} MHz",
                            accent = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        MetricPill(
                            label = "Tx / Rx",
                            value = "${wifi.txLinkSpeedMbps}/${wifi.rxLinkSpeedMbps} Mbps",
                            accent = SignalExcellent,
                            modifier = Modifier.weight(1f)
                        )
                        MetricPill(
                            label = stringResource(R.string.metric_ip_gw),
                            value = wifi.ipAddress.ifBlank { "—" },
                            accent = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "BSSID ${wifi.bssid.ifBlank { "—" }} • ${wifi.vendor} • DNS ${wifi.dnsServers.joinToString(", ").ifBlank { "—" }}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    Text(
                        text = stringResource(R.string.live_wifi_disconnected_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        // Cellular Live Telemetry Card
        item {
            val c = cell
            val carrierFallback = stringResource(R.string.cell_carrier_fallback)
            SectionCard(
                title = stringResource(R.string.live_cell_card),
                subtitle = if (c != null) "${c.operatorName.ifBlank { carrierFallback }} • ${c.generation.shortLabel} • ${c.bandInfo.frequencyLabel}" else stringResource(R.string.not_connected),
                trailing = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.CellTower, contentDescription = null, tint = SignalExcellent)
                        Spacer(Modifier.width(6.dp))
                        if (c != null) GradeBadge(c.grade)
                    }
                }
            ) {
                if (c != null) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        MetricPill(
                            label = "RSRP/RSSI",
                            value = "${c.primarySignalDbm} dBm",
                            accent = signalColorForDbm(c.primarySignalDbm, isCell = true),
                            modifier = Modifier.weight(1f)
                        )
                        MetricPill(
                            label = "RSRQ / SINR",
                            value = "${c.rsrqDb?.let { "${it}dB" } ?: "—"} / ${c.sinrDb?.let { "${it}dB" } ?: "—"}",
                            accent = WifiCyan,
                            modifier = Modifier.weight(1f)
                        )
                        MetricPill(
                            label = "PCI",
                            value = if (c.pciOrPsc >= 0) "${c.pciOrPsc}" else "—",
                            accent = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        MetricPill(
                            label = "MCC-MNC / TAC",
                            value = "${c.mcc}-${c.mnc} / ${c.tacOrLac}",
                            accent = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.weight(1f)
                        )
                        MetricPill(
                            label = if (c.enbId != null) stringResource(R.string.metric_enb_sec) else stringResource(R.string.metric_cell_id),
                            value = if (c.enbId != null) "${c.enbId} / ${c.sectorId}" else "${c.ci}",
                            accent = SignalExcellent,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    val towerDistStr = bearing?.let {
                        stringResource(R.string.live_tower_dist_fmt, it.distanceMeters.toInt(), it.cardinalDirection)
                    }
                    val towerSourceLabel = towerLoc?.let { localizedCellSource(it.source) }
                    val towerSummary = buildString {
                        if (c.estimatedTaDistanceMeters != null) {
                            append("TA ~${c.estimatedTaDistanceMeters.toInt()} m")
                        }
                        if (towerDistStr != null) {
                            if (isNotEmpty()) append(" • ")
                            append(towerDistStr)
                        }
                        if (towerSourceLabel != null) {
                            if (isNotEmpty()) append(" • ")
                            append(towerSourceLabel)
                        }
                    }
                    if (towerSummary.isNotBlank()) {
                        Text(
                            text = towerSummary,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                } else {
                    Text(
                        text = stringResource(R.string.live_cell_disconnected_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        // Real-Time Signal Waveform
        item {
            SectionCard(title = stringResource(R.string.live_waveform_title)) {
                DualSignalWaveformChart(points = signalHistory)
            }
        }

        // Live Throughput & Router-vs-WAN Lag Bottleneck Isolator
        item {
            SectionCard(
                title = stringResource(R.string.live_throughput_title),
                trailing = { Icon(Icons.Default.Speed, contentDescription = null, tint = WifiCyan) }
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    MetricPill(
                        label = stringResource(R.string.metric_downlink),
                        value = formatKbps(latestTp?.rxKbps ?: 0.0),
                        accent = SignalExcellent,
                        modifier = Modifier.weight(1f)
                    )
                    MetricPill(
                        label = stringResource(R.string.metric_uplink),
                        value = formatKbps(latestTp?.txKbps ?: 0.0),
                        accent = WifiCyan,
                        modifier = Modifier.weight(1f)
                    )
                }
                Spacer(Modifier.height(10.dp))
                FilledTonalButton(
                    onClick = { viewModel.runBottleneckCheck() },
                    enabled = !isCheckingBottleneck,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        if (isCheckingBottleneck) stringResource(R.string.live_lag_testing)
                        else stringResource(R.string.live_lag_check)
                    )
                }
                bottleneck?.let { res ->
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = localizedBottleneckVerdict(res),
                        style = MaterialTheme.typography.bodySmall,
                        color = if (res.isLocalBottleneck) SignalFair else SignalExcellent
                    )
                }
            }
        }

        // Recent RF Events Strip
        if (events.isNotEmpty()) {
            item {
                Text(
                    text = stringResource(R.string.live_recent_events),
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.padding(top = 4.dp)
                )
            }
            items(events.take(5), key = { it.id }) { ev ->
                val timeStr = eventTimeFmt.format(Date(ev.timestampMs))
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 9.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(text = ev.title, style = MaterialTheme.typography.titleSmall)
                            Text(
                                text = ev.details,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Text(
                            text = timeStr,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}

private fun formatKbps(kbps: Double): String = when {
    kbps >= 1000.0 -> "${"%.2f".format(Locale.US, kbps / 1000.0)} Mbps"
    else -> "${"%.0f".format(Locale.US, kbps)} kbps"
}
