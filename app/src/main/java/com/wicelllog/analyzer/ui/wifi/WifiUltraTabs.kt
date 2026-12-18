package com.wicelllog.analyzer.ui.wifi

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AutoFixHigh
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.SwapHoriz
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.model.IndoorWallMaterial
import com.wicelllog.analyzer.data.model.RecommendationPriority
import com.wicelllog.analyzer.data.model.StickyClientStatus
import com.wicelllog.analyzer.domain.WifiOptimizerEngine
import com.wicelllog.analyzer.ui.MainViewModel
import com.wicelllog.analyzer.ui.components.GradeBadge
import com.wicelllog.analyzer.ui.components.MetricPill
import com.wicelllog.analyzer.ui.components.SectionCard
import com.wicelllog.analyzer.ui.components.gradeColor
import com.wicelllog.analyzer.ui.localizedPriority
import com.wicelllog.analyzer.ui.localizedStickyClientStatus
import com.wicelllog.analyzer.ui.localizedWifiRecommendation
import com.wicelllog.analyzer.ui.theme.SignalCritical
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.WifiCyan
import java.util.Locale

/**
 * WiCellLog v3.0 Wi-Fi Optimizer Tab (#45, #46, #47, #48, #49):
 * - #48: Wi-Fi 6 GHz PSC & Multi-Band Actionable Router Tuning Advisor
 * - #46: Sticky-Client, Band-Steering & CCI vs ACI Interference Breakdown
 * - #47: Android Native WIFI_MODE_FULL_LOW_LATENCY Lock + A/B Jitter Comparator
 * - #49: 802.11mc Wi-Fi RTT Hardware Distance Ranging + ITU-R P.1238 Multi-Wall Indoor Predictor
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun WifiOptimizerTab(viewModel: MainViewModel) {
    val wifi by viewModel.wifiConnection.collectAsStateWithLifecycle()
    val aps by viewModel.wifiScanAps.collectAsStateWithLifecycle()
    val lowLatHeld by viewModel.isWifiLowLatencyHeld.collectAsStateWithLifecycle()
    val lowLatBench by viewModel.lowLatencyBench.collectAsStateWithLifecycle()
    val isBenchingLowLat by viewModel.isRunningLowLatBench.collectAsStateWithLifecycle()
    val rttResults by viewModel.wifiRttResults.collectAsStateWithLifecycle()
    val isRangingRtt by viewModel.isRangingWifiRtt.collectAsStateWithLifecycle()

    val optReport = remember(wifi, aps) { WifiOptimizerEngine.buildWifiOptimizationPlan(wifi, aps) }
    val stickyReport = remember(wifi, aps) { WifiOptimizerEngine.analyzeStickyClientAndInterference(wifi, aps) }
    val rttSupported = remember { viewModel.isWifiRttSupported() }

    // ITU-R P.1238 Multi-Wall Indoor Planner state (all 6 wall materials + floors)
    var wallFreqMhz by remember { mutableIntStateOf(5200) }
    var wallDistStr by remember { mutableStateOf("8.0") }
    var wallTxStr by remember { mutableStateOf("20") }
    var drywallCount by remember { mutableIntStateOf(1) }
    var glassCount by remember { mutableIntStateOf(0) }
    var brickCount by remember { mutableIntStateOf(0) }
    var concreteCount by remember { mutableIntStateOf(1) }
    var reinfConcreteCount by remember { mutableIntStateOf(0) }
    var metalDoorCount by remember { mutableIntStateOf(0) }
    var floorCount by remember { mutableIntStateOf(0) }

    val rssiEstimatedMeters = remember(wifi.isConnected, wifi.rssiDbm, wifi.frequencyMhz) {
        if (wifi.isConnected) {
            WifiOptimizerEngine.estimateDistanceFromRssi(wifi.rssiDbm, wifi.frequencyMhz)
        } else {
            null
        }
    }

    val indoorRes = remember(
        wallFreqMhz, wallDistStr, wallTxStr,
        drywallCount, glassCount, brickCount, concreteCount, reinfConcreteCount, metalDoorCount, floorCount
    ) {
        val d = wallDistStr.trim().replace(',', '.').toDoubleOrNull() ?: 8.0
        val tx = wallTxStr.trim().replace(',', '.').toDoubleOrNull() ?: 20.0
        WifiOptimizerEngine.computeIndoorPropagation(
            frequencyMhz = wallFreqMhz.toDouble(),
            distanceMeters = d,
            txPowerDbm = tx,
            walls = mapOf(
                IndoorWallMaterial.DRYWALL to drywallCount,
                IndoorWallMaterial.GLASS to glassCount,
                IndoorWallMaterial.BRICK to brickCount,
                IndoorWallMaterial.CONCRETE to concreteCount,
                IndoorWallMaterial.REINFORCED_CONCRETE to reinfConcreteCount,
                IndoorWallMaterial.METAL_DOOR to metalDoorCount
            ),
            floors = floorCount
        )
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Feature #48: Wi-Fi Tuning & 6 GHz PSC Advisor
        item {
            SectionCard(
                title = stringResource(R.string.wifi_opt_advisor_title),
                subtitle = stringResource(R.string.wifi_opt_advisor_subtitle),
                trailing = {
                    if (wifi.isConnected) GradeBadge(optReport.grade)
                    else Icon(Icons.Default.AutoFixHigh, contentDescription = null, tint = WifiCyan)
                }
            ) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    MetricPill(
                        label = stringResource(R.string.wifi_opt_score_label),
                        value = if (wifi.isConnected) "${optReport.score}/100" else "—",
                        accent = if (optReport.score >= 75) SignalExcellent else SignalFair,
                        modifier = Modifier.weight(1f)
                    )
                    MetricPill(
                        label = stringResource(R.string.wifi_opt_best_ch),
                        value = optReport.recommendedChannel?.let {
                            "${stringResource(R.string.wifi_channel_short, it)} (${optReport.recommendedChannelScore ?: 0}%)"
                        } ?: "—",
                        accent = WifiCyan,
                        modifier = Modifier.weight(1f)
                    )
                    if (optReport.is6GhzPscCompliant != null) {
                        MetricPill(
                            label = stringResource(R.string.wifi_opt_psc_label),
                            value = if (optReport.is6GhzPscCompliant) stringResource(R.string.wifi_opt_psc_ok) else stringResource(R.string.wifi_opt_psc_warn),
                            accent = if (optReport.is6GhzPscCompliant) SignalExcellent else SignalFair,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
                if (optReport.recommendations.isEmpty()) {
                    Text(
                        text = if (wifi.isConnected) stringResource(R.string.wifi_opt_no_issues) else stringResource(R.string.wifi_sticky_status_disconnected),
                        style = MaterialTheme.typography.bodySmall,
                        color = if (wifi.isConnected) SignalExcellent else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    optReport.recommendations.forEach { rec ->
                        val col = when (rec.priority) {
                            RecommendationPriority.CRITICAL -> SignalCritical
                            RecommendationPriority.HIGH -> SignalFair
                            RecommendationPriority.MEDIUM -> WifiCyan
                            RecommendationPriority.TIP -> SignalExcellent
                        }
                        Text(
                            text = "• [${localizedPriority(rec.priority)}] ${localizedWifiRecommendation(rec)}",
                            style = MaterialTheme.typography.bodySmall,
                            color = col,
                            modifier = Modifier.padding(vertical = 2.dp)
                        )
                    }
                }
            }
        }

        // Feature #46 & #45: Sticky-Client, Band-Steering & CCI vs ACI + QBSS Airtime
        item {
            SectionCard(
                title = stringResource(R.string.wifi_sticky_title),
                subtitle = stringResource(R.string.wifi_sticky_subtitle),
                trailing = { Icon(Icons.Default.SwapHoriz, contentDescription = null, tint = WifiCyan) }
            ) {
                val statusColor = when (stickyReport.status) {
                    StickyClientStatus.OPTIMAL -> SignalExcellent
                    StickyClientStatus.BAND_STEERING_AVAILABLE -> WifiCyan
                    StickyClientStatus.STICKY_CLIENT_DETECTED,
                    StickyClientStatus.CONGESTED_AP_ROAM_RECOMMENDED -> SignalCritical
                    StickyClientStatus.NOT_CONNECTED -> MaterialTheme.colorScheme.onSurfaceVariant
                }
                Text(
                    text = localizedStickyClientStatus(stickyReport),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = statusColor
                )
                Spacer(Modifier.height(8.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    MetricPill(
                        label = stringResource(R.string.wifi_sticky_cci),
                        value = "${stickyReport.interference.coChannelCount} AP",
                        accent = if (stickyReport.interference.coChannelCount > 2) SignalFair else SignalExcellent,
                        modifier = Modifier.weight(1f)
                    )
                    MetricPill(
                        label = stringResource(R.string.wifi_sticky_aci),
                        value = "${stickyReport.interference.adjacentChannelCount} AP",
                        accent = if (stickyReport.interference.adjacentChannelCount > 0) SignalCritical else SignalExcellent,
                        modifier = Modifier.weight(1f)
                    )
                    MetricPill(
                        label = stringResource(R.string.wifi_sticky_qbss),
                        value = stickyReport.interference.qbssUtilizationPct?.let { "$it%" } ?: "—",
                        accent = if ((stickyReport.interference.qbssUtilizationPct ?: 0) >= 65) SignalCritical else WifiCyan,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // Feature #47: Android Low-Latency Wi-Fi Lock & A/B Jitter Benchmark
        item {
            SectionCard(
                title = stringResource(R.string.wifi_lowlat_title),
                subtitle = stringResource(R.string.wifi_lowlat_subtitle),
                trailing = { Icon(Icons.Default.Bolt, contentDescription = null, tint = SignalExcellent) }
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (lowLatHeld) stringResource(R.string.wifi_lowlat_active) else stringResource(R.string.wifi_lowlat_enable),
                        style = MaterialTheme.typography.titleSmall,
                        color = if (lowLatHeld) SignalExcellent else MaterialTheme.colorScheme.onSurface
                    )
                    Switch(
                        checked = lowLatHeld,
                        onCheckedChange = { viewModel.toggleWifiLowLatencyLock(it) }
                    )
                }
                Spacer(Modifier.height(8.dp))
                FilledTonalButton(
                    onClick = { viewModel.runWifiLowLatencyBenchmark() },
                    enabled = !isBenchingLowLat,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isBenchingLowLat) "…" else stringResource(R.string.wifi_lowlat_bench))
                }
                lowLatBench?.let { res ->
                    Spacer(Modifier.height(8.dp))
                    if (res.error != null) {
                        Text(res.error, color = SignalCritical, style = MaterialTheme.typography.bodySmall)
                    } else {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            MetricPill(
                                label = stringResource(R.string.wifi_lowlat_off),
                                value = res.offAvgMs?.let { "${"%.1f".format(Locale.US, it)} ms" } ?: "—",
                                accent = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.weight(1f)
                            )
                            MetricPill(
                                label = stringResource(R.string.wifi_lowlat_on),
                                value = res.onAvgMs?.let { "${"%.1f".format(Locale.US, it)} ms" } ?: "—",
                                accent = SignalExcellent,
                                modifier = Modifier.weight(1f)
                            )
                            MetricPill(
                                label = stringResource(R.string.wifi_lowlat_delta),
                                value = res.latencyDeltaMs?.let { "${if (it >= 0) "+" else ""}${"%.1f".format(Locale.US, it)} ms" } ?: "—",
                                accent = if ((res.latencyDeltaMs ?: 0.0) <= 0.0) SignalExcellent else SignalFair,
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }
            }
        }

        // Feature #49: 802.11mc RTT Hardware Ranging & ITU-R P.1238 Multi-Wall Indoor Predictor
        item {
            SectionCard(
                title = stringResource(R.string.wifi_rtt_title),
                subtitle = stringResource(R.string.wifi_rtt_subtitle),
                trailing = { Icon(Icons.Default.Radar, contentDescription = null, tint = WifiCyan) }
            ) {
                if (rttSupported) {
                    Button(
                        onClick = { viewModel.runWifiRttRanging() },
                        enabled = !isRangingRtt,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(if (isRangingRtt) "…" else stringResource(R.string.wifi_rtt_scan))
                    }
                    Spacer(Modifier.height(6.dp))
                    if (rttResults.isEmpty()) {
                        Text(
                            text = stringResource(R.string.wifi_rtt_none),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        rttResults.forEach { r ->
                            Text(
                                text = "${r.ssid.ifBlank { r.bssid }} • ${if (r.success) "${"%.2f".format(Locale.US, r.distanceMeters)}m (±${"%.2f".format(Locale.US, r.stdDevMeters)}m)" else r.error.orEmpty()}",
                                style = MaterialTheme.typography.bodySmall,
                                color = if (r.success) SignalExcellent else SignalFair
                            )
                        }
                    }
                } else {
                    Text(
                        text = stringResource(R.string.wifi_rtt_unsupported),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                if (rssiEstimatedMeters != null) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = stringResource(
                            R.string.wifi_rtt_rssi_fallback,
                            "%.1f".format(Locale.US, rssiEstimatedMeters)
                        ),
                        style = MaterialTheme.typography.labelMedium,
                        color = WifiCyan
                    )
                }

                Spacer(Modifier.height(10.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(2437 to "2.4 GHz", 5200 to "5 GHz", 6175 to "6 GHz").forEach { (freq, lbl) ->
                        FilterChip(selected = wallFreqMhz == freq, onClick = { wallFreqMhz = freq }, label = { Text(lbl) })
                    }
                }
                Spacer(Modifier.height(6.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = wallDistStr,
                        onValueChange = { wallDistStr = it },
                        label = { Text(stringResource(R.string.wifi_wall_dist_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = wallTxStr,
                        onValueChange = { wallTxStr = it },
                        label = { Text(stringResource(R.string.wifi_wall_tx_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                }
                Spacer(Modifier.height(8.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    WallCounterChip(stringResource(R.string.wifi_wall_drywall), drywallCount) { drywallCount = (drywallCount + 1) % 6 }
                    WallCounterChip(stringResource(R.string.wifi_wall_glass), glassCount) { glassCount = (glassCount + 1) % 5 }
                    WallCounterChip(stringResource(R.string.wifi_wall_brick), brickCount) { brickCount = (brickCount + 1) % 5 }
                    WallCounterChip(stringResource(R.string.wifi_wall_concrete), concreteCount) { concreteCount = (concreteCount + 1) % 5 }
                    WallCounterChip(stringResource(R.string.wifi_wall_reinf_concrete), reinfConcreteCount) { reinfConcreteCount = (reinfConcreteCount + 1) % 4 }
                    WallCounterChip(stringResource(R.string.wifi_wall_metal_door), metalDoorCount) { metalDoorCount = (metalDoorCount + 1) % 4 }
                    WallCounterChip(stringResource(R.string.wifi_wall_floors), floorCount) { floorCount = (floorCount + 1) % 4 }
                }
                indoorRes?.let { res ->
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricPill(
                            label = stringResource(R.string.wifi_wall_total_loss),
                            value = "${"%.1f".format(Locale.US, res.totalPathLossDb)} dB",
                            accent = SignalFair,
                            modifier = Modifier.weight(1f)
                        )
                        MetricPill(
                            label = stringResource(R.string.wifi_wall_wall_loss),
                            value = "${"%.0f".format(Locale.US, res.wallLossDb + res.floorLossDb)} dB",
                            accent = WifiCyan,
                            modifier = Modifier.weight(1f)
                        )
                        MetricPill(
                            label = stringResource(R.string.wifi_wall_est_rx),
                            value = "${"%.0f".format(Locale.US, res.estimatedRxDbm)} dBm (${res.signalGrade.label})",
                            accent = gradeColor(res.signalGrade),
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun WallCounterChip(label: String, count: Int, onClick: () -> Unit) {
    FilterChip(
        selected = count > 0,
        onClick = onClick,
        label = { Text("$label: $count") }
    )
}
