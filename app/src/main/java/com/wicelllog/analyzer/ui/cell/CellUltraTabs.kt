package com.wicelllog.analyzer.ui.cell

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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.CompareArrows
import androidx.compose.material.icons.filled.SatelliteAlt
import androidx.compose.material.icons.filled.SignalCellularAlt
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.model.CellCongestionCategory
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import com.wicelllog.analyzer.data.model.NeighborCellSnapshot
import com.wicelllog.analyzer.data.model.OutdoorClutterType
import com.wicelllog.analyzer.domain.UltraRfAndCalcEngine
import com.wicelllog.analyzer.ui.MainViewModel
import com.wicelllog.analyzer.ui.components.GradeBadge
import com.wicelllog.analyzer.ui.components.MetricPill
import com.wicelllog.analyzer.ui.components.SectionCard
import com.wicelllog.analyzer.ui.components.gradeColor
import com.wicelllog.analyzer.ui.localizedCellCongestionCategory
import com.wicelllog.analyzer.ui.localizedNtnReason
import com.wicelllog.analyzer.ui.theme.SignalCritical
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.WifiCyan
import java.util.Locale

/**
 * Features #60 & #62 (embedded in Cell Radio tab):
 * - 5G / LTE Tower Congestion & PRB Load Estimator (RSRP-RSRQ-SINR decoupling)
 * - Satellite / Non-Terrestrial Network (NTN) Direct-to-Cell Indicator
 */
@Composable
fun CellCongestionAndNtnCard(
    serving: CellTowerSnapshot,
    neighbors: List<NeighborCellSnapshot>
) {
    val cong = remember(serving, neighbors) {
        UltraRfAndCalcEngine.estimateCellCongestion(serving, neighbors)
    }
    val ntn = remember(serving) {
        UltraRfAndCalcEngine.evaluateNtnStatus(serving)
    }

    SectionCard(
        title = stringResource(R.string.cell_congestion_title),
        subtitle = stringResource(R.string.cell_congestion_subtitle),
        trailing = { GradeBadge(cong.grade) }
    ) {
        val catColor = when (cong.category) {
            CellCongestionCategory.CLEAR_UNLOADED -> SignalExcellent
            CellCongestionCategory.MODERATE_LOAD -> WifiCyan
            CellCongestionCategory.CONGESTED_TOWER, CellCongestionCategory.INTERFERENCE_LIMITED -> SignalFair
            CellCongestionCategory.COVERAGE_LIMITED -> SignalCritical
            CellCongestionCategory.UNKNOWN -> MaterialTheme.colorScheme.onSurfaceVariant
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            MetricPill(
                label = stringResource(R.string.cell_cong_load),
                value = "${cong.loadPercent}%",
                accent = catColor,
                modifier = Modifier.weight(1f)
            )
            MetricPill(
                label = stringResource(R.string.cell_cong_status_label),
                value = localizedCellCongestionCategory(cong.category),
                accent = catColor,
                modifier = Modifier.weight(1.5f)
            )
        }
        Spacer(Modifier.height(6.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Icon(
                Icons.Default.SatelliteAlt,
                contentDescription = null,
                tint = if (ntn.isSatelliteActive) SignalFair else SignalExcellent
            )
            val reasonText = localizedNtnReason(ntn)
            Text(
                text = if (ntn.isSatelliteActive) {
                    "${stringResource(R.string.cell_ntn_satellite)} • $reasonText"
                } else {
                    "${stringResource(R.string.cell_ntn_terrestrial)} • $reasonText"
                },
                style = MaterialTheme.typography.labelSmall,
                color = if (ntn.isSatelliteActive) SignalFair else MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

/**
 * Features #61, #62 & #63 (Cellular Optimize Tab):
 * - #63: Dual-SIM Simultaneous Side-by-Side Carrier Benchmark & Recommended Data SIM
 * - #61: 5G SA/NSA Stability, Generation Flap Rate & Handoff Ping-Pong Analyzer
 * - #62: COST-231 Hata Outdoor Non-Line-of-Sight Cellular Propagation Model
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CellOptimizeTab(viewModel: MainViewModel) {
    val dualSim by viewModel.dualSimComparison.collectAsStateWithLifecycle()
    val isComparing by viewModel.isComparingSims.collectAsStateWithLifecycle()
    val events by viewModel.recentEvents.collectAsStateWithLifecycle()
    val samples by viewModel.recentSamples.collectAsStateWithLifecycle()

    val stability = remember(events, samples) {
        UltraRfAndCalcEngine.analyzeCellStability(events, samples)
    }

    var hataFreq by remember { mutableStateOf("1800") }
    var hataDist by remember { mutableStateOf("2.5") }
    var hataHb by remember { mutableStateOf("30") }
    var hataHm by remember { mutableStateOf("1.5") }
    var clutter by remember { mutableStateOf(OutdoorClutterType.SUBURBAN) }

    val hataRes = remember(hataFreq, hataDist, hataHb, hataHm, clutter) {
        val f = hataFreq.trim().replace(',', '.').toDoubleOrNull() ?: 1800.0
        val d = hataDist.trim().replace(',', '.').toDoubleOrNull() ?: 2.5
        val hb = hataHb.trim().replace(',', '.').toDoubleOrNull() ?: 30.0
        val hm = hataHm.trim().replace(',', '.').toDoubleOrNull() ?: 1.5
        UltraRfAndCalcEngine.computeCost231Hata(f, d, hb, hm, clutter)
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Feature #63: Dual-SIM Simultaneous Carrier Benchmark
        item {
            SectionCard(
                title = stringResource(R.string.cell_dualsim_title),
                subtitle = stringResource(R.string.cell_dualsim_subtitle),
                trailing = { Icon(Icons.AutoMirrored.Filled.CompareArrows, contentDescription = null, tint = SignalExcellent) }
            ) {
                Button(
                    onClick = { viewModel.runDualSimComparison() },
                    enabled = !isComparing,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isComparing) "…" else stringResource(R.string.cell_dualsim_run))
                }
                dualSim?.let { comp ->
                    Spacer(Modifier.height(8.dp))
                    comp.recommendedSlotIndex?.let { recSlot ->
                        Text(
                            text = stringResource(R.string.cell_dualsim_recommended, recSlot + 1, comp.advantagePoints),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = SignalExcellent
                        )
                        Spacer(Modifier.height(6.dp))
                    }
                    comp.slots.forEach { slot ->
                        val c = slot.servingCell
                        Card(
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 3.dp)
                        ) {
                            Column(Modifier.padding(10.dp)) {
                                val opText = c?.operatorName?.ifBlank { stringResource(R.string.cell_dualsim_carrier_fallback) }
                                    ?: stringResource(R.string.cell_dualsim_no_signal)
                                Text(
                                    text = "SIM ${slot.slotIndex + 1} • $opText (${c?.generation?.shortLabel ?: "—"} ${c?.bandInfo?.bandName.orEmpty()})",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Text(
                                    text = stringResource(
                                        R.string.cell_dualsim_metrics_fmt,
                                        c?.primarySignalDbm?.toString() ?: "—",
                                        c?.sinrDb?.toString() ?: "—",
                                        "%.0f".format(Locale.US, slot.estimatedPeakMbps),
                                        slot.congestion.loadPercent
                                    ),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = WifiCyan
                                )
                            }
                        }
                    }
                }
            }
        }

        // Feature #61: 5G SA/NSA Stability & Handoff Ping-Pong Analyzer
        item {
            SectionCard(
                title = stringResource(R.string.cell_stability_title),
                subtitle = stringResource(R.string.cell_stability_subtitle),
                trailing = { GradeBadge(stability.grade) }
            ) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    MetricPill(
                        label = stringResource(R.string.cell_stability_score),
                        value = "${stability.stabilityScore}/100",
                        accent = gradeColor(stability.grade),
                        modifier = Modifier.weight(1f)
                    )
                    MetricPill(
                        label = stringResource(R.string.cell_stability_pingpong),
                        value = "${stability.pingPongCount}",
                        accent = if (stability.pingPongCount > 0) SignalCritical else SignalExcellent,
                        modifier = Modifier.weight(1f)
                    )
                    MetricPill(
                        label = stringResource(R.string.cell_stability_flaps),
                        value = "${"%.1f".format(Locale.US, stability.flapsPerHour)}",
                        accent = if (stability.flapsPerHour > 4.0) SignalFair else WifiCyan,
                        modifier = Modifier.weight(1f)
                    )
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    text = stringResource(
                        R.string.cell_stability_mix,
                        stability.pct5gSa,
                        stability.pct5gNsa,
                        stability.pct4gLte,
                        stability.pctLegacy
                    ),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        // Feature #62: COST-231 Hata Outdoor Cellular Propagation Model
        item {
            SectionCard(
                title = stringResource(R.string.cell_hata_title),
                subtitle = stringResource(R.string.cell_hata_subtitle),
                trailing = { Icon(Icons.Default.SignalCellularAlt, contentDescription = null, tint = WifiCyan) }
            ) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(
                        OutdoorClutterType.URBAN to stringResource(R.string.cell_hata_urban),
                        OutdoorClutterType.SUBURBAN to stringResource(R.string.cell_hata_suburban),
                        OutdoorClutterType.RURAL to stringResource(R.string.cell_hata_rural)
                    ).forEach { (type, lbl) ->
                        FilterChip(selected = clutter == type, onClick = { clutter = type }, label = { Text(lbl) })
                    }
                }
                Spacer(Modifier.height(6.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = hataFreq,
                        onValueChange = { hataFreq = it },
                        label = { Text(stringResource(R.string.cell_rf_calc_freq_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = hataDist,
                        onValueChange = { hataDist = it },
                        label = { Text(stringResource(R.string.cell_rf_calc_dist_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                }
                Spacer(Modifier.height(6.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = hataHb,
                        onValueChange = { hataHb = it },
                        label = { Text(stringResource(R.string.cell_hata_hb_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = hataHm,
                        onValueChange = { hataHm = it },
                        label = { Text(stringResource(R.string.cell_hata_hm_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                }
                hataRes?.let { res ->
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricPill(
                            label = stringResource(R.string.wifi_wall_total_loss),
                            value = "${"%.1f".format(Locale.US, res.pathLossDb)} dB",
                            accent = SignalFair,
                            modifier = Modifier.weight(1f)
                        )
                        MetricPill(
                            label = stringResource(R.string.cell_rf_calc_rx),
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
