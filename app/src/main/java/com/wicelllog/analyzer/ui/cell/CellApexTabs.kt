package com.wicelllog.analyzer.ui.cell

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CellTower
import androidx.compose.material.icons.filled.Explore
import androidx.compose.material.icons.filled.GppMaybe
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import com.wicelllog.analyzer.data.model.AnomalyRiskLevel
import com.wicelllog.analyzer.data.model.PciCollisionType
import com.wicelllog.analyzer.data.model.RiskSeverity
import com.wicelllog.analyzer.domain.ApexRfSecurityEngine
import com.wicelllog.analyzer.ui.MainViewModel
import com.wicelllog.analyzer.ui.components.GradeBadge
import com.wicelllog.analyzer.ui.components.MetricPill
import com.wicelllog.analyzer.ui.components.SectionCard
import com.wicelllog.analyzer.ui.theme.SignalCritical
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.WifiCyan
import java.util.Locale

/**
 * WiCellLog v4.0 Cellular RF Forensics & Security Tab (#88, #89, #90, #91):
 * - #88: 5G NR / LTE PCI Exact / Mod-3 / Mod-6 / Mod-30 Collision & Pilot Pollution Analyzer
 * - #89: Cellular 2G Downgrade & Cell-Site Simulator Heuristic Anomaly Monitor (non-root transparent)
 * - #90: Directional FWA / Cellular Antenna Downtilt, 3 dB Footprint & Radio Horizon Calculator
 * - #91: 5G NR / LTE Thermal Noise Floor, Fade Margin & Next-Modulation Gain Diagnostic
 */
@Composable
fun CellForensicsTab(viewModel: MainViewModel) {
    val serving by viewModel.servingCell.collectAsStateWithLifecycle()
    val neighbors by viewModel.neighborCells.collectAsStateWithLifecycle()
    val towerLoc by viewModel.servingTowerLocation.collectAsStateWithLifecycle()
    val bearing by viewModel.servingTowerBearing.collectAsStateWithLifecycle()
    val samples by viewModel.recentSamples.collectAsStateWithLifecycle()
    val events by viewModel.recentEvents.collectAsStateWithLifecycle()

    val pciReport = remember(serving, neighbors) {
        ApexRfSecurityEngine.analyzePciCollisionsAndPilotPollution(serving, neighbors)
    }
    val anomalyReport = remember(serving, neighbors, towerLoc, samples, events) {
        ApexRfSecurityEngine.analyzeCellSecurityAnomalies(serving, neighbors, towerLoc, samples, events)
    }
    val thermalBudget = remember(serving) {
        serving?.let { ApexRfSecurityEngine.computeCellThermalLinkBudget(it) }
    }

    // #90 Antenna downtilt state
    var towerHStr by remember { mutableStateOf("35") }
    var ueHStr by remember { mutableStateOf("4") }
    var distKmStr by remember { mutableStateOf("1.8") }
    var vBwStr by remember { mutableStateOf("8") }

    val downtiltRes = remember(towerHStr, ueHStr, distKmStr, vBwStr) {
        ApexRfSecurityEngine.computeAntennaDowntilt(
            towerHeightMeters = towerHStr.replace(',', '.').toDoubleOrNull() ?: 35.0,
            ueHeightMeters = ueHStr.replace(',', '.').toDoubleOrNull() ?: 4.0,
            distanceKm = distKmStr.replace(',', '.').toDoubleOrNull() ?: 1.8,
            verticalBeamwidthDeg = vBwStr.replace(',', '.').toDoubleOrNull() ?: 8.0
        )
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // #88: 5G / LTE PCI Mod-3 / Mod-6 / Mod-30 & Pilot Pollution Analyzer
        item {
            SectionCard(
                title = stringResource(R.string.apex_pci_title),
                subtitle = stringResource(R.string.apex_pci_subtitle),
                trailing = { GradeBadge(pciReport.grade) }
            ) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    MetricPill(stringResource(R.string.apex_lbl_serving_pci), if (pciReport.servingPci >= 0) "${pciReport.servingPci}" else "—", WifiCyan, Modifier.weight(1f))
                    MetricPill("Mod-3 / 6", "${pciReport.mod3Collisions} / ${pciReport.mod6Collisions}", if (pciReport.mod3Collisions == 0) SignalExcellent else SignalCritical, Modifier.weight(1f))
                    MetricPill("Mod-30", "${pciReport.mod30Collisions}", if (pciReport.mod30Collisions == 0) SignalExcellent else SignalFair, Modifier.weight(1f))
                }
                Spacer(Modifier.height(6.dp))
                if (pciReport.pilotPollutionDetected) {
                    Text(
                        text = stringResource(R.string.apex_pci_pollution_alert, pciReport.strongCompetingCells),
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.Bold,
                        color = SignalCritical
                    )
                    Spacer(Modifier.height(4.dp))
                }
                if (pciReport.findings.isEmpty()) {
                    Text(
                        text = stringResource(R.string.apex_pci_clean),
                        style = MaterialTheme.typography.bodySmall,
                        color = SignalExcellent
                    )
                } else {
                    pciReport.findings.take(8).forEach { f ->
                        val col = when (f.collisionType) {
                            PciCollisionType.EXACT_COLLISION, PciCollisionType.MOD_3_PSS_COLLISION -> SignalCritical
                            else -> SignalFair
                        }
                        Text(
                            text = "• PCI ${f.neighborPci} (${f.bandName}, ${f.neighborRsrpDbm} dBm, Δ${f.deltaDb} dB): ${f.collisionType.name}",
                            style = MaterialTheme.typography.labelSmall,
                            color = col
                        )
                    }
                }
            }
        }

        // #89: Cellular Protocol Downgrade & Cell-Site Simulator Heuristic Monitor
        item {
            SectionCard(
                title = stringResource(R.string.apex_cell_anom_title),
                subtitle = stringResource(R.string.apex_cell_anom_subtitle),
                trailing = {
                    val c = when (anomalyReport.riskLevel) {
                        AnomalyRiskLevel.LOW -> SignalExcellent
                        AnomalyRiskLevel.ELEVATED -> SignalFair
                        AnomalyRiskLevel.HIGH -> SignalCritical
                    }
                    Icon(Icons.Default.GppMaybe, contentDescription = null, tint = c)
                }
            ) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    val rColor = when (anomalyReport.riskLevel) {
                        AnomalyRiskLevel.LOW -> SignalExcellent
                        AnomalyRiskLevel.ELEVATED -> SignalFair
                        AnomalyRiskLevel.HIGH -> SignalCritical
                    }
                    val riskLabel = when (anomalyReport.riskLevel) {
                        AnomalyRiskLevel.LOW -> stringResource(R.string.apex_risk_low)
                        AnomalyRiskLevel.ELEVATED -> stringResource(R.string.apex_risk_elevated)
                        AnomalyRiskLevel.HIGH -> stringResource(R.string.apex_risk_high)
                    }
                    MetricPill(stringResource(R.string.apex_lbl_risk_level), riskLabel, rColor, Modifier.weight(1f))
                    MetricPill(stringResource(R.string.apex_lbl_integrity), "${anomalyReport.score}/100", rColor, Modifier.weight(1f))
                    MetricPill(stringResource(R.string.apex_lbl_flags), "${anomalyReport.indicators.size}", if (anomalyReport.indicators.isEmpty()) SignalExcellent else rColor, Modifier.weight(1f))
                }
                Spacer(Modifier.height(6.dp))
                if (anomalyReport.indicators.isEmpty()) {
                    Text(
                        text = stringResource(R.string.apex_cell_anom_clean),
                        style = MaterialTheme.typography.bodySmall,
                        color = SignalExcellent
                    )
                } else {
                    anomalyReport.indicators.forEach { ind ->
                        val ic = if (ind.severity == RiskSeverity.CRITICAL || ind.severity == RiskSeverity.HIGH) SignalCritical else SignalFair
                        Text(
                            text = "⚠ [${ind.severity.label}] ${ind.detail}",
                            style = MaterialTheme.typography.bodySmall,
                            color = ic
                        )
                    }
                }
                Spacer(Modifier.height(6.dp))
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
                    Text(
                        text = stringResource(R.string.apex_cell_anom_disclaimer),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(8.dp)
                    )
                }
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { viewModel.recordCellAnomalyAudit() },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(stringResource(R.string.apex_cell_anom_save))
                }
            }
        }

        // #91: 5G NR / LTE Thermal Noise Floor & Modulation Margin Diagnostic
        item {
            SectionCard(
                title = stringResource(R.string.apex_cell_budget_title),
                subtitle = stringResource(R.string.apex_cell_budget_subtitle),
                trailing = {
                    if (thermalBudget != null) GradeBadge(thermalBudget.grade)
                    else Icon(Icons.Default.Speed, contentDescription = null, tint = WifiCyan)
                }
            ) {
                if (thermalBudget == null) {
                    Text(stringResource(R.string.apex_cell_no_telemetry), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                } else {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricPill(stringResource(R.string.apex_lbl_thermal_nf), "${"%.1f".format(Locale.US, thermalBudget.thermalNoiseFloorDbm)} dBm", WifiCyan, Modifier.weight(1f))
                        MetricPill(stringResource(R.string.apex_lbl_modulation), thermalBudget.activeModulation, SignalExcellent, Modifier.weight(1.2f))
                        MetricPill(stringResource(R.string.apex_lbl_fade_margin), "${"%.1f".format(Locale.US, thermalBudget.fadeMarginToDropDb)} dB", if (thermalBudget.fadeMarginToDropDb >= 15) SignalExcellent else SignalFair, Modifier.weight(1f))
                    }
                    Spacer(Modifier.height(6.dp))
                    val bwFmt = "%.1f".format(Locale.US, thermalBudget.bandwidthMhz)
                    val summaryLine = if (thermalBudget.sinrGainNeededDb != null) {
                        stringResource(
                            R.string.apex_cell_next_mod_fmt,
                            bwFmt,
                            "%.1f".format(Locale.US, thermalBudget.sinrGainNeededDb),
                            thermalBudget.nextModulationTarget
                        )
                    } else {
                        stringResource(R.string.apex_cell_peak_mod_fmt, bwFmt)
                    }
                    Text(
                        text = summaryLine,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        // #90: Directional FWA / Cellular Antenna Downtilt & Radio Horizon Calculator
        item {
            SectionCard(
                title = stringResource(R.string.apex_downtilt_title),
                subtitle = stringResource(R.string.apex_downtilt_subtitle),
                trailing = { Icon(Icons.Default.Explore, contentDescription = null, tint = WifiCyan) }
            ) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = towerHStr, onValueChange = { towerHStr = it }, label = { Text(stringResource(R.string.cell_hata_hb_hint)) }, singleLine = true, modifier = Modifier.weight(1f))
                    OutlinedTextField(value = ueHStr, onValueChange = { ueHStr = it }, label = { Text(stringResource(R.string.cell_hata_hm_hint)) }, singleLine = true, modifier = Modifier.weight(1f))
                }
                Spacer(Modifier.height(6.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = distKmStr, onValueChange = { distKmStr = it }, label = { Text(stringResource(R.string.apex_downtilt_dist_hint)) }, singleLine = true, modifier = Modifier.weight(1f))
                    OutlinedTextField(value = vBwStr, onValueChange = { vBwStr = it }, label = { Text(stringResource(R.string.apex_downtilt_bw_hint)) }, singleLine = true, modifier = Modifier.weight(1f))
                }
                if (bearing != null && bearing!!.distanceMeters > 20.0) {
                    Spacer(Modifier.height(6.dp))
                    FilledTonalButton(
                        onClick = { distKmStr = "%.2f".format(Locale.US, bearing!!.distanceMeters / 1000.0) },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("${stringResource(R.string.apex_downtilt_autofill)} (${"%.2f".format(Locale.US, bearing!!.distanceMeters / 1000.0)} km)")
                    }
                }
                downtiltRes?.let { d ->
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricPill(stringResource(R.string.apex_lbl_opt_tilt), "${"%.2f".format(Locale.US, d.optimalDowntiltDeg)}°", WifiCyan, Modifier.weight(1f))
                        MetricPill(stringResource(R.string.apex_lbl_radio_horizon), "${"%.1f".format(Locale.US, d.radioHorizonKm)} km", if (d.isWithinRadioHorizon) SignalExcellent else SignalCritical, Modifier.weight(1f))
                        MetricPill(stringResource(R.string.apex_lbl_earth_bulge), "${"%.2f".format(Locale.US, d.earthBulgeMeters)} m", SignalFair, Modifier.weight(1f))
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = stringResource(
                            R.string.apex_downtilt_footprint_fmt,
                            d.innerFootprintMeters.toInt(),
                            d.outerFootprintMeters.toInt(),
                            if (d.isWithinRadioHorizon) stringResource(R.string.apex_val_los_clear) else stringResource(R.string.apex_val_los_beyond)
                        ),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}
