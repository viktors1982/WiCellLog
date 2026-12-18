package com.wicelllog.analyzer.ui.cell

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.VolumeOff
import androidx.compose.material.icons.automirrored.filled.VolumeUp
import androidx.compose.material.icons.filled.Calculate
import androidx.compose.material.icons.filled.Explore
import androidx.compose.material.icons.filled.RestartAlt
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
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
import com.wicelllog.analyzer.domain.RfEngineeringCalculator
import com.wicelllog.analyzer.domain.RfFrequencyDecoder
import com.wicelllog.analyzer.domain.RfGeigerMath
import com.wicelllog.analyzer.ui.MainViewModel
import com.wicelllog.analyzer.ui.components.AntennaAlignmentCompass
import com.wicelllog.analyzer.ui.components.MetricPill
import com.wicelllog.analyzer.ui.components.SectionCard
import com.wicelllog.analyzer.ui.components.signalColorForDbm
import com.wicelllog.analyzer.ui.theme.SignalCritical
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.SpectrumGold
import com.wicelllog.analyzer.ui.theme.WifiCyan
import java.util.Locale
import kotlin.math.abs
import kotlin.math.roundToInt

/**
 * Features #39, #26 & #42:
 * - 5G / LTE Directional Antenna Alignment Studio (live compass + Peak-Hold RSRP/SINR + Geiger audio)
 * - Offline RF Engineering Calculator (3GPP eNB/gNB <-> Cell ID, ARFCN <-> MHz, FSPL & 1st Fresnel Zone)
 */
@Composable
fun CellAlignAndRfTab(viewModel: MainViewModel) {
    val cell by viewModel.servingCell.collectAsStateWithLifecycle()
    val bearing by viewModel.servingTowerBearing.collectAsStateWithLifecycle()
    val compassHeading by viewModel.compassHeading.collectAsStateWithLifecycle()
    val isGeigerActive by viewModel.isGeigerActive.collectAsStateWithLifecycle()
    val geigerCellMode by viewModel.geigerCellMode.collectAsStateWithLifecycle()

    var peakRsrp by remember { mutableStateOf<Int?>(null) }
    var peakSinr by remember { mutableStateOf<Int?>(null) }
    var peakHeading by remember { mutableStateOf<Double?>(null) }

    // RF Calculator inputs
    var arfcnInput by remember { mutableStateOf("640000") }
    var cellIdInput by remember { mutableStateOf("3160323") }
    var calcModeNr by remember { mutableStateOf(false) }
    var distKmInput by remember { mutableStateOf("2.5") }
    var freqMhzInput by remember { mutableStateOf("3500") }

    DisposableEffect(Unit) {
        viewModel.startCompass()
        onDispose {
            viewModel.stopCompass()
            if (geigerCellMode) {
                viewModel.stopGeigerAudio()
            }
        }
    }

    // Track Peak-Hold RSRP / SINR and the exact compass heading where Peak RSRP was measured
    val liveRsrp = cell?.primarySignalDbm?.takeIf { it > -140 }
    val liveSinr = cell?.sinrDb
    LaunchedEffect(liveRsrp, liveSinr, compassHeading) {
        if (liveRsrp != null && (peakRsrp == null || liveRsrp > peakRsrp!!)) {
            peakRsrp = liveRsrp
            if (compassHeading != null) peakHeading = compassHeading
        }
        if (liveSinr != null && (peakSinr == null || liveSinr > peakSinr!!)) {
            peakSinr = liveSinr
        }
    }

    val cellGeigerOn = isGeigerActive && geigerCellMode
    val targetBearing = bearing?.bearingDegrees
    val turnDelta = if (compassHeading != null && targetBearing != null) {
        RfGeigerMath.headingDeltaDegrees(compassHeading!!, targetBearing)
    } else {
        null
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Feature #39: 5G / LTE Directional Antenna Alignment Studio
        item {
            SectionCard(
                title = stringResource(R.string.cell_align_title),
                subtitle = stringResource(R.string.cell_align_subtitle),
                trailing = { Icon(Icons.Default.Explore, contentDescription = null, tint = SignalExcellent) }
            ) {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    AntennaAlignmentCompass(
                        liveHeadingDeg = compassHeading,
                        targetBearingDeg = targetBearing,
                        peakHeadingDeg = peakHeading
                    )
                    Spacer(Modifier.height(6.dp))
                    if (turnDelta != null) {
                        val absDeg = abs(turnDelta).roundToInt()
                        val cueText = when {
                            absDeg <= 5 -> stringResource(R.string.cell_align_locked)
                            turnDelta > 0 -> stringResource(R.string.cell_align_turn_right, absDeg)
                            else -> stringResource(R.string.cell_align_turn_left, absDeg)
                        }
                        Text(
                            text = cueText,
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = if (absDeg <= 5) SignalExcellent else SignalFair
                        )
                    }
                }
                Spacer(Modifier.height(10.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    MetricPill(
                        label = "RSRP",
                        value = liveRsrp?.let { "$it dBm" } ?: "—",
                        accent = signalColorForDbm(liveRsrp, isCell = true),
                        modifier = Modifier.weight(1f)
                    )
                    MetricPill(
                        label = stringResource(R.string.cell_align_peak_rsrp),
                        value = peakRsrp?.let { "$it dBm" } ?: "—",
                        accent = SpectrumGold,
                        modifier = Modifier.weight(1f)
                    )
                    MetricPill(
                        label = stringResource(R.string.cell_align_peak_sinr),
                        value = peakSinr?.let { "$it dB" } ?: "—",
                        accent = SignalExcellent,
                        modifier = Modifier.weight(1f)
                    )
                }
                Spacer(Modifier.height(8.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    MetricPill(
                        label = stringResource(R.string.cell_align_live_heading),
                        value = compassHeading?.let { "${it.roundToInt()}°" } ?: "—",
                        accent = WifiCyan,
                        modifier = Modifier.weight(1f)
                    )
                    MetricPill(
                        label = stringResource(R.string.cell_align_peak_heading),
                        value = peakHeading?.let { "${it.roundToInt()}°" } ?: "—",
                        accent = SpectrumGold,
                        modifier = Modifier.weight(1f)
                    )
                }
                Spacer(Modifier.height(10.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { viewModel.toggleGeigerAudio(isCellMode = true, targetWifiBssid = null) },
                        modifier = Modifier.weight(1f),
                        colors = if (cellGeigerOn) {
                            ButtonDefaults.buttonColors(containerColor = SignalCritical)
                        } else {
                            ButtonDefaults.buttonColors()
                        }
                    ) {
                        Icon(
                            if (cellGeigerOn) Icons.AutoMirrored.Filled.VolumeUp else Icons.AutoMirrored.Filled.VolumeOff,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(if (cellGeigerOn) stringResource(R.string.wifi_geiger_on) else stringResource(R.string.wifi_geiger_off))
                    }
                    OutlinedButton(onClick = {
                        peakRsrp = liveRsrp
                        peakSinr = liveSinr
                        peakHeading = compassHeading
                    }) {
                        Icon(Icons.Default.RestartAlt, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(stringResource(R.string.cell_align_reset_peak))
                    }
                }
            }
        }

        // Feature #42: Offline RF Engineering Calculator
        item {
            val arfcnVal = arfcnInput.trim().toIntOrNull()
            val arfcnDecoded = remember(arfcnVal) {
                if (arfcnVal == null || arfcnVal < 0) null
                else if (arfcnVal >= 100_000) RfFrequencyDecoder.decodeNrArfcn(arfcnVal)
                else RfFrequencyDecoder.decodeLteEarfcn(arfcnVal)
            }

            val ciVal = cellIdInput.trim().toLongOrNull()
            val decodedCellPair = remember(ciVal, calcModeNr) {
                if (ciVal == null || ciVal <= 0L) null
                else if (calcModeNr) RfFrequencyDecoder.extractNrGnbAndSector(ciVal)
                else RfFrequencyDecoder.extractLteEnbAndSector(ciVal)
            }

            val distKm = distKmInput.trim().toDoubleOrNull() ?: 0.0
            val freqMhz = freqMhzInput.trim().toDoubleOrNull() ?: 0.0
            val pathLoss = remember(distKm, freqMhz) {
                RfEngineeringCalculator.computePathLossAndFresnel(distKm, freqMhz)
            }

            SectionCard(
                title = stringResource(R.string.cell_rf_calc_title),
                subtitle = stringResource(R.string.cell_rf_calc_subtitle),
                trailing = { Icon(Icons.Default.Calculate, contentDescription = null, tint = WifiCyan) }
            ) {
                // 1. ARFCN <-> Frequency Decoder
                OutlinedTextField(
                    value = arfcnInput,
                    onValueChange = { arfcnInput = it },
                    label = { Text(stringResource(R.string.cell_rf_calc_arfcn_hint)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                arfcnDecoded?.let { info ->
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "→ ${info.frequencyLabel}",
                        style = MaterialTheme.typography.titleSmall,
                        color = SignalExcellent
                    )
                }

                Spacer(Modifier.height(10.dp))

                // 2. LTE ECI / 5G NR NCI -> eNB/gNB + Sector
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(selected = !calcModeNr, onClick = { calcModeNr = false }, label = { Text("4G LTE ECI") })
                    FilterChip(selected = calcModeNr, onClick = { calcModeNr = true }, label = { Text("5G NR NCI") })
                }
                Spacer(Modifier.height(4.dp))
                OutlinedTextField(
                    value = cellIdInput,
                    onValueChange = { cellIdInput = it },
                    label = { Text(stringResource(R.string.cell_rf_calc_eci_hint)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                decodedCellPair?.let { (nodeId, sector) ->
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = if (calcModeNr) "→ gNB ID: $nodeId • Local Cell: $sector" else "→ eNB ID: $nodeId • Sector: $sector",
                        style = MaterialTheme.typography.titleSmall,
                        color = WifiCyan
                    )
                }

                Spacer(Modifier.height(10.dp))

                // 3. Free-Space Path Loss (FSPL) & 1st Fresnel Zone
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = distKmInput,
                        onValueChange = { distKmInput = it },
                        label = { Text(stringResource(R.string.cell_rf_calc_dist_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = freqMhzInput,
                        onValueChange = { freqMhzInput = it },
                        label = { Text(stringResource(R.string.cell_rf_calc_freq_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                }
                pathLoss?.let { pl ->
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricPill(
                            label = stringResource(R.string.cell_rf_calc_fspl),
                            value = "${"%.1f".format(Locale.US, pl.fsplDb)} dB",
                            accent = SignalFair,
                            modifier = Modifier.weight(1f)
                        )
                        MetricPill(
                            label = stringResource(R.string.cell_rf_calc_fresnel),
                            value = "${"%.1f".format(Locale.US, pl.fresnelRadiusMeters)} m",
                            accent = WifiCyan,
                            modifier = Modifier.weight(1f)
                        )
                        MetricPill(
                            label = stringResource(R.string.cell_rf_calc_rx),
                            value = "${"%.1f".format(Locale.US, pl.rxPowerDbm)} dBm",
                            accent = SignalExcellent,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        }
    }
}
