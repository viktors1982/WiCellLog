package com.wicelllog.analyzer.ui.wifi

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Undo
import androidx.compose.material.icons.automirrored.filled.VolumeOff
import androidx.compose.material.icons.automirrored.filled.VolumeUp
import androidx.compose.material.icons.filled.AddLocationAlt
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.model.WifiQrSecurity
import com.wicelllog.analyzer.domain.QrCodeEncoder
import com.wicelllog.analyzer.domain.RfFrequencyDecoder
import com.wicelllog.analyzer.ui.MainViewModel
import com.wicelllog.analyzer.ui.components.FloorPlanHeatmapCanvas
import com.wicelllog.analyzer.ui.components.QrCodeCanvas
import com.wicelllog.analyzer.ui.components.SectionCard
import com.wicelllog.analyzer.ui.components.WifiMultiApTimeChart
import com.wicelllog.analyzer.ui.components.signalColorForDbm
import com.wicelllog.analyzer.ui.theme.SignalCritical
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.WifiCyan
import kotlin.math.roundToInt

/**
 * Feature #28: Multi-AP RSSI Time-Series History & Stability Analyzer.
 */
@Composable
fun WifiTimeGraphTab(viewModel: MainViewModel) {
    val series by viewModel.wifiApTimeSeries.collectAsStateWithLifecycle()

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            SectionCard(
                title = stringResource(R.string.wifi_time_graph_title),
                subtitle = stringResource(R.string.wifi_time_graph_subtitle)
            ) {
                if (series.isEmpty()) {
                    Text(
                        text = stringResource(R.string.wifi_time_graph_empty),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    WifiMultiApTimeChart(series = series)
                }
            }
        }

        items(series, key = { it.bssid }) { item ->
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = item.ssid.ifBlank { stringResource(R.string.wifi_hidden_short) },
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "${item.bssid} • ${stringResource(R.string.wifi_band_channel_fmt, item.band.label, item.channel)}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(
                            text = stringResource(R.string.wifi_time_stats_fmt, item.minDbm, item.avgDbm, item.maxDbm),
                            style = MaterialTheme.typography.labelSmall,
                            color = WifiCyan
                        )
                    }
                    Text(
                        text = "${item.latestDbm} dBm",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = signalColorForDbm(item.latestDbm)
                    )
                }
            }
        }
    }
}

/**
 * Features #25 & #26: Interactive Floor Plan Wi-Fi Heatmap (IDW + Photo Picker + PNG Export),
 * Geiger Acoustic Signal Finder, and Room-by-Room Walk-Test logger.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun WifiHeatmapAndWalkTab(viewModel: MainViewModel) {
    val context = LocalContext.current
    val wifi by viewModel.wifiConnection.collectAsStateWithLifecycle()
    val heatmapPoints by viewModel.heatmapPoints.collectAsStateWithLifecycle()
    val floorPlanBitmap by viewModel.floorPlanBitmap.collectAsStateWithLifecycle()
    val walkPoints by viewModel.walkPoints.collectAsStateWithLifecycle()
    val isGeigerActive by viewModel.isGeigerActive.collectAsStateWithLifecycle()
    val geigerCellMode by viewModel.geigerCellMode.collectAsStateWithLifecycle()

    var heatmapOpacity by remember { mutableFloatStateOf(0.62f) }
    var walkLabel by remember { mutableStateOf("") }

    DisposableEffect(Unit) {
        onDispose {
            // Read live StateFlow value rather than stale initial composition capture
            if (viewModel.isGeigerActive.value && !viewModel.geigerCellMode.value) {
                viewModel.stopGeigerAudio()
            }
        }
    }

    val imagePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            viewModel.loadFloorPlanFromUri(context, uri)
        }
    }

    val score = RfFrequencyDecoder.wifiQualityScore(wifi.rssiDbm)
    val wifiGeigerOn = isGeigerActive && !geigerCellMode

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Feature #25: Interactive Floor Plan Heatmap
        item {
            SectionCard(
                title = stringResource(R.string.wifi_heatmap_title),
                subtitle = stringResource(R.string.wifi_heatmap_subtitle)
            ) {
                FloorPlanHeatmapCanvas(
                    points = heatmapPoints,
                    floorPlanBitmap = floorPlanBitmap,
                    opacity = heatmapOpacity,
                    onTapCoordinate = { nx, ny -> viewModel.addHeatmapPoint(nx, ny) }
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    text = pluralStringResource(R.plurals.wifi_heatmap_points_fmt, heatmapPoints.size, heatmapPoints.size),
                    style = MaterialTheme.typography.labelMedium,
                    color = WifiCyan
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = stringResource(R.string.wifi_heatmap_opacity, (heatmapOpacity * 100).roundToInt()),
                    style = MaterialTheme.typography.labelSmall
                )
                Slider(
                    value = heatmapOpacity,
                    onValueChange = { heatmapOpacity = it },
                    valueRange = 0.2f..0.85f
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    FilledTonalButton(onClick = { imagePicker.launch(arrayOf("image/*")) }) {
                        Icon(Icons.Default.Image, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(stringResource(R.string.wifi_heatmap_load_plan), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    if (floorPlanBitmap != null) {
                        OutlinedButton(onClick = { viewModel.clearFloorPlanBitmap() }) {
                            Text(stringResource(R.string.wifi_heatmap_clear_plan))
                        }
                    }
                    OutlinedButton(
                        onClick = { viewModel.undoHeatmapPoint() },
                        enabled = heatmapPoints.isNotEmpty()
                    ) {
                        Icon(Icons.AutoMirrored.Filled.Undo, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(stringResource(R.string.wifi_heatmap_undo))
                    }
                    OutlinedButton(
                        onClick = { viewModel.clearHeatmapPoints() },
                        enabled = heatmapPoints.isNotEmpty()
                    ) {
                        Text(stringResource(R.string.clear))
                    }
                    Button(
                        onClick = { viewModel.exportAndShareHeatmapPng(context, floorPlanBitmap) },
                        enabled = heatmapPoints.isNotEmpty()
                    ) {
                        Icon(Icons.Default.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(stringResource(R.string.wifi_heatmap_export_png))
                    }
                }
            }
        }

        // Feature #26: Geiger Acoustic Signal Finder + Live Dead-Zone Walk Meter
        item {
            SectionCard(
                title = stringResource(R.string.wifi_walk_meter_title),
                subtitle = if (wifi.isConnected) "${wifi.ssid} • ${stringResource(R.string.wifi_channel_short, wifi.channel)} (${wifi.band.label})" else stringResource(R.string.not_connected)
            ) {
                Text(
                    text = if (wifi.isConnected) "${wifi.rssiDbm} dBm ($score%)" else "— dBm",
                    style = MaterialTheme.typography.displaySmall,
                    color = signalColorForDbm(wifi.rssiDbm)
                )
                Spacer(Modifier.height(8.dp))
                LinearProgressIndicator(
                    progress = { score / 100f },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(10.dp)
                        .clip(RoundedCornerShape(5.dp)),
                    color = signalColorForDbm(wifi.rssiDbm)
                )
                Spacer(Modifier.height(10.dp))
                Button(
                    onClick = { viewModel.toggleGeigerAudio(isCellMode = false, targetWifiBssid = null) },
                    modifier = Modifier.fillMaxWidth(),
                    colors = if (wifiGeigerOn) {
                        ButtonDefaults.buttonColors(containerColor = SignalCritical)
                    } else {
                        ButtonDefaults.buttonColors()
                    }
                ) {
                    Icon(
                        if (wifiGeigerOn) Icons.AutoMirrored.Filled.VolumeUp else Icons.AutoMirrored.Filled.VolumeOff,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(if (wifiGeigerOn) stringResource(R.string.wifi_geiger_on) else stringResource(R.string.wifi_geiger_off))
                }
                Spacer(Modifier.height(4.dp))
                Text(
                    text = stringResource(R.string.wifi_geiger_desc),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = walkLabel,
                        onValueChange = { walkLabel = it },
                        label = { Text(stringResource(R.string.wifi_walk_spot_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    Button(onClick = {
                        viewModel.addWalkSpot(walkLabel)
                        walkLabel = ""
                    }) {
                        Icon(Icons.Default.AddLocationAlt, contentDescription = stringResource(R.string.wifi_walk_add_spot))
                    }
                }
            }
        }

        if (walkPoints.isNotEmpty()) {
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(stringResource(R.string.wifi_walk_recorded_title, walkPoints.size), style = MaterialTheme.typography.titleSmall)
                    IconButton(onClick = { viewModel.clearWalkSpots() }) {
                        Icon(Icons.Default.DeleteOutline, contentDescription = stringResource(R.string.clear))
                    }
                }
            }
            items(walkPoints, key = { it.id }) { pt ->
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(pt.label, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                            Text(
                                "${pt.ssid} • ${stringResource(R.string.wifi_band_channel_fmt, pt.band.label, pt.channel)} • ${pt.linkSpeedMbps} Mbps",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Text(
                            text = "${pt.rssiDbm} dBm",
                            style = MaterialTheme.typography.titleMedium,
                            color = signalColorForDbm(pt.rssiDbm)
                        )
                    }
                }
            }
        }
    }
}

/**
 * Feature #29: Instant 100% Offline Wi-Fi QR Code Generator.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun WifiQrTab(viewModel: MainViewModel) {
    val wifi by viewModel.wifiConnection.collectAsStateWithLifecycle()
    var ssid by remember { mutableStateOf(if (wifi.isConnected) wifi.ssid else "") }
    var password by remember { mutableStateOf("") }
    var passwordVisible by remember { mutableStateOf(false) }
    var security by remember { mutableStateOf(WifiQrSecurity.WPA_WPA2) }
    var isHidden by remember { mutableStateOf(false) }

    val qrMatrix = remember(ssid, password, security, isHidden) {
        if (ssid.isBlank()) null
        else QrCodeEncoder.encode(QrCodeEncoder.formatWifiQrPayload(ssid, password, security, isHidden))
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            SectionCard(
                title = stringResource(R.string.wifi_qr_title),
                subtitle = stringResource(R.string.wifi_qr_subtitle),
                trailing = { Icon(Icons.Default.QrCode2, contentDescription = null, tint = SignalExcellent) }
            ) {
                OutlinedTextField(
                    value = ssid,
                    onValueChange = { ssid = it },
                    label = { Text(stringResource(R.string.wifi_qr_ssid_hint)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                if (wifi.isConnected && wifi.ssid.isNotBlank() && ssid != wifi.ssid) {
                    Spacer(Modifier.height(6.dp))
                    OutlinedButton(onClick = { ssid = wifi.ssid }) {
                        Text(stringResource(R.string.wifi_qr_use_connected))
                    }
                }
                Spacer(Modifier.height(8.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    listOf(
                        WifiQrSecurity.WPA_WPA2 to "WPA/WPA2",
                        WifiQrSecurity.WPA3_SAE to "WPA3 (SAE)",
                        WifiQrSecurity.OPEN to stringResource(R.string.wifi_qr_sec_open),
                        WifiQrSecurity.WEP to "WEP"
                    ).forEach { (sec, label) ->
                        FilterChip(
                            selected = security == sec,
                            onClick = { security = sec },
                            label = { Text(label) }
                        )
                    }
                }
                if (security != WifiQrSecurity.OPEN) {
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it },
                        label = { Text(stringResource(R.string.wifi_qr_pass_hint)) },
                        singleLine = true,
                        visualTransformation = if (passwordVisible) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = {
                            IconButton(onClick = { passwordVisible = !passwordVisible }) {
                                Icon(
                                    imageVector = if (passwordVisible) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                    contentDescription = stringResource(R.string.wifi_qr_show_password)
                                )
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(top = 6.dp)
                ) {
                    Checkbox(checked = isHidden, onCheckedChange = { isHidden = it })
                    Text(stringResource(R.string.wifi_qr_hidden), style = MaterialTheme.typography.bodySmall)
                }
                Spacer(Modifier.height(12.dp))
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    when {
                        qrMatrix != null -> QrCodeCanvas(matrix = qrMatrix)
                        ssid.isNotBlank() -> Text(
                            text = stringResource(R.string.wifi_qr_too_long),
                            style = MaterialTheme.typography.bodySmall,
                            color = SignalCritical
                        )
                        else -> Text(
                            text = stringResource(R.string.wifi_qr_enter_ssid),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}
