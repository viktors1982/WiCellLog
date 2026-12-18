package com.wicelllog.analyzer.ui.cell

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color as AndroidColor
import android.graphics.ColorMatrix
import android.graphics.ColorMatrixColorFilter
import android.graphics.DashPathEffect
import android.view.ViewOutlineProvider
import androidx.core.content.ContextCompat
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CellTower
import androidx.compose.material.icons.filled.MyLocation
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.SmallFloatingActionButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.zIndex
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.local.CellTowerEntity
import com.wicelllog.analyzer.data.local.RfSampleEntity
import com.wicelllog.analyzer.data.model.CellTowerLocation
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import com.wicelllog.analyzer.data.model.DeviceGeoPoint
import com.wicelllog.analyzer.domain.CellTowerTriangulator
import com.wicelllog.analyzer.domain.RfEngineeringCalculator
import com.wicelllog.analyzer.ui.MainViewModel
import com.wicelllog.analyzer.ui.localizedCellSource
import com.wicelllog.analyzer.ui.localizedCellSourceFromKey
import com.wicelllog.analyzer.ui.components.GradeBadge
import com.wicelllog.analyzer.ui.components.MetricPill
import com.wicelllog.analyzer.ui.components.SectionCard
import com.wicelllog.analyzer.ui.components.TowerCompassDial
import com.wicelllog.analyzer.ui.components.signalColorForDbm
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.WifiCyan
import org.osmdroid.tileprovider.tilesource.TileSourceFactory
import org.osmdroid.util.GeoPoint
import org.osmdroid.views.CustomZoomButtonsController
import org.osmdroid.views.MapView
import org.osmdroid.views.overlay.Marker
import org.osmdroid.views.overlay.Overlay
import org.osmdroid.views.overlay.Polygon
import org.osmdroid.views.overlay.Polyline
import java.util.Locale
import kotlin.math.roundToInt

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CellMapScreen(viewModel: MainViewModel) {
    val context = LocalContext.current
    val cell by viewModel.servingCell.collectAsStateWithLifecycle()
    val neighbors by viewModel.neighborCells.collectAsStateWithLifecycle()
    val simCount by viewModel.simSlotCount.collectAsStateWithLifecycle()
    val selectedSim by viewModel.selectedSimSlot.collectAsStateWithLifecycle()
    val towerLoc by viewModel.servingTowerLocation.collectAsStateWithLifecycle()
    val bearing by viewModel.servingTowerBearing.collectAsStateWithLifecycle()
    val deviceLoc by viewModel.deviceLocation.collectAsStateWithLifecycle()
    val geoSamples by viewModel.recentGeoSamples.collectAsStateWithLifecycle()
    val cachedTowers by viewModel.cachedTowers.collectAsStateWithLifecycle()
    val nearbyTowers by viewModel.nearbyTowers.collectAsStateWithLifecycle()
    val totalTowerCount by viewModel.towerCount.collectAsStateWithLifecycle()

    var selectedTab by remember { mutableIntStateOf(0) }
    var recenterTrigger by remember { mutableIntStateOf(0) }
    var showSectorCone by remember { mutableStateOf(true) }
    var showRsrpDots by remember { mutableStateOf(false) }
    var darkMapTiles by remember { mutableStateOf(false) }
    var selectedMimo by remember { mutableIntStateOf(2) }

    val csvPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            viewModel.importOpenCellIdCsvUri(context, uri)
        }
    }

    val subTabs = listOf(
        stringResource(R.string.cell_tab_map),
        stringResource(R.string.cell_tab_radio),
        stringResource(R.string.cell_tab_optimize),
        stringResource(R.string.cell_tab_align),
        stringResource(R.string.cell_tab_forensics),
        stringResource(R.string.cell_tab_db)
    )

    Column(modifier = Modifier.fillMaxSize()) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .zIndex(2f),
            color = MaterialTheme.colorScheme.surface,
            shadowElevation = 2.dp
        ) {
            ScrollableTabRow(
                selectedTabIndex = selectedTab,
                edgePadding = 8.dp,
                containerColor = MaterialTheme.colorScheme.surface,
                contentColor = MaterialTheme.colorScheme.primary
            ) {
                subTabs.forEachIndexed { idx, title ->
                    Tab(
                        selected = selectedTab == idx,
                        onClick = { selectedTab = idx },
                        selectedContentColor = MaterialTheme.colorScheme.primary,
                        unselectedContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        text = { Text(title, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                    )
                }
            }
        }

        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .clipToBounds()
        ) {
        when (selectedTab) {
            0 -> {
                // INTERACTIVE OPENSTREETMAP CELL TOWER & COVERAGE MAP
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .clipToBounds()
                ) {
                    OsmCellTowerMap(
                        deviceLoc = deviceLoc,
                        servingCell = cell,
                        servingTower = towerLoc,
                        cachedTowers = if (nearbyTowers.isNotEmpty()) nearbyTowers else cachedTowers,
                        geoSamples = geoSamples,
                        recenterTrigger = recenterTrigger,
                        showSectorCone = showSectorCone,
                        showRsrpDots = showRsrpDots,
                        darkMapTiles = darkMapTiles,
                        modifier = Modifier
                            .fillMaxSize()
                            .clipToBounds()
                    )

                    // Top floating Compass Bearing & Serving Tower HUD
                    Card(
                        modifier = Modifier
                            .align(Alignment.TopCenter)
                            .fillMaxWidth()
                            .padding(10.dp),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainer.copy(alpha = 0.92f)
                        )
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                val c = cell
                                Text(
                                    text = if (c != null) {
                                        "${c.generation.shortLabel} ${c.bandInfo.bandName} • ${c.primarySignalDbm} dBm • CI ${c.ci}"
                                    } else {
                                        stringResource(R.string.cell_waiting_telemetry)
                                    },
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold
                                )
                                if (bearing != null && towerLoc != null) {
                                    val distStr = if (bearing!!.distanceMeters >= 1000.0) {
                                        "${"%.2f".format(Locale.US, bearing!!.distanceMeters / 1000.0)} km"
                                    } else {
                                        "${bearing!!.distanceMeters.roundToInt()} m"
                                    }
                                    Text(
                                        text = stringResource(
                                            R.string.cell_tower_bearing,
                                            bearing!!.bearingDegrees.roundToInt(),
                                            bearing!!.cardinalDirection,
                                            distStr
                                        ) + " • ${localizedCellSource(towerLoc!!.source)}",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = SignalExcellent
                                    )
                                } else {
                                    Text(
                                        text = stringResource(R.string.cell_tower_unresolved),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = SignalFair
                                    )
                                }
                                Text(
                                    text = stringResource(R.string.cell_map_legend),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            if (bearing != null) {
                                Spacer(Modifier.width(8.dp))
                                TowerCompassDial(bearingDegrees = bearing!!.bearingDegrees)
                            }
                        }
                    }

                    // Bottom-left Pro Map Layer Chips: Sector Cone / RSRP Dots / Dark Map (#41)
                    val mapChipColors = FilterChipDefaults.filterChipColors(
                        containerColor = MaterialTheme.colorScheme.surfaceContainer.copy(alpha = 0.90f),
                        labelColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        selectedContainerColor = SignalExcellent.copy(alpha = 0.24f),
                        selectedLabelColor = SignalExcellent
                    )
                    FlowRow(
                        modifier = Modifier
                            .align(Alignment.BottomStart)
                            .padding(start = 10.dp, bottom = 14.dp, end = 84.dp),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        FilterChip(
                            selected = showSectorCone,
                            onClick = { showSectorCone = !showSectorCone },
                            colors = mapChipColors,
                            border = FilterChipDefaults.filterChipBorder(
                                enabled = true,
                                selected = showSectorCone,
                                borderColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.55f),
                                selectedBorderColor = SignalExcellent
                            ),
                            label = { Text(stringResource(R.string.cell_map_sector_cone), maxLines = 1, overflow = TextOverflow.Ellipsis) }
                        )
                        FilterChip(
                            selected = showRsrpDots,
                            onClick = { showRsrpDots = !showRsrpDots },
                            colors = mapChipColors,
                            border = FilterChipDefaults.filterChipBorder(
                                enabled = true,
                                selected = showRsrpDots,
                                borderColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.55f),
                                selectedBorderColor = SignalExcellent
                            ),
                            label = { Text(stringResource(R.string.cell_map_rsrp_dots), maxLines = 1, overflow = TextOverflow.Ellipsis) }
                        )
                        FilterChip(
                            selected = darkMapTiles,
                            onClick = { darkMapTiles = !darkMapTiles },
                            colors = mapChipColors,
                            border = FilterChipDefaults.filterChipBorder(
                                enabled = true,
                                selected = darkMapTiles,
                                borderColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.55f),
                                selectedBorderColor = SignalExcellent
                            ),
                            label = { Text(stringResource(R.string.cell_map_oled_dark), maxLines = 1, overflow = TextOverflow.Ellipsis) }
                        )
                    }

                    // Bottom-right FAB controls: Locate Tower + Recenter GPS
                    Column(
                        modifier = Modifier
                            .align(Alignment.BottomEnd)
                            .padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                        horizontalAlignment = Alignment.End
                    ) {
                        SmallFloatingActionButton(onClick = { recenterTrigger++ }) {
                            Icon(Icons.Default.MyLocation, contentDescription = stringResource(R.string.cell_center_map))
                        }
                        FloatingActionButton(onClick = { viewModel.locateServingTowerNow() }) {
                            Icon(Icons.Default.Search, contentDescription = stringResource(R.string.cell_lookup_tower))
                        }
                    }
                }
            }

            1 -> {
                // DEEP CELLULAR RADIO TELEMETRY & NEIGHBOR CELLS
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(14.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    if (simCount > 1) {
                        item {
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(stringResource(R.string.cell_sim_selector), style = MaterialTheme.typography.labelMedium)
                                (0 until simCount).forEach { slot ->
                                    FilterChip(
                                        selected = selectedSim == slot,
                                        onClick = { viewModel.selectSimSlot(slot) },
                                        label = { Text("SIM ${slot + 1}") }
                                    )
                                }
                            }
                        }
                    }

                    item {
                        val c = cell
                        SectionCard(
                            title = stringResource(R.string.cell_serving_cell),
                            subtitle = if (c != null) "${c.operatorName} • ${c.generation.shortLabel} • ${c.bandInfo.frequencyLabel}" else stringResource(R.string.cell_no_lock),
                            trailing = { if (c != null) GradeBadge(c.grade) }
                        ) {
                            if (c != null) {
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    MetricPill("RSRP / RSSI", "${c.primarySignalDbm} dBm", signalColorForDbm(c.primarySignalDbm, true), Modifier.weight(1f))
                                    MetricPill("RSRQ", c.rsrqDb?.let { "$it dB" } ?: "—", WifiCyan, Modifier.weight(1f))
                                    MetricPill("SINR", c.sinrDb?.let { "$it dB" } ?: "—", SignalExcellent, Modifier.weight(1f))
                                }
                                Spacer(Modifier.height(8.dp))
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    MetricPill("MCC / MNC", "${c.mcc} / ${c.mnc}", MaterialTheme.colorScheme.onSurface, Modifier.weight(1f))
                                    MetricPill("TAC / LAC", "${c.tacOrLac}", MaterialTheme.colorScheme.onSurface, Modifier.weight(1f))
                                    MetricPill("PCI / PSC", if (c.pciOrPsc >= 0) "${c.pciOrPsc}" else "—", MaterialTheme.colorScheme.onSurface, Modifier.weight(1f))
                                }
                                Spacer(Modifier.height(8.dp))
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    MetricPill(stringResource(R.string.metric_cell_id_full), "${c.ci}", SignalExcellent, Modifier.weight(1f))
                                    MetricPill(stringResource(R.string.metric_enb_gnb_sec), c.enbId?.let { "$it • ${c.sectorId}" } ?: "—", WifiCyan, Modifier.weight(1f))
                                }
                                Spacer(Modifier.height(8.dp))
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    MetricPill("ARFCN", if (c.earfcnOrArfcn >= 0) "${c.earfcnOrArfcn}" else "—", MaterialTheme.colorScheme.onSurface, Modifier.weight(1f))
                                    MetricPill("BW", c.bandwidthKhz?.let { "${it / 1000} MHz" } ?: "—", MaterialTheme.colorScheme.onSurface, Modifier.weight(1f))
                                    MetricPill(stringResource(R.string.cell_ta_distance), c.estimatedTaDistanceMeters?.let { "~${it.toInt()} m" } ?: "—", SignalFair, Modifier.weight(1f))
                                }
                                Spacer(Modifier.height(10.dp))
                                Button(
                                    onClick = { viewModel.locateServingTowerNow() },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Icon(Icons.Default.CellTower, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text(stringResource(R.string.cell_lookup_tower))
                                }
                            }
                        }
                    }

                    // Features #60 & #62: Tower Congestion & PRB Load Estimator + Satellite NTN Indicator
                    cell?.let { serving ->
                        item {
                            CellCongestionAndNtnCard(serving = serving, neighbors = neighbors)
                        }
                    }

                    // Feature #40: 3GPP Carrier Aggregation & Peak PHY Throughput Estimator
                    cell?.let { serving ->
                        item {
                            val caEst = remember(serving, neighbors, selectedMimo) {
                                RfEngineeringCalculator.estimateCellularThroughput(serving, neighbors, selectedMimo)
                            }
                            SectionCard(
                                title = stringResource(R.string.cell_ca_title),
                                subtitle = stringResource(R.string.cell_ca_subtitle)
                            ) {
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    FilterChip(selected = selectedMimo == 2, onClick = { selectedMimo = 2 }, label = { Text("2×2 MIMO") })
                                    FilterChip(selected = selectedMimo == 4, onClick = { selectedMimo = 4 }, label = { Text("4×4 MIMO") })
                                }
                                Spacer(Modifier.height(8.dp))
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    MetricPill(
                                        label = stringResource(R.string.cell_ca_est_peak),
                                        value = "${"%.0f".format(Locale.US, caEst.estimatedPeakMbps)} Mbps",
                                        accent = SignalExcellent,
                                        modifier = Modifier.weight(1f)
                                    )
                                    MetricPill(
                                        label = stringResource(R.string.cell_ca_modulation),
                                        value = caEst.modulation,
                                        accent = WifiCyan,
                                        modifier = Modifier.weight(1f)
                                    )
                                    MetricPill(
                                        label = "BW",
                                        value = "${caEst.bandwidthMhz} MHz",
                                        accent = MaterialTheme.colorScheme.onSurface,
                                        modifier = Modifier.weight(1f)
                                    )
                                }
                                if (caEst.secondaryBands.isNotEmpty()) {
                                    Spacer(Modifier.height(6.dp))
                                    Text(
                                        text = stringResource(R.string.cell_ca_secondary, caEst.secondaryBands.joinToString(" + ")),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = WifiCyan
                                    )
                                }
                            }
                        }
                    }

                    item {
                        Text(
                            text = "${stringResource(R.string.cell_neighbor_cells)} (${neighbors.size})",
                            style = MaterialTheme.typography.titleMedium
                        )
                    }

                    if (neighbors.isEmpty()) {
                        item {
                            Text(
                                text = stringResource(R.string.cell_no_neighbors),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    } else {
                        items(neighbors) { n ->
                            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(12.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(Modifier.weight(1f)) {
                                        Text(
                                            text = "${n.generation.shortLabel} • ${n.bandName} • PCI ${n.pciOrPsc}",
                                            style = MaterialTheme.typography.titleSmall
                                        )
                                        Text(
                                            text = "ARFCN ${n.earfcnOrArfcn} • RSRQ ${n.rsrqDb ?: "—"} dB" +
                                                (n.ci?.let { " • CI $it" } ?: ""),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    Column(horizontalAlignment = Alignment.End) {
                                        Text(
                                            text = "${n.rsrpOrRssiDbm} dBm",
                                            style = MaterialTheme.typography.titleSmall,
                                            color = signalColorForDbm(n.rsrpOrRssiDbm, true),
                                            fontWeight = FontWeight.Bold
                                        )
                                        n.deltaFromServingDbm?.let { d ->
                                            Text(
                                                text = "${if (d >= 0) "+" else ""}$d dB",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            2 -> {
                CellOptimizeTab(viewModel = viewModel)
            }

            3 -> {
                CellAlignAndRfTab(viewModel = viewModel)
            }

            4 -> {
                CellForensicsTab(viewModel = viewModel)
            }

            5 -> {
                // LOCAL TOWERS DATABASE & OFFLINE OPENCELLID CSV IMPORT
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    item {
                        SectionCard(
                            title = stringResource(R.string.cell_local_db_title, totalTowerCount),
                            subtitle = stringResource(R.string.cell_local_db_subtitle)
                        ) {
                            Button(
                                onClick = { csvPicker.launch(arrayOf("text/*", "application/csv", "*/*")) },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(Icons.Default.UploadFile, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text(stringResource(R.string.cell_import_csv))
                            }
                        }
                    }

                    items(cachedTowers, key = { it.towerKey }) { t ->
                        Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
                            Column(Modifier.padding(12.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(
                                        text = "${t.radio} • CI ${t.cellId}",
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                    Text(
                                        text = localizedCellSourceFromKey(t.source),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = WifiCyan
                                    )
                                }
                                Text(
                                    text = stringResource(R.string.cell_tower_meta_fmt, t.mcc, t.mnc, t.lacOrTac, t.rangeMeters),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    text = pluralStringResource(
                                        R.plurals.cell_tower_coords_samples,
                                        t.sampleCount,
                                        "%.5f".format(Locale.US, t.latitude),
                                        "%.5f".format(Locale.US, t.longitude),
                                        t.sampleCount
                                    ),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = SignalExcellent
                                )
                            }
                        }
                    }
                }
            }
        }
        }
    }
}

/**
 * MapView subclass that strictly clips canvas drawing to its own bounds so osmdroid's
 * 256×256 edge tiles at negative y coordinates never paint over sibling Compose TabRows.
 */
private class ClippedMapView(context: Context) : MapView(context) {
    override fun dispatchDraw(canvas: Canvas) {
        val saveCount = canvas.save()
        canvas.clipRect(scrollX, scrollY, scrollX + width, scrollY + height)
        try {
            super.dispatchDraw(canvas)
        } finally {
            canvas.restoreToCount(saveCount)
        }
    }
}

private class PersistentMapOverlays(context: Context, map: MapView) {
    val trackLines = mutableListOf<Polyline>()
    val rsrpDotPolygons = mutableListOf<Polygon>()
    val nearbyMarkers = mutableMapOf<String, Marker>()
    val sectorCone = Polygon(map).apply {
        fillPaint.color = AndroidColor.argb(58, 46, 229, 157)
        outlinePaint.color = AndroidColor.argb(215, 46, 229, 157)
        outlinePaint.strokeWidth = 3f
    }
    val taCircle = Polygon(map).apply {
        fillPaint.color = AndroidColor.argb(28, 56, 189, 248)
        outlinePaint.color = AndroidColor.argb(195, 56, 189, 248)
        outlinePaint.strokeWidth = 3.5f
        outlinePaint.pathEffect = DashPathEffect(floatArrayOf(18f, 10f), 0f)
    }
    val rangeCircle = Polygon(map).apply {
        fillPaint.color = AndroidColor.argb(24, 46, 229, 157)
        outlinePaint.color = AndroidColor.argb(150, 46, 229, 157)
        outlinePaint.strokeWidth = 2.5f
    }
    val linkLine = Polyline(map).apply {
        outlinePaint.color = AndroidColor.rgb(46, 229, 157)
        outlinePaint.strokeWidth = 6f
    }
    val servingTowerMarker = Marker(map).apply {
        setAnchor(Marker.ANCHOR_CENTER, Marker.ANCHOR_BOTTOM)
        ContextCompat.getDrawable(context, R.drawable.ic_map_serving_tower)?.mutate()?.let { icon = it }
    }
    val deviceMarker = Marker(map).apply {
        setAnchor(Marker.ANCHOR_CENTER, Marker.ANCHOR_CENTER)
        ContextCompat.getDrawable(context, R.drawable.ic_map_device_dot)?.mutate()?.let { icon = it }
    }
    var lastTrackSignature: Int = 0
    var lastDotSignature: Int = 0
}

private val darkMapColorFilter: ColorMatrixColorFilter by lazy {
    // Hue-preserving dark inversion for glare-free OLED night drive-testing
    val inv = ColorMatrix(
        floatArrayOf(
            -0.85f, 0f, 0f, 0f, 225f,
            0f, -0.85f, 0f, 0f, 225f,
            0f, 0f, -0.85f, 0f, 235f,
            0f, 0f, 0f, 1f, 0f
        )
    )
    ColorMatrixColorFilter(inv)
}

@Composable
private fun OsmCellTowerMap(
    deviceLoc: DeviceGeoPoint?,
    servingCell: CellTowerSnapshot?,
    servingTower: CellTowerLocation?,
    cachedTowers: List<CellTowerEntity>,
    geoSamples: List<RfSampleEntity>,
    recenterTrigger: Int,
    modifier: Modifier = Modifier,
    showSectorCone: Boolean = true,
    showRsrpDots: Boolean = false,
    darkMapTiles: Boolean = false
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current

    val mapView = remember {
        ClippedMapView(context).apply {
            // Strictly clip Android View & disable osmdroid built-in +/- white zoom buttons
            clipChildren = true
            clipToPadding = true
            outlineProvider = ViewOutlineProvider.BOUNDS
            clipToOutline = true
            zoomController.setVisibility(CustomZoomButtonsController.Visibility.NEVER)
            // Lifecycle and detach are explicitly managed in DisposableEffect (pause before single detach)
            setDestroyMode(false)
            setTileSource(TileSourceFactory.MAPNIK)
            setMultiTouchControls(true)
            controller.setZoom(14.5)
            // Default to Riga, Latvia center until first GPS fix arrives
            controller.setCenter(GeoPoint(56.9496, 24.1052))
        }
    }
    val holders = remember(mapView) { PersistentMapOverlays(context, mapView) }
    var lastHandledRecenter by remember { mutableIntStateOf(0) }
    var hasAutoCenteredOnGps by remember { mutableStateOf(false) }

    DisposableEffect(lifecycleOwner, mapView) {
        var mapResumed = false
        fun resumeMap() {
            if (!mapResumed) {
                mapView.onResume()
                mapResumed = true
            }
        }
        fun pauseMap() {
            if (mapResumed) {
                mapView.onPause()
                mapResumed = false
            }
        }

        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> resumeMap()
                Lifecycle.Event.ON_PAUSE -> pauseMap()
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        // Ensure onResume() runs immediately when composing while Activity is already RESUMED
        if (lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) {
            resumeMap()
        }
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            pauseMap()
            mapView.onDetach()
        }
    }

    AndroidView(
        factory = { mapView },
        modifier = modifier,
        update = { map ->
            // Apply or clear OLED dark map tile color filter (#41)
            map.overlayManager.tilesOverlay.setColorFilter(if (darkMapTiles) darkMapColorFilter else null)

            // 1. Update RF Drive-Test GPS Track Breadcrumbs only when sample sequence changes
            val orderedGeo = geoSamples.filter { it.latitude != null && it.longitude != null }.reversed()
            val trackSig = orderedGeo.size * 31 +
                (orderedGeo.firstOrNull()?.id?.hashCode() ?: 0) * 17 +
                (orderedGeo.lastOrNull()?.id?.hashCode() ?: 0)
            if (trackSig != holders.lastTrackSignature) {
                holders.lastTrackSignature = trackSig
                holders.trackLines.clear()
                if (orderedGeo.size >= 2) {
                    for (i in 1 until orderedGeo.size) {
                        val p1 = orderedGeo[i - 1]
                        val p2 = orderedGeo[i]
                        val sig = p2.cellRsrpDbm ?: p2.wifiRssiDbm ?: -100
                        val line = Polyline(map).apply {
                            setPoints(listOf(GeoPoint(p1.latitude!!, p1.longitude!!), GeoPoint(p2.latitude!!, p2.longitude!!)))
                            outlinePaint.color = when {
                                sig >= -85 -> AndroidColor.rgb(46, 229, 157)
                                sig >= -105 -> AndroidColor.rgb(255, 183, 77)
                                else -> AndroidColor.rgb(239, 83, 80)
                            }
                            outlinePaint.strokeWidth = 8f
                        }
                        holders.trackLines += line
                    }
                }
            }

            // 1b. Optional RSRP Coverage Heatmap Dots across recorded GPS points (#41)
            val dotSig = if (showRsrpDots) trackSig * 7 + 1 else 0
            if (dotSig != holders.lastDotSignature) {
                holders.lastDotSignature = dotSig
                holders.rsrpDotPolygons.clear()
                if (showRsrpDots && orderedGeo.isNotEmpty()) {
                    orderedGeo.takeLast(60).forEach { sample ->
                        val sig = sample.cellRsrpDbm ?: sample.wifiRssiDbm ?: -100
                        val dot = Polygon(map).apply {
                            points = Polygon.pointsAsCircle(GeoPoint(sample.latitude!!, sample.longitude!!), 32.0)
                            val (r, g, b) = when {
                                sig >= -85 -> Triple(46, 229, 157)
                                sig >= -105 -> Triple(255, 183, 77)
                                else -> Triple(239, 83, 80)
                            }
                            fillPaint.color = AndroidColor.argb(95, r, g, b)
                            outlinePaint.color = AndroidColor.argb(175, r, g, b)
                            outlinePaint.strokeWidth = 1.5f
                        }
                        holders.rsrpDotPolygons += dot
                    }
                }
            }

            // 2. Diff cached nearby towers in-place so open Marker info windows stay open across 3s polls
            val visibleNearby = cachedTowers
                .filter { servingTower == null || it.towerKey != servingTower.towerKey }
                .take(40)
            val desiredKeys = visibleNearby.map { it.towerKey }.toSet()
            val toRemove = holders.nearbyMarkers.keys.filter { it !in desiredKeys }
            for (k in toRemove) {
                holders.nearbyMarkers.remove(k)
            }
            val orderedNearbyMarkers = ArrayList<Marker>(visibleNearby.size)
            for (t in visibleNearby) {
                val existing = holders.nearbyMarkers[t.towerKey]
                val geo = GeoPoint(t.latitude, t.longitude)
                val nearbyTitle = context.getString(R.string.map_nearby_tower_title, t.radio, t.cellId)
                val nearbySnippet = context.getString(
                    R.string.map_nearby_tower_snippet,
                    t.mcc,
                    t.mnc,
                    t.lacOrTac,
                    localizedCellSourceFromKey(context, t.source)
                )
                if (existing == null) {
                    val m = Marker(map).apply {
                        position = geo
                        title = nearbyTitle
                        snippet = nearbySnippet
                        setAnchor(Marker.ANCHOR_CENTER, Marker.ANCHOR_BOTTOM)
                        ContextCompat.getDrawable(context, R.drawable.ic_map_nearby_tower)?.mutate()?.let { icon = it }
                        alpha = 0.80f
                    }
                    holders.nearbyMarkers[t.towerKey] = m
                    orderedNearbyMarkers += m
                } else {
                    if (existing.position.latitude != t.latitude || existing.position.longitude != t.longitude) {
                        existing.position = geo
                    }
                    existing.title = nearbyTitle
                    existing.snippet = nearbySnippet
                    orderedNearbyMarkers += existing
                }
            }

            val devGeo = deviceLoc?.let { GeoPoint(it.latitude, it.longitude) }
            val towerGeo = servingTower?.let { GeoPoint(it.latitude, it.longitude) }

            // 3. Timing Advance distance ring around device
            val taMeters = servingCell?.estimatedTaDistanceMeters
            val activeTaCircle = if (devGeo != null && taMeters != null && taMeters in 30.0..25_000.0) {
                holders.taCircle.points = Polygon.pointsAsCircle(devGeo, taMeters)
                holders.taCircle
            } else {
                null
            }

            // 4. Serving Tower coverage radius, Sector Cone (#41), link line & persistent marker
            val activeRangeCircle: Polygon?
            val activeSectorCone: Polygon?
            val activeLinkLine: Polyline?
            val activeServingMarker: Marker?
            if (towerGeo != null) {
                val tower = servingTower!!
                holders.rangeCircle.points = Polygon.pointsAsCircle(towerGeo, tower.rangeMeters.toDouble().coerceAtMost(10_000.0))
                activeRangeCircle = holders.rangeCircle

                activeSectorCone = if (showSectorCone) {
                    val sectorAzimuth = if (deviceLoc != null) {
                        CellTowerTriangulator.bearingDegrees(tower.latitude, tower.longitude, deviceLoc.latitude, deviceLoc.longitude)
                    } else {
                        CellTowerTriangulator.estimateSectorAzimuthFromId(servingCell?.sectorId)
                    }
                    val coneRadius = tower.rangeMeters.toDouble().coerceIn(300.0, 4_500.0)
                    val coneCoords = CellTowerTriangulator.buildSectorConePolygon(
                        towerLat = tower.latitude,
                        towerLon = tower.longitude,
                        azimuthDeg = sectorAzimuth,
                        radiusMeters = coneRadius,
                        beamWidthDeg = 60.0
                    )
                    holders.sectorCone.points = coneCoords.map { (lat, lon) -> GeoPoint(lat, lon) }
                    holders.sectorCone
                } else {
                    null
                }

                activeLinkLine = if (devGeo != null) {
                    holders.linkLine.setPoints(listOf(devGeo, towerGeo))
                    holders.linkLine
                } else {
                    null
                }

                val radioBandLabel = listOfNotNull(
                    servingCell?.generation?.shortLabel ?: tower.radio,
                    servingCell?.bandInfo?.bandName?.takeIf { it.isNotBlank() }
                ).joinToString(" ")
                holders.servingTowerMarker.position = towerGeo
                holders.servingTowerMarker.title = context.getString(R.string.map_serving_tower_title, radioBandLabel)
                holders.servingTowerMarker.snippet = context.getString(
                    R.string.map_serving_tower_snippet,
                    tower.cellId,
                    tower.lacOrTac,
                    localizedCellSource(context, tower.source)
                )
                activeServingMarker = holders.servingTowerMarker
            } else {
                activeRangeCircle = null
                activeSectorCone = null
                activeLinkLine = null
                activeServingMarker = null
            }

            // 5. Device Marker (updated in-place)
            val activeDeviceMarker = if (devGeo != null) {
                holders.deviceMarker.position = devGeo
                holders.deviceMarker.title = context.getString(R.string.map_device_title)
                holders.deviceMarker.snippet = context.getString(
                    R.string.map_device_snippet,
                    deviceLoc.accuracyMeters.toInt(),
                    deviceLoc.provider
                )
                holders.deviceMarker
            } else {
                null
            }

            // 6. Sync deterministic Z-order (bottom to top) only when layer composition actually changes
            val desiredOverlays = buildOrderedMapOverlays(
                trackLines = holders.trackLines,
                rangeCircle = activeRangeCircle,
                taCircle = activeTaCircle,
                linkLine = activeLinkLine,
                nearbyMarkers = orderedNearbyMarkers,
                servingTowerMarker = activeServingMarker,
                deviceMarker = activeDeviceMarker,
                sectorCone = activeSectorCone,
                rsrpDots = holders.rsrpDotPolygons
            )
            syncMapOverlayOrder(map.overlays, desiredOverlays)

            // Center ONLY once on initial GPS lock or when Recenter FAB is explicitly tapped
            val manualRecenter = recenterTrigger > lastHandledRecenter
            if (manualRecenter) {
                lastHandledRecenter = recenterTrigger
                (devGeo ?: towerGeo)?.let { map.controller.animateTo(it) }
            } else if (!hasAutoCenteredOnGps && (devGeo != null || towerGeo != null)) {
                hasAutoCenteredOnGps = true
                (devGeo ?: towerGeo)?.let { map.controller.animateTo(it) }
            }
            map.invalidate()
        }
    )
}

/**
 * Produces deterministic bottom-to-top map overlay ordering so polygons and nearby pins never
 * visually or interactively occlude the serving tower or device markers.
 */
internal fun <T> buildOrderedMapOverlays(
    trackLines: List<T>,
    rangeCircle: T?,
    taCircle: T?,
    linkLine: T?,
    nearbyMarkers: List<T>,
    servingTowerMarker: T?,
    deviceMarker: T?,
    sectorCone: T? = null,
    rsrpDots: List<T> = emptyList()
): List<T> = buildList(trackLines.size + rsrpDots.size + nearbyMarkers.size + 6) {
    addAll(rsrpDots)
    addAll(trackLines)
    if (rangeCircle != null) add(rangeCircle)
    if (sectorCone != null) add(sectorCone)
    if (taCircle != null) add(taCircle)
    if (linkLine != null) add(linkLine)
    addAll(nearbyMarkers)
    if (servingTowerMarker != null) add(servingTowerMarker)
    if (deviceMarker != null) add(deviceMarker)
}

/**
 * Updates [target] in-place only when overlay identity or ordering actually changed,
 * avoiding unnecessary redraws or closing open Marker info windows during periodic 3s polls.
 */
internal fun syncMapOverlayOrder(target: MutableList<Overlay>, desired: List<Overlay>): Boolean {
    if (target.size == desired.size) {
        var identical = true
        for (i in desired.indices) {
            if (target[i] !== desired[i]) {
                identical = false
                break
            }
        }
        if (identical) return false
    }
    target.clear()
    target.addAll(desired)
    return true
}
