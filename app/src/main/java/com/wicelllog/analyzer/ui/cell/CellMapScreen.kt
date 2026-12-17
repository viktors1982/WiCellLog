package com.wicelllog.analyzer.ui.cell

import android.graphics.Color as AndroidColor
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material.icons.filled.CellTower
import androidx.compose.material.icons.filled.MyLocation
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SmallFloatingActionButton
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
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
import com.wicelllog.analyzer.ui.MainViewModel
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
import org.osmdroid.views.MapView
import org.osmdroid.views.overlay.Marker
import org.osmdroid.views.overlay.Polygon
import org.osmdroid.views.overlay.Polyline
import java.util.Locale
import kotlin.math.roundToInt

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

    val csvPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            viewModel.importOpenCellIdCsvUri(context, uri)
        }
    }

    val subTabs = listOf(
        stringResource(R.string.cell_tab_map),
        stringResource(R.string.cell_tab_radio),
        stringResource(R.string.cell_tab_db)
    )

    Column(modifier = Modifier.fillMaxSize()) {
        TabRow(selectedTabIndex = selectedTab) {
            subTabs.forEachIndexed { idx, title ->
                Tab(
                    selected = selectedTab == idx,
                    onClick = { selectedTab = idx },
                    text = { Text(title, maxLines = 1) }
                )
            }
        }

        when (selectedTab) {
            0 -> {
                // INTERACTIVE OPENSTREETMAP CELL TOWER & COVERAGE MAP
                Box(modifier = Modifier.fillMaxSize()) {
                    OsmCellTowerMap(
                        deviceLoc = deviceLoc,
                        servingCell = cell,
                        servingTower = towerLoc,
                        cachedTowers = if (nearbyTowers.isNotEmpty()) nearbyTowers else cachedTowers,
                        geoSamples = geoSamples,
                        recenterTrigger = recenterTrigger,
                        modifier = Modifier.fillMaxSize()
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
                                        "Waiting for cellular telemetry…"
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
                                        ) + " • ${towerLoc!!.source.label}",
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

                    // Bottom-right FAB controls: Locate Tower + Recenter GPS
                    Column(
                        modifier = Modifier
                            .align(Alignment.BottomEnd)
                            .padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                        horizontalAlignment = Alignment.End
                    ) {
                        SmallFloatingActionButton(onClick = { recenterTrigger++ }) {
                            Icon(Icons.Default.MyLocation, contentDescription = "Center map")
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
                            subtitle = if (c != null) "${c.operatorName} • ${c.generation.shortLabel} • ${c.bandInfo.frequencyLabel}" else "No cell lock",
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
                                    MetricPill("Cell ID (CI/NCI)", "${c.ci}", SignalExcellent, Modifier.weight(1f))
                                    MetricPill("eNB/gNB • Sec", c.enbId?.let { "$it • ${c.sectorId}" } ?: "—", WifiCyan, Modifier.weight(1f))
                                }
                                Spacer(Modifier.height(8.dp))
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    MetricPill("ARFCN", if (c.earfcnOrArfcn >= 0) "${c.earfcnOrArfcn}" else "—", MaterialTheme.colorScheme.onSurface, Modifier.weight(1f))
                                    MetricPill("BW", c.bandwidthKhz?.let { "${it / 1000} MHz" } ?: "—", MaterialTheme.colorScheme.onSurface, Modifier.weight(1f))
                                    MetricPill("TA Distance", c.estimatedTaDistanceMeters?.let { "~${it.toInt()} m" } ?: "—", SignalFair, Modifier.weight(1f))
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

                    item {
                        Text(
                            text = "${stringResource(R.string.cell_neighbor_cells)} (${neighbors.size})",
                            style = MaterialTheme.typography.titleMedium
                        )
                    }

                    if (neighbors.isEmpty()) {
                        item {
                            Text(
                                text = "No neighbor cells reported by modem right now.",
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
                // LOCAL TOWERS DATABASE & OFFLINE OPENCELLID CSV IMPORT
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    item {
                        SectionCard(
                            title = "Local Cell Tower Database ($totalTowerCount)",
                            subtitle = "Combines BeaconDB lookups, on-device RF triangulated sites, and imported OpenCelliD CSV snapshots."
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
                                        text = t.source,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = WifiCyan
                                    )
                                }
                                Text(
                                    text = "MCC/MNC ${t.mcc}/${t.mnc} • LAC/TAC ${t.lacOrTac} • Range ${t.rangeMeters} m",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    text = "${"%.5f".format(Locale.US, t.latitude)}, ${"%.5f".format(Locale.US, t.longitude)} (${t.sampleCount} samples)",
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

private class PersistentMapOverlays(map: MapView) {
    val trackLines = mutableListOf<Polyline>()
    val nearbyMarkers = mutableMapOf<String, Marker>()
    val taCircle = Polygon(map).apply {
        fillPaint.color = AndroidColor.argb(28, 56, 189, 248)
        outlinePaint.color = AndroidColor.argb(180, 56, 189, 248)
        outlinePaint.strokeWidth = 3f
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
    }
    val deviceMarker = Marker(map).apply {
        setAnchor(Marker.ANCHOR_CENTER, Marker.ANCHOR_CENTER)
    }
    var lastTrackSignature: Int = 0
}

@Composable
private fun OsmCellTowerMap(
    deviceLoc: DeviceGeoPoint?,
    servingCell: CellTowerSnapshot?,
    servingTower: CellTowerLocation?,
    cachedTowers: List<CellTowerEntity>,
    geoSamples: List<RfSampleEntity>,
    recenterTrigger: Int,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current

    val mapView = remember {
        MapView(context).apply {
            setTileSource(TileSourceFactory.MAPNIK)
            setMultiTouchControls(true)
            controller.setZoom(14.5)
            // Default to Riga, Latvia center until first GPS fix arrives
            controller.setCenter(GeoPoint(56.9496, 24.1052))
        }
    }
    val holders = remember(mapView) { PersistentMapOverlays(mapView) }
    var lastHandledRecenter by remember { mutableIntStateOf(0) }
    var hasAutoCenteredOnGps by remember { mutableStateOf(false) }

    DisposableEffect(lifecycleOwner, mapView) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> mapView.onResume()
                Lifecycle.Event.ON_PAUSE -> mapView.onPause()
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            mapView.onDetach()
        }
    }

    AndroidView(
        factory = { mapView },
        modifier = modifier,
        update = { map ->
            // 1. Update RF Drive-Test GPS Track Breadcrumbs only when sample sequence changes
            val orderedGeo = geoSamples.filter { it.latitude != null && it.longitude != null }.reversed()
            val trackSig = orderedGeo.size * 31 + (orderedGeo.lastOrNull()?.id?.hashCode() ?: 0)
            if (trackSig != holders.lastTrackSignature) {
                holders.lastTrackSignature = trackSig
                holders.trackLines.forEach { map.overlays.remove(it) }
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
                        map.overlays.add(0, line)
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
                holders.nearbyMarkers.remove(k)?.let { map.overlays.remove(it) }
            }
            for (t in visibleNearby) {
                val existing = holders.nearbyMarkers[t.towerKey]
                val geo = GeoPoint(t.latitude, t.longitude)
                if (existing == null) {
                    val m = Marker(map).apply {
                        position = geo
                        title = "${t.radio} Tower CI ${t.cellId}"
                        snippet = "MCC/MNC ${t.mcc}/${t.mnc} • LAC ${t.lacOrTac} (${t.source})"
                        setAnchor(Marker.ANCHOR_CENTER, Marker.ANCHOR_BOTTOM)
                        alpha = 0.65f
                    }
                    holders.nearbyMarkers[t.towerKey] = m
                    map.overlays.add(m)
                } else if (existing.position.latitude != t.latitude || existing.position.longitude != t.longitude) {
                    existing.position = geo
                }
            }

            val devGeo = deviceLoc?.let { GeoPoint(it.latitude, it.longitude) }
            val towerGeo = servingTower?.let { GeoPoint(it.latitude, it.longitude) }

            // 3. Timing Advance distance ring around device
            val taMeters = servingCell?.estimatedTaDistanceMeters
            if (devGeo != null && taMeters != null && taMeters in 30.0..25_000.0) {
                holders.taCircle.points = Polygon.pointsAsCircle(devGeo, taMeters)
                if (!map.overlays.contains(holders.taCircle)) map.overlays.add(holders.taCircle)
            } else {
                map.overlays.remove(holders.taCircle)
            }

            // 4. Serving Tower coverage radius, link line & persistent marker
            if (towerGeo != null) {
                val tower = servingTower!!
                holders.rangeCircle.points = Polygon.pointsAsCircle(towerGeo, tower.rangeMeters.toDouble().coerceAtMost(10_000.0))
                if (!map.overlays.contains(holders.rangeCircle)) map.overlays.add(holders.rangeCircle)

                if (devGeo != null) {
                    holders.linkLine.setPoints(listOf(devGeo, towerGeo))
                    if (!map.overlays.contains(holders.linkLine)) map.overlays.add(holders.linkLine)
                } else {
                    map.overlays.remove(holders.linkLine)
                }

                holders.servingTowerMarker.position = towerGeo
                holders.servingTowerMarker.title = "Serving Tower • ${servingCell?.generation?.shortLabel ?: tower.radio} ${servingCell?.bandInfo?.bandName ?: ""}"
                holders.servingTowerMarker.snippet = "CI ${tower.cellId} • LAC ${tower.lacOrTac} • Source: ${tower.source.label}"
                if (!map.overlays.contains(holders.servingTowerMarker)) map.overlays.add(holders.servingTowerMarker)
            } else {
                map.overlays.remove(holders.rangeCircle)
                map.overlays.remove(holders.linkLine)
                map.overlays.remove(holders.servingTowerMarker)
            }

            // 5. Device Marker (updated in-place)
            if (devGeo != null) {
                holders.deviceMarker.position = devGeo
                holders.deviceMarker.title = "Your Device"
                holders.deviceMarker.snippet = "Accuracy ±${deviceLoc.accuracyMeters.toInt()} m (${deviceLoc.provider})"
                if (!map.overlays.contains(holders.deviceMarker)) map.overlays.add(holders.deviceMarker)
            } else {
                map.overlays.remove(holders.deviceMarker)
            }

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
