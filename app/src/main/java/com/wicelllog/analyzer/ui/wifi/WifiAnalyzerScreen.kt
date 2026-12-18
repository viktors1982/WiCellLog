package com.wicelllog.analyzer.ui.wifi

import androidx.compose.foundation.background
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.VolumeUp
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.model.WifiBand
import com.wicelllog.analyzer.data.model.WifiSecurityLevel
import com.wicelllog.analyzer.domain.WifiIeDecoder
import com.wicelllog.analyzer.domain.WifiSpectrumAnalyzer
import com.wicelllog.analyzer.ui.MainViewModel
import com.wicelllog.analyzer.ui.localizedRogueReason
import com.wicelllog.analyzer.ui.localizedRogueSeverity
import com.wicelllog.analyzer.ui.localizedWifiSecurity
import com.wicelllog.analyzer.ui.components.MetricPill
import com.wicelllog.analyzer.ui.components.SectionCard
import com.wicelllog.analyzer.ui.components.WifiSpectrumGraph
import com.wicelllog.analyzer.ui.components.signalColorForDbm
import com.wicelllog.analyzer.ui.theme.SignalCritical
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.WifiCyan

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun WifiAnalyzerScreen(viewModel: MainViewModel) {
    val aps by viewModel.wifiScanAps.collectAsStateWithLifecycle()
    val remainingScans by viewModel.remainingWifiScans.collectAsStateWithLifecycle()
    val isGeigerActive by viewModel.isGeigerActive.collectAsStateWithLifecycle()
    val geigerTargetBssid by viewModel.geigerTargetBssid.collectAsStateWithLifecycle()

    var selectedTab by remember { mutableIntStateOf(0) }
    var selectedBand by remember { mutableStateOf(WifiBand.BAND_2_4_GHZ) }
    var searchQuery by remember { mutableStateOf("") }

    val subTabs = listOf(
        stringResource(R.string.wifi_tab_spectrum),
        stringResource(R.string.wifi_tab_networks),
        stringResource(R.string.wifi_tab_optimizer),
        stringResource(R.string.wifi_tab_time_graph),
        stringResource(R.string.wifi_tab_security),
        stringResource(R.string.wifi_tab_heatmap),
        stringResource(R.string.wifi_tab_qr),
        stringResource(R.string.wifi_tab_rf_lab)
    )

    Column(modifier = Modifier.fillMaxSize()) {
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

        // Top scan trigger + transparent Android OS scan throttle quota bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = stringResource(
                        R.string.wifi_ap_count_summary,
                        aps.size,
                        aps.count { it.band == WifiBand.BAND_2_4_GHZ },
                        aps.count { it.band == WifiBand.BAND_5_GHZ },
                        aps.count { it.band == WifiBand.BAND_6_GHZ }
                    ),
                    style = MaterialTheme.typography.labelMedium
                )
                Text(
                    text = stringResource(R.string.wifi_throttle_note, remainingScans),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Spacer(Modifier.width(8.dp))
            Button(onClick = { viewModel.triggerWifiScan() }) {
                Icon(Icons.Default.Radar, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp))
                Text(stringResource(R.string.wifi_scan_now))
            }
        }

        when (selectedTab) {
            0 -> {
                // SPECTRUM & CHANNEL RECOMMENDER
                val scores = remember(aps, selectedBand) {
                    WifiSpectrumAnalyzer.scoreChannels(aps, selectedBand)
                }
                val bestChannels = remember(scores) { scores.filter { it.recommended } }

                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(14.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    item {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            listOf(WifiBand.BAND_2_4_GHZ, WifiBand.BAND_5_GHZ, WifiBand.BAND_6_GHZ).forEach { band ->
                                FilterChip(
                                    selected = selectedBand == band,
                                    onClick = { selectedBand = band },
                                    label = { Text(band.label) }
                                )
                            }
                        }
                    }

                    item {
                        SectionCard(
                            title = stringResource(R.string.wifi_spectrum_title, selectedBand.label),
                            subtitle = stringResource(R.string.wifi_spectrum_subtitle)
                        ) {
                            WifiSpectrumGraph(aps = aps, band = selectedBand)
                        }
                    }

                    item {
                        SectionCard(
                            title = stringResource(R.string.wifi_best_channels),
                            subtitle = stringResource(R.string.wifi_best_channels_subtitle, selectedBand.label)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                bestChannels.forEach { ch ->
                                    MetricPill(
                                        label = stringResource(R.string.wifi_channel_short, ch.channel),
                                        value = "${ch.score}% • ${ch.overlappingApCount} AP",
                                        accent = SignalExcellent,
                                        modifier = Modifier.weight(1f)
                                    )
                                }
                            }
                        }
                    }

                    items(scores, key = { "${it.band.name}_${it.channel}" }) { ch ->
                        Card(
                            colors = CardDefaults.cardColors(
                                containerColor = if (ch.recommended) {
                                    SignalExcellent.copy(alpha = 0.08f)
                                } else {
                                    MaterialTheme.colorScheme.surfaceContainerLow
                                }
                            )
                        ) {
                            Column(Modifier.padding(10.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    val dfsTag = if (WifiIeDecoder.is5GhzDfsChannel(ch.band, ch.channel)) {
                                        " • ${stringResource(R.string.wifi_dfs_warning)}"
                                    } else {
                                        ""
                                    }
                                    Text(
                                        text = stringResource(R.string.wifi_channel_freq, ch.channel, ch.frequencyMhz) + dfsTag + if (ch.recommended) " ★" else "",
                                        style = MaterialTheme.typography.titleSmall,
                                        color = if (ch.recommended) SignalExcellent else MaterialTheme.colorScheme.onSurface
                                    )
                                    Text(
                                        text = stringResource(R.string.wifi_channel_score_aps, ch.score, ch.overlappingApCount),
                                        style = MaterialTheme.typography.labelMedium
                                    )
                                }
                                Spacer(Modifier.height(4.dp))
                                LinearProgressIndicator(
                                    progress = { ch.score / 100f },
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(6.dp)
                                        .clip(RoundedCornerShape(4.dp)),
                                    color = when {
                                        ch.score >= 75 -> SignalExcellent
                                        ch.score >= 45 -> SignalFair
                                        else -> SignalCritical
                                    }
                                )
                            }
                        }
                    }
                }
            }

            1 -> {
                // AP DIRECTORY + OUI VENDOR + MESH GROUPS
                var filterBand by remember { mutableStateOf<WifiBand?>(null) }
                val filteredAps = remember(aps, filterBand, searchQuery) {
                    aps.filter { ap ->
                        (filterBand == null || ap.band == filterBand) &&
                            (searchQuery.isBlank() ||
                                ap.ssid.contains(searchQuery, ignoreCase = true) ||
                                ap.bssid.contains(searchQuery, ignoreCase = true) ||
                                ap.vendor.contains(searchQuery, ignoreCase = true))
                    }
                }
                val audit = remember(aps) { WifiSpectrumAnalyzer.auditSecurity(aps) }

                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    item {
                        OutlinedTextField(
                            value = searchQuery,
                            onValueChange = { searchQuery = it },
                            label = { Text(stringResource(R.string.wifi_search_hint)) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        Spacer(Modifier.height(6.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            FilterChip(selected = filterBand == null, onClick = { filterBand = null }, label = { Text(stringResource(R.string.filter_all)) })
                            FilterChip(selected = filterBand == WifiBand.BAND_2_4_GHZ, onClick = { filterBand = WifiBand.BAND_2_4_GHZ }, label = { Text("2.4G") })
                            FilterChip(selected = filterBand == WifiBand.BAND_5_GHZ, onClick = { filterBand = WifiBand.BAND_5_GHZ }, label = { Text("5G") })
                            FilterChip(selected = filterBand == WifiBand.BAND_6_GHZ, onClick = { filterBand = WifiBand.BAND_6_GHZ }, label = { Text("6G") })
                        }
                    }

                    if (audit.meshGroups.isNotEmpty()) {
                        item {
                            SectionCard(title = stringResource(R.string.wifi_mesh_groups)) {
                                audit.meshGroups.take(4).forEach { grp ->
                                    Text(
                                        text = pluralStringResource(
                                            R.plurals.wifi_mesh_group_item,
                                            grp.apCount,
                                            grp.ssid,
                                            grp.apCount,
                                            grp.bands.joinToString("/") { it.label },
                                            grp.strongestRssiDbm
                                        ),
                                        style = MaterialTheme.typography.bodySmall
                                    )
                                    Spacer(Modifier.height(4.dp))
                                }
                            }
                        }
                    }

                    items(filteredAps, key = { "${it.bssid}_${it.frequencyMhz}" }) { ap ->
                        val sigColor = signalColorForDbm(ap.rssiDbm)
                        Card(
                            colors = CardDefaults.cardColors(
                                containerColor = if (ap.isConnected) {
                                    SignalExcellent.copy(alpha = 0.1f)
                                } else {
                                    MaterialTheme.colorScheme.surfaceContainer
                                }
                            )
                        ) {
                            Column(Modifier.padding(12.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        val hiddenSsidLabel = stringResource(R.string.wifi_hidden_ssid)
                                        Text(
                                            text = (ap.ssid.ifBlank { hiddenSsidLabel }) + if (ap.isConnected) " ●" else "",
                                            style = MaterialTheme.typography.titleSmall,
                                            fontWeight = FontWeight.SemiBold
                                        )
                                        Text(
                                            text = "${ap.bssid} • ${ap.vendor}",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        val isTrackingThis = isGeigerActive && geigerTargetBssid.equals(ap.bssid, ignoreCase = true)
                                        IconButton(
                                            onClick = { viewModel.toggleGeigerAudio(isCellMode = false, targetWifiBssid = ap.bssid) },
                                            modifier = Modifier.size(32.dp)
                                        ) {
                                            Icon(
                                                Icons.AutoMirrored.Filled.VolumeUp,
                                                contentDescription = stringResource(R.string.wifi_geiger_track_ap),
                                                tint = if (isTrackingThis) SignalExcellent else MaterialTheme.colorScheme.onSurfaceVariant,
                                                modifier = Modifier.size(18.dp)
                                            )
                                        }
                                        Text(
                                            text = "${ap.rssiDbm} dBm",
                                            style = MaterialTheme.typography.titleMedium,
                                            fontWeight = FontWeight.Bold,
                                            color = sigColor
                                        )
                                    }
                                }
                                Spacer(Modifier.height(6.dp))
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp)
                                ) {
                                    TagChip(stringResource(R.string.wifi_band_channel_fmt, ap.band.label, ap.channel))
                                    TagChip("${ap.channelWidthMhz} MHz")
                                    TagChip(ap.standard.label)
                                    TagChip(localizedWifiSecurity(ap.security))
                                    if (ap.hasWps) TagChip("WPS")
                                    if (ap.supports80211k) TagChip("802.11k")
                                    if (ap.supports80211v) TagChip("802.11v")
                                    if (ap.supports80211r) TagChip("802.11r")
                                    if (ap.supportsPmf) TagChip(if (ap.pmfRequired) "PMF-R" else "PMF")
                                    if (ap.isDfsChannel) TagChip("DFS")
                                    if (ap.isWifi7Mlo) TagChip(if (ap.mloLinkCount > 0) "MLO ${ap.mloLinkCount}L" else "MLO")
                                    if (ap.bssColor != null) TagChip("Color #${ap.bssColor}")
                                    if (ap.supportsTwtResponder) TagChip("TWT")
                                    if (ap.supports4096Qam) TagChip("4K-QAM")
                                    if (ap.countryCode.isNotBlank()) TagChip(ap.countryCode)
                                    if (ap.qbssChannelUtilizationPct != null) {
                                        TagChip(stringResource(R.string.wifi_qbss_chip, ap.qbssChannelUtilizationPct, ap.qbssStationCount ?: 0))
                                    }
                                    if (ap.is80211mcRttResponder) TagChip(stringResource(R.string.wifi_rtt_chip))
                                }
                            }
                        }
                    }
                }
            }

            2 -> {
                WifiOptimizerTab(viewModel = viewModel)
            }

            3 -> {
                WifiTimeGraphTab(viewModel = viewModel)
            }

            4 -> {
                // SECURITY, 802.11k/v/r/PMF/DFS & ROGUE / EVIL-TWIN AP AUDITOR
                val audit = remember(aps) { WifiSpectrumAnalyzer.auditSecurity(aps) }
                val count11k = remember(aps) { aps.count { it.supports80211k } }
                val count11v = remember(aps) { aps.count { it.supports80211v } }
                val count11r = remember(aps) { aps.count { it.supports80211r } }
                val countPmf = remember(aps) { aps.count { it.supportsPmf } }
                val countDfs = remember(aps) { aps.count { it.isDfsChannel } }
                val countMlo = remember(aps) { aps.count { it.isWifi7Mlo } }

                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(14.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    item {
                        WifiEnterpriseAndMitmSecurityCards(viewModel = viewModel)
                    }

                    item {
                        SectionCard(
                            title = stringResource(R.string.wifi_roaming_audit_title)
                        ) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                MetricPill("802.11k", "$count11k", WifiCyan, Modifier.weight(1f))
                                MetricPill("802.11v", "$count11v", WifiCyan, Modifier.weight(1f))
                                MetricPill("802.11r", "$count11r", SignalExcellent, Modifier.weight(1f))
                            }
                            Spacer(Modifier.height(8.dp))
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                MetricPill("PMF (11w)", "$countPmf", SignalExcellent, Modifier.weight(1f))
                                MetricPill("5G DFS", "$countDfs", SignalFair, Modifier.weight(1f))
                                MetricPill("Wi-Fi 7 MLO", "$countMlo", WifiCyan, Modifier.weight(1f))
                            }
                        }
                    }

                    item {
                        SectionCard(
                            title = stringResource(R.string.wifi_security_summary),
                            trailing = { Icon(Icons.Default.Security, contentDescription = null, tint = SignalExcellent) }
                        ) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                MetricPill("WPA3 / OWE", "${audit.wpa3Count}", SignalExcellent, Modifier.weight(1f))
                                MetricPill("WPA2", "${audit.wpa2Count}", WifiCyan, Modifier.weight(1f))
                                MetricPill(stringResource(R.string.wifi_sec_weak_open), "${audit.weakOrOpenCount}", SignalCritical, Modifier.weight(1f))
                            }
                            Spacer(Modifier.height(8.dp))
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                MetricPill(stringResource(R.string.wifi_sec_wps), "${audit.wpsEnabledCount}", SignalFair, Modifier.weight(1f))
                                MetricPill(stringResource(R.string.wifi_sec_hidden), "${audit.hiddenSsidCount}", MaterialTheme.colorScheme.onSurface, Modifier.weight(1f))
                                MetricPill(stringResource(R.string.wifi_sec_alerts), "${audit.rogueFindings.size}", if (audit.rogueFindings.isEmpty()) SignalExcellent else SignalCritical, Modifier.weight(1f))
                            }
                        }
                    }

                    if (audit.rogueFindings.isEmpty()) {
                        item {
                            Card(colors = CardDefaults.cardColors(containerColor = SignalExcellent.copy(alpha = 0.1f))) {
                                Text(
                                    text = stringResource(R.string.wifi_sec_clean),
                                    style = MaterialTheme.typography.bodyMedium,
                                    modifier = Modifier.padding(14.dp)
                                )
                            }
                        }
                    } else {
                        items(audit.rogueFindings) { finding ->
                            val sevColor = if (finding.severity == "HIGH") SignalCritical else SignalFair
                            Card(colors = CardDefaults.cardColors(containerColor = sevColor.copy(alpha = 0.13f))) {
                                Column(Modifier.padding(12.dp)) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Icon(Icons.Default.Warning, contentDescription = null, tint = sevColor, modifier = Modifier.size(18.dp))
                                        Spacer(Modifier.width(6.dp))
                                        Text(
                                            text = "[${localizedRogueSeverity(finding.severity)}] ${finding.ssid}",
                                            style = MaterialTheme.typography.titleSmall,
                                            fontWeight = FontWeight.Bold,
                                            color = sevColor
                                        )
                                    }
                                    Spacer(Modifier.height(4.dp))
                                    Text(text = localizedRogueReason(finding), style = MaterialTheme.typography.bodySmall)
                                    Text(
                                        text = "BSSIDs: ${finding.affectedBssids.joinToString(", ")}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }

                    val openOrWps = aps.filter {
                        it.security == WifiSecurityLevel.OPEN || it.security == WifiSecurityLevel.WPA_PSK || it.hasWps
                    }
                    if (openOrWps.isNotEmpty()) {
                        item {
                            Text(stringResource(R.string.wifi_sec_risky_aps), style = MaterialTheme.typography.titleSmall)
                        }
                        items(openOrWps, key = { "sec_${it.bssid}_${it.frequencyMhz}" }) { ap ->
                            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
                                Row(
                                    Modifier
                                        .fillMaxWidth()
                                        .padding(10.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Column(Modifier.weight(1f)) {
                                        Text(ap.ssid.ifBlank { stringResource(R.string.wifi_hidden_short) }, style = MaterialTheme.typography.titleSmall)
                                        Text("${localizedWifiSecurity(ap.security)}${if (ap.hasWps) " • ${stringResource(R.string.wifi_wps_on)}" else ""}", style = MaterialTheme.typography.bodySmall, color = SignalFair)
                                    }
                                    Text("${ap.rssiDbm} dBm", style = MaterialTheme.typography.labelMedium)
                                }
                            }
                        }
                    }
                }
            }

            5 -> {
                WifiHeatmapAndWalkTab(viewModel = viewModel)
            }

            6 -> {
                WifiQrTab(viewModel = viewModel)
            }

            7 -> {
                WifiRfLabTab(viewModel = viewModel)
            }
        }
    }
}

@Composable
private fun TagChip(text: String) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(MaterialTheme.colorScheme.surfaceVariant)
            .padding(horizontal = 6.dp, vertical = 2.dp)
    ) {
        Text(text = text, style = MaterialTheme.typography.labelSmall)
    }
}
