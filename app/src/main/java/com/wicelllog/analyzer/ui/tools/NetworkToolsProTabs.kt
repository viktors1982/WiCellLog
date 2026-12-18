package com.wicelllog.analyzer.ui.tools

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
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.HealthAndSafety
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.MonitorHeart
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Route
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.SwapHoriz
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.model.NatVerdict
import com.wicelllog.analyzer.data.model.SpeedTestPhase
import com.wicelllog.analyzer.ui.MainViewModel
import com.wicelllog.analyzer.ui.components.BufferbloatGradeBadge
import com.wicelllog.analyzer.ui.components.GradeBadge
import com.wicelllog.analyzer.ui.components.MetricPill
import com.wicelllog.analyzer.ui.components.SectionCard
import com.wicelllog.analyzer.ui.localizedNatVerdict
import com.wicelllog.analyzer.ui.localizedRouterFinding
import com.wicelllog.analyzer.ui.localizedSpeedPhase
import com.wicelllog.analyzer.ui.theme.SignalCritical
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.WifiCyan
import java.util.Locale

/**
 * Feature #31: Continuous Host / Server Uptime Watcher & Downtime Logger (PingTools Pro Watcher).
 */
@Composable
fun HostWatcherTab(viewModel: MainViewModel) {
    val hosts by viewModel.watchedHosts.collectAsStateWithLifecycle()
    val isRunning by viewModel.isWatcherRunning.collectAsStateWithLifecycle()

    var labelInput by remember { mutableStateOf("") }
    var hostInput by remember { mutableStateOf("") }
    var portInput by remember { mutableStateOf("0") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            SectionCard(
                title = stringResource(R.string.tools_watcher_title),
                subtitle = stringResource(R.string.tools_watcher_subtitle),
                trailing = { Icon(Icons.Default.MonitorHeart, contentDescription = null, tint = SignalExcellent) }
            ) {
                OutlinedTextField(
                    value = labelInput,
                    onValueChange = { labelInput = it },
                    label = { Text(stringResource(R.string.tools_watcher_label_hint)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(6.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = hostInput,
                        onValueChange = { hostInput = it },
                        label = { Text(stringResource(R.string.tools_watcher_host_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(2f)
                    )
                    OutlinedTextField(
                        value = portInput,
                        onValueChange = { portInput = it },
                        label = { Text(stringResource(R.string.tools_watcher_port_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                }
                Spacer(Modifier.height(8.dp))
                Button(
                    onClick = {
                        if (hostInput.isNotBlank()) {
                            viewModel.addWatchedHost(labelInput, hostInput, portInput)
                            labelInput = ""
                            hostInput = ""
                            portInput = "0"
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(stringResource(R.string.tools_watcher_add))
                }
                Spacer(Modifier.height(6.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilledTonalButton(
                        onClick = { viewModel.checkWatchedHostsNow() },
                        enabled = hosts.isNotEmpty(),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(stringResource(R.string.tools_watcher_check_now), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    Button(
                        onClick = { viewModel.toggleContinuousWatcher(15) },
                        enabled = hosts.isNotEmpty() || isRunning,
                        modifier = Modifier.weight(1f),
                        colors = if (isRunning) ButtonDefaults.buttonColors(containerColor = SignalCritical) else ButtonDefaults.buttonColors()
                    ) {
                        Text(
                            if (isRunning) stringResource(R.string.tools_watcher_auto_stop)
                            else stringResource(R.string.tools_watcher_auto_start),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }

        items(hosts, key = { it.host }) { item ->
            val uptimePct = if (item.totalChecks > 0) (item.upChecks * 100) / item.totalChecks else 0
            val statusColor = when (item.lastUp) {
                true -> SignalExcellent
                false -> SignalCritical
                null -> SignalFair
            }
            val statusLabel = when (item.lastUp) {
                true -> stringResource(R.string.tools_watcher_up)
                false -> stringResource(R.string.tools_watcher_down)
                null -> stringResource(R.string.tools_watcher_pending)
            }
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(item.label, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                        Text(
                            text = item.host + if (item.port > 0) ":${item.port}" else " (Ping)",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (item.totalChecks > 0) {
                            Text(
                                text = stringResource(R.string.tools_watcher_uptime_fmt, uptimePct, item.upChecks, item.totalChecks) +
                                    (item.lastRttMs?.let { " • ${"%.1f".format(Locale.US, it)} ms" }.orEmpty()),
                                style = MaterialTheme.typography.labelSmall,
                                color = WifiCyan
                            )
                        }
                    }
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .background(statusColor.copy(alpha = 0.16f))
                            .padding(horizontal = 8.dp, vertical = 4.dp)
                    ) {
                        Text(statusLabel, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold, color = statusColor)
                    }
                    IconButton(onClick = { viewModel.deleteWatchedHost(item.host) }) {
                        Icon(Icons.Default.Delete, contentDescription = stringResource(R.string.delete), modifier = Modifier.size(18.dp))
                    }
                }
            }
        }
    }
}

/**
 * Features #32 & #38:
 * - Bufferbloat Grade (A+–F) & Multi-Stream WAN Speed Test
 * - Local LAN TCP Throughput Benchmark (Mini-iPerf Client & Server)
 */
@Composable
fun SpeedAndLanBenchTab(viewModel: MainViewModel) {
    val wifi by viewModel.wifiConnection.collectAsStateWithLifecycle()
    val bloat by viewModel.bufferbloatResult.collectAsStateWithLifecycle()
    val isSpeedRunning by viewModel.isRunningSpeedTest.collectAsStateWithLifecycle()
    val lanBench by viewModel.lanBenchmark.collectAsStateWithLifecycle()

    var iperfHost by remember { mutableStateOf(wifi.gatewayIp.ifBlank { "192.168.1.10" }) }
    var iperfPort by remember { mutableStateOf("5201") }
    var iperfStreams by remember { mutableIntStateOf(2) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Feature #32: Bufferbloat & WAN Speed Test
        item {
            SectionCard(
                title = stringResource(R.string.tools_bloat_title),
                subtitle = stringResource(R.string.tools_bloat_subtitle),
                trailing = {
                    if (bloat.phase == SpeedTestPhase.COMPLETED) {
                        BufferbloatGradeBadge(bloat.grade)
                    } else {
                        Icon(Icons.Default.Speed, contentDescription = null, tint = SignalExcellent)
                    }
                }
            ) {
                Button(
                    onClick = { if (isSpeedRunning) viewModel.stopBufferbloatSpeedTest() else viewModel.startBufferbloatSpeedTest() },
                    modifier = Modifier.fillMaxWidth(),
                    colors = if (isSpeedRunning) ButtonDefaults.buttonColors(containerColor = SignalCritical) else ButtonDefaults.buttonColors()
                ) {
                    Text(if (isSpeedRunning) stringResource(R.string.stop) else stringResource(R.string.tools_bloat_start))
                }
                if (isSpeedRunning || bloat.phase != SpeedTestPhase.IDLE) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = localizedSpeedPhase(bloat.phase),
                        style = MaterialTheme.typography.labelMedium,
                        color = WifiCyan
                    )
                    if (isSpeedRunning) {
                        Spacer(Modifier.height(4.dp))
                        LinearProgressIndicator(progress = { bloat.progress }, modifier = Modifier.fillMaxWidth())
                    }
                }
                bloat.error?.let { err ->
                    Spacer(Modifier.height(6.dp))
                    Text(err, style = MaterialTheme.typography.bodySmall, color = SignalCritical)
                }
                if (bloat.idleMedianMs != null) {
                    Spacer(Modifier.height(10.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricPill(
                            label = stringResource(R.string.metric_downlink),
                            value = "${"%.1f".format(Locale.US, bloat.downloadMbps)} Mbps",
                            accent = SignalExcellent,
                            modifier = Modifier.weight(1f)
                        )
                        MetricPill(
                            label = stringResource(R.string.metric_uplink),
                            value = "${"%.1f".format(Locale.US, bloat.uploadMbps)} Mbps",
                            accent = WifiCyan,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricPill(
                            label = stringResource(R.string.tools_bloat_idle),
                            value = "${"%.1f".format(Locale.US, bloat.idleMedianMs)} ms",
                            accent = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.weight(1f)
                        )
                        MetricPill(
                            label = stringResource(R.string.tools_bloat_dl_delta),
                            value = bloat.downloadBloatDeltaMs?.let { "+${"%.1f".format(Locale.US, it)} ms" } ?: "—",
                            accent = if ((bloat.downloadBloatDeltaMs ?: 0.0) > 60.0) SignalCritical else SignalExcellent,
                            modifier = Modifier.weight(1f)
                        )
                        MetricPill(
                            label = stringResource(R.string.tools_bloat_ul_delta),
                            value = bloat.uploadBloatDeltaMs?.let { "+${"%.1f".format(Locale.US, it)} ms" } ?: "—",
                            accent = if ((bloat.uploadBloatDeltaMs ?: 0.0) > 60.0) SignalCritical else SignalExcellent,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        }

        // Feature #38: Local LAN TCP Throughput Benchmark (Mini-iPerf)
        item {
            val benchRunning = lanBench?.isRunning == true
            SectionCard(
                title = stringResource(R.string.tools_iperf_title),
                subtitle = stringResource(R.string.tools_iperf_subtitle),
                trailing = { Icon(Icons.Default.SwapHoriz, contentDescription = null, tint = WifiCyan) }
            ) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = iperfHost,
                        onValueChange = { iperfHost = it },
                        label = { Text(stringResource(R.string.tools_iperf_host_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(2f)
                    )
                    OutlinedTextField(
                        value = iperfPort,
                        onValueChange = { iperfPort = it },
                        label = { Text(stringResource(R.string.tools_iperf_port_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                }
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(1, 2, 4).forEach { s ->
                        FilterChip(
                            selected = iperfStreams == s,
                            onClick = { iperfStreams = s },
                            label = { Text("${s}x TCP") }
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
                if (benchRunning) {
                    Button(
                        onClick = { viewModel.stopLanBenchmark() },
                        modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColors(containerColor = SignalCritical)
                    ) {
                        Text(stringResource(R.string.stop))
                    }
                } else {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { viewModel.startLanBenchClient(iperfHost, iperfPort, iperfStreams) },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(stringResource(R.string.tools_iperf_run_client), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        FilledTonalButton(
                            onClick = { viewModel.startLanBenchServer(iperfPort) },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(stringResource(R.string.tools_iperf_run_server), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
                if (wifi.ipAddress.isNotBlank()) {
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = stringResource(R.string.tools_iperf_local_ip, wifi.ipAddress, iperfPort),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                lanBench?.let { res ->
                    Spacer(Modifier.height(10.dp))
                    if (res.error != null) {
                        Text(res.error, color = SignalCritical, style = MaterialTheme.typography.bodySmall)
                    } else {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            MetricPill(
                                label = stringResource(R.string.tools_iperf_avg),
                                value = "${"%.1f".format(Locale.US, res.throughputMbps)} Mbps",
                                accent = SignalExcellent,
                                modifier = Modifier.weight(1f)
                            )
                            MetricPill(
                                label = stringResource(R.string.tools_iperf_peak),
                                value = "${"%.1f".format(Locale.US, res.peakMbps)} Mbps",
                                accent = WifiCyan,
                                modifier = Modifier.weight(1f)
                            )
                            MetricPill(
                                label = stringResource(R.string.tools_iperf_transferred),
                                value = "${"%.1f".format(Locale.US, res.totalBytes / 1_048_576.0)} MB",
                                accent = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }
            }
        }
    }
}

/**
 * Features #33 & #36: Visual Hop-by-Hop Traceroute + Path MTU Discovery (PMTUD).
 */
@Composable
fun TraceAndMtuTab(viewModel: MainViewModel) {
    val hops by viewModel.tracerouteHops.collectAsStateWithLifecycle()
    val isTracing by viewModel.isTracerouting.collectAsStateWithLifecycle()
    val mtuResult by viewModel.mtuResult.collectAsStateWithLifecycle()
    val isTestingMtu by viewModel.isTestingMtu.collectAsStateWithLifecycle()

    var traceTarget by remember { mutableStateOf("1.1.1.1") }
    var mtuTarget by remember { mutableStateOf("1.1.1.1") }

    val maxHopRtt = remember(hops) {
        (hops.mapNotNull { it.rttMs }.maxOrNull() ?: 50.0).coerceAtLeast(10.0)
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            SectionCard(
                title = stringResource(R.string.tools_trace_title),
                subtitle = stringResource(R.string.tools_trace_subtitle),
                trailing = { Icon(Icons.Default.Route, contentDescription = null, tint = WifiCyan) }
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    OutlinedTextField(
                        value = traceTarget,
                        onValueChange = { traceTarget = it },
                        label = { Text(stringResource(R.string.tools_ping_host_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    Button(
                        onClick = { if (isTracing) viewModel.stopTraceroute() else viewModel.startTraceroute(traceTarget) }
                    ) {
                        Text(if (isTracing) stringResource(R.string.stop) else stringResource(R.string.tools_trace_start))
                    }
                }
                if (isTracing) {
                    Spacer(Modifier.height(6.dp))
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
            }
        }

        items(hops, key = { it.ttl }) { hop ->
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
                Column(Modifier.padding(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            val tag = when {
                                hop.isCgnat -> " [${stringResource(R.string.tools_trace_cgnat_tag)}]"
                                hop.isPrivate -> " [${stringResource(R.string.tools_trace_lan_tag)}]"
                                else -> ""
                            }
                            Text(
                                text = "#${hop.ttl}  ${hop.ip ?: "*"}$tag",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = when {
                                    hop.isCgnat -> SignalFair
                                    hop.reachedTarget -> SignalExcellent
                                    hop.ip == null -> MaterialTheme.colorScheme.onSurfaceVariant
                                    else -> MaterialTheme.colorScheme.onSurface
                                }
                            )
                            if (!hop.hostname.isNullOrBlank()) {
                                Text(
                                    text = hop.hostname,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                        Text(
                            text = hop.rttMs?.let { "${"%.1f".format(Locale.US, it)} ms" } ?: "* ms",
                            style = MaterialTheme.typography.labelMedium,
                            color = WifiCyan
                        )
                    }
                    if (hop.rttMs != null) {
                        Spacer(Modifier.height(4.dp))
                        LinearProgressIndicator(
                            progress = { (hop.rttMs / maxHopRtt).toFloat().coerceIn(0.04f, 1f) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(4.dp)
                                .clip(RoundedCornerShape(2.dp)),
                            color = if (hop.reachedTarget) SignalExcellent else WifiCyan
                        )
                    }
                }
            }
        }

        // Feature #36: Path MTU Discovery (PMTUD)
        item {
            SectionCard(
                title = stringResource(R.string.tools_mtu_title),
                subtitle = stringResource(R.string.tools_mtu_subtitle)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    OutlinedTextField(
                        value = mtuTarget,
                        onValueChange = { mtuTarget = it },
                        label = { Text(stringResource(R.string.tools_ping_host_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    Button(
                        onClick = { viewModel.runPathMtuDiscovery(mtuTarget) },
                        enabled = !isTestingMtu
                    ) {
                        Text(if (isTestingMtu) "…" else stringResource(R.string.tools_mtu_start))
                    }
                }
                if (isTestingMtu) {
                    Spacer(Modifier.height(6.dp))
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
                mtuResult?.let { res ->
                    Spacer(Modifier.height(8.dp))
                    if (res.error != null) {
                        Text(res.error, color = SignalCritical, style = MaterialTheme.typography.bodySmall)
                    } else if (res.optimalMtu != null) {
                        Text(
                            text = pluralStringResource(R.plurals.tools_mtu_result_fmt, res.steps.size, res.optimalMtu, res.steps.size),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = SignalExcellent
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = res.steps.joinToString(" → ") { "${it.mtuBytes}:${if (it.success) "✓" else "✗"}" },
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}

/**
 * Features #34, #35 & #37:
 * - SSL/TLS Certificate & HTTP Security Header Inspector
 * - CGNAT / Double-NAT / IPv6 / Private DNS & Captive Portal Audit
 * - Router Vulnerability & UPnP Exposed Port Auditor
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SecurityAuditToolsTab(viewModel: MainViewModel) {
    val context = LocalContext.current
    val tlsResult by viewModel.tlsResult.collectAsStateWithLifecycle()
    val isInspectingTls by viewModel.isInspectingTls.collectAsStateWithLifecycle()
    val natReport by viewModel.natReport.collectAsStateWithLifecycle()
    val isAuditingNat by viewModel.isAuditingNat.collectAsStateWithLifecycle()
    val routerAudit by viewModel.routerAudit.collectAsStateWithLifecycle()
    val isAuditingRouter by viewModel.isAuditingRouter.collectAsStateWithLifecycle()

    var tlsHost by remember { mutableStateOf("cloudflare.com") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Feature #37: Router Vulnerability & UPnP Auditor
        item {
            SectionCard(
                title = stringResource(R.string.tools_router_title),
                subtitle = stringResource(R.string.tools_router_subtitle),
                trailing = {
                    routerAudit?.let { GradeBadge(it.grade) }
                        ?: Icon(Icons.Default.Security, contentDescription = null, tint = SignalExcellent)
                }
            ) {
                Button(
                    onClick = { viewModel.runRouterSecurityAudit() },
                    enabled = !isAuditingRouter,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isAuditingRouter) "…" else stringResource(R.string.tools_router_run))
                }
                routerAudit?.let { audit ->
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricPill(stringResource(R.string.tools_router_gateway_label), audit.gatewayIp.ifBlank { "—" }, WifiCyan, Modifier.weight(1f))
                        MetricPill(stringResource(R.string.tools_router_score_label), "${audit.score}/100", if (audit.score >= 75) SignalExcellent else SignalFair, Modifier.weight(1f))
                    }
                    Spacer(Modifier.height(6.dp))
                    if (audit.findings.isEmpty()) {
                        Text(
                            text = stringResource(R.string.tools_router_clean),
                            style = MaterialTheme.typography.bodySmall,
                            color = SignalExcellent
                        )
                    } else {
                        audit.findings.forEach { f ->
                            val sevColor = if (f.severity == "HIGH") SignalCritical else SignalFair
                            Text(
                                text = "• [${f.severity}] ${localizedRouterFinding(f.code)}",
                                style = MaterialTheme.typography.bodySmall,
                                color = sevColor
                            )
                        }
                    }
                }
            }
        }

        // Feature #35: CGNAT / Double-NAT / IPv6 / Private DNS & Captive Portal Audit
        item {
            SectionCard(
                title = stringResource(R.string.tools_nat_title),
                subtitle = stringResource(R.string.tools_nat_subtitle),
                trailing = { Icon(Icons.Default.HealthAndSafety, contentDescription = null, tint = WifiCyan) }
            ) {
                FilledTonalButton(
                    onClick = { viewModel.runNatAudit(context) },
                    enabled = !isAuditingNat,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isAuditingNat) "…" else stringResource(R.string.tools_nat_run))
                }
                natReport?.let { rep ->
                    Spacer(Modifier.height(8.dp))
                    val verdictColor = when (rep.verdict) {
                        NatVerdict.DIRECT_PUBLIC, NatVerdict.SINGLE_NAT_CLEAN -> SignalExcellent
                        NatVerdict.CGNAT_DETECTED, NatVerdict.DOUBLE_NAT_DETECTED, NatVerdict.CAPTIVE_PORTAL -> SignalFair
                        NatVerdict.OFFLINE -> SignalCritical
                    }
                    Text(
                        text = localizedNatVerdict(rep.verdict),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = verdictColor
                    )
                    Spacer(Modifier.height(6.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricPill(
                            label = "IPv6",
                            value = if (rep.hasIpv6Reachability) stringResource(R.string.tools_nat_yes) else stringResource(R.string.tools_nat_no),
                            accent = if (rep.hasIpv6Reachability) SignalExcellent else SignalFair,
                            modifier = Modifier.weight(1f)
                        )
                        MetricPill(
                            label = "Private DNS",
                            value = if (rep.isPrivateDnsActive) stringResource(R.string.tools_nat_on) else stringResource(R.string.tools_nat_off),
                            accent = if (rep.isPrivateDnsActive) SignalExcellent else MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.weight(1f)
                        )
                        MetricPill(
                            label = "VPN",
                            value = if (rep.isVpnActive) stringResource(R.string.tools_nat_vpn_active) else stringResource(R.string.tools_nat_vpn_off),
                            accent = WifiCyan,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "LAN: ${rep.localIpv4.ifBlank { "—" }} • WAN: ${rep.publicIpv4.ifBlank { "—" }} • DNS: ${rep.privateDnsServer.ifBlank { stringResource(R.string.tools_nat_auto) }}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        // Feature #34: SSL/TLS Certificate & HTTP Header Inspector
        item {
            SectionCard(
                title = stringResource(R.string.tools_tls_title),
                subtitle = stringResource(R.string.tools_tls_subtitle),
                trailing = {
                    tlsResult?.takeIf { it.error == null }?.let { GradeBadge(it.grade) }
                        ?: Icon(Icons.Default.Lock, contentDescription = null, tint = SignalExcellent)
                }
            ) {
                OutlinedTextField(
                    value = tlsHost,
                    onValueChange = { tlsHost = it },
                    label = { Text(stringResource(R.string.tools_tls_host_hint)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(8.dp))
                Button(
                    onClick = { viewModel.inspectTlsHost(tlsHost) },
                    enabled = !isInspectingTls,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isInspectingTls) "…" else stringResource(R.string.tools_tls_inspect))
                }
                tlsResult?.let { res ->
                    Spacer(Modifier.height(8.dp))
                    if (res.error != null) {
                        Text(res.error, color = SignalCritical, style = MaterialTheme.typography.bodySmall)
                    } else {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            MetricPill(stringResource(R.string.tools_tls_protocol_label), res.tlsProtocol, SignalExcellent, Modifier.weight(1f))
                            val daysInt = res.daysUntilExpiry.toInt().coerceAtLeast(0)
                            MetricPill(
                                label = stringResource(R.string.tools_tls_expiry_label),
                                value = if (res.isExpired) stringResource(R.string.tools_tls_expired) else pluralStringResource(R.plurals.tools_tls_expiry_fmt, daysInt, daysInt),
                                accent = if (res.isExpired || res.isExpiringSoon) SignalCritical else SignalExcellent,
                                modifier = Modifier.weight(1f)
                            )
                        }
                        Spacer(Modifier.height(6.dp))
                        Text(stringResource(R.string.tools_tls_cn_issuer, res.subjectCn, res.issuerCn), style = MaterialTheme.typography.bodySmall)
                        Text(stringResource(R.string.tools_tls_cipher, res.cipherSuite), style = MaterialTheme.typography.labelSmall, color = WifiCyan)
                        Spacer(Modifier.height(4.dp))
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            HeaderChip("HSTS", res.hasHsts)
                            HeaderChip("CSP", res.hasCsp)
                            HeaderChip("XFO", res.hasXFrameOptions)
                            res.httpStatusCode?.let { HeaderChip("HTTP $it", it in 200..399) }
                        }
                        if (res.sha256Fingerprint.isNotBlank()) {
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = "SHA-256: ${res.sha256Fingerprint.take(47)}…",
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

@Composable
private fun HeaderChip(label: String, enabled: Boolean) {
    val color = if (enabled) SignalExcellent else SignalFair
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(color.copy(alpha = 0.16f))
            .padding(horizontal = 7.dp, vertical = 3.dp)
    ) {
        Text(
            text = "$label ${if (enabled) "✓" else "✗"}",
            style = MaterialTheme.typography.labelSmall,
            color = color
        )
    }
}

/**
 * Feature #44: RDAP / WHOIS Domain & IP Inspector Card (embedded in Utilities tab).
 */
@Composable
fun RdapWhoisCard(viewModel: MainViewModel) {
    val rdap by viewModel.rdapResult.collectAsStateWithLifecycle()
    val isLoading by viewModel.isLookingUpRdap.collectAsStateWithLifecycle()
    var query by remember { mutableStateOf("cloudflare.com") }

    SectionCard(
        title = stringResource(R.string.tools_rdap_title),
        subtitle = stringResource(R.string.tools_rdap_subtitle),
        trailing = { Icon(Icons.Default.Public, contentDescription = null, tint = SignalExcellent) }
    ) {
        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            label = { Text(stringResource(R.string.tools_rdap_hint)) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(8.dp))
        FilledTonalButton(
            onClick = { viewModel.lookupRdap(query) },
            enabled = !isLoading,
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(if (isLoading) "…" else stringResource(R.string.tools_rdap_lookup))
        }
        rdap?.let { res ->
            Spacer(Modifier.height(8.dp))
            if (res.error != null) {
                Text(res.error, color = SignalCritical, style = MaterialTheme.typography.bodySmall)
            } else {
                if (res.nameOrOrg.isNotBlank()) {
                    Text("${res.queryType}: ${res.nameOrOrg}", style = MaterialTheme.typography.titleSmall, color = SignalExcellent)
                }
                val meta = listOfNotNull(
                    res.handle.takeIf { it.isNotBlank() }?.let { stringResource(R.string.tools_rdap_handle, it) },
                    res.cidrBlock.takeIf { it.isNotBlank() }?.let { "CIDR: $it" },
                    res.country.takeIf { it.isNotBlank() }?.let { stringResource(R.string.tools_rdap_country, it) }
                ).joinToString(" • ")
                if (meta.isNotBlank()) {
                    Text(meta, style = MaterialTheme.typography.bodySmall, color = WifiCyan)
                }
                if (res.createdDate.isNotBlank() || res.expiresDate.isNotBlank()) {
                    Text(
                        text = stringResource(R.string.tools_rdap_dates, res.createdDate.ifBlank { "—" }, res.expiresDate.ifBlank { "—" }),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                if (res.nameservers.isNotEmpty()) {
                    Text(
                        text = "NS: ${res.nameservers.joinToString(", ")}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}
