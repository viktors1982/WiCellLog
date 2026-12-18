package com.wicelllog.analyzer.ui.tools

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.material.icons.filled.Computer
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Lan
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Scanner
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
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
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.ui.draw.clip
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.model.LanHost
import com.wicelllog.analyzer.data.model.PortScanPreset
import com.wicelllog.analyzer.ui.MainViewModel
import com.wicelllog.analyzer.ui.localizedDeviceType
import com.wicelllog.analyzer.ui.components.GradeBadge
import com.wicelllog.analyzer.ui.components.MetricPill
import com.wicelllog.analyzer.ui.components.PingSparklineChart
import com.wicelllog.analyzer.ui.components.SectionCard
import com.wicelllog.analyzer.ui.theme.SignalCritical
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.WifiCyan
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun NetworkToolsScreen(viewModel: MainViewModel) {
    val wifi by viewModel.wifiConnection.collectAsStateWithLifecycle()
    val lanHosts by viewModel.lanHosts.collectAsStateWithLifecycle()
    val lanProgress by viewModel.lanScanProgress.collectAsStateWithLifecycle()
    val isLanScanning by viewModel.isLanScanning.collectAsStateWithLifecycle()

    val portTargetState by viewModel.portTarget.collectAsStateWithLifecycle()
    val portResults by viewModel.portResults.collectAsStateWithLifecycle()
    val portProgress by viewModel.portScanProgress.collectAsStateWithLifecycle()
    val isPortScanning by viewModel.isPortScanning.collectAsStateWithLifecycle()

    val services by viewModel.discoveredServices.collectAsStateWithLifecycle()
    val isDiscovering by viewModel.isDiscoveringServices.collectAsStateWithLifecycle()

    val pingStats by viewModel.pingStats.collectAsStateWithLifecycle()
    val isPinging by viewModel.isPinging.collectAsStateWithLifecycle()

    val dnsResults by viewModel.dnsResults.collectAsStateWithLifecycle()
    val isBenchmarkingDns by viewModel.isBenchmarkingDns.collectAsStateWithLifecycle()

    val wolTargets by viewModel.wolTargets.collectAsStateWithLifecycle()
    val cidrInfo by viewModel.cidrInfo.collectAsStateWithLifecycle()
    val publicIp by viewModel.publicIpInfo.collectAsStateWithLifecycle()

    var selectedTab by remember { mutableIntStateOf(0) }
    var targetInput by remember {
        mutableStateOf(portTargetState.ifBlank { wifi.gatewayIp.ifBlank { "192.168.1.1" } })
    }
    LaunchedEffect(portTargetState) {
        if (portTargetState.isNotBlank()) {
            targetInput = portTargetState
        }
    }
    LaunchedEffect(wifi.gatewayIp) {
        if (targetInput == "192.168.1.1" && portTargetState.isBlank() && wifi.gatewayIp.isNotBlank()) {
            targetInput = wifi.gatewayIp
        }
    }
    var selectedPreset by remember { mutableStateOf(PortScanPreset.TOP_COMMON) }
    var customPorts by remember { mutableStateOf("") }

    var pingTarget by remember { mutableStateOf("1.1.1.1") }
    var dnsDomain by remember { mutableStateOf("cloudflare.com") }

    var wolName by remember { mutableStateOf("") }
    var wolMac by remember { mutableStateOf("") }
    var wolBroadcast by remember { mutableStateOf("255.255.255.255") }
    var cidrInput by remember { mutableStateOf("192.168.1.10/24") }
    var renameHostTarget by remember { mutableStateOf<LanHost?>(null) }
    var renameInput by remember { mutableStateOf("") }

    val tabs = listOf(
        stringResource(R.string.tools_tab_lan),
        stringResource(R.string.tools_tab_watcher),
        stringResource(R.string.tools_tab_speed),
        stringResource(R.string.tools_tab_trace),
        stringResource(R.string.tools_tab_security),
        stringResource(R.string.tools_tab_iot_sec),
        stringResource(R.string.tools_tab_deep_sec),
        stringResource(R.string.tools_tab_optimize_plus),
        stringResource(R.string.tools_tab_dns_pro),
        stringResource(R.string.tools_tab_gaming_web),
        stringResource(R.string.tools_tab_ports),
        stringResource(R.string.tools_tab_services),
        stringResource(R.string.tools_tab_ping),
        stringResource(R.string.tools_tab_utils)
    )

    Column(modifier = Modifier.fillMaxSize()) {
        ScrollableTabRow(
            selectedTabIndex = selectedTab,
            edgePadding = 8.dp,
            containerColor = MaterialTheme.colorScheme.surface,
            contentColor = MaterialTheme.colorScheme.primary
        ) {
            tabs.forEachIndexed { idx, label ->
                Tab(
                    selected = selectedTab == idx,
                    onClick = { selectedTab = idx },
                    selectedContentColor = MaterialTheme.colorScheme.primary,
                    unselectedContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    text = { Text(label, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                )
            }
        }

        when (selectedTab) {
            0 -> {
                // LAN SUBNET DEVICE SCANNER
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    item {
                        SectionCard(
                            title = stringResource(R.string.tools_lan_title),
                            subtitle = if (wifi.ipAddress.isNotBlank()) {
                                stringResource(
                                    R.string.tools_lan_subtitle_connected,
                                    wifi.ipAddress,
                                    wifi.cidrPrefix,
                                    wifi.gatewayIp.ifBlank { "—" }
                                )
                            } else {
                                stringResource(R.string.tools_lan_subtitle_disconnected)
                            },
                            trailing = { Icon(Icons.Default.Lan, contentDescription = null, tint = WifiCyan) }
                        ) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    onClick = { if (isLanScanning) viewModel.stopLanScan() else viewModel.startLanScan() },
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Text(if (isLanScanning) stringResource(R.string.stop) else stringResource(R.string.tools_scan_lan))
                                }
                            }
                            if (isLanScanning) {
                                Spacer(Modifier.height(8.dp))
                                LinearProgressIndicator(
                                    progress = { lanProgress },
                                    modifier = Modifier.fillMaxWidth()
                                )
                                Text(
                                    text = stringResource(R.string.tools_lan_scanning_pct, (lanProgress * 100).toInt()),
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = stringResource(R.string.tools_lan_description),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }

                    items(lanHosts, key = { it.ipAddress }) { host ->
                        Card(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    targetInput = host.ipAddress
                                    viewModel.setPortTarget(host.ipAddress)
                                    selectedTab = 10
                                },
                            colors = CardDefaults.cardColors(
                                containerColor = if (host.isNewIntruder) {
                                    SignalCritical.copy(alpha = 0.12f)
                                } else {
                                    MaterialTheme.colorScheme.surfaceContainer
                                }
                            )
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(12.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    if (host.isGateway) Icons.Default.Router else Icons.Default.Computer,
                                    contentDescription = null,
                                    tint = when {
                                        host.isNewIntruder -> SignalCritical
                                        host.isGateway || host.isTrusted -> SignalExcellent
                                        else -> WifiCyan
                                    }
                                )
                                Spacer(Modifier.width(10.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    val displayName = buildString {
                                        if (host.customName.isNotBlank()) {
                                            append("${host.customName} • ")
                                        }
                                        append(host.ipAddress)
                                        if (host.hostname.isNotBlank()) append(" (${host.hostname})")
                                    }
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                                    ) {
                                        Text(
                                            text = displayName,
                                            style = MaterialTheme.typography.titleSmall,
                                            fontWeight = FontWeight.SemiBold,
                                            modifier = Modifier.weight(1f, fill = false)
                                        )
                                        if (host.isNewIntruder) {
                                            Box(
                                                modifier = Modifier
                                                    .clip(RoundedCornerShape(4.dp))
                                                    .background(SignalCritical.copy(alpha = 0.2f))
                                                    .padding(horizontal = 5.dp, vertical = 1.dp)
                                            ) {
                                                Text(
                                                    text = stringResource(R.string.tools_lan_intruder_badge),
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = SignalCritical,
                                                    fontWeight = FontWeight.Bold
                                                )
                                            }
                                        } else if (host.isTrusted) {
                                            Box(
                                                modifier = Modifier
                                                    .clip(RoundedCornerShape(4.dp))
                                                    .background(SignalExcellent.copy(alpha = 0.16f))
                                                    .padding(horizontal = 5.dp, vertical = 1.dp)
                                            ) {
                                                Text(
                                                    text = stringResource(R.string.tools_lan_trusted_badge),
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = SignalExcellent
                                                )
                                            }
                                        }
                                    }
                                    val localizedType = localizedDeviceType(host.deviceType)
                                    Text(
                                        text = buildString {
                                            append(localizedType)
                                            if (host.vendor.isNotBlank()) append(" • ${host.vendor}")
                                            if (host.macAddress.isNotBlank()) append(" • ${host.macAddress}")
                                        },
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    if (host.openPorts.isNotEmpty()) {
                                        Text(
                                            text = stringResource(R.string.tools_lan_open_ports, host.openPorts.joinToString(", ")),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = SignalExcellent
                                        )
                                    }
                                }
                                Column(horizontalAlignment = Alignment.End) {
                                    Text(
                                        text = "${host.rttMs} ms",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = WifiCyan
                                    )
                                    Row {
                                        IconButton(
                                            onClick = { viewModel.setLanHostTrusted(host, !host.isTrusted) },
                                            modifier = Modifier.size(30.dp)
                                        ) {
                                            Icon(
                                                Icons.Default.VerifiedUser,
                                                contentDescription = if (host.isTrusted) stringResource(R.string.tools_lan_untrust) else stringResource(R.string.tools_lan_trust),
                                                tint = if (host.isTrusted) SignalExcellent else MaterialTheme.colorScheme.onSurfaceVariant,
                                                modifier = Modifier.size(16.dp)
                                            )
                                        }
                                        IconButton(
                                            onClick = {
                                                renameHostTarget = host
                                                renameInput = host.customName
                                            },
                                            modifier = Modifier.size(30.dp)
                                        ) {
                                            Icon(
                                                Icons.Default.Edit,
                                                contentDescription = stringResource(R.string.tools_lan_rename),
                                                modifier = Modifier.size(16.dp)
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            1 -> HostWatcherTab(viewModel = viewModel)
            2 -> SpeedAndLanBenchTab(viewModel = viewModel)
            3 -> TraceAndMtuTab(viewModel = viewModel)
            4 -> SecurityAuditToolsTab(viewModel = viewModel)
            5 -> IotAndUpnpSecurityTab(viewModel = viewModel)
            6 -> DeepSecAndBleTab(viewModel = viewModel)
            7 -> OptimizePlusTab(viewModel = viewModel)
            8 -> DnsProToolsTab(viewModel = viewModel)
            9 -> GamingAndWebToolsTab(viewModel = viewModel)

            10 -> {
                // TCP PORT SCANNER & BANNER GRABBER
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    item {
                        SectionCard(
                            title = stringResource(R.string.tools_port_title),
                            trailing = { Icon(Icons.Default.Scanner, contentDescription = null, tint = SignalExcellent) }
                        ) {
                            OutlinedTextField(
                                value = targetInput,
                                onValueChange = { targetInput = it },
                                label = { Text(stringResource(R.string.tools_port_target_hint)) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Spacer(Modifier.height(8.dp))
                            FlowRow(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                PortScanPreset.entries.forEach { preset ->
                                    val presetLabel = when (preset) {
                                        PortScanPreset.TOP_COMMON -> stringResource(R.string.tools_port_preset_common)
                                        PortScanPreset.WEB_ADMIN -> stringResource(R.string.tools_port_preset_web)
                                        PortScanPreset.SMART_HOME_IOT -> stringResource(R.string.tools_port_preset_iot)
                                        PortScanPreset.WELL_KNOWN_256 -> stringResource(R.string.tools_port_preset_well_known)
                                    }
                                    FilterChip(
                                        selected = selectedPreset == preset && customPorts.isBlank(),
                                        onClick = {
                                            selectedPreset = preset
                                            customPorts = ""
                                        },
                                        label = { Text(presetLabel, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                                    )
                                }
                            }
                            Spacer(Modifier.height(6.dp))
                            OutlinedTextField(
                                value = customPorts,
                                onValueChange = { customPorts = it },
                                label = { Text(stringResource(R.string.tools_port_custom_hint)) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Spacer(Modifier.height(10.dp))
                            Button(
                                onClick = {
                                    if (isPortScanning) viewModel.stopPortScan()
                                    else viewModel.startPortScan(targetInput, selectedPreset, customPorts)
                                },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(if (isPortScanning) stringResource(R.string.stop) else stringResource(R.string.tools_port_scan_start))
                            }
                            if (isPortScanning) {
                                Spacer(Modifier.height(8.dp))
                                LinearProgressIndicator(
                                    progress = { portProgress },
                                    modifier = Modifier.fillMaxWidth()
                                )
                            }
                        }
                    }

                    items(portResults, key = { it.port }) { res ->
                        Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
                            Column(Modifier.padding(12.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(
                                        text = stringResource(R.string.tools_port_item_fmt, res.port, res.serviceName),
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.Bold,
                                        color = SignalExcellent
                                    )
                                    Text("${res.latencyMs} ms", style = MaterialTheme.typography.labelMedium)
                                }
                                if (res.banner.isNotBlank()) {
                                    Spacer(Modifier.height(4.dp))
                                    Text(
                                        text = res.banner,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }
                }
            }

            11 -> {
                // mDNS / BONJOUR & SSDP / UPnP SERVICE BROWSER
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    item {
                        SectionCard(
                            title = stringResource(R.string.tools_services_title),
                            subtitle = stringResource(R.string.tools_services_subtitle)
                        ) {
                            Button(
                                onClick = { viewModel.discoverServices() },
                                enabled = !isDiscovering,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(if (isDiscovering) stringResource(R.string.tools_services_listening) else stringResource(R.string.tools_discover_services))
                            }
                            if (isDiscovering) {
                                Spacer(Modifier.height(8.dp))
                                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                            }
                        }
                    }

                    items(services) { svc ->
                        Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
                            Column(Modifier.padding(12.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(svc.name, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                                    Text(svc.protocol, style = MaterialTheme.typography.labelSmall, color = WifiCyan)
                                }
                                Text(
                                    text = "${svc.host}:${svc.port} • ${svc.serviceType}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = SignalExcellent
                                )
                                if (svc.details.isNotBlank()) {
                                    Text(
                                        text = svc.details,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }
                }
            }

            12 -> {
                // PING & JITTER + DNS RESOLVER BENCHMARK
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(14.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    item {
                        SectionCard(
                            title = stringResource(R.string.tools_ping_title),
                            trailing = { pingStats?.let { GradeBadge(it.grade) } }
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                OutlinedTextField(
                                    value = pingTarget,
                                    onValueChange = { pingTarget = it },
                                    label = { Text(stringResource(R.string.tools_ping_host_hint)) },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f)
                                )
                                Button(
                                    onClick = { if (isPinging) viewModel.stopPing() else viewModel.startPing(pingTarget) }
                                ) {
                                    Text(if (isPinging) stringResource(R.string.stop) else stringResource(R.string.tools_ping_start))
                                }
                            }
                            Spacer(Modifier.height(6.dp))
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                listOfNotNull(
                                    wifi.gatewayIp.takeIf { it.isNotBlank() },
                                    "1.1.1.1",
                                    "8.8.8.8"
                                ).forEach { preset ->
                                    OutlinedButton(onClick = {
                                        pingTarget = preset
                                        viewModel.startPing(preset)
                                    }) {
                                        Text(preset)
                                    }
                                }
                            }
                            pingStats?.let { st ->
                                Spacer(Modifier.height(10.dp))
                                PingSparklineChart(samples = st.samples)
                                Spacer(Modifier.height(8.dp))
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    MetricPill(stringResource(R.string.metric_avg), st.avgMs?.let { "${"%.1f".format(Locale.US, it)} ms" } ?: "—", SignalExcellent, Modifier.weight(1f))
                                    MetricPill(stringResource(R.string.metric_jitter), st.jitterMs?.let { "${"%.1f".format(Locale.US, it)} ms" } ?: "—", WifiCyan, Modifier.weight(1f))
                                    MetricPill(stringResource(R.string.metric_loss), "${"%.0f".format(Locale.US, st.lossPercent)}%", if (st.lossPercent > 0) SignalCritical else SignalExcellent, Modifier.weight(1f))
                                }
                            }
                        }
                    }

                    item {
                        SectionCard(
                            title = stringResource(R.string.tools_dns_title),
                            trailing = { Icon(Icons.Default.Dns, contentDescription = null, tint = WifiCyan) }
                        ) {
                            OutlinedTextField(
                                value = dnsDomain,
                                onValueChange = { dnsDomain = it },
                                label = { Text(stringResource(R.string.tools_dns_domain_hint)) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Spacer(Modifier.height(8.dp))
                            Button(
                                onClick = { viewModel.runDnsBenchmark(dnsDomain) },
                                enabled = !isBenchmarkingDns,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    if (isBenchmarkingDns) "…" else stringResource(R.string.tools_dns_race),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            if (dnsResults.isNotEmpty()) {
                                Spacer(Modifier.height(10.dp))
                                dnsResults.forEachIndexed { idx, res ->
                                    val displayName = if (res.resolverName == "System DNS") {
                                        stringResource(R.string.tools_dns_system)
                                    } else {
                                        res.resolverName
                                    }
                                    val displayIp = if (res.resolverIp == "Auto") {
                                        stringResource(R.string.tools_dns_auto)
                                    } else {
                                        res.resolverIp
                                    }
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(vertical = 4.dp),
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Column(Modifier.weight(1f)) {
                                            Text(
                                                text = "${idx + 1}. $displayName ($displayIp)",
                                                style = MaterialTheme.typography.titleSmall
                                            )
                                            Text(
                                                text = res.resolvedIp ?: stringResource(R.string.tools_dns_failed),
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                        Text(
                                            text = res.latencyMs?.let { "$it ms" } ?: stringResource(R.string.tools_dns_err),
                                            style = MaterialTheme.typography.titleSmall,
                                            color = if (res.success) SignalExcellent else SignalCritical,
                                            fontWeight = FontWeight.Bold
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }

            13 -> {
                // WAKE-ON-LAN + CIDR SUBNET CALCULATOR + IPv6/BDP + ON-DEMAND PUBLIC IP + RDAP/WHOIS
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(14.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    item {
                        SectionCard(
                            title = stringResource(R.string.tools_wol_title),
                            trailing = { Icon(Icons.Default.PowerSettingsNew, contentDescription = null, tint = SignalFair) }
                        ) {
                            OutlinedTextField(
                                value = wolName,
                                onValueChange = { wolName = it },
                                label = { Text(stringResource(R.string.tools_wol_label_hint)) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Spacer(Modifier.height(6.dp))
                            OutlinedTextField(
                                value = wolMac,
                                onValueChange = { wolMac = it },
                                label = { Text(stringResource(R.string.tools_wol_mac_hint)) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Spacer(Modifier.height(6.dp))
                            OutlinedTextField(
                                value = wolBroadcast,
                                onValueChange = { wolBroadcast = it },
                                label = { Text(stringResource(R.string.tools_wol_broadcast_hint)) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Spacer(Modifier.height(8.dp))
                            Button(
                                onClick = { viewModel.sendWol(wolName, wolMac, wolBroadcast) },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(stringResource(R.string.tools_wol_send))
                            }
                            if (wolTargets.isNotEmpty()) {
                                Spacer(Modifier.height(10.dp))
                                Text(stringResource(R.string.tools_wol_saved), style = MaterialTheme.typography.labelMedium)
                                wolTargets.forEach { t ->
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(vertical = 4.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Column(Modifier.weight(1f)) {
                                            Text(t.name, style = MaterialTheme.typography.titleSmall)
                                            Text(t.macAddress, style = MaterialTheme.typography.labelSmall)
                                        }
                                        FilledTonalButton(onClick = { viewModel.sendWol(t.name, t.macAddress, t.broadcastIp, t.port) }) {
                                            Text(stringResource(R.string.tools_wol_wake))
                                        }
                                        IconButton(onClick = { viewModel.deleteWolTarget(t.macAddress) }) {
                                            Icon(Icons.Default.Delete, contentDescription = stringResource(R.string.delete), modifier = Modifier.size(18.dp))
                                        }
                                    }
                                }
                            }
                        }
                    }

                    item {
                        SectionCard(title = stringResource(R.string.tools_cidr_title)) {
                            OutlinedTextField(
                                value = cidrInput,
                                onValueChange = { cidrInput = it },
                                label = { Text(stringResource(R.string.tools_cidr_hint)) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Spacer(Modifier.height(8.dp))
                            Button(
                                onClick = { viewModel.calculateCidr(cidrInput) },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(stringResource(R.string.tools_cidr_calc), maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                            cidrInfo?.let { c ->
                                Spacer(Modifier.height(8.dp))
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    MetricPill(stringResource(R.string.tools_cidr_network), c.networkAddress, WifiCyan, Modifier.weight(1f))
                                    MetricPill(stringResource(R.string.tools_cidr_broadcast), c.broadcastAddress, SignalFair, Modifier.weight(1f))
                                }
                                Spacer(Modifier.height(6.dp))
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    MetricPill(stringResource(R.string.tools_cidr_mask), c.subnetMask, MaterialTheme.colorScheme.onSurface, Modifier.weight(1f))
                                    MetricPill(stringResource(R.string.tools_cidr_usable), "${c.usableHosts}", SignalExcellent, Modifier.weight(1f))
                                }
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = stringResource(R.string.tools_cidr_range_fmt, c.firstUsableHost, c.lastUsableHost, c.wildcardMask),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }

                    item {
                        SectionCard(
                            title = stringResource(R.string.tools_public_ip_title),
                            subtitle = stringResource(R.string.tools_public_ip_subtitle),
                            trailing = { Icon(Icons.Default.Public, contentDescription = null, tint = WifiCyan) }
                        ) {
                            FilledTonalButton(
                                onClick = { viewModel.checkPublicIp() },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(stringResource(R.string.tools_public_ip_check))
                            }
                            publicIp?.let { info ->
                                Spacer(Modifier.height(8.dp))
                                if (info.error != null) {
                                    Text(info.error, color = SignalCritical, style = MaterialTheme.typography.bodySmall)
                                } else {
                                    Text(stringResource(R.string.tools_public_ip_value, info.ip), style = MaterialTheme.typography.titleSmall, color = SignalExcellent)
                                    Text(
                                        stringResource(R.string.tools_public_ip_isp, info.ispOrOrg, info.city, info.country),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }

                    item {
                        Ipv6AndBdpCalculatorCard(viewModel = viewModel)
                    }

                    item {
                        RdapWhoisCard(viewModel = viewModel)
                    }
                }
            }
        }
    }

    renameHostTarget?.let { targetHost ->
        AlertDialog(
            onDismissRequest = { renameHostTarget = null },
            title = { Text(stringResource(R.string.tools_lan_rename_title)) },
            text = {
                OutlinedTextField(
                    value = renameInput,
                    onValueChange = { renameInput = it },
                    label = { Text(stringResource(R.string.tools_lan_rename_hint)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    viewModel.setLanHostCustomName(targetHost, renameInput)
                    renameHostTarget = null
                }) {
                    Text(stringResource(R.string.save))
                }
            },
            dismissButton = {
                TextButton(onClick = { renameHostTarget = null }) {
                    Text(stringResource(R.string.cancel))
                }
            }
        )
    }
}
