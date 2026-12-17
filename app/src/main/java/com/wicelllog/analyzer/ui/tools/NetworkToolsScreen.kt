package com.wicelllog.analyzer.ui.tools

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.material.icons.filled.Computer
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Lan
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Scanner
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
import com.wicelllog.analyzer.data.model.PortScanPreset
import com.wicelllog.analyzer.ui.MainViewModel
import com.wicelllog.analyzer.ui.components.GradeBadge
import com.wicelllog.analyzer.ui.components.MetricPill
import com.wicelllog.analyzer.ui.components.PingSparklineChart
import com.wicelllog.analyzer.ui.components.SectionCard
import com.wicelllog.analyzer.ui.theme.SignalCritical
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.WifiCyan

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
    var targetInput by remember(portTargetState, wifi.gatewayIp) {
        mutableStateOf(portTargetState.ifBlank { wifi.gatewayIp.ifBlank { "192.168.1.1" } })
    }
    var selectedPreset by remember { mutableStateOf(PortScanPreset.TOP_COMMON) }
    var customPorts by remember { mutableStateOf("") }

    var pingTarget by remember { mutableStateOf("1.1.1.1") }
    var dnsDomain by remember { mutableStateOf("cloudflare.com") }

    var wolName by remember { mutableStateOf("") }
    var wolMac by remember { mutableStateOf("") }
    var wolBroadcast by remember { mutableStateOf("255.255.255.255") }
    var cidrInput by remember { mutableStateOf("192.168.1.10/24") }

    val tabs = listOf(
        stringResource(R.string.tools_tab_lan),
        stringResource(R.string.tools_tab_ports),
        stringResource(R.string.tools_tab_services),
        stringResource(R.string.tools_tab_ping),
        stringResource(R.string.tools_tab_utils)
    )

    Column(modifier = Modifier.fillMaxSize()) {
        ScrollableTabRow(selectedTabIndex = selectedTab, edgePadding = 8.dp) {
            tabs.forEachIndexed { idx, label ->
                Tab(
                    selected = selectedTab == idx,
                    onClick = { selectedTab = idx },
                    text = { Text(label, maxLines = 1) }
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
                            title = "Non-Root LAN Subnet Scanner",
                            subtitle = if (wifi.ipAddress.isNotBlank()) {
                                "Local ${wifi.ipAddress}/${wifi.cidrPrefix} • Gateway ${wifi.gatewayIp.ifBlank { "—" }}"
                            } else {
                                "Connect to Wi-Fi to scan local subnet devices"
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
                                    text = "Scanning subnet… ${(lanProgress * 100).toInt()}%",
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = "Uses parallel ICMP + TCP connect probes + reverse DNS (Android 10–16 non-root safe). Tap any discovered host to run a deep Port Scan.",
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
                                    selectedTab = 1
                                },
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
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
                                    tint = if (host.isGateway) SignalExcellent else WifiCyan
                                )
                                Spacer(Modifier.width(10.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = host.ipAddress + if (host.hostname.isNotBlank()) " (${host.hostname})" else "",
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                    Text(
                                        text = buildString {
                                            append(host.deviceType)
                                            if (host.vendor.isNotBlank()) append(" • ${host.vendor}")
                                            if (host.macAddress.isNotBlank()) append(" • ${host.macAddress}")
                                        },
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    if (host.openPorts.isNotEmpty()) {
                                        Text(
                                            text = "Open: ${host.openPorts.joinToString(", ")}",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = SignalExcellent
                                        )
                                    }
                                }
                                Text(
                                    text = "${host.rttMs} ms",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = WifiCyan
                                )
                            }
                        }
                    }
                }
            }

            1 -> {
                // TCP PORT SCANNER & BANNER GRABBER
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    item {
                        SectionCard(
                            title = "TCP Port Scanner & Service Banner Grabber",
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
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                PortScanPreset.entries.take(3).forEach { preset ->
                                    FilterChip(
                                        selected = selectedPreset == preset && customPorts.isBlank(),
                                        onClick = {
                                            selectedPreset = preset
                                            customPorts = ""
                                        },
                                        label = { Text(preset.label, maxLines = 1) }
                                    )
                                }
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                FilterChip(
                                    selected = selectedPreset == PortScanPreset.WELL_KNOWN_256 && customPorts.isBlank(),
                                    onClick = {
                                        selectedPreset = PortScanPreset.WELL_KNOWN_256
                                        customPorts = ""
                                    },
                                    label = { Text(PortScanPreset.WELL_KNOWN_256.label) }
                                )
                            }
                            Spacer(Modifier.height(6.dp))
                            OutlinedTextField(
                                value = customPorts,
                                onValueChange = { customPorts = it },
                                label = { Text("Optional custom ports (e.g. 22, 80, 443, 8000-8090)") },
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
                                        text = "Port ${res.port} • ${res.serviceName}",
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

            2 -> {
                // mDNS / BONJOUR & SSDP / UPnP SERVICE BROWSER
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    item {
                        SectionCard(
                            title = "mDNS / Bonjour & SSDP / UPnP Browser",
                            subtitle = "Discovers routers, smart TVs, printers, NAS devices, Home Assistant & AirPlay/Cast endpoints."
                        ) {
                            Button(
                                onClick = { viewModel.discoverServices() },
                                enabled = !isDiscovering,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(if (isDiscovering) "Listening on multicast (4s)…" else stringResource(R.string.tools_discover_services))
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

            3 -> {
                // PING & JITTER + DNS RESOLVER BENCHMARK
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(14.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    item {
                        SectionCard(
                            title = "Ping, Jitter & Packet Loss Monitor",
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
                                    label = { Text("Host / IP") },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f)
                                )
                                Button(
                                    onClick = { if (isPinging) viewModel.stopPing() else viewModel.startPing(pingTarget) }
                                ) {
                                    Text(if (isPinging) stringResource(R.string.stop) else "Ping")
                                }
                            }
                            Spacer(Modifier.height(6.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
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
                                    MetricPill("Avg", st.avgMs?.let { "${"%.1f".format(it)} ms" } ?: "—", SignalExcellent, Modifier.weight(1f))
                                    MetricPill("Jitter", st.jitterMs?.let { "${"%.1f".format(it)} ms" } ?: "—", WifiCyan, Modifier.weight(1f))
                                    MetricPill("Loss", "${"%.0f".format(st.lossPercent)}%", if (st.lossPercent > 0) SignalCritical else SignalExcellent, Modifier.weight(1f))
                                }
                            }
                        }
                    }

                    item {
                        SectionCard(
                            title = "DNS Lookup & Resolver Race",
                            trailing = { Icon(Icons.Default.Dns, contentDescription = null, tint = WifiCyan) }
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                OutlinedTextField(
                                    value = dnsDomain,
                                    onValueChange = { dnsDomain = it },
                                    label = { Text("Domain") },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f)
                                )
                                Button(
                                    onClick = { viewModel.runDnsBenchmark(dnsDomain) },
                                    enabled = !isBenchmarkingDns
                                ) {
                                    Text(if (isBenchmarkingDns) "…" else "Race")
                                }
                            }
                            if (dnsResults.isNotEmpty()) {
                                Spacer(Modifier.height(10.dp))
                                dnsResults.forEachIndexed { idx, res ->
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(vertical = 4.dp),
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Column(Modifier.weight(1f)) {
                                            Text(
                                                text = "${idx + 1}. ${res.resolverName} (${res.resolverIp})",
                                                style = MaterialTheme.typography.titleSmall
                                            )
                                            Text(
                                                text = res.resolvedIp ?: "Failed / Timeout",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                        Text(
                                            text = res.latencyMs?.let { "$it ms" } ?: "ERR",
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

            4 -> {
                // WAKE-ON-LAN + CIDR SUBNET CALCULATOR + ON-DEMAND PUBLIC IP
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(14.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    item {
                        SectionCard(
                            title = "Wake-on-LAN (Magic Packet)",
                            trailing = { Icon(Icons.Default.PowerSettingsNew, contentDescription = null, tint = SignalFair) }
                        ) {
                            OutlinedTextField(
                                value = wolName,
                                onValueChange = { wolName = it },
                                label = { Text("Device Label (e.g. Home NAS)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Spacer(Modifier.height(6.dp))
                            OutlinedTextField(
                                value = wolMac,
                                onValueChange = { wolMac = it },
                                label = { Text("MAC Address (AA:BB:CC:DD:EE:FF)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Spacer(Modifier.height(6.dp))
                            OutlinedTextField(
                                value = wolBroadcast,
                                onValueChange = { wolBroadcast = it },
                                label = { Text("Broadcast IP") },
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
                                Text("Saved WoL Targets", style = MaterialTheme.typography.labelMedium)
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
                                            Text("Wake")
                                        }
                                        IconButton(onClick = { viewModel.deleteWolTarget(t.macAddress) }) {
                                            Icon(Icons.Default.Delete, contentDescription = "Delete", modifier = Modifier.size(18.dp))
                                        }
                                    }
                                }
                            }
                        }
                    }

                    item {
                        SectionCard(title = "IPv4 CIDR / Subnet Calculator") {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                OutlinedTextField(
                                    value = cidrInput,
                                    onValueChange = { cidrInput = it },
                                    label = { Text("IP/Prefix (e.g. 10.0.10.5/22)") },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f)
                                )
                                Button(onClick = { viewModel.calculateCidr(cidrInput) }) {
                                    Text("Calc")
                                }
                            }
                            cidrInfo?.let { c ->
                                Spacer(Modifier.height(8.dp))
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    MetricPill("Network", c.networkAddress, WifiCyan, Modifier.weight(1f))
                                    MetricPill("Broadcast", c.broadcastAddress, SignalFair, Modifier.weight(1f))
                                }
                                Spacer(Modifier.height(6.dp))
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    MetricPill("Mask", c.subnetMask, MaterialTheme.colorScheme.onSurface, Modifier.weight(1f))
                                    MetricPill("Usable Hosts", "${c.usableHosts}", SignalExcellent, Modifier.weight(1f))
                                }
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = "Range: ${c.firstUsableHost} – ${c.lastUsableHost} • Wildcard: ${c.wildcardMask}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }

                    item {
                        SectionCard(
                            title = "Public IP & ISP Info (On-Demand)",
                            subtitle = "Never polled automatically — only queried when you tap below.",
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
                                    Text("Public IP: ${info.ip}", style = MaterialTheme.typography.titleSmall, color = SignalExcellent)
                                    Text(
                                        "ISP: ${info.ispOrOrg} • ${info.city}, ${info.country}",
                                        style = MaterialTheme.typography.bodySmall,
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
}
