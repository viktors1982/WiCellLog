package com.wicelllog.analyzer.ui.tools

import android.Manifest
import android.os.Build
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.BluetoothSearching
import androidx.compose.material.icons.automirrored.filled.CompareArrows
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.DevicesOther
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Https
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.Videocam
import androidx.compose.material.icons.filled.VpnLock
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.model.CameraConfidence
import com.wicelllog.analyzer.data.model.ClientIsolationStatus
import com.wicelllog.analyzer.data.model.GatewayDriftType
import com.wicelllog.analyzer.data.model.RiskSeverity
import com.wicelllog.analyzer.data.model.SpeedTestPhase
import com.wicelllog.analyzer.data.model.SqmLinkType
import com.wicelllog.analyzer.data.model.VpnProtocolType
import com.wicelllog.analyzer.domain.ApexRfSecurityEngine
import com.wicelllog.analyzer.ui.MainViewModel
import com.wicelllog.analyzer.ui.components.GradeBadge
import com.wicelllog.analyzer.ui.components.HappyEyeballsCompareBars
import com.wicelllog.analyzer.ui.components.MetricPill
import com.wicelllog.analyzer.ui.components.RpmResponsivenessGauge
import com.wicelllog.analyzer.ui.components.SectionCard
import com.wicelllog.analyzer.ui.localizedClientIsolation
import com.wicelllog.analyzer.ui.localizedHappyEyeballsVerdict
import com.wicelllog.analyzer.ui.localizedHardeningCheck
import com.wicelllog.analyzer.ui.theme.SignalCritical
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.WifiCyan
import java.util.Locale

/**
 * WiCellLog v4.0 Tools Tab: IoT & UPnP Security (#74, #75, #76, #77, #78, #79)
 */
@Composable
fun IotAndUpnpSecurityTab(viewModel: MainViewModel) {
    val context = LocalContext.current
    val upnpAudit by viewModel.upnpIgdAudit.collectAsStateWithLifecycle()
    val isAuditingUpnp by viewModel.isAuditingUpnp.collectAsStateWithLifecycle()
    val cameraReport by viewModel.cameraScanReport.collectAsStateWithLifecycle()
    val isScanningCameras by viewModel.isScanningCameras.collectAsStateWithLifecycle()
    val iotAudit by viewModel.iotProtocolAudit.collectAsStateWithLifecycle()
    val isAuditingIot by viewModel.isAuditingIot.collectAsStateWithLifecycle()
    val gwDrift by viewModel.gatewayDriftReport.collectAsStateWithLifecycle()
    val isCheckingDrift by viewModel.isCheckingGatewayDrift.collectAsStateWithLifecycle()
    val isolation by viewModel.clientIsolationReport.collectAsStateWithLifecycle()

    var extraIotIp by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // #74: UPnP IGD Active Port-Forward Enumerator
        item {
            SectionCard(
                title = stringResource(R.string.apex_upnp_title),
                subtitle = stringResource(R.string.apex_upnp_subtitle),
                trailing = {
                    if (upnpAudit != null) GradeBadge(upnpAudit!!.grade)
                    else Icon(Icons.Default.Router, contentDescription = null, tint = WifiCyan)
                }
            ) {
                Button(
                    onClick = { viewModel.runUpnpIgdAudit(context) },
                    enabled = !isAuditingUpnp,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isAuditingUpnp) "…" else stringResource(R.string.apex_upnp_run))
                }
                upnpAudit?.let { rep ->
                    Spacer(Modifier.height(8.dp))
                    if (!rep.igdDiscovered) {
                        Text(stringResource(R.string.apex_upnp_none), style = MaterialTheme.typography.bodySmall, color = SignalExcellent)
                    } else {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            MetricPill("WAN IP", rep.externalIpAddress.ifBlank { "—" }, WifiCyan, Modifier.weight(1.2f))
                            MetricPill(stringResource(R.string.apex_lbl_forwards), "${rep.mappings.size}", if (rep.mappings.isEmpty()) SignalExcellent else SignalFair, Modifier.weight(0.9f))
                            MetricPill(stringResource(R.string.apex_lbl_high_risk), "${rep.highRiskCount}", if (rep.highRiskCount == 0) SignalExcellent else SignalCritical, Modifier.weight(0.9f))
                        }
                        Spacer(Modifier.height(6.dp))
                        if (rep.mappings.isEmpty()) {
                            Text(stringResource(R.string.apex_upnp_no_maps), style = MaterialTheme.typography.bodySmall, color = SignalExcellent)
                        } else {
                            rep.mappings.take(16).forEach { m ->
                                val col = if (m.isHighRisk) SignalCritical else MaterialTheme.colorScheme.onSurface
                                Text(
                                    text = "• ${m.protocol} :${m.externalPort} → ${m.internalClient}:${m.internalPort} ${if (m.description.isNotBlank()) "(${m.description})" else ""}${if (m.riskReason.isNotBlank()) " — ${m.riskReason}" else ""}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = col
                                )
                            }
                        }
                    }
                }
            }
        }

        // #75: Hidden IP Camera, ONVIF WS-Discovery & RTSP Detector
        item {
            SectionCard(
                title = stringResource(R.string.apex_cam_title),
                subtitle = stringResource(R.string.apex_cam_subtitle),
                trailing = { Icon(Icons.Default.Videocam, contentDescription = null, tint = WifiCyan) }
            ) {
                Button(
                    onClick = { viewModel.runHiddenCameraScan(context) },
                    enabled = !isScanningCameras,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isScanningCameras) "…" else stringResource(R.string.apex_cam_run))
                }
                cameraReport?.let { rep ->
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = stringResource(R.string.apex_cam_scanned_fmt, rep.scannedHosts, rep.onvifResponderCount),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(4.dp))
                    if (rep.findings.isEmpty()) {
                        Text(stringResource(R.string.apex_cam_none), style = MaterialTheme.typography.bodySmall, color = SignalExcellent)
                    } else {
                        rep.findings.forEach { cam ->
                            val c = if (cam.confidence == CameraConfidence.HIGH) SignalCritical else SignalFair
                            Card(colors = CardDefaults.cardColors(containerColor = c.copy(alpha = 0.12f))) {
                                Column(Modifier.padding(10.dp)) {
                                    Text(
                                        text = "[${cam.confidence.name}] ${cam.ipAddress} — ${cam.vendorOrModel}",
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.Bold,
                                        color = c
                                    )
                                    Text(
                                        text = stringResource(R.string.apex_cam_signals_fmt, cam.detectedVia.joinToString(" • ")),
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                    if (cam.rtspBanner.isNotBlank()) {
                                        Text(
                                            text = cam.rtspBanner,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                }
                            }
                            Spacer(Modifier.height(4.dp))
                        }
                    }
                }
            }
        }

        // #76 & #77: Deep IoT / OT Protocol & Offline Banner CVE Auditor
        item {
            SectionCard(
                title = stringResource(R.string.apex_iot_title),
                subtitle = stringResource(R.string.apex_iot_subtitle),
                trailing = {
                    if (iotAudit != null) GradeBadge(iotAudit!!.grade)
                    else Icon(Icons.Default.DevicesOther, contentDescription = null, tint = WifiCyan)
                }
            ) {
                OutlinedTextField(
                    value = extraIotIp,
                    onValueChange = { extraIotIp = it },
                    label = { Text(stringResource(R.string.apex_iot_target_hint)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(8.dp))
                Button(
                    onClick = { viewModel.runDeepIotProtocolAudit(extraIotIp) },
                    enabled = !isAuditingIot,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isAuditingIot) "…" else stringResource(R.string.apex_iot_run))
                }
                iotAudit?.let { rep ->
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricPill(stringResource(R.string.apex_lbl_targets), "${rep.scannedTargets}", WifiCyan, Modifier.weight(1f))
                        MetricPill(stringResource(R.string.apex_lbl_findings), "${rep.findings.size}", if (rep.findings.isEmpty()) SignalExcellent else SignalFair, Modifier.weight(1f))
                        MetricPill(stringResource(R.string.apex_lbl_cve_hits), "${rep.cveMatches.size}", if (rep.cveMatches.isEmpty()) SignalExcellent else SignalCritical, Modifier.weight(1f))
                    }
                    Spacer(Modifier.height(6.dp))
                    if (rep.findings.isEmpty() && rep.cveMatches.isEmpty()) {
                        Text(stringResource(R.string.apex_iot_clean), style = MaterialTheme.typography.bodySmall, color = SignalExcellent)
                    } else {
                        rep.findings.take(12).forEach { f ->
                            val c = when (f.severity) {
                                RiskSeverity.CRITICAL -> SignalCritical
                                RiskSeverity.HIGH, RiskSeverity.MEDIUM -> SignalFair
                                else -> MaterialTheme.colorScheme.onSurfaceVariant
                            }
                            Text(
                                text = "• [${f.severity.label}] ${f.ipAddress} (${f.protocol.label}): ${f.summary}${if (f.rawDetails.isNotBlank()) " — ${f.rawDetails.take(64)}" else ""}",
                                style = MaterialTheme.typography.labelSmall,
                                color = c
                            )
                        }
                        if (rep.cveMatches.isNotEmpty()) {
                            Spacer(Modifier.height(6.dp))
                            rep.cveMatches.take(8).forEach { cve ->
                                Card(colors = CardDefaults.cardColors(containerColor = SignalCritical.copy(alpha = 0.12f))) {
                                    Column(Modifier.padding(8.dp)) {
                                        Text("${cve.cveId} • ${cve.product} (${cve.hostOrSource})", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold, color = SignalCritical)
                                        Text(cve.description, style = MaterialTheme.typography.labelSmall)
                                        Text(stringResource(R.string.apex_lbl_fix_fmt, cve.remediation), style = MaterialTheme.typography.labelSmall, color = SignalExcellent)
                                    }
                                }
                                Spacer(Modifier.height(4.dp))
                            }
                        }
                    }
                }
            }
        }

        // #78: Gateway Identity Drift & ARP Spoofing Watchdog
        item {
            SectionCard(
                title = stringResource(R.string.apex_gw_drift_title),
                subtitle = stringResource(R.string.apex_gw_drift_subtitle),
                trailing = { Icon(Icons.Default.Security, contentDescription = null, tint = WifiCyan) }
            ) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { viewModel.runGatewayDriftCheck() },
                        enabled = !isCheckingDrift,
                        modifier = Modifier.weight(1.3f)
                    ) {
                        Text(if (isCheckingDrift) "…" else stringResource(R.string.apex_gw_drift_run))
                    }
                    OutlinedButton(
                        onClick = { viewModel.resetCurrentGatewayBaseline() },
                        modifier = Modifier.weight(0.9f)
                    ) {
                        Text(stringResource(R.string.apex_gw_drift_reset))
                    }
                }
                gwDrift?.let { d ->
                    Spacer(Modifier.height(8.dp))
                    val msg = when {
                        d.isSuspicious -> stringResource(R.string.apex_gw_drift_warn)
                        GatewayDriftType.FIRST_BASELINE_RECORDED in d.driftTypes -> stringResource(R.string.apex_gw_drift_first)
                        else -> stringResource(R.string.apex_gw_drift_ok)
                    }
                    Text(
                        text = msg,
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.Bold,
                        color = if (d.isSuspicious) SignalCritical else SignalExcellent
                    )
                    Text(
                        text = "GW ${d.gatewayIp.ifBlank { "—" }} • BSSID ${d.currentBssid.ifBlank { "—" }} (${d.currentVendor.ifBlank { "—" }}) • RTT ${d.currentRttMs?.let { "%.1f ms".format(Locale.US, it) } ?: "—"}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (d.driftTypes.isNotEmpty() && GatewayDriftType.STABLE_MATCH !in d.driftTypes) {
                        Text(
                            text = stringResource(R.string.apex_lbl_events_fmt, d.driftTypes.joinToString(", ") { it.name }),
                            style = MaterialTheme.typography.labelSmall,
                            color = if (d.isSuspicious) SignalCritical else WifiCyan
                        )
                    }
                }
            }
        }

        // #79: LAN Client Isolation & Lateral-Movement Risk Tester
        item {
            SectionCard(
                title = stringResource(R.string.apex_isolation_title),
                subtitle = stringResource(R.string.apex_isolation_subtitle),
                trailing = {
                    if (isolation != null) GradeBadge(isolation!!.grade)
                    else Icon(Icons.Default.Hub, contentDescription = null, tint = WifiCyan)
                }
            ) {
                FilledTonalButton(
                    onClick = { viewModel.runClientIsolationAudit() },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(stringResource(R.string.apex_isolation_run))
                }
                isolation?.let { iso ->
                    Spacer(Modifier.height(8.dp))
                    val c = when (iso.status) {
                        ClientIsolationStatus.ISOLATED -> SignalExcellent
                        ClientIsolationStatus.PARTIAL_MULTICAST_VISIBLE -> SignalFair
                        ClientIsolationStatus.LATERAL_EXPOSED -> SignalCritical
                        ClientIsolationStatus.UNKNOWN -> MaterialTheme.colorScheme.onSurfaceVariant
                    }
                    Text(localizedClientIsolation(iso), style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, color = c)
                    if (iso.exposedSiblingIps.isNotEmpty()) {
                        Text(
                            text = stringResource(R.string.apex_lbl_peers_fmt, iso.exposedSiblingIps.joinToString(", ")),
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
 * WiCellLog v4.0 Tools Tab: Deep Security, Device Hardening & BLE Anti-Tracker (#80, #81, #92, #93)
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DeepSecAndBleTab(viewModel: MainViewModel) {
    val context = LocalContext.current
    val tlsDeep by viewModel.tlsDeepAudit.collectAsStateWithLifecycle()
    val isAuditingTls by viewModel.isAuditingTlsDeep.collectAsStateWithLifecycle()
    val domainDeep by viewModel.domainDeepSecurity.collectAsStateWithLifecycle()
    val isAuditingDomain by viewModel.isAuditingDomainDeep.collectAsStateWithLifecycle()
    val hardening by viewModel.deviceHardening.collectAsStateWithLifecycle()
    val isAuditingHardening by viewModel.isAuditingDeviceHardening.collectAsStateWithLifecycle()
    val bleReport by viewModel.bleCoexistence.collectAsStateWithLifecycle()
    val isScanningBle by viewModel.isScanningBle.collectAsStateWithLifecycle()

    var tlsHost by remember { mutableStateOf("cloudflare.com") }
    var domainInput by remember { mutableStateOf("cloudflare.com") }

    val blePermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { grants ->
        if (grants.values.any { it }) {
            viewModel.runBleAntiTrackerScan()
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // #92: Android Device & Network Hardening Posture Auditor
        item {
            SectionCard(
                title = stringResource(R.string.apex_device_title),
                subtitle = stringResource(R.string.apex_device_subtitle),
                trailing = {
                    if (hardening != null) GradeBadge(hardening!!.grade)
                    else Icon(Icons.Default.PhoneAndroid, contentDescription = null, tint = WifiCyan)
                }
            ) {
                Button(
                    onClick = { viewModel.runDeviceHardeningAudit(context) },
                    enabled = !isAuditingHardening,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isAuditingHardening) "…" else stringResource(R.string.apex_device_run))
                }
                hardening?.let { rep ->
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricPill(stringResource(R.string.apex_lbl_score), "${rep.score}/100", if (rep.score >= 80) SignalExcellent else SignalFair, Modifier.weight(1f))
                        MetricPill(stringResource(R.string.apex_lbl_user_cas), "${rep.userInstalledCaCount}", if (rep.userInstalledCaCount == 0) SignalExcellent else SignalCritical, Modifier.weight(1f))
                        MetricPill("VPN", if (rep.vpnActive) "ON" else "OFF", if (rep.vpnActive) SignalExcellent else WifiCyan, Modifier.weight(1f))
                    }
                    Spacer(Modifier.height(6.dp))
                    rep.checks.forEach { chk ->
                        val col = when {
                            chk.passed -> SignalExcellent
                            chk.severity == RiskSeverity.CRITICAL || chk.severity == RiskSeverity.HIGH -> SignalCritical
                            else -> SignalFair
                        }
                        Text(
                            text = "${if (chk.passed) "✓" else "⚠"} ${localizedHardeningCheck(chk.code)}: ${chk.observedValue}",
                            style = MaterialTheme.typography.labelSmall,
                            color = col
                        )
                    }
                }
            }
        }

        // #93: Non-Root BLE Anti-Tracker & 2.4 GHz Coexistence Scanner
        item {
            SectionCard(
                title = stringResource(R.string.apex_ble_title),
                subtitle = stringResource(R.string.apex_ble_subtitle),
                trailing = { Icon(Icons.AutoMirrored.Filled.BluetoothSearching, contentDescription = null, tint = WifiCyan) }
            ) {
                Button(
                    onClick = {
                        if (viewModel.hasBleScanPermission()) {
                            viewModel.runBleAntiTrackerScan()
                        } else {
                            val perms = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                                arrayOf(Manifest.permission.BLUETOOTH_SCAN)
                            } else {
                                arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
                            }
                            blePermLauncher.launch(perms)
                        }
                    },
                    enabled = !isScanningBle,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        when {
                            isScanningBle -> "…"
                            !viewModel.hasBleScanPermission() -> stringResource(R.string.apex_ble_grant_perm)
                            else -> stringResource(R.string.apex_ble_run)
                        }
                    )
                }
                bleReport?.let { rep ->
                    Spacer(Modifier.height(8.dp))
                    if (rep.error != null) {
                        Text(rep.error, style = MaterialTheme.typography.bodySmall, color = SignalFair)
                    } else {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            MetricPill(stringResource(R.string.apex_ble_trackers), "${rep.trackerCount}", if (rep.trackerCount == 0) SignalExcellent else SignalCritical, Modifier.weight(1f))
                            MetricPill(stringResource(R.string.apex_ble_total), "${rep.totalBleCount}", WifiCyan, Modifier.weight(1f))
                            MetricPill(stringResource(R.string.apex_ble_ism_impact), "${rep.ism24CongestionImpactPct}%", if (rep.ism24CongestionImpactPct < 45) SignalExcellent else SignalFair, Modifier.weight(1f))
                        }
                        Spacer(Modifier.height(6.dp))
                        val trackers = rep.devices.filter { it.isSuspiciousTracker }
                        if (trackers.isEmpty()) {
                            Text(stringResource(R.string.apex_ble_none), style = MaterialTheme.typography.bodySmall, color = SignalExcellent)
                        } else {
                            trackers.take(10).forEach { dev ->
                            val rotatingSuffix = if (dev.isRandomizedAddress) " (${stringResource(R.string.apex_val_rotating_mac)})" else ""
                            Text(
                                text = "⚠ ${dev.trackerType.label} • ${dev.rssiDbm} dBm • ${dev.address}$rotatingSuffix",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = SignalCritical
                            )
                            }
                        }
                        if (rep.devices.isNotEmpty()) {
                            Spacer(Modifier.height(4.dp))
                            rep.devices.filterNot { it.isSuspiciousTracker }.take(6).forEach { dev ->
                                Text(
                                    text = "• ${dev.name.ifBlank { dev.address }} (${dev.rssiDbm} dBm)",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                }
            }
        }

        // #80: Deep TLS 1.0–1.3 Protocol Downgrade, Chain, CT & OCSP Inspector
        item {
            SectionCard(
                title = stringResource(R.string.apex_tls_deep_title),
                subtitle = stringResource(R.string.apex_tls_deep_subtitle),
                trailing = {
                    if (tlsDeep != null && tlsDeep!!.error == null) GradeBadge(tlsDeep!!.grade)
                    else Icon(Icons.Default.Https, contentDescription = null, tint = WifiCyan)
                }
            ) {
                OutlinedTextField(
                    value = tlsHost,
                    onValueChange = { tlsHost = it },
                    label = { Text(stringResource(R.string.tools_dns_domain_hint)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(8.dp))
                Button(
                    onClick = { viewModel.runDeepTlsAudit(tlsHost) },
                    enabled = !isAuditingTls,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isAuditingTls) "…" else stringResource(R.string.apex_tls_deep_run))
                }
                tlsDeep?.let { r ->
                    Spacer(Modifier.height(8.dp))
                    if (r.error != null) {
                        Text(r.error, style = MaterialTheme.typography.bodySmall, color = SignalCritical)
                    } else {
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            r.protocolMatrix.forEach { p ->
                                val col = when {
                                    p.deprecated && p.accepted -> SignalCritical
                                    !p.deprecated && p.accepted -> SignalExcellent
                                    else -> MaterialTheme.colorScheme.onSurfaceVariant
                                }
                                Text("${p.protocol}: ${if (p.accepted) "ON" else "OFF"}", style = MaterialTheme.typography.labelSmall, color = col)
                            }
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = "Key: ${r.keyAlgorithmAndBits} • Sig: ${r.signatureAlgorithm} • PFS: ${if (r.hasPerfectForwardSecrecy) "✓" else "✕"} • CT SCT: ${if (r.hasCtSctExtension) "✓" else "✕"}",
                            style = MaterialTheme.typography.labelSmall,
                            color = WifiCyan
                        )
                        if (r.ocspResponderUrl.isNotBlank()) {
                            Text("OCSP AIA: ${r.ocspResponderUrl}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        if (r.certChainSubjects.isNotEmpty()) {
                            Text(stringResource(R.string.apex_tls_chain_fmt, r.certChainSubjects.joinToString(" → ")), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }

        // #81: Domain Deep Security Auditor (MTA-STS, BIMI, DANE/TLSA, security.txt)
        item {
            SectionCard(
                title = stringResource(R.string.apex_domain_deep_title),
                subtitle = stringResource(R.string.apex_domain_deep_subtitle),
                trailing = {
                    if (domainDeep != null && domainDeep!!.error == null) GradeBadge(domainDeep!!.grade)
                    else Icon(Icons.Default.Language, contentDescription = null, tint = WifiCyan)
                }
            ) {
                OutlinedTextField(
                    value = domainInput,
                    onValueChange = { domainInput = it },
                    label = { Text(stringResource(R.string.tools_dns_domain_hint)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(8.dp))
                Button(
                    onClick = { viewModel.runDomainDeepSecurityAudit(domainInput) },
                    enabled = !isAuditingDomain,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isAuditingDomain) "…" else stringResource(R.string.apex_domain_deep_run))
                }
                domainDeep?.let { d ->
                    Spacer(Modifier.height(8.dp))
                    if (d.error != null) {
                        Text(d.error, style = MaterialTheme.typography.bodySmall, color = SignalCritical)
                    } else {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            MetricPill("MTA-STS", d.mtaStsPolicyMode.ifBlank { if (d.hasMtaStsDns) "DNS" else stringResource(R.string.apex_val_none) }, if (d.mtaStsPolicyMode == "enforce") SignalExcellent else SignalFair, Modifier.weight(1f))
                            MetricPill("DANE TLSA", if (d.hasTlsaDaneRecord) stringResource(R.string.apex_domain_present) else stringResource(R.string.apex_val_none), if (d.hasTlsaDaneRecord) SignalExcellent else MaterialTheme.colorScheme.onSurfaceVariant, Modifier.weight(1f))
                            MetricPill("security.txt", if (d.hasSecurityTxt) stringResource(R.string.apex_domain_found) else stringResource(R.string.apex_val_none), if (d.hasSecurityTxt) SignalExcellent else SignalFair, Modifier.weight(1f))
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = "BIMI: ${if (d.hasBimiRecord) "✓" else "✕"} • HSTS Preload: ${if (d.hasHstsPreload) "✓" else "✕"} • Referrer: ${if (d.hasReferrerPolicy) "✓" else "✕"} • Permissions: ${if (d.hasPermissionsPolicy) "✓" else "✕"} • COOP: ${if (d.hasCoopHeader) "✓" else "✕"}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (d.tlsaRecordSummary.isNotBlank()) {
                            Text(d.tlsaRecordSummary, style = MaterialTheme.typography.labelSmall, color = SignalExcellent)
                        }
                        if (d.securityTxtContact.isNotBlank()) {
                            Text(stringResource(R.string.apex_domain_contact_fmt, d.securityTxtContact), style = MaterialTheme.typography.labelSmall, color = WifiCyan)
                        }
                    }
                }
            }
        }
    }
}

/**
 * WiCellLog v4.0 Tools Tab: Optimize+ (#82, #83, #84, #85, #86, #87)
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun OptimizePlusTab(viewModel: MainViewModel) {
    val rpm by viewModel.rpmResult.collectAsStateWithLifecycle()
    val isRunningRpm by viewModel.isRunningRpm.collectAsStateWithLifecycle()
    val happy by viewModel.happyEyeballs.collectAsStateWithLifecycle()
    val isRunningHappy by viewModel.isRunningHappyEyeballs.collectAsStateWithLifecycle()
    val quic by viewModel.quicProbe.collectAsStateWithLifecycle()
    val isProbingQuic by viewModel.isProbingQuic.collectAsStateWithLifecycle()
    val bufferbloat by viewModel.bufferbloatResult.collectAsStateWithLifecycle()
    val mtuResult by viewModel.mtuResult.collectAsStateWithLifecycle()

    var raceHost by remember { mutableStateOf("cloudflare.com") }
    var quicHost by remember { mutableStateOf("cloudflare.com") }

    // #85 SQM CAKE Calculator state
    var sqmDlStr by remember { mutableStateOf("300") }
    var sqmUlStr by remember { mutableStateOf("100") }
    var sqmLink by remember { mutableStateOf(SqmLinkType.FIBER_PPPOE) }
    var sqmPct by remember { mutableIntStateOf(90) }
    val sqmConfig = remember(sqmDlStr, sqmUlStr, sqmLink, sqmPct) {
        ApexRfSecurityEngine.computeSqmShaperConfig(
            rawDownloadMbps = sqmDlStr.replace(',', '.').toDoubleOrNull() ?: 300.0,
            rawUploadMbps = sqmUlStr.replace(',', '.').toDoubleOrNull() ?: 100.0,
            linkType = sqmLink,
            shapePercent = sqmPct
        )
    }

    // #86 VPN MTU Calculator state
    var underlayMtuStr by remember { mutableStateOf("1500") }
    var vpnOuterV6 by remember { mutableStateOf(false) }
    var vpnProto by remember { mutableStateOf(VpnProtocolType.WIREGUARD) }
    val vpnConfig = remember(underlayMtuStr, vpnOuterV6, vpnProto) {
        ApexRfSecurityEngine.computeVpnMtuConfig(
            underlayMtu = underlayMtuStr.toIntOrNull() ?: 1500,
            outerIpv6 = vpnOuterV6,
            protocol = vpnProto
        )
    }

    // #87 VLAN Planner state
    var vlanFamily by remember { mutableStateOf("192.168") }
    val vlanPlan = remember(vlanFamily) { ApexRfSecurityEngine.buildVlanSegmentationPlan(vlanFamily) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // #82: IETF RFC 9657 Responsiveness (RPM Under Working Conditions)
        item {
            SectionCard(
                title = stringResource(R.string.apex_rpm_title),
                subtitle = stringResource(R.string.apex_rpm_subtitle),
                trailing = {
                    if (rpm != null && rpm!!.workingRpm > 0) GradeBadge(rpm!!.grade)
                    else Icon(Icons.Default.Speed, contentDescription = null, tint = WifiCyan)
                }
            ) {
                Button(
                    onClick = { viewModel.runResponsivenessRpmTest() },
                    enabled = !isRunningRpm,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isRunningRpm) "…" else stringResource(R.string.apex_rpm_run))
                }
                if (isRunningRpm && rpm != null) {
                    Spacer(Modifier.height(6.dp))
                    LinearProgressIndicator(progress = { rpm!!.progress }, modifier = Modifier.fillMaxWidth())
                }
                rpm?.let { r ->
                    Spacer(Modifier.height(8.dp))
                    if (r.error != null) {
                        Text(r.error, style = MaterialTheme.typography.bodySmall, color = SignalCritical)
                    } else if (r.workingRpm > 0) {
                        RpmResponsivenessGauge(result = r)
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            MetricPill(stringResource(R.string.apex_rpm_idle), "${r.idleRpm}", WifiCyan, Modifier.weight(1f))
                            MetricPill(stringResource(R.string.apex_rpm_working), "${r.workingRpm} (${r.rating.label})", if (r.workingRpm >= 1000) SignalExcellent else SignalFair, Modifier.weight(1.3f))
                            MetricPill(stringResource(R.string.apex_lbl_load_dl), "${"%.1f".format(Locale.US, r.downloadLoadMbps)}M", SignalExcellent, Modifier.weight(1f))
                        }
                    }
                }
            }
        }

        // #83: Dual-Stack IPv6 vs IPv4 Happy Eyeballs (RFC 8305) Race
        item {
            SectionCard(
                title = stringResource(R.string.apex_he_title),
                subtitle = stringResource(R.string.apex_he_subtitle),
                trailing = { Icon(Icons.AutoMirrored.Filled.CompareArrows, contentDescription = null, tint = WifiCyan) }
            ) {
                OutlinedTextField(
                    value = raceHost,
                    onValueChange = { raceHost = it },
                    label = { Text(stringResource(R.string.tools_dns_domain_hint)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(8.dp))
                Button(
                    onClick = { viewModel.runHappyEyeballsRace(raceHost) },
                    enabled = !isRunningHappy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isRunningHappy) "…" else stringResource(R.string.apex_he_run))
                }
                happy?.let { h ->
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "${localizedHappyEyeballsVerdict(h.verdict)}${h.deltaMs?.let { " (Δ ${"%+.1f".format(Locale.US, it)} ms)" } ?: ""}",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = WifiCyan
                    )
                    Spacer(Modifier.height(6.dp))
                    HappyEyeballsCompareBars(result = h)
                }
            }
        }

        // #84: HTTP/3 QUIC (UDP:443) Reachability Probe
        item {
            SectionCard(
                title = stringResource(R.string.apex_quic_title),
                subtitle = stringResource(R.string.apex_quic_subtitle),
                trailing = { Icon(Icons.Default.Bolt, contentDescription = null, tint = WifiCyan) }
            ) {
                OutlinedTextField(
                    value = quicHost,
                    onValueChange = { quicHost = it },
                    label = { Text(stringResource(R.string.tools_dns_domain_hint)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(8.dp))
                FilledTonalButton(
                    onClick = { viewModel.runQuicHttp3Probe(quicHost) },
                    enabled = !isProbingQuic,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isProbingQuic) "…" else stringResource(R.string.apex_quic_run))
                }
                quic?.let { q ->
                    Spacer(Modifier.height(8.dp))
                    if (q.quicReachable) {
                        Text(
                            text = stringResource(R.string.apex_quic_ok, "%.1f".format(Locale.US, q.udpRttMs ?: 0.0)),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = SignalExcellent
                        )
                        Text(
                            text = stringResource(R.string.apex_quic_versions_fmt, q.supportedVersions.joinToString(", ")),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        Text(
                            text = stringResource(R.string.apex_quic_blocked),
                            style = MaterialTheme.typography.bodySmall,
                            color = SignalCritical
                        )
                    }
                }
            }
        }

        // #85: OpenWrt / Router SQM (CAKE) Shaper Calculator
        item {
            SectionCard(
                title = stringResource(R.string.apex_sqm_title),
                subtitle = stringResource(R.string.apex_sqm_subtitle),
                trailing = { Icon(Icons.Default.Tune, contentDescription = null, tint = WifiCyan) }
            ) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = sqmDlStr, onValueChange = { sqmDlStr = it }, label = { Text(stringResource(R.string.apex_sqm_dl_hint)) }, singleLine = true, modifier = Modifier.weight(1f))
                    OutlinedTextField(value = sqmUlStr, onValueChange = { sqmUlStr = it }, label = { Text(stringResource(R.string.apex_sqm_ul_hint)) }, singleLine = true, modifier = Modifier.weight(1f))
                }
                if (bufferbloat.phase == SpeedTestPhase.COMPLETED && bufferbloat.downloadMbps > 0.5) {
                    Spacer(Modifier.height(6.dp))
                    OutlinedButton(
                        onClick = {
                            sqmDlStr = "%.1f".format(Locale.US, bufferbloat.downloadMbps)
                            sqmUlStr = "%.1f".format(Locale.US, bufferbloat.uploadMbps.coerceAtLeast(1.0))
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(stringResource(R.string.apex_sqm_autofill))
                    }
                }
                Spacer(Modifier.height(6.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(5.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    SqmLinkType.entries.forEach { lt ->
                        FilterChip(selected = sqmLink == lt, onClick = { sqmLink = lt }, label = { Text(lt.label) })
                    }
                }
                Spacer(Modifier.height(4.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(85, 90, 95).forEach { pct ->
                        FilterChip(selected = sqmPct == pct, onClick = { sqmPct = pct }, label = { Text("$pct%") })
                    }
                }
                sqmConfig?.let { c ->
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricPill("Ingress", "${c.ingressKbps} kbps", WifiCyan, Modifier.weight(1f))
                        MetricPill("Egress", "${c.egressKbps} kbps", SignalExcellent, Modifier.weight(1f))
                        MetricPill(stringResource(R.string.apex_lbl_overhead), "${c.perPacketOverhead} B", SignalFair, Modifier.weight(1f))
                    }
                    if (c.autorateRecommended) {
                        Spacer(Modifier.height(4.dp))
                        Text(stringResource(R.string.apex_sqm_autorate_note), style = MaterialTheme.typography.labelSmall, color = SignalFair)
                    }
                    Spacer(Modifier.height(6.dp))
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
                        Text(
                            text = c.openWrtSnippet,
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.padding(8.dp)
                        )
                    }
                }
            }
        }

        // #86: WireGuard / OpenVPN / IPsec MTU & MSS Optimizer
        item {
            SectionCard(
                title = stringResource(R.string.apex_vpn_title),
                subtitle = stringResource(R.string.apex_vpn_subtitle),
                trailing = { Icon(Icons.Default.VpnLock, contentDescription = null, tint = WifiCyan) }
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = underlayMtuStr,
                        onValueChange = { underlayMtuStr = it },
                        label = { Text(stringResource(R.string.apex_vpn_underlay_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text(stringResource(R.string.apex_vpn_outer_v6), style = MaterialTheme.typography.labelSmall)
                        Switch(checked = vpnOuterV6, onCheckedChange = { vpnOuterV6 = it })
                    }
                }
                if (mtuResult?.optimalMtu != null) {
                    Spacer(Modifier.height(6.dp))
                    OutlinedButton(
                        onClick = { underlayMtuStr = mtuResult!!.optimalMtu.toString() },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("${stringResource(R.string.apex_vpn_autofill)} (${mtuResult!!.optimalMtu})")
                    }
                }
                Spacer(Modifier.height(6.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(5.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    VpnProtocolType.entries.forEach { p ->
                        FilterChip(selected = vpnProto == p, onClick = { vpnProto = p }, label = { Text(p.label) })
                    }
                }
                vpnConfig?.let { v ->
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricPill(stringResource(R.string.apex_lbl_tunnel_mtu), "${v.optimalTunnelMtu}", SignalExcellent, Modifier.weight(1f))
                        MetricPill("TCP MSS v4", "${v.tcpMssIpv4}", WifiCyan, Modifier.weight(1f))
                        MetricPill(stringResource(R.string.apex_lbl_overhead), "${v.encapsulationOverhead} B", SignalFair, Modifier.weight(1f))
                    }
                    Spacer(Modifier.height(6.dp))
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
                        Text(
                            text = v.configSnippet,
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.padding(8.dp)
                        )
                    }
                }
            }
        }

        // #87: VLAN Network Segmentation Planner
        item {
            SectionCard(
                title = stringResource(R.string.apex_vlan_title),
                subtitle = stringResource(R.string.apex_vlan_subtitle),
                trailing = { Icon(Icons.Default.Hub, contentDescription = null, tint = WifiCyan) }
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf("192.168", "10.10", "172.16").forEach { fam ->
                        FilterChip(selected = vlanFamily == fam, onClick = { vlanFamily = fam }, label = { Text("$fam.x") })
                    }
                }
                Spacer(Modifier.height(6.dp))
                vlanPlan.segments.forEach { seg ->
                    val isoLbl = if (seg.clientIsolation) stringResource(R.string.apex_val_isolated) else stringResource(R.string.apex_val_open)
                    Text(
                        text = "VLAN ${seg.vlanId} [${seg.nameKey}] • ${seg.cidr} (GW ${seg.gatewayIp}) • $isoLbl — ${seg.firewallPolicy}",
                        style = MaterialTheme.typography.labelSmall
                    )
                    Spacer(Modifier.height(3.dp))
                }
            }
        }
    }
}
