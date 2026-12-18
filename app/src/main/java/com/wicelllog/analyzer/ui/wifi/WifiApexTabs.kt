package com.wicelllog.analyzer.ui.wifi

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
import androidx.compose.material.icons.filled.Calculate
import androidx.compose.material.icons.filled.ColorLens
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.WifiProtectedSetup
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.model.CheckOutcome
import com.wicelllog.analyzer.data.model.MitmVerdict
import com.wicelllog.analyzer.data.model.WifiStandard
import com.wicelllog.analyzer.domain.ApexRfSecurityEngine
import com.wicelllog.analyzer.ui.MainViewModel
import com.wicelllog.analyzer.ui.components.GradeBadge
import com.wicelllog.analyzer.ui.components.MetricPill
import com.wicelllog.analyzer.ui.components.SectionCard
import com.wicelllog.analyzer.ui.localizedMitmVerdict
import com.wicelllog.analyzer.ui.localizedWifiAuditCheck
import com.wicelllog.analyzer.ui.theme.SignalCritical
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.WifiCyan
import java.util.Locale

/**
 * WiCellLog v4.0 Wi-Fi RF Lab Tab (#67, #68, #71, #72):
 * - #67: IEEE 802.11ax/be Beacon IE Inspector (BSS Color, TWT, EHT 320 MHz / 4096-QAM, Country Code, PMF Required, Vendor IEs)
 * - #68: Wi-Fi 6/6E/7 BSS Color Collision & Spatial Reuse Optimizer
 * - #71: Wi-Fi 4–7 MCS, SNR, Spatial Streams & EIRP Link-Budget Calculator
 * - #72: Multi-AP Enterprise Channel, Width & TX-Power Roaming Overlap Planner
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun WifiRfLabTab(viewModel: MainViewModel) {
    val wifi by viewModel.wifiConnection.collectAsStateWithLifecycle()
    val aps by viewModel.wifiScanAps.collectAsStateWithLifecycle()

    val connectedAp = remember(wifi.bssid, aps) {
        aps.firstOrNull { wifi.bssid.isNotBlank() && it.bssid.equals(wifi.bssid, ignoreCase = true) }
    }
    val bssReport = remember(wifi, aps) { ApexRfSecurityEngine.analyzeBssColorCollisions(wifi, aps) }

    // #71 MCS Link Budget state
    var txStr by remember { mutableStateOf("20") }
    var gainStr by remember { mutableStateOf("3") }
    var distStr by remember { mutableStateOf("10") }
    var obsStr by remember { mutableStateOf("8") }
    var freqMhz by remember { mutableIntStateOf(5200) }
    var widthMhz by remember { mutableIntStateOf(80) }
    var nss by remember { mutableIntStateOf(2) }
    var std by remember { mutableStateOf(WifiStandard.WIFI_6) }

    val mcsRes = remember(txStr, gainStr, distStr, obsStr, freqMhz, widthMhz, nss, std) {
        ApexRfSecurityEngine.computeWifiMcsLinkBudget(
            txPowerDbm = txStr.replace(',', '.').toDoubleOrNull() ?: 20.0,
            txGainDbi = gainStr.replace(',', '.').toDoubleOrNull() ?: 3.0,
            rxGainDbi = 0.0,
            cableLossDb = 0.5,
            frequencyMhz = freqMhz.toDouble(),
            distanceMeters = distStr.replace(',', '.').toDoubleOrNull() ?: 10.0,
            extraObstacleLossDb = obsStr.replace(',', '.').toDoubleOrNull() ?: 8.0,
            channelWidthMhz = widthMhz,
            spatialStreams = nss,
            standard = std
        )
    }

    // #72 Multi-AP planner state
    var apCount by remember { mutableIntStateOf(3) }
    val multiApPlan = remember(aps, apCount) { ApexRfSecurityEngine.buildMultiApChannelPlan(aps, apCount) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // #67: Extended 802.11ax / Wi-Fi 7 Beacon IE Inspector
        item {
            SectionCard(
                title = stringResource(R.string.apex_wifi_beacon_title),
                subtitle = stringResource(R.string.apex_wifi_beacon_subtitle),
                trailing = { Icon(Icons.Default.WifiProtectedSetup, contentDescription = null, tint = WifiCyan) }
            ) {
                if (connectedAp == null) {
                    Text(
                        text = if (wifi.isConnected) {
                            stringResource(R.string.apex_beacon_scan_prompt, wifi.ssid)
                        } else {
                            stringResource(R.string.wifi_sticky_status_disconnected)
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricPill("BSS Color", connectedAp.bssColor?.toString() ?: "—", WifiCyan, Modifier.weight(1f))
                        MetricPill(stringResource(R.string.apex_lbl_country_ie), connectedAp.countryCode.ifBlank { "—" }, SignalExcellent, Modifier.weight(1f))
                        MetricPill(
                            "PMF 802.11w",
                            when {
                                connectedAp.pmfRequired -> stringResource(R.string.apex_lbl_required)
                                connectedAp.supportsPmf -> stringResource(R.string.apex_lbl_capable)
                                else -> stringResource(R.string.apex_lbl_off)
                            },
                            if (connectedAp.pmfRequired) SignalExcellent else SignalFair,
                            Modifier.weight(1f)
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricPill(
                            "TWT Resp.",
                            if (connectedAp.supportsTwtResponder) stringResource(R.string.apex_lbl_yes) else stringResource(R.string.apex_lbl_no),
                            if (connectedAp.supportsTwtResponder) SignalExcellent else MaterialTheme.colorScheme.onSurface,
                            Modifier.weight(1f)
                        )
                        MetricPill("EHT 320/4K", "${if (connectedAp.supportsEht320Mhz) "320M" else "—"} / ${if (connectedAp.supports4096Qam) "4K" else "—"}", WifiCyan, Modifier.weight(1f))
                        MetricPill(stringResource(R.string.apex_lbl_vendor_ies), "${connectedAp.vendorIeCount}", if (connectedAp.vendorIeCount <= 4) SignalExcellent else SignalFair, Modifier.weight(1f))
                    }
                    if (connectedAp.vendorOuiTags.isNotEmpty()) {
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = stringResource(R.string.apex_lbl_vendor_ouis_fmt, connectedAp.vendorOuiTags.joinToString(", ")),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        // #68: Wi-Fi 6/6E/7 BSS Color Collision & Spatial Reuse Optimizer
        item {
            SectionCard(
                title = stringResource(R.string.apex_wifi_bsscolor_title),
                subtitle = stringResource(R.string.apex_wifi_bsscolor_subtitle),
                trailing = { GradeBadge(bssReport.grade) }
            ) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    MetricPill(stringResource(R.string.apex_wifi_bsscolor_score), "${bssReport.spatialReuseScore}/100", if (bssReport.spatialReuseScore >= 80) SignalExcellent else SignalFair, Modifier.weight(1f))
                    MetricPill("Wi-Fi 6/7 APs", "${bssReport.apsWithDecodedColor}/${bssReport.totalWifi6PlusAps}", WifiCyan, Modifier.weight(1f))
                    MetricPill(stringResource(R.string.apex_wifi_bsscolor_rec), bssReport.recommendedColorForConnected?.toString() ?: "—", SignalExcellent, Modifier.weight(1f))
                }
                Spacer(Modifier.height(8.dp))
                if (bssReport.collisions.isEmpty()) {
                    Text(
                        text = stringResource(R.string.apex_wifi_bsscolor_clean),
                        style = MaterialTheme.typography.bodySmall,
                        color = SignalExcellent
                    )
                } else {
                    bssReport.collisions.take(6).forEach { c ->
                        Text(
                            text = stringResource(
                                R.string.apex_bss_collision_fmt,
                                c.band.label,
                                c.channel,
                                c.bssColor,
                                c.collidingSsids.take(3).joinToString(),
                                c.recommendedColor
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = SignalFair
                        )
                    }
                }
            }
        }

        // #71: Wi-Fi 4–7 MCS, SNR, Spatial Streams & EIRP Link-Budget Calculator
        item {
            SectionCard(
                title = stringResource(R.string.apex_mcs_title),
                subtitle = stringResource(R.string.apex_mcs_subtitle),
                trailing = { Icon(Icons.Default.Calculate, contentDescription = null, tint = WifiCyan) }
            ) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    listOf(WifiStandard.WIFI_4 to "Wi-Fi 4", WifiStandard.WIFI_5 to "Wi-Fi 5", WifiStandard.WIFI_6 to "Wi-Fi 6/6E", WifiStandard.WIFI_7 to "Wi-Fi 7").forEach { (s, lbl) ->
                        FilterChip(selected = std == s, onClick = { std = s }, label = { Text(lbl) })
                    }
                }
                Spacer(Modifier.height(4.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    listOf(2437 to "2.4G", 5200 to "5G", 6115 to "6G").forEach { (f, lbl) ->
                        FilterChip(selected = freqMhz == f, onClick = { freqMhz = f }, label = { Text(lbl) })
                    }
                    listOf(20, 40, 80, 160, 320).forEach { w ->
                        FilterChip(selected = widthMhz == w, onClick = { widthMhz = w }, label = { Text("${w}M") })
                    }
                    listOf(1, 2, 4).forEach { st ->
                        FilterChip(selected = nss == st, onClick = { nss = st }, label = { Text("${st}x${st}") })
                    }
                }
                Spacer(Modifier.height(6.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = txStr, onValueChange = { txStr = it }, label = { Text(stringResource(R.string.apex_mcs_tx_hint)) }, singleLine = true, modifier = Modifier.weight(1f))
                    OutlinedTextField(value = gainStr, onValueChange = { gainStr = it }, label = { Text(stringResource(R.string.apex_mcs_gain_hint)) }, singleLine = true, modifier = Modifier.weight(1f))
                    OutlinedTextField(value = distStr, onValueChange = { distStr = it }, label = { Text(stringResource(R.string.apex_mcs_dist_hint)) }, singleLine = true, modifier = Modifier.weight(1f))
                    OutlinedTextField(value = obsStr, onValueChange = { obsStr = it }, label = { Text(stringResource(R.string.apex_mcs_obs_hint)) }, singleLine = true, modifier = Modifier.weight(1f))
                }
                mcsRes?.let { r ->
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricPill("SNR / RSSI", "${"%.1f".format(Locale.US, r.snrDb)} dB / ${r.expectedRxDbm.toInt()}", WifiCyan, Modifier.weight(1f))
                        MetricPill("Max MCS", if (r.maxMcsIndex >= 0) "MCS ${r.maxMcsIndex}" else "Drop", if (r.maxMcsIndex >= 7) SignalExcellent else SignalFair, Modifier.weight(1f))
                        MetricPill("PHY / TCP", "${r.phyRateMbps.toInt()} / ${r.estimatedTcpMbps.toInt()}M", SignalExcellent, Modifier.weight(1f))
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = stringResource(
                            R.string.apex_mcs_summary_fmt,
                            r.modulationLabel,
                            "%.1f".format(Locale.US, r.eirpDbm),
                            "%.1f".format(Locale.US, r.thermalNoiseFloorDbm),
                            "%.1f".format(Locale.US, r.fadeMarginDb)
                        ),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        // #72: Multi-AP Enterprise Channel, Width & TX-Power Planner
        item {
            SectionCard(
                title = stringResource(R.string.apex_multiap_title),
                subtitle = stringResource(R.string.apex_multiap_subtitle),
                trailing = { Icon(Icons.Default.Router, contentDescription = null, tint = WifiCyan) }
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    (2..5).forEach { cnt ->
                        FilterChip(selected = apCount == cnt, onClick = { apCount = cnt }, label = { Text("$cnt APs") })
                    }
                }
                Spacer(Modifier.height(6.dp))
                multiApPlan.items.forEach { ap ->
                    Text(
                        text = "AP #${ap.apIndex}: 2.4G Ch ${ap.channel24} (${ap.txPower24Dbm} dBm) • 5G Ch ${ap.channel5}/${ap.width5Mhz}M (${ap.txPower5Dbm} dBm) • 6G PSC Ch ${ap.channel6Psc} • Color #${ap.bssColor}",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                Spacer(Modifier.height(4.dp))
                Text(
                    text = stringResource(
                        R.string.apex_multiap_note_fmt,
                        multiApPlan.targetRoamingEdgeDbm,
                        multiApPlan.bandPowerOffsetDb
                    ),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

/**
 * WiCellLog v4.0 Wi-Fi Security Tab Upgrades (#69, #70, #73):
 * Embedded inside WifiAnalyzerScreen Security tab cleanly above/with the existing audit cards.
 */
@Composable
fun WifiEnterpriseAndMitmSecurityCards(viewModel: MainViewModel) {
    val context = LocalContext.current
    val wifi by viewModel.wifiConnection.collectAsStateWithLifecycle()
    val aps by viewModel.wifiScanAps.collectAsStateWithLifecycle()
    val mitmReport by viewModel.publicWifiMitm.collectAsStateWithLifecycle()
    val isAuditingMitm by viewModel.isAuditingMitm.collectAsStateWithLifecycle()
    val macReport by viewModel.macPrivacyReport.collectAsStateWithLifecycle()

    val enterpriseAudit = remember(wifi, aps) {
        ApexRfSecurityEngine.auditWifiEnterpriseSecurity(wifi, aps)
    }

    LaunchedEffect(wifi.bssid, aps.size) {
        viewModel.refreshMacPrivacyAudit(context)
    }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        // #69: Enterprise 75-Point Wi-Fi Hardening Matrix
        SectionCard(
            title = stringResource(R.string.apex_wifi_enterprise_title),
            subtitle = stringResource(R.string.apex_wifi_enterprise_subtitle),
            trailing = {
                if (wifi.isConnected) GradeBadge(enterpriseAudit.grade)
                else Icon(Icons.Default.Security, contentDescription = null, tint = WifiCyan)
            }
        ) {
            if (!wifi.isConnected) {
                Text(
                    text = stringResource(R.string.wifi_sticky_status_disconnected),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    MetricPill(stringResource(R.string.apex_lbl_score), "${enterpriseAudit.scorePercent}% (${enterpriseAudit.earnedPoints}/${enterpriseAudit.maxPoints})", if (enterpriseAudit.scorePercent >= 75) SignalExcellent else SignalFair, Modifier.weight(1f))
                    MetricPill(
                        stringResource(R.string.apex_lbl_wpa3_guard),
                        when {
                            enterpriseAudit.wpa3DowngradeRisk -> stringResource(R.string.apex_val_transition)
                            enterpriseAudit.deauthVulnerable -> "No PMF-R"
                            else -> stringResource(R.string.apex_val_hardened)
                        },
                        if (!enterpriseAudit.deauthVulnerable && !enterpriseAudit.wpa3DowngradeRisk) SignalExcellent else SignalFair,
                        Modifier.weight(1f)
                    )
                }
                if (enterpriseAudit.wpa3DowngradeRisk) {
                    Spacer(Modifier.height(4.dp))
                    Text(stringResource(R.string.apex_wifi_downgrade_warn), style = MaterialTheme.typography.labelSmall, color = SignalFair)
                }
                if (enterpriseAudit.deauthVulnerable) {
                    Spacer(Modifier.height(2.dp))
                    Text(stringResource(R.string.apex_wifi_deauth_warn), style = MaterialTheme.typography.labelSmall, color = SignalCritical)
                }
                Spacer(Modifier.height(6.dp))
                enterpriseAudit.checks.forEach { chk ->
                    val col = when (chk.outcome) {
                        CheckOutcome.PASS -> SignalExcellent
                        CheckOutcome.PARTIAL -> SignalFair
                        CheckOutcome.FAIL, CheckOutcome.CRITICAL -> SignalCritical
                    }
                    Text(
                        text = "${if (chk.outcome == CheckOutcome.PASS) "✓" else "⚠"} ${localizedWifiAuditCheck(chk.code)} (${chk.earnedPoints}/${chk.maxPoints}) — ${chk.evidence}",
                        style = MaterialTheme.typography.labelSmall,
                        color = col
                    )
                }
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { viewModel.recordEnterpriseWifiAudit() },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(stringResource(R.string.apex_wifi_save_audit))
                }
            }
        }

        // #70: Public Wi-Fi Zero-Trust MITM, Captive Portal & SSL-Stripping Detector
        SectionCard(
            title = stringResource(R.string.apex_mitm_title),
            subtitle = stringResource(R.string.apex_mitm_subtitle),
            trailing = {
                if (mitmReport != null) GradeBadge(mitmReport!!.grade)
                else Icon(Icons.Default.VerifiedUser, contentDescription = null, tint = WifiCyan)
            }
        ) {
            Button(
                onClick = { viewModel.runPublicWifiMitmAudit(context) },
                enabled = !isAuditingMitm,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(if (isAuditingMitm) "…" else stringResource(R.string.apex_mitm_run))
            }
            mitmReport?.let { rep ->
                Spacer(Modifier.height(8.dp))
                val vColor = when (rep.verdict) {
                    MitmVerdict.SAFE -> SignalExcellent
                    MitmVerdict.CAUTION -> SignalFair
                    MitmVerdict.HOSTILE_MITM_SUSPECTED -> SignalCritical
                    MitmVerdict.OFFLINE -> MaterialTheme.colorScheme.onSurfaceVariant
                }
                Text(
                    text = localizedMitmVerdict(rep.verdict),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = vColor
                )
                Spacer(Modifier.height(6.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    MetricPill(stringResource(R.string.apex_lbl_captive), if (rep.captivePortalDetected) stringResource(R.string.apex_lbl_yes) else stringResource(R.string.apex_val_none), if (rep.captivePortalDetected) SignalFair else SignalExcellent, Modifier.weight(1f))
                    MetricPill("SSL Strip", if (rep.sslStrippingDetected) stringResource(R.string.apex_val_alert) else stringResource(R.string.apex_val_clean), if (rep.sslStrippingDetected) SignalCritical else SignalExcellent, Modifier.weight(1f))
                    MetricPill("TLS Proxy", if (rep.tlsMitmProxySuspected) stringResource(R.string.apex_val_alert) else stringResource(R.string.apex_val_clean), if (rep.tlsMitmProxySuspected) SignalCritical else SignalExcellent, Modifier.weight(1f))
                }
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "HSTS: ${if (rep.hstsVerified) "✓" else "✕"} • VPN: ${if (rep.vpnProtectionActive) "ON" else "OFF"} • DoT: ${if (rep.privateDnsActive) "ON" else "OFF"}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (rep.observedLeafIssuer.isNotBlank()) {
                    Text(
                        text = stringResource(R.string.apex_mitm_issuer_fmt, rep.observedLeafIssuer.take(90)),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                rep.notes.forEach { n ->
                    Text("• $n", style = MaterialTheme.typography.bodySmall, color = SignalFair)
                }
            }
        }

        // #73: MAC Privacy Randomization & Android Scan Throttling Auditor
        SectionCard(
            title = stringResource(R.string.apex_mac_privacy_title),
            subtitle = stringResource(R.string.apex_mac_privacy_subtitle),
            trailing = { Icon(Icons.Default.Fingerprint, contentDescription = null, tint = WifiCyan) }
        ) {
            macReport?.let { m ->
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    MetricPill(
                        stringResource(R.string.apex_lbl_local_mac),
                        when (m.localMacIsRandomized) {
                            true -> stringResource(R.string.apex_val_randomized)
                            false -> stringResource(R.string.apex_val_hw_oui)
                            null -> stringResource(R.string.apex_val_os_shielded)
                        },
                        if (m.localMacIsRandomized != false) SignalExcellent else SignalFair,
                        Modifier.weight(1f)
                    )
                    MetricPill(
                        stringResource(R.string.apex_lbl_scan_throttle),
                        when (m.androidScanThrottleEnabled) {
                            true -> "ON (4/2m)"
                            false -> "OFF (Dev)"
                            null -> stringResource(R.string.apex_val_os_default)
                        },
                        if (m.androidScanThrottleEnabled == false) SignalExcellent else WifiCyan,
                        Modifier.weight(1f)
                    )
                }
                Spacer(Modifier.height(4.dp))
                Text(
                    text = stringResource(R.string.apex_mac_nearby_fmt, m.nearbyRandomizedApCount, m.nearbyHardwareOuiApCount),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Spacer(Modifier.height(6.dp))
            FilledTonalButton(
                onClick = { viewModel.refreshMacPrivacyAudit(context) },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(stringResource(R.string.apex_mac_refresh))
            }
        }
    }
}
