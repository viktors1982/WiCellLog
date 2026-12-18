package com.wicelllog.analyzer.ui.tools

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
import androidx.compose.material.icons.filled.AccessTime
import androidx.compose.material.icons.filled.Calculate
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.MarkEmailRead
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.SportsEsports
import androidx.compose.material.icons.filled.WaterDrop
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.model.DnsHijackStatus
import com.wicelllog.analyzer.data.model.DnsRecordType
import com.wicelllog.analyzer.data.model.DnsTransportType
import com.wicelllog.analyzer.data.model.RpkiStatus
import com.wicelllog.analyzer.data.model.StunNatType
import com.wicelllog.analyzer.data.model.VoipCodec
import com.wicelllog.analyzer.ui.MainViewModel
import com.wicelllog.analyzer.ui.components.BurstLatencyChart
import com.wicelllog.analyzer.ui.components.GradeBadge
import com.wicelllog.analyzer.ui.components.HttpTimingWaterfallChart
import com.wicelllog.analyzer.ui.components.MetricPill
import com.wicelllog.analyzer.ui.components.SectionCard
import com.wicelllog.analyzer.ui.localizedDnsHijackStatus
import com.wicelllog.analyzer.ui.localizedStunNatLabel
import com.wicelllog.analyzer.ui.theme.SignalCritical
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.WifiCyan
import java.util.Locale

/**
 * Features #50, #51, #52 & #53:
 * - Full Wire-Level Multi-Record DNS Inspector (dig)
 * - Encrypted DNS Transport Race (UDP :53 vs DoT :853 vs DoH :443)
 * - DNS Hijacking, Transparent Proxy, DNSSEC & Leak Auditor
 * - Domain & Email Auth Auditor (SPF / DMARC / CAA / MX / DNSSEC)
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DnsProToolsTab(viewModel: MainViewModel) {
    val inspectRes by viewModel.dnsInspectResult.collectAsStateWithLifecycle()
    val isInspecting by viewModel.isInspectingDns.collectAsStateWithLifecycle()
    val encDnsResults by viewModel.encryptedDnsResults.collectAsStateWithLifecycle()
    val isBenchingEnc by viewModel.isBenchmarkingEncryptedDns.collectAsStateWithLifecycle()
    val hijackAudit by viewModel.dnsSecurityAudit.collectAsStateWithLifecycle()
    val isAuditingHijack by viewModel.isAuditingDnsSecurity.collectAsStateWithLifecycle()
    val emailAudit by viewModel.domainEmailAudit.collectAsStateWithLifecycle()
    val isAuditingEmail by viewModel.isAuditingDomainEmail.collectAsStateWithLifecycle()

    var digDomain by remember { mutableStateOf("cloudflare.com") }
    var digResolver by remember { mutableStateOf("1.1.1.1") }
    var selectedRrType by remember { mutableStateOf(DnsRecordType.A) }
    var auditDomain by remember { mutableStateOf("cloudflare.com") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // #50: Multi-Record Wire DNS Inspector
        item {
            SectionCard(
                title = stringResource(R.string.tools_dns_inspect_title),
                subtitle = stringResource(R.string.tools_dns_inspect_subtitle),
                trailing = { Icon(Icons.Default.Dns, contentDescription = null, tint = WifiCyan) }
            ) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = digDomain,
                        onValueChange = { digDomain = it },
                        label = { Text(stringResource(R.string.tools_dns_domain_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(1.5f)
                    )
                    OutlinedTextField(
                        value = digResolver,
                        onValueChange = { digResolver = it },
                        label = { Text(stringResource(R.string.tools_dns_resolver_hint)) },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                }
                Spacer(Modifier.height(6.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    DnsRecordType.entries.forEach { rr ->
                        FilterChip(
                            selected = selectedRrType == rr,
                            onClick = { selectedRrType = rr },
                            label = { Text(rr.label) }
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
                Button(
                    onClick = { viewModel.inspectDnsRecords(digDomain, selectedRrType, digResolver) },
                    enabled = !isInspecting,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isInspecting) "…" else stringResource(R.string.tools_dns_query_btn))
                }
                inspectRes?.let { res ->
                    Spacer(Modifier.height(8.dp))
                    if (res.error != null) {
                        Text(res.error, color = SignalCritical, style = MaterialTheme.typography.bodySmall)
                    } else {
                        Text(
                            text = "${res.rcodeName} • ${res.latencyMs} ms • ${if (res.isDnssecAuthenticated) "DNSSEC AD ✓" else "AD=0"}${if (res.usedTcpFallback) " • TCP" else ""}",
                            style = MaterialTheme.typography.labelMedium,
                            color = WifiCyan
                        )
                        Spacer(Modifier.height(4.dp))
                        if (res.records.isEmpty()) {
                            Text(
                                text = stringResource(R.string.tools_dns_no_records, res.rcodeName),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        } else {
                            res.records.take(12).forEach { rec ->
                                Text(
                                    text = "${rec.type} (${rec.ttlSeconds}s): ${rec.value}",
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.padding(vertical = 1.dp)
                                )
                            }
                        }
                    }
                }
            }
        }

        // #51: Encrypted DNS Race (UDP vs DoT vs DoH)
        item {
            SectionCard(
                title = stringResource(R.string.tools_edns_title),
                subtitle = stringResource(R.string.tools_edns_subtitle),
                trailing = { Icon(Icons.Default.Speed, contentDescription = null, tint = SignalExcellent) }
            ) {
                FilledTonalButton(
                    onClick = { viewModel.runEncryptedDnsBenchmark(digDomain) },
                    enabled = !isBenchingEnc,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isBenchingEnc) "…" else stringResource(R.string.tools_edns_run))
                }
                if (encDnsResults.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    val fastestDot = encDnsResults.firstOrNull { it.success && it.transport == DnsTransportType.DOT_853 }
                    if (fastestDot != null && fastestDot.latencyMs != null) {
                        Text(
                            text = stringResource(R.string.tools_edns_fastest_dot, fastestDot.dotHostname, fastestDot.latencyMs),
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                            color = SignalExcellent
                        )
                        Spacer(Modifier.height(6.dp))
                    }
                    encDnsResults.forEach { r ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 2.dp),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "${r.providerName} • ${r.transport.label}${if (r.dnssecAd) " [AD]" else ""}",
                                style = MaterialTheme.typography.bodySmall,
                                modifier = Modifier.weight(1f)
                            )
                            Text(
                                text = r.latencyMs?.let { "$it ms" } ?: "ERR",
                                style = MaterialTheme.typography.labelMedium,
                                color = if (r.success) SignalExcellent else SignalCritical,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                }
            }
        }

        // #52: DNS Hijacking, DNSSEC & Leak Auditor
        item {
            SectionCard(
                title = stringResource(R.string.tools_dnshijack_title),
                subtitle = stringResource(R.string.tools_dnshijack_subtitle),
                trailing = {
                    hijackAudit?.let { GradeBadge(it.grade) }
                        ?: Icon(Icons.Default.Security, contentDescription = null, tint = SignalExcellent)
                }
            ) {
                Button(
                    onClick = { viewModel.runDnsSecurityAudit(auditDomain) },
                    enabled = !isAuditingHijack,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isAuditingHijack) "…" else stringResource(R.string.tools_dnshijack_run))
                }
                hijackAudit?.let { rep ->
                    Spacer(Modifier.height(8.dp))
                    val statusColor = when (rep.status) {
                        DnsHijackStatus.CLEAN -> SignalExcellent
                        DnsHijackStatus.DNSSEC_NOT_VALIDATED, DnsHijackStatus.INCONCLUSIVE -> SignalFair
                        DnsHijackStatus.NXDOMAIN_HIJACKED, DnsHijackStatus.PORT53_INTERCEPTED -> SignalCritical
                    }
                    Text(
                        text = localizedDnsHijackStatus(rep.status),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = statusColor
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = stringResource(
                            R.string.tools_dns_audit_answers_fmt,
                            rep.systemAnswer ?: "—",
                            rep.udp1111Answer ?: "—",
                            rep.doh1111Answer ?: "—"
                        ),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    val okText = stringResource(R.string.tools_nat_yes)
                    val noText = stringResource(R.string.tools_nat_no)
                    val resolverPart = rep.resolverIdentity?.let {
                        " • ${stringResource(R.string.tools_dns_audit_resolver_fmt, it)}"
                    }.orEmpty()
                    Text(
                        text = stringResource(
                            R.string.tools_dns_audit_flags_fmt,
                            if (rep.dnssecAdValidated) okText else noText,
                            if (rep.dnssecInvalidBlocked) okText else noText
                        ) + resolverPart,
                        style = MaterialTheme.typography.labelSmall,
                        color = WifiCyan
                    )
                }
            }
        }

        // #53: Domain & Email Auth Auditor (SPF / DMARC / CAA / MX / DNSSEC)
        item {
            SectionCard(
                title = stringResource(R.string.tools_email_audit_title),
                subtitle = stringResource(R.string.tools_email_audit_subtitle),
                trailing = {
                    emailAudit?.takeIf { it.error == null }?.let { GradeBadge(it.grade) }
                        ?: Icon(Icons.Default.MarkEmailRead, contentDescription = null, tint = WifiCyan)
                }
            ) {
                OutlinedTextField(
                    value = auditDomain,
                    onValueChange = { auditDomain = it },
                    label = { Text(stringResource(R.string.tools_dns_domain_hint)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(8.dp))
                FilledTonalButton(
                    onClick = { viewModel.runDomainEmailAudit(auditDomain) },
                    enabled = !isAuditingEmail,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isAuditingEmail) "…" else stringResource(R.string.tools_email_audit_run))
                }
                emailAudit?.let { res ->
                    Spacer(Modifier.height(8.dp))
                    if (res.error != null) {
                        Text(res.error, color = SignalCritical, style = MaterialTheme.typography.bodySmall)
                    } else {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            MetricPill("SPF", res.spfStrictness, if (res.spfStrictness == "HARD_FAIL") SignalExcellent else SignalFair, Modifier.weight(1f))
                            MetricPill("DMARC", res.dmarcPolicy.uppercase(Locale.US), if (res.dmarcPolicy == "reject") SignalExcellent else SignalFair, Modifier.weight(1f))
                            MetricPill("CAA / MX", "${res.caaRecords.size} / ${res.mxRecords.size}", WifiCyan, Modifier.weight(1f))
                        }
                        res.spfRecord?.let {
                            Spacer(Modifier.height(4.dp))
                            Text("SPF: $it", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        res.dmarcRecord?.let {
                            Text("DMARC: $it", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }
    }
}

/**
 * Features #54, #55, #56, #57 & #58:
 * - STUN RFC 5389/5780 Gaming NAT Behavior Classifier
 * - ITU-T G.107 E-Model VoIP MOS & 50-Packet Burst Stress Tester
 * - HTTP / HTTPS Socket-Level Timing Waterfall & TTFB Breakdown
 * - NTPv4 (RFC 5905) Stratum & Clock Drift Analyzer
 * - BGP / ASN Prefix & RPKI ROA Inspector
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun GamingAndWebToolsTab(viewModel: MainViewModel) {
    val stun by viewModel.stunNatReport.collectAsStateWithLifecycle()
    val isStunRunning by viewModel.isTestingStun.collectAsStateWithLifecycle()
    val burst by viewModel.burstMosResult.collectAsStateWithLifecycle()
    val isBurstRunning by viewModel.isRunningBurstTest.collectAsStateWithLifecycle()
    val waterfall by viewModel.httpWaterfall.collectAsStateWithLifecycle()
    val isWaterfallRunning by viewModel.isMeasuringWaterfall.collectAsStateWithLifecycle()
    val ntp by viewModel.ntpResult.collectAsStateWithLifecycle()
    val isNtpRunning by viewModel.isCheckingNtp.collectAsStateWithLifecycle()
    val bgp by viewModel.bgpInfo.collectAsStateWithLifecycle()
    val isBgpRunning by viewModel.isLookingUpBgp.collectAsStateWithLifecycle()

    var burstTarget by remember { mutableStateOf("1.1.1.1") }
    var selectedCodec by remember { mutableStateOf(VoipCodec.OPUS) }
    var waterfallUrl by remember { mutableStateOf("https://cloudflare.com/") }
    var ntpServer by remember { mutableStateOf("time.cloudflare.com") }
    var bgpIp by remember { mutableStateOf("1.1.1.1") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // #54: STUN RFC 5780 Gaming NAT Classifier
        item {
            SectionCard(
                title = stringResource(R.string.tools_stun_title),
                subtitle = stringResource(R.string.tools_stun_subtitle),
                trailing = { Icon(Icons.Default.SportsEsports, contentDescription = null, tint = SignalExcellent) }
            ) {
                Button(
                    onClick = { viewModel.runStunNatTest() },
                    enabled = !isStunRunning,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isStunRunning) "…" else stringResource(R.string.tools_stun_run))
                }
                stun?.let { rep ->
                    Spacer(Modifier.height(8.dp))
                    if (rep.error != null) {
                        Text(rep.error, color = SignalCritical, style = MaterialTheme.typography.bodySmall)
                    } else {
                        val natColor = when (rep.natType) {
                            StunNatType.OPEN_PUBLIC, StunNatType.FULL_CONE -> SignalExcellent
                            StunNatType.RESTRICTED_CONE -> WifiCyan
                            StunNatType.SYMMETRIC_NAT, StunNatType.UDP_BLOCKED -> SignalCritical
                        }
                        Text(localizedStunNatLabel(rep.natType), style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold, color = natColor)
                        Text(
                            text = stringResource(R.string.tools_stun_local_port, rep.localUdpPort) +
                                (rep.primaryMapping?.let { " → ${it.mappedIp}:${it.mappedPort}" }.orEmpty()),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        rep.secondaryMapping?.let { m2 ->
                            Text(
                                text = stringResource(
                                    R.string.tools_stun_server2_fmt,
                                    m2.server,
                                    m2.mappedIp,
                                    m2.mappedPort,
                                    m2.rttMs
                                ),
                                style = MaterialTheme.typography.labelSmall,
                                color = WifiCyan
                            )
                        }
                    }
                }
            }
        }

        // #55: VoIP MOS (ITU-T G.107) & 50-Packet Burst Stress Tester
        item {
            SectionCard(
                title = stringResource(R.string.tools_burst_title),
                subtitle = stringResource(R.string.tools_burst_subtitle),
                trailing = { burst?.let { GradeBadge(it.grade) } }
            ) {
                OutlinedTextField(
                    value = burstTarget,
                    onValueChange = { burstTarget = it },
                    label = { Text(stringResource(R.string.tools_ping_host_hint)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(6.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    VoipCodec.entries.forEach { c ->
                        FilterChip(selected = selectedCodec == c, onClick = { selectedCodec = c }, label = { Text(c.label) })
                    }
                }
                Spacer(Modifier.height(8.dp))
                Button(
                    onClick = {
                        if (isBurstRunning) viewModel.stopBurstStressTest()
                        else viewModel.startBurstStressTest(burstTarget, selectedCodec)
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = if (isBurstRunning) ButtonDefaults.buttonColors(containerColor = SignalCritical) else ButtonDefaults.buttonColors()
                ) {
                    Text(if (isBurstRunning) stringResource(R.string.stop) else stringResource(R.string.tools_burst_run))
                }
                burst?.let { res ->
                    Spacer(Modifier.height(8.dp))
                    if (isBurstRunning) {
                        LinearProgressIndicator(progress = { (res.sent / 50f).coerceIn(0f, 1f) }, modifier = Modifier.fillMaxWidth())
                        Spacer(Modifier.height(6.dp))
                    }
                    BurstLatencyChart(samplesMs = res.samplesMs, p95Ms = res.p95Ms)
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MetricPill(
                            label = stringResource(R.string.tools_burst_mos),
                            value = "${"%.2f".format(Locale.US, res.mosScore)} / 4.5",
                            accent = if (res.mosScore >= 4.0) SignalExcellent else if (res.mosScore >= 3.5) SignalFair else SignalCritical,
                            modifier = Modifier.weight(1f)
                        )
                        MetricPill(
                            label = stringResource(R.string.tools_burst_rfactor),
                            value = "${"%.0f".format(Locale.US, res.rFactor)}",
                            accent = WifiCyan,
                            modifier = Modifier.weight(1f)
                        )
                        MetricPill(
                            label = stringResource(R.string.tools_burst_max_run),
                            value = "${res.maxBurstLossRun}",
                            accent = if (res.maxBurstLossRun > 0) SignalCritical else SignalExcellent,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = stringResource(
                            R.string.tools_burst_summary_fmt,
                            res.p50Ms?.let { "%.1f".format(Locale.US, it) } ?: "—",
                            res.p95Ms?.let { "%.1f".format(Locale.US, it) } ?: "—",
                            res.p99Ms?.let { "%.1f".format(Locale.US, it) } ?: "—",
                            "%.1f".format(Locale.US, res.lossPercent)
                        ),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        // #56: HTTP / HTTPS Timing Waterfall & TTFB Breakdown
        item {
            SectionCard(
                title = stringResource(R.string.tools_waterfall_title),
                subtitle = stringResource(R.string.tools_waterfall_subtitle),
                trailing = { Icon(Icons.Default.WaterDrop, contentDescription = null, tint = WifiCyan) }
            ) {
                OutlinedTextField(
                    value = waterfallUrl,
                    onValueChange = { waterfallUrl = it },
                    label = { Text(stringResource(R.string.tools_waterfall_url_hint)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(8.dp))
                FilledTonalButton(
                    onClick = { viewModel.measureHttpWaterfall(waterfallUrl) },
                    enabled = !isWaterfallRunning,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isWaterfallRunning) "…" else stringResource(R.string.tools_waterfall_run))
                }
                waterfall?.let { wf ->
                    Spacer(Modifier.height(8.dp))
                    if (wf.error != null) {
                        Text(wf.error, color = SignalCritical, style = MaterialTheme.typography.bodySmall)
                    } else {
                        HttpTimingWaterfallChart(result = wf)
                        Spacer(Modifier.height(6.dp))
                        val cachePart = if (wf.cacheHeader.isNotBlank()) {
                            " • ${stringResource(R.string.tools_waterfall_cache_fmt, wf.cacheHeader)}"
                        } else {
                            ""
                        }
                        Text(
                            text = stringResource(
                                R.string.tools_waterfall_summary_fmt,
                                wf.statusCode?.toString() ?: "—",
                                wf.tlsProtocol,
                                "%.1f".format(Locale.US, wf.totalMs),
                                wf.bytesReceived / 1024
                            ) + (if (wf.supportsHttp3AltSvc) " • HTTP/3 QUIC ✓" else "") + cachePart,
                            style = MaterialTheme.typography.labelSmall,
                            color = WifiCyan
                        )
                    }
                }
            }
        }

        // #57: NTPv4 Clock Drift & Stratum
        item {
            SectionCard(
                title = stringResource(R.string.tools_ntp_title),
                subtitle = stringResource(R.string.tools_ntp_subtitle),
                trailing = { Icon(Icons.Default.AccessTime, contentDescription = null, tint = SignalExcellent) }
            ) {
                OutlinedTextField(
                    value = ntpServer,
                    onValueChange = { ntpServer = it },
                    label = { Text(stringResource(R.string.tools_ntp_hint)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(8.dp))
                FilledTonalButton(
                    onClick = { viewModel.checkNtpClock(ntpServer) },
                    enabled = !isNtpRunning,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isNtpRunning) "…" else stringResource(R.string.tools_ntp_run))
                }
                ntp?.let { res ->
                    Spacer(Modifier.height(8.dp))
                    if (res.error != null) {
                        Text(res.error, color = SignalCritical, style = MaterialTheme.typography.bodySmall)
                    } else {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            MetricPill(
                                label = stringResource(R.string.tools_ntp_offset),
                                value = "${if (res.offsetMs >= 0) "+" else ""}${"%.1f".format(Locale.US, res.offsetMs)} ms",
                                accent = if (res.isDriftWarning) SignalCritical else SignalExcellent,
                                modifier = Modifier.weight(1f)
                            )
                            MetricPill(
                                label = stringResource(R.string.tools_ntp_stratum),
                                value = "S${res.stratum} (${res.referenceId})",
                                accent = WifiCyan,
                                modifier = Modifier.weight(1f)
                            )
                            MetricPill(
                                label = stringResource(R.string.tools_ntp_delay),
                                value = "${"%.1f".format(Locale.US, res.roundTripDelayMs)} ms",
                                accent = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.weight(1f)
                            )
                        }
                        if (res.isDriftWarning) {
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = stringResource(R.string.tools_ntp_drift_warn),
                                style = MaterialTheme.typography.labelSmall,
                                color = SignalCritical
                            )
                        }
                    }
                }
            }
        }

        // #58: BGP / ASN Prefix & RPKI ROA Inspector
        item {
            SectionCard(
                title = stringResource(R.string.tools_bgp_title),
                subtitle = stringResource(R.string.tools_bgp_subtitle),
                trailing = { Icon(Icons.Default.Public, contentDescription = null, tint = WifiCyan) }
            ) {
                OutlinedTextField(
                    value = bgpIp,
                    onValueChange = { bgpIp = it },
                    label = { Text(stringResource(R.string.tools_bgp_hint)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(8.dp))
                FilledTonalButton(
                    onClick = { viewModel.lookupBgpAsn(bgpIp) },
                    enabled = !isBgpRunning,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (isBgpRunning) "…" else stringResource(R.string.tools_bgp_run))
                }
                bgp?.let { info ->
                    Spacer(Modifier.height(8.dp))
                    if (info.error != null) {
                        Text(info.error, color = SignalCritical, style = MaterialTheme.typography.bodySmall)
                    } else {
                        val rpkiColor = when (info.rpkiStatus) {
                            RpkiStatus.VALID -> SignalExcellent
                            RpkiStatus.INVALID -> SignalCritical
                            RpkiStatus.UNKNOWN -> SignalFair
                        }
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            MetricPill("ASN", info.asn.ifBlank { "—" }, WifiCyan, Modifier.weight(1f))
                            MetricPill("RPKI", info.rpkiStatus.name, rpkiColor, Modifier.weight(1f))
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = stringResource(R.string.tools_bgp_prefix_fmt, info.prefix.ifBlank { "—" }) +
                                if (info.holder.isNotBlank()) " • ${info.holder}" else "",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}

/**
 * Feature #59 (embedded in Utilities tab):
 * IPv6 Dual-Stack CIDR, Modified EUI-64 MAC->IPv6 & TCP BDP / Window Scale Calculator.
 */
@Composable
fun Ipv6AndBdpCalculatorCard(viewModel: MainViewModel) {
    val ipv6 by viewModel.ipv6CidrInfo.collectAsStateWithLifecycle()
    val eui64 by viewModel.eui64Ipv6.collectAsStateWithLifecycle()
    val bdp by viewModel.tcpBdpResult.collectAsStateWithLifecycle()

    var ipv6Input by remember { mutableStateOf("2001:db8:abcd::1/64") }
    var macInput by remember { mutableStateOf("AA:BB:CC:DD:EE:FF") }
    var bwInput by remember { mutableStateOf("500") }
    var rttInput by remember { mutableStateOf("25") }

    SectionCard(
        title = stringResource(R.string.tools_ipv6_title),
        subtitle = stringResource(R.string.tools_ipv6_subtitle),
        trailing = { Icon(Icons.Default.Calculate, contentDescription = null, tint = WifiCyan) }
    ) {
        // 1. IPv6 CIDR
        OutlinedTextField(
            value = ipv6Input,
            onValueChange = { ipv6Input = it },
            label = { Text(stringResource(R.string.tools_ipv6_hint)) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(6.dp))
        FilledTonalButton(
            onClick = { viewModel.calculateIpv6Cidr(ipv6Input) },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(stringResource(R.string.tools_ipv6_calc), maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        ipv6?.let { v6 ->
            Spacer(Modifier.height(6.dp))
            Text(
                text = stringResource(R.string.tools_ipv6_prefix_fmt, v6.networkPrefix, v6.slash64SubnetsDisplay),
                style = MaterialTheme.typography.bodySmall,
                color = SignalExcellent
            )
            Text(
                text = stringResource(R.string.tools_ipv6_scope_fmt, v6.addressScope),
                style = MaterialTheme.typography.labelSmall,
                color = WifiCyan
            )
            Text(
                text = stringResource(R.string.tools_ipv6_range_fmt, v6.firstAddress, v6.lastAddress),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        Spacer(Modifier.height(10.dp))

        // 2. Modified EUI-64
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = macInput,
                onValueChange = { macInput = it },
                label = { Text(stringResource(R.string.tools_eui64_mac_hint)) },
                singleLine = true,
                modifier = Modifier.weight(1.5f)
            )
            FilledTonalButton(
                onClick = { viewModel.calculateEui64(macInput, "fe80::") },
                modifier = Modifier.weight(1f)
            ) {
                Text(stringResource(R.string.tools_eui64_btn), maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        eui64?.let { addr ->
            Spacer(Modifier.height(4.dp))
            Text("EUI-64: $addr", style = MaterialTheme.typography.labelSmall, color = SignalExcellent)
        }

        Spacer(Modifier.height(10.dp))

        // 3. TCP BDP & Optimal Window Scale
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = bwInput,
                onValueChange = { bwInput = it },
                label = { Text(stringResource(R.string.tools_bdp_bw_hint)) },
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
            OutlinedTextField(
                value = rttInput,
                onValueChange = { rttInput = it },
                label = { Text(stringResource(R.string.tools_bdp_rtt_hint)) },
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
        }
        Spacer(Modifier.height(6.dp))
        Button(
            onClick = { viewModel.calculateTcpBdp(bwInput, rttInput) },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(stringResource(R.string.tools_bdp_calc), maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        bdp?.let { b ->
            Spacer(Modifier.height(8.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                MetricPill(
                    label = stringResource(R.string.tools_bdp_bdp),
                    value = "${"%.0f".format(Locale.US, b.bdpKilobytes)} KB",
                    accent = WifiCyan,
                    modifier = Modifier.weight(1f)
                )
                MetricPill(
                    label = stringResource(R.string.tools_bdp_window),
                    value = "${b.recommendedWindowKb} KB (WS ${b.windowScaleShift})",
                    accent = SignalExcellent,
                    modifier = Modifier.weight(1.2f)
                )
                MetricPill(
                    label = stringResource(R.string.tools_bdp_cap64),
                    value = "${"%.1f".format(Locale.US, b.maxThroughputAt64KbMbps)} Mbps",
                    accent = SignalFair,
                    modifier = Modifier.weight(1f)
                )
            }
        }
    }
}
