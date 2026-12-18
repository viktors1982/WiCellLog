package com.wicelllog.analyzer.ui.logs

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CloudUpload
import androidx.compose.material.icons.filled.Compare
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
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
import com.wicelllog.analyzer.domain.UltraRfAndCalcEngine
import com.wicelllog.analyzer.ui.MainViewModel
import com.wicelllog.analyzer.ui.components.MetricPill
import com.wicelllog.analyzer.ui.components.SectionCard
import com.wicelllog.analyzer.ui.theme.SignalCritical
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.WifiCyan
import java.util.Locale

/**
 * Feature #64: Room-Persisted Before / After Network Baseline Snapshots & Diff Comparator.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun BaselineSnapshotsCard(viewModel: MainViewModel) {
    val snapshots by viewModel.networkSnapshots.collectAsStateWithLifecycle()
    var labelInput by remember { mutableStateOf("") }
    var beforeId by remember { mutableStateOf<Long?>(null) }
    var afterId by remember { mutableStateOf<Long?>(null) }

    val beforeSnap = snapshots.firstOrNull { it.id == beforeId } ?: snapshots.getOrNull(1)
    val afterSnap = snapshots.firstOrNull { it.id == afterId } ?: snapshots.getOrNull(0)
    val diff = remember(beforeSnap, afterSnap) {
        if (beforeSnap != null && afterSnap != null && beforeSnap.id != afterSnap.id) {
            UltraRfAndCalcEngine.computeSnapshotDiff(beforeSnap, afterSnap)
        } else {
            null
        }
    }

    SectionCard(
        title = stringResource(R.string.logs_snapshot_title),
        subtitle = stringResource(R.string.logs_snapshot_subtitle),
        trailing = { Icon(Icons.Default.Compare, contentDescription = null, tint = SignalExcellent) }
    ) {
        OutlinedTextField(
            value = labelInput,
            onValueChange = { labelInput = it },
            label = { Text(stringResource(R.string.logs_snapshot_label_hint)) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(8.dp))
        Button(
            onClick = {
                viewModel.saveBaselineSnapshot(labelInput)
                labelInput = ""
            },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(stringResource(R.string.logs_snapshot_save))
        }

        if (diff != null) {
            Spacer(Modifier.height(10.dp))
            Text(
                text = stringResource(R.string.logs_snapshot_diff_title, diff.beforeLabel, diff.afterLabel),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = WifiCyan
            )
            Spacer(Modifier.height(6.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                MetricPill(
                    label = "Δ Wi-Fi",
                    value = diff.wifiRssiDeltaDb?.let { "${if (it >= 0) "+" else ""}$it dB" } ?: "—",
                    accent = if ((diff.wifiRssiDeltaDb ?: 0) >= 0) SignalExcellent else SignalCritical,
                    modifier = Modifier.weight(1f)
                )
                MetricPill(
                    label = "Δ Ping",
                    value = diff.pingDeltaMs?.let { "${if (it >= 0) "+" else ""}${"%.1f".format(Locale.US, it)} ms" } ?: "—",
                    accent = if ((diff.pingDeltaMs ?: 0.0) <= 0.0) SignalExcellent else SignalCritical,
                    modifier = Modifier.weight(1f)
                )
                MetricPill(
                    label = "Δ DL",
                    value = diff.downloadDeltaMbps?.let { "${if (it >= 0) "+" else ""}${"%.1f".format(Locale.US, it)} Mbps" } ?: "—",
                    accent = if ((diff.downloadDeltaMbps ?: 0.0) >= 0.0) SignalExcellent else SignalCritical,
                    modifier = Modifier.weight(1f)
                )
            }
            Spacer(Modifier.height(6.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                MetricPill(
                    label = stringResource(R.string.logs_snapshot_delta_cell),
                    value = diff.cellRsrpDeltaDb?.let { "${if (it >= 0) "+" else ""}$it dB" } ?: "—",
                    accent = if ((diff.cellRsrpDeltaDb ?: 0) >= 0) SignalExcellent else SignalCritical,
                    modifier = Modifier.weight(1f)
                )
                MetricPill(
                    label = stringResource(R.string.logs_snapshot_delta_ul),
                    value = diff.uploadDeltaMbps?.let { "${if (it >= 0) "+" else ""}${"%.1f".format(Locale.US, it)} Mbps" } ?: "—",
                    accent = if ((diff.uploadDeltaMbps ?: 0.0) >= 0.0) SignalExcellent else SignalCritical,
                    modifier = Modifier.weight(1f)
                )
                MetricPill(
                    label = stringResource(R.string.logs_snapshot_delta_score),
                    value = "${if (diff.scoreDelta >= 0) "+" else ""}${diff.scoreDelta}",
                    accent = if (diff.scoreDelta >= 0) SignalExcellent else SignalCritical,
                    modifier = Modifier.weight(1f)
                )
            }
        }

        if (snapshots.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            snapshots.take(8).forEach { snap ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 3.dp)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(snap.label, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                            Text(
                                text = stringResource(
                                    R.string.logs_snapshot_row_fmt,
                                    snap.wifiRssiDbm?.toString() ?: "—",
                                    snap.cellRsrpDbm?.toString() ?: "—",
                                    snap.overallScore
                                ),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                FilterChip(
                                    selected = beforeSnap?.id == snap.id,
                                    onClick = { beforeId = snap.id },
                                    label = { Text(stringResource(R.string.logs_snapshot_before)) }
                                )
                                FilterChip(
                                    selected = afterSnap?.id == snap.id,
                                    onClick = { afterId = snap.id },
                                    label = { Text(stringResource(R.string.logs_snapshot_after)) }
                                )
                            }
                        }
                        IconButton(onClick = { viewModel.deleteBaselineSnapshot(snap.id) }) {
                            Icon(Icons.Default.Delete, contentDescription = stringResource(R.string.delete), modifier = Modifier.size(18.dp))
                        }
                    }
                }
            }
        }
    }
}

/**
 * Feature #66: Strictly Opt-In Homelab / Home Assistant / Grafana Webhook Snapshot Pusher.
 */
@Composable
fun HomelabWebhookCard(viewModel: MainViewModel) {
    val result by viewModel.webhookResult.collectAsStateWithLifecycle()
    val isPushing by viewModel.isPushingWebhook.collectAsStateWithLifecycle()
    var urlInput by remember { mutableStateOf("") }

    SectionCard(
        title = stringResource(R.string.logs_webhook_title),
        subtitle = stringResource(R.string.logs_webhook_subtitle),
        trailing = { Icon(Icons.Default.CloudUpload, contentDescription = null, tint = WifiCyan) }
    ) {
        OutlinedTextField(
            value = urlInput,
            onValueChange = { urlInput = it },
            label = { Text(stringResource(R.string.logs_webhook_url_hint)) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(8.dp))
        FilledTonalButton(
            onClick = { viewModel.pushHomelabWebhookSnapshot(urlInput) },
            enabled = !isPushing && urlInput.isNotBlank(),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(if (isPushing) "…" else stringResource(R.string.logs_webhook_send))
        }
        result?.let { res ->
            Spacer(Modifier.height(6.dp))
            Text(
                text = if (res.success) {
                    stringResource(R.string.logs_webhook_ok, res.httpCode ?: 200)
                } else {
                    res.error ?: stringResource(R.string.logs_webhook_failed)
                },
                style = MaterialTheme.typography.bodySmall,
                color = if (res.success) SignalExcellent else SignalFair
            )
        }
    }
}
