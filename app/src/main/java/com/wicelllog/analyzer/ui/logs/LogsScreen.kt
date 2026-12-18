package com.wicelllog.analyzer.ui.logs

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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.ui.MainViewModel
import com.wicelllog.analyzer.ui.components.SectionCard
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.WifiCyan
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun LogsScreen(viewModel: MainViewModel) {
    val context = LocalContext.current
    val configuration = LocalConfiguration.current
    val activeLocale = remember(configuration) {
        configuration.locales.takeIf { !it.isEmpty }?.get(0) ?: Locale.getDefault()
    }
    val sessions by viewModel.sessions.collectAsStateWithLifecycle()
    val events by viewModel.recentEvents.collectAsStateWithLifecycle()
    val sessionFmt = remember(activeLocale) { SimpleDateFormat("MMM dd, HH:mm", activeLocale) }
    val eventFmt = remember { SimpleDateFormat("MM-dd HH:mm:ss", Locale.US) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Multi-Format Export Card
        item {
            SectionCard(
                title = stringResource(R.string.logs_title),
                subtitle = stringResource(R.string.logs_export_subtitle),
                trailing = { Icon(Icons.Default.Share, contentDescription = null, tint = WifiCyan) }
            ) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilledTonalButton(
                        onClick = { viewModel.exportAndShare(context, "csv") },
                        modifier = Modifier.weight(1f)
                    ) { Text(stringResource(R.string.logs_export_csv), maxLines = 1, overflow = TextOverflow.Ellipsis) }
                    FilledTonalButton(
                        onClick = { viewModel.exportAndShare(context, "json") },
                        modifier = Modifier.weight(1f)
                    ) { Text(stringResource(R.string.logs_export_json), maxLines = 1, overflow = TextOverflow.Ellipsis) }
                }
                Spacer(Modifier.height(8.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { viewModel.exportAndShare(context, "geojson") },
                        modifier = Modifier.weight(1f)
                    ) { Text(stringResource(R.string.logs_export_geojson), maxLines = 1, overflow = TextOverflow.Ellipsis) }
                    OutlinedButton(
                        onClick = { viewModel.exportAndShare(context, "kml") },
                        modifier = Modifier.weight(1f)
                    ) { Text(stringResource(R.string.logs_export_kml), maxLines = 1, overflow = TextOverflow.Ellipsis) }
                }
                Spacer(Modifier.height(8.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { viewModel.exportAndShare(context, "wigle") },
                        modifier = Modifier.weight(1f)
                    ) { Text(stringResource(R.string.logs_export_wigle), maxLines = 1, overflow = TextOverflow.Ellipsis) }
                    FilledTonalButton(
                        onClick = { viewModel.shareDiagnosticReport(context) },
                        modifier = Modifier.weight(1f)
                    ) { Text(stringResource(R.string.logs_export_report), maxLines = 1, overflow = TextOverflow.Ellipsis) }
                }
                Spacer(Modifier.height(8.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { viewModel.exportAndShareLanInventoryCsv(context) },
                        modifier = Modifier.weight(1f)
                    ) { Text(stringResource(R.string.logs_export_lan_csv), maxLines = 1, overflow = TextOverflow.Ellipsis) }
                    OutlinedButton(
                        onClick = { viewModel.shareHomelabJsonSnapshot(context) },
                        modifier = Modifier.weight(1f)
                    ) { Text(stringResource(R.string.logs_homelab_share_json), maxLines = 1, overflow = TextOverflow.Ellipsis) }
                }
            }
        }

        // Feature #64: Before / After Network Optimization Baseline Snapshots
        item {
            BaselineSnapshotsCard(viewModel = viewModel)
        }

        // Feature #94: Room v4 Persistent Security Audit History & Score Trend
        item {
            SecurityAuditHistoryCard(viewModel = viewModel)
        }

        // Feature #66: Strictly Opt-In Homelab / Home Assistant Webhook Pusher
        item {
            HomelabWebhookCard(viewModel = viewModel)
        }

        // Recorded Drive-Test Sessions
        item {
            Text(
                text = "${stringResource(R.string.logs_sessions)} (${sessions.size})",
                style = MaterialTheme.typography.titleMedium
            )
        }

        if (sessions.isEmpty()) {
            item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
                    Text(
                        text = stringResource(R.string.logs_no_sessions),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(14.dp)
                    )
                }
            }
        } else {
            items(sessions, key = { it.id }) { session ->
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
                    Column(Modifier.padding(12.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(session.name, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                                Text(
                                    text = pluralStringResource(
                                        R.plurals.logs_session_meta,
                                        session.sampleCount,
                                        sessionFmt.format(Date(session.startedAtMs)),
                                        session.sampleCount
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            IconButton(onClick = { viewModel.exportAndShare(context, "kml", session.id) }) {
                                Icon(Icons.Default.Share, contentDescription = stringResource(R.string.logs_share_kml), modifier = Modifier.size(18.dp))
                            }
                            IconButton(onClick = { viewModel.deleteSession(session.id) }) {
                                Icon(Icons.Default.Delete, contentDescription = stringResource(R.string.delete), modifier = Modifier.size(18.dp))
                            }
                        }
                        Text(
                            text = stringResource(
                                R.string.logs_session_stats,
                                session.avgCellRsrpDbm?.toString() ?: "—",
                                session.minCellRsrpDbm?.toString() ?: "—",
                                session.avgWifiRssiDbm?.toString() ?: "—"
                            ),
                            style = MaterialTheme.typography.labelSmall,
                            color = SignalExcellent
                        )
                    }
                }
            }
        }

        // RF Handoff & Roaming Event Log
        item {
            Text(
                text = "${stringResource(R.string.logs_events)} (${events.size})",
                style = MaterialTheme.typography.titleMedium
            )
        }

        items(events.take(40), key = { it.id }) { ev ->
            val timeStr = eventFmt.format(Date(ev.timestampMs))
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = ev.title,
                            style = MaterialTheme.typography.titleSmall,
                            color = if (ev.category == "SIGNAL_DROP") SignalFair else MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = ev.details,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Text(timeStr, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}
