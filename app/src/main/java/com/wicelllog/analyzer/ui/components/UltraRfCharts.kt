package com.wicelllog.analyzer.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.model.HttpWaterfallResult
import com.wicelllog.analyzer.ui.theme.CellularViolet
import com.wicelllog.analyzer.ui.theme.SignalCritical
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.SpectrumGold
import com.wicelllog.analyzer.ui.theme.WifiCyan
import java.util.Locale

/**
 * Feature #56: Stacked HTTP / HTTPS Connection Timing Waterfall Bar Chart
 * visualizing DNS, TCP connect, TLS handshake, TTFB wait, and Transfer transfer time.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun HttpTimingWaterfallChart(
    result: HttpWaterfallResult,
    modifier: Modifier = Modifier
) {
    val total = result.totalMs.coerceAtLeast(1.0)
    val transferLabel = stringResource(R.string.tools_waterfall_transfer)
    val phases = listOf(
        Triple("DNS", result.dnsMs, WifiCyan),
        Triple("TCP", result.tcpMs, SignalExcellent),
        Triple("TLS", result.tlsMs, CellularViolet),
        Triple("TTFB", result.ttfbMs, SpectrumGold),
        Triple(transferLabel, result.transferMs, SignalFair)
    )

    Column(modifier = modifier.fillMaxWidth()) {
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            phases.forEach { (name, ms, color) ->
                LegendDot(color = color, label = "$name ${"%.1f".format(Locale.US, ms)}ms")
            }
        }
        Spacer(Modifier.height(8.dp))
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(26.dp)
                .clip(RoundedCornerShape(8.dp))
                .background(MaterialTheme.colorScheme.surfaceContainerLow)
        ) {
            var x = 0f
            val w = size.width
            val h = size.height
            for ((_, ms, color) in phases) {
                if (ms <= 0.0 || x >= w) continue
                val segW = ((ms / total) * w).toFloat().coerceAtLeast(3f).coerceAtMost(w - x)
                drawRoundRect(
                    color = color,
                    topLeft = Offset(x, 0f),
                    size = Size(segW, h),
                    cornerRadius = CornerRadius(4f, 4f)
                )
                x += segW
            }
        }
    }
}

/**
 * Feature #55: Burst Stress Packet Latency & Loss Spike Bar Chart with P95 dashed reference line.
 */
@Composable
fun BurstLatencyChart(
    samplesMs: List<Double?>,
    p95Ms: Double?,
    modifier: Modifier = Modifier
) {
    if (samplesMs.isEmpty()) return
    val maxVal = (samplesMs.filterNotNull().maxOrNull() ?: 50.0).coerceAtLeast(20.0)
    val gridColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)

    Canvas(
        modifier = modifier
            .fillMaxWidth()
            .height(110.dp)
            .clip(RoundedCornerShape(10.dp))
            .background(MaterialTheme.colorScheme.surfaceContainerLow)
            .padding(horizontal = 8.dp, vertical = 8.dp)
    ) {
        val w = size.width
        val h = size.height
        val count = samplesMs.size.coerceAtLeast(1)
        val slotW = w / count.toFloat()
        val barW = (slotW * 0.72f).coerceAtLeast(2f)

        drawLine(gridColor, Offset(0f, h * 0.5f), Offset(w, h * 0.5f), strokeWidth = 1f)

        samplesMs.forEachIndexed { idx, rtt ->
            val x = idx * slotW + (slotW - barW) / 2f
            if (rtt == null) {
                // Full-height red bar indicates dropped packet
                drawRect(
                    color = SignalCritical.copy(alpha = 0.75f),
                    topLeft = Offset(x, 0f),
                    size = Size(barW, h)
                )
            } else {
                val norm = (rtt / maxVal).toFloat().coerceIn(0.05f, 1f)
                val barH = norm * h
                val barColor = when {
                    p95Ms != null && rtt >= p95Ms -> SignalFair
                    rtt <= 35.0 -> SignalExcellent
                    else -> WifiCyan
                }
                drawRect(
                    color = barColor,
                    topLeft = Offset(x, h - barH),
                    size = Size(barW, barH)
                )
            }
        }

        if (p95Ms != null && p95Ms > 0.0) {
            val y95 = h * (1f - (p95Ms / maxVal).toFloat().coerceIn(0.05f, 0.98f))
            drawLine(
                color = Color(0xFFFBBF24),
                start = Offset(0f, y95),
                end = Offset(w, y95),
                strokeWidth = 2f,
                pathEffect = PathEffect.dashPathEffect(floatArrayOf(10f, 6f), 0f)
            )
        }
    }
}
