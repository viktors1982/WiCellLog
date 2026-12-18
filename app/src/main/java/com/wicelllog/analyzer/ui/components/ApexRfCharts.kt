package com.wicelllog.analyzer.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.unit.dp
import com.wicelllog.analyzer.data.local.SecurityAuditHistoryEntity
import com.wicelllog.analyzer.data.model.HappyEyeballsResult
import com.wicelllog.analyzer.data.model.ResponsivenessRpmResult
import com.wicelllog.analyzer.ui.theme.SignalCritical
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.WifiCyan
import java.util.Locale

/**
 * Feature #94: Compose Canvas Security Score Trend Sparkline (0..100) for Room v4 Audit History.
 */
@Composable
fun SecurityScoreTrendChart(
    audits: List<SecurityAuditHistoryEntity>,
    modifier: Modifier = Modifier
) {
    val ordered = audits.take(24).reversed()
    val gridColor = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.45f)
    Canvas(
        modifier = modifier
            .fillMaxWidth()
            .height(92.dp)
    ) {
        val w = size.width
        val h = size.height
        val pad = 8f
        val plotH = h - pad * 2

        // Reference threshold lines at 80 (good) and 50 (warning)
        val y80 = pad + plotH * 0.2f
        val y50 = pad + plotH * 0.5f
        drawLine(gridColor, Offset(0f, y80), Offset(w, y80), strokeWidth = 1f)
        drawLine(gridColor, Offset(0f, y50), Offset(w, y50), strokeWidth = 1f)

        if (ordered.isEmpty()) return@Canvas
        val path = Path()
        val pts = ordered.mapIndexed { idx, a ->
            val x = if (ordered.size == 1) w / 2f else pad + (w - pad * 2) * (idx.toFloat() / (ordered.size - 1))
            val y = pad + plotH * (1f - (a.score.coerceIn(0, 100) / 100f))
            Offset(x, y)
        }
        pts.forEachIndexed { idx, pt ->
            if (idx == 0) path.moveTo(pt.x, pt.y) else path.lineTo(pt.x, pt.y)
        }
        if (pts.size >= 2) {
            drawPath(path, color = WifiCyan, style = Stroke(width = 3f, cap = StrokeCap.Round))
        }
        ordered.forEachIndexed { idx, a ->
            val c = when {
                a.score >= 80 -> SignalExcellent
                a.score >= 55 -> SignalFair
                else -> SignalCritical
            }
            drawCircle(c, radius = 5f, center = pts[idx])
        }
    }
}

/**
 * Feature #83: Side-by-side IPv4 vs IPv6 TCP / TLS / HTTP TTFB stacked bar comparison chart.
 */
@Composable
fun HappyEyeballsCompareBars(
    result: HappyEyeballsResult,
    modifier: Modifier = Modifier
) {
    val maxTotal = maxOf(
        result.ipv4?.totalMs ?: 0.0,
        result.ipv6?.totalMs ?: 0.0,
        10.0
    ).toFloat()

    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        listOf("IPv4" to result.ipv4, "IPv6" to result.ipv6).forEach { (label, timing) ->
            val total = timing?.totalMs
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(
                    text = "$label (${timing?.ipAddress ?: "—"})",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = if (timing?.reachable == true && total != null) {
                        "${"%.1f".format(Locale.US, total)} ms"
                    } else {
                        timing?.error ?: "N/A"
                    },
                    style = MaterialTheme.typography.labelSmall,
                    color = if (timing?.reachable == true) SignalExcellent else SignalCritical
                )
            }
            val trackColor = MaterialTheme.colorScheme.surfaceVariant
            Canvas(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(14.dp)
            ) {
                drawRoundRect(trackColor, cornerRadius = CornerRadius(6f, 6f))
                if (timing?.reachable == true) {
                    val tcp = (timing.tcpConnectMs ?: 0.0).toFloat() / maxTotal * size.width
                    val tls = (timing.tlsHandshakeMs ?: 0.0).toFloat() / maxTotal * size.width
                    val ttfb = (timing.httpTtfbMs ?: 0.0).toFloat() / maxTotal * size.width
                    drawRect(WifiCyan, topLeft = Offset(0f, 0f), size = Size(tcp.coerceAtLeast(2f), size.height))
                    drawRect(SignalExcellent, topLeft = Offset(tcp, 0f), size = Size(tls.coerceAtLeast(2f), size.height))
                    drawRect(SignalFair, topLeft = Offset(tcp + tls, 0f), size = Size(ttfb.coerceAtLeast(2f), size.height))
                }
            }
        }
        Spacer(Modifier.height(2.dp))
        Text(
            text = "■ TCP   ■ TLS   ■ HTTP TTFB",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

/**
 * Feature #82: RFC 9657 Working-Conditions RPM Semi-Circular Gauge.
 */
@Composable
fun RpmResponsivenessGauge(
    result: ResponsivenessRpmResult,
    modifier: Modifier = Modifier
) {
    val trackColor = MaterialTheme.colorScheme.surfaceVariant
    val sweepFraction = (result.workingRpm.coerceIn(0, 1800) / 1800f)
    val arcColor: Color = when {
        result.workingRpm >= 1000 -> SignalExcellent
        result.workingRpm >= 300 -> SignalFair
        else -> SignalCritical
    }
    Canvas(
        modifier = modifier
            .fillMaxWidth()
            .height(78.dp)
    ) {
        val stroke = 14f
        val diameter = minOf(size.width * 0.55f, size.height * 1.65f)
        val topLeft = Offset((size.width - diameter) / 2f, 8f)
        val arcSize = Size(diameter, diameter)
        drawArc(
            color = trackColor,
            startAngle = 180f,
            sweepAngle = 180f,
            useCenter = false,
            topLeft = topLeft,
            size = arcSize,
            style = Stroke(width = stroke, cap = StrokeCap.Round)
        )
        drawArc(
            color = arcColor,
            startAngle = 180f,
            sweepAngle = 180f * sweepFraction,
            useCenter = false,
            topLeft = topLeft,
            size = arcSize,
            style = Stroke(width = stroke, cap = StrokeCap.Round)
        )
    }
}
