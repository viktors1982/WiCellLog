package com.wicelllog.analyzer.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.model.PingSample
import com.wicelllog.analyzer.data.model.SignalGrade
import com.wicelllog.analyzer.data.model.SignalPoint
import com.wicelllog.analyzer.data.model.WifiBand
import com.wicelllog.analyzer.data.model.WifiScanAp
import com.wicelllog.analyzer.ui.theme.CellularViolet
import com.wicelllog.analyzer.ui.theme.SignalCritical
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.SignalGood
import com.wicelllog.analyzer.ui.theme.SignalWeak
import com.wicelllog.analyzer.ui.theme.SpectrumGold
import com.wicelllog.analyzer.ui.theme.WifiCyan
import kotlin.math.cos
import kotlin.math.sin

fun signalColorForDbm(dbm: Int?, isCell: Boolean = false): Color {
    if (dbm == null || dbm <= -135) return SignalCritical
    return if (isCell) {
        when {
            dbm >= -85 -> SignalExcellent
            dbm >= -95 -> SignalGood
            dbm >= -105 -> SignalFair
            dbm >= -115 -> SignalWeak
            else -> SignalCritical
        }
    } else {
        when {
            dbm >= -55 -> SignalExcellent
            dbm >= -67 -> SignalGood
            dbm >= -75 -> SignalFair
            dbm >= -85 -> SignalWeak
            else -> SignalCritical
        }
    }
}

fun gradeColor(grade: SignalGrade): Color = when (grade) {
    SignalGrade.A_PLUS -> SignalExcellent
    SignalGrade.A -> SignalGood
    SignalGrade.B -> SignalFair
    SignalGrade.C -> SignalWeak
    SignalGrade.D -> SignalCritical
}

@Composable
fun GradeBadge(grade: SignalGrade, modifier: Modifier = Modifier) {
    val c = gradeColor(grade)
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(8.dp))
            .background(c.copy(alpha = 0.16f))
            .border(1.dp, c.copy(alpha = 0.55f), RoundedCornerShape(8.dp))
            .padding(horizontal = 8.dp, vertical = 3.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = grade.label,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.Bold,
            color = c
        )
    }
}

@Composable
fun MetricPill(label: String, value: String, accent: Color = MaterialTheme.colorScheme.primary, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
            .padding(horizontal = 10.dp, vertical = 7.dp)
    ) {
        Text(text = label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(2.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            color = accent,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun SectionCard(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    trailing: (@Composable () -> Unit)? = null,
    content: @Composable () -> Unit
) {
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.35f))
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(text = title, style = MaterialTheme.typography.titleMedium)
                    if (!subtitle.isNullOrBlank()) {
                        Text(
                            text = subtitle,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                trailing?.invoke()
            }
            Spacer(Modifier.height(10.dp))
            content()
        }
    }
}

/**
 * Custom Canvas Wi-Fi Channel Spectrum Graph supporting 2.4 GHz, 5 GHz, and 6 GHz (up to 320 MHz).
 * Draws overlapping RF parabolic/trapezoidal lobes colored per AP with SSID labels.
 */
@Composable
fun WifiSpectrumGraph(
    aps: List<WifiScanAp>,
    band: WifiBand,
    modifier: Modifier = Modifier
) {
    val bandAps = aps.filter { it.band == band }.take(18)
    val palette = listOf(
        SignalExcellent, WifiCyan, CellularViolet, SpectrumGold,
        SignalWeak, Color(0xFFF472B6), Color(0xFF34D399), Color(0xFF60A5FA)
    )
    val gridColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.3f)
    val textColor = MaterialTheme.colorScheme.onSurfaceVariant
    val hiddenLabel = stringResource(R.string.wifi_hidden_short)

    val (minFreq, maxFreq, tickChannels) = when (band) {
        WifiBand.BAND_2_4_GHZ -> Triple(2400f, 2495f, listOf(1, 3, 6, 9, 11, 13))
        WifiBand.BAND_5_GHZ -> Triple(5150f, 5895f, listOf(36, 48, 64, 100, 120, 140, 149, 165))
        WifiBand.BAND_6_GHZ -> Triple(5925f, 7125f, listOf(5, 37, 69, 101, 133, 165, 197, 229))
        WifiBand.UNKNOWN -> Triple(2400f, 2495f, listOf(1, 6, 11))
    }

    Canvas(
        modifier = modifier
            .fillMaxWidth()
            .height(215.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(MaterialTheme.colorScheme.surfaceContainerLow)
            .padding(top = 14.dp, bottom = 26.dp, start = 36.dp, end = 12.dp)
    ) {
        val w = size.width
        val h = size.height
        val minDbm = -100f
        val maxDbm = -25f

        fun freqToX(freqMhz: Float): Float =
            ((freqMhz - minFreq) / (maxFreq - minFreq)).coerceIn(0f, 1f) * w

        fun dbmToY(dbm: Float): Float {
            val norm = ((dbm - minDbm) / (maxDbm - minDbm)).coerceIn(0f, 1f)
            return h * (1f - norm)
        }

        val axisTextPx = 9.5.sp.toPx()
        val apTextPx = 9.sp.toPx()
        val leftLabelX = -32.dp.toPx()
        val bottomLabelY = h + 16.dp.toPx()

        val labelPaint = android.graphics.Paint().apply {
            isAntiAlias = true
            color = android.graphics.Color.argb(
                210,
                (textColor.red * 255).toInt(),
                (textColor.green * 255).toInt(),
                (textColor.blue * 255).toInt()
            )
            textSize = axisTextPx
        }

        // Horizontal dBm grid lines
        listOf(-30, -50, -70, -90).forEach { dbm ->
            val y = dbmToY(dbm.toFloat())
            drawLine(gridColor, Offset(0f, y), Offset(w, y), strokeWidth = 1f)
            drawContext.canvas.nativeCanvas.drawText("$dbm", leftLabelX, y + axisTextPx * 0.35f, labelPaint)
        }

        // Channel tick marks along X-axis
        tickChannels.forEach { ch ->
            val f = when (band) {
                WifiBand.BAND_2_4_GHZ -> 2407f + ch * 5f
                WifiBand.BAND_5_GHZ -> 5000f + ch * 5f
                WifiBand.BAND_6_GHZ -> 5950f + ch * 5f
                WifiBand.UNKNOWN -> 2412f
            }
            val x = freqToX(f)
            drawLine(gridColor, Offset(x, 0f), Offset(x, h), strokeWidth = 1f)
            val tickText = "Ch$ch"
            val tickWidth = labelPaint.measureText(tickText)
            val tickX = (x - tickWidth / 2f).coerceIn(0f, (w - tickWidth).coerceAtLeast(0f))
            drawContext.canvas.nativeCanvas.drawText(tickText, tickX, bottomLabelY, labelPaint)
        }

        // Draw parabolic/trapezoidal RF lobes for each AP
        bandAps.forEachIndexed { idx, ap ->
            val baseColor = if (ap.isConnected) SignalExcellent else palette[idx % palette.size]
            val centerFreq = (if (ap.centerFreq0Mhz > 0) ap.centerFreq0Mhz else ap.frequencyMhz).toFloat()
            val halfWidth = (ap.channelWidthMhz.coerceAtLeast(20) / 2f)
            val leftX = freqToX(centerFreq - halfWidth)
            val rightX = freqToX(centerFreq + halfWidth)
            val topLeftX = freqToX(centerFreq - halfWidth * 0.55f)
            val topRightX = freqToX(centerFreq + halfWidth * 0.55f)
            val peakY = dbmToY(ap.rssiDbm.toFloat())

            val path = Path().apply {
                moveTo(leftX, h)
                cubicTo(leftX, peakY, topLeftX, peakY, (topLeftX + topRightX) / 2f, peakY)
                cubicTo(topRightX, peakY, rightX, peakY, rightX, h)
                close()
            }

            drawPath(
                path = path,
                brush = Brush.verticalGradient(
                    colors = listOf(baseColor.copy(alpha = 0.28f), baseColor.copy(alpha = 0.03f)),
                    startY = peakY,
                    endY = h
                )
            )
            drawPath(
                path = path,
                color = baseColor,
                style = Stroke(width = if (ap.isConnected) 3.5f else 2f, cap = StrokeCap.Round)
            )

            // SSID label at lobe apex
            val apPaint = android.graphics.Paint().apply {
                isAntiAlias = true
                color = android.graphics.Color.argb(
                    240,
                    (baseColor.red * 255).toInt(),
                    (baseColor.green * 255).toInt(),
                    (baseColor.blue * 255).toInt()
                )
                textSize = apTextPx
                isFakeBoldText = ap.isConnected
            }
            val label = (ap.ssid.ifBlank { hiddenLabel }).take(14)
            val labelWidth = apPaint.measureText(label)
            val cx = ((leftX + rightX) / 2f - labelWidth / 2f).coerceIn(0f, (w - labelWidth).coerceAtLeast(0f))
            drawContext.canvas.nativeCanvas.drawText(label, cx, (peakY - 4.dp.toPx()).coerceAtLeast(apTextPx), apPaint)
        }
    }
}

/**
 * Dual-line real-time signal timeline chart (Cyan = Wi-Fi dBm, Violet/Green = Cellular dBm).
 */
@Composable
fun DualSignalWaveformChart(
    points: List<SignalPoint>,
    modifier: Modifier = Modifier
) {
    val gridColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.28f)
    Column(modifier = modifier.fillMaxWidth()) {
        Row(
            horizontalArrangement = Arrangement.spacedBy(16.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            LegendDot(color = WifiCyan, label = stringResource(R.string.chart_legend_wifi))
            LegendDot(color = SignalExcellent, label = stringResource(R.string.chart_legend_cellular))
        }
        Spacer(Modifier.height(6.dp))
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(135.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(MaterialTheme.colorScheme.surfaceContainerLow)
                .padding(horizontal = 8.dp, vertical = 10.dp)
        ) {
            val w = size.width
            val h = size.height
            val minDbm = -130f
            val maxDbm = -30f

            fun dbmToY(dbm: Int): Float {
                val norm = ((dbm - minDbm) / (maxDbm - minDbm)).coerceIn(0f, 1f)
                return h * (1f - norm)
            }

            listOf(-50, -80, -110).forEach { lvl ->
                val y = dbmToY(lvl)
                drawLine(gridColor, Offset(0f, y), Offset(w, y), strokeWidth = 1f)
            }

            if (points.size < 2) return@Canvas
            val stepX = w / (points.size - 1).coerceAtLeast(1)

            fun drawSeries(extractor: (SignalPoint) -> Int?, color: Color) {
                val path = Path()
                var started = false
                points.forEachIndexed { idx, pt ->
                    val v = extractor(pt)
                    if (v != null && v > -135) {
                        val x = idx * stepX
                        val y = dbmToY(v)
                        if (!started) {
                            path.moveTo(x, y)
                            started = true
                        } else {
                            path.lineTo(x, y)
                        }
                    }
                }
                if (started) {
                    drawPath(path, color = color, style = Stroke(width = 3f, cap = StrokeCap.Round))
                }
            }

            drawSeries({ it.wifiDbm }, WifiCyan)
            drawSeries({ it.cellDbm }, SignalExcellent)
        }
    }
}

@Composable
fun PingSparklineChart(samples: List<PingSample>, modifier: Modifier = Modifier) {
    val gridColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)
    Canvas(
        modifier = modifier
            .fillMaxWidth()
            .height(90.dp)
            .clip(RoundedCornerShape(10.dp))
            .background(MaterialTheme.colorScheme.surfaceContainerLow)
            .padding(8.dp)
    ) {
        val w = size.width
        val h = size.height
        drawLine(gridColor, Offset(0f, h / 2f), Offset(w, h / 2f), strokeWidth = 1f)
        if (samples.size < 2) return@Canvas

        val maxRtt = (samples.mapNotNull { it.rttMs }.maxOrNull() ?: 100.0).coerceAtLeast(25.0)
        val stepX = w / (samples.size - 1).coerceAtLeast(1)
        val path = Path()
        var started = false

        samples.forEachIndexed { idx, sample ->
            val x = idx * stepX
            val rtt = sample.rttMs
            if (sample.success && rtt != null) {
                val y = h * (1f - (rtt / maxRtt).toFloat().coerceIn(0f, 1f))
                if (!started) {
                    path.moveTo(x, y)
                    started = true
                } else {
                    path.lineTo(x, y)
                }
                drawCircle(SignalExcellent, radius = 3.5f, center = Offset(x, y))
            } else {
                drawCircle(SignalCritical, radius = 4f, center = Offset(x, h - 4f))
            }
        }
        if (started) {
            drawPath(path, WifiCyan, style = Stroke(width = 2.5f, cap = StrokeCap.Round))
        }
    }
}

/**
 * Compact Compass Dial pointing toward the Serving Cell Tower azimuth bearing.
 */
@Composable
fun TowerCompassDial(bearingDegrees: Double, modifier: Modifier = Modifier) {
    val ringColor = MaterialTheme.colorScheme.outline
    Canvas(modifier = modifier.size(54.dp)) {
        val r = size.minDimension / 2f - 4f
        val c = Offset(size.width / 2f, size.height / 2f)
        drawCircle(ringColor, radius = r, center = c, style = Stroke(width = 2f))
        // North tick
        drawCircle(SignalWeak, radius = 2.5f, center = Offset(c.x, c.y - r))
        // Azimuth arrow
        val rad = Math.toRadians(bearingDegrees - 90.0)
        val tip = Offset(
            c.x + (r * 0.78f * cos(rad)).toFloat(),
            c.y + (r * 0.78f * sin(rad)).toFloat()
        )
        drawLine(SignalExcellent, start = c, end = tip, strokeWidth = 4f, cap = StrokeCap.Round)
        drawCircle(SignalExcellent, radius = 4f, center = c)
    }
}

@Composable
fun LegendDot(color: Color, label: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(color)
        )
        Spacer(Modifier.width(5.dp))
        Text(text = label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
