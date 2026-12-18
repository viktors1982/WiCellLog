package com.wicelllog.analyzer.ui.components

import android.graphics.Bitmap
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.model.BufferbloatGrade
import com.wicelllog.analyzer.data.model.HeatmapPoint
import com.wicelllog.analyzer.data.model.WifiApTimeSeries
import com.wicelllog.analyzer.domain.QrCodeEncoder
import com.wicelllog.analyzer.domain.WifiHeatmapInterpolator
import com.wicelllog.analyzer.ui.theme.CellularViolet
import com.wicelllog.analyzer.ui.theme.SignalCritical
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.SignalFair
import com.wicelllog.analyzer.ui.theme.SignalGood
import com.wicelllog.analyzer.ui.theme.SignalWeak
import com.wicelllog.analyzer.ui.theme.SpectrumGold
import com.wicelllog.analyzer.ui.theme.WifiCyan
import kotlin.math.cos
import kotlin.math.roundToInt
import kotlin.math.sin

private val MultiApPalette = listOf(
    SignalExcellent,
    WifiCyan,
    CellularViolet,
    SpectrumGold,
    SignalWeak,
    Color(0xFFF472B6),
    Color(0xFF34D399),
    Color(0xFF60A5FA)
)

/**
 * Multi-AP RSSI Time-Series Chart showing rolling signal strength stability for up to 8 strongest APs.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun WifiMultiApTimeChart(
    series: List<WifiApTimeSeries>,
    modifier: Modifier = Modifier
) {
    val visible = series.take(8)
    val gridColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.28f)
    val textColor = MaterialTheme.colorScheme.onSurfaceVariant
    val hiddenLabel = stringResource(R.string.wifi_hidden_short)

    Column(modifier = modifier.fillMaxWidth()) {
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            visible.forEachIndexed { idx, s ->
                LegendDot(
                    color = MultiApPalette[idx % MultiApPalette.size],
                    label = "${s.ssid.ifBlank { hiddenLabel }.take(12)} (${s.latestDbm})"
                )
            }
        }
        Spacer(Modifier.height(8.dp))
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(185.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(MaterialTheme.colorScheme.surfaceContainerLow)
                .padding(start = 34.dp, end = 10.dp, top = 10.dp, bottom = 10.dp)
        ) {
            val w = size.width
            val h = size.height
            val minDbm = -100f
            val maxDbm = -25f

            fun dbmToY(dbm: Int): Float {
                val norm = ((dbm - minDbm) / (maxDbm - minDbm)).coerceIn(0f, 1f)
                return h * (1f - norm)
            }

            val axisPx = 9.sp.toPx()
            val labelPaint = android.graphics.Paint().apply {
                isAntiAlias = true
                color = android.graphics.Color.argb(
                    210,
                    (textColor.red * 255).toInt(),
                    (textColor.green * 255).toInt(),
                    (textColor.blue * 255).toInt()
                )
                textSize = axisPx
            }

            listOf(-30, -50, -70, -90).forEach { lvl ->
                val y = dbmToY(lvl)
                drawLine(gridColor, Offset(0f, y), Offset(w, y), strokeWidth = 1f)
                drawContext.canvas.nativeCanvas.drawText("$lvl", -30.dp.toPx(), y + axisPx * 0.35f, labelPaint)
            }

            val maxSamples = visible.maxOfOrNull { it.samples.size }?.coerceAtLeast(2) ?: return@Canvas
            val stepX = w / (maxSamples - 1).coerceAtLeast(1)

            visible.forEachIndexed { idx, apSeries ->
                val color = MultiApPalette[idx % MultiApPalette.size]
                val pts = apSeries.samples
                if (pts.isEmpty()) return@forEachIndexed
                if (pts.size == 1) {
                    drawCircle(color, radius = 4f, center = Offset(w, dbmToY(pts[0].second)))
                    return@forEachIndexed
                }
                val startOffset = (maxSamples - pts.size).coerceAtLeast(0)
                val path = Path()
                pts.forEachIndexed { i, (_, dbm) ->
                    val x = (startOffset + i) * stepX
                    val y = dbmToY(dbm)
                    if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
                }
                drawPath(path, color = color, style = Stroke(width = 2.6f, cap = StrokeCap.Round))
            }
        }
    }
}

/**
 * Interactive Floor Plan Wi-Fi Heatmap Canvas:
 * Renders an optional imported floor-plan image (or architectural grid), overlays an IDW-interpolated
 * thermal coverage map, draws numbered RSSI survey pins, and records normalized tap coordinates.
 */
@Composable
fun FloorPlanHeatmapCanvas(
    points: List<HeatmapPoint>,
    floorPlanBitmap: Bitmap?,
    opacity: Float,
    onTapCoordinate: (Float, Float) -> Unit,
    modifier: Modifier = Modifier
) {
    val gridCols = 34
    val gridRows = 24
    val interpolatedGrid = remember(points) {
        WifiHeatmapInterpolator.interpolateGrid(points, cols = gridCols, rows = gridRows)
    }
    val validBg = floorPlanBitmap?.takeIf { !it.isRecycled && it.width > 0 && it.height > 0 }
    val imageBitmap = remember(validBg) { validBg?.asImageBitmap() }
    val aspectRatio = remember(validBg) {
        if (validBg != null) (validBg.width.toFloat() / validBg.height.toFloat()).coerceIn(0.65f, 1.8f)
        else 4f / 3f
    }
    val currentOnTap by rememberUpdatedState(onTapCoordinate)
    val gridLineColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)
    val heatAlpha = (opacity.coerceIn(0.15f, 0.9f) * 255f).roundToInt()

    Box(
        modifier = modifier
            .fillMaxWidth()
            .aspectRatio(aspectRatio)
            .clip(RoundedCornerShape(14.dp))
            .background(MaterialTheme.colorScheme.surfaceContainerLow)
            .border(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.45f), RoundedCornerShape(14.dp))
            .pointerInput(Unit) {
                detectTapGestures { offset ->
                    if (size.width > 0 && size.height > 0) {
                        val nx = (offset.x / size.width.toFloat()).coerceIn(0.02f, 0.98f)
                        val ny = (offset.y / size.height.toFloat()).coerceIn(0.02f, 0.98f)
                        currentOnTap(nx, ny)
                    }
                }
            }
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val w = size.width
            val h = size.height

            if (imageBitmap != null) {
                drawImage(
                    image = imageBitmap,
                    dstOffset = IntOffset.Zero,
                    dstSize = IntSize(w.roundToInt(), h.roundToInt())
                )
            } else {
                // Clean architectural survey grid
                val stepX = w / 8f
                val stepY = h / 6f
                for (i in 1..7) {
                    drawLine(gridLineColor, Offset(i * stepX, 0f), Offset(i * stepX, h), strokeWidth = 1f)
                }
                for (j in 1..5) {
                    drawLine(gridLineColor, Offset(0f, j * stepY), Offset(w, j * stepY), strokeWidth = 1f)
                }
            }

            if (interpolatedGrid != null) {
                val cellW = w / gridCols.toFloat()
                val cellH = h / gridRows.toFloat()
                for (r in 0 until gridRows) {
                    for (c in 0 until gridCols) {
                        val argb = WifiHeatmapInterpolator.rssiToHeatmapArgb(interpolatedGrid[r][c], alpha = heatAlpha)
                        drawRect(
                            color = Color(argb),
                            topLeft = Offset(c * cellW, r * cellH),
                            size = Size(cellW + 0.75f, cellH + 0.75f)
                        )
                    }
                }
            }

            val textPaint = android.graphics.Paint().apply {
                isAntiAlias = true
                color = android.graphics.Color.WHITE
                textSize = 10.sp.toPx()
                isFakeBoldText = true
                setShadowLayer(4f, 0f, 1f, android.graphics.Color.BLACK)
            }

            for (pt in points) {
                val cx = pt.xNorm * w
                val cy = pt.yNorm * h
                drawCircle(Color.Black.copy(alpha = 0.7f), radius = 7.dp.toPx(), center = Offset(cx, cy))
                drawCircle(signalColorForDbm(pt.rssiDbm), radius = 5.dp.toPx(), center = Offset(cx, cy))
                drawCircle(Color.White, radius = 2.dp.toPx(), center = Offset(cx, cy))
                val lbl = "${pt.rssiDbm}"
                val lw = textPaint.measureText(lbl)
                drawContext.canvas.nativeCanvas.drawText(
                    lbl,
                    (cx - lw / 2f).coerceIn(4f, (w - lw - 4f).coerceAtLeast(4f)),
                    (cy - 9.dp.toPx()).coerceAtLeast(12.dp.toPx()),
                    textPaint
                )
            }
        }
    }
}

/**
 * Crisp ISO/IEC 18004 QR Code Renderer with mandatory 4-module white quiet zone
 * so any iOS or Android camera scans instantly even on OLED Pure Black theme.
 */
@Composable
fun QrCodeCanvas(
    matrix: QrCodeEncoder.QrMatrix,
    modifier: Modifier = Modifier
) {
    val quietZone = 4
    val totalModules = matrix.size + quietZone * 2
    Box(
        modifier = modifier
            .size(230.dp)
            .clip(RoundedCornerShape(14.dp))
            .background(Color.White)
            .padding(8.dp),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val cellSize = size.minDimension / totalModules.toFloat()
            val offsetX = (size.width - cellSize * totalModules) / 2f
            val offsetY = (size.height - cellSize * totalModules) / 2f

            for (y in 0 until matrix.size) {
                for (x in 0 until matrix.size) {
                    if (matrix.isDark(x, y)) {
                        drawRect(
                            color = Color.Black,
                            topLeft = Offset(
                                offsetX + (x + quietZone) * cellSize,
                                offsetY + (y + quietZone) * cellSize
                            ),
                            size = Size(cellSize + 0.4f, cellSize + 0.4f)
                        )
                    }
                }
            }
        }
    }
}

/**
 * Precision 5G / LTE Directional Antenna Alignment Compass:
 * - Outer dial with N/E/S/W ticks
 * - Cyan needle: live magnetic phone heading
 * - Emerald vector: resolved serving tower azimuth bearing (if available)
 * - Gold marker: azimuth where Peak RSRP/SINR was recorded
 */
@Composable
fun AntennaAlignmentCompass(
    liveHeadingDeg: Double?,
    targetBearingDeg: Double?,
    peakHeadingDeg: Double?,
    modifier: Modifier = Modifier
) {
    val ringColor = MaterialTheme.colorScheme.outline
    val labelColor = MaterialTheme.colorScheme.onSurfaceVariant

    Canvas(modifier = modifier.size(168.dp)) {
        val c = Offset(size.width / 2f, size.height / 2f)
        val r = size.minDimension / 2f - 14.dp.toPx()

        drawCircle(ringColor.copy(alpha = 0.45f), radius = r, center = c, style = Stroke(width = 2.dp.toPx()))
        drawCircle(ringColor.copy(alpha = 0.20f), radius = r * 0.65f, center = c, style = Stroke(width = 1.dp.toPx()))

        // 12 azimuth ticks every 30°
        for (deg in 0 until 360 step 30) {
            val rad = Math.toRadians(deg - 90.0)
            val inner = if (deg % 90 == 0) r * 0.84f else r * 0.91f
            drawLine(
                color = if (deg == 0) SignalCritical else ringColor.copy(alpha = 0.55f),
                start = Offset(c.x + (inner * cos(rad)).toFloat(), c.y + (inner * sin(rad)).toFloat()),
                end = Offset(c.x + (r * cos(rad)).toFloat(), c.y + (r * sin(rad)).toFloat()),
                strokeWidth = if (deg % 90 == 0) 2.5f else 1.2f
            )
        }

        val textPaint = android.graphics.Paint().apply {
            isAntiAlias = true
            color = android.graphics.Color.argb(
                220,
                (labelColor.red * 255).toInt(),
                (labelColor.green * 255).toInt(),
                (labelColor.blue * 255).toInt()
            )
            textSize = 10.sp.toPx()
            isFakeBoldText = true
            textAlign = android.graphics.Paint.Align.CENTER
        }
        drawContext.canvas.nativeCanvas.drawText("N", c.x, c.y - r - 3.dp.toPx(), textPaint)
        drawContext.canvas.nativeCanvas.drawText("S", c.x, c.y + r + 11.dp.toPx(), textPaint)
        drawContext.canvas.nativeCanvas.drawText("E", c.x + r + 8.dp.toPx(), c.y + 4.dp.toPx(), textPaint)
        drawContext.canvas.nativeCanvas.drawText("W", c.x - r - 8.dp.toPx(), c.y + 4.dp.toPx(), textPaint)

        // Target tower bearing wedge/arrow (Emerald)
        if (targetBearingDeg != null) {
            val rad = Math.toRadians(targetBearingDeg - 90.0)
            val tip = Offset(c.x + (r * 0.92f * cos(rad)).toFloat(), c.y + (r * 0.92f * sin(rad)).toFloat())
            drawLine(SignalExcellent, start = c, end = tip, strokeWidth = 5f, cap = StrokeCap.Round)
            drawCircle(SignalExcellent, radius = 6f, center = tip)
        }

        // Peak RSRP heading marker (Gold dot on perimeter)
        if (peakHeadingDeg != null) {
            val rad = Math.toRadians(peakHeadingDeg - 90.0)
            val peakPos = Offset(c.x + (r * 0.85f * cos(rad)).toFloat(), c.y + (r * 0.85f * sin(rad)).toFloat())
            drawCircle(SpectrumGold, radius = 6.5f, center = peakPos)
        }

        // Live phone compass heading needle (Cyan)
        if (liveHeadingDeg != null) {
            val rad = Math.toRadians(liveHeadingDeg - 90.0)
            val tip = Offset(c.x + (r * 0.72f * cos(rad)).toFloat(), c.y + (r * 0.72f * sin(rad)).toFloat())
            drawLine(WifiCyan, start = c, end = tip, strokeWidth = 4f, cap = StrokeCap.Round)
        }
        drawCircle(Color.White, radius = 4.5f, center = c)
    }
}

@Composable
fun BufferbloatGradeBadge(grade: BufferbloatGrade, modifier: Modifier = Modifier) {
    val c = when (grade) {
        BufferbloatGrade.A_PLUS -> SignalExcellent
        BufferbloatGrade.A -> SignalGood
        BufferbloatGrade.B -> SignalFair
        BufferbloatGrade.C -> SignalWeak
        BufferbloatGrade.D, BufferbloatGrade.F -> SignalCritical
    }
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(c.copy(alpha = 0.18f))
            .border(1.5.dp, c.copy(alpha = 0.65f), RoundedCornerShape(10.dp))
            .padding(horizontal = 12.dp, vertical = 5.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = grade.label,
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.ExtraBold,
            color = c
        )
    }
}
