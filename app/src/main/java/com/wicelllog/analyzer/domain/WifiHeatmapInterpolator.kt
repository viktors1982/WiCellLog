package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.HeatmapPoint
import kotlin.math.hypot
import kotlin.math.pow

/**
 * Pure-Kotlin Inverse-Distance-Weighted (IDW) RF heatmap interpolator for
 * interactive floor-plan Wi-Fi site surveys (NetSpot Pro / WiFi Heatmap style).
 */
object WifiHeatmapInterpolator {

    /**
     * Evaluates an interpolated RSSI dBm grid of size [rows] x [cols] across
     * normalized coordinates `[0..1] x [0..1]`.
     * Returns `null` if [points] is empty.
     */
    fun interpolateGrid(
        points: List<HeatmapPoint>,
        cols: Int = 36,
        rows: Int = 26,
        power: Double = 2.2
    ): Array<FloatArray>? {
        if (points.isEmpty() || cols <= 0 || rows <= 0) return null
        val grid = Array(rows) { FloatArray(cols) }

        for (r in 0 until rows) {
            val y = (r + 0.5) / rows.toDouble()
            for (c in 0 until cols) {
                val x = (c + 0.5) / cols.toDouble()
                grid[r][c] = interpolatePoint(points, x, y, power)
            }
        }
        return grid
    }

    /**
     * Evaluates interpolated RSSI (dBm) at normalized position `(x, y)` using IDW.
     * Exact sample locations return their measured RSSI directly without division by zero.
     */
    fun interpolatePoint(
        points: List<HeatmapPoint>,
        x: Double,
        y: Double,
        power: Double = 2.2
    ): Float {
        if (points.isEmpty()) return -100f
        if (points.size == 1) return points.first().rssiDbm.toFloat().coerceIn(-100f, -25f)

        var numerator = 0.0
        var denominator = 0.0
        for (pt in points) {
            val d = hypot(x - pt.xNorm.toDouble(), y - pt.yNorm.toDouble())
            if (d < 1e-4) {
                return pt.rssiDbm.toFloat().coerceIn(-100f, -25f)
            }
            val w = 1.0 / d.pow(power)
            numerator += w * pt.rssiDbm.toDouble()
            denominator += w
        }
        if (denominator <= 0.0) return -100f
        return (numerator / denominator).toFloat().coerceIn(-100f, -25f)
    }

    /**
     * Maps RSSI dBm (`-90..-40`) into a smooth ARGB thermal color:
     * -40 dBm = Emerald (`#2EE59D`), -65 dBm = Amber (`#FFB74D`), -88 dBm = Red (`#EF5350`).
     */
    fun rssiToHeatmapArgb(rssiDbm: Float, alpha: Int = 155): Int {
        val a = alpha.coerceIn(0, 255)
        // t = 0 (poor <= -88 dBm) .. 1 (excellent >= -42 dBm)
        val t = ((rssiDbm + 88f) / 46f).coerceIn(0f, 1f)
        val r: Int
        val g: Int
        val b: Int
        if (t < 0.5f) {
            val u = t * 2f
            // Red (#EF5350) -> Amber (#FFB74D)
            r = lerpInt(239, 255, u)
            g = lerpInt(83, 183, u)
            b = lerpInt(80, 77, u)
        } else {
            val u = (t - 0.5f) * 2f
            // Amber (#FFB74D) -> Emerald (#2EE59D)
            r = lerpInt(255, 46, u)
            g = lerpInt(183, 229, u)
            b = lerpInt(77, 157, u)
        }
        return (a shl 24) or (r shl 16) or (g shl 8) or b
    }

    private fun lerpInt(start: Int, end: Int, t: Float): Int =
        (start + (end - start) * t).toInt().coerceIn(0, 255)
}
