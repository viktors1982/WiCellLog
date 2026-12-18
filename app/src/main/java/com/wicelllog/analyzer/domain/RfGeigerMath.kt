package com.wicelllog.analyzer.domain

import com.wicelllog.analyzer.data.model.GeigerToneParams
import kotlin.math.roundToInt
import kotlin.math.roundToLong

/**
 * Pure-Kotlin acoustic Geiger-counter signal mapping for hands-free Wi-Fi AP hunting
 * and directional 5G/LTE FWA antenna alignment.
 */
object RfGeigerMath {

    /**
     * Maps live RF signal strength (dBm) into pitch (Hz) and click cadence (ms).
     * Stronger signal -> higher frequency pitch & faster click rate.
     */
    fun computeParams(dbm: Int, isCell: Boolean): GeigerToneParams {
        val minDbm = if (isCell) -125.0 else -95.0
        val maxDbm = if (isCell) -65.0 else -35.0
        val norm = ((dbm - minDbm) / (maxDbm - minDbm)).coerceIn(0.0, 1.0)
        // Pitch rises from 380 Hz (weak) to 1380 Hz (strong)
        val freqHz = 380.0 + norm * 1000.0
        // Interval speeds up from 900 ms (weak) down to 130 ms (strong)
        val intervalMs = (900.0 - norm * 770.0).roundToLong().coerceIn(130L, 950L)
        val pulseMs = (60.0 - norm * 25.0).roundToInt().coerceIn(30, 65)
        return GeigerToneParams(
            frequencyHz = freqHz,
            intervalMs = intervalMs,
            pulseDurationMs = pulseMs,
            normalizedStrength = norm.toFloat()
        )
    }

    /**
     * Computes shortest signed turn delta (-180..+180 degrees) from [currentHeadingDeg]
     * to [targetBearingDeg]. Positive = turn right (clockwise), Negative = turn left.
     */
    fun headingDeltaDegrees(currentHeadingDeg: Double, targetBearingDeg: Double): Double {
        if (!currentHeadingDeg.isFinite() || !targetBearingDeg.isFinite()) return 0.0
        val raw = (targetBearingDeg - currentHeadingDeg) % 360.0
        return ((raw + 540.0) % 360.0) - 180.0
    }
}
