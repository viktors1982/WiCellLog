package com.wicelllog.analyzer.network

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.hardware.display.DisplayManager
import android.view.Display
import android.view.Surface
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Provides smoothed live magnetic compass azimuth (`0..359°`) via Android's
 * fused [Sensor.TYPE_ROTATION_VECTOR] (with accelerometer + magnetometer fallback)
 * and display-rotation remapping for 5G/LTE Directional Antenna Alignment Mode.
 */
class DeviceCompassProvider(context: Context) : SensorEventListener {

    private val sensorManager: SensorManager? =
        context.applicationContext.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
    private val displayManager: DisplayManager? =
        context.applicationContext.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager

    private val _headingDegrees = MutableStateFlow<Double?>(null)
    val headingDegrees: StateFlow<Double?> = _headingDegrees.asStateFlow()

    private val rotationMatrix = FloatArray(9)
    private val remappedMatrix = FloatArray(9)
    private val orientation = FloatArray(3)
    private val rotVec4 = FloatArray(4)
    private val lastAccel = FloatArray(3)
    private val lastMag = FloatArray(3)
    private var hasAccel = false
    private var hasMag = false
    private var isListening = false

    @Synchronized
    fun start() {
        if (isListening) return
        val sm = sensorManager ?: return
        val rotSensor = sm.getDefaultSensor(Sensor.TYPE_ROTATION_VECTOR)
        if (rotSensor != null) {
            sm.registerListener(this, rotSensor, SensorManager.SENSOR_DELAY_UI)
            isListening = true
            return
        }
        val accel = sm.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
        val mag = sm.getDefaultSensor(Sensor.TYPE_MAGNETIC_FIELD)
        if (accel != null && mag != null) {
            sm.registerListener(this, accel, SensorManager.SENSOR_DELAY_UI)
            sm.registerListener(this, mag, SensorManager.SENSOR_DELAY_UI)
            isListening = true
        }
    }

    @Synchronized
    fun stop() {
        if (!isListening) return
        sensorManager?.unregisterListener(this)
        isListening = false
    }

    override fun onSensorChanged(event: SensorEvent) {
        when (event.sensor.type) {
            Sensor.TYPE_ROTATION_VECTOR -> {
                val vec = if (event.values.size > 4) {
                    System.arraycopy(event.values, 0, rotVec4, 0, 4)
                    rotVec4
                } else {
                    event.values
                }
                SensorManager.getRotationMatrixFromVector(rotationMatrix, vec)
                emitFromRotationMatrix()
            }
            Sensor.TYPE_ACCELEROMETER -> {
                System.arraycopy(event.values, 0, lastAccel, 0, 3)
                hasAccel = true
                if (hasMag && SensorManager.getRotationMatrix(rotationMatrix, null, lastAccel, lastMag)) {
                    emitFromRotationMatrix()
                }
            }
            Sensor.TYPE_MAGNETIC_FIELD -> {
                System.arraycopy(event.values, 0, lastMag, 0, 3)
                hasMag = true
                if (hasAccel && SensorManager.getRotationMatrix(rotationMatrix, null, lastAccel, lastMag)) {
                    emitFromRotationMatrix()
                }
            }
        }
    }

    private fun emitFromRotationMatrix() {
        val rot = runCatching {
            displayManager?.getDisplay(Display.DEFAULT_DISPLAY)?.rotation ?: Surface.ROTATION_0
        }.getOrDefault(Surface.ROTATION_0)

        val targetMatrix = when (rot) {
            Surface.ROTATION_90 -> {
                SensorManager.remapCoordinateSystem(rotationMatrix, SensorManager.AXIS_Y, SensorManager.AXIS_MINUS_X, remappedMatrix)
                remappedMatrix
            }
            Surface.ROTATION_180 -> {
                SensorManager.remapCoordinateSystem(rotationMatrix, SensorManager.AXIS_MINUS_X, SensorManager.AXIS_MINUS_Y, remappedMatrix)
                remappedMatrix
            }
            Surface.ROTATION_270 -> {
                SensorManager.remapCoordinateSystem(rotationMatrix, SensorManager.AXIS_MINUS_Y, SensorManager.AXIS_X, remappedMatrix)
                remappedMatrix
            }
            else -> rotationMatrix
        }
        SensorManager.getOrientation(targetMatrix, orientation)
        emitAzimuth(Math.toDegrees(orientation[0].toDouble()))
    }

    private fun emitAzimuth(rawDeg: Double) {
        if (!rawDeg.isFinite()) return
        val norm = ((rawDeg % 360.0) + 360.0) % 360.0
        val prev = _headingDegrees.value
        if (prev == null || !prev.isFinite()) {
            _headingDegrees.value = norm
            return
        }
        // Circular exponential smoothing to keep needle rock-steady across 0°/360° wrap
        val delta = (((norm - prev) % 360.0) + 540.0) % 360.0 - 180.0
        _headingDegrees.value = (((prev + delta * 0.25) % 360.0) + 360.0) % 360.0
    }

    override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) = Unit
}
