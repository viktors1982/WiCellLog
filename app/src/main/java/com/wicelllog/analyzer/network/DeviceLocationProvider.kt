package com.wicelllog.analyzer.network

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Build
import android.os.Looper
import androidx.core.content.ContextCompat
import com.wicelllog.analyzer.data.model.DeviceGeoPoint
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Native Android LocationManager provider with zero Google Play Services dependency.
 * Works on stock Android, Pixel, GrapheneOS, and LineageOS alike.
 */
class DeviceLocationProvider(private val context: Context) {

    private val locationManager: LocationManager? =
        context.applicationContext.getSystemService(Context.LOCATION_SERVICE) as? LocationManager

    private val _location = MutableStateFlow<DeviceGeoPoint?>(null)
    val location: StateFlow<DeviceGeoPoint?> = _location.asStateFlow()

    @Volatile
    private var listening = false

    private val listener = LocationListener { loc ->
        publishLocation(loc)
    }

    fun hasLocationPermission(): Boolean =
        ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) ==
            PackageManager.PERMISSION_GRANTED ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_COARSE_LOCATION) ==
            PackageManager.PERMISSION_GRANTED

    @SuppressLint("MissingPermission")
    fun startUpdates(minTimeMs: Long = 2_000L, minDistanceM: Float = 2f) {
        if (!hasLocationPermission()) return
        val lm = locationManager ?: return
        refreshLastKnown()
        if (listening) return

        val providers = buildList {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && lm.isProviderEnabled(LocationManager.FUSED_PROVIDER)) {
                add(LocationManager.FUSED_PROVIDER)
            }
            if (lm.isProviderEnabled(LocationManager.GPS_PROVIDER)) {
                add(LocationManager.GPS_PROVIDER)
            }
            if (lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER)) {
                add(LocationManager.NETWORK_PROVIDER)
            }
        }
        providers.forEach { provider ->
            runCatching {
                lm.requestLocationUpdates(provider, minTimeMs, minDistanceM, listener, Looper.getMainLooper())
            }
        }
        listening = true
    }

    fun stopUpdates() {
        if (!listening) return
        runCatching { locationManager?.removeUpdates(listener) }
        listening = false
    }

    @SuppressLint("MissingPermission")
    fun refreshLastKnown(): DeviceGeoPoint? {
        if (!hasLocationPermission()) return null
        val lm = locationManager ?: return null
        val candidates = listOfNotNull(
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) runCatching { lm.getLastKnownLocation(LocationManager.FUSED_PROVIDER) }.getOrNull() else null,
            runCatching { lm.getLastKnownLocation(LocationManager.GPS_PROVIDER) }.getOrNull(),
            runCatching { lm.getLastKnownLocation(LocationManager.NETWORK_PROVIDER) }.getOrNull()
        )
        val best = candidates.maxByOrNull { it.time } ?: return _location.value
        return publishLocation(best)
    }

    private fun publishLocation(loc: Location): DeviceGeoPoint {
        val point = DeviceGeoPoint(
            latitude = loc.latitude,
            longitude = loc.longitude,
            accuracyMeters = loc.accuracy,
            speedMps = loc.speed,
            provider = loc.provider.orEmpty(),
            timestampMs = loc.time.takeIf { it > 0L } ?: System.currentTimeMillis()
        )
        _location.value = point
        return point
    }
}
