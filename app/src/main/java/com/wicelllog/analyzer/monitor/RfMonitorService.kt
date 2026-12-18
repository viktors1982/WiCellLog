package com.wicelllog.analyzer.monitor

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.service.quicksettings.TileService
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.LifecycleService
import androidx.lifecycle.lifecycleScope
import com.wicelllog.analyzer.MainActivity
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.WiCellLogApp
import com.wicelllog.analyzer.util.AppLocaleManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Android 14–16 compliant Foreground Service for continuous Drive-Test RF logging,
 * cell handoff detection, low-signal alerting, and Floating RF HUD updates.
 */
class RfMonitorService : LifecycleService() {

    private var pollingJob: Job? = null
    private var hudOverlay: FloatingRfHudOverlay? = null
    private var isRecordingSession: Boolean = false
    private val cleanupScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(AppLocaleManager.wrapContext(newBase))
    }

    override fun onCreate() {
        super.onCreate()
        createChannels()
        hudOverlay = FloatingRfHudOverlay(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        super.onStartCommand(intent, flags, startId)
        val app = application as WiCellLogApp
        val repo = app.container.repository

        when (intent?.action) {
            ACTION_STOP -> {
                pollingJob?.cancel()
                pollingJob = null
                isRecordingSession = false
                hudOverlay?.hide()
                repo.setMonitorServiceRunning(false)
                lifecycleScope.launch {
                    repo.finishActiveSession()
                    requestTileSync()
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
                return START_NOT_STICKY
            }
            ACTION_HIDE_HUD -> {
                hudOverlay?.hide()
                lifecycleScope.launch {
                    repo.settingsRepository.setFloatingHudEnabled(false)
                    if (!isRecordingSession) {
                        pollingJob?.cancel()
                        pollingJob = null
                        repo.setMonitorServiceRunning(false)
                        requestTileSync()
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                    }
                }
                return if (isRecordingSession) START_STICKY else START_NOT_STICKY
            }
        }

        val notification = buildMonitorNotification(
            getString(R.string.notif_monitor_title),
            getString(R.string.notif_initializing)
        )
        startForegroundSafely(notification)
        repo.setMonitorServiceRunning(true)

        val sessionName = intent?.getStringExtra(EXTRA_SESSION_NAME)
        val requestedRecord = intent?.getBooleanExtra(EXTRA_RECORD_SESSION, false) ?: false
        if (requestedRecord) {
            isRecordingSession = true
        }
        val shouldRecord = isRecordingSession

        pollingJob?.cancel()
        pollingJob = lifecycleScope.launch {
            if (shouldRecord && repo.activeSessionId.value == null) {
                repo.startNewSession(sessionName)
                requestTileSync()
            }
            repo.locationProvider.startUpdates()
            repo.cellularEngine.startDisplayInfoListener()

            while (isActive) {
                val settings = repo.settingsRepository.current()
                val alertMsg = runCatching { repo.pollTelemetry(persistToDb = isRecordingSession) }.getOrNull()

                val wifi = repo.wifiConnection.value
                val cell = repo.servingCell.value
                val cellPart = if (cell != null) {
                    "${cell.generation.shortLabel} ${cell.bandInfo.bandName} ${cell.primarySignalDbm}dBm"
                } else {
                    getString(R.string.hud_cell_na)
                }
                val wifiPart = if (wifi.isConnected) {
                    "Wi-Fi ${wifi.band.label} ${wifi.rssiDbm}dBm"
                } else {
                    getString(R.string.hud_wifi_off)
                }
                val summary = "$cellPart • $wifiPart"

                if (isActive) {
                    val nm = getSystemService(NotificationManager::class.java)
                    nm.notify(NOTIF_ID_MONITOR, buildMonitorNotification(getString(R.string.notif_monitor_title), summary))

                    if (settings.floatingHudEnabled && hudOverlay?.canDrawOverlays() == true) {
                        hudOverlay?.show(settings.floatingHudClickThrough)
                        hudOverlay?.updateText(summary)
                    } else {
                        hudOverlay?.hide()
                        // If running purely for HUD and user turned HUD off, stop cleanly
                        if (!isRecordingSession) {
                            repo.setMonitorServiceRunning(false)
                            requestTileSync()
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopSelf()
                            break
                        }
                    }

                    if (alertMsg != null) {
                        postAlertNotification(alertMsg)
                    }
                }

                delay(settings.samplingIntervalSec * 1000L)
            }
        }

        return START_STICKY
    }

    override fun onDestroy() {
        pollingJob?.cancel()
        pollingJob = null
        hudOverlay?.hide()
        val repo = (application as WiCellLogApp).container.repository
        repo.setMonitorServiceRunning(false)
        if (!repo.isAppInForeground.value) {
            repo.locationProvider.stopUpdates()
            repo.cellularEngine.stopDisplayInfoListeners()
        }
        if (repo.activeSessionId.value != null) {
            cleanupScope.launch {
                repo.finishActiveSession()
                requestTileSync()
            }
        } else {
            repo.setLoggingState(false, null)
            requestTileSync()
        }
        super.onDestroy()
    }

    private fun requestTileSync() {
        runCatching {
            TileService.requestListeningState(this, ComponentName(this, WiCellTileService::class.java))
        }
    }

    private fun startForegroundSafely(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val hasLoc = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_FINE_LOCATION) ==
                PackageManager.PERMISSION_GRANTED
            if (hasLoc) {
                try {
                    startForeground(
                        NOTIF_ID_MONITOR,
                        notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION or ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                    )
                    return
                } catch (_: SecurityException) {
                    // Android 14+ rejects LOCATION FGS when launched from QS Tile or background without
                    // ACCESS_BACKGROUND_LOCATION; fall back cleanly to SPECIAL_USE instead of crashing.
                }
            }
            startForeground(NOTIF_ID_MONITOR, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID_MONITOR, notification)
        }
    }

    private fun createChannels() {
        val nm = getSystemService(NotificationManager::class.java)
        val monitorChannel = NotificationChannel(
            CHANNEL_MONITOR,
            getString(R.string.notif_channel_monitor),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            setShowBadge(false)
        }
        val alertChannel = NotificationChannel(
            CHANNEL_ALERTS,
            getString(R.string.notif_channel_alerts),
            NotificationManager.IMPORTANCE_DEFAULT
        )
        nm.createNotificationChannel(monitorChannel)
        nm.createNotificationChannel(alertChannel)
    }

    private fun buildMonitorNotification(title: String, text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, RfMonitorService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val hideHudIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, RfMonitorService::class.java).setAction(ACTION_HIDE_HUD),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_MONITOR)
            .setSmallIcon(R.drawable.ic_stat_rf_monitor)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setSilent(true)
            .addAction(0, getString(R.string.notif_action_stop), stopIntent)
            .addAction(0, getString(R.string.notif_action_hide_hud), hideHudIntent)
            .build()
    }

    private fun postAlertNotification(message: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val nm = getSystemService(NotificationManager::class.java)
        val notif = NotificationCompat.Builder(this, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_stat_rf_monitor)
            .setContentTitle(getString(R.string.notif_alert_title))
            .setContentText(message)
            .setAutoCancel(true)
            .build()
        nm.notify(NOTIF_ID_ALERT, notif)
    }

    companion object {
        const val CHANNEL_MONITOR = "wicelllog_rf_monitor"
        const val CHANNEL_ALERTS = "wicelllog_rf_alerts"
        const val NOTIF_ID_MONITOR = 4101
        const val NOTIF_ID_ALERT = 4102
        const val ACTION_STOP = "com.wicelllog.analyzer.STOP_MONITOR"
        const val ACTION_HIDE_HUD = "com.wicelllog.analyzer.HIDE_HUD"
        const val EXTRA_SESSION_NAME = "session_name"
        const val EXTRA_RECORD_SESSION = "record_session"

        fun start(context: Context, sessionName: String? = null, recordSession: Boolean = true) {
            val intent = Intent(context, RfMonitorService::class.java).apply {
                putExtra(EXTRA_SESSION_NAME, sessionName)
                putExtra(EXTRA_RECORD_SESSION, recordSession)
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            // stopService() is always safe from background (QS Tile / BroadcastReceiver) on Android 8+
            val serviceIntent = Intent(context, RfMonitorService::class.java)
            context.stopService(serviceIntent)
        }
    }
}
