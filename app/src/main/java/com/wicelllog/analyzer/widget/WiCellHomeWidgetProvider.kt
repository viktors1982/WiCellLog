package com.wicelllog.analyzer.widget

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.widget.RemoteViews
import com.wicelllog.analyzer.MainActivity
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.WiCellLogApp
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import com.wicelllog.analyzer.data.model.WifiConnectionInfo
import com.wicelllog.analyzer.util.AppLocaleManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Live OLED Home Screen RF Telemetry Widget displaying real-time 5G/LTE RSRP/SINR/Band
 * and Wi-Fi SSID/Band/Channel/RSSI with 1-tap refresh and app launch.
 */
class WiCellHomeWidgetProvider : AppWidgetProvider() {

    override fun onUpdate(context: Context, appWidgetManager: AppWidgetManager, appWidgetIds: IntArray) {
        val repo = (context.applicationContext as? WiCellLogApp)?.container?.repository
        // Render cached snapshot immediately so launcher never sees an uninitialized layout
        updateWidgets(
            context = context,
            manager = appWidgetManager,
            appWidgetIds = appWidgetIds,
            wifi = repo?.wifiConnection?.value,
            cell = repo?.servingCell?.value
        )
        // Poll live telemetry asynchronously so first placement, reboot, and 30-min periodic updates show live RF data
        if (repo != null) {
            val pendingResult = goAsync()
            CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
                try {
                    runCatching { repo.pollTelemetry(persistToDb = false) }
                    updateWidgets(
                        context = context,
                        manager = appWidgetManager,
                        appWidgetIds = appWidgetIds,
                        wifi = repo.wifiConnection.value,
                        cell = repo.servingCell.value
                    )
                } finally {
                    pendingResult.finish()
                }
            }
        }
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        if (intent.action == ACTION_REFRESH_WIDGET) {
            val pendingResult = goAsync()
            CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
                try {
                    val app = context.applicationContext as? WiCellLogApp
                    val repo = app?.container?.repository
                    if (repo != null) {
                        runCatching { repo.pollTelemetry(persistToDb = false) }
                        updateAllWidgets(context, repo.wifiConnection.value, repo.servingCell.value)
                    }
                } finally {
                    pendingResult.finish()
                }
            }
        }
    }

    companion object {
        const val ACTION_REFRESH_WIDGET = "com.wicelllog.analyzer.ACTION_REFRESH_WIDGET"

        fun updateAllWidgets(
            context: Context,
            wifi: WifiConnectionInfo?,
            cell: CellTowerSnapshot?
        ) {
            val manager = AppWidgetManager.getInstance(context) ?: return
            val ids = manager.getAppWidgetIds(ComponentName(context, WiCellHomeWidgetProvider::class.java))
            if (ids.isEmpty()) return
            updateWidgets(context, manager, ids, wifi, cell)
        }

        private fun updateWidgets(
            context: Context,
            manager: AppWidgetManager,
            appWidgetIds: IntArray,
            wifi: WifiConnectionInfo?,
            cell: CellTowerSnapshot?
        ) {
            val locCtx = AppLocaleManager.localizedContext(context)
            val timeStr = SimpleDateFormat("HH:mm", Locale.US).format(Date())

            val cellLine = if (cell != null && cell.primarySignalDbm > -140) {
                val sinrPart = cell.sinrDb?.let { " • SINR ${it}dB" }.orEmpty()
                "${cell.generation.shortLabel} ${cell.bandInfo.bandName} • ${cell.primarySignalDbm} dBm$sinrPart"
            } else {
                locCtx.getString(R.string.hud_cell_na)
            }

            val wifiLine = if (wifi != null && wifi.isConnected) {
                "${wifi.ssid} • ${wifi.band.label} Ch${wifi.channel} • ${wifi.rssiDbm} dBm (${wifi.linkSpeedMbps} Mbps)"
            } else {
                locCtx.getString(R.string.hud_wifi_off)
            }

            val openIntent = PendingIntent.getActivity(
                context,
                100,
                Intent(context, MainActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            val refreshIntent = PendingIntent.getBroadcast(
                context,
                101,
                Intent(context, WiCellHomeWidgetProvider::class.java).setAction(ACTION_REFRESH_WIDGET),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )

            for (id in appWidgetIds) {
                val views = RemoteViews(context.packageName, R.layout.widget_rf_telemetry).apply {
                    setTextViewText(R.id.widget_title, locCtx.getString(R.string.widget_title))
                    setTextViewText(R.id.widget_updated, timeStr)
                    setTextViewText(R.id.widget_refresh_btn, locCtx.getString(R.string.refresh))
                    setTextViewText(R.id.widget_cell_line, cellLine)
                    setTextViewText(R.id.widget_wifi_line, wifiLine)
                    setOnClickPendingIntent(R.id.widget_root, openIntent)
                    setOnClickPendingIntent(R.id.widget_refresh_btn, refreshIntent)
                }
                manager.updateAppWidget(id, views)
            }
        }
    }
}
