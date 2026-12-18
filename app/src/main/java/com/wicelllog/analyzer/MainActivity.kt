package com.wicelllog.analyzer

import android.content.Context
import android.graphics.Color
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wicelllog.analyzer.data.model.AppThemeMode
import com.wicelllog.analyzer.data.prefs.WiCellSettings
import com.wicelllog.analyzer.ui.navigation.WiCellNavHost
import com.wicelllog.analyzer.ui.theme.WiCellTheme
import com.wicelllog.analyzer.util.AppLocaleManager

class MainActivity : ComponentActivity() {

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(AppLocaleManager.wrapContext(newBase))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        val container = (application as WiCellLogApp).container

        setContent {
            val settings by container.settingsRepository.settingsFlow.collectAsStateWithLifecycle(
                initialValue = WiCellSettings()
            )
            val systemDark = isSystemInDarkTheme()
            val useDarkBars = when (settings.themeMode) {
                AppThemeMode.DARK, AppThemeMode.OLED_BLACK -> true
                AppThemeMode.LIGHT -> false
                AppThemeMode.SYSTEM -> systemDark
            }

            DisposableEffect(useDarkBars) {
                val style = if (useDarkBars) {
                    SystemBarStyle.dark(Color.TRANSPARENT)
                } else {
                    SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT)
                }
                enableEdgeToEdge(statusBarStyle = style, navigationBarStyle = style)
                onDispose {}
            }

            WiCellTheme(themeMode = settings.themeMode) {
                WiCellNavHost(container = container)
            }
        }
    }

    override fun onStart() {
        super.onStart()
        val container = (application as WiCellLogApp).container
        container.repository.setAppInForeground(true)
        container.locationProvider.startUpdates()
        container.cellularEngine.startDisplayInfoListener()
    }

    override fun onStop() {
        super.onStop()
        val container = (application as WiCellLogApp).container
        container.repository.setAppInForeground(false)
        container.repository.stopGeigerAudio()
        container.compassProvider.stop()
        // Keep GPS updates & telephony display listeners active only if foreground Drive-Test / HUD service is running
        if (!container.repository.isMonitorServiceRunning.value) {
            container.locationProvider.stopUpdates()
            container.cellularEngine.stopDisplayInfoListeners()
        }
    }
}
