package com.wicelllog.analyzer.data.prefs

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.wicelllog.analyzer.data.model.AppThemeMode
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

private val Context.dataStore by preferencesDataStore(name = "wicelllog_settings")

data class WiCellSettings(
    val themeMode: AppThemeMode = AppThemeMode.OLED_BLACK,
    val samplingIntervalSec: Int = 3,
    val signalDropThresholdDbm: Int = -112,
    val retentionDays: Int = 30,
    val beaconDbLookupEnabled: Boolean = true,
    val openCellIdApiKey: String = "",
    val floatingHudEnabled: Boolean = false,
    val floatingHudClickThrough: Boolean = false,
    val onboardingCompleted: Boolean = false
)

class SettingsRepository(private val context: Context) {

    private object Keys {
        val THEME_MODE = stringPreferencesKey("theme_mode")
        val SAMPLING_INTERVAL_SEC = intPreferencesKey("sampling_interval_sec")
        val SIGNAL_DROP_THRESHOLD_DBM = intPreferencesKey("signal_drop_threshold_dbm")
        val RETENTION_DAYS = intPreferencesKey("retention_days")
        val BEACONDB_ENABLED = booleanPreferencesKey("beacondb_enabled")
        val OPENCELLID_KEY = stringPreferencesKey("opencellid_key")
        val FLOATING_HUD_ENABLED = booleanPreferencesKey("floating_hud_enabled")
        val FLOATING_HUD_CLICK_THROUGH = booleanPreferencesKey("floating_hud_click_through")
        val ONBOARDING_COMPLETED = booleanPreferencesKey("onboarding_completed")
    }

    val settingsFlow: Flow<WiCellSettings> = context.dataStore.data.map { prefs ->
        WiCellSettings(
            themeMode = AppThemeMode.fromKey(prefs[Keys.THEME_MODE]),
            samplingIntervalSec = (prefs[Keys.SAMPLING_INTERVAL_SEC] ?: 3).coerceIn(1, 60),
            signalDropThresholdDbm = (prefs[Keys.SIGNAL_DROP_THRESHOLD_DBM] ?: -112).coerceIn(-130, -80),
            retentionDays = (prefs[Keys.RETENTION_DAYS] ?: 30).coerceIn(1, 365),
            beaconDbLookupEnabled = prefs[Keys.BEACONDB_ENABLED] ?: true,
            openCellIdApiKey = prefs[Keys.OPENCELLID_KEY].orEmpty(),
            floatingHudEnabled = prefs[Keys.FLOATING_HUD_ENABLED] ?: false,
            floatingHudClickThrough = prefs[Keys.FLOATING_HUD_CLICK_THROUGH] ?: false,
            onboardingCompleted = prefs[Keys.ONBOARDING_COMPLETED] ?: false
        )
    }

    suspend fun current(): WiCellSettings = settingsFlow.first()

    suspend fun setThemeMode(mode: AppThemeMode) {
        context.dataStore.edit { it[Keys.THEME_MODE] = mode.key }
    }

    suspend fun setSamplingIntervalSec(sec: Int) {
        context.dataStore.edit { it[Keys.SAMPLING_INTERVAL_SEC] = sec.coerceIn(1, 60) }
    }

    suspend fun setSignalDropThresholdDbm(dbm: Int) {
        context.dataStore.edit { it[Keys.SIGNAL_DROP_THRESHOLD_DBM] = dbm.coerceIn(-130, -80) }
    }

    suspend fun setRetentionDays(days: Int) {
        context.dataStore.edit { it[Keys.RETENTION_DAYS] = days.coerceIn(1, 365) }
    }

    suspend fun setBeaconDbEnabled(enabled: Boolean) {
        context.dataStore.edit { it[Keys.BEACONDB_ENABLED] = enabled }
    }

    suspend fun setOpenCellIdApiKey(key: String) {
        context.dataStore.edit { it[Keys.OPENCELLID_KEY] = key.trim() }
    }

    suspend fun setFloatingHudEnabled(enabled: Boolean) {
        context.dataStore.edit { it[Keys.FLOATING_HUD_ENABLED] = enabled }
    }

    suspend fun setFloatingHudClickThrough(clickThrough: Boolean) {
        context.dataStore.edit { it[Keys.FLOATING_HUD_CLICK_THROUGH] = clickThrough }
    }

    suspend fun setOnboardingCompleted(completed: Boolean) {
        context.dataStore.edit { it[Keys.ONBOARDING_COMPLETED] = completed }
    }
}
