package com.wicelllog.analyzer.ui.settings

import android.content.Intent
import android.provider.Settings
import androidx.core.net.toUri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.data.model.AppThemeMode
import com.wicelllog.analyzer.ui.MainViewModel
import com.wicelllog.analyzer.ui.components.SectionCard
import com.wicelllog.analyzer.util.AppLanguage
import com.wicelllog.analyzer.util.AppLocaleManager
import kotlin.math.roundToInt

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    viewModel: MainViewModel,
    onRequestPermissions: () -> Unit
) {
    val context = LocalContext.current
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val towerCount by viewModel.towerCount.collectAsStateWithLifecycle()
    var currentLang by remember { mutableStateOf(AppLocaleManager.getCurrentLanguage(context)) }
    var apiKeyInput by remember(settings.openCellIdApiKey) { mutableStateOf(settings.openCellIdApiKey) }

    val csvPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            viewModel.importOpenCellIdCsvUri(context, uri)
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Appearance & Bilingual Language Switcher
        item {
            SectionCard(title = stringResource(R.string.settings_appearance)) {
                Text(stringResource(R.string.settings_theme), style = MaterialTheme.typography.labelMedium)
                Spacer(Modifier.height(6.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    FilterChip(
                        selected = settings.themeMode == AppThemeMode.OLED_BLACK,
                        onClick = { viewModel.setThemeMode(AppThemeMode.OLED_BLACK) },
                        label = { Text(stringResource(R.string.settings_theme_oled)) }
                    )
                    FilterChip(
                        selected = settings.themeMode == AppThemeMode.DARK,
                        onClick = { viewModel.setThemeMode(AppThemeMode.DARK) },
                        label = { Text(stringResource(R.string.settings_theme_dark)) }
                    )
                    FilterChip(
                        selected = settings.themeMode == AppThemeMode.SYSTEM,
                        onClick = { viewModel.setThemeMode(AppThemeMode.SYSTEM) },
                        label = { Text(stringResource(R.string.settings_theme_system)) }
                    )
                    FilterChip(
                        selected = settings.themeMode == AppThemeMode.LIGHT,
                        onClick = { viewModel.setThemeMode(AppThemeMode.LIGHT) },
                        label = { Text(stringResource(R.string.settings_theme_light)) }
                    )
                }
                Spacer(Modifier.height(10.dp))
                Text(stringResource(R.string.settings_language), style = MaterialTheme.typography.labelMedium)
                Spacer(Modifier.height(6.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    listOf(
                        AppLanguage.SYSTEM to stringResource(R.string.settings_lang_system),
                        AppLanguage.ENGLISH to stringResource(R.string.settings_lang_en),
                        AppLanguage.LATVIAN to stringResource(R.string.settings_lang_lv)
                    ).forEach { (lang, label) ->
                        FilterChip(
                            selected = currentLang == lang,
                            onClick = {
                                currentLang = lang
                                AppLocaleManager.setLanguage(context, lang)
                            },
                            label = { Text(label) }
                        )
                    }
                }
            }
        }

        // Cell Tower Geolocation Providers
        item {
            SectionCard(
                title = stringResource(R.string.settings_tower_section),
                subtitle = pluralStringResource(R.plurals.settings_towers_cached, towerCount, towerCount)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(stringResource(R.string.settings_beacondb), style = MaterialTheme.typography.titleSmall)
                        Text(
                            stringResource(R.string.settings_beacondb_desc),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = settings.beaconDbLookupEnabled,
                        onCheckedChange = { viewModel.setBeaconDbEnabled(it) }
                    )
                }
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = apiKeyInput,
                    onValueChange = { apiKeyInput = it },
                    label = { Text(stringResource(R.string.settings_opencellid_key)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { viewModel.setOpenCellIdKey(apiKeyInput) }) {
                        Text(stringResource(R.string.save))
                    }
                    OutlinedButton(onClick = { csvPicker.launch(arrayOf("text/*", "application/csv", "*/*")) }) {
                        Text(stringResource(R.string.cell_import_csv))
                    }
                }
                Spacer(Modifier.height(4.dp))
                Text(
                    stringResource(R.string.settings_import_csv_desc),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        // Telemetry & Alerts
        item {
            SectionCard(title = stringResource(R.string.settings_telemetry)) {
                Text(
                    text = "${stringResource(R.string.settings_interval)}: ${settings.samplingIntervalSec}s",
                    style = MaterialTheme.typography.titleSmall
                )
                Slider(
                    value = settings.samplingIntervalSec.toFloat(),
                    onValueChange = { viewModel.setSamplingInterval(it.roundToInt()) },
                    valueRange = 1f..30f,
                    steps = 28
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "${stringResource(R.string.settings_signal_alert)}: ${settings.signalDropThresholdDbm} dBm",
                    style = MaterialTheme.typography.titleSmall
                )
                Slider(
                    value = settings.signalDropThresholdDbm.toFloat(),
                    onValueChange = { viewModel.setSignalDropThreshold(it.roundToInt()) },
                    valueRange = -125f..-90f,
                    steps = 34
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    text = pluralStringResource(
                        R.plurals.settings_retention_value,
                        settings.retentionDays,
                        stringResource(R.string.settings_retention),
                        settings.retentionDays
                    ),
                    style = MaterialTheme.typography.titleSmall
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(7, 30, 90, 365).forEach { d ->
                        FilterChip(
                            selected = settings.retentionDays == d,
                            onClick = { viewModel.setRetentionDays(d) },
                            label = { Text(stringResource(R.string.settings_days_short, d)) }
                        )
                    }
                }
            }
        }

        // Floating RF HUD
        item {
            SectionCard(title = stringResource(R.string.settings_hud_section)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(stringResource(R.string.settings_hud_enable), style = MaterialTheme.typography.titleSmall)
                    Switch(
                        checked = settings.floatingHudEnabled,
                        onCheckedChange = { enabled ->
                            if (enabled && !Settings.canDrawOverlays(context)) {
                                context.startActivity(
                                    Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, "package:${context.packageName}".toUri())
                                )
                            } else {
                                viewModel.toggleFloatingHud(context, enabled)
                            }
                        }
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(stringResource(R.string.settings_hud_clickthrough), style = MaterialTheme.typography.bodyMedium)
                    Switch(
                        checked = settings.floatingHudClickThrough,
                        onCheckedChange = { viewModel.setFloatingHudClickThrough(it) }
                    )
                }
            }
        }

        // Permissions Shortcut
        item {
            SectionCard(title = stringResource(R.string.settings_permissions)) {
                Button(onClick = onRequestPermissions, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.grant_permissions))
                }
            }
        }

        // LogHub Updater Shortcut
        item {
            SectionCard(title = stringResource(R.string.settings_updates_section)) {
                Text(
                    text = stringResource(R.string.settings_check_updates_loghub_desc),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = {
                        val hubIntent = Intent("com.loghub.suite.ACTION_CHECK_UPDATES").apply {
                            putExtra("extra_package_id", context.packageName)
                            putExtra("extra_auto_check", true)
                        }
                        val launched = runCatching {
                            if (hubIntent.resolveActivity(context.packageManager) != null) {
                                context.startActivity(hubIntent)
                                true
                            } else {
                                false
                            }
                        }.getOrDefault(false)
                        if (!launched) {
                            runCatching {
                                context.startActivity(
                                    Intent(Intent.ACTION_VIEW, "https://github.com/viktors1982/LogHub/releases".toUri())
                                )
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(stringResource(R.string.settings_check_updates_loghub))
                }
            }
        }
    }
}
