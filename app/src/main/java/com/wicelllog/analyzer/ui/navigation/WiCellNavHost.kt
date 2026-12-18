package com.wicelllog.analyzer.ui.navigation

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.CellTower
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Sensors
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.wicelllog.analyzer.AppContainer
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.ui.MainViewModel
import com.wicelllog.analyzer.ui.cell.CellMapScreen
import com.wicelllog.analyzer.ui.live.LiveDashboardScreen
import com.wicelllog.analyzer.ui.logs.LogsScreen
import com.wicelllog.analyzer.ui.onboarding.OnboardingSheet
import com.wicelllog.analyzer.ui.settings.SettingsScreen
import com.wicelllog.analyzer.ui.tools.NetworkToolsScreen
import com.wicelllog.analyzer.ui.wifi.WifiAnalyzerScreen

private enum class NavDest(val route: String, val labelRes: Int, val icon: ImageVector) {
    LIVE("live", R.string.nav_live, Icons.Default.Sensors),
    WIFI("wifi", R.string.nav_wifi, Icons.Default.Wifi),
    CELL("cell", R.string.nav_cell, Icons.Default.CellTower),
    TOOLS("tools", R.string.nav_tools, Icons.Default.Build),
    LOGS("logs", R.string.nav_logs, Icons.Default.History)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WiCellNavHost(container: AppContainer) {
    val context = LocalContext.current
    val navController = rememberNavController()
    val viewModel: MainViewModel = viewModel(factory = MainViewModel.Factory(container.repository))

    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val statusBanner by viewModel.statusBanner.collectAsStateWithLifecycle()
    val snackbarHostState = remember { SnackbarHostState() }

    val requiredPermissions = remember {
        buildList {
            add(Manifest.permission.ACCESS_FINE_LOCATION)
            add(Manifest.permission.ACCESS_COARSE_LOCATION)
            add(Manifest.permission.READ_PHONE_STATE)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                add(Manifest.permission.POST_NOTIFICATIONS)
                add(Manifest.permission.NEARBY_WIFI_DEVICES)
            }
        }.toTypedArray()
    }

    var hasLocationPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    var hasPhoneStatePermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.READ_PHONE_STATE) ==
                PackageManager.PERMISSION_GRANTED
        )
    }

    // Re-check runtime permissions whenever returning from Android system Settings
    LifecycleResumeEffect(Unit) {
        val locGranted = ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) ==
            PackageManager.PERMISSION_GRANTED
        val phoneGranted = ContextCompat.checkSelfPermission(context, Manifest.permission.READ_PHONE_STATE) ==
            PackageManager.PERMISSION_GRANTED
        var shouldRefresh = false
        if (locGranted != hasLocationPermission) {
            hasLocationPermission = locGranted
            if (locGranted) {
                container.locationProvider.startUpdates()
            } else {
                container.locationProvider.stopUpdates()
            }
            shouldRefresh = true
        }
        if (phoneGranted != hasPhoneStatePermission) {
            hasPhoneStatePermission = phoneGranted
            if (phoneGranted) {
                container.cellularEngine.startDisplayInfoListener()
            } else {
                container.cellularEngine.stopDisplayInfoListeners()
            }
            shouldRefresh = true
        } else if (phoneGranted) {
            // Keep per-SIM DisplayInfoListeners synced if SIM/eSIM state changed while backgrounded
            container.cellularEngine.startDisplayInfoListener()
        }
        if (shouldRefresh) {
            viewModel.refreshNow()
        }
        onPauseOrDispose {}
    }

    val permLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { results ->
        val locGranted = results[Manifest.permission.ACCESS_FINE_LOCATION] == true ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) ==
            PackageManager.PERMISSION_GRANTED
        val phoneGranted = results[Manifest.permission.READ_PHONE_STATE] == true ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.READ_PHONE_STATE) ==
            PackageManager.PERMISSION_GRANTED
        hasLocationPermission = locGranted
        hasPhoneStatePermission = phoneGranted
        if (locGranted) {
            container.locationProvider.startUpdates()
        } else {
            container.locationProvider.stopUpdates()
        }
        if (phoneGranted) {
            container.cellularEngine.startDisplayInfoListener()
        } else {
            container.cellularEngine.stopDisplayInfoListeners()
        }
        if (locGranted || phoneGranted) {
            viewModel.refreshNow()
        }
    }

    LaunchedEffect(statusBanner) {
        val msg = statusBanner
        if (msg != null) {
            snackbarHostState.showSnackbar(msg.resolve(context))
            viewModel.clearStatusBanner()
        }
    }

    val navBackStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = navBackStackEntry?.destination?.route ?: NavDest.LIVE.route

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    val titleText = when (currentRoute) {
                        NavDest.LIVE.route -> stringResource(R.string.app_name)
                        NavDest.WIFI.route -> stringResource(R.string.nav_wifi)
                        NavDest.CELL.route -> stringResource(R.string.nav_cell)
                        NavDest.TOOLS.route -> stringResource(R.string.nav_tools)
                        NavDest.LOGS.route -> stringResource(R.string.nav_logs)
                        "settings" -> stringResource(R.string.nav_settings)
                        else -> stringResource(R.string.app_name)
                    }
                    Text(titleText)
                },
                navigationIcon = {
                    if (currentRoute == "settings") {
                        IconButton(onClick = { navController.popBackStack() }) {
                            Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.cd_back))
                        }
                    }
                },
                actions = {
                    if (currentRoute != "settings") {
                        IconButton(onClick = { navController.navigate("settings") }) {
                            Icon(Icons.Default.Settings, contentDescription = stringResource(R.string.nav_settings))
                        }
                    }
                }
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            NavigationBar {
                NavDest.entries.forEach { dest ->
                    NavigationBarItem(
                        selected = currentRoute == dest.route,
                        onClick = {
                            navController.navigate(dest.route) {
                                popUpTo(navController.graph.findStartDestination().id) {
                                    saveState = true
                                }
                                launchSingleTop = true
                                restoreState = true
                            }
                        },
                        icon = { Icon(dest.icon, contentDescription = stringResource(dest.labelRes)) },
                        label = {
                            Text(
                                stringResource(dest.labelRes),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    )
                }
            }
        }
    ) { innerPadding ->
        NavHost(
            navController = navController,
            startDestination = NavDest.LIVE.route,
            modifier = Modifier.padding(innerPadding)
        ) {
            composable(NavDest.LIVE.route) {
                LiveDashboardScreen(
                    viewModel = viewModel,
                    hasRequiredPermissions = hasLocationPermission && hasPhoneStatePermission,
                    onRequestPermissions = { permLauncher.launch(requiredPermissions) }
                )
            }
            composable(NavDest.WIFI.route) {
                WifiAnalyzerScreen(viewModel = viewModel)
            }
            composable(NavDest.CELL.route) {
                CellMapScreen(viewModel = viewModel)
            }
            composable(NavDest.TOOLS.route) {
                NetworkToolsScreen(viewModel = viewModel)
            }
            composable(NavDest.LOGS.route) {
                LogsScreen(viewModel = viewModel)
            }
            composable("settings") {
                SettingsScreen(
                    viewModel = viewModel,
                    onRequestPermissions = { permLauncher.launch(requiredPermissions) }
                )
            }
        }
    }

    if (!settings.onboardingCompleted) {
        OnboardingSheet(
            onRequestPermissions = { permLauncher.launch(requiredPermissions) },
            onFinish = { viewModel.completeOnboarding() }
        )
    }
}
