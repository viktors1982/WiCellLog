package com.wicelllog.analyzer.ui.onboarding

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CellTower
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.wicelllog.analyzer.R
import com.wicelllog.analyzer.ui.theme.SignalExcellent
import com.wicelllog.analyzer.ui.theme.WifiCyan

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun OnboardingSheet(
    onRequestPermissions: () -> Unit,
    onFinish: () -> Unit
) {
    var step by remember { mutableIntStateOf(0) }

    ModalBottomSheet(onDismissRequest = onFinish) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp, vertical = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            val (icon, tint, title, desc) = when (step) {
                0 -> Quad(
                    Icons.Default.Wifi,
                    WifiCyan,
                    stringResource(R.string.onboarding_step1_title),
                    stringResource(R.string.onboarding_step1_desc)
                )
                1 -> Quad(
                    Icons.Default.CellTower,
                    SignalExcellent,
                    stringResource(R.string.onboarding_step2_title),
                    stringResource(R.string.onboarding_step2_desc)
                )
                else -> Quad(
                    Icons.Default.Shield,
                    SignalExcellent,
                    stringResource(R.string.onboarding_step3_title),
                    stringResource(R.string.onboarding_step3_desc)
                )
            }

            Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(52.dp))
            Spacer(Modifier.height(14.dp))
            Text(text = title, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(10.dp))
            Text(
                text = desc,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(22.dp))

            if (step == 2) {
                OutlinedButton(
                    onClick = onRequestPermissions,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(stringResource(R.string.grant_permissions))
                }
                Spacer(Modifier.height(10.dp))
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                TextButton(onClick = onFinish) {
                    Text(stringResource(R.string.onboarding_skip))
                }
                Text(stringResource(R.string.onboarding_step_progress, step + 1, 3), style = MaterialTheme.typography.labelMedium)
                Button(
                    onClick = {
                        if (step < 2) step++ else onFinish()
                    }
                ) {
                    Text(
                        if (step < 2) stringResource(R.string.onboarding_next)
                        else stringResource(R.string.onboarding_finish)
                    )
                }
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}

private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)
