package com.wicelllog.analyzer.network

import android.os.Build
import android.telephony.TelephonyDisplayInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Verifies Dual-SIM per-subscription 5G NSA display override isolation
 * so SIM slot 2 never inherits SIM slot 1's NR_NSA / NR_ADVANCED state.
 */
class CellularAnalyzerEngineTest {

    @Test
    fun dualSimNsaDisplayOverridesAreIsolatedPerSubscription() {
        val overrides = mapOf(
            101 to TelephonyDisplayInfo.OVERRIDE_NETWORK_TYPE_NR_NSA,
            202 to TelephonyDisplayInfo.OVERRIDE_NETWORK_TYPE_NONE
        )

        assertTrue(CellularAnalyzerEngine.isSlotNsaOverride(overrides, subId = 101, sdkInt = Build.VERSION_CODES.UPSIDE_DOWN_CAKE))
        assertFalse(CellularAnalyzerEngine.isSlotNsaOverride(overrides, subId = 202, sdkInt = Build.VERSION_CODES.UPSIDE_DOWN_CAKE))
        assertFalse(CellularAnalyzerEngine.isSlotNsaOverride(overrides, subId = 303, sdkInt = Build.VERSION_CODES.UPSIDE_DOWN_CAKE))
    }

    @Test
    fun nrAdvancedOverrideHandledByApiLevel() {
        val overrides = mapOf(
            101 to TelephonyDisplayInfo.OVERRIDE_NETWORK_TYPE_NR_ADVANCED,
            202 to TelephonyDisplayInfo.OVERRIDE_NETWORK_TYPE_NR_NSA
        )

        // API 31+ (Android 12+) treats both NR_NSA and NR_ADVANCED as 5G NSA/Advanced
        assertTrue(CellularAnalyzerEngine.isSlotNsaOverride(overrides, subId = 101, sdkInt = Build.VERSION_CODES.S))
        assertTrue(CellularAnalyzerEngine.isSlotNsaOverride(overrides, subId = 202, sdkInt = Build.VERSION_CODES.S))

        // API 30 (Android 11) recognizes NR_NSA only
        assertFalse(CellularAnalyzerEngine.isSlotNsaOverride(overrides, subId = 101, sdkInt = Build.VERSION_CODES.R))
        assertTrue(CellularAnalyzerEngine.isSlotNsaOverride(overrides, subId = 202, sdkInt = Build.VERSION_CODES.R))

        // API 29 and below have no TelephonyDisplayInfo override
        assertFalse(CellularAnalyzerEngine.isSlotNsaOverride(overrides, subId = 202, sdkInt = Build.VERSION_CODES.Q))
    }

    @Test
    fun desiredSubscriptionIdsFallsBackToDefaultOnlyWhenNoActiveSims() {
        assertEquals(setOf(1, 2), CellularAnalyzerEngine.desiredSubscriptionIds(listOf(1, 2)))
        assertEquals(setOf(CellularAnalyzerEngine.DEFAULT_SUB_ID), CellularAnalyzerEngine.desiredSubscriptionIds(emptyList()))
    }
}
