package com.wicelllog.analyzer.network

import android.os.Build
import android.telephony.TelephonyDisplayInfo
import com.wicelllog.analyzer.data.model.CellGeneration
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Verifies Dual-SIM per-subscription 5G NSA display override isolation,
 * unsorted/non-contiguous eSIM slot resolution, PLMN-based Dual-SIM serving cell selection,
 * and selective 5G NSA promotion so SIM slot 2 never inherits SIM slot 1's state.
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
    fun desiredSubscriptionIdsFiltersInvalidAndFallsBackOnlyWhenEmpty() {
        assertEquals(setOf(1, 2), CellularAnalyzerEngine.desiredSubscriptionIds(listOf(1, 2)))
        assertEquals(
            setOf(1, 2),
            CellularAnalyzerEngine.desiredSubscriptionIds(listOf(1, CellularAnalyzerEngine.DEFAULT_SUB_ID, 2))
        )
        assertEquals(setOf(CellularAnalyzerEngine.DEFAULT_SUB_ID), CellularAnalyzerEngine.desiredSubscriptionIds(emptyList()))
        assertEquals(
            setOf(CellularAnalyzerEngine.DEFAULT_SUB_ID),
            CellularAnalyzerEngine.desiredSubscriptionIds(listOf(CellularAnalyzerEngine.DEFAULT_SUB_ID))
        )
    }

    @Test
    fun selectSubscriptionForSlotSortsUnsortedNonContiguousEsimSlots() {
        // Unsorted eSIM in physical slot 2 + physical SIM in slot 0
        val subs = listOf(
            CellularAnalyzerEngine.SimSubDescriptor(subscriptionId = 9, simSlotIndex = 2, mcc = 247, mnc = 2),
            CellularAnalyzerEngine.SimSubDescriptor(subscriptionId = 4, simSlotIndex = 0, mcc = 247, mnc = 1)
        )

        val slot0 = CellularAnalyzerEngine.selectSubscriptionForSlot(subs, slotIndex = 0)
        val slot1 = CellularAnalyzerEngine.selectSubscriptionForSlot(subs, slotIndex = 1)

        assertEquals(4, slot0?.subscriptionId)
        assertEquals(9, slot1?.subscriptionId)
    }

    @Test
    fun selectServingCellDistinguishesDualSimRegisteredCellsByPlmnAndSlotIndex() {
        val sim1Cell = CellTowerSnapshot(
            mcc = 247, mnc = 1, generation = CellGeneration.LTE_4G, ci = 1111L, isRegistered = true
        )
        val sim2Cell = CellTowerSnapshot(
            mcc = 247, mnc = 2, generation = CellGeneration.LTE_4G, ci = 2222L, isRegistered = true
        )
        val neighborCell = CellTowerSnapshot(
            mcc = 247, mnc = 1, generation = CellGeneration.LTE_4G, ci = 3333L, isRegistered = false
        )
        val allCells = listOf(sim1Cell, sim2Cell, neighborCell)

        // Selecting SIM 2 (PLMN 247/02) must return sim2Cell, NOT sim1Cell
        val chosenSim2 = CellularAnalyzerEngine.selectServingCell(
            parsed = allCells,
            slotIndex = 1,
            expectedMcc = 247,
            expectedMnc = 2
        )
        assertEquals(2222L, chosenSim2?.ci)

        // Same-carrier Dual-SIM (both 247/01): falls back cleanly by slotIndex
        val sameCarrierCells = listOf(
            sim1Cell,
            sim2Cell.copy(mnc = 1, ci = 4444L)
        )
        val sameCarrierSlot1 = CellularAnalyzerEngine.selectServingCell(
            parsed = sameCarrierCells,
            slotIndex = 1,
            expectedMcc = 247,
            expectedMnc = 1
        )
        assertEquals(4444L, sameCarrierSlot1?.ci)
    }

    @Test
    fun applyNsaOverridePromotesOnlyLteServingCellAndParsesPlmn() {
        val lteServing = CellTowerSnapshot(generation = CellGeneration.LTE_4G, ci = 100L, isRegistered = true)
        val nrSaServing = CellTowerSnapshot(generation = CellGeneration.NR_5G_SA, ci = 200L, isRegistered = true)

        assertEquals(
            CellGeneration.NR_5G_NSA,
            CellularAnalyzerEngine.applyNsaOverrideToServingCell(lteServing, isNsaOverride = true)?.generation
        )
        assertEquals(
            CellGeneration.LTE_4G,
            CellularAnalyzerEngine.applyNsaOverrideToServingCell(lteServing, isNsaOverride = false)?.generation
        )
        // 5G SA must never be downgraded to NSA
        assertEquals(
            CellGeneration.NR_5G_SA,
            CellularAnalyzerEngine.applyNsaOverrideToServingCell(nrSaServing, isNsaOverride = true)?.generation
        )

        assertEquals(247 to 1, CellularAnalyzerEngine.parseNetworkOperatorPlmn("24701"))
        assertEquals(310 to 260, CellularAnalyzerEngine.parseNetworkOperatorPlmn("310260"))
        assertNull(CellularAnalyzerEngine.parseNetworkOperatorPlmn("247"))
        assertNull(CellularAnalyzerEngine.parseNetworkOperatorPlmn("247ab"))
    }
}
