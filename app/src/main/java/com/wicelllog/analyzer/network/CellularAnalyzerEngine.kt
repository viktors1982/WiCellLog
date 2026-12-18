package com.wicelllog.analyzer.network

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.telephony.CellIdentityGsm
import android.telephony.CellIdentityLte
import android.telephony.CellIdentityNr
import android.telephony.CellIdentityWcdma
import android.telephony.CellInfo
import android.telephony.CellInfoGsm
import android.telephony.CellInfoLte
import android.telephony.CellInfoNr
import android.telephony.CellInfoWcdma
import android.telephony.CellSignalStrengthGsm
import android.telephony.CellSignalStrengthLte
import android.telephony.CellSignalStrengthNr
import android.telephony.CellSignalStrengthWcdma
import android.telephony.SubscriptionManager
import android.telephony.TelephonyCallback
import android.telephony.TelephonyDisplayInfo
import android.telephony.TelephonyManager
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat
import com.wicelllog.analyzer.data.model.CellGeneration
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import com.wicelllog.analyzer.data.model.NeighborCellSnapshot
import com.wicelllog.analyzer.domain.CellTowerTriangulator
import com.wicelllog.analyzer.domain.RfFrequencyDecoder
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import kotlin.coroutines.resume

data class CellularReadout(
    val servingCell: CellTowerSnapshot?,
    val neighbors: List<NeighborCellSnapshot>,
    val simSlotCount: Int,
    val activeSlotIndex: Int,
    val is5gNsaAnchor: Boolean = false
)

class CellularAnalyzerEngine(private val context: Context) {

    private val baseTelephony: TelephonyManager? =
        context.applicationContext.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
    private val subscriptionManager: SubscriptionManager? =
        context.applicationContext.getSystemService(Context.TELEPHONY_SUBSCRIPTION_SERVICE) as? SubscriptionManager

    private val callbackExecutor = Executors.newSingleThreadExecutor()

    private val displayOverridesBySubId = ConcurrentHashMap<Int, Int>()

    private val displayRegistry: DisplayInfoRegistry? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            DisplayInfoRegistry(callbackExecutor, displayOverridesBySubId)
        } else {
            null
        }

    fun hasPermissions(): Boolean {
        val loc = ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) ==
            PackageManager.PERMISSION_GRANTED
        return loc
    }

    fun hasPhoneStatePermission(): Boolean =
        ContextCompat.checkSelfPermission(context, Manifest.permission.READ_PHONE_STATE) ==
            PackageManager.PERMISSION_GRANTED

    /**
     * Registers one TelephonyCallback.DisplayInfoListener per active SIM subscription (API 31+)
     * so Dual-SIM slots maintain completely independent 5G NSA display override states.
     * Safe to invoke repeatedly on permission grant, Activity resume, or SIM hot-swap.
     */
    @SuppressLint("MissingPermission")
    fun startDisplayInfoListener() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
        if (!hasPhoneStatePermission()) return
        val tm = baseTelephony ?: return
        val registry = displayRegistry ?: return
        val activeSubIds = runCatching {
            subscriptionManager?.activeSubscriptionInfoList?.map { it.subscriptionId }
        }.getOrNull().orEmpty()
        registry.syncSubscriptions(tm, activeSubIds)
    }

    fun stopDisplayInfoListeners() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            displayRegistry?.clearAll()
        } else {
            displayOverridesBySubId.clear()
        }
    }

    @SuppressLint("MissingPermission")
    fun getActiveSimSlotCount(): Int {
        if (!hasPhoneStatePermission()) return 1
        return runCatching {
            subscriptionManager?.activeSubscriptionInfoList?.size?.coerceAtLeast(1) ?: 1
        }.getOrDefault(1)
    }

    @SuppressLint("MissingPermission")
    private fun resolveSlotTelephony(slotIndex: Int): Pair<TelephonyManager, Int>? {
        val tm = baseTelephony ?: return null
        if (!hasPhoneStatePermission()) return tm to DEFAULT_SUB_ID
        val subs = runCatching { subscriptionManager?.activeSubscriptionInfoList }.getOrNull().orEmpty()
        val chosen = subs.firstOrNull { it.simSlotIndex == slotIndex } ?: subs.getOrNull(slotIndex)
        return if (chosen != null) {
            tm.createForSubscriptionId(chosen.subscriptionId) to chosen.subscriptionId
        } else {
            tm to DEFAULT_SUB_ID
        }
    }

    @SuppressLint("MissingPermission")
    suspend fun readCellular(slotIndex: Int = 0): CellularReadout {
        val simCount = getActiveSimSlotCount()
        if (!hasPermissions()) {
            return CellularReadout(null, emptyList(), simCount, slotIndex)
        }
        val (tm, subId) = resolveSlotTelephony(slotIndex)
            ?: return CellularReadout(null, emptyList(), simCount, slotIndex)

        // Ensure DisplayInfoListener is registered for this subscription (handles late permission grant / SIM swap)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            hasPhoneStatePermission() &&
            displayRegistry?.hasRegistered(subId) != true
        ) {
            startDisplayInfoListener()
        }

        // Request a fresh modem cell scan on Android 10+ (fallback to cached allCellInfo)
        val cellInfoList: List<CellInfo> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            requestFreshCellInfo(tm) ?: runCatching { tm.allCellInfo }.getOrNull().orEmpty()
        } else {
            runCatching { tm.allCellInfo }.getOrNull().orEmpty()
        }

        val operatorName = runCatching { tm.networkOperatorName }.getOrNull().orEmpty()
        val isNsaOverride = isSlotNsaOverride(displayOverridesBySubId, subId, Build.VERSION.SDK_INT)

        val parsed = cellInfoList.mapNotNull { info -> parseCellInfo(info, slotIndex, operatorName, isNsaOverride) }

        val serving = parsed.firstOrNull { it.isRegistered } ?: parsed.firstOrNull()
        val servingSig = serving?.primarySignalDbm

        val neighbors = parsed
            .filter { it !== serving }
            .map { cell ->
                NeighborCellSnapshot(
                    generation = cell.generation,
                    pciOrPsc = cell.pciOrPsc,
                    earfcnOrArfcn = cell.earfcnOrArfcn,
                    bandName = cell.bandInfo.bandName,
                    rsrpOrRssiDbm = cell.primarySignalDbm,
                    rsrqDb = cell.rsrqDb,
                    ci = cell.ci.takeIf { it > 0L },
                    tacOrLac = cell.tacOrLac.takeIf { it > 0 },
                    deltaFromServingDbm = if (servingSig != null && cell.primarySignalDbm > -140) {
                        cell.primarySignalDbm - servingSig
                    } else {
                        null
                    }
                )
            }
            .sortedByDescending { it.rsrpOrRssiDbm }

        return CellularReadout(
            servingCell = serving,
            neighbors = neighbors,
            simSlotCount = simCount,
            activeSlotIndex = slotIndex,
            is5gNsaAnchor = isNsaOverride && serving?.generation == CellGeneration.NR_5G_NSA
        )
    }

    @SuppressLint("MissingPermission")
    private suspend fun requestFreshCellInfo(tm: TelephonyManager): List<CellInfo>? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null
        // Guard against OEM modems where requestCellInfoUpdate never fires onCellInfo/onError
        return withTimeoutOrNull(2_500L) {
            suspendCancellableCoroutine { cont ->
                try {
                    tm.requestCellInfoUpdate(
                        callbackExecutor,
                        object : TelephonyManager.CellInfoCallback() {
                            override fun onCellInfo(cellInfo: MutableList<CellInfo>) {
                                if (cont.isActive) cont.resume(cellInfo)
                            }

                            override fun onError(errorCode: Int, detail: Throwable?) {
                                if (cont.isActive) cont.resume(null)
                            }
                        }
                    )
                } catch (_: Throwable) {
                    if (cont.isActive) cont.resume(null)
                }
            }
        }
    }

    private fun parseCellInfo(
        info: CellInfo,
        slotIndex: Int,
        fallbackOperator: String,
        isNsaOverride: Boolean
    ): CellTowerSnapshot? {
        val now = System.currentTimeMillis()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && info is CellInfoNr) {
            val id = info.cellIdentity as? CellIdentityNr ?: return null
            val ss = info.cellSignalStrength as? CellSignalStrengthNr ?: return null
            val mcc = id.mccString?.toIntOrNull() ?: 0
            val mnc = id.mncString?.toIntOrNull() ?: 0
            val nci = id.nci.takeIf { it != CellInfo.UNAVAILABLE_LONG && it > 0L } ?: 0L
            val tac = id.tac.takeIf { it != CellInfo.UNAVAILABLE && it >= 0 } ?: 0
            val pci = id.pci.takeIf { it != CellInfo.UNAVAILABLE && it >= 0 } ?: -1
            val arfcn = id.nrarfcn.takeIf { it != CellInfo.UNAVAILABLE && it >= 0 } ?: -1
            val rsrp = ss.ssRsrp.takeIf { it != CellInfo.UNAVAILABLE && it in -140..-40 }
            val rsrq = ss.ssRsrq.takeIf { it != CellInfo.UNAVAILABLE && it in -34..3 }
            val sinr = ss.ssSinr.takeIf { it != CellInfo.UNAVAILABLE && it in -23..40 }
            val ta = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ss.timingAdvanceMicros.takeIf { it != CellInfo.UNAVAILABLE && it in 0..1282 }
            } else {
                null
            }
            val gen = CellGeneration.NR_5G_SA
            val bandInfo = RfFrequencyDecoder.decodeCellBand(gen, arfcn)
            val (gnb, sector) = RfFrequencyDecoder.extractNrGnbAndSector(nci) ?: (null to null)
            val score = RfFrequencyDecoder.cellQualityScore(rsrp, sinr)
            return CellTowerSnapshot(
                slotIndex = slotIndex,
                operatorName = id.operatorAlphaLong?.toString()?.ifBlank { fallbackOperator } ?: fallbackOperator,
                mcc = mcc,
                mnc = mnc,
                generation = gen,
                ci = nci,
                enbId = gnb,
                sectorId = sector,
                tacOrLac = tac,
                pciOrPsc = pci,
                earfcnOrArfcn = arfcn,
                bandInfo = bandInfo,
                rsrpDbm = rsrp,
                rsrqDb = rsrq,
                sinrDb = sinr,
                rssiDbm = ss.dbm.takeIf { it in -140..-40 },
                timingAdvance = ta,
                estimatedTaDistanceMeters = CellTowerTriangulator.estimateDistanceFromTimingAdvance(gen, ta),
                isRegistered = info.isRegistered,
                qualityScore = score,
                grade = RfFrequencyDecoder.gradeFromScore(score),
                timestampMs = now
            )
        }

        return when (info) {
            is CellInfoLte -> {
                val id: CellIdentityLte = info.cellIdentity
                val ss: CellSignalStrengthLte = info.cellSignalStrength
                val mcc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    id.mccString?.toIntOrNull() ?: 0
                } else {
                    @Suppress("DEPRECATION")
                    id.mcc.takeIf { it in 100..999 } ?: 0
                }
                val mnc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    id.mncString?.toIntOrNull() ?: 0
                } else {
                    @Suppress("DEPRECATION")
                    id.mnc.takeIf { it in 0..999 } ?: 0
                }
                val ci = id.ci.takeIf { it != CellInfo.UNAVAILABLE && it > 0 }?.toLong() ?: 0L
                val tac = id.tac.takeIf { it != CellInfo.UNAVAILABLE && it >= 0 } ?: 0
                val pci = id.pci.takeIf { it != CellInfo.UNAVAILABLE && it >= 0 } ?: -1
                val earfcn = id.earfcn.takeIf { it != CellInfo.UNAVAILABLE && it >= 0 } ?: -1
                val rsrp = ss.rsrp.takeIf { it != CellInfo.UNAVAILABLE && it in -140..-40 }
                val rsrq = ss.rsrq.takeIf { it != CellInfo.UNAVAILABLE && it in -34..3 }
                val sinr = ss.rssnr.takeIf { it != CellInfo.UNAVAILABLE && it in -20..40 }
                val cqi = ss.cqi.takeIf { it != CellInfo.UNAVAILABLE && it in 0..15 }
                val ta = ss.timingAdvance.takeIf { it != CellInfo.UNAVAILABLE && it in 0..1282 }
                val bw = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    id.bandwidth.takeIf { it != CellInfo.UNAVAILABLE && it > 0 }
                } else {
                    null
                }
                val gen = if (info.isRegistered && isNsaOverride) CellGeneration.NR_5G_NSA else CellGeneration.LTE_4G
                val bandInfo = RfFrequencyDecoder.decodeLteEarfcn(earfcn)
                val (enb, sector) = RfFrequencyDecoder.extractLteEnbAndSector(ci) ?: (null to null)
                val score = RfFrequencyDecoder.cellQualityScore(rsrp ?: ss.dbm, sinr)
                val op = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    id.operatorAlphaLong?.toString()?.ifBlank { fallbackOperator } ?: fallbackOperator
                } else {
                    fallbackOperator
                }

                CellTowerSnapshot(
                    slotIndex = slotIndex,
                    operatorName = op,
                    mcc = mcc,
                    mnc = mnc,
                    generation = gen,
                    ci = ci,
                    enbId = enb,
                    sectorId = sector,
                    tacOrLac = tac,
                    pciOrPsc = pci,
                    earfcnOrArfcn = earfcn,
                    bandInfo = bandInfo,
                    rsrpDbm = rsrp,
                    rsrqDb = rsrq,
                    sinrDb = sinr,
                    rssiDbm = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        ss.rssi.takeIf { it != CellInfo.UNAVAILABLE && it in -140..-40 } ?: ss.dbm
                    } else {
                        ss.dbm
                    },
                    cqi = cqi,
                    timingAdvance = ta,
                    estimatedTaDistanceMeters = CellTowerTriangulator.estimateDistanceFromTimingAdvance(CellGeneration.LTE_4G, ta),
                    bandwidthKhz = bw,
                    isRegistered = info.isRegistered,
                    qualityScore = score,
                    grade = RfFrequencyDecoder.gradeFromScore(score),
                    timestampMs = now
                )
            }

            is CellInfoWcdma -> {
                val id: CellIdentityWcdma = info.cellIdentity
                val ss: CellSignalStrengthWcdma = info.cellSignalStrength
                val mcc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    id.mccString?.toIntOrNull() ?: 0
                } else {
                    @Suppress("DEPRECATION")
                    id.mcc.takeIf { it in 100..999 } ?: 0
                }
                val mnc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    id.mncString?.toIntOrNull() ?: 0
                } else {
                    @Suppress("DEPRECATION")
                    id.mnc.takeIf { it in 0..999 } ?: 0
                }
                val cid = id.cid.takeIf { it != CellInfo.UNAVAILABLE && it > 0 }?.toLong() ?: 0L
                val lac = id.lac.takeIf { it != CellInfo.UNAVAILABLE && it >= 0 } ?: 0
                val psc = id.psc.takeIf { it != CellInfo.UNAVAILABLE && it >= 0 } ?: -1
                val uarfcn = id.uarfcn.takeIf { it != CellInfo.UNAVAILABLE && it >= 0 } ?: -1
                val dbm = ss.dbm.takeIf { it in -140..-40 }
                val score = RfFrequencyDecoder.cellQualityScore(dbm)
                CellTowerSnapshot(
                    slotIndex = slotIndex,
                    operatorName = fallbackOperator,
                    mcc = mcc,
                    mnc = mnc,
                    generation = CellGeneration.WCDMA_3G,
                    ci = cid,
                    tacOrLac = lac,
                    pciOrPsc = psc,
                    earfcnOrArfcn = uarfcn,
                    bandInfo = RfFrequencyDecoder.decodeUarfcn(uarfcn),
                    rssiDbm = dbm,
                    isRegistered = info.isRegistered,
                    qualityScore = score,
                    grade = RfFrequencyDecoder.gradeFromScore(score),
                    timestampMs = now
                )
            }

            is CellInfoGsm -> {
                val id: CellIdentityGsm = info.cellIdentity
                val ss: CellSignalStrengthGsm = info.cellSignalStrength
                val mcc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    id.mccString?.toIntOrNull() ?: 0
                } else {
                    @Suppress("DEPRECATION")
                    id.mcc.takeIf { it in 100..999 } ?: 0
                }
                val mnc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    id.mncString?.toIntOrNull() ?: 0
                } else {
                    @Suppress("DEPRECATION")
                    id.mnc.takeIf { it in 0..999 } ?: 0
                }
                val cid = id.cid.takeIf { it != CellInfo.UNAVAILABLE && it > 0 }?.toLong() ?: 0L
                val lac = id.lac.takeIf { it != CellInfo.UNAVAILABLE && it >= 0 } ?: 0
                val arfcn = id.arfcn.takeIf { it != CellInfo.UNAVAILABLE && it >= 0 } ?: -1
                val ta = ss.timingAdvance.takeIf { it != CellInfo.UNAVAILABLE && it in 0..63 }
                val dbm = ss.dbm.takeIf { it in -140..-40 }
                val score = RfFrequencyDecoder.cellQualityScore(dbm)
                CellTowerSnapshot(
                    slotIndex = slotIndex,
                    operatorName = fallbackOperator,
                    mcc = mcc,
                    mnc = mnc,
                    generation = CellGeneration.GSM_2G,
                    ci = cid,
                    tacOrLac = lac,
                    earfcnOrArfcn = arfcn,
                    bandInfo = RfFrequencyDecoder.decodeGsmArfcn(arfcn),
                    rssiDbm = dbm,
                    timingAdvance = ta,
                    estimatedTaDistanceMeters = CellTowerTriangulator.estimateDistanceFromTimingAdvance(CellGeneration.GSM_2G, ta),
                    isRegistered = info.isRegistered,
                    qualityScore = score,
                    grade = RfFrequencyDecoder.gradeFromScore(score),
                    timestampMs = now
                )
            }

            else -> null
        }
    }

    @RequiresApi(Build.VERSION_CODES.S)
    private class DisplayInfoRegistry(
        private val executor: Executor,
        private val overridesBySubId: ConcurrentHashMap<Int, Int>
    ) {
        private val lock = Any()
        private val callbacks = HashMap<Int, Pair<TelephonyManager, TelephonyCallback>>()

        fun syncSubscriptions(baseTelephony: TelephonyManager, activeSubIds: List<Int>) {
            synchronized(lock) {
                val desiredIds = desiredSubscriptionIds(activeSubIds)

                // Unregister listeners for removed subscriptions (or default fallback once real SIMs are active)
                val staleIds = callbacks.keys.filter { it !in desiredIds }
                for (subId in staleIds) {
                    callbacks.remove(subId)?.let { (tm, cb) ->
                        runCatching { tm.unregisterTelephonyCallback(cb) }
                    }
                    overridesBySubId.remove(subId)
                }

                // Register an independent DisplayInfoListener for each active SIM subscription
                for (subId in desiredIds) {
                    if (callbacks.containsKey(subId)) continue
                    val subTm = if (subId == DEFAULT_SUB_ID) {
                        baseTelephony
                    } else {
                        baseTelephony.createForSubscriptionId(subId)
                    }
                    val cb = object : TelephonyCallback(), TelephonyCallback.DisplayInfoListener {
                        override fun onDisplayInfoChanged(telephonyDisplayInfo: TelephonyDisplayInfo) {
                            overridesBySubId[subId] = telephonyDisplayInfo.overrideNetworkType
                        }
                    }
                    runCatching {
                        subTm.registerTelephonyCallback(executor, cb)
                        callbacks[subId] = subTm to cb
                    }
                }
            }
        }

        fun hasRegistered(subId: Int): Boolean = synchronized(lock) {
            callbacks.containsKey(subId)
        }

        fun clearAll() {
            synchronized(lock) {
                for ((_, pair) in callbacks) {
                    runCatching { pair.first.unregisterTelephonyCallback(pair.second) }
                }
                callbacks.clear()
                overridesBySubId.clear()
            }
        }
    }

    companion object {
        internal const val DEFAULT_SUB_ID: Int = SubscriptionManager.INVALID_SUBSCRIPTION_ID

        internal fun desiredSubscriptionIds(activeSubIds: List<Int>): Set<Int> =
            if (activeSubIds.isNotEmpty()) activeSubIds.toSet() else setOf(DEFAULT_SUB_ID)

        @SuppressLint("InlinedApi")
        internal fun isNsaOverrideType(overrideType: Int, sdkInt: Int): Boolean = when {
            sdkInt >= Build.VERSION_CODES.S ->
                overrideType == TelephonyDisplayInfo.OVERRIDE_NETWORK_TYPE_NR_NSA ||
                    overrideType == TelephonyDisplayInfo.OVERRIDE_NETWORK_TYPE_NR_ADVANCED
            sdkInt >= Build.VERSION_CODES.R ->
                overrideType == TelephonyDisplayInfo.OVERRIDE_NETWORK_TYPE_NR_NSA
            else -> false
        }

        internal fun isSlotNsaOverride(
            overridesBySubId: Map<Int, Int>,
            subId: Int,
            sdkInt: Int
        ): Boolean {
            val overrideType = overridesBySubId[subId] ?: return false
            return isNsaOverrideType(overrideType, sdkInt)
        }
    }
}
