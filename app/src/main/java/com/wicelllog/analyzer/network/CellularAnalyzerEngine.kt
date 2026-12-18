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
import com.wicelllog.analyzer.data.model.SimSlotTelemetry
import com.wicelllog.analyzer.domain.CellTowerTriangulator
import com.wicelllog.analyzer.domain.RfEngineeringCalculator
import com.wicelllog.analyzer.domain.RfFrequencyDecoder
import com.wicelllog.analyzer.domain.UltraRfAndCalcEngine
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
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

    private val displayRegistry: DisplayInfoRegistry? = when {
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S ->
            Api31DisplayInfoRegistry(callbackExecutor, displayOverridesBySubId)
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.R ->
            Api30DisplayInfoRegistry(callbackExecutor, displayOverridesBySubId)
        else -> null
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
     * Registers one DisplayInfo listener per active SIM subscription (API 31+ TelephonyCallback,
     * API 30 PhoneStateListener) so Dual-SIM slots maintain completely independent 5G NSA display
     * override states. Safe to invoke repeatedly on permission grant, Activity resume, or SIM hot-swap.
     */
    @SuppressLint("MissingPermission")
    fun startDisplayInfoListener() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        if (!hasPhoneStatePermission()) {
            stopDisplayInfoListeners()
            return
        }
        val tm = baseTelephony ?: return
        val registry = displayRegistry ?: return
        val activeSubIds = readActiveSubscriptions().map { it.subscriptionId }
        registry.syncSubscriptions(tm, activeSubIds)
    }

    fun stopDisplayInfoListeners() {
        displayRegistry?.clearAll()
        displayOverridesBySubId.clear()
    }

    @SuppressLint("MissingPermission")
    private fun readActiveSubscriptions(): List<SimSubDescriptor> {
        if (!hasPhoneStatePermission()) return emptyList()
        return runCatching {
            subscriptionManager?.activeSubscriptionInfoList.orEmpty().mapNotNull { info ->
                if (info.subscriptionId == DEFAULT_SUB_ID) return@mapNotNull null
                val mcc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    info.mccString?.toIntOrNull()
                } else {
                    @Suppress("DEPRECATION")
                    info.mcc.takeIf { it in 100..999 }
                }
                val mnc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    info.mncString?.toIntOrNull()
                } else {
                    @Suppress("DEPRECATION")
                    info.mnc.takeIf { it in 0..999 }
                }
                SimSubDescriptor(
                    subscriptionId = info.subscriptionId,
                    simSlotIndex = info.simSlotIndex,
                    mcc = mcc,
                    mnc = mnc
                )
            }
        }.getOrDefault(emptyList())
    }

    @SuppressLint("MissingPermission")
    fun getActiveSimSlotCount(): Int {
        if (!hasPhoneStatePermission()) return 1
        return readActiveSubscriptions().size.coerceAtLeast(1)
    }

    private data class ResolvedSlot(
        val telephony: TelephonyManager,
        val subId: Int,
        val expectedMcc: Int?,
        val expectedMnc: Int?
    )

    @SuppressLint("MissingPermission")
    private fun resolveSlotTelephony(slotIndex: Int, activeSubs: List<SimSubDescriptor>): ResolvedSlot? {
        val tm = baseTelephony ?: return null
        if (!hasPhoneStatePermission()) return ResolvedSlot(tm, DEFAULT_SUB_ID, null, null)
        val chosen = selectSubscriptionForSlot(activeSubs, slotIndex)
        return if (chosen != null) {
            val subTm = tm.createForSubscriptionId(chosen.subscriptionId)
            val plmn = parseNetworkOperatorPlmn(runCatching { subTm.networkOperator }.getOrNull())
            ResolvedSlot(
                telephony = subTm,
                subId = chosen.subscriptionId,
                expectedMcc = plmn?.first ?: chosen.mcc,
                expectedMnc = plmn?.second ?: chosen.mnc
            )
        } else {
            val plmn = parseNetworkOperatorPlmn(runCatching { tm.networkOperator }.getOrNull())
            ResolvedSlot(tm, DEFAULT_SUB_ID, plmn?.first, plmn?.second)
        }
    }

    @SuppressLint("MissingPermission")
    suspend fun readCellular(slotIndex: Int = 0): CellularReadout {
        val activeSubs = readActiveSubscriptions()
        val simCount = activeSubs.size.coerceAtLeast(1)
        if (!hasPermissions()) {
            return CellularReadout(null, emptyList(), simCount, slotIndex)
        }
        val resolvedSlot = resolveSlotTelephony(slotIndex, activeSubs)
            ?: return CellularReadout(null, emptyList(), simCount, slotIndex)
        val tm = resolvedSlot.telephony
        val subId = resolvedSlot.subId

        // Keep per-SIM DisplayInfo listeners synced on permission grant/revocation or SIM hot-swap
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            if (!hasPhoneStatePermission()) {
                stopDisplayInfoListeners()
            } else {
                val activeSubIds = activeSubs.map { it.subscriptionId }
                if (displayRegistry?.matchesSubscriptions(activeSubIds) != true ||
                    displayRegistry.hasRegistered(subId) != true
                ) {
                    baseTelephony?.let { displayRegistry?.syncSubscriptions(it, activeSubIds) }
                }
            }
        }

        // Request a fresh modem cell scan on Android 10+ (fallback to cached allCellInfo)
        val cellInfoList: List<CellInfo> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            requestFreshCellInfo(tm) ?: runCatching { tm.allCellInfo }.getOrNull().orEmpty()
        } else {
            runCatching { tm.allCellInfo }.getOrNull().orEmpty()
        }

        val operatorName = runCatching { tm.networkOperatorName }.getOrNull().orEmpty()
        val isNsaOverride = isSlotNsaOverride(displayOverridesBySubId, subId, Build.VERSION.SDK_INT)
        val isNtnActive = detectNonTerrestrialNetwork(tm)

        val parsed = cellInfoList.mapNotNull { info -> parseCellInfo(info, slotIndex, operatorName) }

        val rawServing = selectServingCell(
            parsed = parsed,
            slotIndex = slotIndex,
            expectedMcc = resolvedSlot.expectedMcc,
            expectedMnc = resolvedSlot.expectedMnc
        )
        val serving = applyNsaOverrideToServingCell(rawServing, isNsaOverride)
            ?.let { if (isNtnActive) it.copy(isNonTerrestrialNetwork = true) else it }
        val servingSig = serving?.primarySignalDbm

        val neighbors = parsed
            .filter { it !== rawServing }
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

    /**
     * Feature #63: Reads all active SIM slots simultaneously for side-by-side Dual-SIM comparison.
     */
    suspend fun readAllSimSlots(): List<SimSlotTelemetry> = coroutineScope {
        val count = getActiveSimSlotCount().coerceIn(1, 2)
        (0 until count).map { slot ->
            async {
                val readout = readCellular(slot)
                val serving = readout.servingCell
                val peakMbps = if (serving != null) {
                    RfEngineeringCalculator.estimateCellularThroughput(serving, readout.neighbors, mimoLayers = 2).estimatedPeakMbps
                } else {
                    0.0
                }
                val congestion = UltraRfAndCalcEngine.estimateCellCongestion(serving, readout.neighbors)
                SimSlotTelemetry(
                    slotIndex = slot,
                    servingCell = serving,
                    estimatedPeakMbps = peakMbps,
                    congestion = congestion
                )
            }
        }.awaitAll()
    }

    /**
     * Feature #62: Checks Android 15+ (API 35) `ServiceState.isUsingNonTerrestrialNetwork()`
     * safely to detect Satellite / Direct-to-Cell (NTN) modem sessions.
     */
    @SuppressLint("MissingPermission")
    private fun detectNonTerrestrialNetwork(tm: TelephonyManager): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) return false
        if (!hasPermissions()) return false
        return runCatching {
            tm.serviceState?.isUsingNonTerrestrialNetwork == true
        }.getOrDefault(false)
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
        fallbackOperator: String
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
                val gen = CellGeneration.LTE_4G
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

    private interface DisplayInfoRegistry {
        fun syncSubscriptions(baseTelephony: TelephonyManager, activeSubIds: List<Int>)
        fun hasRegistered(subId: Int): Boolean
        fun matchesSubscriptions(activeSubIds: List<Int>): Boolean
        fun clearAll()
    }

    @RequiresApi(Build.VERSION_CODES.S)
    private class Api31DisplayInfoRegistry(
        private val executor: Executor,
        private val overridesBySubId: ConcurrentHashMap<Int, Int>
    ) : DisplayInfoRegistry {
        private val lock = Any()
        private val callbacks = HashMap<Int, Pair<TelephonyManager, TelephonyCallback>>()

        override fun syncSubscriptions(baseTelephony: TelephonyManager, activeSubIds: List<Int>) {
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

        override fun hasRegistered(subId: Int): Boolean = synchronized(lock) {
            callbacks.containsKey(subId)
        }

        override fun matchesSubscriptions(activeSubIds: List<Int>): Boolean = synchronized(lock) {
            callbacks.keys == desiredSubscriptionIds(activeSubIds)
        }

        override fun clearAll() {
            synchronized(lock) {
                for ((_, pair) in callbacks) {
                    runCatching { pair.first.unregisterTelephonyCallback(pair.second) }
                }
                callbacks.clear()
                overridesBySubId.clear()
            }
        }
    }

    @RequiresApi(Build.VERSION_CODES.R)
    @Suppress("DEPRECATION")
    private class Api30DisplayInfoRegistry(
        private val executor: Executor,
        private val overridesBySubId: ConcurrentHashMap<Int, Int>
    ) : DisplayInfoRegistry {
        private val lock = Any()
        private val listeners = HashMap<Int, Pair<TelephonyManager, android.telephony.PhoneStateListener>>()

        @SuppressLint("MissingPermission")
        override fun syncSubscriptions(baseTelephony: TelephonyManager, activeSubIds: List<Int>) {
            synchronized(lock) {
                val desiredIds = desiredSubscriptionIds(activeSubIds)

                val staleIds = listeners.keys.filter { it !in desiredIds }
                for (subId in staleIds) {
                    listeners.remove(subId)?.let { (tm, listener) ->
                        runCatching { tm.listen(listener, android.telephony.PhoneStateListener.LISTEN_NONE) }
                    }
                    overridesBySubId.remove(subId)
                }

                for (subId in desiredIds) {
                    if (listeners.containsKey(subId)) continue
                    val subTm = if (subId == DEFAULT_SUB_ID) {
                        baseTelephony
                    } else {
                        baseTelephony.createForSubscriptionId(subId)
                    }
                    val listener = object : android.telephony.PhoneStateListener(executor) {
                        override fun onDisplayInfoChanged(telephonyDisplayInfo: TelephonyDisplayInfo) {
                            overridesBySubId[subId] = telephonyDisplayInfo.overrideNetworkType
                        }
                    }
                    runCatching {
                        subTm.listen(listener, android.telephony.PhoneStateListener.LISTEN_DISPLAY_INFO_CHANGED)
                        listeners[subId] = subTm to listener
                    }
                }
            }
        }

        override fun hasRegistered(subId: Int): Boolean = synchronized(lock) {
            listeners.containsKey(subId)
        }

        override fun matchesSubscriptions(activeSubIds: List<Int>): Boolean = synchronized(lock) {
            listeners.keys == desiredSubscriptionIds(activeSubIds)
        }

        override fun clearAll() {
            synchronized(lock) {
                for ((_, pair) in listeners) {
                    runCatching { pair.first.listen(pair.second, android.telephony.PhoneStateListener.LISTEN_NONE) }
                }
                listeners.clear()
                overridesBySubId.clear()
            }
        }
    }

    internal data class SimSubDescriptor(
        val subscriptionId: Int,
        val simSlotIndex: Int,
        val mcc: Int? = null,
        val mnc: Int? = null
    )

    companion object {
        internal const val DEFAULT_SUB_ID: Int = SubscriptionManager.INVALID_SUBSCRIPTION_ID

        internal fun desiredSubscriptionIds(activeSubIds: List<Int>): Set<Int> {
            val valid = activeSubIds.filter { it != DEFAULT_SUB_ID }
            return if (valid.isNotEmpty()) valid.toSet() else setOf(DEFAULT_SUB_ID)
        }

        internal fun selectSubscriptionForSlot(
            subs: List<SimSubDescriptor>,
            slotIndex: Int
        ): SimSubDescriptor? {
            val sorted = subs
                .filter { it.subscriptionId != DEFAULT_SUB_ID }
                .sortedBy { it.simSlotIndex }
            return sorted.firstOrNull { it.simSlotIndex == slotIndex } ?: sorted.getOrNull(slotIndex)
        }

        internal fun parseNetworkOperatorPlmn(networkOperator: String?): Pair<Int, Int>? {
            val raw = networkOperator?.trim().orEmpty()
            if (raw.length !in 5..6 || !raw.all { it.isDigit() }) return null
            val mcc = raw.substring(0, 3).toIntOrNull() ?: return null
            val mnc = raw.substring(3).toIntOrNull() ?: return null
            return mcc to mnc
        }

        internal fun selectServingCell(
            parsed: List<CellTowerSnapshot>,
            slotIndex: Int,
            expectedMcc: Int?,
            expectedMnc: Int?
        ): CellTowerSnapshot? {
            val registered = parsed.filter { it.isRegistered }
            if (registered.isEmpty()) return parsed.firstOrNull()
            if (expectedMcc != null && expectedMnc != null) {
                val plmnMatches = registered.filter { it.mcc == expectedMcc && it.mnc == expectedMnc }
                if (plmnMatches.size == 1) return plmnMatches.first()
                if (plmnMatches.size > 1) return plmnMatches.getOrNull(slotIndex) ?: plmnMatches.first()
            }
            return if (registered.size > 1) {
                registered.getOrNull(slotIndex) ?: registered.first()
            } else {
                registered.first()
            }
        }

        internal fun applyNsaOverrideToServingCell(
            serving: CellTowerSnapshot?,
            isNsaOverride: Boolean
        ): CellTowerSnapshot? {
            if (serving == null || !isNsaOverride) return serving
            return if (serving.generation == CellGeneration.LTE_4G) {
                serving.copy(generation = CellGeneration.NR_5G_NSA)
            } else {
                serving
            }
        }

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
