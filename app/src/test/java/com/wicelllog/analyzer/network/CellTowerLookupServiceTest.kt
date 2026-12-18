package com.wicelllog.analyzer.network

import com.wicelllog.analyzer.data.local.CellTowerEntity
import com.wicelllog.analyzer.data.local.GatewayBaselineEntity
import com.wicelllog.analyzer.data.local.KnownLanDeviceEntity
import com.wicelllog.analyzer.data.local.LogSessionEntity
import com.wicelllog.analyzer.data.local.NetworkSnapshotEntity
import com.wicelllog.analyzer.data.local.RfEventEntity
import com.wicelllog.analyzer.data.local.RfSampleEntity
import com.wicelllog.analyzer.data.local.SecurityAuditHistoryEntity
import com.wicelllog.analyzer.data.local.TowerObservationEntity
import com.wicelllog.analyzer.data.local.WatchedHostEntity
import com.wicelllog.analyzer.data.local.WiCellDao
import com.wicelllog.analyzer.data.local.WolTargetEntity
import com.wicelllog.analyzer.data.model.CellGeneration
import com.wicelllog.analyzer.data.model.CellLookupSource
import com.wicelllog.analyzer.data.model.CellTowerSnapshot
import com.wicelllog.analyzer.data.model.DeviceGeoPoint
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.GZIPOutputStream

/**
 * Integration tests for CellTowerLookupService covering:
 * - Streaming plain `.csv` AND gzipped `.csv.gz` OpenCelliD imports
 * - Tier 1 local lookup matching 5G NSA LTE-anchor cells against imported LTE CSV rows
 * - Tier 4 on-device RF signal-weighted triangulation refinement across observations
 */
class CellTowerLookupServiceTest {

    private class FakeWiCellDao : WiCellDao {
        val towers = LinkedHashMap<String, CellTowerEntity>()
        val observations = mutableListOf<TowerObservationEntity>()

        override suspend fun insertSample(sample: RfSampleEntity): Long = 1L
        override fun observeRecentSamples(limit: Int): Flow<List<RfSampleEntity>> = flowOf(emptyList())
        override fun observeRecentGeoSamples(limit: Int): Flow<List<RfSampleEntity>> = flowOf(emptyList())
        override suspend fun getSamplesForSession(sessionId: Long): List<RfSampleEntity> = emptyList()
        override suspend fun getAllSamples(): List<RfSampleEntity> = emptyList()
        override suspend fun deleteSamplesForSession(sessionId: Long): Int = 0
        override suspend fun deleteSamplesOlderThan(cutoffMs: Long): Int = 0
        override suspend fun insertSession(session: LogSessionEntity): Long = 1L
        override suspend fun finishSession(sessionId: Long, endedAtMs: Long, count: Int, minCell: Int?, avgCell: Int?, minWifi: Int?, avgWifi: Int?) = Unit
        override fun observeSessions(): Flow<List<LogSessionEntity>> = flowOf(emptyList())
        override suspend fun deleteSession(sessionId: Long) = Unit

        override suspend fun upsertTower(tower: CellTowerEntity) {
            towers[tower.towerKey] = tower
        }

        override suspend fun upsertTowers(towers: List<CellTowerEntity>) {
            towers.forEach { this.towers[it.towerKey] = it }
        }

        override suspend fun findTower(mcc: Int, mnc: Int, lacOrTac: Int, cellId: Long): CellTowerEntity? =
            towers.values.firstOrNull {
                it.mcc == mcc && it.mnc == mnc && it.lacOrTac == lacOrTac && it.cellId == cellId
            }

        override suspend fun findTowerByKey(towerKey: String): CellTowerEntity? = towers[towerKey]
        override fun observeTowers(limit: Int): Flow<List<CellTowerEntity>> = flowOf(towers.values.toList())
        override suspend fun findNearbyTowers(minLat: Double, maxLat: Double, minLon: Double, maxLon: Double, limit: Int): List<CellTowerEntity> =
            towers.values.filter { it.latitude in minLat..maxLat && it.longitude in minLon..maxLon }.take(limit)

        override suspend fun getAllTowers(): List<CellTowerEntity> = towers.values.toList()
        override fun observeTowerCount(): Flow<Int> = flowOf(towers.size)

        override suspend fun insertTowerObservation(obs: TowerObservationEntity) {
            observations += obs
        }

        override suspend fun getObservationsForTower(towerKey: String): List<TowerObservationEntity> =
            observations.filter { it.towerKey == towerKey }

        override suspend fun deleteObservationsOlderThan(cutoffMs: Long): Int = 0
        override suspend fun insertEvent(event: RfEventEntity) = Unit
        override fun observeRecentEvents(limit: Int): Flow<List<RfEventEntity>> = flowOf(emptyList())
        override suspend fun deleteEventsOlderThan(cutoffMs: Long): Int = 0
        override suspend fun upsertWolTarget(target: WolTargetEntity) = Unit
        override suspend fun deleteWolTarget(macAddress: String) = Unit
        override fun observeWolTargets(): Flow<List<WolTargetEntity>> = flowOf(emptyList())
        override suspend fun upsertKnownLanDevice(device: KnownLanDeviceEntity) = Unit
        override fun observeKnownLanDevices(): Flow<List<KnownLanDeviceEntity>> = flowOf(emptyList())
        override suspend fun getAllKnownLanDevices(): List<KnownLanDeviceEntity> = emptyList()
        override suspend fun setLanDeviceTrusted(deviceKey: String, trusted: Boolean) = Unit
        override suspend fun setLanDeviceCustomName(deviceKey: String, customName: String) = Unit
        override suspend fun deleteKnownLanDevice(deviceKey: String) = Unit
        override suspend fun upsertWatchedHost(host: WatchedHostEntity) = Unit
        override fun observeWatchedHosts(): Flow<List<WatchedHostEntity>> = flowOf(emptyList())
        override suspend fun getAllWatchedHosts(): List<WatchedHostEntity> = emptyList()
        override suspend fun deleteWatchedHost(host: String) = Unit
        override suspend fun insertSnapshot(snapshot: NetworkSnapshotEntity): Long = 1L
        override fun observeSnapshots(limit: Int): Flow<List<NetworkSnapshotEntity>> = flowOf(emptyList())
        override suspend fun getAllSnapshots(): List<NetworkSnapshotEntity> = emptyList()
        override suspend fun deleteSnapshot(id: Long) = Unit
        override suspend fun insertSecurityAudit(entry: SecurityAuditHistoryEntity): Long = 1L
        override fun observeSecurityAuditHistory(limit: Int): Flow<List<SecurityAuditHistoryEntity>> = flowOf(emptyList())
        override suspend fun getAllSecurityAudits(): List<SecurityAuditHistoryEntity> = emptyList()
        override suspend fun deleteSecurityAudit(id: Long) = Unit
        override suspend fun clearSecurityAudits() = Unit
        override suspend fun deleteSecurityAuditsOlderThan(cutoffMs: Long): Int = 0
        override suspend fun upsertGatewayBaseline(baseline: GatewayBaselineEntity) = Unit
        override suspend fun findGatewayBaseline(ssidKey: String): GatewayBaselineEntity? = null
        override fun observeGatewayBaselines(): Flow<List<GatewayBaselineEntity>> = flowOf(emptyList())
        override suspend fun deleteGatewayBaseline(ssidKey: String) = Unit
    }

    @Test
    fun importsGzippedOpenCellIdCsvAndResolves5gNsaAnchorFromOfflineDb() = runBlocking {
        val csv = """
            radio,mcc,net,area,cell,unit,lon,lat,range,samples,changeable,created,updated,averageSignal
            LTE,247,1,1042,3160323,120,24.1052,56.9496,950,31,1,1700000000,1710000000,-84
            GSM,247,2,500,98765,0,24.1200,56.9550,1400,12,1,1700000000,1710000000,-79
        """.trimIndent()

        val gzOut = ByteArrayOutputStream()
        GZIPOutputStream(gzOut).use { it.write(csv.toByteArray(Charsets.UTF_8)) }

        val dao = FakeWiCellDao()
        val service = CellTowerLookupService(dao)
        val count = service.importOpenCellIdCsv(ByteArrayInputStream(gzOut.toByteArray()))
        assertEquals(2, count)

        // Serving cell is 5G NSA anchored on the imported LTE cell (247/1/1042/3160323)
        val nsaServing = CellTowerSnapshot(
            mcc = 247,
            mnc = 1,
            generation = CellGeneration.NR_5G_NSA,
            ci = 3160323L,
            tacOrLac = 1042,
            rsrpDbm = -86
        )
        val resolved = service.resolveTowerLocation(
            cell = nsaServing,
            allowBeaconDb = false,
            openCellIdApiKey = ""
        )
        assertNotNull(resolved)
        assertEquals(CellLookupSource.OPENCELLID_CSV, resolved!!.source)
        assertEquals(56.9496, resolved.latitude, 0.0001)
        assertEquals(24.1052, resolved.longitude, 0.0001)
    }

    @Test
    fun tier4RfTriangulationRefinesLocationAsStrongerObservationsArrive() = runBlocking {
        val dao = FakeWiCellDao()
        val service = CellTowerLookupService(dao)
        val cell = CellTowerSnapshot(
            mcc = 247,
            mnc = 5,
            generation = CellGeneration.LTE_4G,
            ci = 555001L,
            tacOrLac = 200,
            rsrpDbm = -112,
            timingAdvance = 14
        )

        service.recordObservation(cell, DeviceGeoPoint(56.9400, 24.0900, accuracyMeters = 10f))
        val firstEst = service.resolveTowerLocation(cell, allowBeaconDb = false, openCellIdApiKey = "")
        assertNotNull(firstEst)
        assertEquals(CellLookupSource.RF_ESTIMATED, firstEst!!.source)
        assertEquals(56.9400, firstEst.latitude, 0.0001)

        // Move much closer to tower with stronger RSRP (-68 dBm)
        val closerCell = cell.copy(rsrpDbm = -68, timingAdvance = 2)
        service.recordObservation(closerCell, DeviceGeoPoint(56.9550, 24.1150, accuracyMeters = 8f))
        val refined = service.resolveTowerLocation(closerCell, allowBeaconDb = false, openCellIdApiKey = "")
        assertNotNull(refined)
        assertEquals(2, refined!!.sampleCount)
        assertTrue("Refined estimate should pull strongly toward -68 dBm spot", refined.latitude > 56.952)
    }
}
