package com.wicelllog.analyzer.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface WiCellDao {

    // RF Samples
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertSample(sample: RfSampleEntity): Long

    @Query("SELECT * FROM rf_samples ORDER BY timestampMs DESC LIMIT :limit")
    fun observeRecentSamples(limit: Int = 200): Flow<List<RfSampleEntity>>

    @Query("SELECT * FROM rf_samples WHERE latitude IS NOT NULL AND longitude IS NOT NULL ORDER BY timestampMs DESC LIMIT :limit")
    fun observeRecentGeoSamples(limit: Int = 300): Flow<List<RfSampleEntity>>

    @Query("SELECT * FROM rf_samples WHERE sessionId = :sessionId ORDER BY timestampMs ASC")
    suspend fun getSamplesForSession(sessionId: Long): List<RfSampleEntity>

    @Query("SELECT * FROM rf_samples ORDER BY timestampMs ASC")
    suspend fun getAllSamples(): List<RfSampleEntity>

    @Query("DELETE FROM rf_samples WHERE sessionId = :sessionId")
    suspend fun deleteSamplesForSession(sessionId: Long): Int

    @Query("DELETE FROM rf_samples WHERE timestampMs < :cutoffMs")
    suspend fun deleteSamplesOlderThan(cutoffMs: Long): Int

    // Sessions
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertSession(session: LogSessionEntity): Long

    @Query("UPDATE log_sessions SET endedAtMs = :endedAtMs, sampleCount = :count, minCellRsrpDbm = :minCell, avgCellRsrpDbm = :avgCell, minWifiRssiDbm = :minWifi, avgWifiRssiDbm = :avgWifi WHERE id = :sessionId")
    suspend fun finishSession(
        sessionId: Long,
        endedAtMs: Long,
        count: Int,
        minCell: Int?,
        avgCell: Int?,
        minWifi: Int?,
        avgWifi: Int?
    )

    @Query("SELECT * FROM log_sessions ORDER BY startedAtMs DESC")
    fun observeSessions(): Flow<List<LogSessionEntity>>

    @Query("DELETE FROM log_sessions WHERE id = :sessionId")
    suspend fun deleteSession(sessionId: Long)

    // Cell Towers
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertTower(tower: CellTowerEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertTowers(towers: List<CellTowerEntity>)

    @Query("SELECT * FROM cell_towers WHERE mcc = :mcc AND mnc = :mnc AND lacOrTac = :lacOrTac AND cellId = :cellId LIMIT 1")
    suspend fun findTower(mcc: Int, mnc: Int, lacOrTac: Int, cellId: Long): CellTowerEntity?

    @Query("SELECT * FROM cell_towers WHERE towerKey = :towerKey LIMIT 1")
    suspend fun findTowerByKey(towerKey: String): CellTowerEntity?

    @Query("SELECT * FROM cell_towers ORDER BY updatedAtMs DESC LIMIT :limit")
    fun observeTowers(limit: Int = 250): Flow<List<CellTowerEntity>>

    @Query(
        "SELECT * FROM cell_towers WHERE latitude BETWEEN :minLat AND :maxLat AND longitude BETWEEN :minLon AND :maxLon LIMIT :limit"
    )
    suspend fun findNearbyTowers(
        minLat: Double,
        maxLat: Double,
        minLon: Double,
        maxLon: Double,
        limit: Int = 200
    ): List<CellTowerEntity>

    @Query("SELECT * FROM cell_towers")
    suspend fun getAllTowers(): List<CellTowerEntity>

    @Query("SELECT COUNT(*) FROM cell_towers")
    fun observeTowerCount(): Flow<Int>

    // Tower Observations for On-Device RF Triangulation
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertTowerObservation(obs: TowerObservationEntity)

    @Query("SELECT * FROM tower_observations WHERE towerKey = :towerKey ORDER BY timestampMs DESC LIMIT 50")
    suspend fun getObservationsForTower(towerKey: String): List<TowerObservationEntity>

    @Query("DELETE FROM tower_observations WHERE timestampMs < :cutoffMs")
    suspend fun deleteObservationsOlderThan(cutoffMs: Long): Int

    // RF Events (Handoffs, Roaming, Signal Drops)
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertEvent(event: RfEventEntity)

    @Query("SELECT * FROM rf_events ORDER BY timestampMs DESC LIMIT :limit")
    fun observeRecentEvents(limit: Int = 100): Flow<List<RfEventEntity>>

    @Query("DELETE FROM rf_events WHERE timestampMs < :cutoffMs")
    suspend fun deleteEventsOlderThan(cutoffMs: Long): Int

    // Wake-on-LAN Targets
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertWolTarget(target: WolTargetEntity)

    @Query("DELETE FROM wol_targets WHERE macAddress = :macAddress")
    suspend fun deleteWolTarget(macAddress: String)

    @Query("SELECT * FROM wol_targets ORDER BY name ASC")
    fun observeWolTargets(): Flow<List<WolTargetEntity>>

    // Known LAN Devices (Intruder Detection & Trusted Device Watchlist)
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertKnownLanDevice(device: KnownLanDeviceEntity)

    @Query("SELECT * FROM known_lan_devices ORDER BY isTrusted DESC, lastSeenMs DESC")
    fun observeKnownLanDevices(): Flow<List<KnownLanDeviceEntity>>

    @Query("SELECT * FROM known_lan_devices")
    suspend fun getAllKnownLanDevices(): List<KnownLanDeviceEntity>

    @Query("UPDATE known_lan_devices SET isTrusted = :trusted WHERE deviceKey = :deviceKey")
    suspend fun setLanDeviceTrusted(deviceKey: String, trusted: Boolean)

    @Query("UPDATE known_lan_devices SET customName = :customName WHERE deviceKey = :deviceKey")
    suspend fun setLanDeviceCustomName(deviceKey: String, customName: String)

    @Query("DELETE FROM known_lan_devices WHERE deviceKey = :deviceKey")
    suspend fun deleteKnownLanDevice(deviceKey: String)

    // Continuous Host / Server Uptime Watcher
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertWatchedHost(host: WatchedHostEntity)

    @Query("SELECT * FROM watched_hosts ORDER BY label ASC")
    fun observeWatchedHosts(): Flow<List<WatchedHostEntity>>

    @Query("SELECT * FROM watched_hosts")
    suspend fun getAllWatchedHosts(): List<WatchedHostEntity>

    @Query("DELETE FROM watched_hosts WHERE host = :host")
    suspend fun deleteWatchedHost(host: String)

    // Network Baseline Snapshots (Before/After Optimization Diff Tracker — #64)
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertSnapshot(snapshot: NetworkSnapshotEntity): Long

    @Query("SELECT * FROM network_snapshots ORDER BY timestampMs DESC LIMIT :limit")
    fun observeSnapshots(limit: Int = 50): Flow<List<NetworkSnapshotEntity>>

    @Query("SELECT * FROM network_snapshots ORDER BY timestampMs DESC")
    suspend fun getAllSnapshots(): List<NetworkSnapshotEntity>

    @Query("DELETE FROM network_snapshots WHERE id = :id")
    suspend fun deleteSnapshot(id: Long)

    // v4.0 Feature #94: Security Audit History & Trend Tracker
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertSecurityAudit(entry: SecurityAuditHistoryEntity): Long

    @Query("SELECT * FROM security_audit_history ORDER BY timestampMs DESC LIMIT :limit")
    fun observeSecurityAuditHistory(limit: Int = 60): Flow<List<SecurityAuditHistoryEntity>>

    @Query("SELECT * FROM security_audit_history ORDER BY timestampMs DESC")
    suspend fun getAllSecurityAudits(): List<SecurityAuditHistoryEntity>

    @Query("DELETE FROM security_audit_history WHERE id = :id")
    suspend fun deleteSecurityAudit(id: Long)

    @Query("DELETE FROM security_audit_history")
    suspend fun clearSecurityAudits()

    @Query("DELETE FROM security_audit_history WHERE timestampMs < :cutoffMs")
    suspend fun deleteSecurityAuditsOlderThan(cutoffMs: Long): Int

    // v4.0 Feature #78: Gateway Identity Baseline Watchdog
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertGatewayBaseline(baseline: GatewayBaselineEntity)

    @Query("SELECT * FROM gateway_baselines WHERE ssidKey = :ssidKey LIMIT 1")
    suspend fun findGatewayBaseline(ssidKey: String): GatewayBaselineEntity?

    @Query("SELECT * FROM gateway_baselines ORDER BY updatedAtMs DESC")
    fun observeGatewayBaselines(): Flow<List<GatewayBaselineEntity>>

    @Query("DELETE FROM gateway_baselines WHERE ssidKey = :ssidKey")
    suspend fun deleteGatewayBaseline(ssidKey: String)
}
