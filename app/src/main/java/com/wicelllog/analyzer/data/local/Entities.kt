package com.wicelllog.analyzer.data.local

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "rf_samples",
    indices = [
        Index(value = ["timestampMs"]),
        Index(value = ["sessionId"])
    ]
)
data class RfSampleEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val sessionId: Long? = null,
    val timestampMs: Long,
    val wifiSsid: String? = null,
    val wifiBssid: String? = null,
    val wifiRssiDbm: Int? = null,
    val wifiFreqMhz: Int? = null,
    val wifiChannel: Int? = null,
    val wifiLinkMbps: Int? = null,
    val cellGeneration: String? = null,
    val cellOperator: String? = null,
    val cellMcc: Int? = null,
    val cellMnc: Int? = null,
    val cellTac: Int? = null,
    val cellCi: Long? = null,
    val cellPci: Int? = null,
    val cellBand: String? = null,
    val cellRsrpDbm: Int? = null,
    val cellRsrqDb: Int? = null,
    val cellSinrDb: Int? = null,
    val cellTa: Int? = null,
    val latitude: Double? = null,
    val longitude: Double? = null,
    val accuracyMeters: Float? = null
)

@Entity(tableName = "log_sessions")
data class LogSessionEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val name: String,
    val startedAtMs: Long,
    val endedAtMs: Long? = null,
    val sampleCount: Int = 0,
    val minCellRsrpDbm: Int? = null,
    val avgCellRsrpDbm: Int? = null,
    val minWifiRssiDbm: Int? = null,
    val avgWifiRssiDbm: Int? = null
)

@Entity(
    tableName = "cell_towers",
    indices = [
        Index(value = ["mcc", "mnc", "lacOrTac", "cellId"])
    ]
)
data class CellTowerEntity(
    @PrimaryKey val towerKey: String,
    val radio: String,
    val mcc: Int,
    val mnc: Int,
    val lacOrTac: Int,
    val cellId: Long,
    val latitude: Double,
    val longitude: Double,
    val rangeMeters: Int,
    val source: String,
    val sampleCount: Int,
    val updatedAtMs: Long
)

@Entity(
    tableName = "tower_observations",
    indices = [Index(value = ["towerKey"])]
)
data class TowerObservationEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val towerKey: String,
    val latitude: Double,
    val longitude: Double,
    val signalDbm: Int,
    val timingAdvance: Int? = null,
    val timestampMs: Long
)

@Entity(
    tableName = "rf_events",
    indices = [Index(value = ["timestampMs"])]
)
data class RfEventEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestampMs: Long,
    val category: String, // CELL_HANDOFF, WIFI_ROAM, SIGNAL_DROP, GEN_CHANGE
    val title: String,
    val details: String
)

@Entity(tableName = "wol_targets")
data class WolTargetEntity(
    @PrimaryKey val macAddress: String,
    val name: String,
    val broadcastIp: String,
    val port: Int = 9,
    val lastSentMs: Long = 0L
)

@Entity(
    tableName = "known_lan_devices",
    indices = [Index(value = ["ipAddress"])]
)
data class KnownLanDeviceEntity(
    @PrimaryKey val deviceKey: String,
    val ipAddress: String,
    val macAddress: String = "",
    val hostname: String = "",
    val vendor: String = "",
    val deviceType: String = "LAN Host",
    val customName: String = "",
    val isTrusted: Boolean = false,
    val firstSeenMs: Long,
    val lastSeenMs: Long,
    val seenCount: Int = 1
)

@Entity(tableName = "watched_hosts")
data class WatchedHostEntity(
    @PrimaryKey val host: String,
    val label: String,
    val port: Int = 0,
    val lastUp: Boolean? = null,
    val lastRttMs: Double? = null,
    val lastCheckedMs: Long = 0L,
    val totalChecks: Int = 0,
    val upChecks: Int = 0,
    val consecutiveFailures: Int = 0
)

@Entity(
    tableName = "network_snapshots",
    indices = [Index(value = ["timestampMs"])]
)
data class NetworkSnapshotEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val label: String,
    val timestampMs: Long,
    val wifiSsid: String = "",
    val wifiBand: String = "",
    val wifiChannel: Int = 0,
    val wifiRssiDbm: Int? = null,
    val wifiLinkMbps: Int? = null,
    val cellGen: String = "",
    val cellBand: String = "",
    val cellRsrpDbm: Int? = null,
    val cellSinrDb: Int? = null,
    val pingAvgMs: Double? = null,
    val pingJitterMs: Double? = null,
    val pingLossPct: Double? = null,
    val downloadMbps: Double? = null,
    val uploadMbps: Double? = null,
    val bufferbloatGrade: String = "",
    val overallScore: Int = 0
)

@Entity(
    tableName = "security_audit_history",
    indices = [Index(value = ["timestampMs"])]
)
data class SecurityAuditHistoryEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestampMs: Long,
    val category: String,
    val targetLabel: String,
    val score: Int,
    val grade: String,
    val criticalCount: Int,
    val summary: String
)

@Entity(tableName = "gateway_baselines")
data class GatewayBaselineEntity(
    @PrimaryKey val ssidKey: String,
    val gatewayIp: String,
    val bssid: String,
    val vendor: String,
    val tlsFingerprint: String = "",
    val baselineRttMs: Double? = null,
    val firstSeenMs: Long,
    val updatedAtMs: Long
)
