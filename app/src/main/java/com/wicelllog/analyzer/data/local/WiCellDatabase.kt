package com.wicelllog.analyzer.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        RfSampleEntity::class,
        LogSessionEntity::class,
        CellTowerEntity::class,
        TowerObservationEntity::class,
        RfEventEntity::class,
        WolTargetEntity::class,
        KnownLanDeviceEntity::class,
        WatchedHostEntity::class,
        NetworkSnapshotEntity::class,
        SecurityAuditHistoryEntity::class,
        GatewayBaselineEntity::class
    ],
    version = 4,
    exportSchema = true
)
abstract class WiCellDatabase : RoomDatabase() {
    abstract fun wiCellDao(): WiCellDao

    companion object {
        internal val MIGRATION_1_2_STATEMENTS = listOf(
            """CREATE TABLE IF NOT EXISTS `known_lan_devices` (`deviceKey` TEXT NOT NULL, `ipAddress` TEXT NOT NULL, `macAddress` TEXT NOT NULL, `hostname` TEXT NOT NULL, `vendor` TEXT NOT NULL, `deviceType` TEXT NOT NULL, `customName` TEXT NOT NULL, `isTrusted` INTEGER NOT NULL, `firstSeenMs` INTEGER NOT NULL, `lastSeenMs` INTEGER NOT NULL, `seenCount` INTEGER NOT NULL, PRIMARY KEY(`deviceKey`))""",
            """CREATE INDEX IF NOT EXISTS `index_known_lan_devices_ipAddress` ON `known_lan_devices` (`ipAddress`)""",
            """CREATE TABLE IF NOT EXISTS `watched_hosts` (`host` TEXT NOT NULL, `label` TEXT NOT NULL, `port` INTEGER NOT NULL, `lastUp` INTEGER, `lastRttMs` REAL, `lastCheckedMs` INTEGER NOT NULL, `totalChecks` INTEGER NOT NULL, `upChecks` INTEGER NOT NULL, `consecutiveFailures` INTEGER NOT NULL, PRIMARY KEY(`host`))"""
        )

        internal val MIGRATION_2_3_STATEMENTS = listOf(
            """CREATE TABLE IF NOT EXISTS `network_snapshots` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `label` TEXT NOT NULL, `timestampMs` INTEGER NOT NULL, `wifiSsid` TEXT NOT NULL, `wifiBand` TEXT NOT NULL, `wifiChannel` INTEGER NOT NULL, `wifiRssiDbm` INTEGER, `wifiLinkMbps` INTEGER, `cellGen` TEXT NOT NULL, `cellBand` TEXT NOT NULL, `cellRsrpDbm` INTEGER, `cellSinrDb` INTEGER, `pingAvgMs` REAL, `pingJitterMs` REAL, `pingLossPct` REAL, `downloadMbps` REAL, `uploadMbps` REAL, `bufferbloatGrade` TEXT NOT NULL, `overallScore` INTEGER NOT NULL)""",
            """CREATE INDEX IF NOT EXISTS `index_network_snapshots_timestampMs` ON `network_snapshots` (`timestampMs`)"""
        )

        internal val MIGRATION_3_4_STATEMENTS = listOf(
            """CREATE TABLE IF NOT EXISTS `security_audit_history` (`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `timestampMs` INTEGER NOT NULL, `category` TEXT NOT NULL, `targetLabel` TEXT NOT NULL, `score` INTEGER NOT NULL, `grade` TEXT NOT NULL, `criticalCount` INTEGER NOT NULL, `summary` TEXT NOT NULL)""",
            """CREATE INDEX IF NOT EXISTS `index_security_audit_history_timestampMs` ON `security_audit_history` (`timestampMs`)""",
            """CREATE TABLE IF NOT EXISTS `gateway_baselines` (`ssidKey` TEXT NOT NULL, `gatewayIp` TEXT NOT NULL, `bssid` TEXT NOT NULL, `vendor` TEXT NOT NULL, `tlsFingerprint` TEXT NOT NULL, `baselineRttMs` REAL, `firstSeenMs` INTEGER NOT NULL, `updatedAtMs` INTEGER NOT NULL, PRIMARY KEY(`ssidKey`))"""
        )

        val MIGRATION_1_2: Migration = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                MIGRATION_1_2_STATEMENTS.forEach { db.execSQL(it) }
            }
        }

        val MIGRATION_2_3: Migration = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                MIGRATION_2_3_STATEMENTS.forEach { db.execSQL(it) }
            }
        }

        val MIGRATION_3_4: Migration = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                MIGRATION_3_4_STATEMENTS.forEach { db.execSQL(it) }
            }
        }

        @Volatile
        private var instance: WiCellDatabase? = null

        fun getInstance(context: Context): WiCellDatabase =
            instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    WiCellDatabase::class.java,
                    "wicelllog.db"
                )
                    .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4)
                    .build()
                    .also { instance = it }
            }
    }
}
