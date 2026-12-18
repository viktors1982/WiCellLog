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
        WatchedHostEntity::class
    ],
    version = 2,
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

        val MIGRATION_1_2: Migration = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                MIGRATION_1_2_STATEMENTS.forEach { db.execSQL(it) }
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
                    .addMigrations(MIGRATION_1_2)
                    .build()
                    .also { instance = it }
            }
    }
}
