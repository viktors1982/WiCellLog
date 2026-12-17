package com.wicelllog.analyzer.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [
        RfSampleEntity::class,
        LogSessionEntity::class,
        CellTowerEntity::class,
        TowerObservationEntity::class,
        RfEventEntity::class,
        WolTargetEntity::class
    ],
    version = 1,
    exportSchema = true
)
abstract class WiCellDatabase : RoomDatabase() {
    abstract fun wiCellDao(): WiCellDao

    companion object {
        @Volatile
        private var instance: WiCellDatabase? = null

        fun getInstance(context: Context): WiCellDatabase =
            instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    WiCellDatabase::class.java,
                    "wicelllog.db"
                ).build().also { instance = it }
            }
    }
}
