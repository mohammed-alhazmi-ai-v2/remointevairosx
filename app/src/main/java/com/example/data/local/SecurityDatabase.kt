package com.example.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        ScanRecordEntity::class,
        QuarantinedItemEntity::class,
        FirewallRuleEntity::class,
        FirewallEventEntity::class,
        BehavioralEventEntity::class,
    ],
    version = 2,
    exportSchema = false,
)
abstract class SecurityDatabase : RoomDatabase() {
    abstract fun securityDao(): SecurityDao

    companion object {
        @Volatile
        private var INSTANCE: SecurityDatabase? = null

        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE quarantined_items ADD COLUMN vaultFileName TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE quarantined_items ADD COLUMN originalUri TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE quarantined_items ADD COLUMN originalSizeBytes INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE quarantined_items ADD COLUMN detectedRuleIds TEXT NOT NULL DEFAULT ''")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS behavioral_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        eventType TEXT NOT NULL,
                        packageName TEXT NOT NULL,
                        targetTitle TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        confidence TEXT NOT NULL,
                        detail TEXT NOT NULL,
                        timestampMillis INTEGER NOT NULL
                    )
                    """.trimIndent()
                )
            }
        }

        fun getInstance(context: Context): SecurityDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    SecurityDatabase::class.java,
                    "security_shield_db"
                ).addMigrations(MIGRATION_1_2)
                    .fallbackToDestructiveMigration(dropAllTables = true)
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}
