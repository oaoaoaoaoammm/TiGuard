package com.example.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        ScanReportEntity::class,
        ScanCheckItemEntity::class,
        ChecklistProgressEntity::class,
        CveAdvisoryEntity::class
    ],
    version = 3,
    exportSchema = false
)
abstract class SecurityDatabase : RoomDatabase() {
    abstract fun securityDao(): SecurityDao

    companion object {
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "ALTER TABLE scan_reports ADD COLUMN scanMode TEXT NOT NULL DEFAULT 'STANDARD'"
                )
                db.execSQL(
                    "ALTER TABLE scan_reports ADD COLUMN durationMs INTEGER NOT NULL DEFAULT 0"
                )
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS cve_advisories (
                        cveId TEXT NOT NULL PRIMARY KEY,
                        title TEXT NOT NULL,
                        affectedMinSdk INTEGER NOT NULL,
                        affectedMaxSdk INTEGER NOT NULL,
                        fixedPatchDate TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        isKev INTEGER NOT NULL,
                        source TEXT NOT NULL,
                        component TEXT NOT NULL
                    )
                    """.trimIndent()
                )
            }
        }

        val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS index_scan_reports_timestamp ON scan_reports(timestamp)"
                )
            }
        }

        @Volatile
        private var INSTANCE: SecurityDatabase? = null

        fun getInstance(context: Context): SecurityDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    SecurityDatabase::class.java,
                    "titanium_guard.db"
                )
                    .addMigrations(MIGRATION_1_2, MIGRATION_2_3)
                    .fallbackToDestructiveMigrationOnDowngrade(dropAllTables = true)
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}
