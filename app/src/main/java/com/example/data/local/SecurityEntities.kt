package com.example.data.local

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "scan_reports",
    indices = [Index(value = ["timestamp"])]
)
data class ScanReportEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestamp: Long = System.currentTimeMillis(),
    val totalScore: Int,
    val systemScore: Int,
    val networkScore: Int,
    val knoxScore: Int,
    val passedCount: Int,
    val warningCount: Int,
    val criticalCount: Int,
    val deviceLabel: String,
    val patchLevel: String,
    @ColumnInfo(defaultValue = "STANDARD") val scanMode: String = "STANDARD",
    @ColumnInfo(defaultValue = "0") val durationMs: Long = 0L
)

@Entity(
    tableName = "scan_check_items",
    foreignKeys = [
        ForeignKey(
            entity = ScanReportEntity::class,
            parentColumns = ["id"],
            childColumns = ["reportId"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [Index(value = ["reportId"])]
)
data class ScanCheckItemEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val reportId: Long,
    val checkKey: String,
    val category: String,
    val status: String,
    val weight: Int,
    val rawValue: String,
    val extraDetail: String,
    val settingsTarget: String
)

@Entity(tableName = "checklist_progress")
data class ChecklistProgressEntity(
    @PrimaryKey val itemKey: String,
    val isChecked: Boolean,
    val updatedAt: Long = System.currentTimeMillis()
)

@Entity(tableName = "cve_advisories")
data class CveAdvisoryEntity(
    @PrimaryKey val cveId: String,
    val title: String,
    val affectedMinSdk: Int,
    val affectedMaxSdk: Int,
    val fixedPatchDate: String,
    val severity: String,
    val isKev: Boolean,
    val source: String,
    val component: String
)
