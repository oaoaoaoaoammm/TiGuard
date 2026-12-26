package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import kotlinx.coroutines.flow.Flow

@Dao
interface SecurityDao {

    @Query("SELECT * FROM scan_reports ORDER BY timestamp DESC")
    fun observeReports(): Flow<List<ScanReportEntity>>

    @Query("SELECT * FROM scan_check_items WHERE reportId = :reportId ORDER BY id ASC")
    suspend fun getItemsForReport(reportId: Long): List<ScanCheckItemEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertReport(report: ScanReportEntity): Long

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertCheckItems(items: List<ScanCheckItemEntity>)

    @Query(
        "DELETE FROM scan_reports WHERE id NOT IN (SELECT id FROM scan_reports ORDER BY timestamp DESC LIMIT :keepCount)"
    )
    suspend fun pruneOldReports(keepCount: Int)

    @Transaction
    suspend fun insertReportWithItems(
        report: ScanReportEntity,
        items: List<ScanCheckItemEntity>
    ): Long {
        val reportId = insertReport(report)
        if (items.isNotEmpty()) {
            insertCheckItems(items.map { it.copy(reportId = reportId) })
        }
        pruneOldReports(MAX_SAVED_REPORTS)
        return reportId
    }

    companion object {
        const val MAX_SAVED_REPORTS = 100
    }

    @Query("DELETE FROM scan_reports WHERE id = :reportId")
    suspend fun deleteReportById(reportId: Long)

    @Query("DELETE FROM scan_reports")
    suspend fun clearAllReports()

    @Query("SELECT * FROM checklist_progress")
    fun observeChecklistProgress(): Flow<List<ChecklistProgressEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertChecklistItem(entry: ChecklistProgressEntity)

    @Query("SELECT COUNT(*) FROM cve_advisories")
    fun observeCveCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM cve_advisories")
    suspend fun countAdvisories(): Int

    @Query("SELECT * FROM cve_advisories ORDER BY fixedPatchDate DESC")
    suspend fun getAllAdvisories(): List<CveAdvisoryEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAdvisories(advisories: List<CveAdvisoryEntity>)
}
