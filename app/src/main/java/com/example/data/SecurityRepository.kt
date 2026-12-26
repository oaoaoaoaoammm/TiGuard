package com.example.data

import android.content.Context
import androidx.core.content.edit
import com.example.data.local.ChecklistProgressEntity
import com.example.data.local.ScanCheckItemEntity
import com.example.data.local.ScanReportEntity
import com.example.data.local.SecurityDao
import com.example.domain.RiskScoringEngine
import com.example.engine.ScanEngine
import com.example.model.AppLanguage
import com.example.model.AuditCheckItem
import com.example.model.CheckCategory
import com.example.model.CheckStatus
import com.example.model.IconSyncPolicy
import com.example.model.SavedReportDetail
import com.example.model.ScanMode
import com.example.model.ScoreBreakdown
import com.example.model.SettingsTarget
import com.example.model.ThemeMode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.flow.map

class SecurityRepository(
    context: Context,
    private val dao: SecurityDao
) {
    private val prefs = context.applicationContext.getSharedPreferences(
        PREFS_NAME,
        Context.MODE_PRIVATE
    )

    val reports: Flow<List<ScanReportEntity>> = dao.observeReports()

    val checkedKeys: Flow<Set<String>> = dao.observeChecklistProgress()
        .map { entries -> entries.filter { it.isChecked }.map { it.itemKey }.toSet() }
        .flowOn(Dispatchers.Default)

    val cveCount: Flow<Int> = dao.observeCveCount()

    fun loadLanguage(): AppLanguage = runCatching {
        AppLanguage.fromCode(prefs.getString(KEY_LANGUAGE, AppLanguage.AUTO.code))
    }.getOrDefault(AppLanguage.AUTO)

    fun saveLanguage(language: AppLanguage) {
        runCatching {
            prefs.edit { putString(KEY_LANGUAGE, language.code) }
        }
    }

    fun loadFlagSecure(): Boolean = runCatching {
        prefs.getBoolean(KEY_FLAG_SECURE, false)
    }.getOrDefault(false)

    fun saveFlagSecure(enabled: Boolean) {
        runCatching {
            prefs.edit { putBoolean(KEY_FLAG_SECURE, enabled) }
        }
    }

    fun loadDarkThemePref(): Boolean? = runCatching {
        if (!prefs.contains(KEY_DARK_THEME)) null else prefs.getBoolean(KEY_DARK_THEME, false)
    }.getOrNull()

    fun saveDarkThemePref(dark: Boolean?) {
        runCatching {
            prefs.edit {
                if (dark == null) remove(KEY_DARK_THEME) else putBoolean(KEY_DARK_THEME, dark)
            }
        }
    }

    fun loadThemeMode(): ThemeMode = runCatching {
        val raw = prefs.getString(KEY_THEME_MODE, null)
        if (raw != null) {
            ThemeMode.fromName(raw)
        } else {
            when (loadDarkThemePref()) {
                true -> ThemeMode.DARK
                false -> ThemeMode.LIGHT
                null -> ThemeMode.LIGHT
            }
        }
    }.getOrDefault(ThemeMode.LIGHT)

    fun saveThemeMode(mode: ThemeMode) {
        runCatching {
            prefs.edit { putString(KEY_THEME_MODE, mode.name) }
        }
    }

    fun loadIconSyncPolicy(): IconSyncPolicy = runCatching {
        IconSyncPolicy.fromName(prefs.getString(KEY_ICON_SYNC_POLICY, IconSyncPolicy.ASK_CONFIRM.name))
    }.getOrDefault(IconSyncPolicy.ASK_CONFIRM)

    fun saveIconSyncPolicy(policy: IconSyncPolicy) {
        runCatching {
            prefs.edit { putString(KEY_ICON_SYNC_POLICY, policy.name) }
        }
    }

    fun loadUseDynamicColor(): Boolean = runCatching {
        prefs.getBoolean(KEY_DYNAMIC_COLOR, false)
    }.getOrDefault(false)

    fun saveUseDynamicColor(enabled: Boolean) {
        runCatching {
            prefs.edit { putBoolean(KEY_DYNAMIC_COLOR, enabled) }
        }
    }

    fun loadReduceTransparency(): Boolean = runCatching {
        prefs.getBoolean(KEY_REDUCE_TRANSPARENCY, false)
    }.getOrDefault(false)

    fun saveReduceTransparency(enabled: Boolean) {
        runCatching {
            prefs.edit { putBoolean(KEY_REDUCE_TRANSPARENCY, enabled) }
        }
    }

    fun loadScanMode(): ScanMode = runCatching {
        ScanMode.fromName(prefs.getString(KEY_SCAN_MODE, ScanMode.STANDARD.name))
    }.getOrDefault(ScanMode.STANDARD)

    fun saveScanMode(mode: ScanMode) {
        runCatching {
            prefs.edit { putString(KEY_SCAN_MODE, mode.name) }
        }
    }

    fun loadEnabledModules(): Set<String> = runCatching {
        val raw = prefs.getStringSet(KEY_ENABLED_MODULES, null)
        if (raw.isNullOrEmpty()) ScanEngine.ALL_MODULE_IDS.toSet() else raw.toSet()
    }.getOrDefault(ScanEngine.ALL_MODULE_IDS.toSet())

    fun saveEnabledModules(modules: Set<String>) {
        runCatching {
            prefs.edit { putStringSet(KEY_ENABLED_MODULES, modules.toSet()) }
        }
    }

    fun loadLastCveSyncAt(): Long = runCatching {
        prefs.getLong(KEY_CVE_SYNC_AT, 0L)
    }.getOrDefault(0L)

    fun loadLastCveSource(): String = runCatching {
        prefs.getString(KEY_CVE_SYNC_SOURCE, "BUNDLED").orEmpty().ifBlank { "BUNDLED" }
    }.getOrDefault("BUNDLED")

    fun saveCveSyncMeta(timestamp: Long, source: String) {
        runCatching {
            prefs.edit {
                putLong(KEY_CVE_SYNC_AT, timestamp)
                putString(KEY_CVE_SYNC_SOURCE, source)
            }
        }
    }

    suspend fun saveScanReport(
        deviceLabel: String,
        patchLevel: String,
        breakdown: ScoreBreakdown,
        items: List<AuditCheckItem>,
        scanMode: ScanMode = ScanMode.STANDARD,
        durationMs: Long = 0L
    ): Long {
        val report = ScanReportEntity(
            timestamp = System.currentTimeMillis(),
            totalScore = breakdown.totalScore,
            systemScore = breakdown.systemScore,
            networkScore = breakdown.networkScore,
            knoxScore = breakdown.knoxScore,
            passedCount = breakdown.passedCount,
            warningCount = breakdown.warningCount,
            criticalCount = breakdown.criticalCount,
            deviceLabel = deviceLabel,
            patchLevel = patchLevel,
            scanMode = scanMode.name,
            durationMs = durationMs
        )
        val entities = items.map { item ->
            ScanCheckItemEntity(
                reportId = 0L,
                checkKey = item.key,
                category = item.category.name,
                status = item.status.name,
                weight = item.weight,
                rawValue = item.rawValue,
                extraDetail = item.extraDetail,
                settingsTarget = item.settingsTarget.name
            )
        }
        return dao.insertReportWithItems(report, entities)
    }

    suspend fun loadReportDetail(report: ScanReportEntity): SavedReportDetail {
        val items = dao.getItemsForReport(report.id).map { entity ->
            AuditCheckItem(
                key = entity.checkKey,
                category = runCatching { CheckCategory.valueOf(entity.category) }
                    .getOrDefault(CheckCategory.SYSTEM),
                status = runCatching { CheckStatus.valueOf(entity.status) }
                    .getOrDefault(CheckStatus.INFO),
                weight = entity.weight,
                rawValue = entity.rawValue,
                extraDetail = entity.extraDetail,
                settingsTarget = runCatching { SettingsTarget.valueOf(entity.settingsTarget) }
                    .getOrDefault(SettingsTarget.NONE)
            )
        }
        val recomputed = RiskScoringEngine.computeBreakdown(items, emptySet())
        val annotated = RiskScoringEngine.annotateItemsWithImpact(items, recomputed)
        return SavedReportDetail(
            reportId = report.id,
            timestamp = report.timestamp,
            deviceLabel = report.deviceLabel,
            patchLevel = report.patchLevel,
            scanMode = ScanMode.fromName(report.scanMode),
            durationMs = report.durationMs,
            breakdown = ScoreBreakdown(
                totalScore = report.totalScore,
                systemScore = report.systemScore,
                networkScore = report.networkScore,
                knoxScore = report.knoxScore,
                appScore = recomputed.appScore,
                cryptoScore = recomputed.cryptoScore,
                bankingScore = recomputed.bankingScore,
                passedCount = report.passedCount,
                warningCount = report.warningCount,
                criticalCount = report.criticalCount,
                unreadableCount = recomputed.unreadableCount,
                rawTotalBeforeCap = recomputed.rawTotalBeforeCap,
                totalDeductions = recomputed.totalDeductions,
                capReason = recomputed.capReason,
                impacts = recomputed.impacts,
                ledger = recomputed.ledger,
                unavailableLedger = recomputed.unavailableLedger
            ),
            items = annotated
        )
    }

    suspend fun deleteReport(reportId: Long) = dao.deleteReportById(reportId)

    suspend fun clearAllReports() = dao.clearAllReports()

    suspend fun setChecklistChecked(itemKey: String, checked: Boolean) {
        dao.upsertChecklistItem(
            ChecklistProgressEntity(
                itemKey = itemKey,
                isChecked = checked,
                updatedAt = System.currentTimeMillis()
            )
        )
    }

    companion object {
        private const val PREFS_NAME = "titanium_guard_prefs"
        private const val KEY_LANGUAGE = "app_language"
        private const val KEY_FLAG_SECURE = "flag_secure_opt_in"
        private const val KEY_SCAN_MODE = "scan_mode"
        private const val KEY_ENABLED_MODULES = "enabled_modules"
        private const val KEY_CVE_SYNC_AT = "cve_sync_at"
        private const val KEY_CVE_SYNC_SOURCE = "cve_sync_source"
        private const val KEY_DARK_THEME = "dark_theme_pref"
        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_ICON_SYNC_POLICY = "icon_sync_policy"
        private const val KEY_DYNAMIC_COLOR = "use_dynamic_color"
        private const val KEY_REDUCE_TRANSPARENCY = "reduce_transparency"
    }
}
