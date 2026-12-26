package com.example.scanner

import android.os.Build
import com.example.data.CveSyncManager
import com.example.data.local.SecurityDao
import com.example.engine.ModuleResult
import com.example.engine.ScanContext
import com.example.engine.ScanEngine
import com.example.engine.ScanModule
import com.example.model.AuditCheckItem
import com.example.model.CheckCategory
import com.example.model.CheckStatus
import com.example.model.EvidenceConfidence
import com.example.model.FindingEvidence
import com.example.model.ScanMode
import com.example.model.SettingsTarget
import com.example.util.SettingsNavigator
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import java.text.SimpleDateFormat
import java.util.Locale

/**
 * Correlates device patch level & SDK level against the offline Room CVE/KEV database.
 * Strictly separates confirmed patch-date gaps from heuristic SDK-only matches.
 * Never reports "clean" when the local advisory database is empty or unreadable.
 */
class CveCorrelationModule(
    private val dao: SecurityDao,
    private val syncManager: CveSyncManager
) : ScanModule {

    override val id: String = ScanEngine.MODULE_CVE
    override val category: CheckCategory = CheckCategory.CVE
    override val supportedModes: Set<ScanMode> = setOf(ScanMode.DEEP)
    override val estimatedBudgetMs: Long = 1500L
    override val dispatcher: CoroutineDispatcher = Dispatchers.IO

    override suspend fun run(scanContext: ScanContext): ModuleResult {
        val startNs = System.nanoTime()
        syncManager.ensureBaselineSeeded()
        val advisories = dao.getAllAdvisories()
        if (advisories.isEmpty()) {
            return ModuleResult(
                moduleId = id,
                items = listOf(
                    AuditCheckItem(
                        key = "cve_patch_correlation",
                        category = CheckCategory.CVE,
                        status = CheckStatus.UNREADABLE,
                        weight = 0,
                        rawValue = "DB EMPTY",
                        extraDetail = "Offline CVE database is empty — data unavailable",
                        settingsTarget = SettingsTarget.SYSTEM_UPDATE,
                        confidence = EvidenceConfidence.UNAVAILABLE,
                        moduleId = id,
                        evidence = FindingEvidence(
                            moduleClass = "CveCorrelationModule",
                            apiSource = "Local Room DB (SecurityDao.getAllAdvisories) + Build.VERSION.SECURITY_PATCH",
                            rawKeyValue = "advisories=0; security_patch=${Build.VERSION.SECURITY_PATCH.orEmpty()}",
                            readMethod = "SQLite Room query",
                            riskReasonRu = "Офлайн-база уязвимостей пуста — корреляция патча безопасности с CVE не выполнена.",
                            riskReasonEn = "Offline CVE database is empty — security patch correlation could not run.",
                            remediationStepsRu = "В инструментах сканера выполните ручную синхронизацию CISA KEV или импортируйте локальный JSON с бюллетенями.",
                            remediationStepsEn = "Open Scanner Tools and trigger a manual CISA KEV sync or import a local advisory JSON file.",
                            intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.SYSTEM_UPDATE),
                            expectedSettingKey = "local_advisories > 0",
                            limitationsRu = "Никакие запросы не отправляются автоматически — обновление только по действию пользователя.",
                            limitationsEn = "Zero background network traffic — database updates occur only on explicit user action."
                        )
                    )
                ),
                durationMs = (System.nanoTime() - startNs) / 1_000_000L
            )
        }

        val patchStr = Build.VERSION.SECURITY_PATCH.orEmpty()
        val sdkInt = Build.VERSION.SDK_INT

        val patchMs = parseDateMs(patchStr)
        val confirmedHits = mutableListOf<String>()
        val heuristicHits = mutableListOf<String>()
        var kevHits = 0

        for (adv in advisories) {
            if (sdkInt < adv.affectedMinSdk || sdkInt > adv.affectedMaxSdk) continue
            val fixMs = parseDateMs(adv.fixedPatchDate)
            val isExactBulletin = adv.source != "CISA_KEV_SYNC"
            if (patchMs != null && fixMs != null && isExactBulletin) {
                if (patchMs < fixMs) {
                    if (adv.isKev) kevHits++
                    confirmedHits.add("${adv.cveId} (${adv.component})")
                }
            } else if (patchMs != null && fixMs != null && patchMs < fixMs) {
                heuristicHits.add(adv.cveId)
            } else if (fixMs == null) {
                heuristicHits.add(adv.cveId)
            }
        }

        val items = mutableListOf<AuditCheckItem>()
        if (patchMs == null) {
            items.add(
                AuditCheckItem(
                    key = "cve_patch_correlation",
                    category = CheckCategory.CVE,
                    status = CheckStatus.UNREADABLE,
                    weight = 0,
                    rawValue = "PATCH UNKNOWN",
                    extraDetail = "Local DB: ${advisories.size} advisories (patch date unavailable)",
                    settingsTarget = SettingsTarget.SYSTEM_UPDATE,
                    confidence = EvidenceConfidence.UNAVAILABLE,
                    moduleId = id,
                    evidence = FindingEvidence(
                        moduleClass = "CveCorrelationModule",
                        apiSource = "Build.VERSION.SECURITY_PATCH + Local Room DB",
                        rawKeyValue = "security_patch=$patchStr; sdk=$sdkInt; advisories=${advisories.size}",
                        readMethod = "Build.VERSION.SECURITY_PATCH + Room query",
                        riskReasonRu = "Дата патча безопасности Android не читается или имеет нестандартный формат — сопоставить с CVE невозможно.",
                        riskReasonEn = "Android security patch date is missing or malformed — CVE correlation cannot complete.",
                        remediationStepsRu = "Откройте «Обновление ПО» и проверьте дату последнего исправления безопасности вручную.",
                        remediationStepsEn = "Open Software Update and verify the installed security patch date manually.",
                        intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.SYSTEM_UPDATE),
                        expectedSettingKey = "Build.VERSION.SECURITY_PATCH (YYYY-MM-DD)",
                        limitationsRu = "Офлайн-корреляция работает только при валидной дате патча.",
                        limitationsEn = "Offline correlation requires a valid YYYY-MM-DD patch string."
                    )
                )
            )
        } else {
            val status = when {
                kevHits > 0 -> CheckStatus.CRITICAL
                confirmedHits.isNotEmpty() -> CheckStatus.WARNING
                else -> CheckStatus.PASS
            }
            items.add(
                AuditCheckItem(
                    key = "cve_patch_correlation",
                    category = CheckCategory.CVE,
                    status = status,
                    weight = 10,
                    rawValue = if (confirmedHits.isEmpty()) "0 MATCHES" else "${confirmedHits.size} POSSIBLE (${kevHits} KEV)",
                    extraDetail = if (confirmedHits.isEmpty()) {
                        "Patch $patchStr >= all ${advisories.size} local advisories (offline DB)"
                    } else {
                        "Patch $patchStr < fix date: ${confirmedHits.sorted().take(3).joinToString(" • ")}"
                    },
                    settingsTarget = SettingsTarget.SYSTEM_UPDATE,
                    confidence = EvidenceConfidence.CONFIRMED,
                    moduleId = id,
                    evidence = FindingEvidence(
                        moduleClass = "CveCorrelationModule",
                        apiSource = "Build.VERSION.SECURITY_PATCH + Build.VERSION.SDK_INT vs Room CVE/KEV DB",
                        rawKeyValue = "security_patch=$patchStr; sdk=$sdkInt; totalAdvisories=${advisories.size}; confirmedHits=${confirmedHits.size}; kevHits=$kevHits; matches=${confirmedHits.sorted().take(10).joinToString(", ").ifBlank { "none" }}",
                        readMethod = "Local Room DB comparison (zero telemetry)",
                        riskReasonRu = if (confirmedHits.isEmpty()) {
                            "По дате установленного патча совпадений со встроенными/синхронизированными бюллетенями не найдено."
                        } else {
                            "Текущий патч старше даты исправления для указанных бюллетеней Android (KEV — активно эксплуатируемые уязвимости)."
                        },
                        riskReasonEn = if (confirmedHits.isEmpty()) {
                            "Installed patch date is at or newer than all exact-bulletin advisories in the local database."
                        } else {
                            "Installed patch date predates fix dates for matching Android bulletins (KEV denotes actively exploited flaws)."
                        },
                        remediationStepsRu = "Настройки → Обновление ПО → Загрузка и установка. Установите последний доступный патч безопасности и проверьте бюллетень производителя (OEM может бэкпортировать исправления).",
                        remediationStepsEn = "Settings → Software update → Download and install. Apply the newest security patch and check OEM release notes (backports are possible).",
                        intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.SYSTEM_UPDATE),
                        expectedSettingKey = "Build.VERSION.SECURITY_PATCH >= latest bulletin fix date",
                        limitationsRu = "Локальная база охватывает только встроенные и вручную загруженные записи (не весь NVD). OEM-вендоры иногда бэкпортируют фиксы без смены даты.",
                        limitationsEn = "Offline DB covers only bundled and manually synced entries (not full NVD). OEMs occasionally backport fixes without bumping patch date."
                    )
                )
            )
        }

        if (heuristicHits.isNotEmpty()) {
            items.add(
                AuditCheckItem(
                    key = "cve_heuristic_notes",
                    category = CheckCategory.CVE,
                    status = CheckStatus.INFO,
                    weight = 0,
                    rawValue = "${heuristicHits.size} UNVERIFIED",
                    extraDetail = "SDK-only heuristic (verify OEM patch notes): ${heuristicHits.sorted().take(3).joinToString(", ")}",
                    settingsTarget = SettingsTarget.SYSTEM_UPDATE,
                    confidence = EvidenceConfidence.HEURISTIC,
                    moduleId = id,
                    evidence = FindingEvidence(
                        moduleClass = "CveCorrelationModule",
                        apiSource = "CISA_KEV_SYNC catalog entries (dateAdded vs patch date)",
                        rawKeyValue = "sdk=$sdkInt; patch=$patchStr; heuristicCount=${heuristicHits.size}; sample=${heuristicHits.sorted().take(10).joinToString(", ")}",
                        readMethod = "Heuristic SDK range & KEV dateAdded comparison",
                        riskReasonRu = "Записи CISA KEV содержат дату добавления в каталог, а не точную дату патча OEM — поэтому они помечены как эвристика.",
                        riskReasonEn = "CISA KEV entries record catalog dateAdded rather than exact OEM patch dates, so they are reported as heuristic hints only.",
                        remediationStepsRu = "Сверьте перечисленные CVE с официальным бюллетенем Android/Samsung за ваш месяц патча.",
                        remediationStepsEn = "Cross-check the listed CVE IDs against the official Android/OEM security bulletin for your patch month.",
                        intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.SYSTEM_UPDATE),
                        expectedSettingKey = "OEM bulletin review",
                        limitationsRu = "Не влияет на итоговый скор (weight=0), так как не подтверждает фактическую уязвимость.",
                        limitationsEn = "Does not affect total score (weight=0) because it cannot confirm actual exploitability."
                    )
                )
            )
        }

        return ModuleResult(
            moduleId = id,
            items = items,
            durationMs = (System.nanoTime() - startNs) / 1_000_000L
        )
    }

    companion object {
        private val DATE_REGEX = Regex("\\d{4}-\\d{2}-\\d{2}")
        private val DATE_FMT = object : ThreadLocal<SimpleDateFormat>() {
            override fun initialValue(): SimpleDateFormat =
                SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { isLenient = false }
        }

        fun parseDateMs(dateStr: String): Long? {
            if (!DATE_REGEX.matches(dateStr)) return null
            return runCatching {
                DATE_FMT.get()?.parse(dateStr)?.time
            }.getOrNull()
        }
    }
}
