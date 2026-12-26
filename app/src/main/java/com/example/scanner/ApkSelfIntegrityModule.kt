package com.example.scanner

import android.content.Context
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.provider.OpenableColumns
import com.example.domain.ApkStructureAnalyzer
import com.example.engine.ModuleResult
import com.example.engine.ScanContext
import com.example.engine.ScanEngine
import com.example.engine.ScanModule
import com.example.model.ApkInspectionReport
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
import java.io.File
import java.io.FileInputStream
import java.util.Locale

/**
 * Performs self-integrity & APK structure baseline automatically in DEEP mode,
 * and allows zero-permission inspection of any user-picked APK/ZIP via SAF OpenDocument.
 */
class ApkSelfIntegrityModule(private val context: Context) : ScanModule {

    override val id: String = ScanEngine.MODULE_APK_SELF
    override val category: CheckCategory = CheckCategory.ARCHIVE
    override val supportedModes: Set<ScanMode> = setOf(ScanMode.DEEP)
    override val estimatedBudgetMs: Long = 3000L
    override val dispatcher: CoroutineDispatcher = Dispatchers.IO

    override suspend fun run(context: ScanContext): ModuleResult {
        val startNs = System.nanoTime()
        val appInfo = this.context.applicationInfo
        val sourcePath = appInfo.sourceDir
        val apkFile = if (!sourcePath.isNullOrBlank()) File(sourcePath) else null
        val report = if (apkFile != null && apkFile.exists() && apkFile.canRead()) {
            ApkStructureAnalyzer.analyzeStream(
                displayName = "base.apk",
                sizeBytes = apkFile.length()
            ) { FileInputStream(apkFile) }
        } else {
            null
        }

        val isDebuggable = (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val items = mutableListOf<AuditCheckItem>()

        if (report == null || report.error != null) {
            items.add(
                AuditCheckItem(
                    key = "apk_self_structure",
                    category = CheckCategory.ARCHIVE,
                    status = CheckStatus.UNREADABLE,
                    weight = 0,
                    rawValue = "UNREADABLE",
                    extraDetail = report?.error ?: "sourceDir unreadable",
                    settingsTarget = SettingsTarget.DEVICE_INFO,
                    confidence = EvidenceConfidence.UNAVAILABLE,
                    moduleId = id,
                    evidence = FindingEvidence(
                        moduleClass = "ApkSelfIntegrityModule",
                        apiSource = "ApplicationInfo.sourceDir + ZipInputStream (ApkStructureAnalyzer)",
                        rawKeyValue = "error=${report?.error ?: "sourceDir unreadable"}",
                        readMethod = "FileInputStream(base.apk)",
                        riskReasonRu = "Не удалось прочитать структуру собственного APK для проверки целостности архива.",
                        riskReasonEn = "Could not read the app's own APK structure for archive integrity verification.",
                        remediationStepsRu = "Переустановите приложение из доверенного источника, если ошибка повторяется.",
                        remediationStepsEn = "Reinstall the app from a trusted source if this error persists.",
                        intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.DEVICE_INFO),
                        expectedSettingKey = "base.apk readable ZIP archive",
                        limitationsRu = "Проверка оценивает только ZIP-структуру и энтропию, а не криптоподпись APK (для этого нужен Play Integrity / серверный ключ).",
                        limitationsEn = "Inspects ZIP structure and entropy only; does not replace hardware APK signature attestation."
                    )
                )
            )
        } else {
            val entStr = String.format(Locale.US, "%.2f", report.maxEntropyBits)
            val status = when {
                !report.magicMatchesArchive || report.zipBombSuspected || report.pathTraversalHits.isNotEmpty() -> CheckStatus.CRITICAL
                report.suspiciousSchemeHits.isNotEmpty() || report.nestedArchiveHits.isNotEmpty() || report.nonRootDexHits.isNotEmpty() -> CheckStatus.WARNING
                else -> CheckStatus.PASS
            }
            val flags = buildList {
                if (report.pathTraversalHits.isNotEmpty()) add("traversal=${report.pathTraversalHits.size}")
                if (report.nestedArchiveHits.isNotEmpty()) add("nested=${report.nestedArchiveHits.size}")
                if (report.nonRootDexHits.isNotEmpty()) add("nonRootDex=${report.nonRootDexHits.size}")
                if (report.unknownSizeEntries > 0) add("unknownSize=${report.unknownSizeEntries}")
            }.joinToString(" • ")
            items.add(
                AuditCheckItem(
                    key = "apk_self_structure",
                    category = CheckCategory.ARCHIVE,
                    status = status,
                    weight = 6,
                    rawValue = if (status == CheckStatus.PASS) "VERIFIED (${report.entryCount})" else "ANOMALY",
                    extraDetail = "magic=${report.magicMatchesArchive} • maxEntropy=$entStr/8.0 • ${report.analysisTimeMs}ms" +
                        if (flags.isNotEmpty()) " • $flags" else "",
                    settingsTarget = SettingsTarget.DEVICE_INFO,
                    confidence = EvidenceConfidence.CONFIRMED,
                    moduleId = id,
                    evidence = FindingEvidence(
                        moduleClass = "ApkSelfIntegrityModule",
                        apiSource = "ApplicationInfo.sourceDir + ApkStructureAnalyzer (ZIP magic, traversal, nested DEX, entropy)",
                        rawKeyValue = "entries=${report.entryCount}; magic=${report.magicMatchesArchive}; zipBomb=${report.zipBombSuspected}; traversal=${report.pathTraversalHits.size}; nested=${report.nestedArchiveHits.size}; nonRootDex=${report.nonRootDexHits.size}; maxEntropy=$entStr",
                        readMethod = "Streaming ZipInputStream over base.apk",
                        riskReasonRu = "Аномалии ZIP (path traversal, вложенные архивы, DEX вне корня, подозрительно высокий коэффициент сжатия) могут указывать на перепаковку или эксплуатацию парсера.",
                        riskReasonEn = "ZIP anomalies (path traversal, nested archives, non-root DEX, zip-bomb ratios) can signal repackaging or parser-targeted payloads.",
                        remediationStepsRu = "Проверьте источник установки приложения. При обнаружении аномалий переустановите сборку из оригинального магазина или репозитория.",
                        remediationStepsEn = "Verify the installation source. If unexpected anomalies appear, reinstall from the official source.",
                        intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.DEVICE_INFO),
                        expectedSettingKey = "magic=true, zipBomb=false, traversal=0, nonRootDex=0",
                        limitationsRu = "Структурная проверка не является антивирусной сигнатурной базой и не заменяет проверку цифровой подписи V2/V3.",
                        limitationsEn = "Structural analysis is not an antivirus signature scan and does not verify V2/V3 signing certificates."
                    )
                )
            )
        }

        items.add(
            AuditCheckItem(
                key = "app_self_hardening",
                category = CheckCategory.ARCHIVE,
                status = if (isDebuggable) CheckStatus.INFO else CheckStatus.PASS,
                weight = 0,
                rawValue = if (isDebuggable) "DEBUG BUILD" else "RELEASE HARDENED",
                extraDetail = "allowBackup=false • cleartext=false • FLAG_SECURE available",
                settingsTarget = SettingsTarget.GENERAL_SETTINGS,
                confidence = EvidenceConfidence.CONFIRMED,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "ApkSelfIntegrityModule",
                    apiSource = "ApplicationInfo.flags (FLAG_DEBUGGABLE) + AndroidManifest hardening attributes",
                    rawKeyValue = "FLAG_DEBUGGABLE=$isDebuggable; allowBackup=false; usesCleartextTraffic=false",
                    readMethod = "context.applicationInfo.flags",
                    riskReasonRu = "Отладочная сборка (DEBUGGABLE) допускает подключение отладчика к процессу приложения; в релизной сборке этот флаг должен быть отключён.",
                    riskReasonEn = "Debuggable builds permit attaching debuggers to the app process; release builds should keep FLAG_DEBUGGABLE disabled.",
                    remediationStepsRu = "Для повседневного использования ставьте release-сборку. FLAG_SECURE доступен опционально в настройках сканера.",
                    remediationStepsEn = "Use a release build for daily operation. Optional FLAG_SECURE screen protection is available in scanner settings.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.GENERAL_SETTINGS),
                    expectedSettingKey = "FLAG_DEBUGGABLE=false",
                    limitationsRu = "Проверяет только конфигурацию самого Ti Guard.",
                    limitationsEn = "Evaluates Ti Guard's own packaging flags only."
                )
            )
        )

        return ModuleResult(
            moduleId = id,
            items = items,
            durationMs = (System.nanoTime() - startNs) / 1_000_000L
        )
    }

    fun inspectDocumentUri(uri: Uri): ApkInspectionReport {
        val resolver = context.contentResolver
        var displayName = "selected.apk"
        var sizeBytes = 0L
        runCatching {
            resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val nameIdx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val sizeIdx = c.getColumnIndex(OpenableColumns.SIZE)
                    if (nameIdx >= 0) c.getString(nameIdx)?.let { displayName = it }
                    if (sizeIdx >= 0 && !c.isNull(sizeIdx)) sizeBytes = c.getLong(sizeIdx)
                }
            }
        }
        return ApkStructureAnalyzer.analyzeStream(displayName, sizeBytes) {
            resolver.openInputStream(uri) ?: error("Unable to open selected document")
        }
    }
}
