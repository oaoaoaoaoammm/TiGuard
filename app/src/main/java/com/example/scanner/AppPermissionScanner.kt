package com.example.scanner

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.os.Build
import android.view.inputmethod.InputMethodManager
import com.example.domain.PermissionRiskAnalyzer
import com.example.engine.ModuleResult
import com.example.engine.ScanContext
import com.example.engine.ScanEngine
import com.example.engine.ScanModule
import com.example.model.AffectedAppEvidence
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
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

/**
 * Privacy-first app & permission auditor using targeted <queries> visibility
 * (NO QUERY_ALL_PACKAGES). Dynamically inspects PermissionInfo.protectionLevel
 * (PROTECTION_DANGEROUS) with a local cache and emits structured AffectedAppEvidence
 * for every flagged finding.
 */
class AppPermissionScanner(private val context: Context) : ScanModule {

    override val id: String = ScanEngine.MODULE_APPS
    override val category: CheckCategory = CheckCategory.APPS
    override val supportedModes: Set<ScanMode> = setOf(
        ScanMode.EMERGENCY,
        ScanMode.STANDARD,
        ScanMode.DEEP
    )
    override val estimatedBudgetMs: Long = 2200L
    override val dispatcher: CoroutineDispatcher = Dispatchers.IO

    private data class RichSnapshot(
        val snapshot: PermissionRiskAnalyzer.AppSnapshot,
        val appLabel: String,
        val uid: Int,
        val profile: String,
        val targetSdk: Int,
        val minSdk: Int,
        val requestedShort: List<String>,
        val grantedShort: List<String>,
        val specialAccess: List<String>
    )

    override suspend fun run(context: ScanContext): ModuleResult {
        val startNs = System.nanoTime()
        val scopeCtx = currentCoroutineContext()
        val items = scanVisibleApps { scopeCtx.ensureActive() }
        return ModuleResult(
            moduleId = id,
            items = items,
            durationMs = (System.nanoTime() - startNs) / 1_000_000L
        )
    }

    fun scanVisibleApps(): List<AuditCheckItem> = scanVisibleApps(onEachPackage = null)

    private fun scanVisibleApps(onEachPackage: (() -> Unit)?): List<AuditCheckItem> {
        val pm = context.packageManager
        val selfPkg = context.packageName
        val permDangerCache = ConcurrentHashMap<String, Boolean>(64)

        val launcherPkgs = runCatching {
            val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.queryIntentActivities(intent, 0)
            }.mapNotNull { it.activityInfo?.packageName }.toSet()
        }.getOrDefault(emptySet())

        val a11yPkgs = runCatching {
            val intent = Intent("android.accessibilityservice.AccessibilityService")
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.queryIntentServices(intent, PackageManager.ResolveInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.queryIntentServices(intent, 0)
            }.mapNotNull { it.serviceInfo?.packageName }.toSet()
        }.getOrDefault(emptySet())

        val activeAdminPkgs = runCatching {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            dpm?.activeAdmins?.mapNotNull { it.packageName }?.toSet().orEmpty()
        }.getOrDefault(emptySet())

        val enabledImePkgs = runCatching {
            val imm = context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            imm?.enabledInputMethodList?.mapNotNull { it.packageName }?.toSet().orEmpty()
        }.getOrDefault(emptySet())

        val allPkgs = runCatching {
            val flags = PackageManager.GET_PERMISSIONS
            val installed = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(flags)
            }
            installed.take(MAX_PACKAGES_TO_INSPECT)
        }.getOrElse { err ->
            return listOf(
                AuditCheckItem(
                    key = "app_visibility_limit",
                    category = CheckCategory.APPS,
                    status = CheckStatus.UNREADABLE,
                    weight = 0,
                    rawValue = "UNREADABLE",
                    extraDetail = err.javaClass.simpleName,
                    settingsTarget = SettingsTarget.APPS_SETTINGS,
                    confidence = EvidenceConfidence.UNAVAILABLE,
                    moduleId = id,
                    evidence = FindingEvidence(
                        moduleClass = "AppPermissionScanner",
                        apiSource = "PackageManager.getInstalledPackages(GET_PERMISSIONS)",
                        rawKeyValue = "exception=${err.javaClass.simpleName}",
                        readMethod = "PackageManager (targeted <queries>, no QUERY_ALL_PACKAGES)",
                        riskReasonRu = "ОС ограничила видимость пакетов — аудит разрешений приложений не выполнен.",
                        riskReasonEn = "OS restricted package visibility — app permission audit could not execute.",
                        remediationStepsRu = "Проверьте разрешения вручную: Настройки → Приложения → Специальный доступ.",
                        remediationStepsEn = "Review permissions manually: Settings → Apps → Special app access.",
                        intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.APPS_SETTINGS),
                        expectedSettingKey = "visiblePackages > 0",
                        limitationsRu = "Приложение принципиально не запрашивает QUERY_ALL_PACKAGES ради приватности.",
                        limitationsEn = "App intentionally omits QUERY_ALL_PACKAGES for privacy."
                    )
                )
            )
        }

        val certDigestCache = ConcurrentHashMap<String, Set<String>>(128)
        val platformCertDigests = readCertDigestsCached(pm, "android", certDigestCache)
        val oemCertDigests = collectOemFirmwareCertDigests(
            pm = pm,
            appInfos = allPkgs.mapNotNull { it.applicationInfo },
            cache = certDigestCache
        )
        val migrationTrustCache = ConcurrentHashMap<String, Boolean>(8)
        val richSnapshots = allPkgs.mapNotNull { info ->
            onEachPackage?.invoke()
            toRichSnapshot(
                pm = pm,
                info = info,
                selfPkg = selfPkg,
                launcherPkgs = launcherPkgs,
                a11yPkgs = a11yPkgs,
                activeAdminPkgs = activeAdminPkgs,
                enabledImePkgs = enabledImePkgs,
                permDangerCache = permDangerCache,
                platformCertDigests = platformCertDigests,
                oemCertDigests = oemCertDigests,
                certDigestCache = certDigestCache,
                migrationTrustCache = migrationTrustCache
            )
        }
        val summary = PermissionRiskAnalyzer.analyzeApps(richSnapshots.map { it.snapshot })

        val riskyAppEvidence = mutableListOf<AffectedAppEvidence>()
        val sideloadedEvidence = mutableListOf<AffectedAppEvidence>()
        val migrationEvidence = mutableListOf<AffectedAppEvidence>()
        val adminEvidence = mutableListOf<AffectedAppEvidence>()
        val remoteEvidence = mutableListOf<AffectedAppEvidence>()
        val hiddenEvidence = mutableListOf<AffectedAppEvidence>()
        val systemServicesEvidence = mutableListOf<AffectedAppEvidence>()
        val spoofEvidence = mutableListOf<AffectedAppEvidence>()

        for (rs in richSnapshots) {
            val s = rs.snapshot
            if (s.isSelf) continue
            val cls = PermissionRiskAnalyzer.classifyApp(s)
            if (PermissionRiskAnalyzer.isPreinstalledClassification(cls)) {
                val pathHint = s.sourceDir.ifBlank { "hidden" }
                val rawComboNote = buildList {
                    if (s.hasAccessibilityService) add("A11Y")
                    if (s.isActiveDeviceAdmin) add("ADMIN")
                    if ("android.permission.SYSTEM_ALERT_WINDOW" in s.grantedPermissions) add("OVERLAY")
                    if ("android.permission.REQUEST_INSTALL_PACKAGES" in s.grantedPermissions) add("INSTALL")
                }.joinToString(",").ifBlank { "none" }
                systemServicesEvidence.add(
                    rs.toEvidence(
                        flags = listOf(cls.name) + PermissionRiskAnalyzer.systemSignals(s) + "0_PTS_INFO",
                        riskRuleId = cls.name,
                        evidenceText = "class=${cls.name}; uid=${s.uid}; sharedUserId=${s.sharedUserId ?: "none"}; platformSigned=${s.isPlatformSigned}; installer=${s.installerPackage ?: "system/none"}; path=$pathHint; caps=$rawComboNote"
                    )
                )
                continue
            }
            if (cls == PermissionRiskAnalyzer.AppClassification.MASQUERADE_SUSPECT) {
                spoofEvidence.add(
                    rs.toEvidence(
                        flags = listOf(cls.name) + PermissionRiskAnalyzer.systemSignals(s) + "SPOOF_SUSPECTED",
                        riskRuleId = "SYSTEM_IDENTITY_MASQUERADE",
                        evidenceText = "Claims system flag/sharedUserId without trusted signature/path/OEM provenance; installer=${s.installerPackage ?: "null/unknown"}; path=${s.sourceDir.ifBlank { "unknown" }}; uid=${s.uid}"
                    )
                )
            }
            val combos = PermissionRiskAnalyzer.evaluateCombinations(s).filter { it != "SENSOR+NET" }
            if (combos.isNotEmpty()) {
                val isCritical = combos.any { it in PermissionRiskAnalyzer.CRITICAL_COMBO_TOKENS }
                riskyAppEvidence.add(
                    rs.toEvidence(
                        flags = listOf(cls.name) + combos,
                        riskRuleId = if (isCritical) "PERM_COMBO_CRITICAL" else "PERM_COMBO_WARNING",
                        evidenceText = "class=${cls.name}; combos=${combos.joinToString(",")}; installer=${s.installerPackage ?: "none"}; path=${s.sourceDir.ifBlank { "unknown" }}"
                    )
                )
            }
            if (cls == PermissionRiskAnalyzer.AppClassification.USER_SIDELOADED) {
                sideloadedEvidence.add(
                    rs.toEvidence(
                        flags = listOf(cls.name, "SIDELOAD") + if (s.dynamicDangerousPermissions.isNotEmpty()) listOf("DANGEROUS_PERMS:${s.dynamicDangerousPermissions.size}") else emptyList(),
                        riskRuleId = "INSTALLER_NON_STORE",
                        evidenceText = "class=${cls.name}; installer=${s.installerPackage ?: "null/unknown"}; dangerousGranted=${s.dynamicDangerousPermissions.size}"
                    )
                )
            } else if (cls == PermissionRiskAnalyzer.AppClassification.OEM_MIGRATION) {
                migrationEvidence.add(
                    rs.toEvidence(
                        flags = listOf(cls.name, "SMART_SWITCH_OR_MIGRATION", "INSTALLER_VERIFIED", "0_PTS_INFO"),
                        riskRuleId = "INSTALLER_OEM_MIGRATION",
                        evidenceText = "class=${cls.name}; installer=${s.installerPackage ?: "migration"}; installerVerified=${s.isMigrationInstallerTrusted}; note=Restored via verified OEM transfer tool (verify origin if unexpected)"
                    )
                )
            }
            if (s.isActiveDeviceAdmin) {
                adminEvidence.add(
                    rs.toEvidence(
                        flags = listOf(cls.name, "ACTIVE_DEVICE_ADMIN") + if (cls == PermissionRiskAnalyzer.AppClassification.USER_SIDELOADED) listOf("SIDELOAD") else emptyList(),
                        riskRuleId = "DEVICE_ADMIN_NON_SYSTEM",
                        evidenceText = "class=${cls.name}; listed in DevicePolicyManager.activeAdmins"
                    )
                )
            }
            if (s.packageName in PermissionRiskAnalyzer.KNOWN_REMOTE_ACCESS_PACKAGES) {
                remoteEvidence.add(
                    rs.toEvidence(
                        flags = listOf(cls.name, "REMOTE_ACCESS_TOOL"),
                        riskRuleId = "KNOWN_REMOTE_CONTROL_PKG",
                        evidenceText = "class=${cls.name}; matched curated remote-control package catalog"
                    )
                )
            }
            if (!s.hasLauncherIcon && !s.isEnabledInputMethod) {
                hiddenEvidence.add(
                    rs.toEvidence(
                        flags = listOf(cls.name, "NO_LAUNCHER_ACTIVITY"),
                        riskRuleId = "HIDDEN_LAUNCHER_HEURISTIC",
                        evidenceText = "class=${cls.name}; no CATEGORY_LAUNCHER activity; not an enabled IME"
                    )
                )
            }
        }

        val sortedRisky = riskyAppEvidence
            .sortedWith(compareByDescending<AffectedAppEvidence> { it.riskRuleId == "PERM_COMBO_CRITICAL" }.thenByDescending { it.flags.size }.thenBy { it.packageName })
            .take(MAX_EVIDENCE_APPS)
        val sortedSideload = sideloadedEvidence.sortedBy { it.packageName }.take(MAX_EVIDENCE_APPS)
        val sortedMigration = migrationEvidence.sortedBy { it.packageName }.take(MAX_EVIDENCE_APPS)
        val sortedAdmins = adminEvidence.sortedBy { it.packageName }.take(MAX_EVIDENCE_APPS)
        val sortedRemote = remoteEvidence.sortedBy { it.packageName }.take(MAX_EVIDENCE_APPS)
        val sortedHidden = hiddenEvidence.sortedBy { it.packageName }.take(MAX_EVIDENCE_APPS)
        val sortedSystemServices = systemServicesEvidence.sortedBy { it.packageName }.take(MAX_EVIDENCE_APPS)
        val sortedSpoofs = spoofEvidence.sortedBy { it.packageName }.take(MAX_EVIDENCE_APPS)

        val comboStatus = when {
            summary.hasCriticalCombo -> CheckStatus.CRITICAL
            summary.riskyCombos.isNotEmpty() -> CheckStatus.WARNING
            else -> CheckStatus.PASS
        }

        val sideloadStatus = when {
            summary.sideloadedCount >= 5 -> CheckStatus.WARNING
            summary.sideloadedCount > 0 -> CheckStatus.INFO
            else -> CheckStatus.PASS
        }

        val adminStatus = if (summary.nonSystemDeviceAdmins.isNotEmpty()) CheckStatus.WARNING else CheckStatus.PASS
        val remoteStatus = if (summary.remoteAccessApps.isNotEmpty()) CheckStatus.WARNING else CheckStatus.PASS
        val hiddenStatus = if (summary.hiddenUserAppsCount > 0) CheckStatus.INFO else CheckStatus.PASS
        val altNote = if (summary.altStoreCount > 0) " • ${summary.altStoreCount} alt-store" else ""
        val migrationNote = if (summary.migrationCount > 0) " • ${summary.migrationCount} OEM-migration(info)" else ""

        return listOf(
            AuditCheckItem(
                key = "apps_risky_combos",
                category = CheckCategory.APPS,
                status = comboStatus,
                weight = 14,
                rawValue = if (summary.riskyCombos.isEmpty()) "0 RISKY" else "${summary.riskyCombos.size} APPS",
                extraDetail = if (summary.riskyCombos.isEmpty()) {
                    "Inspected ${summary.inspectedCount} visible apps via protectionLevel (no QUERY_ALL_PACKAGES)"
                } else {
                    summary.riskyCombos.take(4).joinToString(" • ")
                },
                settingsTarget = SettingsTarget.PRIVACY_SETTINGS,
                confidence = EvidenceConfidence.HEURISTIC,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "AppPermissionScanner",
                    apiSource = "PackageManager.getInstalledPackages(GET_PERMISSIONS) + PermissionInfo.protectionLevel",
                    rawKeyValue = "inspected=${summary.inspectedCount}; riskyApps=${summary.riskyCombos.size}; criticalCombo=${summary.hasCriticalCombo}; cap=$MAX_PACKAGES_TO_INSPECT",
                    readMethod = "Targeted <queries> + PermissionRiskAnalyzer",
                    riskReasonRu = "Сочетания вроде SMS+NET, CALL_LOG+NET, A11Y+NET, OVERLAY+A11Y или ADMIN+SIDELOAD характерны для шпионского ПО, банковских троянов и дропперов (но возможны и у легитимных утилит).",
                    riskReasonEn = "Permission combos like SMS+NET, CALL_LOG+NET, A11Y+NET, OVERLAY+A11Y, or ADMIN+SIDELOAD are common in spyware, banking trojans, and droppers (though legitimate tools may also request them).",
                    remediationStepsRu = "Нажмите на нужное приложение в таблице ниже → откроются его настройки → отзовите лишние разрешения (SMS, журнал звонков, установка неизвестных приложений, спец. возможности) или удалите его.",
                    remediationStepsEn = "Tap any affected app below to open App Info → revoke unnecessary permissions (SMS, Call log, Install unknown apps, Accessibility) or uninstall it.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.PRIVACY_SETTINGS),
                    expectedSettingKey = "No unexpected high-risk permission combinations",
                    limitationsRu = "Видимость ограничена правилами Android 11+ <queries> (без QUERY_ALL_PACKAGES). Это эвристика — проверяйте назначение каждого приложения.",
                    limitationsEn = "Package visibility is bounded by Android 11+ <queries> (no QUERY_ALL_PACKAGES). Heuristic signal — verify each app's actual purpose.",
                    affectedApps = sortedRisky
                )
            ),
            AuditCheckItem(
                key = "apps_sideloaded",
                category = CheckCategory.APPS,
                status = sideloadStatus,
                weight = 8,
                rawValue = if (summary.sideloadedCount == 0) "NONE VISIBLE" else "${summary.sideloadedCount} SIDELOADED",
                extraDetail = "Non-store installer$altNote$migrationNote • ${summary.dangerousPermAppsCount} apps w/ dangerous perms",
                settingsTarget = SettingsTarget.APPS_SETTINGS,
                confidence = EvidenceConfidence.CONFIRMED,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "AppPermissionScanner",
                    apiSource = "PackageManager.getInstallSourceInfo(pkg).installingPackageName (API 30+)",
                    rawKeyValue = "sideloaded=${summary.sideloadedCount}; oemMigration=${summary.migrationCount}; altStore=${summary.altStoreCount}; dangerousPermApps=${summary.dangerousPermAppsCount}; inspected=${summary.inspectedCount}",
                    readMethod = "InstallSourceInfo.installingPackageName (fallback getInstallerPackageName)",
                    riskReasonRu = "Приложения, установленные вне официальных магазинов (Play Store, Galaxy Store и др.), не проходят автоматическую модерацию и чаще используются для распространения вредоносных APK.",
                    riskReasonEn = "Apps installed outside trusted stores (Play Store, Galaxy Store, etc.) bypass store review and are a common vector for repackaged malware.",
                    remediationStepsRu = "Проверьте список затронутых приложений ниже. Для незнакомых пакетов откройте карточку приложения, проверьте разрешения или переустановите из официального магазина.",
                    remediationStepsEn = "Review the affected apps table below. For unfamiliar packages, open App Info, check permissions, or reinstall from an official store.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.APPS_SETTINGS),
                    expectedSettingKey = "installingPackageName in TRUSTED_INSTALLERS",
                    limitationsRu = "Приложения, перенесённые через резервное копирование/adb, могут иметь installer=null и учитываться как sideloaded.",
                    limitationsEn = "Apps restored via backup or installed via adb may report installer=null and appear as sideloaded.",
                    affectedApps = sortedSideload
                )
            ),
            AuditCheckItem(
                key = "apps_device_admin",
                category = CheckCategory.APPS,
                status = adminStatus,
                weight = 10,
                rawValue = if (summary.nonSystemDeviceAdmins.isEmpty()) "CLEAN" else "${summary.nonSystemDeviceAdmins.size} ACTIVE",
                extraDetail = if (summary.nonSystemDeviceAdmins.isEmpty()) {
                    "No non-system Device Admin apps active"
                } else {
                    summary.nonSystemDeviceAdmins.take(3).joinToString(", ")
                },
                settingsTarget = SettingsTarget.DEVICE_ADMIN_SETTINGS,
                confidence = EvidenceConfidence.CONFIRMED,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "AppPermissionScanner",
                    apiSource = "DevicePolicyManager.getActiveAdmins()",
                    rawKeyValue = "nonSystemAdmins=${summary.nonSystemDeviceAdmins.size}; list=${adminEvidence.joinToString(",") { it.packageName }.ifBlank { "none" }}",
                    readMethod = "DevicePolicyManager.activeAdmins",
                    riskReasonRu = "Администратор устройства может блокировать экран, менять политики пароля, препятствовать удалению и в некоторых конфигурациях сбрасывать устройство.",
                    riskReasonEn = "Active Device Admins can lock the screen, enforce password policies, block uninstallation, and in certain modes wipe the device.",
                    remediationStepsRu = "Настройки → Безопасность и конфиденциальность → Другие параметры → Администраторы устройства: отключите права у неизвестных приложений.",
                    remediationStepsEn = "Settings → Security & privacy → More security settings → Device admin apps: deactivate any unknown app.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.DEVICE_ADMIN_SETTINGS),
                    expectedSettingKey = "No untrusted packages in activeAdmins",
                    adbCommand = "adb shell dpm list-owners",
                    limitationsRu = "Корпоративные MDM-приложения и сервисы поиска телефона легитимно используют права администратора устройства.",
                    limitationsEn = "Enterprise MDM tools and Find My Device services legitimately hold Device Admin privileges.",
                    affectedApps = sortedAdmins
                )
            ),
            AuditCheckItem(
                key = "apps_remote_access",
                category = CheckCategory.APPS,
                status = remoteStatus,
                weight = 8,
                rawValue = if (summary.remoteAccessApps.isEmpty()) "NONE FOUND" else "${summary.remoteAccessApps.size} FOUND",
                extraDetail = if (summary.remoteAccessApps.isEmpty()) {
                    "No common remote-control apps visible"
                } else {
                    summary.remoteAccessApps.joinToString(", ")
                },
                settingsTarget = SettingsTarget.APPS_SETTINGS,
                confidence = EvidenceConfidence.HEURISTIC,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "AppPermissionScanner",
                    apiSource = "Curated catalog KNOWN_REMOTE_ACCESS_PACKAGES vs visible apps",
                    rawKeyValue = "matched=${remoteEvidence.size}; packages=${remoteEvidence.joinToString(",") { it.packageName }.ifBlank { "none" }}",
                    readMethod = "PackageManager match against remote-control package list",
                    riskReasonRu = "Утилиты удалённого доступа (AnyDesk, TeamViewer, RustDesk и др.) легитимны, но часто используются телефонными мошенниками для доступа к банкам.",
                    riskReasonEn = "Remote access apps (AnyDesk, TeamViewer, RustDesk, etc.) are legitimate tools frequently abused in social-engineering scams.",
                    remediationStepsRu = "Если вы не ставили эти программы сами или ставили их «по просьбе поддержки» — немедленно удалите приложение и смените пароли банков.",
                    remediationStepsEn = "If you did not install these intentionally (or installed them on a caller's request), uninstall immediately and rotate banking credentials.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.APPS_SETTINGS),
                    expectedSettingKey = "No unexpected remote-control packages",
                    limitationsRu = "Сопоставление идёт только по известному списку пакетов; кастомные/малоизвестные RAT-клиенты могут не совпасть.",
                    limitationsEn = "Matches only a curated list of popular remote-control apps; obscure or renamed clients are not covered.",
                    affectedApps = sortedRemote
                )
            ),
            AuditCheckItem(
                key = "apps_hidden_launcher",
                category = CheckCategory.APPS,
                status = hiddenStatus,
                weight = 4,
                rawValue = if (summary.hiddenUserAppsCount == 0) "0 HIDDEN" else "${summary.hiddenUserAppsCount} NO ICON",
                extraDetail = "Visible user apps without LAUNCHER activity (keyboards excluded; plugins may be benign)",
                settingsTarget = SettingsTarget.APPS_SETTINGS,
                confidence = EvidenceConfidence.HEURISTIC,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "AppPermissionScanner",
                    apiSource = "PackageManager.queryIntentActivities(ACTION_MAIN + CATEGORY_LAUNCHER)",
                    rawKeyValue = "hiddenUserApps=${summary.hiddenUserAppsCount}; excludedEnabledIMEs=${enabledImePkgs.size}",
                    readMethod = "Cross-check visible user apps against LAUNCHER activities",
                    riskReasonRu = "Некоторые вредоносные приложения скрывают иконку на рабочем столе после запуска. Впрочем, плагины, виджеты и сервисные модули также могут не иметь иконки.",
                    riskReasonEn = "Some malware hides its launcher icon after first launch, though legitimate plugins, widgets, and helper modules also lack launcher activities.",
                    remediationStepsRu = "Просмотрите список ниже: если видите неизвестный пакет без понятного назначения — откройте его настройки и проверьте разрешения/источник установки.",
                    remediationStepsEn = "Review the list below: if an unfamiliar package appears, open App Info to inspect its permissions and installer source.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.APPS_SETTINGS),
                    expectedSettingKey = "All no-icon user apps recognized",
                    limitationsRu = "Клавиатуры (enabled IME) исключены; часть системных/OEM-плагинов без FLAG_SYSTEM может давать ложные срабатывания.",
                    limitationsEn = "Enabled keyboards are excluded; OEM helper plugins without FLAG_SYSTEM may still appear as benign hits.",
                    affectedApps = sortedHidden
                )
            ),
            AuditCheckItem(
                key = "apps_system_spoof",
                category = CheckCategory.APPS,
                status = if (spoofEvidence.isNotEmpty()) CheckStatus.CRITICAL else CheckStatus.PASS,
                weight = 14,
                rawValue = if (spoofEvidence.isEmpty()) "0 SPOOF" else "${spoofEvidence.size} SUSPECT",
                extraDetail = if (spoofEvidence.isEmpty()) {
                    "No sideloaded/unsigned FLAG_SYSTEM or system sharedUserId masquerades found"
                } else {
                    spoofEvidence.take(3).joinToString(", ") { it.packageName }
                },
                settingsTarget = SettingsTarget.APPS_SETTINGS,
                confidence = if (spoofEvidence.isNotEmpty()) EvidenceConfidence.HEURISTIC else EvidenceConfidence.CONFIRMED,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "AppPermissionScanner",
                    apiSource = "ApplicationInfo.flags + PackageInfo.sharedUserId + signingInfo SHA-256 vs android",
                    rawKeyValue = "spoofSuspects=${spoofEvidence.size}; platformCertsLoaded=${platformCertDigests.isNotEmpty()}; oemCertsCount=${oemCertDigests.size}; systemServicesSeparated=${systemServicesEvidence.size}",
                    readMethod = "Platform signature cross-check + OEM prefix + installSourceInfo",
                    riskReasonRu = "Пакет заявляет системный флаг или system sharedUserId, но не имеет платформенной подписи и/или установлен из недоверенного источника — возможная маскировка под системную службу.",
                    riskReasonEn = "Package claims system flags or a system sharedUserId without platform signature/OEM provenance — potential masquerading as a system service.",
                    remediationStepsRu = "Проверьте затронутые пакеты ниже. Если приложение не является частью прошивки производителя, немедленно отзовите его права и удалите через Настройки → Приложения.",
                    remediationStepsEn = "Review flagged packages below. If a package is not part of vendor firmware, revoke permissions and uninstall it via Settings → Apps.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.APPS_SETTINGS),
                    expectedSettingKey = "0 packages claiming system identity without platform provenance",
                    adbCommand = "adb shell pm list packages -s -i",
                    limitationsRu = "Некоторые OEM-компоненты подписываются отдельным ключом производителя, отличным от сертификата пакета android.",
                    limitationsEn = "Some vendor components use a separate OEM signing key distinct from the framework 'android' certificate.",
                    affectedApps = sortedSpoofs
                )
            ),
            AuditCheckItem(
                key = "apps_system_services",
                category = CheckCategory.APPS,
                status = CheckStatus.INFO,
                weight = 0,
                rawValue = "${systemServicesEvidence.size} SYSTEM (0 pts)",
                extraDetail = "Legitimate system/OEM services verified separately — 0 penalty points deducted",
                settingsTarget = SettingsTarget.APPS_SETTINGS,
                confidence = EvidenceConfidence.CONFIRMED,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "AppPermissionScanner",
                    apiSource = "ApplicationInfo.FLAG_SYSTEM + signingInfo SHA-256 + UID 0..1999 + sharedUserId",
                    rawKeyValue = "legitimateSystemCount=${systemServicesEvidence.size}; shownInList=${sortedSystemServices.size}; penalty=0pts",
                    readMethod = "PermissionRiskAnalyzer.classifySystemIdentity (read-only)",
                    riskReasonRu = "Системные службы (например, телефон, System UI, Google Play Services, модули Samsung) вынесены сюда в информационный раздел и не снижают индекс безопасности.",
                    riskReasonEn = "Legitimate system services (Phone, System UI, Google Play Services, OEM modules) are grouped here for transparency and deduct 0 points.",
                    remediationStepsRu = "Действий не требуется. Список доступен только для ручного аудита предустановленных служб.",
                    remediationStepsEn = "No action needed. Provided strictly as an informational inventory of preinstalled system components.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.APPS_SETTINGS),
                    expectedSettingKey = "weight=0 (informational only)",
                    limitationsRu = "Показаны первые $MAX_EVIDENCE_APPS пакетов из ${systemServicesEvidence.size}. Системные компоненты могут быть скрыты политикой видимости Android 11+.",
                    limitationsEn = "Showing up to $MAX_EVIDENCE_APPS of ${systemServicesEvidence.size} packages. Additional components may be hidden by Android 11+ visibility rules.",
                    affectedApps = sortedSystemServices
                )
            ),
            AuditCheckItem(
                key = "apps_migration_info",
                category = CheckCategory.APPS,
                status = CheckStatus.INFO,
                weight = 0,
                rawValue = "${migrationEvidence.size} MIGRATED (0 pts)",
                extraDetail = "Apps restored via OEM transfer tools (e.g. Smart Switch / easyMover) — 0 penalty points; combos still checked",
                settingsTarget = SettingsTarget.APPS_SETTINGS,
                confidence = EvidenceConfidence.CONFIRMED,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "AppPermissionScanner",
                    apiSource = "InstallSourceInfo.installingPackageName in OEM_MIGRATION_INSTALLERS",
                    rawKeyValue = "oemMigrationCount=${migrationEvidence.size}; installers=${PermissionRiskAnalyzer.OEM_MIGRATION_INSTALLERS.joinToString(",")}",
                    readMethod = "PermissionRiskAnalyzer.classifyApp (OEM_MIGRATION)",
                    riskReasonRu = "Приложения, перенесённые с прошлого телефона через Smart Switch (com.sec.android.easyMover) или аналогичные утилиты OEM, вынесены отдельно и не считаются слепым sideload-риском. При этом их комбинации прав по-прежнему проверяются.",
                    riskReasonEn = "Apps transferred from a previous phone via Smart Switch (com.sec.android.easyMover) or OEM migration tools are listed separately (0 pts) instead of blind sideload warnings. Dangerous permission combos are STILL evaluated on them.",
                    remediationStepsRu = "Проверьте список только если не пользовались переносом данных. Для важных приложений можно переустановить из Google Play / Galaxy Store.",
                    remediationStepsEn = "Review only if you did not run a device migration. Reinstall critical apps from Google Play / Galaxy Store if you want store-bound updates.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.APPS_SETTINGS),
                    expectedSettingKey = "weight=0 (informational OEM migration inventory)",
                    limitationsRu = "Установщик перенесённого приложения хранит имя утилиты миграции вместо исходного магазина.",
                    limitationsEn = "Transferred apps retain the migration tool package as installer instead of the original app store.",
                    affectedApps = sortedMigration
                )
            )
        )
    }

    private fun RichSnapshot.toEvidence(
        flags: List<String>,
        riskRuleId: String,
        evidenceText: String
    ): AffectedAppEvidence = AffectedAppEvidence(
        packageName = snapshot.packageName,
        appLabel = appLabel,
        uid = uid,
        profile = profile,
        installerSource = snapshot.installerPackage ?: if (snapshot.isSystem) "SYSTEM" else "UNKNOWN/SIDELOAD",
        targetSdk = targetSdk,
        minSdk = minSdk,
        requestedPermissions = requestedShort.take(20),
        grantedPermissions = grantedShort.take(20),
        specialAccess = specialAccess,
        flags = flags,
        riskRuleId = riskRuleId,
        evidence = evidenceText
    )

    private fun isDangerousPermission(
        pm: PackageManager,
        permissionName: String,
        cache: MutableMap<String, Boolean>
    ): Boolean {
        cache[permissionName]?.let { return it }
        val dangerous = runCatching {
            val info = pm.getPermissionInfo(permissionName, 0)
            val baseLevel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                info.protection
            } else {
                @Suppress("DEPRECATION")
                info.protectionLevel and PermissionInfo.PROTECTION_MASK_BASE
            }
            baseLevel == PermissionInfo.PROTECTION_DANGEROUS
        }.getOrElse {
            permissionName in PermissionRiskAnalyzer.DANGEROUS_PERMISSIONS
        }
        cache[permissionName] = dangerous
        return dangerous
    }

    private fun toRichSnapshot(
        pm: PackageManager,
        info: PackageInfo,
        selfPkg: String,
        launcherPkgs: Set<String>,
        a11yPkgs: Set<String>,
        activeAdminPkgs: Set<String>,
        enabledImePkgs: Set<String>,
        permDangerCache: MutableMap<String, Boolean>,
        platformCertDigests: Set<String>,
        oemCertDigests: Set<String>,
        certDigestCache: MutableMap<String, Set<String>>,
        migrationTrustCache: MutableMap<String, Boolean>
    ): RichSnapshot? {
        val pkg = info.packageName
        if (pkg.isNullOrBlank()) return null
        val appInfo = info.applicationInfo ?: return null
        val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
            (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        @Suppress("DEPRECATION")
        val sharedUserId = info.sharedUserId
        val claimsSystem = isSystem || (!sharedUserId.isNullOrBlank() && sharedUserId in PermissionRiskAnalyzer.SYSTEM_SHARED_USER_IDS)
        val hasTrustedPrefix = PermissionRiskAnalyzer.hasCoreSystemPrefix(pkg) || PermissionRiskAnalyzer.hasOemVendorPrefix(pkg)
        val pkgCerts = if (claimsSystem || hasTrustedPrefix) {
            readCertDigestsCached(pm, pkg, certDigestCache)
        } else {
            emptySet()
        }
        val isPlatformSigned = claimsSystem && platformCertDigests.isNotEmpty() && pkgCerts.any { it in platformCertDigests }
        val isOemFirmwareSigned = oemCertDigests.isNotEmpty() && pkgCerts.any { it in oemCertDigests }

        val granted = mutableSetOf<String>()
        val requested = mutableListOf<String>()
        val dynamicDangerous = mutableSetOf<String>()
        val reqPerms = info.requestedPermissions
        val reqFlags = info.requestedPermissionsFlags
        if (reqPerms != null && reqFlags != null) {
            val len = minOf(reqPerms.size, reqFlags.size)
            for (i in 0 until len) {
                val perm = reqPerms[i] ?: continue
                requested.add(perm.substringAfterLast('.'))
                if ((reqFlags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) {
                    granted.add(perm)
                    if (!isSystem && isDangerousPermission(pm, perm, permDangerCache)) {
                        dynamicDangerous.add(perm)
                    }
                }
            }
        }

        val isSelf = pkg == selfPkg
        val installer = if (isSelf) {
            null
        } else {
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    pm.getInstallSourceInfo(pkg).installingPackageName
                } else {
                    @Suppress("DEPRECATION")
                    pm.getInstallerPackageName(pkg)
                }
            }.getOrNull()
        }

        val uid = appInfo.uid
        val userId = if (uid >= 0) uid / 100000 else 0
        val profile = if (userId == 0) "Personal (u0)" else "Work/Other (u$userId)"
        val appLabel = runCatching { appInfo.loadLabel(pm).toString() }.getOrDefault(pkg).ifBlank { pkg }
        val minSdk = appInfo.minSdkVersion
        val specialAccess = buildList {
            if (pkg in a11yPkgs) add("ACCESSIBILITY")
            if (pkg in activeAdminPkgs) add("DEVICE_ADMIN")
            if ("android.permission.SYSTEM_ALERT_WINDOW" in granted) add("OVERLAY")
            if ("android.permission.REQUEST_INSTALL_PACKAGES" in granted) add("INSTALL_UNKNOWN_APPS")
            if (pkg in enabledImePkgs) add("IME")
        }

        val migrationTrusted = verifyMigrationInstallerTrusted(
            pm = pm,
            installerPkg = installer,
            platformCertDigests = platformCertDigests,
            cache = migrationTrustCache
        )

        val snapshot = PermissionRiskAnalyzer.AppSnapshot(
            packageName = pkg,
            isSystem = isSystem,
            isSelf = isSelf,
            hasLauncherIcon = pkg in launcherPkgs,
            installerPackage = installer,
            grantedPermissions = granted,
            hasAccessibilityService = pkg in a11yPkgs,
            isActiveDeviceAdmin = pkg in activeAdminPkgs,
            dynamicDangerousPermissions = dynamicDangerous,
            isEnabledInputMethod = pkg in enabledImePkgs,
            isPlatformSigned = isPlatformSigned,
            sharedUserId = sharedUserId,
            uid = uid,
            sourceDir = appInfo.sourceDir.orEmpty(),
            isMigrationInstallerTrusted = migrationTrusted,
            isOemFirmwareSigned = isOemFirmwareSigned
        )
        return RichSnapshot(
            snapshot = snapshot,
            appLabel = appLabel,
            uid = uid,
            profile = profile,
            targetSdk = appInfo.targetSdkVersion,
            minSdk = minSdk,
            requestedShort = requested,
            grantedShort = granted.map { it.substringAfterLast('.') },
            specialAccess = specialAccess
        )
    }

    companion object {
        private const val MAX_PACKAGES_TO_INSPECT = 400
        private const val MAX_EVIDENCE_APPS = 50

        fun readCertDigests(pm: PackageManager, pkg: String): Set<String> = runCatching {
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageManager.GET_SIGNING_CERTIFICATES
            } else {
                @Suppress("DEPRECATION")
                PackageManager.GET_SIGNATURES
            }
            val pi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(pkg, flags)
            }
            val sigs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pi.signingInfo?.apkContentsSigners
                    ?: pi.signingInfo?.signingCertificateHistory
            } else {
                @Suppress("DEPRECATION")
                pi.signatures
            }
            sigs?.mapNotNull { sig ->
                runCatching {
                    MessageDigest.getInstance("SHA-256")
                        .digest(sig.toByteArray())
                        .joinToString("") { "%02x".format(it) }
                }.getOrNull()
            }?.toSet().orEmpty()
        }.getOrDefault(emptySet())

        fun readCertDigestsCached(
            pm: PackageManager,
            pkg: String,
            cache: MutableMap<String, Set<String>>
        ): Set<String> {
            cache[pkg]?.let { return it }
            val digests = readCertDigests(pm, pkg)
            cache[pkg] = digests
            return digests
        }

        /**
         * Collects SHA-256 certificate digests exclusively from non-debuggable OEM/core packages
         * physically residing on read-only firmware partitions (TRUSTED_SYSTEM_PATHS).
         * Allows recognizing vendor-distributed companion apps (e.g. Samsung Wallet/Notes/Wearable)
         * cryptographically instead of blindly trusting bare package-name prefixes.
         */
        fun collectOemFirmwareCertDigests(
            pm: PackageManager,
            appInfos: List<ApplicationInfo>,
            cache: MutableMap<String, Set<String>>
        ): Set<String> {
            val digests = mutableSetOf<String>()
            for (ai in appInfos) {
                val pkg = ai.packageName ?: continue
                if ((ai.flags and ApplicationInfo.FLAG_SYSTEM) == 0) continue
                if ((ai.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) continue
                if (!PermissionRiskAnalyzer.isTrustedSystemPath(ai.sourceDir.orEmpty())) continue
                if (!PermissionRiskAnalyzer.hasCoreSystemPrefix(pkg) && !PermissionRiskAnalyzer.hasOemVendorPrefix(pkg)) continue
                digests.addAll(readCertDigestsCached(pm, pkg, cache))
            }
            return digests
        }

        fun verifyMigrationInstallerTrusted(
            pm: PackageManager,
            installerPkg: String?,
            platformCertDigests: Set<String>,
            cache: MutableMap<String, Boolean>
        ): Boolean {
            val pkg = installerPkg?.trim().orEmpty()
            if (pkg !in PermissionRiskAnalyzer.OEM_MIGRATION_INSTALLERS) return false
            cache[pkg]?.let { return it }

            val verified = runCatching {
                val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0L))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getApplicationInfo(pkg, 0)
                }
                val installerIsSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                    (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
                val installerOfInstaller = runCatching {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        pm.getInstallSourceInfo(pkg).installingPackageName
                    } else {
                        @Suppress("DEPRECATION")
                        pm.getInstallerPackageName(pkg)
                    }
                }.getOrNull()
                val installerCerts = readCertDigests(pm, pkg)
                PermissionRiskAnalyzer.isVerifiedMigrationInstallerPackage(
                    installerPkg = pkg,
                    installerIsSystem = installerIsSystem,
                    installerSourceDir = appInfo.sourceDir.orEmpty(),
                    installerInstallerPkg = installerOfInstaller,
                    installerCertDigests = installerCerts,
                    platformCertDigests = platformCertDigests
                )
            }.getOrDefault(false)

            cache[pkg] = verified
            return verified
        }
    }
}
