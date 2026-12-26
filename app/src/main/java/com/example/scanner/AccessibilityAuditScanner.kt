package com.example.scanner

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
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
import java.util.concurrent.ConcurrentHashMap

/**
 * Inspects enabled Accessibility Services via BOTH AccessibilityManager and
 * Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES (catches orphan/OEM-masked services).
 * Verifies installer trust before honoring assistive/password-manager allowlist and
 * attaches complete AffectedAppEvidence for every flagged service.
 */
class AccessibilityAuditScanner(private val context: Context) : ScanModule {

    override val id: String = ScanEngine.MODULE_ACCESSIBILITY
    override val category: CheckCategory = CheckCategory.ACCESSIBILITY
    override val supportedModes: Set<ScanMode> = setOf(
        ScanMode.EMERGENCY,
        ScanMode.STANDARD,
        ScanMode.DEEP
    )
    override val estimatedBudgetMs: Long = 1000L
    override val dispatcher: CoroutineDispatcher = Dispatchers.IO

    override suspend fun run(context: ScanContext): ModuleResult {
        val startNs = System.nanoTime()
        return ModuleResult(
            moduleId = id,
            items = scanAccessibilityServices(),
            durationMs = (System.nanoTime() - startNs) / 1_000_000L
        )
    }

    fun scanAccessibilityServices(): List<AuditCheckItem> {
        val am = runCatching {
            context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
        }.getOrNull() ?: return listOf(
            AuditCheckItem(
                key = "a11y_abuse",
                category = CheckCategory.ACCESSIBILITY,
                status = CheckStatus.UNREADABLE,
                weight = 0,
                rawValue = "UNREADABLE",
                extraDetail = "AccessibilityManager unavailable",
                settingsTarget = SettingsTarget.ACCESSIBILITY_SETTINGS,
                confidence = EvidenceConfidence.UNAVAILABLE,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "AccessibilityAuditScanner",
                    apiSource = "AccessibilityManager.getEnabledAccessibilityServiceList",
                    rawKeyValue = "AccessibilityManager=null",
                    readMethod = "context.getSystemService(ACCESSIBILITY_SERVICE)",
                    riskReasonRu = "Системная служба специальных возможностей недоступна для аудита.",
                    riskReasonEn = "AccessibilityManager system service is unavailable for inspection.",
                    remediationStepsRu = "Проверьте вручную: Настройки → Специальные возможности → Установленные приложения.",
                    remediationStepsEn = "Review manually: Settings → Accessibility → Installed apps.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.ACCESSIBILITY_SETTINGS),
                    expectedSettingKey = "AccessibilityManager!=null",
                    limitationsRu = "Проверка не выполнена из-за отсутствия системного сервиса.",
                    limitationsEn = "Check did not execute because the system service was unavailable."
                )
            )
        )

        val enabledList = runCatching {
            am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
        }.getOrElse { err ->
            return listOf(
                AuditCheckItem(
                    key = "a11y_abuse",
                    category = CheckCategory.ACCESSIBILITY,
                    status = CheckStatus.UNREADABLE,
                    weight = 0,
                    rawValue = "UNREADABLE",
                    extraDetail = err.javaClass.simpleName,
                    settingsTarget = SettingsTarget.ACCESSIBILITY_SETTINGS,
                    confidence = EvidenceConfidence.UNAVAILABLE,
                    moduleId = id,
                    evidence = FindingEvidence(
                        moduleClass = "AccessibilityAuditScanner",
                        apiSource = "AccessibilityManager.getEnabledAccessibilityServiceList",
                        rawKeyValue = "exception=${err.javaClass.simpleName}",
                        readMethod = "AccessibilityManager",
                        riskReasonRu = "Не удалось получить список активных служб специальных возможностей.",
                        riskReasonEn = "Failed to query active accessibility services.",
                        remediationStepsRu = "Откройте Настройки → Специальные возможности и проверьте включённые службы.",
                        remediationStepsEn = "Open Settings → Accessibility and review enabled services.",
                        intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.ACCESSIBILITY_SETTINGS),
                        expectedSettingKey = "ENABLED_ACCESSIBILITY_SERVICES",
                        limitationsRu = "Ошибка системного API: ${err.javaClass.simpleName}.",
                        limitationsEn = "System API error: ${err.javaClass.simpleName}."
                    )
                )
            )
        }

        val pm = context.packageManager
        val platformCertDigests = AppPermissionScanner.readCertDigests(pm, "android")
        val migrationTrustCache = ConcurrentHashMap<String, Boolean>(8)
        val activeAdmins = runCatching {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            dpm?.activeAdmins?.mapNotNull { it.packageName }?.toSet().orEmpty()
        }.getOrDefault(emptySet())

        val knownAssistive = mutableListOf<String>()
        val knownAssistiveEvidence = mutableListOf<AffectedAppEvidence>()
        val suspicious = mutableListOf<String>()
        val suspiciousEvidence = mutableListOf<AffectedAppEvidence>()
        val seenPackages = mutableSetOf<String>()
        var hasCriticalA11y = false

        for (svc in enabledList) {
            val svcInfo = svc.resolveInfo?.serviceInfo ?: continue
            val pkg = svcInfo.packageName ?: continue
            seenPackages.add(pkg)
            val appInfo = svcInfo.applicationInfo
            val appFlags = appInfo?.flags ?: 0
            val isSystem = (appFlags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (appFlags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            val installer = if (isSystem) null else readInstaller(pm, pkg)
            val migrationTrusted = AppPermissionScanner.verifyMigrationInstallerTrusted(
                pm = pm,
                installerPkg = installer,
                platformCertDigests = platformCertDigests,
                cache = migrationTrustCache
            )
            val isSideloaded = !isSystem && PermissionRiskAnalyzer.isSideloadedInstaller(installer, migrationTrusted)

            val canReadWindow = (svc.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT) != 0
            val canGesture = (svc.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES) != 0
            val permBundle = inspectPermissions(pm, pkg)
            val isAdmin = pkg in activeAdmins
            val label = runCatching { appInfo?.loadLabel(pm)?.toString().orEmpty() }.getOrDefault("").ifBlank { pkg }
            val uid = appInfo?.uid ?: -1
            val userId = if (uid >= 0) uid / 100000 else 0
            val profileLabel = if (userId == 0) "Personal (u0)" else "Work/Other (u$userId)"
            val targetSdk = appInfo?.targetSdkVersion ?: 0
            val minSdk = appInfo?.minSdkVersion ?: 0

            val specialCaps = buildList {
                add("ACCESSIBILITY")
                if (canReadWindow) add("readScreen")
                if (canGesture) add("gestures")
                if (isAdmin) add("DEVICE_ADMIN")
                if ("OVERLAY" in permBundle.shortFlags) add("SYSTEM_ALERT_WINDOW")
            }

            when (PermissionRiskAnalyzer.classifyAccessibilityService(pkg, isSystem, isSideloaded)) {
                PermissionRiskAnalyzer.AccessibilityTrust.SYSTEM_OR_OEM -> Unit
                PermissionRiskAnalyzer.AccessibilityTrust.KNOWN_ASSISTIVE_OR_PWD_MANAGER -> {
                    knownAssistive.add(pkg.substringAfterLast('.'))
                    knownAssistiveEvidence.add(
                        AffectedAppEvidence(
                            packageName = pkg,
                            appLabel = label,
                            uid = uid,
                            profile = profileLabel,
                            installerSource = installer ?: if (isSystem) "SYSTEM" else "UNKNOWN",
                            targetSdk = targetSdk,
                            minSdk = minSdk,
                            requestedPermissions = permBundle.requested.take(20),
                            grantedPermissions = permBundle.granted.take(20),
                            specialAccess = specialCaps,
                            flags = listOf("ALLOWLISTED_VERIFIED_STORE"),
                            riskRuleId = "A11Y_ALLOWLIST_REVIEW",
                            evidence = "svc=${svcInfo.name}; installer=${installer ?: "SYSTEM"}"
                        )
                    )
                }
                PermissionRiskAnalyzer.AccessibilityTrust.UNVERIFIED_THIRD_PARTY -> {
                    val extras = permBundle.shortFlags
                    val highRiskCap = canReadWindow || canGesture
                    if (highRiskCap && ("NET" in extras || "OVERLAY" in extras || "SMS" in extras || isAdmin || isSideloaded)) {
                        hasCriticalA11y = true
                    }
                    val flags = buildList {
                        if (canReadWindow) add("readScreen")
                        if (canGesture) add("gestures")
                        if (isSideloaded) add("SIDELOAD")
                        if (isAdmin) add("ADMIN")
                        addAll(extras)
                    }
                    val suffix = if (flags.isNotEmpty()) " [${flags.joinToString(",")}]" else ""
                    suspicious.add("${pkg.substringAfterLast('.')}$suffix")
                    suspiciousEvidence.add(
                        AffectedAppEvidence(
                            packageName = pkg,
                            appLabel = label,
                            uid = uid,
                            profile = profileLabel,
                            installerSource = installer ?: "UNKNOWN/SIDELOAD",
                            targetSdk = targetSdk,
                            minSdk = minSdk,
                            requestedPermissions = permBundle.requested.take(25),
                            grantedPermissions = permBundle.granted.take(25),
                            specialAccess = specialCaps,
                            flags = flags,
                            riskRuleId = if (highRiskCap && ("NET" in extras || "OVERLAY" in extras || "SMS" in extras || isAdmin || isSideloaded)) {
                                "A11Y_HIGH_RISK_CAP_COMBO"
                            } else "A11Y_UNVERIFIED_3P",
                            evidence = "svc=${svcInfo.name}; caps=0x${svc.capabilities.toString(16)}; installer=${installer ?: "none"}"
                        )
                    )
                }
            }
        }

        val rawSecureSetting = runCatching {
            Settings.Secure.getString(
                context.contentResolver,
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
            ).orEmpty()
        }.getOrDefault("")

        val secureExtraPkgs = rawSecureSetting.split(':')
            .mapNotNull { entry -> entry.substringBefore('/').trim().takeIf { it.contains('.') } }
            .filter { it !in seenPackages }
            .distinct()

        for (orphanPkg in secureExtraPkgs) {
            suspiciousEvidence.add(
                AffectedAppEvidence(
                    packageName = orphanPkg,
                    appLabel = orphanPkg,
                    uid = -1,
                    profile = "Settings.Secure",
                    installerSource = readInstaller(pm, orphanPkg) ?: "UNKNOWN/HIDDEN",
                    targetSdk = 0,
                    minSdk = 0,
                    specialAccess = listOf("ACCESSIBILITY_LISTED_IN_SECURE_SETTINGS"),
                    flags = listOf("INACTIVE_OR_OEM_MASKED"),
                    riskRuleId = "A11Y_SECURE_SETTINGS_ORPHAN",
                    evidence = "Present in Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES but absent from active AccessibilityManager list"
                )
            )
        }

        val status = when {
            hasCriticalA11y -> CheckStatus.CRITICAL
            suspicious.isNotEmpty() -> CheckStatus.WARNING
            secureExtraPkgs.isNotEmpty() -> CheckStatus.WARNING
            else -> CheckStatus.PASS
        }

        val rawValue = when {
            suspicious.isNotEmpty() -> "${suspicious.size} UNVERIFIED"
            secureExtraPkgs.isNotEmpty() -> "${secureExtraPkgs.size} UNRESOLVED"
            knownAssistive.isNotEmpty() -> "${knownAssistive.size} ALLOWED"
            else -> "CLEAN"
        }

        val detail = when {
            suspicious.isNotEmpty() -> suspicious.sorted().take(3).joinToString(" • ")
            secureExtraPkgs.isNotEmpty() ->
                "In Settings.Secure but inactive/hidden: ${secureExtraPkgs.take(3).joinToString(", ") { it.substringAfterLast('.') }}"
            knownAssistive.isNotEmpty() -> "Verify trusted: ${knownAssistive.sorted().joinToString(", ")}"
            else -> "${enabledList.size} system/OEM service(s) active"
        }

        val items = mutableListOf(
            AuditCheckItem(
                key = "a11y_abuse",
                category = CheckCategory.ACCESSIBILITY,
                status = status,
                weight = 14,
                rawValue = rawValue,
                extraDetail = detail,
                settingsTarget = SettingsTarget.ACCESSIBILITY_SETTINGS,
                confidence = if (suspicious.isNotEmpty() || secureExtraPkgs.isNotEmpty()) {
                    EvidenceConfidence.HEURISTIC
                } else EvidenceConfidence.CONFIRMED,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "AccessibilityAuditScanner",
                    apiSource = "AccessibilityManager.getEnabledAccessibilityServiceList + Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES",
                    rawKeyValue = "activeCount=${enabledList.size}; unverified=${suspicious.size}; orphanInSecure=${secureExtraPkgs.size}; enabled_accessibility_services=${rawSecureSetting.ifBlank { "empty" }.take(300)}",
                    readMethod = "AccessibilityManager + Settings.Secure.getString",
                    riskReasonRu = "Службы специальных возможностей могут читать текст на экране (включая пароли и 2FA), имитировать нажатия и перехватывать оверлеи — это главный вектор банковских троянов и stalkerware.",
                    riskReasonEn = "Accessibility services can read on-screen text (including passwords and 2FA codes) and inject gestures — the primary abuse vector for banking trojans and stalkerware.",
                    remediationStepsRu = "Настройки → Специальные возможности → Установленные приложения: отключите все незнакомые службы, особенно с правами readScreen/gestures или установленные вне магазина.",
                    remediationStepsEn = "Settings → Accessibility → Installed apps: disable any unfamiliar service, especially those with readScreen/gestures or sideloaded installers.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.ACCESSIBILITY_SETTINGS),
                    expectedSettingKey = "enabled_accessibility_services contains only trusted/OEM services",
                    adbCommand = "adb shell settings get secure enabled_accessibility_services",
                    limitationsRu = "Некоторые легитимные утилиты (менеджеры паролей, автокликеры) также используют Accessibility. На части OEM-прошивок скрытые записи из Settings.Secure могут быть остатками после удаления приложения.",
                    limitationsEn = "Legitimate password managers and automation tools also use Accessibility. Orphan entries in Settings.Secure can occasionally remain after uninstalling an app.",
                    affectedApps = suspiciousEvidence.sortedBy { it.packageName }
                )
            )
        )

        if (knownAssistive.isNotEmpty()) {
            items.add(
                AuditCheckItem(
                    key = "a11y_trusted_review",
                    category = CheckCategory.ACCESSIBILITY,
                    status = CheckStatus.INFO,
                    weight = 0,
                    rawValue = "${knownAssistive.size} ASSISTIVE",
                    extraDetail = "Allowed (verified store/system), please review: ${knownAssistive.sorted().joinToString(", ")}",
                    settingsTarget = SettingsTarget.ACCESSIBILITY_SETTINGS,
                    confidence = EvidenceConfidence.CONFIRMED,
                    moduleId = id,
                    evidence = FindingEvidence(
                        moduleClass = "AccessibilityAuditScanner",
                        apiSource = "KNOWN_LEGITIMATE_ACCESSIBILITY_PACKAGES + installer trust check",
                        rawKeyValue = "allowlistedCount=${knownAssistive.size}; packages=${knownAssistiveEvidence.joinToString(",") { it.packageName }}",
                        readMethod = "AccessibilityManager + getInstallSourceInfo",
                        riskReasonRu = "Эти службы относятся к известным инструментам доступности или менеджерам паролей и установлены из доверенного магазина, но всё равно стоит периодически проверять их необходимость.",
                        riskReasonEn = "These services match known assistive tools or password managers installed from trusted stores, but periodic review is recommended.",
                        remediationStepsRu = "Если вы больше не пользуетесь указанным приложением — отключите его службу в разделе «Специальные возможности».",
                        remediationStepsEn = "If you no longer use the listed tool, disable its Accessibility service in Settings.",
                        intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.ACCESSIBILITY_SETTINGS),
                        expectedSettingKey = "Only actively needed assistive tools enabled",
                        limitationsRu = "Совпадение по имени пакета проверяется вместе с источником установки (sideloaded копии не попадают в allowlist).",
                        limitationsEn = "Package allowlist is only honored when the installer is a trusted store or system image.",
                        affectedApps = knownAssistiveEvidence.sortedBy { it.packageName }
                    )
                )
            )
        }

        return items
    }

    private fun readInstaller(pm: PackageManager, pkg: String): String? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            pm.getInstallSourceInfo(pkg).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            pm.getInstallerPackageName(pkg)
        }
    }.getOrNull()

    private data class PermBundle(
        val requested: List<String>,
        val granted: List<String>,
        val shortFlags: List<String>
    )

    private fun inspectPermissions(pm: PackageManager, pkg: String): PermBundle {
        val info = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS)
            }
        }.getOrNull() ?: return PermBundle(emptyList(), emptyList(), emptyList())

        val requested = mutableListOf<String>()
        val granted = mutableListOf<String>()
        val req = info.requestedPermissions
        val flags = info.requestedPermissionsFlags
        if (req != null && flags != null) {
            val len = minOf(req.size, flags.size)
            for (i in 0 until len) {
                val perm = req[i] ?: continue
                requested.add(perm.substringAfterLast('.'))
                if ((flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) {
                    granted.add(perm)
                }
            }
        }
        val shortFlags = buildList {
            if ("android.permission.INTERNET" in granted) add("NET")
            if ("android.permission.SYSTEM_ALERT_WINDOW" in granted) add("OVERLAY")
            if ("android.permission.READ_SMS" in granted || "android.permission.RECEIVE_SMS" in granted) add("SMS")
            if ("android.permission.REQUEST_INSTALL_PACKAGES" in granted) add("INSTALL")
            if ("android.permission.READ_CALL_LOG" in granted) add("CALL_LOG")
        }
        return PermBundle(
            requested = requested,
            granted = granted.map { it.substringAfterLast('.') },
            shortFlags = shortFlags
        )
    }
}
