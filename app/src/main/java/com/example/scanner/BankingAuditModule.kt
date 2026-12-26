package com.example.scanner

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import android.provider.Settings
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
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

/**
 * Local-only defensive banking & exchange environment auditor.
 * NEVER sends app lists, certs, or results externally.
 *
 * Uses the unified [PermissionRiskAnalyzer.classifyApp] model so:
 * - Preinstalled system/OEM wallets (Google Pay / Samsung Wallet) are shown informatively
 *   (0 pts) with their raw manifest flags, NOT as critical banking risks.
 * - Non-bank utility apps (e.g. PassesWallet loyalty cards) are excluded from banking risk
 *   classification instead of matching bare "wallet" substrings.
 * - Genuine third-party banks and exchanges with DEBUGGABLE / USES_CLEARTEXT / ALLOW_BACKUP
 *   or sideloaded provenance remain flagged with "report to bank" guidance (no fake Fix button).
 */
class BankingAuditModule(private val context: Context) : ScanModule {

    override val id: String = ScanEngine.MODULE_BANKING
    override val category: CheckCategory = CheckCategory.BANKING
    override val supportedModes: Set<ScanMode> = setOf(ScanMode.STANDARD, ScanMode.DEEP)
    override val estimatedBudgetMs: Long = 1600L
    override val dispatcher: CoroutineDispatcher = Dispatchers.IO

    enum class BankingBucket {
        THIRD_PARTY_BANK,
        SYSTEM_WALLET_INFO,
        VERIFIED_NON_BANK_UTILITY
    }

    data class BankingClassificationDecision(
        val matchTag: String,
        val bucket: BankingBucket,
        val categoryLabel: String,
        val rationale: String
    )

    private data class BankScanResult(
        val thirdPartyBanks: List<AffectedAppEvidence>,
        val systemWalletsInfo: List<AffectedAppEvidence>,
        val excludedUtilitiesInfo: List<AffectedAppEvidence>
    )

    override suspend fun run(context: ScanContext): ModuleResult {
        val startNs = System.nanoTime()
        val pm = this.context.packageManager
        val scanResult = detectBankingApps(pm)
        val items = listOf(
            buildInventoryCheck(scanResult),
            buildIntegrityCheck(scanResult.thirdPartyBanks),
            buildRootTamperEnvironmentCheck(pm),
            buildOverlayA11yCrossCheck(scanResult.thirdPartyBanks),
            buildHardeningFlagsCheck(scanResult)
        )
        return ModuleResult(
            moduleId = id,
            items = items,
            durationMs = (System.nanoTime() - startNs) / 1_000_000L
        )
    }

    private fun detectBankingApps(pm: PackageManager): BankScanResult {
        val installed = runCatching { pm.getInstalledApplications(0) }.getOrDefault(emptyList())
        val thirdParty = mutableListOf<AffectedAppEvidence>()
        val systemWallets = mutableListOf<AffectedAppEvidence>()
        val excludedUtilities = mutableListOf<AffectedAppEvidence>()
        val certDigestCache = ConcurrentHashMap<String, Set<String>>(128)
        val platformCertDigests = AppPermissionScanner.readCertDigestsCached(pm, "android", certDigestCache)
        val oemCertDigests = AppPermissionScanner.collectOemFirmwareCertDigests(pm, installed, certDigestCache)
        val migrationTrustCache = ConcurrentHashMap<String, Boolean>(8)

        for (app in installed) {
            if (app.packageName == context.packageName) continue
            val label = runCatching { pm.getApplicationLabel(app).toString() }.getOrDefault(app.packageName)
            matchBankOrExchange(app.packageName, label) ?: continue

            val isSystemFlag = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (app.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            val installerRaw = runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    pm.getInstallSourceInfo(app.packageName).installingPackageName
                } else {
                    @Suppress("DEPRECATION")
                    pm.getInstallerPackageName(app.packageName)
                }
            }.getOrNull()
            val migrationTrusted = AppPermissionScanner.verifyMigrationInstallerTrusted(
                pm = pm,
                installerPkg = installerRaw,
                platformCertDigests = platformCertDigests,
                cache = migrationTrustCache
            )
            val pkgCerts = AppPermissionScanner.readCertDigestsCached(pm, app.packageName, certDigestCache)
            val isPlatformSigned = isSystemFlag && platformCertDigests.isNotEmpty() && pkgCerts.any { it in platformCertDigests }
            val isOemFirmwareSigned = oemCertDigests.isNotEmpty() && pkgCerts.any { it in oemCertDigests }

            val snap = PermissionRiskAnalyzer.AppSnapshot(
                packageName = app.packageName,
                isSystem = isSystemFlag,
                isSelf = false,
                hasLauncherIcon = true,
                installerPackage = installerRaw,
                grantedPermissions = emptySet(),
                hasAccessibilityService = false,
                isActiveDeviceAdmin = false,
                isPlatformSigned = isPlatformSigned,
                uid = app.uid,
                sourceDir = app.sourceDir.orEmpty(),
                isMigrationInstallerTrusted = migrationTrusted,
                isOemFirmwareSigned = isOemFirmwareSigned
            )
            val cls = PermissionRiskAnalyzer.classifyApp(snap)
            val installerDisplay = installerRaw ?: if (isSystemFlag) "SYSTEM" else "sideload/unknown"
            val (sha256, schemes) = readSigningInfo(pm, app.packageName)

            val flags = mutableListOf<String>()
            flags.add(cls.name)
            if ((app.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) flags.add("DEBUGGABLE")
            if ((app.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0) flags.add("ALLOW_BACKUP")
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
                (app.flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0
            ) {
                flags.add("USES_CLEARTEXT")
            }
            val appCategory = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                app.category
            } else {
                CATEGORY_UNDEFINED_COMPAT
            }
            val decision = classifyBankCandidate(
                packageName = app.packageName,
                label = label,
                appClassification = cls,
                flags = flags.toSet(),
                categoryCode = appCategory
            ) ?: continue

            val ev = AffectedAppEvidence(
                packageName = app.packageName,
                appLabel = label,
                uid = app.uid,
                profile = if (app.uid >= 0 && app.uid / 100_000 > 0) "Work/Other (u${app.uid / 100_000})" else "owner",
                installerSource = installerDisplay,
                targetSdk = app.targetSdkVersion,
                minSdk = app.minSdkVersion,
                flags = flags + "CAT:${decision.categoryLabel}",
                riskRuleId = decision.matchTag,
                evidence = "class=${cls.name}; category=${decision.categoryLabel}($appCategory); decision=${decision.bucket.name}(${decision.rationale}); installer=$installerDisplay; path=${app.sourceDir.orEmpty().ifBlank { "unknown" }}; flags=${flags.joinToString(",")}",
                signingSha256 = sha256,
                signingSchemes = schemes
            )

            when (decision.bucket) {
                BankingBucket.VERIFIED_NON_BANK_UTILITY -> excludedUtilities.add(ev)
                BankingBucket.SYSTEM_WALLET_INFO -> systemWallets.add(ev)
                BankingBucket.THIRD_PARTY_BANK -> thirdParty.add(ev)
            }
        }

        return BankScanResult(
            thirdPartyBanks = thirdParty.sortedBy { it.packageName }.take(40),
            systemWalletsInfo = systemWallets.sortedBy { it.packageName }.take(20),
            excludedUtilitiesInfo = excludedUtilities.sortedBy { it.packageName }.take(20)
        )
    }

    private fun readSigningInfo(pm: PackageManager, pkg: String): Pair<String, String> = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
            val si = pi.signingInfo ?: return@runCatching "UNAVAILABLE" to "UNKNOWN"
            val sigBytes = (if (si.hasMultipleSigners()) si.apkContentsSigners else si.signingCertificateHistory)
                ?.firstOrNull()?.toByteArray() ?: return@runCatching "UNAVAILABLE" to "UNKNOWN"
            val digest = MessageDigest.getInstance("SHA-256").digest(sigBytes)
                .joinToString("") { "%02x".format(it) }.take(24) + "…"
            digest to if (si.hasPastSigningCertificates()) "v3 (rotated)" else "v2/v3+"
        } else {
            @Suppress("DEPRECATION")
            val pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES)
            @Suppress("DEPRECATION")
            val sigBytes = pi.signatures?.firstOrNull()?.toByteArray() ?: return@runCatching "UNAVAILABLE" to "UNKNOWN"
            val digest = MessageDigest.getInstance("SHA-256").digest(sigBytes)
                .joinToString("") { "%02x".format(it) }.take(24) + "…"
            digest to "v1 (legacy)"
        }
    }.getOrDefault("UNAVAILABLE" to "UNKNOWN")

    private fun buildInventoryCheck(res: BankScanResult): AuditCheckItem {
        val allShown = (res.thirdPartyBanks + res.systemWalletsInfo + res.excludedUtilitiesInfo).take(40)
        return AuditCheckItem(
            key = "bank_inventory",
            category = CheckCategory.BANKING,
            status = CheckStatus.INFO,
            weight = 0,
            rawValue = "${res.thirdPartyBanks.size} BANK / ${res.systemWalletsInfo.size} SYS-WALLET",
            extraDetail = "Local assessment only (${res.excludedUtilitiesInfo.size} verified non-bank utilities excluded); does not replace bank-side protection",
            settingsTarget = SettingsTarget.NONE,
            confidence = EvidenceConfidence.HEURISTIC,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "BankingAppInventoryScanner",
                apiSource = "PackageManager.getInstalledApplications(0) + ApplicationInfo.category + curated catalog + strict tokens",
                rawKeyValue = "thirdPartyBanks=${res.thirdPartyBanks.size}; systemWalletsInfo=${res.systemWalletsInfo.size}; excludedUtilities=${res.excludedUtilitiesInfo.size}",
                readMethod = "Unified AppClassification + ApplicationInfo.category + build flags + word-boundary matcher (never uploaded)",
                riskReasonRu = "Это локальная оценка среды и конфигурации; она не гарантирует защиту от всех атак и не заменяет защиту на стороне банка/биржи. Системные кошельки (Google Pay, Samsung Wallet) и проверенные небанковские утилиты (официальный магазин, без DEBUGGABLE/USES_CLEARTEXT) показаны информационно (0 pts).",
                riskReasonEn = "Local environment assessment only; cannot replace server-side bank/exchange controls. Preinstalled system wallets (Google Pay, Samsung Wallet) and verified non-bank utilities (official store, no DEBUGGABLE/USES_CLEARTEXT) are listed as 0-pt informational inventory.",
                remediationStepsRu = "Проверьте, что все банковские и биржевые приложения установлены из официальных магазинов (Google Play / Galaxy Store) и регулярно обновляются.",
                remediationStepsEn = "Verify all banking and exchange apps originate from official stores (Google Play / Galaxy Store) and stay updated.",
                affectedApps = allShown,
                limitationsRu = "Утилиты карт (например, PassesWallet) исключаются только при установке из официального магазина/системы без флагов DEBUGGABLE/USES_CLEARTEXT и при отсутствии банковских токенов; при sideload или подозрительных флагах они возвращаются в риск-эвристику.",
                limitationsEn = "Card utilities (e.g. PassesWallet) are excluded only when store/system-installed without DEBUGGABLE/USES_CLEARTEXT or bank tokens; sideloaded or flagged builds escalate to risk heuristics.",
                evidenceType = "PackageManager + ApplicationInfo.category + AppClassification",
                proofTag = "[КОД]"
            )
        )
    }

    private fun buildIntegrityCheck(banks: List<AffectedAppEvidence>): AuditCheckItem {
        val risky = banks.filter {
            (it.installerSource == "sideload/unknown" || "USER_SIDELOADED" in it.flags || "MASQUERADE_SUSPECT" in it.flags) ||
                "DEBUGGABLE" in it.flags ||
                it.targetSdk < 28
        }
        val status = when {
            risky.any { "DEBUGGABLE" in it.flags || "MASQUERADE_SUSPECT" in it.flags } -> CheckStatus.CRITICAL
            risky.isNotEmpty() -> CheckStatus.WARNING
            else -> CheckStatus.INFO
        }
        return AuditCheckItem(
            key = "bank_apk_integrity",
            category = CheckCategory.BANKING,
            status = status,
            weight = if (risky.isEmpty()) 0 else 10,
            rawValue = when {
                banks.isEmpty() -> "NO 3P BANK APPS"
                risky.isEmpty() -> "OFFICIAL INSTALLERS (${banks.size} APPS)"
                else -> "${risky.size} FLAGGED / ${banks.size} APPS"
            },
            extraDetail = "SHA-256 read locally; no external cert DB comparison",
            settingsTarget = SettingsTarget.APPS_SETTINGS,
            confidence = EvidenceConfidence.HEURISTIC,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "BankingIntegrityScanner",
                apiSource = "PackageManager.getInstallSourceInfo + GET_SIGNING_CERTIFICATES (SHA-256)",
                rawKeyValue = "totalBanks=${banks.size}; sideloadedOrFlagged=${risky.size}; details=${risky.take(4).joinToString { "${it.packageName}(${it.installerSource},sha=${it.signingSha256})" }.ifBlank { "none" }}",
                readMethod = "Local PackageManager signature digest & installer read (no upload)",
                riskReasonRu = "Установка банковского/биржевого APK из неизвестного источника (sideload) или с флагом DEBUGGABLE резко повышает риск переупаковки и кражи учётных данных.",
                riskReasonEn = "Sideloaded or DEBUGGABLE banking/exchange APKs carry high repackaging and credential-theft risk.",
                remediationStepsRu = "Не переустанавливайте банки из случайных ссылок. Обновите/установите приложение напрямую из официального магазина. Сообщите в банк при подозрении на подделку.",
                remediationStepsEn = "Only install banking apps from official stores or verified bank channels. Contact your bank if you suspect a tampered APK.",
                expectedSettingKey = "installer in official store; DEBUGGABLE=false",
                affectedApps = risky,
                limitationsRu = "Без эталонной базы SHA-256 сертификатов каждого банка сканер выводит отпечаток для ручной сверки и проверяет только источник установки и флаги.",
                limitationsEn = "Without a pinned SHA-256 cert DB per bank, the scanner outputs digests for manual verification and flags sideload/debuggable indicators only.",
                evidenceType = "Signing cert SHA-256 + installer",
                proofTag = "[КОД]"
            )
        )
    }

    private fun buildRootTamperEnvironmentCheck(pm: PackageManager): AuditCheckItem {
        val suPaths = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/system/app/Superuser.apk", "/data/local/su", "/data/local/bin/su"
        ).filter { runCatching { File(it).exists() }.getOrDefault(false) }

        val rootPkgs = listOf(
            "com.topjohnwu.magisk", "eu.chainfire.supersu", "com.koushikdutta.superuser",
            "de.robv.android.xposed.installer", "org.lsposed.manager"
        ).filter { pkg -> runCatching { pm.getPackageInfo(pkg, 0); true }.getOrDefault(false) }

        val testKeys = Build.TAGS?.contains("test-keys", ignoreCase = true) == true
        val debugger = Debug.isDebuggerConnected() || Debug.waitingForDebugger()
        val selfMapsHits = runCatching {
            File("/proc/self/maps").useLines { lines ->
                lines.filter { l ->
                    l.contains("frida", true) || l.contains("xposed", true) || l.contains("substrate", true)
                }.take(5).toList()
            }
        }.getOrDefault(emptyList())

        val status = when {
            suPaths.isNotEmpty() || rootPkgs.isNotEmpty() || selfMapsHits.isNotEmpty() -> CheckStatus.CRITICAL
            testKeys || debugger -> CheckStatus.WARNING
            else -> CheckStatus.PASS
        }
        return AuditCheckItem(
            key = "bank_root_tamper_env",
            category = CheckCategory.BANKING,
            status = status,
            weight = 12,
            rawValue = if (status == CheckStatus.PASS) "NO LOCAL INDICATORS (PI: UNAVAILABLE)" else "INDICATORS DETECTED",
            extraDetail = "su=${suPaths.size} • rootPkgs=${rootPkgs.size} • testKeys=$testKeys • dbg=$debugger • PlayIntegrity=UNAVAILABLE",
            settingsTarget = SettingsTarget.DEVICE_INFO,
            confidence = EvidenceConfidence.HEURISTIC,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "BankingRootTamperScanner",
                apiSource = "Build.TAGS + File.exists(su) + PackageManager + Debug.isDebuggerConnected + /proc/self/maps (own PID only)",
                rawKeyValue = "suPaths=${suPaths.joinToString(",").ifBlank { "none" }}; rootPkgs=${rootPkgs.joinToString(",").ifBlank { "none" }}; testKeys=$testKeys; debugger=$debugger; selfMaps=${selfMapsHits.size}; PlayIntegrity=UNAVAILABLE",
                readMethod = "Non-root filesystem/package/self-process indicator checks (Play Integrity NOT invoked — requires server nonce)",
                riskReasonRu = "Root, Xposed/LSPosed или Frida позволяют обходить изоляцию Android, подменять вызовы Cipher.doFinal, считывать экран и красть сессии банковских приложений.",
                riskReasonEn = "Root, Xposed/LSPosed, or Frida break Android app sandboxing and allow runtime hooking of banking crypto and UI flows.",
                remediationStepsRu = "Удалите root/хукинг-инструменты и используйте официальную подписанную прошивку для работы с банками и биржами.",
                remediationStepsEn = "Remove root/hooking frameworks and use an unmodified signed OS image for banking and exchange apps.",
                expectedSettingKey = "su=0; rootPkgs=0; testKeys=false; debugger=false",
                limitationsRu = "Вердикт Play Integrity честно отмечен как UNAVAILABLE (требуется Google Play Services и проверка на удалённом сервере). Скрытый root (Magisk Hide/KernelSU) может обходить проверки файлов.",
                limitationsEn = "Play Integrity verdict is honestly UNAVAILABLE (requires Play Services + backend nonce verification). Hidden root frameworks may evade file checks.",
                evidenceType = "Local root/hook heuristic",
                proofTag = "[КОД]"
            )
        )
    }

    private fun buildOverlayA11yCrossCheck(banks: List<AffectedAppEvidence>): AuditCheckItem {
        val enabledA11y = runCatching {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES).orEmpty()
        }.getOrDefault("")
        val a11yCount = enabledA11y.split(':').count { it.isNotBlank() }
        val status = when {
            banks.isNotEmpty() && a11yCount > 0 -> CheckStatus.WARNING
            a11yCount > 0 -> CheckStatus.INFO
            else -> CheckStatus.PASS
        }
        return AuditCheckItem(
            key = "bank_overlay_a11y",
            category = CheckCategory.BANKING,
            status = status,
            weight = if (status == CheckStatus.WARNING) 8 else 4,
            rawValue = "a11yServices=$a11yCount • banks=${banks.size}",
            extraDetail = "Ti Guard filterTouchesWhenObscured=true",
            settingsTarget = SettingsTarget.ACCESSIBILITY_SETTINGS,
            confidence = EvidenceConfidence.CONFIRMED,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "BankingOverlayAccessibilityScanner",
                apiSource = "Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES",
                rawKeyValue = "enabledA11yCount=$a11yCount; raw=${enabledA11y.ifBlank { "empty" }}; matchedBanks=${banks.size}; selfFilterTouchesWhenObscured=true",
                readMethod = "Settings.Secure.getString (no permission required)",
                riskReasonRu = "Сторонние службы Accessibility и overlay-окна (SYSTEM_ALERT_WINDOW) могут перекрывать экран входа банка (tapjacking), считывать коды 2FA и выполнять клики от имени пользователя.",
                riskReasonEn = "Third-party Accessibility services and overlays (SYSTEM_ALERT_WINDOW) can spoof bank login screens (tapjacking), read 2FA codes, and perform unauthorized taps.",
                remediationStepsRu = "Настройки → Специальные возможности → Установленные службы: оставьте только действительно нужные сервисы. Проверьте разрешения «Поверх других окон».",
                remediationStepsEn = "Settings → Accessibility → Installed services: disable any unfamiliar service. Review Display over other apps permissions.",
                intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.ACCESSIBILITY_SETTINGS),
                expectedSettingKey = "unverified a11y services = disabled",
                limitationsRu = "Сканер не может проверить, установили ли сами банковские приложения FLAG_SECURE или filterTouchesWhenObscured на своих внутренних экранах.",
                limitationsEn = "Cannot inspect whether third-party banking apps set FLAG_SECURE or filterTouchesWhenObscured inside their own activities.",
                evidenceType = "Settings.Secure API",
                proofTag = "[КОД]"
            )
        )
    }

    private fun buildHardeningFlagsCheck(res: BankScanResult): AuditCheckItem {
        val withFlags = res.thirdPartyBanks.filter {
            "ALLOW_BACKUP" in it.flags || "USES_CLEARTEXT" in it.flags || "DEBUGGABLE" in it.flags
        }
        val sysWithFlags = res.systemWalletsInfo.filter {
            "ALLOW_BACKUP" in it.flags || "USES_CLEARTEXT" in it.flags || "DEBUGGABLE" in it.flags
        }
        val status = when {
            withFlags.any { "USES_CLEARTEXT" in it.flags || "DEBUGGABLE" in it.flags } -> CheckStatus.CRITICAL
            withFlags.isNotEmpty() -> CheckStatus.WARNING
            else -> CheckStatus.INFO
        }
        val rawSummary = when {
            withFlags.isNotEmpty() -> "${withFlags.size} 3P BANK FLAGGED"
            res.thirdPartyBanks.isEmpty() -> "0 3P BANK FLAGGED (${sysWithFlags.size} sys info)"
            else -> "0 FLAGS / ${res.thirdPartyBanks.size} 3P BANKS"
        }
        return AuditCheckItem(
            key = "bank_hardening_flags",
            category = CheckCategory.BANKING,
            status = status,
            weight = if (withFlags.isEmpty()) 0 else 6,
            rawValue = rawSummary,
            extraDetail = "App-internal flags — report to bank, no fake local fix (system wallets shown in bank_inventory as 0 pts)",
            settingsTarget = SettingsTarget.NONE,
            confidence = EvidenceConfidence.CONFIRMED,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "BankingHardeningScanner",
                apiSource = "ApplicationInfo.flags (FLAG_ALLOW_BACKUP, FLAG_USES_CLEARTEXT_TRAFFIC, FLAG_DEBUGGABLE)",
                rawKeyValue = "thirdPartyFlagged=${withFlags.size}; systemWalletsInfoWithFlags=${sysWithFlags.size}; excludedUtilities=${res.excludedUtilitiesInfo.size}; apps=${withFlags.take(5).joinToString { "${it.packageName}[${it.flags.joinToString(",")}]" }.ifBlank { "none" }}",
                readMethod = "PackageManager ApplicationInfo.flags read (effective network_security_config.xml may override cleartext per domain)",
                riskReasonRu = "Флаги USES_CLEARTEXT, ALLOW_BACKUP и DEBUGGABLE ослабляют защиту локального кэша и транспорта внутри стороннего банковского/биржевого приложения. Системные кошельки (Google Pay, Samsung Wallet) вынесены в bank_inventory как 0 pts, а небанковские утилиты (например, PassesWallet) не классифицируются как банки.",
                riskReasonEn = "USES_CLEARTEXT, ALLOW_BACKUP, and DEBUGGABLE weaken local data and transport protections inside third-party banking/exchange apps. Preinstalled system wallets (Google Pay, Samsung Wallet) are listed in bank_inventory (0 pts), and non-bank utilities (e.g. PassesWallet) are excluded from bank risk.",
                remediationStepsRu = "Это параметры сборки самого приложения — пользователь НЕ может исправить их локально. Проверьте наличие обновлений в официальном магазине и сообщите в поддержку банка/биржи.",
                remediationStepsEn = "These are app build-time flags that users cannot fix locally. Check official store updates and report to the bank/exchange.",
                affectedApps = withFlags,
                limitationsRu = "Флаг ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC не всегда отражает реальные domain-config ограничения в network_security_config.xml (для проверки конкретного APK используйте вкладку Deep App Analysis). Отсутствие флагов не доказывает безопасность банка.",
                limitationsEn = "ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC does not capture per-domain overrides in network_security_config.xml (use Deep App Analysis to inspect a readable APK). Absence of flags never proves a bank app is safe.",
                evidenceType = "ApplicationInfo flags",
                proofTag = "[КОД]"
            )
        )
    }

    companion object {
        // System/OEM wallets shown informatively (0 pts), never penalized as third-party bank risks
        val KNOWN_SYSTEM_WALLET_PACKAGES = setOf(
            "com.google.android.apps.walletnfcrel",
            "com.google.android.apps.nbu.paisa.user",
            "com.samsung.android.spay",
            "com.samsung.android.spayfw",
            "com.samsung.android.samsungpay.gear",
            "com.samsung.android.authfw"
        )

        // Known non-bank card/ticket/loyalty/password utilities that contain generic words like "wallet"
        val KNOWN_NON_BANK_UTILITIES = setOf(
            "com.passeswallet.app",
            "de.stocard.stocard",
            "com.catarse.passes",
            "io.walletpasses.android",
            "com.google.android.apps.subscriptions.red"
        )

        // Curated high-confidence real banking & crypto exchange package prefixes/IDs
        val KNOWN_BANK_EXCHANGE_PACKAGES = setOf(
            "ru.sberbankmobile",
            "com.idamob.tinkoff.android",
            "ru.vtb24.mobilebanking.android",
            "ru.alfabank.mobile.android",
            "ru.raiffeisennews",
            "ru.mw",
            "ru.gazprombank.android.mobilebank.app",
            "com.revolut.revolut",
            "com.transferwise.android",
            "com.paypal.android.p2pmobile",
            "com.binance.dev",
            "com.bybit.app",
            "com.okinc.okex.gp",
            "com.coinbase.android",
            "com.kraken.invest.app",
            "com.bitget.exchange",
            "com.kubi.kucoin",
            "io.metamask",
            "com.wallet.crypto.trustapp",
            "co.mona.android",
            "co.uk.getmondo",
            "com.chase.sig.android",
            "com.citi.citimobile",
            "uk.co.hsbc.hsbcukmobilebanking",
            "com.barclays.android.barclaysmobilebanking",
            "ru.nspk.mirpay",
            "ru.yoo.money",
            "ru.nspk.sbpay"
        )

        // Strict banking/exchange tokens — allows compound *bank names (mybank, monobank, privatbank)
        // while excluding non-bank false friends (powerbank, banknote, riverbank) and bare generic "wallet"/"pay".
        private val NON_BANK_WORD_REGEX = Regex(
            "(powerbank|banknote|riverbank|snowbank|bloodbank|piggybank|banker)",
            RegexOption.IGNORE_CASE
        )
        private val STRICT_BANK_TOKEN_REGEX = Regex(
            "(?<![a-z0-9])(sberbank|sber|tbank|tinkoff|vtb|alfabank|raiffeisen|gazprombank|revolut|binance|bybit|okx|coinbase|kraken|bitget|kucoin|metamask|trustwallet|monzo|chase|citibank|hsbc|barclays|paypal|mirpay|yoomoney|sbpay)(?![a-z0-9])|([a-z0-9]*bank(ing)?)(?![a-z0-9])",
            RegexOption.IGNORE_CASE
        )

        const val CATEGORY_UNDEFINED_COMPAT = -1

        fun applicationCategoryLabel(categoryCode: Int): String = when (categoryCode) {
            CATEGORY_UNDEFINED_COMPAT -> "UNDEFINED"
            ApplicationInfo.CATEGORY_GAME -> "GAME"
            ApplicationInfo.CATEGORY_AUDIO -> "AUDIO"
            ApplicationInfo.CATEGORY_VIDEO -> "VIDEO"
            ApplicationInfo.CATEGORY_IMAGE -> "IMAGE"
            ApplicationInfo.CATEGORY_SOCIAL -> "SOCIAL"
            ApplicationInfo.CATEGORY_NEWS -> "NEWS"
            ApplicationInfo.CATEGORY_MAPS -> "MAPS"
            ApplicationInfo.CATEGORY_PRODUCTIVITY -> "PRODUCTIVITY"
            ApplicationInfo.CATEGORY_ACCESSIBILITY -> "ACCESSIBILITY"
            else -> "CAT_$categoryCode"
        }

        /**
         * Hardened banking/utility classifier:
         * - Known non-bank utilities (e.g. PassesWallet) are NEVER excluded blindly by package name alone.
         *   Exclusion requires verified store/system provenance (STORE_APP / SYSTEM_TRUSTED / OEM_PREINSTALLED),
         *   no DEBUGGABLE/USES_CLEARTEXT flags, and no conflicting bank tokens in the label.
         * - Sideloaded, masqueraded, debuggable, or cleartext builds of PassesWallet or system wallets
         *   escalate back into [BankingBucket.THIRD_PARTY_BANK] so integrity/hardening checks flag them.
         */
        fun classifyBankCandidate(
            packageName: String,
            label: String,
            appClassification: PermissionRiskAnalyzer.AppClassification,
            flags: Set<String>,
            categoryCode: Int = CATEGORY_UNDEFINED_COMPAT
        ): BankingClassificationDecision? {
            val matchTag = matchBankOrExchange(packageName, label) ?: return null
            val catLabel = applicationCategoryLabel(categoryCode)
            val isPreinstalled = PermissionRiskAnalyzer.isPreinstalledClassification(appClassification)
            val isVerifiedStoreOrSystem = appClassification == PermissionRiskAnalyzer.AppClassification.STORE_APP || isPreinstalled
            val isSuspiciousProvenance = appClassification == PermissionRiskAnalyzer.AppClassification.USER_SIDELOADED ||
                appClassification == PermissionRiskAnalyzer.AppClassification.MASQUERADE_SUSPECT
            val hasHighRiskBuildFlag = "DEBUGGABLE" in flags || "USES_CLEARTEXT" in flags

            if (matchTag == "NON_BANK_UTILITY") {
                val sanitizedLabel = NON_BANK_WORD_REGEX.replace(label, " ")
                val hasBankTokenInLabel = STRICT_BANK_TOKEN_REGEX.containsMatchIn(sanitizedLabel)
                return if (isVerifiedStoreOrSystem && !isSuspiciousProvenance && !hasHighRiskBuildFlag && !hasBankTokenInLabel) {
                    BankingClassificationDecision(
                        matchTag = "NON_BANK_UTILITY",
                        bucket = BankingBucket.VERIFIED_NON_BANK_UTILITY,
                        categoryLabel = catLabel,
                        rationale = "verified provenance=${appClassification.name}, category=$catLabel, no DEBUGGABLE/USES_CLEARTEXT"
                    )
                } else {
                    BankingClassificationDecision(
                        matchTag = "NON_BANK_UTILITY_ESCALATED",
                        bucket = BankingBucket.THIRD_PARTY_BANK,
                        categoryLabel = catLabel,
                        rationale = "escalated: provenance=${appClassification.name}, category=$catLabel, highRiskFlag=$hasHighRiskBuildFlag, bankLabel=$hasBankTokenInLabel"
                    )
                }
            }

            val hasDebuggable = "DEBUGGABLE" in flags
            val isTrustedSystemWallet = (isPreinstalled || (packageName in KNOWN_SYSTEM_WALLET_PACKAGES && appClassification == PermissionRiskAnalyzer.AppClassification.STORE_APP)) &&
                !isSuspiciousProvenance && !hasDebuggable
            return if (isTrustedSystemWallet) {
                BankingClassificationDecision(
                    matchTag = matchTag,
                    bucket = BankingBucket.SYSTEM_WALLET_INFO,
                    categoryLabel = catLabel,
                    rationale = "verified system/OEM/store wallet (${appClassification.name}, category=$catLabel)" +
                        if ("USES_CLEARTEXT" in flags) "; raw USES_CLEARTEXT preserved as 0-pt info" else ""
                )
            } else {
                BankingClassificationDecision(
                    matchTag = matchTag,
                    bucket = BankingBucket.THIRD_PARTY_BANK,
                    categoryLabel = catLabel,
                    rationale = "third-party bank/risk (${appClassification.name}, category=$catLabel)"
                )
            }
        }

        /**
         * Pure-Kotlin helper exported for unit testing.
         * Returns:
         * - "NON_BANK_UTILITY" for candidate non-bank pass/loyalty wallet packages (subject to [classifyBankCandidate] verification)
         * - "SYSTEM_WALLET:<pkg>" for known system wallets (Google Pay / Samsung Wallet)
         * - "BANK_CATALOG:<pkg>" for curated banks/exchanges
         * - "BANK_TOKEN:<token>" for strict word-boundary bank/exchange match
         * - null if app does not match banking/exchange heuristics
         */
        fun matchBankOrExchange(packageName: String, label: String): String? {
            if (packageName in KNOWN_NON_BANK_UTILITIES) return "NON_BANK_UTILITY"
            if (packageName in KNOWN_SYSTEM_WALLET_PACKAGES) return "SYSTEM_WALLET:$packageName"
            if (packageName in KNOWN_BANK_EXCHANGE_PACKAGES) return "BANK_CATALOG:$packageName"
            val sanitizedPkg = NON_BANK_WORD_REGEX.replace(packageName.replace('.', ' ').replace('_', ' '), " ")
            val pkgMatch = STRICT_BANK_TOKEN_REGEX.find(sanitizedPkg)
            if (pkgMatch != null) return "BANK_TOKEN:${pkgMatch.value.lowercase()}"
            val sanitizedLabel = NON_BANK_WORD_REGEX.replace(label, " ")
            val labelMatch = STRICT_BANK_TOKEN_REGEX.find(sanitizedLabel)
            if (labelMatch != null) return "BANK_TOKEN:${labelMatch.value.lowercase()}"
            return null
        }
    }
}
