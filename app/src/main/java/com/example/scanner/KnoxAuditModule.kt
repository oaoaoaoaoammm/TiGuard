package com.example.scanner

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.CrossProfileApps
import android.content.pm.PackageManager
import android.os.Build
import android.os.UserManager
import android.provider.Settings
import com.example.engine.ModuleResult
import com.example.engine.ScanContext
import com.example.engine.ScanEngine
import com.example.engine.ScanModule
import com.example.model.AuditCheckItem
import com.example.model.CheckCategory
import com.example.model.CheckStatus
import com.example.model.EvidenceConfidence
import com.example.model.FindingEvidence
import com.example.model.KnoxDeviceStatus
import com.example.model.KnoxPackageState
import com.example.model.ScanMode
import com.example.model.SettingsTarget
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers

/**
 * Real, honest, zero-privilege Samsung Knox & platform-integrity scanner.
 * Never fabricates Warranty Bit, eFuse, TIMA, or Knox Attestation values.
 * On non-Samsung devices explicitly marks Knox as N/A (not Samsung).
 */
class KnoxAuditModule(private val context: Context) : ScanModule {

    override val id: String = ScanEngine.MODULE_KNOX
    override val category: CheckCategory = CheckCategory.KNOX
    override val supportedModes: Set<ScanMode> = setOf(
        ScanMode.STANDARD,
        ScanMode.DEEP
    )
    override val estimatedBudgetMs: Long = 1000L
    override val dispatcher: CoroutineDispatcher = Dispatchers.IO

    override suspend fun run(context: ScanContext): ModuleResult {
        val startNs = System.nanoTime()
        val snap = inspectKnoxStatus()
        val items = evaluateChecks(snap)
        return ModuleResult(
            moduleId = id,
            items = items,
            durationMs = (System.nanoTime() - startNs) / 1_000_000L
        )
    }

    fun inspectKnoxStatus(): KnoxDeviceStatus {
        val isSamsung = Build.MANUFACTURER.orEmpty().equals("samsung", ignoreCase = true) ||
            Build.BRAND.orEmpty().equals("samsung", ignoreCase = true)

        val warrantyBoot = readProp("ro.boot.warranty_bit")
        val warrantyLegacy = readProp("ro.warranty_bit")
        val warrantyBit = warrantyBoot.ifBlank { warrantyLegacy }.ifBlank { "UNAVAILABLE" }

        val flashLocked = readProp("ro.boot.flash.locked").ifBlank { "UNAVAILABLE" }
        val vbmetaState = readProp("ro.boot.vbmeta.device_state").ifBlank { "UNAVAILABLE" }
        val verityMode = readProp("ro.boot.veritymode").ifBlank { "UNAVAILABLE" }
        val secureBoot = readProp("ro.boot.secure_boot").ifBlank { "UNAVAILABLE" }
        val bootloader = readProp("ro.boot.bootloader").ifBlank { "UNAVAILABLE" }
        val securityPatch = Build.VERSION.SECURITY_PATCH.orEmpty().ifBlank { "UNAVAILABLE" }
        val oemUnlockSupported = readProp("ro.oem_unlock_supported").ifBlank { "UNAVAILABLE" }

        val sysOemUnlock = readProp("sys.oem_unlock_allowed")
        val globalOemUnlock = runCatching {
            val v = Settings.Global.getInt(context.contentResolver, "oem_unlock_allowed", -1)
            if (v == -1) "" else v.toString()
        }.getOrDefault("")
        val oemUnlockAllowed = sysOemUnlock.ifBlank { globalOemUnlock }.ifBlank { "UNAVAILABLE" }

        val pm = context.packageManager
        val knoxPackages = if (isSamsung) {
            KNOWN_KNOX_PACKAGES.map { (pkg, label) ->
                val pInfo = runCatching {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0L))
                    } else {
                        @Suppress("DEPRECATION")
                        pm.getPackageInfo(pkg, 0)
                    }
                }.getOrNull()
                KnoxPackageState(
                    packageName = pkg,
                    label = label,
                    installed = pInfo != null,
                    versionName = pInfo?.versionName.orEmpty()
                )
            }
        } else {
            emptyList()
        }

        val dpm = runCatching {
            context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
        }.getOrNull()
        val activeAdmins = runCatching {
            dpm?.activeAdmins?.mapNotNull { it.packageName }?.distinct()?.sorted().orEmpty()
        }.getOrDefault(emptyList())

        val deviceOwnerHint = runCatching {
            val selfIsOwner = dpm?.isDeviceOwnerApp(context.packageName) == true
            when {
                selfIsOwner -> context.packageName
                activeAdmins.any { runCatching { dpm?.isDeviceOwnerApp(it) == true }.getOrDefault(false) } ->
                    activeAdmins.first { runCatching { dpm?.isDeviceOwnerApp(it) == true }.getOrDefault(false) }
                else -> "NONE_VISIBLE"
            }
        }.getOrDefault("UNAVAILABLE")

        val profileOwnerHint = runCatching {
            val anyProfileOwner = activeAdmins.firstOrNull {
                runCatching { dpm?.isProfileOwnerApp(it) == true }.getOrDefault(false)
            }
            anyProfileOwner ?: "NONE_VISIBLE"
        }.getOrDefault("UNAVAILABLE")

        val um = runCatching {
            context.getSystemService(Context.USER_SERVICE) as? UserManager
        }.getOrNull()
        val profiles = runCatching { um?.userProfiles.orEmpty() }.getOrDefault(emptyList())
        val userProfilesCount = profiles.size.coerceAtLeast(1)
        val hasWorkProfile = profiles.size > 1
        val hasSecureFolder = isSamsung && (
            knoxPackages.any { it.packageName == "com.samsung.knox.securefolder" && it.installed } ||
                profiles.any { handle -> handle.toString().contains("150") }
            )

        val crossProfileCount = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching {
                val cpa = context.getSystemService(CrossProfileApps::class.java)
                cpa?.targetUserProfiles?.size ?: 0
            }.getOrDefault(0)
        } else 0

        val knoxSdkAvailable = runCatching {
            Class.forName("com.samsung.android.knox.EnterpriseDeviceManager")
            true
        }.getOrDefault(false)

        return KnoxDeviceStatus(
            isSamsung = isSamsung,
            warrantyBit = warrantyBit,
            flashLocked = flashLocked,
            vbmetaDeviceState = vbmetaState,
            verityMode = verityMode,
            secureBoot = secureBoot,
            bootloader = bootloader,
            securityPatch = securityPatch,
            oemUnlockSupported = oemUnlockSupported,
            oemUnlockAllowed = oemUnlockAllowed,
            knoxPackages = knoxPackages,
            activeDeviceAdmins = activeAdmins,
            deviceOwnerHint = deviceOwnerHint,
            profileOwnerHint = profileOwnerHint,
            userProfilesCount = userProfilesCount,
            hasWorkProfile = hasWorkProfile,
            hasSecureFolder = hasSecureFolder,
            crossProfileCount = crossProfileCount,
            knoxSdkAvailable = knoxSdkAvailable
        )
    }

    fun evaluateChecks(s: KnoxDeviceStatus): List<AuditCheckItem> {
        val items = mutableListOf<AuditCheckItem>()

        // 1. Warranty bit / eFuse / Platform status
        if (!s.isSamsung) {
            items.add(
                AuditCheckItem(
                    key = "knox_warranty_bit",
                    category = CheckCategory.KNOX,
                    status = CheckStatus.INFO,
                    weight = 0,
                    rawValue = "N/A (NOT SAMSUNG)",
                    extraDetail = "Build.MANUFACTURER=${Build.MANUFACTURER}",
                    settingsTarget = SettingsTarget.DEVICE_INFO,
                    confidence = EvidenceConfidence.CONFIRMED,
                    moduleId = id,
                    evidence = FindingEvidence(
                        moduleClass = "KnoxAuditModule",
                        apiSource = "Build.MANUFACTURER / Build.BRAND",
                        rawKeyValue = "Build.MANUFACTURER=${Build.MANUFACTURER}; Build.BRAND=${Build.BRAND}",
                        readMethod = "Public Build fields (no permission)",
                        riskReasonRu = "Samsung Knox доступен только на устройствах Samsung. Для других OEM проверяйте Verified Boot, загрузчик и MDM-профили.",
                        riskReasonEn = "Samsung Knox applies strictly to Samsung devices. On other OEMs, rely on Verified Boot, bootloader lock, and MDM checks.",
                        remediationStepsRu = "Действие не требуется (не применимо к этому бренду).",
                        remediationStepsEn = "No action required (not applicable to this manufacturer).",
                        intentAction = Settings.ACTION_DEVICE_INFO_SETTINGS,
                        limitationsRu = "Knox Warranty Bit и eFuse не существуют на не-Samsung устройствах.",
                        limitationsEn = "Knox Warranty Bit and eFuse do not exist on non-Samsung devices."
                    )
                )
            )
        } else {
            val warrantyStatus = when (s.warrantyBit) {
                "0" -> CheckStatus.PASS
                "1", "0x1" -> CheckStatus.CRITICAL
                else -> CheckStatus.UNREADABLE
            }
            val warrantyConf = if (warrantyStatus == CheckStatus.UNREADABLE) {
                EvidenceConfidence.UNAVAILABLE
            } else EvidenceConfidence.CONFIRMED

            items.add(
                AuditCheckItem(
                    key = "knox_warranty_bit",
                    category = CheckCategory.KNOX,
                    status = warrantyStatus,
                    weight = if (warrantyStatus == CheckStatus.UNREADABLE) 0 else 10,
                    rawValue = when (warrantyStatus) {
                        CheckStatus.PASS -> "0x0 INTACT"
                        CheckStatus.CRITICAL -> "0x1 TRIPPED"
                        else -> "UNAVAILABLE"
                    },
                    extraDetail = "ro.boot.warranty_bit=${s.warrantyBit} • knoxSdk=${s.knoxSdkAvailable}",
                    settingsTarget = SettingsTarget.DEVICE_INFO,
                    confidence = warrantyConf,
                    moduleId = id,
                    evidence = FindingEvidence(
                        moduleClass = "KnoxAuditModule",
                        apiSource = "SystemProperties (reflection)",
                        rawKeyValue = "ro.boot.warranty_bit=${s.warrantyBit}; ro.warranty_bit=checked; knoxSdk=${s.knoxSdkAvailable}",
                        readMethod = "Class.forName(\"android.os.SystemProperties\").get(...) — часто блокируется SELinux",
                        riskReasonRu = "Сработавший eFuse Knox (0x1) означает, что загружался неподписанный образ/root; часть функций Knox навсегда отключается.",
                        riskReasonEn = "A tripped Knox eFuse (0x1) indicates an unsigned boot image/root was flashed; some Knox features stay permanently disabled.",
                        remediationStepsRu = if (warrantyStatus == CheckStatus.CRITICAL) {
                            "Аппаратный бит 0x1 необратим. Проверьте подлинность устройства / ПО и не храните критичные секреты в немодифицированной доверенной зоне."
                        } else {
                            "Проверить вручную: Настройки → Сведения о телефоне → Сведения о ПО → Версия Knox (или Samsung Members). Без Knox SDK стороннее приложение не получает криптографическую аттестацию."
                        },
                        remediationStepsEn = if (warrantyStatus == CheckStatus.CRITICAL) {
                            "The hardware eFuse bit 0x1 is irreversible. Verify firmware provenance and avoid trusting hardware-isolated features."
                        } else {
                            "Check manually: Settings → About phone → Software information → Knox version. Third-party apps lack Knox SDK attestation."
                        },
                        intentAction = Settings.ACTION_DEVICE_INFO_SETTINGS,
                        expectedSettingKey = "ro.boot.warranty_bit = 0",
                        adbCommand = "adb shell getprop ro.boot.warranty_bit",
                        limitationsRu = "На современных One UI чтение eFuse/TIMA/TrustZone Attestation закрыто SELinux без root и без лицензии Knox SDK.",
                        limitationsEn = "On modern One UI, eFuse/TIMA/TrustZone attestation is blocked by SELinux without root or a licensed Knox SDK."
                    )
                )
            )
        }

        // 2. Bootloader / vbmeta / verity / secure_boot / OEM unlock
        val anyBootProp = s.flashLocked != "UNAVAILABLE" || s.vbmetaDeviceState != "UNAVAILABLE" ||
            s.verityMode != "UNAVAILABLE" || s.secureBoot != "UNAVAILABLE"
        val unlockedDanger = s.flashLocked == "0" ||
            s.vbmetaDeviceState.equals("unlocked", true) ||
            s.verityMode.equals("disabled", true) ||
            s.oemUnlockAllowed == "1"
        val bootStatus = when {
            unlockedDanger -> CheckStatus.CRITICAL
            !anyBootProp -> CheckStatus.UNREADABLE
            s.flashLocked == "1" || s.vbmetaDeviceState.equals("locked", true) -> CheckStatus.PASS
            else -> CheckStatus.INFO
        }
        items.add(
            AuditCheckItem(
                key = "knox_bootloader_integrity",
                category = CheckCategory.KNOX,
                status = bootStatus,
                weight = if (bootStatus == CheckStatus.UNREADABLE) 0 else 8,
                rawValue = when {
                    s.flashLocked == "0" || s.vbmetaDeviceState.equals("unlocked", true) -> "UNLOCKED"
                    s.oemUnlockAllowed == "1" -> "OEM UNLOCK ON"
                    s.flashLocked == "1" -> "LOCKED"
                    !anyBootProp -> "UNAVAILABLE"
                    else -> "PARTIAL"
                },
                extraDetail = "flash.locked=${s.flashLocked} • vbmeta=${s.vbmetaDeviceState} • verity=${s.verityMode} • oem_unlock=${s.oemUnlockAllowed}",
                settingsTarget = SettingsTarget.DEVELOPER_OPTIONS,
                confidence = if (bootStatus == CheckStatus.UNREADABLE) EvidenceConfidence.UNAVAILABLE else EvidenceConfidence.CONFIRMED,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "KnoxAuditModule",
                    apiSource = "SystemProperties (ro.boot.*) & Settings.Global.oem_unlock_allowed",
                    rawKeyValue = "ro.boot.flash.locked=${s.flashLocked}; ro.boot.vbmeta.device_state=${s.vbmetaDeviceState}; ro.boot.veritymode=${s.verityMode}; ro.boot.secure_boot=${s.secureBoot}; ro.oem_unlock_supported=${s.oemUnlockSupported}; oem_unlock_allowed=${s.oemUnlockAllowed}; bootloader=${s.bootloader}",
                    readMethod = "Reflection SystemProperties.get + Settings.Global.getInt (no special permission; SELinux may mask values)",
                    riskReasonRu = "Разблокированный загрузчик или включённый OEM Unlock позволяют перезаписать систему и обойти проверку целостности AVB/dm-verity.",
                    riskReasonEn = "An unlocked bootloader or enabled OEM Unlock permits replacing OS partitions and bypassing AVB/dm-verity checks.",
                    remediationStepsRu = "Настройки → Параметры разработчика → «Разблокировка загрузчика OEM» → Выкл. (Settings → Developer options → OEM unlocking → Off). На Samsung также включите Auto Blocker.",
                    remediationStepsEn = "Settings → Developer options → OEM unlocking → Off. On Samsung, also enable Auto Blocker.",
                    intentAction = Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS,
                    expectedSettingKey = "ro.boot.flash.locked = 1; sys.oem_unlock_allowed = 0",
                    adbCommand = "adb shell getprop ro.boot.flash.locked && adb shell getprop ro.boot.vbmeta.device_state && adb shell getprop sys.oem_unlock_allowed",
                    limitationsRu = "Некоторые OEM скрывают ro.boot.* через SELinux для непривилегированных приложений; в этом случае статус «Недоступно», а не «Норма».",
                    limitationsEn = "Some OEMs hide ro.boot.* via SELinux from unprivileged apps; reported honestly as Unavailable instead of Pass."
                )
            )
        )

        // 3. MDM / Device Owner / Profile Owner & Work Profile / Secure Folder
        val hasAdmins = s.activeDeviceAdmins.isNotEmpty()
        val mdmStatus = when {
            s.deviceOwnerHint != "NONE_VISIBLE" && s.deviceOwnerHint != "UNAVAILABLE" -> CheckStatus.WARNING
            hasAdmins -> CheckStatus.WARNING
            else -> CheckStatus.PASS
        }
        items.add(
            AuditCheckItem(
                key = "knox_mdm_profiles",
                category = CheckCategory.KNOX,
                status = mdmStatus,
                weight = 6,
                rawValue = when {
                    hasAdmins -> "${s.activeDeviceAdmins.size} ADMIN(S)"
                    s.hasSecureFolder -> "SECURE FOLDER"
                    s.hasWorkProfile -> "WORK PROFILE"
                    else -> "PERSONAL ONLY"
                },
                extraDetail = "admins=${if (hasAdmins) s.activeDeviceAdmins.joinToString(",") else "none"} • profiles=${s.userProfilesCount} • DO=${s.deviceOwnerHint}",
                settingsTarget = SettingsTarget.DEVICE_ADMIN_SETTINGS,
                confidence = EvidenceConfidence.CONFIRMED,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "KnoxAuditModule",
                    apiSource = "DevicePolicyManager / UserManager / CrossProfileApps",
                    rawKeyValue = "activeAdmins=${s.activeDeviceAdmins}; deviceOwner=${s.deviceOwnerHint}; profileOwner=${s.profileOwnerHint}; userProfiles=${s.userProfilesCount}; hasWorkProfile=${s.hasWorkProfile}; hasSecureFolder=${s.hasSecureFolder}; crossProfileTargets=${s.crossProfileCount}",
                    readMethod = "Public DPM/UserManager APIs (no extra permission)",
                    riskReasonRu = "Незнакомый Device Admin / MDM / рабочий профиль может ограничивать политики безопасности, блокировать удаление и контролировать устройство.",
                    riskReasonEn = "An unfamiliar Device Admin, MDM owner, or work profile can enforce policies, block uninstall, and manage device settings.",
                    remediationStepsRu = "Настройки → Безопасность и конфиденциальность → Другие параметры безопасности → Приложения администратора устройства (удалить незнакомые). Профили: Настройки → Учётные записи.",
                    remediationStepsEn = "Settings → Security & privacy → More security settings → Device admin apps (revoke unknown). Profiles: Settings → Accounts.",
                    intentAction = "android.app.action.DEVICE_ADMIN_SETTINGS",
                    adbCommand = "adb shell dumpsys device_policy | head -n 40",
                    limitationsRu = "Android ограничивает видимость DeviceOwner/ProfileOwner других пользователей; для полного списка корпоративных политик нужен MDM/ADB.",
                    limitationsEn = "Android limits cross-user DeviceOwner/ProfileOwner visibility for standard apps; full policy lists require ADB or MDM."
                )
            )
        )

        // 4. Samsung Knox system components presence (ONLY on Samsung)
        if (s.isSamsung) {
            val installedCount = s.knoxPackages.count { it.installed }
            items.add(
                AuditCheckItem(
                    key = "knox_components_visibility",
                    category = CheckCategory.KNOX,
                    status = if (installedCount > 0) CheckStatus.INFO else CheckStatus.UNREADABLE,
                    weight = 0,
                    rawValue = if (installedCount > 0) "$installedCount/${s.knoxPackages.size} VISIBLE" else "HIDDEN / N/A",
                    extraDetail = s.knoxPackages.joinToString(" • ") {
                        "${it.label}=${if (it.installed) "ok" else "hidden"}"
                    },
                    settingsTarget = SettingsTarget.APPS_SETTINGS,
                    confidence = if (installedCount > 0) EvidenceConfidence.CONFIRMED else EvidenceConfidence.UNAVAILABLE,
                    moduleId = id,
                    evidence = FindingEvidence(
                        moduleClass = "KnoxAuditModule",
                        apiSource = "PackageManager.getPackageInfo (targeted <queries>)",
                        rawKeyValue = s.knoxPackages.joinToString("; ") { "${it.packageName}=${if (it.installed) it.versionName.ifBlank { "installed" } else "not_visible"}" },
                        readMethod = "Targeted package lookup without QUERY_ALL_PACKAGES (Package Visibility API 30+)",
                        riskReasonRu = "Наличие системных компонентов Knox подтверждает платформенный стек, но само по себе не доказывает целостность аппаратного модуля.",
                        riskReasonEn = "Presence of Knox system packages confirms the platform stack exists, but does not prove hardware attestation integrity.",
                        remediationStepsRu = "Настройки → Сведения о телефоне → Сведения о ПО → Версия Knox; убедитесь, что Защищённая папка и Auto Blocker настроены.",
                        remediationStepsEn = "Settings → About phone → Software information → Knox version; confirm Secure Folder and Auto Blocker are configured.",
                        intentAction = Settings.ACTION_APPLICATION_SETTINGS,
                        limitationsRu = "Без Knox SDK и QUERY_ALL_PACKAGES часть пакетов Knox скрывается Android 11+ Package Visibility; это не означает их удаление.",
                        limitationsEn = "Without Knox SDK or QUERY_ALL_PACKAGES, Android 11+ package visibility hides some Knox packages; hidden does not mean uninstalled."
                    )
                )
            )
        }

        return items
    }

    private fun readProp(key: String): String {
        val method = SYSTEM_PROP_GET ?: return ""
        return runCatching {
            (method.invoke(null, key, "") as? String).orEmpty().trim()
        }.getOrDefault("")
    }

    companion object {
        val KNOWN_KNOX_PACKAGES = listOf(
            "com.samsung.android.knox.containeragent" to "ContainerAgent",
            "com.samsung.android.knox.attestation" to "Attestation",
            "com.samsung.android.kgclient" to "KnoxGuard",
            "com.samsung.knox.securefolder" to "SecureFolder",
            "com.samsung.android.knox.app.networkfilter" to "NetworkFilter",
            "com.sec.enterprise.knox.cloudmdm.smdms" to "Enrollment"
        )

        private val SYSTEM_PROP_GET by lazy {
            runCatching {
                Class.forName("android.os.SystemProperties")
                    .getMethod("get", String::class.java, String::class.java)
            }.getOrNull()
        }
    }
}
