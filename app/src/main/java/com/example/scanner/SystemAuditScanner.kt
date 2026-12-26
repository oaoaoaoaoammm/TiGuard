package com.example.scanner

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.os.Build
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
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
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.UUID
import java.util.concurrent.TimeUnit

data class DeviceIdentity(
    val manufacturer: String,
    val model: String,
    val device: String,
    val androidRelease: String,
    val sdkInt: Int,
    val patchLevel: String,
    val isS25Ultra: Boolean,
    val isEmulator: Boolean
) {
    val displayLabel: String
        get() = when {
            isS25Ultra -> "Galaxy S25 Ultra ($model)"
            model.startsWith(manufacturer, ignoreCase = true) -> model.ifBlank { "Android" }
            else -> "$manufacturer $model".trim().ifBlank { "Android" }
        }
}

class SystemAuditScanner(private val context: Context) : ScanModule {

    override val id: String = ScanEngine.MODULE_DEVICE_SYSTEM
    override val category: CheckCategory = CheckCategory.SYSTEM
    override val supportedModes: Set<ScanMode> = setOf(
        ScanMode.EMERGENCY,
        ScanMode.STANDARD,
        ScanMode.DEEP
    )
    override val estimatedBudgetMs: Long = 2000L
    override val dispatcher: CoroutineDispatcher = Dispatchers.IO

    @Volatile
    private var cachedKeystoreItem: AuditCheckItem? = null

    override suspend fun run(context: ScanContext): ModuleResult {
        val startNs = System.nanoTime()
        val identity = inspectDeviceIdentity()
        val items = scanForMode(context.mode, identity)
        return ModuleResult(
            moduleId = id,
            items = items,
            durationMs = (System.nanoTime() - startNs) / 1_000_000L,
            deviceIdentity = identity
        )
    }

    fun inspectDeviceIdentity(): DeviceIdentity {
        return runCatching {
            val model = Build.MODEL.orEmpty()
            val manufacturer = Build.MANUFACTURER.orEmpty()
            val device = Build.DEVICE.orEmpty()
            val product = Build.PRODUCT.orEmpty()
            val fingerprint = Build.FINGERPRINT.orEmpty()
            val hardware = Build.HARDWARE.orEmpty()

            val isS25Ultra = model.contains("SM-S938", ignoreCase = true) ||
                product.contains("pa3q", ignoreCase = true) ||
                device.contains("pa3q", ignoreCase = true) ||
                model.contains("S25 Ultra", ignoreCase = true)

            val isEmulator = fingerprint.startsWith("generic") ||
                fingerprint.startsWith("unknown") ||
                fingerprint.contains("emulator", ignoreCase = true) ||
                model.contains("google_sdk", ignoreCase = true) ||
                model.contains("Emulator", ignoreCase = true) ||
                model.contains("Android SDK built for", ignoreCase = true) ||
                hardware.contains("goldfish", ignoreCase = true) ||
                hardware.contains("ranchu", ignoreCase = true) ||
                manufacturer.contains("Genymotion", ignoreCase = true)

            val patch = Build.VERSION.SECURITY_PATCH.orEmpty().ifBlank { "unknown" }

            DeviceIdentity(
                manufacturer = manufacturer.replaceFirstChar { it.titlecase(Locale.US) },
                model = model,
                device = device,
                androidRelease = Build.VERSION.RELEASE.orEmpty().ifBlank { "?" },
                sdkInt = Build.VERSION.SDK_INT,
                patchLevel = patch,
                isS25Ultra = isS25Ultra,
                isEmulator = isEmulator
            )
        }.getOrElse {
            DeviceIdentity(
                manufacturer = "Android",
                model = "",
                device = "",
                androidRelease = "?",
                sdkInt = Build.VERSION.SDK_INT,
                patchLevel = "unknown",
                isS25Ultra = false,
                isEmulator = false
            )
        }
    }

    fun scanAll(): List<AuditCheckItem> = scanForMode(ScanMode.STANDARD, inspectDeviceIdentity())

    fun scanForMode(
        mode: ScanMode,
        identity: DeviceIdentity = inspectDeviceIdentity(),
        includeKeystoreProbe: Boolean = true,
        includeSocketProbes: Boolean = true
    ): List<AuditCheckItem> {
        val emergencyChecks = listOf(
            safeCheck("security_patch", CheckCategory.SYSTEM) { checkSecurityPatch(identity) },
            safeCheck("screen_lock", CheckCategory.BIOMETRICS) { checkScreenLock() },
            safeCheck("root_check", CheckCategory.SYSTEM) { checkRootIndicators() },
            safeCheck("frida_check", CheckCategory.SYSTEM) { checkFridaIndicators(includeSocketProbes) },
            safeCheck("usb_debugging", CheckCategory.DEVELOPER) { checkUsbDebugging() },
            safeCheck("wifi_debugging", CheckCategory.DEVELOPER) { checkWifiDebugging(includeSocketProbes) }
        )
        if (mode == ScanMode.EMERGENCY) return emergencyChecks

        return buildList {
            add(safeCheck("os_version", CheckCategory.SYSTEM) { checkOsVersion(identity) })
            add(safeCheck("security_patch", CheckCategory.SYSTEM) { checkSecurityPatch(identity) })
            add(safeCheck("screen_lock", CheckCategory.BIOMETRICS) { checkScreenLock() })
            add(safeCheck("biometrics", CheckCategory.BIOMETRICS) { checkBiometrics() })
            add(safeCheck("storage_encryption", CheckCategory.ENCRYPTION) { checkStorageEncryption() })
            if (includeKeystoreProbe) {
                add(safeCheck("hardware_keystore", CheckCategory.ENCRYPTION) { checkHardwareKeystore() })
            }
            add(safeCheck("strongbox", CheckCategory.ENCRYPTION) { checkStrongBox() })
            add(safeCheck("selinux_status", CheckCategory.SYSTEM) { checkSelinuxStatus() })
            add(safeCheck("verified_boot", CheckCategory.SYSTEM) { checkVerifiedBoot() })
            add(safeCheck("root_check", CheckCategory.SYSTEM) { checkRootIndicators() })
            add(safeCheck("frida_check", CheckCategory.SYSTEM) { checkFridaIndicators(includeSocketProbes) })
            add(safeCheck("dev_options", CheckCategory.DEVELOPER) { checkDeveloperOptions() })
            add(safeCheck("usb_debugging", CheckCategory.DEVELOPER) { checkUsbDebugging() })
            add(safeCheck("wifi_debugging", CheckCategory.DEVELOPER) { checkWifiDebugging(includeSocketProbes) })
            add(safeCheck("package_verifier", CheckCategory.SYSTEM) { checkPackageVerifier() })
            add(safeCheck("stay_awake", CheckCategory.DEVELOPER) { checkStayAwake() })
            add(safeCheck("device_env", CheckCategory.SYSTEM) { checkDeviceEnvironment(identity) })
        }
    }

    private fun safeCheck(
        key: String,
        category: CheckCategory,
        block: () -> AuditCheckItem
    ): AuditCheckItem {
        return runCatching(block).getOrElse { err ->
            AuditCheckItem(
                key = key,
                category = category,
                status = CheckStatus.UNREADABLE,
                weight = 0,
                rawValue = "UNREADABLE",
                extraDetail = err.javaClass.simpleName,
                settingsTarget = SettingsTarget.SECURITY_SETTINGS,
                confidence = EvidenceConfidence.UNAVAILABLE,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "SystemAuditScanner",
                    apiSource = "System check '$key'",
                    rawKeyValue = "exception=${err.javaClass.simpleName}",
                    readMethod = "safeCheck guard",
                    riskReasonRu = "Проверка завершилась исключением и не может быть засчитана как безопасная.",
                    riskReasonEn = "Check threw an exception and cannot be treated as safe.",
                    remediationStepsRu = "Повторите скан или проверьте параметр вручную в системных настройках.",
                    remediationStepsEn = "Re-run the scan or inspect the setting manually in system Settings.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.SECURITY_SETTINGS),
                    limitationsRu = "Ошибка API: ${err.javaClass.simpleName}.",
                    limitationsEn = "API error: ${err.javaClass.simpleName}."
                )
            )
        }
    }

    private fun checkOsVersion(identity: DeviceIdentity): AuditCheckItem {
        val status = when {
            identity.sdkInt >= 34 -> CheckStatus.PASS
            identity.sdkInt >= 31 -> CheckStatus.WARNING
            else -> CheckStatus.CRITICAL
        }
        return AuditCheckItem(
            key = "os_version",
            category = CheckCategory.SYSTEM,
            status = status,
            weight = 10,
            rawValue = "Android ${identity.androidRelease} (API ${identity.sdkInt})",
            extraDetail = "Build: ${Build.ID.orEmpty()}",
            settingsTarget = SettingsTarget.SYSTEM_UPDATE,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "SystemAuditScanner",
                apiSource = "Build.VERSION.RELEASE, Build.VERSION.SDK_INT, Build.ID",
                rawKeyValue = "release=${identity.androidRelease}; sdkInt=${identity.sdkInt}; buildId=${Build.ID.orEmpty()}",
                readMethod = "android.os.Build.VERSION",
                riskReasonRu = "Старые версии Android не получают архитектурных усилений песочницы, защиты памяти и свежих патчей безопасности.",
                riskReasonEn = "Older Android versions lack modern sandbox hardening, memory protections, and current security fixes.",
                remediationStepsRu = "Настройки → Обновление ПО → Загрузка и установка.",
                remediationStepsEn = "Settings → Software update → Download and install.",
                intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.SYSTEM_UPDATE),
                expectedSettingKey = "Build.VERSION.SDK_INT >= 34 (Android 14+)",
                limitationsRu = "Значение считывается из Build.VERSION и не доказывает отсутствие бэкпортированных OEM-патчей.",
                limitationsEn = "Reads Build.VERSION only; cannot account for custom OEM backports."
            )
        )
    }

    private fun checkSecurityPatch(identity: DeviceIdentity): AuditCheckItem {
        val patch = identity.patchLevel
        val rawDiffDays = runCatching {
            val parsed = PATCH_DATE_FMT.get()?.parse(patch) ?: return@runCatching null
            val diffMs = System.currentTimeMillis() - parsed.time
            TimeUnit.MILLISECONDS.toDays(diffMs)
        }.getOrNull()

        val isFutureDate = rawDiffDays != null && rawDiffDays < -2L
        val ageDays = rawDiffDays?.coerceAtLeast(0L)

        val status = when {
            rawDiffDays == null -> CheckStatus.INFO
            isFutureDate -> CheckStatus.INFO
            ageDays != null && ageDays <= 65 -> CheckStatus.PASS
            ageDays != null && ageDays <= 150 -> CheckStatus.WARNING
            else -> CheckStatus.CRITICAL
        }
        val confidence = if (isFutureDate || rawDiffDays == null) EvidenceConfidence.HEURISTIC else EvidenceConfidence.CONFIRMED
        val detail = when {
            rawDiffDays == null -> "Patch date unavailable"
            isFutureDate -> "Future patch date (check device clock)"
            else -> "${ageDays}d old"
        }
        return AuditCheckItem(
            key = "security_patch",
            category = CheckCategory.SYSTEM,
            status = status,
            weight = 12,
            rawValue = patch,
            extraDetail = detail,
            settingsTarget = SettingsTarget.SYSTEM_UPDATE,
            confidence = confidence,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "SystemAuditScanner",
                apiSource = "Build.VERSION.SECURITY_PATCH",
                rawKeyValue = "SECURITY_PATCH=$patch; ageDays=${ageDays ?: "n/a"}; futureClock=$isFutureDate",
                readMethod = "android.os.Build.VERSION.SECURITY_PATCH vs System.currentTimeMillis()",
                riskReasonRu = "Устаревший патч безопасности оставляет известные уязвимости ядра, WebView, Bluetooth и медиа-стека открытыми для локальной и удалённой эксплуатации.",
                riskReasonEn = "An outdated security patch leaves known kernel, WebView, Bluetooth, and media-stack vulnerabilities unpatched.",
                remediationStepsRu = "Настройки → Обновление ПО → Загрузка и установка. Также проверьте «Обновление системы Google Play».",
                remediationStepsEn = "Settings → Software update → Download and install. Also check Google Play system update.",
                intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.SYSTEM_UPDATE),
                expectedSettingKey = "patch age <= 65 days",
                limitationsRu = "Возраст вычисляется по системным часам устройства; сбитая дата на телефоне может исказить результат.",
                limitationsEn = "Patch age relies on the device clock; incorrect system time skews this calculation."
            )
        )
    }

    private fun checkScreenLock(): AuditCheckItem {
        val isSecure = runCatching {
            val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
            km?.isDeviceSecure == true
        }.getOrDefault(false)
        return AuditCheckItem(
            key = "screen_lock",
            category = CheckCategory.BIOMETRICS,
            status = if (isSecure) CheckStatus.PASS else CheckStatus.CRITICAL,
            weight = 15,
            rawValue = if (isSecure) "LOCKED / SECURE" else "UNSECURED",
            extraDetail = if (isSecure) "PIN/Password/Pattern active" else "No credential lock configured",
            settingsTarget = SettingsTarget.SECURITY_SETTINGS,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "SystemAuditScanner",
                apiSource = "KeyguardManager.isDeviceSecure()",
                rawKeyValue = "isDeviceSecure=$isSecure",
                readMethod = "Context.KEYGUARD_SERVICE",
                riskReasonRu = "Без PIN, пароля или графического ключа любой человек с физическим доступом получает полный доступ к данным и ключам, привязанным к экрану блокировки.",
                riskReasonEn = "Without a PIN, password, or pattern, anyone with physical access gets full access to device data and keystore credentials.",
                remediationStepsRu = "Настройки → Экран блокировки / Безопасность → Тип блокировки экрана → задайте надёжный PIN (6+ цифр) или пароль.",
                remediationStepsEn = "Settings → Security / Lock screen → Screen lock → configure a strong 6+ digit PIN or password.",
                intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.SECURITY_SETTINGS),
                expectedSettingKey = "KeyguardManager.isDeviceSecure=true",
                limitationsRu = "API не раскрывает длину PIN-кода или сложность пароля.",
                limitationsEn = "Public API does not expose PIN length or password entropy."
            )
        )
    }

    private fun checkBiometrics(): AuditCheckItem {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            val hasFp = runCatching {
                context.packageManager.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT)
            }.getOrDefault(false)
            return AuditCheckItem(
                key = "biometrics",
                category = CheckCategory.BIOMETRICS,
                status = if (hasFp) CheckStatus.INFO else CheckStatus.WARNING,
                weight = 10,
                rawValue = if (hasFp) "SENSOR PRESENT" else "UNAVAILABLE",
                extraDetail = "API ${Build.VERSION.SDK_INT}",
                settingsTarget = SettingsTarget.BIOMETRICS_SETTINGS,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "SystemAuditScanner",
                    apiSource = "PackageManager.hasSystemFeature(FEATURE_FINGERPRINT)",
                    rawKeyValue = "FEATURE_FINGERPRINT=$hasFp; sdk=${Build.VERSION.SDK_INT}",
                    readMethod = "PackageManager (API < 29 fallback)",
                    riskReasonRu = "На Android ниже 10 нельзя проверить класс биометрии (Class 3 / BIOMETRIC_STRONG) и факт её регистрации.",
                    riskReasonEn = "On Android < 10, Class 3 biometric strength and enrollment state cannot be queried via BiometricManager.",
                    remediationStepsRu = "Настройки → Биометрия и безопасность → Отпечатки пальцев.",
                    remediationStepsEn = "Settings → Biometrics and security → Fingerprints.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.BIOMETRICS_SETTINGS),
                    expectedSettingKey = "BIOMETRIC_STRONG enrolled",
                    limitationsRu = "Ограничение API ${Build.VERSION.SDK_INT}.",
                    limitationsEn = "Limited by API ${Build.VERSION.SDK_INT}."
                )
            )
        }

        val result = runCatching {
            val bm = context.getSystemService(BiometricManager::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                bm?.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    ?: BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE
            } else {
                @Suppress("DEPRECATION")
                bm?.canAuthenticate() ?: BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE
            }
        }.getOrElse { error ->
            return AuditCheckItem(
                key = "biometrics",
                category = CheckCategory.BIOMETRICS,
                status = CheckStatus.UNREADABLE,
                weight = 0,
                rawValue = "CHECK UNAVAILABLE",
                extraDetail = error.javaClass.simpleName,
                settingsTarget = SettingsTarget.BIOMETRICS_SETTINGS,
                confidence = EvidenceConfidence.UNAVAILABLE,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "SystemAuditScanner",
                    apiSource = "BiometricManager.canAuthenticate(BIOMETRIC_STRONG)",
                    rawKeyValue = "exception=${error.javaClass.simpleName}",
                    readMethod = "BiometricManager",
                    riskReasonRu = "Не удалось опросить статус сильной биометрии (Class 3).",
                    riskReasonEn = "Could not query Class 3 biometric status.",
                    remediationStepsRu = "Проверьте раздел «Биометрия» вручную в настройках.",
                    remediationStepsEn = "Check Biometrics settings manually.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.BIOMETRICS_SETTINGS),
                    expectedSettingKey = "BIOMETRIC_SUCCESS",
                    limitationsRu = "Ошибка API: ${error.javaClass.simpleName}.",
                    limitationsEn = "API error: ${error.javaClass.simpleName}."
                )
            )
        }

        val (status, value, detail) = when (result) {
            BiometricManager.BIOMETRIC_SUCCESS -> Triple(CheckStatus.PASS, "STRONG READY", "Class 3 biometric enrolled")
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> Triple(CheckStatus.WARNING, "NOT ENROLLED", "Hardware present, add fingerprint")
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> Triple(CheckStatus.WARNING, "HW BUSY", "Sensor temporarily unavailable")
            BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED -> Triple(CheckStatus.CRITICAL, "UPDATE NEEDED", "Biometric security patch required")
            else -> Triple(CheckStatus.INFO, "NO STRONG HW", "Biometric code=$result")
        }

        return AuditCheckItem(
            key = "biometrics",
            category = CheckCategory.BIOMETRICS,
            status = status,
            weight = 10,
            rawValue = value,
            extraDetail = detail,
            settingsTarget = SettingsTarget.BIOMETRICS_SETTINGS,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "SystemAuditScanner",
                apiSource = "BiometricManager.canAuthenticate(BIOMETRIC_STRONG)",
                rawKeyValue = "canAuthenticateCode=$result ($value)",
                readMethod = "android.hardware.biometrics.BiometricManager",
                riskReasonRu = "Только биометрия класса 3 (BIOMETRIC_STRONG) подходит для аппаратной защиты банковских ключей и разблокировки без риска простого обхода по фото.",
                riskReasonEn = "Only Class 3 (BIOMETRIC_STRONG) biometrics protect Keystore crypto keys and resist simple photo spoofing.",
                remediationStepsRu = "Настройки → Безопасность и конфиденциальность → Биометрия → добавьте отпечаток пальца.",
                remediationStepsEn = "Settings → Security & privacy → Biometrics → enroll a fingerprint.",
                intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.BIOMETRICS_SETTINGS),
                expectedSettingKey = "BiometricManager.BIOMETRIC_SUCCESS (0)",
                limitationsRu = "Проверка касается только Class 3 датчиков; 2D-разблокировка по лицу намеренно не засчитывается как STRONG.",
                limitationsEn = "Evaluates Class 3 sensors only; 2D face unlock is intentionally excluded from BIOMETRIC_STRONG."
            )
        )
    }

    private fun checkHardwareKeystore(): AuditCheckItem = synchronized(KEYSTORE_LOCK) {
        cachedKeystoreItem?.let { return@synchronized it }
        val alias = "tg_probe_${UUID.randomUUID().toString().take(8)}"
        var keyStore: KeyStore? = null
        return try {
            keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            val spec = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
            )
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build()
            kpg.initialize(spec)
            val pair = kpg.generateKeyPair()
            val factory = KeyFactory.getInstance(pair.private.algorithm, "AndroidKeyStore")
            val info = factory.getKeySpec(pair.private, KeyInfo::class.java)

            val securityLevelLabel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> "STRONGBOX"
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE HARDWARE"
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> "SOFTWARE"
                    else -> "UNKNOWN_LVL"
                }
            } else {
                @Suppress("DEPRECATION")
                if (info.isInsideSecureHardware) "TEE HARDWARE" else "SOFTWARE"
            }

            val isHardware = securityLevelLabel != "SOFTWARE" && securityLevelLabel != "UNKNOWN_LVL"

            val item = AuditCheckItem(
                key = "hardware_keystore",
                category = CheckCategory.ENCRYPTION,
                status = if (isHardware) CheckStatus.PASS else CheckStatus.WARNING,
                weight = 12,
                rawValue = securityLevelLabel,
                extraDetail = "EC P-256 ephemeral probe OK (cached)",
                settingsTarget = SettingsTarget.SECURITY_SETTINGS,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "SystemAuditScanner",
                    apiSource = "AndroidKeyStore EC P-256 ephemeral key + KeyInfo.getSecurityLevel()",
                    rawKeyValue = "securityLevel=$securityLevelLabel; keyAliasDeleted=true",
                    readMethod = "KeyPairGenerator + KeyFactory.getKeySpec(KeyInfo)",
                    riskReasonRu = "Программный Keystore (SOFTWARE) хранит ключи в обычной ОС, что упрощает их извлечение при компрометации ядра/root, в отличие от TEE/StrongBox.",
                    riskReasonEn = "Software-backed Keystore leaves key material inside the OS, whereas TEE/StrongBox isolates keys in dedicated hardware.",
                    remediationStepsRu = "Аппаратный уровень задаётся производителем и прошивкой. Убедитесь, что используется официальная прошивка и заблокирован загрузчик.",
                    remediationStepsEn = "Hardware Keystore level is determined by the SoC and firmware. Keep official firmware and a locked bootloader.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.SECURITY_SETTINGS),
                    expectedSettingKey = "securityLevel in [TEE, STRONGBOX]",
                    limitationsRu = "Локальная генерация тестового ключа (удаляется в finally) подтверждает уровень защиты Keystore, но не заменяет удалённую Key Attestation.",
                    limitationsEn = "Local ephemeral key probe verifies Keystore backing tier; it does not replace server-verified Key Attestation."
                )
            )
            cachedKeystoreItem = item
            item
        } catch (t: Throwable) {
            AuditCheckItem(
                key = "hardware_keystore",
                category = CheckCategory.ENCRYPTION,
                status = CheckStatus.UNREADABLE,
                weight = 0,
                rawValue = "PROBE LIMITED",
                extraDetail = t.javaClass.simpleName,
                settingsTarget = SettingsTarget.SECURITY_SETTINGS,
                confidence = EvidenceConfidence.UNAVAILABLE,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "SystemAuditScanner",
                    apiSource = "AndroidKeyStore EC P-256 probe",
                    rawKeyValue = "exception=${t.javaClass.simpleName}",
                    readMethod = "KeyPairGenerator(AndroidKeyStore)",
                    riskReasonRu = "Тестовая генерация ключа в AndroidKeyStore не выполнена.",
                    riskReasonEn = "Ephemeral AndroidKeyStore key probe failed.",
                    remediationStepsRu = "Повторите проверку после перезагрузки устройства.",
                    remediationStepsEn = "Retry the scan after rebooting the device.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.SECURITY_SETTINGS),
                    expectedSettingKey = "TEE or STRONGBOX",
                    limitationsRu = "Ошибка: ${t.javaClass.simpleName}.",
                    limitationsEn = "Error: ${t.javaClass.simpleName}."
                )
            )
        } finally {
            runCatching {
                if (keyStore?.containsAlias(alias) == true) keyStore.deleteEntry(alias)
            }
        }
    }

    private fun checkStrongBox(): AuditCheckItem {
        val supported = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
            } else false
        }.getOrDefault(false)
        return AuditCheckItem(
            key = "strongbox",
            category = CheckCategory.ENCRYPTION,
            status = if (supported) CheckStatus.PASS else CheckStatus.INFO,
            weight = 6,
            rawValue = if (supported) "SUPPORTED" else "TEE ONLY",
            extraDetail = if (supported) "FEATURE_STRONGBOX_KEYSTORE=true" else "No dedicated StrongBox chip reported",
            settingsTarget = SettingsTarget.DEVICE_INFO,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "SystemAuditScanner",
                apiSource = "PackageManager.hasSystemFeature(FEATURE_STRONGBOX_KEYSTORE)",
                rawKeyValue = "FEATURE_STRONGBOX_KEYSTORE=$supported",
                readMethod = "PackageManager.hasSystemFeature (API 28+)",
                riskReasonRu = "StrongBox — отдельный защищённый чип (eSE/Titan M/Knox Vault), устойчивый к физическим атакам. Его отсутствие не критично, если активен TEE.",
                riskReasonEn = "StrongBox is a dedicated secure element resistant to physical tampering. Absence is informational when hardware TEE is present.",
                remediationStepsRu = "Аппаратная характеристика устройства (программно не включается).",
                remediationStepsEn = "Hardware capability determined by the device SoC/secure element.",
                intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.DEVICE_INFO),
                expectedSettingKey = "FEATURE_STRONGBOX_KEYSTORE=true",
                limitationsRu = "Флаг отражает заявление ОС о наличии StrongBox, но не тестирует физическую стойкость чипа.",
                limitationsEn = "Checks only the OS feature declaration, not hardware tamper resistance."
            )
        )
    }

    private fun checkVerifiedBoot(): AuditCheckItem {
        val tags = Build.TAGS.orEmpty()
        val hasTestKeys = tags.contains("test-keys", ignoreCase = true)
        val vbState = readSystemProperty("ro.boot.verifiedbootstate").ifBlank { "n/a" }
        val flashLocked = readSystemProperty("ro.boot.flash.locked").ifBlank { "n/a" }

        val bootPropsUnavailable = vbState == "n/a" && flashLocked == "n/a"
        val status = when {
            hasTestKeys || vbState.equals("orange", true) || vbState.equals("red", true) || flashLocked == "0" -> CheckStatus.CRITICAL
            vbState.equals("yellow", true) -> CheckStatus.WARNING
            vbState.equals("green", true) -> CheckStatus.PASS
            else -> CheckStatus.INFO
        }
        val confidence = if (bootPropsUnavailable) EvidenceConfidence.HEURISTIC else EvidenceConfidence.CONFIRMED

        return AuditCheckItem(
            key = "verified_boot",
            category = CheckCategory.SYSTEM,
            status = status,
            weight = 12,
            rawValue = if (vbState != "n/a") "VB: ${vbState.uppercase(Locale.US)}" else tags.ifBlank { "unknown" },
            extraDetail = if (bootPropsUnavailable) {
                "tags=$tags • boot props unavailable (cannot prove locked bootloader)"
            } else {
                "tags=$tags • locked=$flashLocked"
            },
            settingsTarget = SettingsTarget.DEVICE_INFO,
            confidence = confidence,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "SystemAuditScanner",
                apiSource = "SystemProperties(ro.boot.verifiedbootstate, ro.boot.flash.locked) + Build.TAGS",
                rawKeyValue = "verifiedbootstate=$vbState; flash.locked=$flashLocked; Build.TAGS=$tags",
                readMethod = "android.os.SystemProperties.get + android.os.Build.TAGS",
                riskReasonRu = "Состояния orange/red, flash.locked=0 или сборка test-keys означают разблокированный загрузчик или неподписанную прошивку — возможен обход защиты ОС.",
                riskReasonEn = "orange/red boot states, flash.locked=0, or test-keys indicate an unlocked bootloader or unsigned firmware.",
                remediationStepsRu = "Используйте официальную подписанную прошивку производителя и держите загрузчик заблокированным. Проверить точное состояние можно через Play Integrity / Knox Attestation.",
                remediationStepsEn = "Run official signed OEM firmware with a locked bootloader. Authoritative verification requires Play Integrity or Knox Attestation.",
                intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.DEVICE_INFO),
                expectedSettingKey = "verifiedbootstate=green, flash.locked=1, tags=release-keys",
                adbCommand = "adb shell getprop ro.boot.verifiedbootstate && adb shell getprop ro.boot.flash.locked",
                limitationsRu = "На многих Android 12–16 устройствах SELinux скрывает ro.boot.* от обычных приложений — в таком случае нельзя доказать, что загрузчик заблокирован.",
                limitationsEn = "On modern Android builds SELinux hides ro.boot.* from unprivileged apps; missing properties cannot prove a locked bootloader."
            )
        )
    }

    private fun checkRootIndicators(): AuditCheckItem {
        val suspiciousPaths = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/su/bin/su",
            "/data/local/su",
            "/data/local/bin/su",
            "/data/local/xbin/su",
            "/system/app/Superuser.apk",
            "/system/app/Magisk.apk",
            "/sbin/magisk",
            "/data/adb/magisk",
            "/data/adb/ksu",
            "/data/adb/ap"
        )
        val hits = suspiciousPaths.filter { path ->
            runCatching { File(path).exists() }.getOrDefault(false)
        }
        return AuditCheckItem(
            key = "root_check",
            category = CheckCategory.SYSTEM,
            status = if (hits.isEmpty()) CheckStatus.PASS else CheckStatus.WARNING,
            weight = 14,
            rawValue = if (hits.isEmpty()) "CLEAN" else "${hits.size} MARKERS",
            extraDetail = if (hits.isEmpty()) {
                "No su/Magisk/KSU/APatch filesystem markers found"
            } else {
                "Heuristic markers (if root is intentional, verify permissions): ${hits.take(2).joinToString(", ")}"
            },
            settingsTarget = SettingsTarget.SECURITY_SETTINGS,
            confidence = EvidenceConfidence.HEURISTIC,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "SystemAuditScanner",
                apiSource = "Filesystem existence check (su, Magisk, KernelSU, APatch paths)",
                rawKeyValue = "checkedPaths=${suspiciousPaths.size}; hits=${hits.joinToString(", ").ifBlank { "none" }}",
                readMethod = "java.io.File.exists() without executing su",
                riskReasonRu = "Наличие su/Magisk/KernelSU/APatch означает, что приложения с root-правами способны обойти песочницу Android и читать данные других приложений.",
                riskReasonEn = "Presence of su/Magisk/KernelSU/APatch markers suggests root privileges exist, allowing authorized apps to bypass Android's sandbox.",
                remediationStepsRu = "Если вы не делали root намеренно — немедленно выполните сброс и перепрошейте официальную прошивку OEM. Если root осознанный — строго контролируйте список выданных прав в Magisk/KSU.",
                remediationStepsEn = "If root was not intentional, back up data and reflash official OEM firmware. If intentional, strictly audit granted root access.",
                intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.SECURITY_SETTINGS),
                expectedSettingKey = "0 root filesystem markers",
                limitationsRu = "Эвристика: современные Zygisk/DenyList/KernelSU-схемы способны скрывать файлы от unprivileged-приложений. Отсутствие маркеров не гарантирует отсутствие root.",
                limitationsEn = "Heuristic only: modern Magisk DenyList, Zygisk, or KernelSU can hide paths from unprivileged apps."
            )
        )
    }

    private fun checkSelinuxStatus(): AuditCheckItem {
        val bootProp = readSystemProperty("ro.boot.selinux").lowercase(Locale.US)
        val enforceFile = runCatching {
            val f = File("/sys/fs/selinux/enforce")
            if (f.exists() && f.canRead()) {
                f.bufferedReader().use { it.readLine()?.take(16)?.trim() }
            } else null
        }.getOrNull()

        val (status, value, detail, confidence) = when {
            enforceFile == "1" || bootProp == "enforcing" -> Quad(
                CheckStatus.PASS,
                "ENFORCING",
                if (enforceFile == "1") "/sys/fs/selinux/enforce=1" else "ro.boot.selinux=enforcing",
                EvidenceConfidence.CONFIRMED
            )
            enforceFile == "0" || bootProp == "permissive" -> Quad(
                CheckStatus.CRITICAL,
                "PERMISSIVE",
                "SELinux policy weakened",
                EvidenceConfidence.CONFIRMED
            )
            else -> Quad(
                CheckStatus.UNREADABLE,
                "RESTRICTED",
                "Hidden by Android SELinux sandbox (normal on Android 10+)",
                EvidenceConfidence.UNAVAILABLE
            )
        }
        return AuditCheckItem(
            key = "selinux_status",
            category = CheckCategory.SYSTEM,
            status = status,
            weight = 8,
            rawValue = value,
            extraDetail = detail,
            settingsTarget = SettingsTarget.DEVICE_INFO,
            confidence = confidence,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "SystemAuditScanner",
                apiSource = "/sys/fs/selinux/enforce + SystemProperties(ro.boot.selinux)",
                rawKeyValue = "enforceFile=${enforceFile ?: "unreadable"}; ro.boot.selinux=${bootProp.ifBlank { "unreadable" }}",
                readMethod = "File.readText + SystemProperties.get",
                riskReasonRu = "Режим SELinux Permissive отключает принудительную изоляцию процессов ядра и резко снижает стойкость системы к эксплойтам.",
                riskReasonEn = "SELinux Permissive disables mandatory kernel access control enforcement, sharply lowering resistance to exploits.",
                remediationStepsRu = "На стоковой прошивке SELinux всегда Enforcing. Если видите Permissive — проверьте целостность прошивки.",
                remediationStepsEn = "Stock firmware keeps SELinux Enforcing. If Permissive is reported, inspect firmware integrity.",
                intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.DEVICE_INFO),
                expectedSettingKey = "SELinux=Enforcing (1)",
                adbCommand = "adb shell getenforce",
                limitationsRu = "На Android 10+ сама политика SELinux блокирует чтение /sys/fs/selinux/enforce из обычных приложений — статус RESTRICTED является нормой.",
                limitationsEn = "On Android 10+ SELinux intentionally blocks untrusted apps from reading /sys/fs/selinux/enforce; RESTRICTED is expected."
            )
        )
    }

    private fun checkStorageEncryption(): AuditCheckItem {
        val encStatus = runCatching {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            dpm?.storageEncryptionStatus ?: DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED
        }.getOrDefault(DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED)

        val (status, value, detail) = when (encStatus) {
            DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER -> Triple(CheckStatus.PASS, "FILE-BASED (FBE)", "Per-user hardware encryption active")
            DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE -> Triple(CheckStatus.PASS, "ENCRYPTED", "Full storage encryption active")
            DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_DEFAULT_KEY -> Triple(CheckStatus.WARNING, "DEFAULT KEY", "Encrypted with default key — set a strong screen lock")
            DevicePolicyManager.ENCRYPTION_STATUS_INACTIVE -> Triple(CheckStatus.CRITICAL, "UNENCRYPTED", "Device storage is not encrypted")
            else -> Triple(CheckStatus.UNREADABLE, "UNKNOWN", "Status code=$encStatus")
        }
        return AuditCheckItem(
            key = "storage_encryption",
            category = CheckCategory.ENCRYPTION,
            status = status,
            weight = 10,
            rawValue = value,
            extraDetail = detail,
            settingsTarget = SettingsTarget.SECURITY_SETTINGS,
            confidence = if (status == CheckStatus.UNREADABLE) EvidenceConfidence.UNAVAILABLE else EvidenceConfidence.CONFIRMED,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "SystemAuditScanner",
                apiSource = "DevicePolicyManager.getStorageEncryptionStatus()",
                rawKeyValue = "storageEncryptionStatus=$encStatus ($value)",
                readMethod = "Context.DEVICE_POLICY_SERVICE",
                riskReasonRu = "Без шифрования (или с ключом по умолчанию) данные на накопителе могут быть извлечены физически при утере телефона.",
                riskReasonEn = "Without strong storage encryption (or with a default key), data on flash storage is exposed after theft or loss.",
                remediationStepsRu = "Установите надёжный PIN/пароль экрана и убедитесь в активном шифровании: Настройки → Безопасность и конфиденциальность.",
                remediationStepsEn = "Set a strong screen lock PIN/password and verify encryption under Settings → Security & privacy.",
                intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.SECURITY_SETTINGS),
                expectedSettingKey = "ENCRYPTION_STATUS_ACTIVE_PER_USER (5)",
                limitationsRu = "Не проверяет силу криптоключа, а лишь статус, возвращаемый DevicePolicyManager.",
                limitationsEn = "Reports only DevicePolicyManager status, not key derivation parameters."
            )
        )
    }

    private fun checkFridaIndicators(includeSocketProbes: Boolean): AuditCheckItem {
        val mappedLibs = runCatching {
            val f = File("/proc/self/maps")
            if (!f.canRead()) return@runCatching emptyList()
            val hits = mutableListOf<String>()
            f.useLines { lines ->
                lines.take(1500).forEach { line ->
                    if (line.contains("frida-agent", ignoreCase = true) ||
                        line.contains("frida-gadget", ignoreCase = true) ||
                        line.contains("xposedbridge", ignoreCase = true) ||
                        line.contains("libsubstrate", ignoreCase = true)
                    ) {
                        hits.add(line.substringAfterLast('/'))
                    }
                }
            }
            hits.distinct()
        }.getOrDefault(emptyList())

        val fridaPortsOpen = if (includeSocketProbes) {
            listOf(27042, 27043).filter { port ->
                runCatching {
                    Socket().use { s ->
                        s.connect(InetSocketAddress("127.0.0.1", port), 50)
                        true
                    }
                }.getOrDefault(false)
            }
        } else emptyList()

        val hitSummary = buildList {
            if (mappedLibs.isNotEmpty()) add("maps=${mappedLibs.take(2).joinToString(",")}")
            if (fridaPortsOpen.isNotEmpty()) add("localhost:${fridaPortsOpen.joinToString(",")}")
        }

        return AuditCheckItem(
            key = "frida_check",
            category = CheckCategory.SYSTEM,
            status = if (hitSummary.isEmpty()) CheckStatus.PASS else CheckStatus.WARNING,
            weight = 8,
            rawValue = if (hitSummary.isEmpty()) "CLEAN" else "HOOK SIGNAL",
            extraDetail = if (hitSummary.isEmpty()) {
                if (includeSocketProbes) "No Frida/Xposed indicators in process maps or ports 27042/27043"
                else "Process maps clean (port probe runs on manual scan)"
            } else {
                "Heuristic instrumentation signal: ${hitSummary.joinToString(" • ")}"
            },
            settingsTarget = SettingsTarget.SECURITY_SETTINGS,
            confidence = EvidenceConfidence.HEURISTIC,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "SystemAuditScanner",
                apiSource = "/proc/self/maps + loopback TCP 127.0.0.1:{27042,27043}",
                rawKeyValue = "mapsHits=${mappedLibs.joinToString(",").ifBlank { "none" }}; openPorts=${fridaPortsOpen.joinToString(",").ifBlank { "none" }}; socketProbe=$includeSocketProbes",
                readMethod = "Local memory map scan + Socket.connect(127.0.0.1)",
                riskReasonRu = "Сигнатуры Frida/Xposed/Substrate говорят о динамическом перехвате API внутри процесса — риск утечки данных или вмешательства в работу приложений.",
                riskReasonEn = "Frida/Xposed/Substrate markers suggest runtime hooking frameworks capable of intercepting app memory and credentials.",
                remediationStepsRu = "Если вы не проводите реверс-анализ/разработку, остановите соответствующие демоны, проверьте установленные модули Xposed/LSPosed и перезагрузите устройство.",
                remediationStepsEn = "Unless actively debugging/researching, stop instrumentation daemons, audit LSPosed/Xposed modules, and reboot.",
                intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.SECURITY_SETTINGS),
                expectedSettingKey = "0 instrumentation libs & ports 27042/27043 closed",
                limitationsRu = "Эвристика: переименованные сборки Frida или нестандартные порты обходят данную проверку.",
                limitationsEn = "Heuristic only: renamed Frida binaries or custom ports bypass this signal."
            )
        )
    }

    private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)

    private fun readDevFlags(): Triple<Int?, Int?, Int?> {
        val devEnabled = runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED)
        }.getOrNull()
        val adbGlobal = runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED)
        }.getOrNull()
        val adbSecure = runCatching {
            @Suppress("DEPRECATION")
            Settings.Secure.getInt(context.contentResolver, Settings.Secure.ADB_ENABLED)
        }.getOrNull()
        return Triple(devEnabled, adbGlobal, adbSecure)
    }

    private fun checkDeveloperOptions(): AuditCheckItem {
        val (devEnabled, adbGlobal, adbSecure) = readDevFlags()
        val isDevOn = devEnabled == 1
        val isAdbOn = adbGlobal == 1 || adbSecure == 1
        val mismatch = !isDevOn && isAdbOn

        val status = when {
            mismatch -> CheckStatus.WARNING
            isDevOn -> CheckStatus.WARNING
            else -> CheckStatus.PASS
        }
        val rawValue = when {
            mismatch -> "OFF (ADB STILL ON!)"
            isDevOn -> "ENABLED"
            else -> "OFF"
        }
        val detail = "dev_settings=${devEnabled ?: "n/a"} • global.adb_enabled=${adbGlobal ?: "n/a"} • secure.adb_enabled=${adbSecure ?: "n/a"}" +
            if (mismatch) " • mismatch detected" else ""

        return AuditCheckItem(
            key = "dev_options",
            category = CheckCategory.DEVELOPER,
            status = status,
            weight = 6,
            rawValue = rawValue,
            extraDetail = detail,
            settingsTarget = SettingsTarget.DEVELOPER_OPTIONS,
            confidence = EvidenceConfidence.CONFIRMED,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "SystemAuditScanner",
                apiSource = "Settings.Global(DEVELOPMENT_SETTINGS_ENABLED, ADB_ENABLED) + Settings.Secure(ADB_ENABLED)",
                rawKeyValue = "Global.development_settings_enabled=${devEnabled ?: "n/a"}; Global.adb_enabled=${adbGlobal ?: "n/a"}; Secure.adb_enabled=${adbSecure ?: "n/a"}; mismatch=$mismatch",
                readMethod = "ContentResolver Settings.Global.getInt + Settings.Secure.getInt",
                riskReasonRu = if (mismatch) {
                    "ПРОТИВОРЕЧИЕ: меню «Для разработчиков» скрыто (development_settings_enabled=0), но флаг ADB остаётся включён (adb_enabled=1). Такое бывает, если скрыть меню разработчика, не выключив сперва тумблер отладки по USB, либо из-за особенностей OEM-прошивки/переключения профилей."
                } else {
                    "Включённое меню «Для разработчиков» упрощает случайную активацию USB/Wi-Fi отладки, фиктивных координат и отладочных оверлеев."
                },
                riskReasonEn = if (mismatch) {
                    "CONTRADICTION: Developer options UI is hidden (development_settings_enabled=0), yet ADB remains enabled (adb_enabled=1). This commonly happens when toggling Developer options off without first disabling USB debugging, or due to OEM quirks."
                } else {
                    "Enabled Developer options increases the risk of accidentally leaving USB/Wi-Fi debugging, mock locations, or overlays active."
                },
                remediationStepsRu = if (mismatch) {
                    "1) Временно снова откройте меню разработчика (7 нажатий на «Номер сборки»).\n2) Отключите «Отладка по USB» (и «Беспроводная отладка»).\n3) Нажмите «Отозвать разрешения для отладки по USB».\n4) После этого выключите само меню «Для разработчиков»."
                } else {
                    "Настройки → Для разработчиков → переключите главный тумблер в «Выкл» (предварительно отключив USB/Wi-Fi отладку)."
                },
                remediationStepsEn = if (mismatch) {
                    "1) Re-enable Developer options temporarily (tap Build number 7 times).\n2) Turn OFF USB debugging (and Wireless debugging).\n3) Tap 'Revoke USB debugging authorizations'.\n4) Then disable Developer options."
                } else {
                    "Settings → Developer options → toggle off (after disabling USB/Wireless debugging first)."
                },
                intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.DEVELOPER_OPTIONS),
                expectedSettingKey = "development_settings_enabled=0 AND adb_enabled=0",
                adbCommand = "adb shell settings put global adb_enabled 0 && adb shell settings put global development_settings_enabled 0",
                limitationsRu = "Android хранит флаги development_settings_enabled и adb_enabled раздельно — выключение первого не всегда обнуляет второй на всех OEM.",
                limitationsEn = "Android stores development_settings_enabled and adb_enabled separately; disabling the menu does not always clear adb_enabled on every OEM."
            )
        )
    }

    private fun checkUsbDebugging(): AuditCheckItem {
        val (devEnabled, adbGlobal, adbSecure) = readDevFlags()
        val isDevOn = devEnabled == 1
        val isAdbOn = adbGlobal == 1 || adbSecure == 1
        val mismatch = !isDevOn && isAdbOn

        val detail = buildString {
            append("Global.adb_enabled=${adbGlobal ?: "n/a"} • Secure.adb_enabled=${adbSecure ?: "n/a"} • dev=${devEnabled ?: "n/a"}")
            if (mismatch) append(" • Dev Options OFF while ADB remains ON!")
        }

        return AuditCheckItem(
            key = "usb_debugging",
            category = CheckCategory.DEVELOPER,
            status = if (isAdbOn) CheckStatus.CRITICAL else CheckStatus.PASS,
            weight = 12,
            rawValue = if (isAdbOn) "ADB ACTIVE" else "OFF",
            extraDetail = detail,
            settingsTarget = SettingsTarget.DEVELOPER_OPTIONS,
            confidence = EvidenceConfidence.CONFIRMED,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "SystemAuditScanner",
                apiSource = "Settings.Global.ADB_ENABLED + Settings.Secure.ADB_ENABLED + Settings.Global.DEVELOPMENT_SETTINGS_ENABLED",
                rawKeyValue = "Global.adb_enabled=${adbGlobal ?: "n/a"}; Secure.adb_enabled=${adbSecure ?: "n/a"}; Global.development_settings_enabled=${devEnabled ?: "n/a"}; devOffWhileAdbOn=$mismatch",
                readMethod = "ContentResolver Settings.Global.getInt + Settings.Secure.getInt (cross-checked)",
                riskReasonRu = if (mismatch) {
                    "Активный ADB при скрытом меню «Для разработчиков» — реальный риск: при подключении к доверенному ПК (или через забытые ключи adb_keys) возможен запуск shell-команд, установка APK и чтение логов. Встречается после скрытия меню разработчика без предварительного выключения отладки или из-за бага/режима OEM."
                } else {
                    "Активная отладка по USB позволяет выполнять shell-команды, устанавливать APK и читать системные логи с любого авторизованного компьютера (атака juice jacking / украденный ноутбук)."
                },
                riskReasonEn = if (mismatch) {
                    "ADB is active even though Developer options is hidden: previously authorized computers (or OEM service state) can run shell commands, sideload APKs, and read logs."
                } else {
                    "Active USB debugging allows authorized hosts to run shell commands, install APKs, and read logs over USB."
                },
                remediationStepsRu = "1) Настройки → Для разработчиков (если скрыто — «Сведения о ПО» → 7 нажатий на «Номер сборки»).\n2) Отключите «Отладка по USB».\n3) Нажмите «Отозвать разрешения для отладки по USB».\n4) Выключите меню «Для разработчиков».",
                remediationStepsEn = "1) Settings → Developer options (if hidden: About phone → tap Build number 7x).\n2) Turn OFF USB debugging.\n3) Tap 'Revoke USB debugging authorizations'.\n4) Disable Developer options.",
                intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.DEVELOPER_OPTIONS),
                expectedSettingKey = "Settings.Global.adb_enabled=0",
                adbCommand = "adb shell settings put global adb_enabled 0",
                limitationsRu = "Приложение не видит список авторизованных RSA-ключей в /data/misc/adb/adb_keys (нужен root) и не может отличить активную USB-сессию от режима ожидания.",
                limitationsEn = "Unprivileged apps cannot read authorized RSA keys in /data/misc/adb/adb_keys or distinguish an active cable session from armed standby."
            )
        )
    }

    private fun checkWifiDebugging(includeSocketProbes: Boolean): AuditCheckItem {
        val adbWifi = runCatching {
            Settings.Global.getInt(context.contentResolver, "adb_wifi_enabled", 0)
        }.getOrNull()
        val legacyWifiDebug = runCatching {
            Settings.Global.getInt(context.contentResolver, "wifi_debug_enabled", 0)
        }.getOrNull()
        val tcpPortProp = readSystemProperty("service.adb.tcp.port").ifBlank { "n/a" }
        val tcp5555 = if (includeSocketProbes) {
            runCatching {
                Socket().use { s ->
                    s.connect(InetSocketAddress("127.0.0.1", 5555), 50)
                    true
                }
            }.getOrDefault(false)
        } else false

        val flagEnabled = adbWifi == 1 || legacyWifiDebug == 1 || (tcpPortProp.toIntOrNull() ?: -1) > 0
        val status = when {
            flagEnabled && tcp5555 -> CheckStatus.CRITICAL
            flagEnabled || tcp5555 -> CheckStatus.WARNING
            else -> CheckStatus.PASS
        }
        return AuditCheckItem(
            key = "wifi_debugging",
            category = CheckCategory.DEVELOPER,
            status = status,
            weight = 10,
            rawValue = when {
                flagEnabled && tcp5555 -> "ADB TCP :5555"
                tcp5555 -> "PORT 5555 OPEN"
                flagEnabled -> "WI-FI ADB ON"
                else -> "OFF"
            },
            extraDetail = "adb_wifi_enabled=${adbWifi ?: "n/a"} • wifi_debug_enabled=${legacyWifiDebug ?: "n/a"} • tcp.port=$tcpPortProp" +
                if (includeSocketProbes) " • 127.0.0.1:5555=${if (tcp5555) "open" else "closed"}" else " (socket probe on manual scan)",
            settingsTarget = SettingsTarget.DEVELOPER_OPTIONS,
            confidence = EvidenceConfidence.CONFIRMED,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "SystemAuditScanner",
                apiSource = "Settings.Global(adb_wifi_enabled, wifi_debug_enabled) + SystemProperties(service.adb.tcp.port) + TCP 127.0.0.1:5555",
                rawKeyValue = "adb_wifi_enabled=${adbWifi ?: "n/a"}; wifi_debug_enabled=${legacyWifiDebug ?: "n/a"}; service.adb.tcp.port=$tcpPortProp; loopback5555=$tcp5555",
                readMethod = "Settings.Global.getInt + SystemProperties.get + Socket.connect(127.0.0.1:5555)",
                riskReasonRu = "Беспроводная отладка и открытый порт 5555 открывают доступ к ADB по локальной сети Wi-Fi (или через другие локальные процессы), позволяя перехватить управление устройством.",
                riskReasonEn = "Wireless debugging and TCP port 5555 expose ADB over Wi-Fi (or local loopback), greatly widening the remote and local attack surface.",
                remediationStepsRu = "1) Настройки → Для разработчиков → Беспроводная отладка → Выкл (также удалите сопряжённые устройства).\n2) Если открыт порт 5555: подключите телефон к ПК и выполните `adb disconnect && adb usb`.\n3) На Android 11+ отладка по Wi-Fi использует случайный порт сопряжения — обязательно выключайте именно тумблер беспроводной отладки.",
                remediationStepsEn = "1) Settings → Developer options → Wireless debugging → Off (and forget paired devices).\n2) If port 5555 is open: run `adb disconnect && adb usb` from your PC to return ADB to USB mode.\n3) On Android 11+ wireless debugging uses a dynamic pairing port, so always disable the toggle directly.",
                intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.DEVELOPER_OPTIONS),
                expectedSettingKey = "adb_wifi_enabled=0, wifi_debug_enabled=0, 127.0.0.1:5555 closed",
                adbCommand = "adb disconnect && adb usb && adb shell settings put global adb_wifi_enabled 0",
                limitationsRu = "Проверка сокета строго loopback (127.0.0.1:5555). Динамические порты Android 11+ (например 37xxx–46xxx) не перебираются; владелец сокета скрыт SELinux.",
                limitationsEn = "Socket probe checks strictly 127.0.0.1:5555 loopback. Dynamic Android 11+ pairing ports are not scanned, and SELinux hides the owning PID."
            )
        )
    }

    private fun checkPackageVerifier(): AuditCheckItem {
        val verifierEnable = runCatching {
            Settings.Global.getInt(context.contentResolver, "package_verifier_enable")
        }.getOrNull()
        val verifyAdb = runCatching {
            Settings.Global.getInt(context.contentResolver, "verifier_verify_adb_installs")
        }.getOrNull()
        val consent = runCatching {
            Settings.Global.getInt(context.contentResolver, "package_verifier_user_consent")
        }.getOrNull()
        val legacyNonMarket = runCatching {
            @Suppress("DEPRECATION")
            Settings.Secure.getInt(context.contentResolver, Settings.Secure.INSTALL_NON_MARKET_APPS)
        }.getOrNull()
        val selfCanInstall = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) context.packageManager.canRequestPackageInstalls() else null
        }.getOrNull()

        val enabled = (verifierEnable ?: 1) != 0 && (verifyAdb ?: 1) != 0
        val detail = "verifier=${verifierEnable ?: "n/a"} • verify_adb=${verifyAdb ?: "n/a"} • consent=${consent ?: "n/a"} • legacyNonMarket=${legacyNonMarket ?: "n/a"}"

        return AuditCheckItem(
            key = "package_verifier",
            category = CheckCategory.SYSTEM,
            status = if (verifierEnable == 0) CheckStatus.WARNING else if (enabled) CheckStatus.PASS else CheckStatus.INFO,
            weight = 6,
            rawValue = when {
                verifierEnable == 0 -> "DISABLED"
                verifyAdb == 0 -> "ADB SKIP"
                else -> "FLAG ON (HEURISTIC)"
            },
            extraDetail = "Legacy flag only — live Play Protect status is not exposed by public API • $detail",
            settingsTarget = SettingsTarget.SECURITY_SETTINGS,
            confidence = EvidenceConfidence.HEURISTIC,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "SystemAuditScanner",
                apiSource = "Settings.Global(package_verifier_enable, verifier_verify_adb_installs, package_verifier_user_consent) + Settings.Secure(install_non_market_apps) + canRequestPackageInstalls()",
                rawKeyValue = "package_verifier_enable=${verifierEnable ?: "n/a"}; verifier_verify_adb_installs=${verifyAdb ?: "n/a"}; package_verifier_user_consent=${consent ?: "n/a"}; install_non_market_apps=${legacyNonMarket ?: "n/a"}; selfCanInstall=${selfCanInstall ?: "n/a"}",
                readMethod = "ContentResolver Settings.Global/Secure + PackageManager.canRequestPackageInstalls",
                riskReasonRu = "Отключение проверки пакетов или установки через ADB снижает базовую защиту от вредоносных APK. Это НЕ прямой статус Google Play Protect — публичного API для живого статуса Play Protect нет.",
                riskReasonEn = "Disabling package verification or ADB install checks lowers baseline protection against malicious APKs. Note this is a HEURISTIC legacy signal — Google Play Protect live status has no public API.",
                remediationStepsRu = "1) Откройте Google Play → иконка профиля → Play Защита (Play Protect) → шестерёнка → включите «Сканировать приложения с помощью Play Защиты».\n2) Также проверьте «Для разработчиков → Проверять приложения через USB».",
                remediationStepsEn = "1) Open Google Play → profile icon → Play Protect → Settings gear → enable 'Scan apps with Play Protect'.\n2) Also verify 'Verify apps over USB' inside Developer options.",
                intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.SECURITY_SETTINGS),
                expectedSettingKey = "package_verifier_enable=1, verifier_verify_adb_installs=1",
                adbCommand = "adb shell settings put global package_verifier_enable 1 && adb shell settings put global verifier_verify_adb_installs 1",
                limitationsRu = "ЭВРИСТИКА: Google не предоставляет публичный API для чтения фактического статуса Play Protect и списка приложений с выданным «Установка неизвестных приложений». Скан видит только legacy-флаги настроек и собственный статус canRequestPackageInstalls().",
                limitationsEn = "HEURISTIC: No public Android API exposes live Play Protect state or other apps' 'Install unknown apps' toggles. Only legacy Settings flags and this app's own canRequestPackageInstalls() are readable."
            )
        )
    }

    private fun checkStayAwake(): AuditCheckItem {
        val flag = runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.STAY_ON_WHILE_PLUGGED_IN, 0)
        }.getOrDefault(0)
        return AuditCheckItem(
            key = "stay_awake",
            category = CheckCategory.DEVELOPER,
            status = if (flag == 0) CheckStatus.PASS else CheckStatus.WARNING,
            weight = 4,
            rawValue = if (flag == 0) "OFF" else "ON ($flag)",
            extraDetail = "stay_on_while_plugged_in=$flag",
            settingsTarget = SettingsTarget.DEVELOPER_OPTIONS,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "SystemAuditScanner",
                apiSource = "Settings.Global.STAY_ON_WHILE_PLUGGED_IN",
                rawKeyValue = "stay_on_while_plugged_in=$flag",
                readMethod = "ContentResolver Settings.Global.getInt",
                riskReasonRu = "Когда экран не гаснет на зарядке, разблокированное устройство остаётся открытым для физического доступа и подглядывания.",
                riskReasonEn = "Keeping the screen awake while charging leaves an unlocked phone exposed to shoulder surfing and physical access.",
                remediationStepsRu = "Настройки → Для разработчиков → «Не выключать экран» → Выкл.",
                remediationStepsEn = "Settings → Developer options → Stay awake → Off.",
                intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.DEVELOPER_OPTIONS),
                expectedSettingKey = "stay_on_while_plugged_in=0",
                adbCommand = "adb shell settings put global stay_on_while_plugged_in 0",
                limitationsRu = "Проверка касается только системного флага разработчика; тайм-аут экрана отдельно не проверяется.",
                limitationsEn = "Checks only the developer stay-awake bitmask; regular screen timeout is not evaluated."
            )
        )
    }

    private fun checkDeviceEnvironment(identity: DeviceIdentity): AuditCheckItem {
        return AuditCheckItem(
            key = "device_env",
            category = CheckCategory.SYSTEM,
            status = if (identity.isEmulator) CheckStatus.INFO else CheckStatus.PASS,
            weight = 0,
            rawValue = if (identity.isEmulator) "EMULATOR" else "PHYSICAL",
            extraDetail = identity.displayLabel,
            settingsTarget = SettingsTarget.DEVICE_INFO,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "SystemAuditScanner",
                apiSource = "Build.FINGERPRINT, Build.MODEL, Build.HARDWARE, Build.MANUFACTURER",
                rawKeyValue = "manufacturer=${identity.manufacturer}; model=${identity.model}; device=${identity.device}; isEmulator=${identity.isEmulator}; isS25Ultra=${identity.isS25Ultra}",
                readMethod = "android.os.Build fields",
                riskReasonRu = "Информационный маркер среды: на эмуляторе часть аппаратных проверок (StrongBox, Knox, биометрия) недоступна.",
                riskReasonEn = "Informational marker: emulators lack physical hardware modules such as StrongBox, Knox Vault, and real biometrics.",
                remediationStepsRu = "Для финальной проверки безопасности всегда запускайте скан на реальном устройстве.",
                remediationStepsEn = "Run final security audits on a physical device for accurate hardware checks.",
                intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.DEVICE_INFO),
                expectedSettingKey = "Physical device",
                limitationsRu = "Эвристика по строкам Build.*.",
                limitationsEn = "Heuristic based on Build.* strings."
            )
        )
    }

    private fun readSystemProperty(key: String): String {
        val method = SYSTEM_PROP_GET_METHOD ?: return ""
        return runCatching {
            (method.invoke(null, key, "") as? String).orEmpty()
        }.getOrDefault("")
    }

    companion object {
        private val KEYSTORE_LOCK = Any()
        private val PATCH_DATE_FMT = object : ThreadLocal<SimpleDateFormat>() {
            override fun initialValue(): SimpleDateFormat =
                SimpleDateFormat("yyyy-MM-dd", Locale.US).apply { isLenient = false }
        }
        private val SYSTEM_PROP_GET_METHOD by lazy {
            runCatching {
                Class.forName("android.os.SystemProperties")
                    .getMethod("get", String::class.java, String::class.java)
            }.getOrNull()
        }
    }
}
