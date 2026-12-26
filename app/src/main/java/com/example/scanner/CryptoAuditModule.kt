package com.example.scanner

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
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
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.security.KeyStore
import java.security.SecureRandom
import java.util.zip.ZipInputStream
import javax.crypto.KeyGenerator
import javax.crypto.SecretKeyFactory
import javax.net.ssl.SSLContext

/**
 * Pure-Kotlin read-only static crypto marker inspector for APK/DEX streams.
 * Never executes code and always classifies byte-marker hits as HEURISTIC.
 */
object CryptoStaticInspector {
    data class MarkerRule(
        val id: String,
        val token: String,
        val severity: String,
        val reasonRu: String,
        val reasonEn: String
    )

    val WEAK_MARKERS: List<MarkerRule> = listOf(
        MarkerRule("AES_ECB", "AES/ECB", "CRITICAL", "Режим ECB сохраняет паттерны открытого текста (одинаковый блок -> одинаковый шифротекст).", "ECB mode preserves plaintext patterns (identical blocks yield identical ciphertext)."),
        MarkerRule("DES_CIPHER", "DES/ECB", "CRITICAL", "DES (56 бит) полностью взламывается перебором.", "DES (56-bit) is trivially brute-forceable."),
        MarkerRule("DESEDE", "DESede", "WARNING", "3DES (Triple DES) устарел и медленный; рекомендуется AES-256-GCM.", "3DES is deprecated and slow; prefer AES-256-GCM."),
        MarkerRule("RC4_CIPHER", "RC4", "CRITICAL", "RC4 криптографически сломан (смещения потоков ключевых байтов).", "RC4 is cryptographically broken due to keystream biases."),
        MarkerRule("SHA1PRNG", "SHA1PRNG", "WARNING", "Явный SHA1PRNG устарел и предсказуем на старых Android.", "Explicit SHA1PRNG is deprecated and predictable on older Android versions."),
        MarkerRule("CLEARTEXT_XML", "cleartextTrafficPermitted=\"true\"", "WARNING", "Разрешён открытый HTTP-трафик в network_security_config.", "Cleartext HTTP traffic is permitted in network_security_config."),
        MarkerRule("MD5_DIGEST", "MessageDigest.getInstance(\"MD5\")", "WARNING", "MD5 уязвим к коллизиям и не подходит для безопасности/подписей.", "MD5 is collision-broken and unsafe for security or signatures."),
        MarkerRule("ALLOW_ALL_HOST", "ALLOW_ALL_HOSTNAME_VERIFIER", "CRITICAL", "Отключена проверка имени хоста TLS (полный риск MITM).", "TLS hostname verification disabled (critical MITM risk).")
    )

    private val QUICK_BYTE_PATTERNS: List<Pair<String, ByteArray>> = listOf(
        "AES/ECB" to "AES/ECB".toByteArray(Charsets.US_ASCII),
        "DES/ECB" to "DES/ECB".toByteArray(Charsets.US_ASCII),
        "DESede" to "DESede".toByteArray(Charsets.US_ASCII),
        "ARCFOUR/RC4" to "ARCFOUR".toByteArray(Charsets.US_ASCII),
        "SHA1PRNG" to "SHA1PRNG".toByteArray(Charsets.US_ASCII),
        "ALLOW_ALL_HOSTNAME_VERIFIER" to "ALLOW_ALL_HOSTNAME_VERIFIER".toByteArray(Charsets.US_ASCII),
        "cleartextTrafficPermitted" to "cleartextTrafficPermitted".toByteArray(Charsets.US_ASCII)
    )

    fun scanBytesForMarkers(bytes: ByteArray): List<String> {
        val hits = LinkedHashSet<String>()
        for ((label, pat) in QUICK_BYTE_PATTERNS) {
            if (indexOfBytes(bytes, pat) >= 0) hits.add(label)
        }
        val textSample = if (bytes.size <= 512_000) String(bytes, Charsets.ISO_8859_1) else ""
        if (textSample.isNotEmpty()) {
            for (rule in WEAK_MARKERS) {
                if (textSample.contains(rule.token, ignoreCase = false)) {
                    hits.add("${rule.id}:${rule.token}")
                }
            }
        }
        return hits.toList()
    }

    fun inspectApkCryptoMarkers(streamProvider: () -> InputStream, maxBytesPerEntry: Int = 512_000): List<String> {
        val hits = LinkedHashSet<String>()
        runCatching {
            streamProvider().use { raw ->
                ZipInputStream(raw).use { zis ->
                    var scanned = 0
                    var entry = zis.nextEntry
                    while (entry != null && scanned < 6) {
                        val name = entry.name.lowercase()
                        if (!entry.isDirectory && (name.endsWith(".dex") || name.endsWith("network_security_config.xml"))) {
                            val baos = ByteArrayOutputStream()
                            val buf = ByteArray(8192)
                            var total = 0
                            while (total < maxBytesPerEntry) {
                                val r = zis.read(buf, 0, minOf(buf.size, maxBytesPerEntry - total))
                                if (r <= 0) break
                                baos.write(buf, 0, r)
                                total += r
                            }
                            hits.addAll(scanBytesForMarkers(baos.toByteArray()))
                            scanned++
                        }
                        zis.closeEntry()
                        entry = zis.nextEntry
                    }
                }
            }
        }
        return hits.toList()
    }

    private fun indexOfBytes(haystack: ByteArray, needle: ByteArray): Int {
        if (needle.isEmpty() || haystack.size < needle.size) return -1
        val limit = haystack.size - needle.size
        outer@ for (i in 0..limit) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return i
        }
        return -1
    }
}

/**
 * Local-only defensive cryptography auditor.
 * Checks device Android Keystore hardware level, SecureRandom provider,
 * default TLS protocol/cipher policy, and self-app hardening.
 */
class CryptoAuditModule(private val context: Context) : ScanModule {

    override val id: String = ScanEngine.MODULE_CRYPTO
    override val category: CheckCategory = CheckCategory.CRYPTO
    override val supportedModes: Set<ScanMode> = setOf(ScanMode.STANDARD, ScanMode.DEEP)
    override val estimatedBudgetMs: Long = 1600L
    override val dispatcher: CoroutineDispatcher = Dispatchers.IO

    override suspend fun run(context: ScanContext): ModuleResult {
        val startNs = System.nanoTime()
        val items = mutableListOf<AuditCheckItem>()
        items.add(checkKeystoreSecurityLevel())
        items.add(checkSecureRandomProvider())
        items.add(checkTlsDefaults())
        items.add(checkSelfCryptoAndBackupPosture())
        if (context.mode == ScanMode.DEEP) {
            items.add(checkInstalledAppsCryptoHeuristics())
        }
        return ModuleResult(
            moduleId = id,
            items = items,
            durationMs = (System.nanoTime() - startNs) / 1_000_000L
        )
    }

    private fun checkKeystoreSecurityLevel(): AuditCheckItem {
        val alias = "tg_keystore_probe_ephemeral"
        var level = "UNAVAILABLE"
        var strongBoxTried = false
        var insideHw = false
        var errMsg = ""
        try {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            val builder = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)

            val spec = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                strongBoxTried = true
                try {
                    keyGen.setIsStrongBoxCompat(builder, true)
                    builder.build()
                } catch (_: Throwable) {
                    builder.build()
                }
            } else {
                builder.build()
            }

            val secretKey = try {
                keyGen.init(spec)
                keyGen.generateKey()
            } catch (_: Throwable) {
                // StrongBox unavailable fallback to TEE/default Keystore
                val fallback = KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .setRandomizedEncryptionRequired(true)
                    .build()
                keyGen.init(fallback)
                keyGen.generateKey()
            }

            val factory = SecretKeyFactory.getInstance(secretKey.algorithm, "AndroidKeyStore")
            val info = factory.getKeySpec(secretKey, KeyInfo::class.java) as? KeyInfo
                ?: error("AndroidKeyStore returned non-KeyInfo spec")
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                level = when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> "STRONGBOX"
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TRUSTED_ENVIRONMENT"
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> "SOFTWARE"
                    KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "UNKNOWN_SECURE"
                    else -> "UNKNOWN(${info.securityLevel})"
                }
                insideHw = level == "STRONGBOX" || level == "TRUSTED_ENVIRONMENT" || level == "UNKNOWN_SECURE"
            } else {
                @Suppress("DEPRECATION")
                insideHw = info.isInsideSecureHardware
                level = if (insideHw) "SECURE_HARDWARE" else "SOFTWARE"
            }
            runCatching { ks.deleteEntry(alias) }
        } catch (t: Throwable) {
            errMsg = t.javaClass.simpleName
        }

        val status = when (level) {
            "STRONGBOX", "TRUSTED_ENVIRONMENT", "SECURE_HARDWARE", "UNKNOWN_SECURE" -> CheckStatus.PASS
            "SOFTWARE" -> CheckStatus.WARNING
            else -> CheckStatus.UNREADABLE
        }
        return AuditCheckItem(
            key = "crypto_keystore_level",
            category = CheckCategory.CRYPTO,
            status = status,
            weight = if (status == CheckStatus.UNREADABLE) 0 else 10,
            rawValue = level,
            extraDetail = "AES-256-GCM • randomizedIV=true • strongBoxTried=$strongBoxTried${if (errMsg.isNotBlank()) " • err=$errMsg" else ""}",
            settingsTarget = SettingsTarget.SECURITY_SETTINGS,
            confidence = if (status == CheckStatus.UNREADABLE) EvidenceConfidence.UNAVAILABLE else EvidenceConfidence.CONFIRMED,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "KeystoreConfigScanner",
                apiSource = "AndroidKeyStore + KeyGenParameterSpec + KeyInfo.getSecurityLevel() (API 31+)",
                rawKeyValue = "securityLevel=$level; insideSecureHardware=$insideHw; strongBoxTried=$strongBoxTried; blockMode=GCM; padding=NONE; keySize=256; randomizedEncryption=true",
                readMethod = "Ephemeral AES-256-GCM key generation in AndroidKeyStore, inspected via KeyInfo, then deleted",
                riskReasonRu = "Keystore защищает ключи от извлечения (non-extractability), но НЕ от использования (non-usability) скомпрометированным кодом внутри процесса/Frida. Программный Keystore (SOFTWARE) слабее TEE/StrongBox.",
                riskReasonEn = "Android Keystore guarantees non-extractability, NOT non-usability if the app process is hooked (e.g., Frida). SOFTWARE-backed keys are weaker than TEE/StrongBox.",
                remediationStepsRu = "На устройствах с TEE/StrongBox приложения должны использовать `setRandomizedEncryptionRequired(true)`, `setUserAuthenticationRequired(true)` для платежей и корректный fallback при StrongBoxUnavailableException.",
                remediationStepsEn = "Apps should enable `setRandomizedEncryptionRequired(true)`, `setUserAuthenticationRequired(true)` for payments, and handle StrongBoxUnavailableException cleanly.",
                expectedSettingKey = "KeyInfo.securityLevel in [TRUSTED_ENVIRONMENT, STRONGBOX]",
                limitationsRu = "Проверяется Keystore данного устройства для собственного тестового ключа. Ключи и KeyGenParameterSpec чужих приложений недоступны без root; цепочка Key Attestation не валидируется без backend-сервера.",
                limitationsEn = "Tests an ephemeral self-owned key only. Foreign apps' Keystore configs are sandboxed, and full Key Attestation requires a server nonce check.",
                evidenceType = "Keystore API probe",
                proofTag = "[КОД]"
            )
        )
    }

    private fun checkSecureRandomProvider(): AuditCheckItem {
        val sr = SecureRandom()
        val provider = sr.provider?.name.orEmpty()
        val algorithm = sr.algorithm.orEmpty()
        val isLegacySha1 = algorithm.equals("SHA1PRNG", ignoreCase = true)
        return AuditCheckItem(
            key = "crypto_rng_provider",
            category = CheckCategory.CRYPTO,
            status = if (isLegacySha1) CheckStatus.WARNING else CheckStatus.PASS,
            weight = 6,
            rawValue = "$provider / $algorithm",
            extraDetail = "Default SecureRandom()",
            settingsTarget = SettingsTarget.DEVICE_INFO,
            confidence = EvidenceConfidence.CONFIRMED,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "RandomnessScanner",
                apiSource = "java.security.SecureRandom()",
                rawKeyValue = "provider=$provider; algorithm=$algorithm; legacySha1Prng=$isLegacySha1",
                readMethod = "Direct instantiation of default SecureRandom() (no explicit provider, no fixed seed)",
                riskReasonRu = "Использование `java.util.Random`, `Math.random()`, фиксированного seed или `SHA1PRNG` приводит к предсказуемым ключам, IV и токенам сессий.",
                riskReasonEn = "Using `java.util.Random`, `Math.random()`, fixed seeds, or `SHA1PRNG` yields predictable keys, IVs, and session tokens.",
                remediationStepsRu = "В коде приложений используйте `SecureRandom()` без явного провайдера или `SecureRandom.getInstanceStrong()`. Обновляйте ОС и приложения.",
                remediationStepsEn = "Use default `SecureRandom()` without a hardcoded provider or `SecureRandom.getInstanceStrong()`.",
                expectedSettingKey = "algorithm != SHA1PRNG",
                limitationsRu = "Подтверждает только системный провайдер RNG устройства; сторонние приложения всё равно могут ошибочно вызывать `java.util.Random`.",
                limitationsEn = "Verifies only the platform default RNG provider; individual third-party apps could still misuse `java.util.Random`.",
                evidenceType = "JCA API",
                proofTag = "[КОД]"
            )
        )
    }

    private fun checkTlsDefaults(): AuditCheckItem {
        return runCatching {
            val ssl = SSLContext.getDefault()
            val params = ssl.defaultSSLParameters
            val enabledProtocols = params.protocols?.toList().orEmpty()
            val enabledCiphers = params.cipherSuites?.toList().orEmpty()
            val weakProtocols = enabledProtocols.filter { it == "TLSv1" || it == "TLSv1.1" || it.startsWith("SSL") }
            val weakCiphers = enabledCiphers.filter { c ->
                c.contains("RC4") || c.contains("DES") || c.contains("EXPORT") || c.contains("NULL")
            }
            val status = when {
                weakCiphers.isNotEmpty() -> CheckStatus.CRITICAL
                weakProtocols.isNotEmpty() -> CheckStatus.WARNING
                enabledProtocols.contains("TLSv1.3") -> CheckStatus.PASS
                else -> CheckStatus.INFO
            }
            AuditCheckItem(
                key = "crypto_tls_defaults",
                category = CheckCategory.CRYPTO,
                status = status,
                weight = 8,
                rawValue = enabledProtocols.joinToString(", ").ifBlank { "UNREADABLE" },
                extraDetail = "weakProto=${weakProtocols.size} • weakCiphers=${weakCiphers.size} • totalCiphers=${enabledCiphers.size}",
                settingsTarget = SettingsTarget.SYSTEM_UPDATE,
                confidence = EvidenceConfidence.CONFIRMED,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "TlsCryptoScanner",
                    apiSource = "javax.net.ssl.SSLContext.getDefault().defaultSSLParameters",
                    rawKeyValue = "protocols=${enabledProtocols.joinToString(",")}; weakProtocols=${weakProtocols.joinToString(",").ifBlank { "none" }}; weakCiphers=${weakCiphers.joinToString(",").ifBlank { "none" }}",
                    readMethod = "SSLContext.getDefault() JVM/Conscrypt parameter inspection (offline, no socket opened)",
                    riskReasonRu = "Устаревшие протоколы TLS 1.0/1.1 и шифры RC4/3DES/EXPORT/NULL уязвимы к downgrade-атакам и расшифровке трафика.",
                    riskReasonEn = "Legacy TLS 1.0/1.1 and RC4/3DES/EXPORT/NULL cipher suites enable downgrade and decryption attacks.",
                    remediationStepsRu = "Обновите систему Android и Google Play System Update, чтобы использовать актуальный Conscrypt (TLS 1.2/1.3).",
                    remediationStepsEn = "Install OS and Google Play System Updates to keep Conscrypt on modern TLS 1.2/1.3.",
                    expectedSettingKey = "protocols=[TLSv1.2, TLSv1.3]; weakCiphers=0",
                    limitationsRu = "Отражает дефолтные параметры Conscrypt/ОС. Не видит кастомные `X509TrustManager` или certificate pinning внутри чужих приложений.",
                    limitationsEn = "Inspects OS/Conscrypt defaults only; cannot inspect runtime custom `X509TrustManager` or pinning inside foreign apps.",
                    evidenceType = "TLS SSLContext API",
                    proofTag = "[КОД]"
                )
            )
        }.getOrElse {
            AuditCheckItem(
                key = "crypto_tls_defaults",
                category = CheckCategory.CRYPTO,
                status = CheckStatus.UNREADABLE,
                weight = 0,
                rawValue = "UNAVAILABLE",
                confidence = EvidenceConfidence.UNAVAILABLE,
                moduleId = id
            )
        }
    }

    private fun checkSelfCryptoAndBackupPosture(): AuditCheckItem {
        val ai = context.applicationInfo
        val allowBackup = (ai.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0
        val debuggable = (ai.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val cleartext = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            (ai.flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0
        } else false
        val status = when {
            debuggable || cleartext -> CheckStatus.CRITICAL
            allowBackup -> CheckStatus.WARNING
            else -> CheckStatus.PASS
        }
        return AuditCheckItem(
            key = "crypto_self_hardening",
            category = CheckCategory.CRYPTO,
            status = status,
            weight = 6,
            rawValue = "backup=$allowBackup • clear=$cleartext • debug=$debuggable",
            extraDetail = "pkg=${context.packageName}",
            settingsTarget = SettingsTarget.NONE,
            confidence = EvidenceConfidence.CONFIRMED,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "SecretsScanner",
                apiSource = "ApplicationInfo.flags (FLAG_ALLOW_BACKUP, FLAG_DEBUGGABLE, FLAG_USES_CLEARTEXT_TRAFFIC)",
                rawKeyValue = "pkg=${context.packageName}; allowBackup=$allowBackup; usesCleartextTraffic=$cleartext; debuggable=$debuggable",
                readMethod = "context.applicationInfo.flags",
                riskReasonRu = "При `allowBackup=true` зашифрованные данные могут попадать в бэкап без Keystore-ключа, а `cleartextTraffic=true` и `debuggable=true` открывают трафик и процесс для отладки.",
                riskReasonEn = "`allowBackup=true` may export encrypted preferences without hardware Keystore keys; `cleartextTraffic=true` and `debuggable=true` expose traffic and process memory.",
                remediationStepsRu = "Настройка относится к сборке самого приложения: отключить `allowBackup`, запретить cleartext и собирать релиз с `debuggable=false`.",
                remediationStepsEn = "Build-time setting of the app itself: disable `allowBackup`, forbid cleartext traffic, and ship with `debuggable=false`.",
                expectedSettingKey = "allowBackup=false; usesCleartextTraffic=false; debuggable=false",
                limitationsRu = "Проверяет флаги манифеста самого Ti Guard. Наличие hardcoded ключей в чужих APK проверяется только эвристически в DEEP-режиме.",
                limitationsEn = "Inspects manifest flags of Ti Guard itself; third-party hardcoded secret scans run strictly as read-only heuristics in DEEP mode.",
                evidenceType = "ApplicationInfo flags",
                proofTag = "[КОД]"
            )
        )
    }

    private fun checkInstalledAppsCryptoHeuristics(): AuditCheckItem {
        val pm = context.packageManager
        val userApps = runCatching {
            @Suppress("DEPRECATION")
            pm.getInstalledApplications(0)
                .filter { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 && it.packageName != context.packageName }
                .take(12)
        }.getOrDefault(emptyList())

        val affected = mutableListOf<AffectedAppEvidence>()
        for (app in userApps) {
            val apkPath = app.publicSourceDir ?: continue
            val apkFile = File(apkPath)
            if (!apkFile.exists() || !apkFile.canRead() || apkFile.length() > 80_000_000L) continue
            val hits = CryptoStaticInspector.inspectApkCryptoMarkers({ apkFile.inputStream() }, maxBytesPerEntry = 256_000)
            if (hits.isNotEmpty()) {
                val label = runCatching { pm.getApplicationLabel(app).toString() }.getOrDefault(app.packageName)
                affected.add(
                    AffectedAppEvidence(
                        packageName = app.packageName,
                        appLabel = label,
                        uid = app.uid,
                        profile = "owner",
                        installerSource = runCatching {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                                pm.getInstallSourceInfo(app.packageName).installingPackageName ?: "sideload/unknown"
                            } else {
                                @Suppress("DEPRECATION")
                                pm.getInstallerPackageName(app.packageName) ?: "sideload/unknown"
                            }
                        }.getOrDefault("unknown"),
                        targetSdk = app.targetSdkVersion,
                        minSdk = app.minSdkVersion,
                        flags = hits,
                        riskRuleId = "CRYPTO_STATIC_HEURISTIC",
                        evidence = "DEX/XML string markers: ${hits.joinToString(", ")}"
                    )
                )
            }
        }

        val status = if (affected.isEmpty()) CheckStatus.INFO else CheckStatus.WARNING
        return AuditCheckItem(
            key = "crypto_static_dex_markers",
            category = CheckCategory.CRYPTO,
            status = status,
            weight = if (affected.isEmpty()) 0 else 6,
            rawValue = if (affected.isEmpty()) "0 HITS (HEURISTIC, ${userApps.size} SAMPLED)" else "${affected.size} APPS (HEURISTIC)",
            extraDetail = "Bounded read-only DEX/XML marker scan (max 12 apps, <=80MB)",
            settingsTarget = SettingsTarget.NONE,
            confidence = EvidenceConfidence.HEURISTIC,
            moduleId = id,
            evidence = FindingEvidence(
                moduleClass = "CryptoInAppScanner",
                apiSource = "publicSourceDir ZIP/DEX ASCII marker read (read-only, no execution)",
                rawKeyValue = "sampledApps=${userApps.size}; flaggedApps=${affected.size}; hits=${affected.take(5).joinToString { "${it.packageName}[${it.flags.joinToString(",")}]" }.ifBlank { "none" }}",
                readMethod = "Bounded ZipInputStream over .dex and network_security_config.xml",
                riskReasonRu = "Строковые маркеры слабых примитивов (`AES/ECB`, `DES`, `RC4`, `SHA1PRNG`, `ALLOW_ALL_HOSTNAME_VERIFIER`, `cleartextTrafficPermitted`) могут указывать на небезопасную криптографию, но иногда встречаются в неиспользуемых библиотеках.",
                riskReasonEn = "String markers for weak primitives (`AES/ECB`, `DES`, `RC4`, `SHA1PRNG`, `ALLOW_ALL_HOSTNAME_VERIFIER`, `cleartextTrafficPermitted`) may indicate weak crypto, though unused SDK classes can trigger false positives.",
                remediationStepsRu = "Это эвристическая находка внутри стороннего APK: пользователь не может исправить её локально. Проверьте обновления приложения или сообщите разработчику.",
                remediationStepsEn = "Heuristic finding inside a third-party APK: users cannot patch it locally. Check for app updates or notify the developer.",
                affectedApps = affected,
                limitationsRu = "Проверка НЕ выполняет код, НЕ декомпилирует байткод полностью и ограничена первыми 12 пользовательскими APK (≤80 МБ) ради скорости и батареи. Возможны false positives из сторонних SDK.",
                limitationsEn = "Never executes code, does not run full bytecode AST decompilation, and bounds scan to 12 user APKs (≤80MB). Unused library references can cause false positives.",
                evidenceType = "Static DEX/XML heuristic",
                proofTag = "[КОД]"
            )
        )
    }

    private fun KeyGenerator.setIsStrongBoxCompat(builder: KeyGenParameterSpec.Builder, value: Boolean) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(value)
        }
    }
}
