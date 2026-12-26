package com.example.deep

import android.content.Context
import android.net.Uri
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.zip.ZipInputStream
import kotlin.math.min

/**
 * Purely local, strictly static 10-module APK/DEX/ELF/AXML analysis engine.
 * - Never executes analyzed code or loads foreign DEX/SO into Ti Guard.
 * - Never sends APK bytes, strings, hashes, or results over the network.
 * - Never simulates cache/data contents when root is unavailable.
 */
class DeepAppAnalysisEngine(
    private val context: Context? = null,
    private val rulesetProvider: () -> DeepRuleset = { DeepRuleset.default() }
) {
    private val secretPatterns: List<Pair<String, Regex>> = listOf(
        "AWS Access Key" to Regex("""AKIA[0-9A-Z]{16}"""),
        "Google API Key" to Regex("""AIza[0-9A-Za-z\-_]{35}"""),
        "Firebase URL" to Regex("""https://[a-z0-9\-]+\.firebaseio\.com"""),
        "JWT Token" to Regex("""eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"""),
        "Private Key Header" to Regex("""-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----"""),
        "Slack/Bot Token" to Regex("""xox[baprs]-[A-Za-z0-9\-]{16,}"""),
        "GitHub Token" to Regex("""gh[pousr]_[A-Za-z0-9]{20,}"""),
        "Bearer Header Literal" to Regex("""Bearer\s+[A-Za-z0-9\-._~+/]{24,}""")
    )

    private val urlRegex = Regex("""https?://[A-Za-z0-9.\-:\[\]]+(?:/[^\s"'<>)]{0,80})?""")

    suspend fun analyzeInstalledCandidate(
        candidate: DeepAppCandidate,
        onProgress: (moduleId: String, status: String) -> Unit = { _, _ -> }
    ): DeepAppReport = withContext(Dispatchers.IO) {
        val apkFile = File(candidate.sourceDir)
        if (!candidate.canReadApk || !apkFile.exists() || !apkFile.canRead()) {
            return@withContext buildUnreadableReport(
                candidate = candidate,
                reason = candidate.readFailureReason.ifBlank { "EACCES / SELinux blocked APK read" }
            )
        }
        analyzeStream(
            streamProvider = { FileInputStream(apkFile) },
            candidate = candidate,
            sourceOrigin = "installed",
            apkSizeBytes = apkFile.length(),
            onProgress = onProgress
        )
    }

    suspend fun analyzeDocumentUri(
        uri: Uri,
        displayName: String,
        sizeBytes: Long,
        onProgress: (moduleId: String, status: String) -> Unit = { _, _ -> }
    ): DeepAppReport = withContext(Dispatchers.IO) {
        val ctx = context ?: error("Context required for SAF URI analysis")
        val pseudoCandidate = DeepAppCandidate(
            packageName = displayName.removeSuffix(".apk").removeSuffix(".zip"),
            label = displayName,
            versionName = "user-provided",
            versionCode = 0L,
            uid = -1,
            userId = -1,
            isSystem = false,
            installerSource = "SAF (user-provided)",
            targetSdk = 0,
            minSdk = 0,
            hasLauncherIcon = false,
            apkSizeBytes = sizeBytes,
            sourceDir = uri.toString(),
            splitDirs = emptyList(),
            hasSpecialAccess = false,
            specialAccessTags = emptyList(),
            dangerousPerms = emptyList(),
            certSha256Hint = "",
            canReadApk = true
        )
        analyzeStream(
            streamProvider = { ctx.contentResolver.openInputStream(uri) ?: error("Cannot open SAF URI") },
            candidate = pseudoCandidate,
            sourceOrigin = "saf-user-provided",
            apkSizeBytes = sizeBytes,
            onProgress = onProgress
        )
    }

    /**
     * Core deterministic entry point (unit-testable with any ByteArrayInputStream).
     */
    suspend fun analyzeStream(
        streamProvider: () -> InputStream,
        candidate: DeepAppCandidate,
        sourceOrigin: String,
        apkSizeBytes: Long,
        onProgress: (moduleId: String, status: String) -> Unit = { _, _ -> }
    ): DeepAppReport {
        val startAllMs = System.currentTimeMillis()
        val ruleset = rulesetProvider()
        val coverage = mutableListOf<ModuleCoverage>()
        val findings = mutableListOf<DeepFinding>()
        val globalLimitations = mutableListOf<String>()
        var findingSeq = 1
        fun nextId(prefix: String) = "${prefix}_${findingSeq++}"

        // Pass 1: SHA-256 of APK + APK Signing Block magic check (v2/v3/v4 heuristic)
        val (apkSha256, hasApkSigBlockV2) = try {
            streamProvider().use { inp -> computeSha256AndSigBlock(inp) }
        } catch (ce: CancellationException) {
            throw ce
        } catch (ex: Throwable) {
            return buildUnreadableReport(candidate, "Stream read error: ${ex.javaClass.simpleName}")
        }

        // Pass 2: Bounded ZIP walkthrough (zero code execution, zip-bomb protected)
        var manifestBytes: ByteArray? = null
        var nscBytes: ByteArray? = null
        val certBlobs = mutableListOf<Pair<String, ByteArray>>()
        val dexEntries = mutableListOf<DexParseResult>()
        val nativeLibs = mutableListOf<NativeLibraryInfo>()
        val assetAnomalies = mutableListOf<String>()
        val suspiciousUrls = linkedSetOf<String>()
        val secretMatches = mutableListOf<SecretMatch>()
        val allStringsSample = StringBuilder()
        val trackerHits = linkedMapOf<String, TrackerMatch>()
        val seenEntries = mutableListOf<String>()
        var entryCount = 0
        var totalUncompressed = 0L
        var zipBombAborted = false
        var hasV1MetaInf = false
        val abis = linkedSetOf<String>()

        val ctx = currentCoroutineContext()
        onProgress("archive_unpack", "running")
        val unpackStart = System.currentTimeMillis()
        runCatching {
            streamProvider().use { raw ->
                ZipInputStream(raw).use { zis ->
                    while (true) {
                        ctx.ensureActive()
                        if (System.currentTimeMillis() - startAllMs > DeepAnalysisLimits.APP_TIMEOUT_MS) {
                            globalLimitations.add("App timeout (${DeepAnalysisLimits.APP_TIMEOUT_MS}ms) reached — partial coverage.")
                            break
                        }
                        val entry = zis.nextEntry ?: break
                        entryCount++
                        if (entryCount > DeepAnalysisLimits.MAX_ZIP_ENTRIES) {
                            zipBombAborted = true
                            globalLimitations.add("Stopped at MAX_ZIP_ENTRIES=${DeepAnalysisLimits.MAX_ZIP_ENTRIES}.")
                            break
                        }
                        val name = entry.name.orEmpty()
                        seenEntries.add(name)
                        if (entry.isDirectory) continue
                        if (name.indexOf('\u0000') >= 0) {
                            assetAnomalies.add("NULL_BYTE_PATH: ${name.replace('\u0000', '?')}")
                        }
                        if (name.contains("../") || name.startsWith("/")) {
                            assetAnomalies.add("PATH_TRAVERSAL: $name")
                        }
                        if (name.startsWith("META-INF/") && (name.endsWith(".RSA") || name.endsWith(".DSA") || name.endsWith(".EC"))) {
                            hasV1MetaInf = true
                            if (certBlobs.size < 4) {
                                certBlobs.add(name to readBoundedBytes(zis, 128 * 1024))
                            }
                        }

                        val cap = when {
                            name == "AndroidManifest.xml" -> DeepAnalysisLimits.MAX_XML_BYTES
                            name.contains("network_security_config") && name.endsWith(".xml") -> 512 * 1024
                            name.endsWith(".dex") -> DeepAnalysisLimits.MAX_DEX_BYTES_PER_FILE
                            name.startsWith("lib/") && name.endsWith(".so") -> DeepAnalysisLimits.MAX_SO_BYTES_PER_FILE
                            name.startsWith("assets/") || name.endsWith(".html") || name.endsWith(".js") -> 512 * 1024
                            else -> 0
                        }
                        if (cap > 0) {
                            val bytes = readBoundedBytes(zis, cap)
                            totalUncompressed += bytes.size
                            if (totalUncompressed > DeepAnalysisLimits.MAX_UNCOMPRESSED_BYTES) {
                                zipBombAborted = true
                                globalLimitations.add("Stopped at MAX_UNCOMPRESSED_BYTES=${DeepAnalysisLimits.MAX_UNCOMPRESSED_BYTES / (1024 * 1024)}MB.")
                                break
                            }
                            when {
                                name == "AndroidManifest.xml" -> manifestBytes = bytes
                                name.contains("network_security_config") && name.endsWith(".xml") -> nscBytes = bytes
                                name.endsWith(".dex") -> {
                                    if (name.contains('/')) {
                                        assetAnomalies.add("NESTED_NON_ROOT_DEX: $name")
                                    }
                                    if (dexEntries.size < 8) {
                                        dexEntries.add(DexStaticParser.parseDex(name, bytes))
                                    }
                                }
                                name.startsWith("lib/") && name.endsWith(".so") -> {
                                    val abi = name.substringAfter("lib/").substringBefore("/")
                                    if (abi.isNotBlank()) abis.add(abi)
                                    if (nativeLibs.size < 24) {
                                        nativeLibs.add(ElfStaticParser.inspectLibrary(name, bytes))
                                    }
                                }
                                name.startsWith("assets/") -> {
                                    val lower = name.lowercase()
                                    if (lower.endsWith(".apk") || lower.endsWith(".dex") || lower.endsWith(".jar") || lower.endsWith(".so")) {
                                        assetAnomalies.add("EMBEDDED_CODE_ARTIFACT: $name (${bytes.size}B)")
                                    }
                                    val ent = DexStaticParser.shannonEntropy(bytes)
                                    if (bytes.size >= 4096 && ent > 7.75) {
                                        assetAnomalies.add("HIGH_ENTROPY_BLOB: $name (H=${"%.2f".format(ent)}/8.0)")
                                    }
                                    // Magic-vs-extension check
                                    if ((lower.endsWith(".png") || lower.endsWith(".jpg")) && bytes.size >= 4 &&
                                        bytes[0] == 0x50.toByte() && bytes[1] == 0x4B.toByte()
                                    ) {
                                        assetAnomalies.add("MAGIC_MISMATCH_ZIP_AS_IMAGE: $name")
                                    }
                                    if (lower.endsWith(".js") || lower.endsWith(".html") || lower.endsWith(".json")) {
                                        val txt = bytes.toString(Charsets.UTF_8)
                                        collectSecretsAndUrls(txt, name, secretMatches, suspiciousUrls)
                                        if (txt.contains("eval(") && (txt.contains("atob(") || txt.contains("unescape("))) {
                                            assetAnomalies.add("OBFUSCATED_JS_EVAL: $name")
                                        }
                                    }
                                }
                            }
                        }
                        zis.closeEntry()
                    }
                }
            }
        }.onFailure { ex ->
            if (ex is CancellationException) throw ex
            globalLimitations.add("ZIP stream ended early: ${ex.javaClass.simpleName}")
        }
        val unpackMs = System.currentTimeMillis() - unpackStart
        if (zipBombAborted) {
            findings.add(
                DeepFinding(
                    id = nextId("ZIP"),
                    ruleId = "ZIP_LIMIT_HIT",
                    moduleId = "resources_assets",
                    title = "Archive Safety Limit Triggered",
                    category = DeepCategory.INTEGRITY,
                    severity = DeepSeverity.MEDIUM,
                    confidence = DeepConfidence.CONFIRMED,
                    cwe = listOf("CWE-409"),
                    masvs = listOf("MASVS-CODE-4"),
                    evidence = DeepEvidence(file = candidate.sourceDir, rawValue = "entries=$entryCount; bytesRead=$totalUncompressed"),
                    whyRisk = "Archive exceeded static analysis caps (possible zip-bomb or oversized bundle).",
                    remediation = "Inspect oversized entries manually using offline tools (unzip -l / jadx).",
                    verify = "unzip -l <target.apk>"
                )
            )
        }
        coverage.add(
            ModuleCoverage(
                "archive_unpack", "APK Container (ZIP/Limits)",
                status = if (zipBombAborted) CoverageStatus.PARTIAL else CoverageStatus.DONE,
                durationMs = unpackMs,
                reason = "entries=$entryCount; readBytes=$totalUncompressed"
            )
        )

        // 4.1 Manifest & Attack Surface
        onProgress("manifest_surface", "running")
        val mStart = System.currentTimeMillis()
        val parsedManifest = manifestBytes?.let { AxmlManifestParser.parseManifest(it, candidate.targetSdk) }
            ?: ParsedManifest(parsedOk = false, parseError = "AndroidManifest.xml missing or exceeded limit")
        if (parsedManifest.parsedOk) {
            if (parsedManifest.debuggable == true) {
                findings.add(
                    DeepFinding(
                        id = nextId("MAN"), ruleId = "MAN_DEBUGGABLE", moduleId = "manifest_surface",
                        title = "Application is android:debuggable=\"true\"",
                        category = DeepCategory.MISCONFIG, severity = DeepSeverity.CRITICAL,
                        confidence = DeepConfidence.CONFIRMED,
                        cwe = listOf("CWE-489"), masvs = listOf("MASVS-CODE-4", "MSTG-CODE-2"),
                        evidence = DeepEvidence(file = "AndroidManifest.xml", rawValue = "debuggable=true"),
                        whyRisk = "Allows attaching JDWP debuggers, inspecting memory, and running run-as on non-rooted devices.",
                        preconditions = "Physical USB/ADB access or malicious local process.",
                        remediation = "Set android:debuggable=\"false\" in release buildType.",
                        verify = "aapt2 dump xmltree target.apk AndroidManifest.xml | grep debuggable"
                    )
                )
            }
            if (parsedManifest.allowBackup == true) {
                findings.add(
                    DeepFinding(
                        id = nextId("MAN"), ruleId = "MAN_ALLOW_BACKUP", moduleId = "manifest_surface",
                        title = "android:allowBackup=\"true\"",
                        category = DeepCategory.MISCONFIG, severity = DeepSeverity.MEDIUM,
                        confidence = DeepConfidence.CONFIRMED,
                        cwe = listOf("CWE-530"), masvs = listOf("MASVS-STORAGE-8"),
                        evidence = DeepEvidence(file = "AndroidManifest.xml", rawValue = "allowBackup=true"),
                        whyRisk = "App data may be included in cloud/ADB backups unless excluded via dataExtractionRules.",
                        remediation = "Set allowBackup=\"false\" or restrict rules in data_extraction_rules.xml.",
                        verify = "Check fullBackupContent / dataExtractionRules XML."
                    )
                )
            }
            if (parsedManifest.usesCleartextTraffic == true) {
                findings.add(
                    DeepFinding(
                        id = nextId("MAN"), ruleId = "MAN_CLEARTEXT", moduleId = "manifest_surface",
                        title = "android:usesCleartextTraffic=\"true\"",
                        category = DeepCategory.MISCONFIG, severity = DeepSeverity.HIGH,
                        confidence = DeepConfidence.CONFIRMED,
                        cwe = listOf("CWE-319"), masvs = listOf("MASVS-NETWORK-1"),
                        evidence = DeepEvidence(file = "AndroidManifest.xml", rawValue = "usesCleartextTraffic=true"),
                        whyRisk = "Permits unencrypted HTTP traffic exposing tokens/session cookies to passive sniffing or active MitM.",
                        remediation = "Set usesCleartextTraffic=\"false\" and enforce HTTPS in network_security_config.xml.",
                        verify = "Verify network_security_config.xml base-config."
                    )
                )
            }
            if (parsedManifest.testOnly == true) {
                findings.add(
                    DeepFinding(
                        id = nextId("MAN"), ruleId = "MAN_TEST_ONLY", moduleId = "manifest_surface",
                        title = "android:testOnly=\"true\"",
                        category = DeepCategory.INTEGRITY, severity = DeepSeverity.MEDIUM,
                        confidence = DeepConfidence.CONFIRMED,
                        cwe = listOf("CWE-489"), masvs = listOf("MASVS-CODE-1"),
                        evidence = DeepEvidence(file = "AndroidManifest.xml", rawValue = "testOnly=true"),
                        whyRisk = "Indicates a non-production development build installed via ADB/IDE.",
                        remediation = "Publish only production builds without android:testOnly."
                    )
                )
            }
            for (comp in parsedManifest.components.filter { it.riskRuleId.isNotEmpty() }.take(20)) {
                val sev = if (comp.riskRuleId == "COMP_EXPORTED_PROVIDER_URI") DeepSeverity.HIGH
                else if (comp.riskRuleId.startsWith("COMP_EXPORTED_")) DeepSeverity.MEDIUM else DeepSeverity.LOW
                findings.add(
                    DeepFinding(
                        id = nextId("COMP"), ruleId = comp.riskRuleId, moduleId = "manifest_surface",
                        title = "Attack Surface: ${comp.type} ${comp.name.substringAfterLast('.')}",
                        category = DeepCategory.VULN, severity = sev,
                        confidence = DeepConfidence.CONFIRMED,
                        cwe = listOf("CWE-926", "CWE-927"), masvs = listOf("MASVS-PLATFORM-1"),
                        evidence = DeepEvidence(
                            file = "AndroidManifest.xml", className = comp.name,
                            rawValue = "exported=${comp.exported}; perm=${comp.permission.ifBlank { "NONE" }}; grantUri=${comp.grantUriPermissions}"
                        ),
                        whyRisk = comp.evidence,
                        preconditions = "Any third-party app installed on the same device can invoke this component via Intent/ContentResolver.",
                        remediation = "Set android:exported=\"false\" or protect with a signature-level permission; validate incoming URI/Intent extras.",
                        verify = "adb shell am start / content query against component in isolated lab."
                    )
                )
            }
            coverage.add(ModuleCoverage("manifest_surface", "4.1 Manifest & Attack Surface", CoverageStatus.DONE, parsedManifest.components.count { it.riskRuleId.isNotEmpty() }, System.currentTimeMillis() - mStart, "components=${parsedManifest.components.size}; perms=${parsedManifest.usesPermissions.size}"))
        } else {
            coverage.add(ModuleCoverage("manifest_surface", "4.1 Manifest & Attack Surface", CoverageStatus.FAILED, 0, System.currentTimeMillis() - mStart, parsedManifest.parseError))
        }

        // 4.2 Signature & Integrity
        onProgress("cert_integrity", "running")
        val cStart = System.currentTimeMillis()
        val schemes = buildList {
            if (hasV1MetaInf) add("v1 (JAR)")
            if (hasApkSigBlockV2) add("v2/v3/v4 (APK Sig Block)")
        }
        val certInfo = parseCertificate(certBlobs, candidate.certSha256Hint, schemes, hasV1MetaInf && !hasApkSigBlockV2)
        if (certInfo.hasJanusRisk) {
            findings.add(
                DeepFinding(
                    id = nextId("CERT"), ruleId = "CERT_JANUS_V1_ONLY", moduleId = "cert_integrity",
                    title = "v1-only Signing Scheme (Janus CVE-2017-13156 Risk)",
                    category = DeepCategory.INTEGRITY, severity = DeepSeverity.HIGH,
                    confidence = DeepConfidence.CONFIRMED,
                    cwe = listOf("CWE-347"), masvs = listOf("MASVS-CODE-1"),
                    evidence = DeepEvidence(file = "META-INF/*.RSA", rawValue = "schemes=${schemes.joinToString(",")}"),
                    whyRisk = "Without APK Signature Scheme v2/v3, Android < 8.1 may accept prepended malicious DEX payloads without breaking the JAR signature.",
                    remediation = "Enable v2 and v3 APK signing in Gradle signingConfig.",
                    verify = "apksigner verify --verbose target.apk"
                )
            )
        }
        if (certInfo.isDebugCert) {
            findings.add(
                DeepFinding(
                    id = nextId("CERT"), ruleId = "CERT_DEBUG_KEY", moduleId = "cert_integrity",
                    title = "Signed with Android Debug Certificate",
                    category = DeepCategory.INTEGRITY, severity = DeepSeverity.HIGH,
                    confidence = DeepConfidence.CONFIRMED,
                    cwe = listOf("CWE-295", "CWE-489"), masvs = listOf("MASVS-CODE-1"),
                    evidence = DeepEvidence(file = "META-INF", rawValue = "subject=${certInfo.subject}; sha256=${certInfo.sha256.take(24)}…"),
                    whyRisk = "Debug keystores are insecure/shared and should never sign production APKs.",
                    remediation = "Re-sign with a protected release keystore (v2/v3)."
                )
            )
        }
        coverage.add(ModuleCoverage("cert_integrity", "4.2 Certificate & Integrity", if (certInfo.sha256 != "UNAVAILABLE") CoverageStatus.DONE else CoverageStatus.PARTIAL, 0, System.currentTimeMillis() - cStart, "schemes=${schemes.joinToString(",").ifBlank { "none" }}"))

        // 4.3 DEX / Bytecode Static Analysis
        onProgress("dex_bytecode", "running")
        val dStart = System.currentTimeMillis()
        val validDex = dexEntries.filter { it.validHeader }
        val packerMarkers = validDex.flatMap { it.packerMarkers }.distinct()
        val avgEntropy = if (validDex.isEmpty()) 0.0 else validDex.map { it.obfuscationEntropy }.average()
        val isPacked = packerMarkers.isNotEmpty() || avgEntropy > 4.6
        var hasDcl = false
        for (dex in validDex) {
            for (hit in dex.apiHits) {
                if (hit.rule.ruleId == "DEX_DCL_LOADER") hasDcl = true
                findings.add(
                    DeepFinding(
                        id = nextId("DEX"), ruleId = hit.rule.ruleId, moduleId = "dex_bytecode",
                        title = hit.rule.title,
                        category = hit.rule.category, severity = hit.rule.severity,
                        confidence = hit.rule.confidence,
                        cwe = hit.rule.cwe, masvs = hit.rule.masvs,
                        evidence = DeepEvidence(
                            file = hit.dexFile, offset = hit.offsetHex,
                            snippet = hit.snippet, rawValue = "string_idx=${hit.stringIndex}; token=${hit.matchedToken}"
                        ),
                        whyRisk = hit.rule.whyRisk,
                        preconditions = hit.rule.preconditions,
                        remediation = hit.rule.remediation,
                        verify = hit.rule.verify,
                        limitations = if (isPacked) "DEX appears packed/obfuscated — additional hidden API calls may exist." else "String-pool/descriptor static scan; runtime bytecode flow requires jadx/decompiler review.",
                        fpCaveat = hit.rule.fpCaveat
                    )
                )
            }
            for (s in dex.extractedStrings) {
                if (allStringsSample.length < 400_000) allStringsSample.append(s).append('\n')
                collectSecretsAndUrls(s, dex.fileName, secretMatches, suspiciousUrls)
                for (tr in ruleset.trackers) {
                    if (tr.sdkName !in trackerHits && s.contains(tr.markerPrefix)) {
                        trackerHits[tr.sdkName] = TrackerMatch(
                            sdkName = tr.sdkName,
                            category = tr.category,
                            matchedMarker = "${dex.fileName}: $s".take(120),
                            versionHint = "heuristic/unknown",
                            confidence = if (tr.cveNotes.isNotEmpty()) DeepConfidence.HEURISTIC_MEDIUM else DeepConfidence.HEURISTIC_HIGH,
                            cveMatches = tr.cveNotes
                        )
                    }
                }
            }
        }
        if (isPacked) {
            globalLimitations.add("Packer/obfuscation detected (${packerMarkers.joinToString(",").ifBlank { "entropy=${"%.2f".format(avgEntropy)}" }}) — static visibility of hidden strings/APIs is limited; do NOT treat low findings as clean.")
        }
        if (hasDcl) {
            globalLimitations.add("Dynamic Code Loading (DexClassLoader/InMemoryDexClassLoader) detected — dynamically loaded code is invisible to static analysis.")
        }
        coverage.add(
            ModuleCoverage(
                "dex_bytecode", "4.3 DEX / Bytecode Static",
                status = when {
                    validDex.isEmpty() -> CoverageStatus.UNAVAILABLE
                    isPacked -> CoverageStatus.PARTIAL
                    else -> CoverageStatus.DONE
                },
                findingsCount = validDex.sumOf { it.apiHits.size },
                durationMs = System.currentTimeMillis() - dStart,
                reason = "dexFiles=${validDex.size}; classes=${validDex.sumOf { it.classCount }}; methods=${validDex.sumOf { it.methodCount }}; packed=$isPacked"
            )
        )

        // 4.4 Strings, Secrets, URLs/Domains
        onProgress("strings_secrets", "running")
        val sStart = System.currentTimeMillis()
        for (sec in secretMatches.take(15)) {
            findings.add(
                DeepFinding(
                    id = nextId("SEC"), ruleId = "SECRET_${sec.kind.uppercase().replace(' ', '_')}",
                    moduleId = "strings_secrets",
                    title = "Potential Secret: ${sec.kind}",
                    category = DeepCategory.VULN,
                    severity = if (sec.kind.contains("Private Key") || sec.kind.contains("AWS")) DeepSeverity.CRITICAL else DeepSeverity.HIGH,
                    confidence = sec.confidence,
                    cwe = listOf("CWE-798"), masvs = listOf("MASVS-STORAGE-1", "MASVS-CRYPTO-2"),
                    evidence = DeepEvidence(file = sec.location, snippet = sec.previewRedacted, rawValue = "H=${"%.2f".format(sec.entropyBits)}; len=${sec.rawValue.length}"),
                    whyRisk = "Hardcoded tokens/keys extracted from APK can be abused by anyone downloading the package.",
                    remediation = "Move secrets to backend/Keystore, rotate exposed credentials immediately.",
                    verify = "Review redacted preview or opt-in raw view under FLAG_SECURE.",
                    fpCaveat = "Placeholder/example strings in SDK docs can trigger regex rules."
                )
            )
        }
        val badDomainHits = suspiciousUrls.filter { url -> ruleset.badDomains.any { url.contains(it, ignoreCase = true) } }
        badDomainHits.forEach { url ->
            findings.add(
                DeepFinding(
                    id = nextId("TI"), ruleId = "LOCAL_TI_DOMAIN", moduleId = "strings_secrets",
                    title = "Local Threat-Intel Domain Match",
                    category = DeepCategory.BACKDOOR, severity = DeepSeverity.CRITICAL,
                    confidence = DeepConfidence.CONFIRMED,
                    cwe = listOf("CWE-506"), masvs = listOf("MASVS-NETWORK-1"),
                    evidence = DeepEvidence(file = "strings", rawValue = url),
                    whyRisk = "URL matches domain entry in local ruleset v${ruleset.version}.",
                    remediation = "Block domain in firewall/DNS and triage binary dynamically in isolated lab."
                )
            )
        }
        coverage.add(ModuleCoverage("strings_secrets", "4.4 Strings / Secrets / URLs", CoverageStatus.DONE, secretMatches.size + badDomainHits.size, System.currentTimeMillis() - sStart, "secrets=${secretMatches.size}; urls=${suspiciousUrls.size}"))

        // 4.5 Native (.so)
        onProgress("native_elf", "running")
        val nStart = System.currentTimeMillis()
        for (lib in nativeLibs) {
            if (lib.suspiciousStrings.isNotEmpty() || lib.dangerousImports.any { it in listOf("system", "execve", "popen", "ptrace") }) {
                findings.add(
                    DeepFinding(
                        id = nextId("SO"), ruleId = "NATIVE_SUSP_IMPORTS", moduleId = "native_elf",
                        title = "Native ELF Risk Signals: ${lib.path.substringAfterLast('/')}",
                        category = if (lib.suspiciousStrings.isNotEmpty()) DeepCategory.BACKDOOR else DeepCategory.INTEGRITY,
                        severity = if (lib.suspiciousStrings.isNotEmpty()) DeepSeverity.HIGH else DeepSeverity.MEDIUM,
                        confidence = DeepConfidence.HEURISTIC_MEDIUM,
                        cwe = listOf("CWE-78", "CWE-656"), masvs = listOf("MASVS-RESILIENCE-2"),
                        evidence = DeepEvidence(
                            file = lib.path,
                            rawValue = "abi=${lib.abi}; 64bit=${lib.is64Bit}; stripped=${lib.isStripped}; jniOnLoad=${lib.hasJniOnLoad}; regNatives=${lib.hasRegisterNatives}; H=${"%.2f".format(lib.entropyBits)}",
                            snippet = "imports=${lib.dangerousImports.joinToString(",")}; strings=${lib.suspiciousStrings.joinToString(",")}"
                        ),
                        whyRisk = "Native binaries execute outside ART bytecode scanning and may invoke shell/ptrace/anti-Frida routines.",
                        remediation = "Audit native library source or disassemble offline in Ghidra/radare2.",
                        limitations = "Full disassembly is outside this mobile engine; symbol/string heuristic scan only."
                    )
                )
            }
        }
        coverage.add(ModuleCoverage("native_elf", "4.5 Native ELF (.so)", if (nativeLibs.isEmpty()) CoverageStatus.SKIPPED else CoverageStatus.DONE, nativeLibs.count { it.suspiciousStrings.isNotEmpty() }, System.currentTimeMillis() - nStart, "libs=${nativeLibs.size}; abis=${abis.joinToString(",").ifBlank { "none" }}"))

        // 4.6 Resources & Assets
        onProgress("resources_assets", "running")
        val rStart = System.currentTimeMillis()
        for (anom in assetAnomalies.take(15)) {
            findings.add(
                DeepFinding(
                    id = nextId("RES"), ruleId = anom.substringBefore(":"), moduleId = "resources_assets",
                    title = "Asset / Archive Anomaly: ${anom.substringBefore(':')}",
                    category = DeepCategory.BACKDOOR, severity = DeepSeverity.HIGH,
                    confidence = DeepConfidence.HEURISTIC_HIGH,
                    cwe = listOf("CWE-506", "CWE-22"), masvs = listOf("MASVS-CODE-4"),
                    evidence = DeepEvidence(file = anom.substringAfter(": ").substringBefore(" "), rawValue = anom),
                    whyRisk = "Embedded DEX/APK/SO blobs, path traversal names, or high-entropy encrypted assets are classic dropper staging indicators.",
                    remediation = "Extract and inspect flagged asset in offline sandbox.",
                    fpCaveat = "ML models, compressed game assets, and encrypted fonts also exhibit high entropy."
                )
            )
        }
        coverage.add(ModuleCoverage("resources_assets", "4.6 Resources & Assets", CoverageStatus.DONE, assetAnomalies.size, System.currentTimeMillis() - rStart, "anomalies=${assetAnomalies.size}"))

        // 4.7 Network Security Config
        onProgress("network_sec_config", "running")
        val nscStart = System.currentTimeMillis()
        val nscReport = nscBytes?.let { AxmlManifestParser.parseNetworkSecurityConfig(it) }
            ?: NetworkSecurityConfigReport(present = false)
        if (nscReport.trustsUserCas) {
            findings.add(
                DeepFinding(
                    id = nextId("NSC"), ruleId = "NSC_TRUSTS_USER_CA", moduleId = "network_sec_config",
                    title = "network_security_config Trusts User-Installed CAs",
                    category = DeepCategory.MISCONFIG, severity = DeepSeverity.MEDIUM,
                    confidence = DeepConfidence.CONFIRMED,
                    cwe = listOf("CWE-295"), masvs = listOf("MASVS-NETWORK-1"),
                    evidence = DeepEvidence(file = "res/xml/network_security_config.xml", rawValue = nscReport.rawSummary),
                    whyRisk = "Allows any user-installed proxy CA certificate to intercept HTTPS traffic (dangerous for banking/auth apps).",
                    remediation = "Restrict user CA trust to <debug-overrides> only."
                )
            )
        }
        coverage.add(ModuleCoverage("network_sec_config", "4.7 Network Security Config", if (nscReport.present) CoverageStatus.DONE else CoverageStatus.SKIPPED, if (nscReport.trustsUserCas) 1 else 0, System.currentTimeMillis() - nscStart, if (nscReport.present) nscReport.rawSummary else "No network_security_config.xml present"))

        // 4.8 Trackers / SDKs
        onProgress("trackers_sdk", "running")
        val tStart = System.currentTimeMillis()
        coverage.add(ModuleCoverage("trackers_sdk", "4.8 Trackers & SDK Fingerprints", CoverageStatus.DONE, trackerHits.size, System.currentTimeMillis() - tStart, "matched=${trackerHits.size} (version resolution heuristic)"))

        // 4.9 Backdoor Composite Heuristics & Local Signatures
        onProgress("backdoor_heuristics", "running")
        val bStart = System.currentTimeMillis()
        val allPerms = (parsedManifest.usesPermissions + candidate.dangerousPerms.map { "android.permission.$it" }).toSet()
        val sampleText = allStringsSample.toString()
        for (sig in ruleset.signatures) {
            val hit = when (sig.matchType) {
                "package" -> sig.patterns.any { candidate.packageName.equals(it, ignoreCase = true) }
                "cert_sha256" -> sig.patterns.any { certInfo.sha256.equals(it, ignoreCase = true) }
                "apk_sha256" -> sig.patterns.any { apkSha256.equals(it, ignoreCase = true) }
                "string" -> sig.patterns.any { sampleText.contains(it, ignoreCase = true) || certInfo.subject.contains(it, ignoreCase = true) }
                "domain" -> sig.patterns.any { pat -> suspiciousUrls.any { it.contains(pat, ignoreCase = true) } }
                "yara_all_of" -> sig.patterns.all { sampleText.contains(it, ignoreCase = true) }
                else -> false
            }
            if (hit) {
                findings.add(
                    DeepFinding(
                        id = nextId("SIG"), ruleId = sig.id, moduleId = "backdoor_heuristics",
                        title = sig.title, category = sig.category, severity = sig.severity,
                        confidence = DeepConfidence.CONFIRMED,
                        cwe = sig.cwe, masvs = sig.masvs,
                        evidence = DeepEvidence(file = "ruleset:${ruleset.version}", rawValue = "matchType=${sig.matchType}; patterns=${sig.patterns.joinToString(",")}"),
                        whyRisk = sig.description,
                        remediation = "Verify provenance and inspect matched artifacts offline."
                    )
                )
            }
        }
        val backdoorIndicators = buildCompositeBackdoorIndicators(
            candidate = candidate,
            allPerms = allPerms,
            hasDcl = hasDcl,
            hasExec = findings.any { it.ruleId == "DEX_OS_EXEC" },
            hasReflect = findings.any { it.ruleId == "DEX_REFLECTION" },
            hasAntiAnalysis = findings.any { it.ruleId == "DEX_ANTI_ANALYSIS" },
            hasEmbeddedCode = assetAnomalies.any { it.startsWith("EMBEDDED_CODE") || it.startsWith("NESTED_NON_ROOT_DEX") },
            hasHighEntropy = assetAnomalies.any { it.startsWith("HIGH_ENTROPY") }
        )
        val backdoorScore = backdoorIndicators.sumOf { it.weight }.coerceIn(0, 100)
        coverage.add(ModuleCoverage("backdoor_heuristics", "4.9 Backdoor Heuristics & Sigs", CoverageStatus.DONE, backdoorIndicators.size, System.currentTimeMillis() - bStart, "score=$backdoorScore/100 (heuristic composite, not verdict)"))

        // 4.10 Permissions & Combos
        onProgress("permissions_combos", "running")
        val pStart = System.currentTimeMillis()
        val combos = buildPermCombos(allPerms, candidate.hasSpecialAccess, candidate.specialAccessTags, candidate.isSystem, candidate.installerSource)
        coverage.add(ModuleCoverage("permissions_combos", "4.10 Permissions & Combos", CoverageStatus.DONE, combos.size, System.currentTimeMillis() - pStart, if (candidate.isSystem) "SYSTEM app flagged informational only — privileges != backdoor" else "requested=${parsedManifest.usesPermissions.size}"))

        // Section 5: Honest Cache / Private Data Matrix
        val cacheReport = if (sourceOrigin == "saf-user-provided") {
            CacheAuditReport(
                accessState = CacheAccessState.UNAVAILABLE_SAF_ONLY,
                reason = "User-provided APK via SAF contains no private /data/data/<pkg> runtime storage.",
                privilegeUsed = PrivilegeMode.SAF
            )
        } else {
            CacheAuditReport(
                accessState = CacheAccessState.UNAVAILABLE_NO_ROOT,
                reason = "EACCES / SELinux enforces app sandbox isolation on /data/data/${candidate.packageName}. Root is not active/enabled.",
                privilegeUsed = PrivilegeMode.NONE
            )
        }
        coverage.add(
            ModuleCoverage(
                "cache_private_data", "5. Cache / Private Data (/data/data)",
                status = CoverageStatus.UNAVAILABLE,
                reason = cacheReport.reason,
                limitations = cacheReport.limitations
            )
        )

        val doneCount = coverage.count { it.status == CoverageStatus.DONE }
        val partialCount = coverage.count { it.status == CoverageStatus.PARTIAL }
        val unavailCount = coverage.count { it.status == CoverageStatus.UNAVAILABLE || it.status == CoverageStatus.FAILED }
        val honestSummary = if (findings.isEmpty()) {
            "In analyzed scope no rule hits were recorded (coverage: $doneCount done / $partialCount partial / $unavailCount unavailable; limitations: ${globalLimitations.size + 1}). This does NOT certify the app as safe or backdoor-free."
        } else {
            "${findings.size} finding(s) recorded across static modules (coverage: $doneCount done / $partialCount partial / $unavailCount unavailable; cache UNAVAILABLE). Verify every heuristic manually."
        }

        return DeepAppReport(
            header = DeepReportHeader(
                packageName = candidate.packageName,
                label = candidate.label,
                versionName = candidate.versionName,
                versionCode = candidate.versionCode,
                uid = candidate.uid,
                userId = candidate.userId,
                profile = if (candidate.userId < 0) "SAF" else if (candidate.userId == 0) "Personal (u0)" else "Work/Other (u${candidate.userId})",
                installerSource = candidate.installerSource,
                isSystem = candidate.isSystem,
                apkPath = candidate.sourceDir,
                apkSha256 = apkSha256,
                apkSizeBytes = apkSizeBytes,
                splitApkPaths = candidate.splitDirs,
                certSha256 = certInfo.sha256,
                targetSdk = candidate.targetSdk,
                minSdk = candidate.minSdk,
                abis = abis.toList().sorted(),
                timestamp = System.currentTimeMillis(),
                scannerVersion = DeepAnalysisLimits.SCANNER_VERSION,
                rulesetVersion = ruleset.version,
                privilegesUsed = if (sourceOrigin == "saf-user-provided") PrivilegeMode.SAF else PrivilegeMode.NONE,
                sourceOrigin = sourceOrigin,
                isPackedOrObfuscated = isPacked,
                hasDynamicCodeLoading = hasDcl,
                dexCount = validDex.size,
                totalDexClasses = validDex.sumOf { it.classCount },
                totalDexMethods = validDex.sumOf { it.methodCount }
            ),
            findings = findings.sortedByDescending { it.severity.rank }.take(DeepAnalysisLimits.MAX_FINDINGS_PER_MODULE * 5),
            components = parsedManifest.components,
            certInfo = certInfo,
            networkConfig = nscReport,
            nativeLibs = nativeLibs,
            secrets = secretMatches,
            urls = suspiciousUrls.toList(),
            trackers = trackerHits.values.toList(),
            backdoorScore = backdoorScore,
            backdoorIndicators = backdoorIndicators,
            cacheReport = cacheReport,
            coverage = coverage,
            permissionsRequested = parsedManifest.usesPermissions,
            permissionsGranted = candidate.dangerousPerms,
            specialAccess = candidate.specialAccessTags,
            permissionCombos = combos,
            limitations = globalLimitations + listOf(
                "Static-only engine: no dynamic execution, no hooking/Frida, no TLS traffic interception, no exploit verification.",
                "Private app storage (/data/data/<pkg>) is UNAVAILABLE without explicit root UID."
            ),
            honestSummary = honestSummary
        )
    }

    private fun buildUnreadableReport(candidate: DeepAppCandidate, reason: String): DeepAppReport {
        return DeepAppReport(
            header = DeepReportHeader(
                packageName = candidate.packageName,
                label = candidate.label,
                versionName = candidate.versionName,
                versionCode = candidate.versionCode,
                uid = candidate.uid,
                userId = candidate.userId,
                profile = if (candidate.userId == 0) "Personal (u0)" else "u${candidate.userId}",
                installerSource = candidate.installerSource,
                isSystem = candidate.isSystem,
                apkPath = candidate.sourceDir,
                apkSha256 = "UNAVAILABLE",
                apkSizeBytes = 0L,
                splitApkPaths = candidate.splitDirs,
                certSha256 = candidate.certSha256Hint.ifBlank { "UNAVAILABLE" },
                targetSdk = candidate.targetSdk,
                minSdk = candidate.minSdk,
                abis = emptyList(),
                timestamp = System.currentTimeMillis()
            ),
            findings = emptyList(),
            components = emptyList(),
            certInfo = CertInfoReport(sha256 = candidate.certSha256Hint.ifBlank { "UNAVAILABLE" }),
            networkConfig = NetworkSecurityConfigReport(),
            nativeLibs = emptyList(),
            secrets = emptyList(),
            urls = emptyList(),
            trackers = emptyList(),
            backdoorScore = 0,
            backdoorIndicators = emptyList(),
            cacheReport = CacheAuditReport(reason = reason),
            coverage = listOf(
                ModuleCoverage("archive_unpack", "APK Container", CoverageStatus.UNAVAILABLE, reason = reason),
                ModuleCoverage("cache_private_data", "Cache / Private Data", CoverageStatus.UNAVAILABLE, reason = "APK inaccessible; no root.")
            ),
            permissionsRequested = emptyList(),
            permissionsGranted = candidate.dangerousPerms,
            specialAccess = candidate.specialAccessTags,
            permissionCombos = emptyList(),
            limitations = listOf(reason, "Select APK/split APK manually via SAF to analyze locally."),
            honestSummary = "UNAVAILABLE: $reason. No static analysis performed — use SAF APK picker."
        )
    }

    private fun computeSha256AndSigBlock(inp: InputStream): Pair<String, Boolean> {
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(16 * 1024)
        val sigMagic = "APK Sig Block 42".toByteArray(Charsets.US_ASCII)
        var tail = ByteArray(0)
        var hasSigBlock = false
        while (true) {
            val n = inp.read(buf)
            if (n <= 0) break
            md.update(buf, 0, n)
            if (!hasSigBlock) {
                val combined = tail + buf.copyOfRange(0, n)
                if (containsSubarray(combined, sigMagic)) hasSigBlock = true
                tail = if (combined.size > 32) combined.copyOfRange(combined.size - 32, combined.size) else combined
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) } to hasSigBlock
    }

    private fun containsSubarray(haystack: ByteArray, needle: ByteArray): Boolean {
        if (haystack.size < needle.size) return false
        outer@ for (i in 0..(haystack.size - needle.size)) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return true
        }
        return false
    }

    private fun readBoundedBytes(zis: ZipInputStream, maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (total < maxBytes) {
            val toRead = min(buf.size, maxBytes - total)
            val n = zis.read(buf, 0, toRead)
            if (n <= 0) break
            out.write(buf, 0, n)
            total += n
        }
        return out.toByteArray()
    }

    private fun parseCertificate(
        certBlobs: List<Pair<String, ByteArray>>,
        hintSha256: String,
        schemes: List<String>,
        janusRisk: Boolean
    ): CertInfoReport {
        val firstBlob = certBlobs.firstOrNull()?.second
        if (firstBlob != null) {
            val cert = runCatching {
                val cf = CertificateFactory.getInstance("X.509")
                cf.generateCertificates(firstBlob.inputStream()).firstOrNull() as? X509Certificate
            }.getOrNull()
            if (cert != null) {
                val sha = MessageDigest.getInstance("SHA-256")
                    .digest(cert.encoded)
                    .joinToString("") { "%02x".format(it) }
                val subj = cert.subjectX500Principal?.name.orEmpty()
                val iss = cert.issuerX500Principal?.name.orEmpty()
                val isDebug = subj.contains("CN=Android Debug", ignoreCase = true)
                return CertInfoReport(
                    sha256 = sha,
                    issuer = iss,
                    subject = subj,
                    notBefore = cert.notBefore?.toString().orEmpty(),
                    notAfter = cert.notAfter?.toString().orEmpty(),
                    sigAlg = cert.sigAlgName.orEmpty(),
                    keyInfo = cert.publicKey?.algorithm.orEmpty(),
                    schemesDetected = schemes,
                    hasJanusRisk = janusRisk,
                    isDebugCert = isDebug,
                    fullDump = "Subject: $subj\nIssuer: $iss\nSHA-256: $sha\nAlg: ${cert.sigAlgName}\nValid: ${cert.notBefore} .. ${cert.notAfter}"
                )
            }
        }
        return CertInfoReport(
            sha256 = hintSha256.ifBlank { "UNAVAILABLE" },
            schemesDetected = schemes,
            hasJanusRisk = janusRisk,
            isDebugCert = false,
            fullDump = if (hintSha256.isNotBlank()) "SHA-256 (from PackageManager): $hintSha256" else "Certificate bytes unavailable in archive."
        )
    }

    private fun collectSecretsAndUrls(
        text: String,
        location: String,
        secrets: MutableList<SecretMatch>,
        urls: MutableSet<String>
    ) {
        if (urls.size < DeepAnalysisLimits.MAX_URLS && text.contains("http")) {
            for (m in urlRegex.findAll(text)) {
                val u = m.value
                if (!u.contains("schemas.android.com") && !u.contains("www.w3.org")) {
                    urls.add(u)
                    if (urls.size >= DeepAnalysisLimits.MAX_URLS) break
                }
            }
        }
        if (secrets.size >= DeepAnalysisLimits.MAX_SECRETS) return
        for ((kind, regex) in secretPatterns) {
            if (secrets.size >= DeepAnalysisLimits.MAX_SECRETS) break
            val m = regex.find(text) ?: continue
            val raw = m.value
            val redacted = if (raw.length > 10) "${raw.take(4)}***${raw.takeLast(4)}" else "***"
            val ent = DexStaticParser.shannonEntropy(raw.toByteArray(Charsets.UTF_8))
            if (secrets.none { it.rawValue == raw }) {
                secrets.add(
                    SecretMatch(
                        kind = kind,
                        previewRedacted = redacted,
                        rawValue = raw,
                        location = location,
                        entropyBits = ent,
                        confidence = if (ent > 3.6 || kind.contains("Key") || kind.contains("JWT")) DeepConfidence.HEURISTIC_HIGH else DeepConfidence.HEURISTIC_MEDIUM,
                        isHardcodedCrypto = kind.contains("Private Key")
                    )
                )
            }
        }
    }

    private fun buildCompositeBackdoorIndicators(
        candidate: DeepAppCandidate,
        allPerms: Set<String>,
        hasDcl: Boolean,
        hasExec: Boolean,
        hasReflect: Boolean,
        hasAntiAnalysis: Boolean,
        hasEmbeddedCode: Boolean,
        hasHighEntropy: Boolean
    ): List<BackdoorIndicator> {
        if (candidate.isSystem) return emptyList() // Never auto-flag system privileges as backdoor
        val out = mutableListOf<BackdoorIndicator>()
        val hasNet = "android.permission.INTERNET" in allPerms
        val hasSms = allPerms.any { it.contains("SMS") }
        val hasA11y = "ACCESSIBILITY" in candidate.specialAccessTags
        val hasOverlay = "OVERLAY" in candidate.specialAccessTags
        val hasAdmin = "DEVICE_ADMIN" in candidate.specialAccessTags
        val hasInstall = "INSTALL_UNKNOWN" in candidate.specialAccessTags || "android.permission.REQUEST_INSTALL_PACKAGES" in allPerms
        val sideloaded = candidate.installerSource !in setOf("com.android.vending", "com.sec.android.app.samsungapps", "SYSTEM")

        if (!candidate.hasLauncherIcon && hasA11y) {
            out.add(BackdoorIndicator("BD_HIDDEN_A11Y", "Hidden Launcher + Accessibility Service", listOf("NO_LAUNCHER", "ACCESSIBILITY"), 28, DeepConfidence.HEURISTIC_HIGH, "No launcher activity with registered AccessibilityService", "Assistive plugins or corporate tools may lack launcher icons."))
        }
        if (hasA11y && hasNet) {
            out.add(BackdoorIndicator("BD_A11Y_NET", "Accessibility + Internet", listOf("ACCESSIBILITY", "INTERNET"), 20, DeepConfidence.HEURISTIC_MEDIUM, "Can read screen content and exfiltrate over network", "Password managers with cloud sync also match."))
        }
        if (hasSms && hasNet) {
            out.add(BackdoorIndicator("BD_SMS_NET", "SMS + Internet", listOf("SMS", "INTERNET"), 18, DeepConfidence.HEURISTIC_MEDIUM, "OTP interception/forwarding capability", "Messengers and banking apps may request SMS."))
        }
        if (hasAdmin && sideloaded) {
            out.add(BackdoorIndicator("BD_ADMIN_SIDELOAD", "Device Admin + Sideloaded", listOf("DEVICE_ADMIN", "SIDELOAD"), 22, DeepConfidence.HEURISTIC_HIGH, "installer=${candidate.installerSource}", "MDM apps installed outside Play Store also match."))
        }
        if (hasDcl && hasReflect && hasExec) {
            out.add(BackdoorIndicator("BD_DCL_REFLECT_EXEC", "DCL + Reflection + OS Exec", listOf("DexClassLoader", "Reflection", "Runtime.exec"), 25, DeepConfidence.HEURISTIC_HIGH, "Co-occurrence of dynamic loading, reflection, and subprocess exec", "Complex RASP/packer frameworks may trigger this."))
        }
        if (hasEmbeddedCode && hasDcl) {
            out.add(BackdoorIndicator("BD_EMBEDDED_DCL", "Embedded DEX/APK/SO + Dynamic Loader", listOf("EMBEDDED_CODE", "DexClassLoader"), 26, DeepConfidence.HEURISTIC_HIGH, "Payload artifact staged inside assets/ with dynamic class loader", "Verify whether embedded archive is a legitimate plugin."))
        }
        if (hasOverlay && hasA11y) {
            out.add(BackdoorIndicator("BD_OVERLAY_A11Y", "Overlay + Accessibility", listOf("OVERLAY", "ACCESSIBILITY"), 22, DeepConfidence.HEURISTIC_HIGH, "Classic banking overlay + automated click combination", "Automation tools also request both."))
        }
        if (hasInstall && hasNet && sideloaded) {
            out.add(BackdoorIndicator("BD_DROPPER_INSTALL", "Sideloaded + Install Packages + Network", listOf("SIDELOAD", "INSTALL_UNKNOWN", "INTERNET"), 20, DeepConfidence.HEURISTIC_MEDIUM, "Can download and prompt installation of arbitrary APKs", "Alternative app stores match legitimately."))
        }
        if (hasAntiAnalysis && hasHighEntropy) {
            out.add(BackdoorIndicator("BD_EVASION_ENCRYPTED", "Anti-Analysis + High-Entropy Blobs", listOf("ANTI_FRIDA/DEBUG", "HIGH_ENTROPY"), 16, DeepConfidence.HEURISTIC_MEDIUM, "Environment fingerprinting plus opaque binary blobs", "Commercial DRM/games and banking RASP match."))
        }
        return out
    }

    private fun buildPermCombos(
        perms: Set<String>,
        hasSpecial: Boolean,
        specialTags: List<String>,
        isSystem: Boolean,
        installer: String
    ): List<String> {
        val out = mutableListOf<String>()
        if (isSystem) out.add("SYSTEM (privileged OS package — NOT auto-flagged as backdoor)")
        val hasNet = "android.permission.INTERNET" in perms
        if (hasNet && perms.any { it.contains("SMS") }) out.add("SMS + INTERNET")
        if (hasNet && perms.any { it.contains("CALL_LOG") }) out.add("CALL_LOG + INTERNET")
        if (hasSpecial && "ACCESSIBILITY" in specialTags && hasNet) out.add("ACCESSIBILITY + INTERNET")
        if ("OVERLAY" in specialTags && perms.any { it.contains("SMS") || it.contains("CONTACTS") }) out.add("OVERLAY + SENSITIVE")
        if ("DEVICE_ADMIN" in specialTags && installer !in setOf("com.android.vending", "SYSTEM")) out.add("DEVICE_ADMIN + NON_STORE")
        return out
    }
}
