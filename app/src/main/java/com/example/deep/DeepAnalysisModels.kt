package com.example.deep

enum class DeepSeverity(val rank: Int, val label: String) {
    CRITICAL(4, "CRITICAL"),
    HIGH(3, "HIGH"),
    MEDIUM(2, "MEDIUM"),
    LOW(1, "LOW"),
    INFO(0, "INFO")
}

enum class DeepCategory(val label: String) {
    BACKDOOR("backdoor"),
    VULN("vuln"),
    MISCONFIG("misconfig"),
    PRIVACY("privacy"),
    TRACKER("tracker"),
    INTEGRITY("integrity"),
    UNAVAILABLE("unavailable")
}

enum class DeepConfidence(val label: String) {
    CONFIRMED("confirmed"),
    HEURISTIC_HIGH("heuristic (high)"),
    HEURISTIC_MEDIUM("heuristic (medium)"),
    HEURISTIC_LOW("heuristic (low)"),
    UNAVAILABLE("unavailable")
}

enum class CoverageStatus(val label: String) {
    DONE("DONE"),
    PARTIAL("PARTIAL"),
    SKIPPED("SKIPPED"),
    UNAVAILABLE("UNAVAILABLE"),
    FAILED("FAILED")
}

enum class PrivilegeMode(val label: String) {
    NONE("none"),
    SHIZUKU("shizuku"),
    ROOT("root"),
    SAF("saf")
}

enum class CacheAccessState(val label: String) {
    UNAVAILABLE_NO_ROOT("UNAVAILABLE (no root / EACCES)"),
    UNAVAILABLE_SELINUX("UNAVAILABLE (SELinux Enforcing)"),
    UNAVAILABLE_SAF_ONLY("UNAVAILABLE (user-provided APK only)"),
    AVAILABLE_OPT_IN("READ-ONLY OPT-IN")
}

object DeepAnalysisLimits {
    const val SCANNER_VERSION = "2.1.0-deep"
    const val MAX_ZIP_ENTRIES = 12_000
    const val MAX_UNCOMPRESSED_BYTES = 192L * 1024 * 1024
    const val MAX_SINGLE_ENTRY_BYTES = 24L * 1024 * 1024
    const val MAX_DEX_BYTES_PER_FILE = 18 * 1024 * 1024
    const val MAX_SO_BYTES_PER_FILE = 16 * 1024 * 1024
    const val MAX_XML_BYTES = 4 * 1024 * 1024
    const val MAX_COMPRESSION_RATIO = 120.0
    const val MAX_FINDINGS_PER_MODULE = 60
    const val MAX_SECRETS = 80
    const val MAX_URLS = 80
    const val MAX_STRINGS_PER_DEX = 40_000
    const val MODULE_TIMEOUT_MS = 12_000L
    const val APP_TIMEOUT_MS = 45_000L
}

data class DeepEvidence(
    val file: String = "",
    val className: String = "",
    val methodName: String = "",
    val line: Int? = null,
    val offset: String = "",
    val snippet: String = "",
    val rawValue: String = ""
)

data class DeepFinding(
    val id: String,
    val ruleId: String,
    val moduleId: String,
    val title: String,
    val category: DeepCategory,
    val severity: DeepSeverity,
    val confidence: DeepConfidence,
    val cwe: List<String> = emptyList(),
    val masvs: List<String> = emptyList(),
    val evidence: DeepEvidence,
    val whyRisk: String,
    val preconditions: String = "",
    val remediation: String,
    val verify: String = "",
    val limitations: String = "",
    val fpCaveat: String = ""
)

data class ComponentSurfaceEntry(
    val type: String, // activity / activity-alias / service / receiver / provider
    val name: String,
    val exported: String, // true / false / implicit-true / unknown
    val permission: String,
    val intentFilters: List<String> = emptyList(),
    val deepLinks: List<String> = emptyList(),
    val authorities: String = "",
    val grantUriPermissions: Boolean = false,
    val taskAffinity: String = "",
    val launchMode: String = "",
    val riskRuleId: String = "",
    val evidence: String = ""
)

data class CertInfoReport(
    val sha256: String = "UNAVAILABLE",
    val issuer: String = "UNAVAILABLE",
    val subject: String = "UNAVAILABLE",
    val notBefore: String = "UNAVAILABLE",
    val notAfter: String = "UNAVAILABLE",
    val sigAlg: String = "UNAVAILABLE",
    val keyInfo: String = "UNAVAILABLE",
    val schemesDetected: List<String> = emptyList(),
    val hasJanusRisk: Boolean = false,
    val isDebugCert: Boolean = false,
    val isExpired: Boolean = false,
    val matchedKnownBad: String? = null,
    val fullDump: String = ""
)

data class NetworkSecurityConfigReport(
    val present: Boolean = false,
    val cleartextDefault: String = "UNSPECIFIED",
    val domainConfigs: List<String> = emptyList(),
    val pinSetCount: Int = 0,
    val trustsUserCas: Boolean = false,
    val rawSummary: String = ""
)

data class NativeLibraryInfo(
    val path: String,
    val abi: String,
    val sizeBytes: Long,
    val isElf: Boolean,
    val is64Bit: Boolean,
    val isStripped: Boolean,
    val hasJniOnLoad: Boolean,
    val hasRegisterNatives: Boolean,
    val dangerousImports: List<String> = emptyList(),
    val suspiciousStrings: List<String> = emptyList(),
    val entropyBits: Double = 0.0
)

data class SecretMatch(
    val kind: String,
    val previewRedacted: String,
    val rawValue: String,
    val location: String,
    val entropyBits: Double,
    val confidence: DeepConfidence,
    val isHardcodedCrypto: Boolean = false
)

data class TrackerMatch(
    val sdkName: String,
    val category: String,
    val matchedMarker: String,
    val versionHint: String = "unknown",
    val confidence: DeepConfidence,
    val cveMatches: List<String> = emptyList()
)

data class BackdoorIndicator(
    val ruleId: String,
    val title: String,
    val components: List<String>,
    val weight: Int,
    val confidence: DeepConfidence,
    val evidence: String,
    val fpCaveat: String
)

data class CacheAuditReport(
    val accessState: CacheAccessState = CacheAccessState.UNAVAILABLE_NO_ROOT,
    val reason: String = "EACCES: Android sandbox blocks /data/data/<pkg> without root UID.",
    val privilegeUsed: PrivilegeMode = PrivilegeMode.NONE,
    val filesScanned: Int = 0,
    val suspiciousFiles: List<String> = emptyList(),
    val dbSchemas: List<String> = emptyList(),
    val secretMatches: List<SecretMatch> = emptyList(),
    val limitations: String = "Private app storage (/data/data/<pkg>, /data/user/<uId>/<pkg>) cannot be read without explicit root confirmation. No mock/simulated cache data is shown."
)

data class ModuleCoverage(
    val moduleId: String,
    val title: String,
    val status: CoverageStatus,
    val findingsCount: Int = 0,
    val durationMs: Long = 0L,
    val reason: String = "",
    val limitations: String = ""
)

data class DeepReportHeader(
    val packageName: String,
    val label: String,
    val versionName: String,
    val versionCode: Long,
    val uid: Int,
    val userId: Int,
    val profile: String,
    val installerSource: String,
    val isSystem: Boolean,
    val apkPath: String,
    val apkSha256: String,
    val apkSizeBytes: Long,
    val splitApkPaths: List<String>,
    val certSha256: String,
    val targetSdk: Int,
    val minSdk: Int,
    val abis: List<String>,
    val timestamp: Long,
    val scannerVersion: String = DeepAnalysisLimits.SCANNER_VERSION,
    val rulesetVersion: String = DeepRuleset.DEFAULT_RULESET_VERSION,
    val privilegesUsed: PrivilegeMode = PrivilegeMode.NONE,
    val sourceOrigin: String = "installed", // installed | saf-user-provided
    val isPackedOrObfuscated: Boolean = false,
    val hasDynamicCodeLoading: Boolean = false,
    val dexCount: Int = 0,
    val totalDexClasses: Int = 0,
    val totalDexMethods: Int = 0
)

data class DeepAppReport(
    val header: DeepReportHeader,
    val findings: List<DeepFinding>,
    val components: List<ComponentSurfaceEntry>,
    val certInfo: CertInfoReport,
    val networkConfig: NetworkSecurityConfigReport,
    val nativeLibs: List<NativeLibraryInfo>,
    val secrets: List<SecretMatch>,
    val urls: List<String>,
    val trackers: List<TrackerMatch>,
    val backdoorScore: Int,
    val backdoorIndicators: List<BackdoorIndicator>,
    val cacheReport: CacheAuditReport,
    val coverage: List<ModuleCoverage>,
    val permissionsRequested: List<String>,
    val permissionsGranted: List<String>,
    val specialAccess: List<String>,
    val permissionCombos: List<String>,
    val limitations: List<String>,
    val honestSummary: String
)

data class DeepAppCandidate(
    val packageName: String,
    val label: String,
    val versionName: String,
    val versionCode: Long,
    val uid: Int,
    val userId: Int,
    val isSystem: Boolean,
    val installerSource: String,
    val targetSdk: Int,
    val minSdk: Int,
    val hasLauncherIcon: Boolean,
    val apkSizeBytes: Long,
    val sourceDir: String,
    val splitDirs: List<String>,
    val hasSpecialAccess: Boolean,
    val specialAccessTags: List<String>,
    val dangerousPerms: List<String>,
    val certSha256Hint: String,
    val canReadApk: Boolean,
    val readFailureReason: String = ""
)

data class DeepBatchProgress(
    val isRunning: Boolean = false,
    val currentAppIndex: Int = 0,
    val totalApps: Int = 0,
    val currentAppLabel: String = "",
    val currentModuleId: String = "",
    val currentModuleStatus: String = "",
    val completedCount: Int = 0,
    val isCancelled: Boolean = false
)

enum class DeepAppSort {
    LABEL,
    SIZE_DESC,
    TARGET_SDK_ASC,
    SYSTEM_FIRST
}
