package com.example.model

enum class AppLanguage(val code: String, val label: String) {
    AUTO("auto", "AUTO"),
    RU("ru", "RU"),
    EN("en", "EN");

    fun resolved(systemLocale: java.util.Locale = java.util.Locale.getDefault()): AppLanguage = when (this) {
        AUTO -> if (systemLocale.language.equals("ru", ignoreCase = true)) RU else EN
        RU -> RU
        EN -> EN
    }

    fun toggled(): AppLanguage = when (this) {
        AUTO -> RU
        RU -> EN
        EN -> AUTO
    }

    companion object {
        fun fromCode(code: String?): AppLanguage =
            entries.firstOrNull { it.code.equals(code, ignoreCase = true) } ?: AUTO
    }
}

enum class ThemeMode {
    LIGHT,
    DARK,
    AUTO;

    fun next(): ThemeMode = when (this) {
        LIGHT -> DARK
        DARK -> AUTO
        AUTO -> LIGHT
    }

    companion object {
        fun fromName(name: String?): ThemeMode =
            entries.firstOrNull { it.name.equals(name, ignoreCase = true) } ?: LIGHT
    }
}

enum class IconSyncPolicy {
    ASK_CONFIRM,
    ALWAYS_SWITCH,
    KEEP_CURRENT;

    companion object {
        fun fromName(name: String?): IconSyncPolicy =
            entries.firstOrNull { it.name.equals(name, ignoreCase = true) } ?: ASK_CONFIRM
    }
}

sealed class LastScanState {
    data object Loading : LastScanState()
    data object None : LastScanState()
    data class Available(
        val reportId: Long,
        val timestamp: Long,
        val totalScore: Int,
        val passedCount: Int,
        val warningCount: Int,
        val criticalCount: Int,
        val scanMode: ScanMode,
        val durationMs: Long,
        val deviceLabel: String
    ) : LastScanState()
    data class Unavailable(val reason: String) : LastScanState()
}

enum class MainTab {
    SHIELD,
    DEEP,
    NETWORK,
    KNOX,
    HISTORY
}

enum class ScanMode(
    val estimatedSecondsLabel: String,
    val batteryImpact: String
) {
    EMERGENCY("~1s", "LOW"),
    STANDARD("~2s", "LOW"),
    DEEP("~4s", "MED");

    companion object {
        fun fromName(name: String?): ScanMode =
            entries.firstOrNull { it.name.equals(name, ignoreCase = true) } ?: STANDARD
    }
}

enum class CheckCategory {
    SYSTEM,
    ENCRYPTION,
    BIOMETRICS,
    DEVELOPER,
    NETWORK,
    APPS,
    ACCESSIBILITY,
    ARCHIVE,
    CVE,
    KNOX,
    CRYPTO,
    BANKING
}

enum class CheckStatus {
    PASS,
    WARNING,
    CRITICAL,
    INFO,
    UNREADABLE
}

enum class EvidenceConfidence {
    CONFIRMED,
    HEURISTIC,
    UNAVAILABLE
}

enum class LedgerSeverity {
    BLOCKER,
    CRITICAL,
    MAJOR,
    MINOR,
    INFO
}

enum class SettingsTarget {
    NONE,
    GENERAL_SETTINGS,
    SECURITY_SETTINGS,
    BIOMETRICS_SETTINGS,
    DEVICE_INFO,
    SYSTEM_UPDATE,
    DEVELOPER_OPTIONS,
    WIFI_SETTINGS,
    PRIVATE_DNS_SETTINGS,
    VPN_SETTINGS,
    NETWORK_SETTINGS,
    PRIVACY_SETTINGS,
    APP_NOTIFICATIONS,
    LOCATION_SETTINGS,
    ACCESSIBILITY_SETTINGS,
    APPS_SETTINGS,
    DEVICE_ADMIN_SETTINGS
}

enum class ChecklistCategory {
    AUTO_BLOCKER,
    KNOX_VAULT,
    ANTI_THEFT,
    PRIVACY_PERMISSIONS,
    HARDWARE
}

data class AffectedAppEvidence(
    val packageName: String,
    val appLabel: String,
    val uid: Int,
    val profile: String,
    val installerSource: String,
    val targetSdk: Int,
    val minSdk: Int,
    val requestedPermissions: List<String> = emptyList(),
    val grantedPermissions: List<String> = emptyList(),
    val specialAccess: List<String> = emptyList(),
    val flags: List<String> = emptyList(),
    val riskRuleId: String = "",
    val evidence: String = "",
    val signingSha256: String = "",
    val signingSchemes: String = ""
)

data class FindingEvidence(
    val moduleClass: String,
    val apiSource: String,
    val rawKeyValue: String,
    val readMethod: String,
    val riskReasonRu: String,
    val riskReasonEn: String,
    val remediationStepsRu: String,
    val remediationStepsEn: String,
    val intentAction: String = "",
    val expectedSettingKey: String = "",
    val adbCommand: String = "",
    val limitationsRu: String = "",
    val limitationsEn: String = "",
    val affectedApps: List<AffectedAppEvidence> = emptyList(),
    val evidenceType: String = "API / Settings",
    val proofTag: String = "[КОД]",
    val regressionTestRu: String = "",
    val regressionTestEn: String = ""
)

data class PointLedgerEntry(
    val ruleId: String,
    val itemKey: String,
    val moduleId: String,
    val moduleClass: String,
    val category: CheckCategory,
    val points: Int,
    val maxWeight: Int,
    val pointsLostRaw: Float,
    val formula: String,
    val severity: LedgerSeverity,
    val status: CheckStatus,
    val confidence: EvidenceConfidence,
    val evidenceType: String,
    val sourceApi: String,
    val rawValue: String,
    val rawDetail: String,
    val readMethod: String,
    val affectedSummary: String,
    val affectedApps: List<AffectedAppEvidence> = emptyList(),
    val whyRiskRu: String,
    val whyRiskEn: String,
    val remediationRu: String,
    val remediationEn: String,
    val intentAction: String = "",
    val settingsTarget: SettingsTarget = SettingsTarget.NONE,
    val expectedSettingKey: String = "",
    val adbCommand: String = "",
    val limitationsRu: String = "",
    val limitationsEn: String = "",
    val proofTag: String = "[КОД]",
    val regressionTestRu: String = "",
    val regressionTestEn: String = ""
)

data class KnoxPackageState(
    val packageName: String,
    val label: String,
    val installed: Boolean,
    val versionName: String = ""
)

data class KnoxDeviceStatus(
    val isSamsung: Boolean = false,
    val warrantyBit: String = "UNAVAILABLE",
    val flashLocked: String = "UNAVAILABLE",
    val vbmetaDeviceState: String = "UNAVAILABLE",
    val verityMode: String = "UNAVAILABLE",
    val secureBoot: String = "UNAVAILABLE",
    val bootloader: String = "UNAVAILABLE",
    val securityPatch: String = "UNAVAILABLE",
    val oemUnlockSupported: String = "UNAVAILABLE",
    val oemUnlockAllowed: String = "UNAVAILABLE",
    val knoxPackages: List<KnoxPackageState> = emptyList(),
    val activeDeviceAdmins: List<String> = emptyList(),
    val deviceOwnerHint: String = "UNAVAILABLE",
    val profileOwnerHint: String = "UNAVAILABLE",
    val userProfilesCount: Int = 1,
    val hasWorkProfile: Boolean = false,
    val hasSecureFolder: Boolean = false,
    val crossProfileCount: Int = 0,
    val knoxSdkAvailable: Boolean = false,
    val checkedAt: Long = System.currentTimeMillis()
)

data class AuditCheckItem(
    val key: String,
    val category: CheckCategory,
    val status: CheckStatus,
    val weight: Int,
    val rawValue: String,
    val extraDetail: String = "",
    val settingsTarget: SettingsTarget = SettingsTarget.NONE,
    val confidence: EvidenceConfidence = EvidenceConfidence.CONFIRMED,
    val moduleId: String = "device_system",
    val pointsImpact: Int = 0,
    val evidence: FindingEvidence? = null
)

data class ScoreImpact(
    val checkKey: String,
    val category: CheckCategory,
    val status: CheckStatus,
    val confidence: EvidenceConfidence,
    val maxWeight: Int,
    val pointsLost: Float,
    val normalizedDeduction: Int,
    val rawValue: String
)

data class NetworkSnapshot(
    val isConnected: Boolean = false,
    val transportType: String = "NONE",
    val isVpnActive: Boolean = false,
    val isValidated: Boolean = false,
    val isCaptivePortal: Boolean = false,
    val isMetered: Boolean = false,
    val isNotRoaming: Boolean = true,
    val privateDnsMode: String = "unknown",
    val privateDnsHost: String = "",
    val hasProxy: Boolean = false,
    val proxyHost: String = "",
    val proxyPacUrl: String = "",
    val globalHttpProxySetting: String = "UNAVAILABLE",
    val wifiSecurityType: String = "UNREADABLE",
    val wifiSsidState: String = "UNAVAILABLE_NO_LOCATION",
    val wifiBssidState: String = "UNAVAILABLE_NO_LOCATION",
    val wifiRssiDbm: Int? = null,
    val wifiChannel: Int? = null,
    val wifiMacRandomizedState: String = "UNAVAILABLE",
    val downKbps: Int = 0,
    val upKbps: Int = 0,
    val wifiLinkSpeedMbps: Int? = null,
    val wifiFrequencyMhz: Int? = null,
    val interfaceName: String = "",
    val ipAddresses: List<String> = emptyList(),
    val ipv6Addresses: List<String> = emptyList(),
    val linkPrefixes: List<String> = emptyList(),
    val gatewayAddresses: List<String> = emptyList(),
    val dnsServers: List<String> = emptyList(),
    val dhcpServer: String = "UNAVAILABLE",
    val vpnAlwaysOnHint: String = "UNAVAILABLE",
    val vpnLockdownHint: String = "UNAVAILABLE",
    val vpnPackageHint: String = "UNAVAILABLE",
    val airplaneModeOn: Boolean = false,
    val dataSaverState: String = "UNAVAILABLE",
    val cellularGeneration: String = "NONE",
    val isRoaming: Boolean = false,
    val tetheringState: String = "UNAVAILABLE",
    val wifiDirectState: String = "UNAVAILABLE",
    val adbWifiEnabled: String = "UNAVAILABLE",
    val adbTcpPortProp: String = "UNAVAILABLE",
    val pairedWirelessDevicesState: String = "UNAVAILABLE",
    val activeConnectionsState: String = "UNAVAILABLE_NO_USAGE_ACCESS_OR_ROOT",
    val openLocalPorts: List<Int> = emptyList(),
    val updatedAt: Long = System.currentTimeMillis()
)

data class ChecklistItemDef(
    val key: String,
    val category: ChecklistCategory,
    val weight: Int,
    val settingsTarget: SettingsTarget,
    val titleRu: String,
    val titleEn: String,
    val pathRu: String,
    val pathEn: String,
    val descRu: String,
    val descEn: String
)

data class ScoreBreakdown(
    val totalScore: Int = 0,
    val systemScore: Int = 0,
    val networkScore: Int = 0,
    val knoxScore: Int = 0,
    val appScore: Int = 100,
    val cryptoScore: Int = 100,
    val bankingScore: Int = 100,
    val passedCount: Int = 0,
    val warningCount: Int = 0,
    val criticalCount: Int = 0,
    val unreadableCount: Int = 0,
    val rawTotalBeforeCap: Int = 0,
    val totalDeductions: Int = 0,
    val capReason: String = "",
    val impacts: List<ScoreImpact> = emptyList(),
    val ledger: List<PointLedgerEntry> = emptyList(),
    val unavailableLedger: List<PointLedgerEntry> = emptyList()
)

data class SavedReportDetail(
    val reportId: Long,
    val timestamp: Long,
    val deviceLabel: String,
    val patchLevel: String,
    val scanMode: ScanMode = ScanMode.STANDARD,
    val durationMs: Long = 0L,
    val breakdown: ScoreBreakdown,
    val items: List<AuditCheckItem>
)

data class ApkInspectionReport(
    val displayName: String,
    val sizeBytes: Long,
    val magicMatchesArchive: Boolean,
    val hasDoubleExtension: Boolean,
    val entryCount: Int,
    val totalUncompressedBytes: Long,
    val maxCompressionRatio: Double,
    val zipBombSuspected: Boolean,
    val maxEntropyBits: Double,
    val suspiciousSchemeHits: List<String>,
    val analysisTimeMs: Long,
    val error: String? = null,
    val pathTraversalHits: List<String> = emptyList(),
    val nestedArchiveHits: List<String> = emptyList(),
    val nonRootDexHits: List<String> = emptyList(),
    val unknownSizeEntries: Int = 0,
    val cryptoFindings: List<String> = emptyList()
)

data class CveSyncStatus(
    val advisoryCount: Int = 0,
    val lastUpdatedAt: Long = 0L,
    val lastSource: String = "BUNDLED",
    val isSyncing: Boolean = false,
    val lastError: String? = null
)
