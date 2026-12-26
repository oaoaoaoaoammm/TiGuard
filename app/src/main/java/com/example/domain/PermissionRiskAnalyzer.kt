package com.example.domain

/**
 * Pure-Kotlin unified security classifier for app provenance, permissions, sideloading,
 * OEM migration transfers, hidden apps, remote-access tools, and Accessibility trust.
 *
 * Used consistently by AppPermissionScanner, BankingAuditModule, AccessibilityAuditScanner,
 * and Deep Analysis UI so system/OEM components are shown informatively (0 pts) with raw
 * evidence rather than generating false positives — while real sideloaded threats,
 * masquerades, and risky third-party permission combos remain flagged.
 */
object PermissionRiskAnalyzer {

    val TRUSTED_INSTALLERS = setOf(
        "com.android.vending",
        "com.sec.android.app.samsungapps",
        "com.amazon.venezia",
        "com.huawei.appmarket",
        "com.xiaomi.mipicks",
        "com.heytap.market",
        "com.bbk.appstore",
        "com.google.android.feedback",
        "com.google.android.packageinstaller",
        "com.android.packageinstaller.system"
    )

    // Trusted OEM device-to-device migration installers (e.g., Samsung Smart Switch).
    // Apps restored via these tools are tracked separately as OEM_MIGRATION info (not blind risk sideload),
    // while permission combo checks STILL inspect them for real malware indicators.
    val OEM_MIGRATION_INSTALLERS = setOf(
        "com.sec.android.easyMover",
        "com.sec.android.easyMover.Agent",
        "com.google.android.apps.restore",
        "com.oneplus.backuprestore",
        "com.miui.huanji"
    )

    // Legitimate alternative stores shown separately so we reduce blind FPs while still noting non-Google provenance
    val KNOWN_ALT_STORES = setOf(
        "org.fdroid.fdroid",
        "org.fdroid.fdroid.privileged",
        "com.aurora.store"
    )

    val KNOWN_REMOTE_ACCESS_PACKAGES = setOf(
        "com.anydesk.anydeskandroid",
        "com.teamviewer.teamviewer.market.mobile",
        "com.teamviewer.quicksupport.market",
        "com.carriez.flutter_hbb", // RustDesk
        "com.splashtop.remote.pad.v2",
        "com.sand.airdroid",
        "com.sand.airmirror",
        "com.realvnc.viewer.android",
        "com.microsoft.rdc.androidx",
        "com.logmein.ignitionpro.android"
    )

    // Strictly assistive tools & password managers only (removed non-assistive OEM news feed com.samsung.android.app.spage)
    val KNOWN_LEGITIMATE_ACCESSIBILITY_PACKAGES = setOf(
        "com.google.android.marvin.talkback",
        "com.google.android.apps.accessibility.voiceaccess",
        "com.google.android.accessibility.switchaccess",
        "com.samsung.android.accessibility.talkback",
        "com.samsung.accessibility",
        "com.samsung.android.app.assistantmenu",
        "com.x8bit.bitwarden",
        "com.onepassword.android",
        "com.agilebits.onepassword",
        "com.kunzisoft.keepass.free",
        "com.lastpass.lpandroid",
        "com.dashlane"
    )

    // Fallback set used when PermissionInfo.protectionLevel cannot be queried
    val DANGEROUS_PERMISSIONS = setOf(
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_WAP_PUSH",
        "android.permission.RECEIVE_MMS",
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.PROCESS_OUTGOING_CALLS",
        "android.permission.READ_CONTACTS",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
        "android.permission.READ_PHONE_STATE",
        "android.permission.CALL_PHONE",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.SYSTEM_ALERT_WINDOW"
    )

    private val SMS_PERMS = setOf(
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_WAP_PUSH",
        "android.permission.RECEIVE_MMS"
    )

    private val CALL_LOG_PERMS = setOf(
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.PROCESS_OUTGOING_CALLS"
    )

    private val MEDIA_LOC_PERMS = setOf(
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION"
    )

    private val SENSITIVE_FOR_OVERLAY = SMS_PERMS + CALL_LOG_PERMS + setOf(
        "android.permission.READ_CONTACTS",
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
        "android.permission.REQUEST_INSTALL_PACKAGES"
    )

    val CRITICAL_COMBO_TOKENS = setOf(
        "SMS+NET",
        "CALL_LOG+NET",
        "A11Y+NET",
        "OVERLAY+A11Y",
        "ADMIN+SIDELOAD",
        "INSTALL+SIDELOAD"
    )

    val SYSTEM_SHARED_USER_IDS = setOf(
        "android.uid.system",
        "android.uid.phone",
        "android.uid.bluetooth",
        "android.uid.nfc",
        "android.uid.se",
        "android.uid.networkstack",
        "android.uid.shell"
    )

    // Core AOSP / Google / Microsoft platform prefixes recognized when paired with FLAG_SYSTEM or system path
    val CORE_SYSTEM_PREFIXES = listOf(
        "com.android.",
        "android",
        "com.google.",
        "com.microsoft."
    )

    // Vendor / OEM preinstalled prefixes recognized when paired with FLAG_SYSTEM or system path
    val OEM_VENDOR_PREFIXES = listOf(
        "com.samsung.",
        "com.sec.",
        "com.miui.",
        "com.xiaomi.",
        "com.huawei.",
        "com.hihonor.",
        "com.oppo.",
        "com.coloros.",
        "com.vivo.",
        "com.oneplus.",
        "com.qualcomm.",
        "com.mediatek.",
        "com.heytap.",
        "com.bbk.",
        "com.motorola.",
        "com.lge.",
        "com.sonyericsson.",
        "com.sonymobile.",
        "com.asus."
    )

    // Backwards-compatible combined list of trusted system/OEM prefixes
    val OEM_PACKAGE_PREFIXES = CORE_SYSTEM_PREFIXES + OEM_VENDOR_PREFIXES

    val TRUSTED_SYSTEM_PATHS = listOf(
        "/system/",
        "/system_ext/",
        "/product/",
        "/vendor/",
        "/odm/",
        "/apex/",
        "/prism/",
        "/opt/"
    )

    /**
     * Unified classification model across all Ti Guard scanners & UI.
     */
    enum class AppClassification {
        SYSTEM_TRUSTED,     // OS core / Google / Microsoft / platform-signed system component (0 pts info)
        OEM_PREINSTALLED,   // OEM/vendor preinstalled component (0 pts info)
        OEM_MIGRATION,      // User app transferred via trusted OEM migration tool (e.g. Smart Switch)
        STORE_APP,          // User app installed via official store (or known alt-store)
        USER_SIDELOADED,    // User app installed outside trusted stores / unknown installer
        MASQUERADE_SUSPECT  // Claims FLAG_SYSTEM or system sharedUserId without trusted origin
    }

    enum class SystemIdentity {
        USER_APP,
        LEGITIMATE_SYSTEM,
        SUSPICIOUS_MASQUERADE
    }

    data class AppSnapshot(
        val packageName: String,
        val isSystem: Boolean,
        val isSelf: Boolean,
        val hasLauncherIcon: Boolean,
        val installerPackage: String?,
        val grantedPermissions: Set<String>,
        val hasAccessibilityService: Boolean,
        val isActiveDeviceAdmin: Boolean,
        val dynamicDangerousPermissions: Set<String> = emptySet(),
        val isEnabledInputMethod: Boolean = false,
        val isPlatformSigned: Boolean = false,
        val sharedUserId: String? = null,
        val uid: Int = -1,
        val sourceDir: String = "",
        val isMigrationInstallerTrusted: Boolean = false,
        val isOemFirmwareSigned: Boolean = false
    )

    fun isSystemUidRange(uid: Int): Boolean = uid in 0..1999

    // AOSP AID_OEM_RESERVED_START..END (2900..2999) and AID_OEM_RESERVED_2_START..END (5000..5999)
    // used by vendor system daemons (e.g. Samsung Pay Framework com.samsung.android.spayfw, UID 5279).
    // Regular user/sideloaded apps start at FIRST_APPLICATION_UID = 10000 and cannot obtain these UIDs.
    fun isOemReservedSystemUid(uid: Int): Boolean = uid in 2900..2999 || uid in 5000..5999

    fun hasCoreSystemPrefix(packageName: String): Boolean =
        CORE_SYSTEM_PREFIXES.any { packageName == it || packageName.startsWith(it) }

    fun hasOemVendorPrefix(packageName: String): Boolean =
        OEM_VENDOR_PREFIXES.any { packageName == it || packageName.startsWith(it) }

    fun hasOemPrefix(packageName: String): Boolean =
        OEM_PACKAGE_PREFIXES.any { packageName == it || packageName.startsWith(it) }

    fun isTrustedSystemPath(sourceDir: String): Boolean {
        if (sourceDir.isBlank()) return false
        return TRUSTED_SYSTEM_PATHS.any { sourceDir.startsWith(it) }
    }

    fun isMigrationInstaller(installerPackage: String?): Boolean {
        val installer = installerPackage?.trim().orEmpty()
        return installer in OEM_MIGRATION_INSTALLERS
    }

    /**
     * Verifies that an OEM migration installer package (e.g. Samsung Smart Switch / easyMover)
     * is itself preinstalled on the firmware, platform-signed, or installed from an official store —
     * NEVER trusting the bare installer package name string alone.
     */
    fun isVerifiedMigrationInstallerPackage(
        installerPkg: String?,
        installerIsSystem: Boolean,
        installerSourceDir: String,
        installerInstallerPkg: String?,
        installerCertDigests: Set<String> = emptySet(),
        platformCertDigests: Set<String> = emptySet()
    ): Boolean {
        val pkg = installerPkg?.trim().orEmpty()
        if (pkg !in OEM_MIGRATION_INSTALLERS) return false
        val platformSigned = platformCertDigests.isNotEmpty() && installerCertDigests.any { it in platformCertDigests }
        val installerOfInstaller = installerInstallerPkg?.trim().orEmpty()
        val fromTrustedStore = installerOfInstaller in TRUSTED_INSTALLERS
        val systemPath = isTrustedSystemPath(installerSourceDir)
        return platformSigned ||
            (installerIsSystem && systemPath && (installerOfInstaller.isEmpty() || fromTrustedStore)) ||
            fromTrustedStore
    }

    fun isTrustedStoreOrSystemInstaller(installerPackage: String?): Boolean {
        val installer = installerPackage?.trim().orEmpty()
        return installer in TRUSTED_INSTALLERS || installer in KNOWN_ALT_STORES
    }

    fun isPreinstalledClassification(cls: AppClassification): Boolean =
        cls == AppClassification.SYSTEM_TRUSTED || cls == AppClassification.OEM_PREINSTALLED

    fun systemSignals(app: AppSnapshot): List<String> = buildList {
        if (app.isSystem) add("FLAG_SYSTEM/UPDATED")
        if (app.isPlatformSigned) add("PLATFORM_SIGNED")
        if (app.isOemFirmwareSigned) add("OEM_FIRMWARE_SIGNED")
        if (!app.sharedUserId.isNullOrBlank() && app.sharedUserId in SYSTEM_SHARED_USER_IDS) {
            add("sharedUserId=${app.sharedUserId}")
        }
        if (isSystemUidRange(app.uid)) add("UID=${app.uid}")
        else if (isOemReservedSystemUid(app.uid)) add("OEM_RESERVED_UID=${app.uid}")
        if (isTrustedSystemPath(app.sourceDir)) add("SYS_PATH")
        if (hasCoreSystemPrefix(app.packageName)) add("CORE_VENDOR_PREFIX")
        else if (hasOemVendorPrefix(app.packageName)) add("OEM_PREFIX")
    }

    /**
     * Single source of truth for classifying any installed Android app.
     *
     * Key security guarantees:
     * - NEVER trusts a bare package prefix (e.g. com.google.* or com.microsoft.*) on a user app
     *   without FLAG_SYSTEM, platform signature, system UID, or a read-only system partition path.
     * - NEVER flags genuine Google/Microsoft/OEM preinstalled system components as masquerade
     *   or sideloaded simply because their signing key differs from the AOSP 'android' cert.
     * - Flags sideloaded packages claiming FLAG_SYSTEM or system sharedUserId without trusted
     *   origin/signature/path as MASQUERADE_SUSPECT.
     */
    fun classifyApp(app: AppSnapshot): AppClassification {
        val claimsSystem = app.isSystem ||
            (!app.sharedUserId.isNullOrBlank() && app.sharedUserId in SYSTEM_SHARED_USER_IDS)
        val trustedPath = isTrustedSystemPath(app.sourceDir)
        val installerTrim = app.installerPackage?.trim().orEmpty()
        val hasNullInstaller = installerTrim.isEmpty()
        val isSelfInstaller = installerTrim.isNotEmpty() && installerTrim == app.packageName
        val fromTrustedStore = isTrustedStoreOrSystemInstaller(installerTrim)
        val fromMigration = isMigrationInstaller(installerTrim) && app.isMigrationInstallerTrusted
        val hasTrustedPrefix = hasCoreSystemPrefix(app.packageName) || hasOemVendorPrefix(app.packageName)
        val isOemSignedVendorApp = app.isOemFirmwareSigned && hasTrustedPrefix
        // Android PackageManager enforces matching signing cert on self-updates for preinstalled/OEM-signed apps.
        val isVerifiedSelfUpdate = isSelfInstaller && (app.isSystem || app.isOemFirmwareSigned) && hasTrustedPrefix
        val fromUntrustedInstaller = !hasNullInstaller && !fromTrustedStore && !fromMigration && !isVerifiedSelfUpdate

        if (claimsSystem) {
            // Hard rule: platform key or system UID (0..1999) is authoritative OS trust.
            if (app.isPlatformSigned || isSystemUidRange(app.uid)) {
                return if (hasOemVendorPrefix(app.packageName) && !hasCoreSystemPrefix(app.packageName)) {
                    AppClassification.OEM_PREINSTALLED
                } else {
                    AppClassification.SYSTEM_TRUSTED
                }
            }
            // AOSP OEM-reserved UIDs (2900..2999, 5000..5999) cannot be claimed by sideloaded APKs.
            if (isOemReservedSystemUid(app.uid) && (app.isSystem || app.isOemFirmwareSigned || hasOemVendorPrefix(app.packageName))) {
                return if (hasCoreSystemPrefix(app.packageName) && !hasOemVendorPrefix(app.packageName)) {
                    AppClassification.SYSTEM_TRUSTED
                } else {
                    AppClassification.OEM_PREINSTALLED
                }
            }
            // OEM firmware-signed vendor/core component without an untrusted installer.
            if (isOemSignedVendorApp && !fromUntrustedInstaller) {
                return if (hasOemVendorPrefix(app.packageName) && !hasCoreSystemPrefix(app.packageName)) {
                    AppClassification.OEM_PREINSTALLED
                } else {
                    AppClassification.SYSTEM_TRUSTED
                }
            }
            // Reject any app installed from an untrusted non-store installer claiming system identity
            // unless it physically resides on a read-only system partition.
            if (fromUntrustedInstaller && !trustedPath) {
                return AppClassification.MASQUERADE_SUSPECT
            }
            // Read-only system partition path (/system, /product, /vendor, /system_ext, /apex, /odm, /prism, /opt)
            if (trustedPath && app.isSystem) {
                return if (hasOemVendorPrefix(app.packageName)) {
                    AppClassification.OEM_PREINSTALLED
                } else {
                    AppClassification.SYSTEM_TRUSTED
                }
            }
            // Updated system apps live in /data/app/... with FLAG_SYSTEM|FLAG_UPDATED_SYSTEM_APP
            // and trusted vendor/OEM prefix + null/store/migration/self-update installer.
            if (app.isSystem && (hasNullInstaller || fromTrustedStore || fromMigration || isVerifiedSelfUpdate)) {
                if (hasCoreSystemPrefix(app.packageName)) return AppClassification.SYSTEM_TRUSTED
                if (hasOemVendorPrefix(app.packageName)) return AppClassification.OEM_PREINSTALLED
            }
            // Anything else claiming FLAG_SYSTEM or system sharedUserId lacks verified provenance.
            return AppClassification.MASQUERADE_SUSPECT
        }

        // User-space app that cryptographically matches an un-updated OEM/core firmware certificate
        // AND carries a trusted vendor/core prefix with non-hostile installer (e.g. Samsung Wallet/Notes/Wearable).
        if (isOemSignedVendorApp && (hasNullInstaller || fromTrustedStore || fromMigration || isVerifiedSelfUpdate)) {
            return if (hasOemVendorPrefix(app.packageName) && !hasCoreSystemPrefix(app.packageName)) {
                AppClassification.OEM_PREINSTALLED
            } else {
                AppClassification.SYSTEM_TRUSTED
            }
        }

        // User-space app classification
        return when {
            fromTrustedStore -> AppClassification.STORE_APP
            fromMigration -> AppClassification.OEM_MIGRATION
            else -> AppClassification.USER_SIDELOADED
        }
    }

    /**
     * Backwards-compatible helper delegating to [classifyApp].
     */
    fun classifySystemIdentity(app: AppSnapshot): SystemIdentity = when (classifyApp(app)) {
        AppClassification.SYSTEM_TRUSTED,
        AppClassification.OEM_PREINSTALLED -> SystemIdentity.LEGITIMATE_SYSTEM
        AppClassification.MASQUERADE_SUSPECT -> SystemIdentity.SUSPICIOUS_MASQUERADE
        AppClassification.STORE_APP,
        AppClassification.OEM_MIGRATION,
        AppClassification.USER_SIDELOADED -> SystemIdentity.USER_APP
    }

    data class AppRiskSummary(
        val inspectedCount: Int,
        val dangerousPermAppsCount: Int,
        val sideloadedCount: Int,
        val migrationCount: Int,
        val altStoreCount: Int,
        val hiddenUserAppsCount: Int,
        val nonSystemDeviceAdmins: List<String>,
        val remoteAccessApps: List<String>,
        val riskyCombos: List<String>,
        val hasCriticalCombo: Boolean
    )

    enum class AccessibilityTrust {
        SYSTEM_OR_OEM,
        KNOWN_ASSISTIVE_OR_PWD_MANAGER,
        UNVERIFIED_THIRD_PARTY
    }

    fun isSideloaded(app: AppSnapshot): Boolean {
        if (app.isSelf) return false
        return when (classifyApp(app)) {
            AppClassification.USER_SIDELOADED -> true
            AppClassification.MASQUERADE_SUSPECT ->
                isSideloadedInstaller(app.installerPackage, app.isMigrationInstallerTrusted)
            else -> false
        }
    }

    fun isSideloadedInstaller(
        installerPackage: String?,
        migrationInstallerTrusted: Boolean = false
    ): Boolean {
        val installer = installerPackage?.trim().orEmpty()
        if (installer.isEmpty()) return true
        if (installer in OEM_MIGRATION_INSTALLERS) return !migrationInstallerTrusted
        return installer !in TRUSTED_INSTALLERS &&
            installer !in KNOWN_ALT_STORES
    }

    fun isAltStoreInstaller(installerPackage: String?): Boolean {
        val installer = installerPackage?.trim().orEmpty()
        return installer in KNOWN_ALT_STORES
    }

    fun evaluateCombinations(app: AppSnapshot): List<String> {
        if (app.isSelf) return emptyList()
        val cls = classifyApp(app)
        // Exclude legitimate preinstalled system/OEM components from penalty combos (shown informatively as 0 pts)
        if (isPreinstalledClassification(cls)) return emptyList()
        val perms = app.grantedPermissions
        val hasNet = "android.permission.INTERNET" in perms
        val hasSms = perms.any { it in SMS_PERMS }
        val hasCallLog = perms.any { it in CALL_LOG_PERMS }
        val hasMediaOrLoc = perms.any { it in MEDIA_LOC_PERMS }
        val hasOverlay = "android.permission.SYSTEM_ALERT_WINDOW" in perms
        val hasInstall = "android.permission.REQUEST_INSTALL_PACKAGES" in perms
        val hasSensitive = perms.any { it in SENSITIVE_FOR_OVERLAY }
        val sideloaded = cls == AppClassification.USER_SIDELOADED || cls == AppClassification.MASQUERADE_SUSPECT

        val combos = mutableListOf<String>()
        if (hasSms && hasNet) combos.add("SMS+NET")
        if (hasCallLog && hasNet) combos.add("CALL_LOG+NET")
        if (app.hasAccessibilityService && hasNet) combos.add("A11Y+NET")
        if (app.hasAccessibilityService && hasOverlay) combos.add("OVERLAY+A11Y")
        if (hasMediaOrLoc && hasNet) combos.add("SENSOR+NET")
        if (app.isActiveDeviceAdmin && sideloaded) combos.add("ADMIN+SIDELOAD")
        if (hasInstall && sideloaded) combos.add("INSTALL+SIDELOAD")
        if (hasInstall && hasNet && !sideloaded) combos.add("INSTALL+NET")
        if (hasOverlay && hasSensitive) combos.add("OVERLAY+SENSITIVE")
        return combos
    }

    fun analyzeApps(apps: List<AppSnapshot>): AppRiskSummary {
        var dangerousCount = 0
        var sideloadedCount = 0
        var migrationCount = 0
        var altStoreCount = 0
        var hiddenCount = 0
        val admins = mutableListOf<String>()
        val remoteApps = mutableListOf<String>()
        val riskyCombos = mutableListOf<String>()
        var hasCritical = false

        for (app in apps) {
            if (app.isSelf) continue

            val cls = classifyApp(app)
            val isPreinstalled = isPreinstalledClassification(cls)
            val hasDangerous = app.dynamicDangerousPermissions.isNotEmpty() ||
                app.grantedPermissions.any { it in DANGEROUS_PERMISSIONS }
            if (!isPreinstalled && hasDangerous) {
                dangerousCount++
            }
            when (cls) {
                AppClassification.USER_SIDELOADED -> sideloadedCount++
                AppClassification.MASQUERADE_SUSPECT -> if (isSideloadedInstaller(app.installerPackage)) sideloadedCount++
                AppClassification.OEM_MIGRATION -> migrationCount++
                AppClassification.STORE_APP -> {
                    if (isAltStoreInstaller(app.installerPackage)) altStoreCount++
                }
                else -> Unit
            }
            // Exclude legitimate enabled keyboards (IMEs) and preinstalled components from hidden-launcher heuristic
            if (!isPreinstalled && !app.hasLauncherIcon && !app.isEnabledInputMethod) {
                hiddenCount++
            }
            if (!isPreinstalled && app.isActiveDeviceAdmin) {
                admins.add(app.packageName)
            }
            if (app.packageName in KNOWN_REMOTE_ACCESS_PACKAGES) {
                remoteApps.add(app.packageName)
            }
            val combos = evaluateCombinations(app)
            if (combos.isNotEmpty()) {
                val highRisk = combos.filter { it != "SENSOR+NET" }
                if (highRisk.isNotEmpty()) {
                    if (highRisk.any { it in CRITICAL_COMBO_TOKENS }) hasCritical = true
                    riskyCombos.add("${shortLabel(app.packageName)} (${highRisk.joinToString(",")})")
                }
            }
        }

        // Deterministic ordering independent of package scan order
        return AppRiskSummary(
            inspectedCount = apps.size,
            dangerousPermAppsCount = dangerousCount,
            sideloadedCount = sideloadedCount,
            migrationCount = migrationCount,
            altStoreCount = altStoreCount,
            hiddenUserAppsCount = hiddenCount,
            nonSystemDeviceAdmins = admins.map { shortLabel(it) }.sorted(),
            remoteAccessApps = remoteApps.map { shortLabel(it) }.sorted(),
            riskyCombos = riskyCombos.sorted().take(12),
            hasCriticalCombo = hasCritical
        )
    }

    /**
     * Never blindly trust a package name in KNOWN_LEGITIMATE_ACCESSIBILITY_PACKAGES
     * if it was sideloaded (prevents package-name spoofing / repackaged stalkerware bypass).
     */
    fun classifyAccessibilityService(
        packageName: String,
        isSystemApp: Boolean,
        isSideloadedApp: Boolean = false
    ): AccessibilityTrust {
        return when {
            isSystemApp -> AccessibilityTrust.SYSTEM_OR_OEM
            packageName in KNOWN_LEGITIMATE_ACCESSIBILITY_PACKAGES && !isSideloadedApp ->
                AccessibilityTrust.KNOWN_ASSISTIVE_OR_PWD_MANAGER
            else -> AccessibilityTrust.UNVERIFIED_THIRD_PARTY
        }
    }

    private fun shortLabel(pkg: String): String {
        val parts = pkg.split('.')
        return if (parts.size >= 2) parts.takeLast(2).joinToString(".") else pkg
    }
}
