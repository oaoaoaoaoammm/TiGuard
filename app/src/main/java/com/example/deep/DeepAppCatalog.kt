package com.example.deep

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.view.inputmethod.InputMethodManager
import java.io.File
import java.security.MessageDigest

/**
 * Enumerates installed packages visible under existing privacy-first <queries>
 * (NO QUERY_ALL_PACKAGES requested). Honest read-access checks for each APK path.
 */
object DeepAppCatalog {

    private const val MAX_CANDIDATES = 400

    fun loadVisibleApps(context: Context): List<DeepAppCandidate> {
        val pm = context.packageManager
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

        val activeAdmins = runCatching {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
            dpm?.activeAdmins?.mapNotNull { it.packageName }?.toSet().orEmpty()
        }.getOrDefault(emptySet())

        val enabledImes = runCatching {
            val imm = context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            imm?.enabledInputMethodList?.mapNotNull { it.packageName }?.toSet().orEmpty()
        }.getOrDefault(emptySet())

        val packages = runCatching {
            val flags = PackageManager.GET_PERMISSIONS or
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) PackageManager.GET_SIGNING_CERTIFICATES
                else @Suppress("DEPRECATION") PackageManager.GET_SIGNATURES
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(flags)
            }.take(MAX_CANDIDATES)
        }.getOrDefault(emptyList())

        return packages.mapNotNull { info -> toCandidate(pm, info, launcherPkgs, a11yPkgs, activeAdmins, enabledImes) }
            .sortedBy { it.label.lowercase() }
    }

    private fun toCandidate(
        pm: PackageManager,
        info: PackageInfo,
        launcherPkgs: Set<String>,
        a11yPkgs: Set<String>,
        activeAdmins: Set<String>,
        enabledImes: Set<String>
    ): DeepAppCandidate? {
        val pkg = info.packageName
        val appInfo = info.applicationInfo ?: return null
        val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
            (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        val label = runCatching { appInfo.loadLabel(pm).toString() }.getOrDefault(pkg).ifBlank { pkg }
        val vCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) info.longVersionCode
        else @Suppress("DEPRECATION") info.versionCode.toLong()
        val uid = appInfo.uid
        val userId = if (uid >= 0) uid / 100_000 else 0
        val installer = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(pkg).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(pkg)
            }
        }.getOrNull() ?: if (isSystem) "SYSTEM" else "SIDELOAD/UNKNOWN"

        val sourceDir = appInfo.sourceDir.orEmpty()
        val splitDirs = appInfo.splitSourceDirs?.toList().orEmpty()
        val apkFile = if (sourceDir.isNotBlank()) File(sourceDir) else null
        val canRead = apkFile != null && apkFile.exists() && apkFile.canRead()
        val failReason = when {
            apkFile == null || sourceDir.isBlank() -> "sourceDir empty (package visibility)"
            !apkFile.exists() -> "APK file not found at sourceDir"
            !apkFile.canRead() -> "EACCES / SELinux denies read on APK path"
            else -> ""
        }
        val sizeBytes = if (canRead) apkFile.length() else 0L

        val reqPerms = info.requestedPermissions?.toList().orEmpty()
        val reqFlags = info.requestedPermissionsFlags
        val grantedPerms = mutableSetOf<String>()
        if (reqFlags != null) {
            for (i in 0 until minOf(reqPerms.size, reqFlags.size)) {
                if ((reqFlags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) {
                    grantedPerms.add(reqPerms[i])
                }
            }
        }
        val specialTags = buildList {
            if (pkg in a11yPkgs) add("ACCESSIBILITY")
            if (pkg in activeAdmins) add("DEVICE_ADMIN")
            if ("android.permission.SYSTEM_ALERT_WINDOW" in grantedPerms) add("OVERLAY")
            if ("android.permission.REQUEST_INSTALL_PACKAGES" in grantedPerms) add("INSTALL_UNKNOWN")
            if ("android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" in reqPerms) add("NOTIF_LISTENER")
            if ("android.permission.BIND_VPN_SERVICE" in reqPerms) add("VPN_SERVICE")
            if (pkg in enabledImes) add("IME")
        }
        val dangerousPerms = grantedPerms.filter { perm ->
            perm in com.example.domain.PermissionRiskAnalyzer.DANGEROUS_PERMISSIONS
        }.map { it.substringAfterLast('.') }.sorted()

        val certSha = readFirstCertSha256(info)

        return DeepAppCandidate(
            packageName = pkg,
            label = label,
            versionName = info.versionName.orEmpty().ifBlank { "n/a" },
            versionCode = vCode,
            uid = uid,
            userId = userId,
            isSystem = isSystem,
            installerSource = installer,
            targetSdk = appInfo.targetSdkVersion,
            minSdk = appInfo.minSdkVersion,
            hasLauncherIcon = pkg in launcherPkgs,
            apkSizeBytes = sizeBytes,
            sourceDir = sourceDir,
            splitDirs = splitDirs,
            hasSpecialAccess = specialTags.isNotEmpty(),
            specialAccessTags = specialTags,
            dangerousPerms = dangerousPerms,
            certSha256Hint = certSha,
            canReadApk = canRead,
            readFailureReason = failReason
        )
    }

    private fun readFirstCertSha256(info: PackageInfo): String = runCatching {
        val sig = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.signingInfo?.apkContentsSigners?.firstOrNull()
                ?: info.signingInfo?.signingCertificateHistory?.firstOrNull()
        } else {
            @Suppress("DEPRECATION")
            info.signatures?.firstOrNull()
        } ?: return@runCatching ""
        MessageDigest.getInstance("SHA-256")
            .digest(sig.toByteArray())
            .joinToString("") { "%02x".format(it) }
    }.getOrDefault("")
}
