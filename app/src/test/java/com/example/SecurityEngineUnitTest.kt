package com.example

import android.content.ComponentName
import android.content.pm.PackageManager
import com.example.data.CveSyncManager
import com.example.data.SecurityRepository
import com.example.data.ThemePreferencesStore
import com.example.data.local.ChecklistProgressEntity
import com.example.data.local.CveAdvisoryEntity
import com.example.data.local.ScanCheckItemEntity
import com.example.data.local.ScanReportEntity
import com.example.data.local.SecurityDao
import com.example.domain.ApkStructureAnalyzer
import com.example.domain.PermissionRiskAnalyzer
import com.example.domain.RiskScoringEngine
import com.example.engine.ScanContext
import com.example.engine.ScanEngine
import com.example.model.AuditCheckItem
import com.example.model.CheckCategory
import com.example.model.CheckStatus
import com.example.model.EvidenceConfidence
import com.example.model.IconSyncPolicy
import com.example.model.KnoxDeviceStatus
import com.example.model.NetworkSnapshot
import com.example.model.ScanMode
import com.example.model.SettingsTarget
import com.example.model.ThemeMode
import com.example.scanner.BankingAuditModule
import com.example.scanner.CryptoStaticInspector
import com.example.scanner.CveCorrelationModule
import com.example.scanner.KnoxAuditModule
import com.example.scanner.NetworkDeepScanners
import com.example.util.IconSwitchResult
import com.example.util.LauncherIconManager
import com.example.util.SettingsNavigator
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.random.Random

@RunWith(RobolectricTestRunner::class)
class SecurityEngineUnitTest {

    @Test
    fun riskScoringEngine_unreadableDoesNotPenalizeAndDeductionsMatch() {
        val items = listOf(
            AuditCheckItem("ok_sys", CheckCategory.SYSTEM, CheckStatus.PASS, 10, "OK"),
            AuditCheckItem("bad_sys", CheckCategory.SYSTEM, CheckStatus.CRITICAL, 10, "BAD", confidence = EvidenceConfidence.CONFIRMED),
            AuditCheckItem("hidden_sys", CheckCategory.SYSTEM, CheckStatus.UNREADABLE, 10, "HIDDEN", confidence = EvidenceConfidence.UNAVAILABLE),
            AuditCheckItem("ok_net", CheckCategory.NETWORK, CheckStatus.PASS, 10, "OK")
        )
        val breakdown = RiskScoringEngine.computeBreakdown(items, emptySet())
        // System score ignores UNREADABLE: 10 earned / 20 max = 50%
        assertEquals(50, breakdown.systemScore)
        assertEquals(100, breakdown.networkScore)
        assertEquals(1, breakdown.unreadableCount)
        assertEquals(1, breakdown.criticalCount)
        assertTrue(breakdown.totalScore <= RiskScoringEngine.CRITICAL_SINGLE_SCORE_CAP)
        assertEquals(1, breakdown.impacts.size)
        assertEquals("bad_sys", breakdown.impacts.first().checkKey)

        val annotated = RiskScoringEngine.annotateItemsWithImpact(items, breakdown)
        assertTrue(annotated.first { it.key == "bad_sys" }.pointsImpact > 0)
        assertEquals(0, annotated.first { it.key == "hidden_sys" }.pointsImpact)
    }

    @Test
    fun riskScoringEngine_capsCriticalScoresAndIsOrderIndependent() {
        val oneCritical = listOf(
            AuditCheckItem("a_ok", CheckCategory.SYSTEM, CheckStatus.PASS, 100, "OK"),
            AuditCheckItem("b_ok", CheckCategory.NETWORK, CheckStatus.PASS, 100, "OK"),
            AuditCheckItem("c_ok", CheckCategory.APPS, CheckStatus.PASS, 100, "OK"),
            AuditCheckItem("screen_lock", CheckCategory.BIOMETRICS, CheckStatus.CRITICAL, 15, "UNSECURED")
        )
        val oneBreakdown = RiskScoringEngine.computeBreakdown(oneCritical, com.example.data.KnoxChecklistCatalog.items.map { it.key }.toSet())
        assertTrue("1 critical must never produce green score >= 78", oneBreakdown.totalScore <= RiskScoringEngine.CRITICAL_SINGLE_SCORE_CAP)

        val twoCritical = oneCritical + AuditCheckItem("a11y_abuse", CheckCategory.ACCESSIBILITY, CheckStatus.CRITICAL, 15, "ABUSE")
        val twoForward = RiskScoringEngine.computeBreakdown(twoCritical, com.example.data.KnoxChecklistCatalog.items.map { it.key }.toSet())
        val twoReversed = RiskScoringEngine.computeBreakdown(twoCritical.reversed(), com.example.data.KnoxChecklistCatalog.items.map { it.key }.toSet())
        assertTrue(twoForward.totalScore <= RiskScoringEngine.CRITICAL_MULTI_SCORE_CAP)
        assertEquals(twoForward.totalScore, twoReversed.totalScore)
        assertEquals(twoForward.impacts.map { it.checkKey }, twoReversed.impacts.map { it.checkKey })
    }

    @Test
    fun riskScoringEngine_allUnreadablePillarIsNot100() {
        val items = listOf(
            AuditCheckItem("cve_patch_correlation", CheckCategory.CVE, CheckStatus.UNREADABLE, 0, "DB EMPTY"),
            AuditCheckItem("ok_net", CheckCategory.NETWORK, CheckStatus.PASS, 10, "OK")
        )
        val breakdown = RiskScoringEngine.computeBreakdown(items, emptySet())
        assertEquals(0, breakdown.systemScore)
        assertEquals(100, breakdown.networkScore)
        assertEquals(1, breakdown.unreadableCount)
    }

    @Test
    fun permissionRiskAnalyzer_detectsCombosSideloadHiddenAndRemote() {
        val apps = listOf(
            PermissionRiskAnalyzer.AppSnapshot(
                packageName = "com.example.trojan",
                isSystem = false,
                isSelf = false,
                hasLauncherIcon = false,
                installerPackage = null, // sideloaded
                grantedPermissions = setOf("android.permission.INTERNET", "android.permission.READ_SMS"),
                hasAccessibilityService = true,
                isActiveDeviceAdmin = true
            ),
            PermissionRiskAnalyzer.AppSnapshot(
                packageName = "com.anydesk.anydeskandroid",
                isSystem = false,
                isSelf = false,
                hasLauncherIcon = true,
                installerPackage = "com.android.vending",
                grantedPermissions = setOf("android.permission.INTERNET"),
                hasAccessibilityService = false,
                isActiveDeviceAdmin = false
            )
        )
        val summary = PermissionRiskAnalyzer.analyzeApps(apps)
        assertEquals(1, summary.sideloadedCount)
        assertEquals(1, summary.hiddenUserAppsCount)
        assertEquals(1, summary.nonSystemDeviceAdmins.size)
        assertEquals(1, summary.remoteAccessApps.size)
        assertTrue(summary.hasCriticalCombo)
        assertTrue(summary.riskyCombos.any { it.contains("SMS+NET") && it.contains("A11Y+NET") && it.contains("ADMIN+SIDELOAD") })
    }

    @Test
    fun permissionRiskAnalyzer_detectsCallLogOverlayInstallAndExcludesIme() {
        val apps = listOf(
            PermissionRiskAnalyzer.AppSnapshot(
                packageName = "com.example.spyware",
                isSystem = false,
                isSelf = false,
                hasLauncherIcon = true,
                installerPackage = null,
                grantedPermissions = setOf(
                    "android.permission.INTERNET",
                    "android.permission.READ_CALL_LOG",
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    "android.permission.REQUEST_INSTALL_PACKAGES"
                ),
                hasAccessibilityService = true,
                isActiveDeviceAdmin = false
            ),
            PermissionRiskAnalyzer.AppSnapshot(
                packageName = "com.example.keyboard",
                isSystem = false,
                isSelf = false,
                hasLauncherIcon = false,
                installerPackage = "org.fdroid.fdroid",
                grantedPermissions = emptySet(),
                hasAccessibilityService = false,
                isActiveDeviceAdmin = false,
                isEnabledInputMethod = true
            ),
            PermissionRiskAnalyzer.AppSnapshot(
                packageName = "com.example.updater",
                isSystem = false,
                isSelf = false,
                hasLauncherIcon = true,
                installerPackage = "com.android.vending",
                grantedPermissions = setOf(
                    "android.permission.INTERNET",
                    "android.permission.REQUEST_INSTALL_PACKAGES"
                ),
                hasAccessibilityService = false,
                isActiveDeviceAdmin = false
            )
        )
        val summary = PermissionRiskAnalyzer.analyzeApps(apps)
        assertTrue(summary.hasCriticalCombo)
        assertEquals(1, summary.altStoreCount)
        assertEquals(0, summary.hiddenUserAppsCount)
        val spyCombo = summary.riskyCombos.first { it.contains("example.spyware") }
        assertTrue(spyCombo.contains("CALL_LOG+NET"))
        assertTrue(spyCombo.contains("OVERLAY+A11Y"))
        assertTrue(spyCombo.contains("INSTALL+SIDELOAD"))
        val updaterCombo = summary.riskyCombos.first { it.contains("example.updater") }
        assertTrue(updaterCombo.contains("INSTALL+NET"))
    }

    @Test
    fun accessibilityClassifier_respectsKnownAssistiveAndBlocksSpoofedSideload() {
        assertEquals(
            PermissionRiskAnalyzer.AccessibilityTrust.SYSTEM_OR_OEM,
            PermissionRiskAnalyzer.classifyAccessibilityService("com.custom.oem", isSystemApp = true)
        )
        assertEquals(
            PermissionRiskAnalyzer.AccessibilityTrust.KNOWN_ASSISTIVE_OR_PWD_MANAGER,
            PermissionRiskAnalyzer.classifyAccessibilityService("com.x8bit.bitwarden", isSystemApp = false, isSideloadedApp = false)
        )
        assertEquals(
            PermissionRiskAnalyzer.AccessibilityTrust.UNVERIFIED_THIRD_PARTY,
            PermissionRiskAnalyzer.classifyAccessibilityService("com.x8bit.bitwarden", isSystemApp = false, isSideloadedApp = true)
        )
        assertEquals(
            PermissionRiskAnalyzer.AccessibilityTrust.UNVERIFIED_THIRD_PARTY,
            PermissionRiskAnalyzer.classifyAccessibilityService("com.samsung.android.app.spage", isSystemApp = false, isSideloadedApp = false)
        )
        assertEquals(
            PermissionRiskAnalyzer.AccessibilityTrust.KNOWN_ASSISTIVE_OR_PWD_MANAGER,
            PermissionRiskAnalyzer.classifyAccessibilityService("com.google.android.marvin.talkback", isSystemApp = false)
        )
        assertEquals(
            PermissionRiskAnalyzer.AccessibilityTrust.UNVERIFIED_THIRD_PARTY,
            PermissionRiskAnalyzer.classifyAccessibilityService("com.sketchy.clicker", isSystemApp = false)
        )
    }

    @Test
    fun apkStructureAnalyzer_checksMagicDoubleExtEntropyAndSchemes() {
        assertTrue(ApkStructureAnalyzer.hasDoubleExtension("invoice.pdf.apk"))
        assertFalse(ApkStructureAnalyzer.hasDoubleExtension("TitaniumGuard.apk"))
        assertTrue(ApkStructureAnalyzer.isZipMagic(byteArrayOf(0x50, 0x4B, 0x03, 0x04)))
        assertFalse(ApkStructureAnalyzer.isZipMagic("%PDF".toByteArray()))

        val uniform = ByteArray(512) { 0x41 }
        val rng = Random(42)
        val randomBytes = ByteArray(4096) { rng.nextInt(256).toByte() }
        assertTrue(ApkStructureAnalyzer.shannonEntropy(uniform) < 0.01)
        assertTrue(ApkStructureAnalyzer.shannonEntropy(randomBytes) > 7.5)

        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            zos.putNextEntry(ZipEntry("assets/page.html"))
            zos.write("<html><script>location='javascript:alert(1)'</script></html>".toByteArray())
            zos.closeEntry()
        }
        val zipBytes = baos.toByteArray()
        val report = ApkStructureAnalyzer.analyzeStream("decoy.jpg.apk", zipBytes.size.toLong()) {
            ByteArrayInputStream(zipBytes)
        }
        assertTrue(report.magicMatchesArchive)
        assertTrue(report.hasDoubleExtension)
        assertEquals(1, report.entryCount)
        assertFalse(report.zipBombSuspected)
        assertTrue("javascript:" in report.suspiciousSchemeHits)
    }

    @Test
    fun apkStructureAnalyzer_detectsTraversalNestedArchiveNonRootDexAndUnknownSizes() {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            zos.putNextEntry(ZipEntry("../evil.sh"))
            zos.write("echo pwn".toByteArray())
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("assets/payload.apk"))
            zos.write(byteArrayOf(0x50, 0x4B, 0x03, 0x04))
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("assets/classes.dex"))
            zos.write(ByteArray(64) { 0x01 })
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write(ByteArray(64) { 0x02 })
            zos.closeEntry()
        }
        val zipBytes = baos.toByteArray()
        val report = ApkStructureAnalyzer.analyzeStream("dropper.apk", zipBytes.size.toLong()) {
            ByteArrayInputStream(zipBytes)
        }
        assertTrue(report.pathTraversalHits.contains("../evil.sh"))
        assertTrue(report.nestedArchiveHits.contains("assets/payload.apk"))
        assertEquals(listOf("assets/classes.dex"), report.nonRootDexHits)
        assertTrue(report.unknownSizeEntries > 0)
    }

    @Test
    fun cveParser_filtersSortsNewestFirstAndSanitizesControlChars() {
        val oldEntries = (1..305).joinToString(",") { idx ->
            """{"cveID":"CVE-2021-${1000 + idx}","vendorProject":"Google","product":"Android","vulnerabilityName":"Old bug $idx","dateAdded":"2021-01-01"}"""
        }
        val newestEntry = """{"cveID":"CVE-2026-99999","vendorProject":"Google\n","product":"Android\t","vulnerabilityName":"Zero-day\u0007 RCE","dateAdded":"2026-03-01"}"""
        val unrelated = """{"cveID":"CVE-2026-00001","vendorProject":"Contoso","product":"Windows Router","vulnerabilityName":"Unrelated","dateAdded":"2026-03-02"}"""
        val sampleJson = """{"vulnerabilities":[$oldEntries,$newestEntry,$unrelated]}"""

        val parsed = CveSyncManager.parseCisaKevJson(sampleJson)
        assertEquals(300, parsed.size)
        assertEquals("CVE-2026-99999", parsed.first().cveId)
        assertEquals(37, parsed.first().affectedMaxSdk)
        assertFalse(parsed.first().title.contains('\u0007'))
        assertFalse(parsed.first().component.contains('\n'))
        assertTrue(parsed.first().isKev)
    }

    @Test
    fun cveCorrelationModule_emptyDbReportsUnreadableNotPass() = runBlocking {
        val emptyDao = object : SecurityDao {
            override fun observeReports(): Flow<List<ScanReportEntity>> = emptyFlow()
            override suspend fun getItemsForReport(reportId: Long): List<ScanCheckItemEntity> = emptyList()
            override suspend fun insertReport(report: ScanReportEntity): Long = 1L
            override suspend fun insertCheckItems(items: List<ScanCheckItemEntity>) = Unit
            override suspend fun pruneOldReports(keepCount: Int) = Unit
            override suspend fun deleteReportById(reportId: Long) = Unit
            override suspend fun clearAllReports() = Unit
            override fun observeChecklistProgress(): Flow<List<ChecklistProgressEntity>> = emptyFlow()
            override suspend fun upsertChecklistItem(entry: ChecklistProgressEntity) = Unit
            override fun observeCveCount(): Flow<Int> = emptyFlow()
            override suspend fun countAdvisories(): Int = 1 // skip baseline auto-seed to simulate empty/corrupt read
            override suspend fun getAllAdvisories(): List<CveAdvisoryEntity> = emptyList()
            override suspend fun upsertAdvisories(advisories: List<CveAdvisoryEntity>) = Unit
        }
        val module = CveCorrelationModule(emptyDao, CveSyncManager(emptyDao))
        val result = module.run(ScanContext(ScanMode.DEEP, setOf(ScanEngine.MODULE_CVE)))
        val item = result.items.first()
        assertEquals(CheckStatus.UNREADABLE, item.status)
        assertEquals(EvidenceConfidence.UNAVAILABLE, item.confidence)
        assertEquals("DB EMPTY", item.rawValue)
    }

    @Test
    fun knoxAuditModule_nonSamsungReportsNotApplicableNeverPass() {
        val module = KnoxAuditModule(RuntimeEnvironment.getApplication())
        val checks = module.evaluateChecks(KnoxDeviceStatus(isSamsung = false))
        val warranty = checks.first { it.key == "knox_warranty_bit" }
        assertNotEquals(CheckStatus.PASS, warranty.status)
        assertEquals(CheckStatus.INFO, warranty.status)
        assertEquals("N/A (NOT SAMSUNG)", warranty.rawValue)
        assertEquals(EvidenceConfidence.CONFIRMED, warranty.confidence)
    }

    @Test
    fun knoxAuditModule_samsungUnavailablePropsReportUnreadableNeverPass() {
        val module = KnoxAuditModule(RuntimeEnvironment.getApplication())
        val checks = module.evaluateChecks(
            KnoxDeviceStatus(
                isSamsung = true,
                warrantyBit = "UNAVAILABLE",
                flashLocked = "UNAVAILABLE",
                vbmetaDeviceState = "UNAVAILABLE",
                verityMode = "UNAVAILABLE",
                secureBoot = "UNAVAILABLE"
            )
        )
        val warranty = checks.first { it.key == "knox_warranty_bit" }
        val boot = checks.first { it.key == "knox_bootloader_integrity" }
        assertEquals(CheckStatus.UNREADABLE, warranty.status)
        assertEquals(EvidenceConfidence.UNAVAILABLE, warranty.confidence)
        assertEquals("UNAVAILABLE", warranty.rawValue)
        assertEquals(CheckStatus.UNREADABLE, boot.status)
        assertEquals(EvidenceConfidence.UNAVAILABLE, boot.confidence)
        assertEquals("UNAVAILABLE", boot.rawValue)
    }

    @Test
    fun riskScoringEngine_unreadableKnoxDoesNotPunishOrFakeClean() {
        val items = listOf(
            AuditCheckItem("ok_sys", CheckCategory.SYSTEM, CheckStatus.PASS, 10, "OK"),
            AuditCheckItem("knox_warranty_bit", CheckCategory.KNOX, CheckStatus.UNREADABLE, 0, "UNAVAILABLE", confidence = EvidenceConfidence.UNAVAILABLE),
            AuditCheckItem("knox_bootloader_integrity", CheckCategory.KNOX, CheckStatus.UNREADABLE, 0, "UNAVAILABLE", confidence = EvidenceConfidence.UNAVAILABLE),
            AuditCheckItem("ok_net", CheckCategory.NETWORK, CheckStatus.PASS, 10, "OK")
        )
        val breakdown = RiskScoringEngine.computeBreakdown(items, emptySet())
        assertEquals(100, breakdown.systemScore)
        assertEquals(100, breakdown.networkScore)
        assertEquals(2, breakdown.unreadableCount)
        assertEquals(0, breakdown.criticalCount)
        assertTrue(breakdown.impacts.isEmpty())
    }

    @Test
    fun settingsNavigator_returnsValidPrimaryIntentActions() {
        assertEquals(
            android.provider.Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS,
            SettingsNavigator.primaryIntentAction(SettingsTarget.DEVELOPER_OPTIONS)
        )
        assertEquals(
            "android.app.action.DEVICE_ADMIN_SETTINGS",
            SettingsNavigator.primaryIntentAction(SettingsTarget.DEVICE_ADMIN_SETTINGS)
        )
        assertTrue(SettingsNavigator.intentChain(SettingsTarget.BIOMETRICS_SETTINGS).isNotEmpty())
    }

    @Test
    fun pointLedger_reconcilesDeductionsAndTracksUnavailableZeroPoints() {
        val items = listOf(
            AuditCheckItem("ok_sys", CheckCategory.SYSTEM, CheckStatus.PASS, 10, "OK"),
            AuditCheckItem("adb_on", CheckCategory.DEVELOPER, CheckStatus.CRITICAL, 10, "ADB ACTIVE"),
            AuditCheckItem("crypto_warn", CheckCategory.CRYPTO, CheckStatus.WARNING, 8, "SOFTWARE"),
            AuditCheckItem("bank_pi", CheckCategory.BANKING, CheckStatus.UNREADABLE, 0, "UNAVAILABLE", confidence = EvidenceConfidence.UNAVAILABLE)
        )
        val breakdown = RiskScoringEngine.computeBreakdown(items, emptySet())
        assertEquals(2, breakdown.ledger.size)
        assertEquals(breakdown.totalDeductions, breakdown.ledger.sumOf { kotlin.math.abs(it.points) })
        assertTrue(breakdown.ledger.all { it.formula.isNotBlank() && it.ruleId.startsWith("RULE_") })
        assertEquals(1, breakdown.unavailableLedger.size)
        assertEquals(0, breakdown.unavailableLedger.first().points)
    }

    @Test
    fun cryptoStaticInspector_detectsWeakPrimitivesAsHeuristics() {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write("Cipher.getInstance(\"AES/ECB/PKCS5Padding\") SHA1PRNG ALLOW_ALL_HOSTNAME_VERIFIER".toByteArray())
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("res/xml/network_security_config.xml"))
            zos.write("<base-config cleartextTrafficPermitted=\"true\"/>".toByteArray())
            zos.closeEntry()
        }
        val bytes = baos.toByteArray()
        val hits = CryptoStaticInspector.inspectApkCryptoMarkers({ ByteArrayInputStream(bytes) })
        assertTrue(hits.any { it.contains("AES/ECB") })
        assertTrue(hits.any { it.contains("SHA1PRNG") })
        assertTrue(hits.any { it.contains("ALLOW_ALL_HOSTNAME_VERIFIER") })
        assertTrue(hits.any { it.contains("cleartextTrafficPermitted") })
    }

    @Test
    fun networkReportFormatter_redactsSensitiveFieldsByDefault() {
        val snap = NetworkSnapshot(
            isConnected = true,
            transportType = "WIFI",
            ipAddresses = listOf("192.168.1.42"),
            gatewayAddresses = listOf("192.168.1.1"),
            dnsServers = listOf("8.8.8.8"),
            proxyHost = "10.0.0.1:8080"
        )
        val redacted = NetworkDeepScanners.formatNetworkReportForClipboard(snap, includeSensitiveFields = false)
        assertFalse(redacted.contains("192.168.1.42"))
        assertFalse(redacted.contains("192.168.1.1"))
        assertFalse(redacted.contains("8.8.8.8"))
        assertFalse(redacted.contains("10.0.0.1:8080"))
        assertTrue(redacted.contains("[REDACTED]"))

        val full = NetworkDeepScanners.formatNetworkReportForClipboard(snap, includeSensitiveFields = true)
        assertTrue(full.contains("192.168.1.42"))
        assertTrue(full.contains("10.0.0.1:8080"))
    }

    @Test
    fun bankingAuditModule_marksPlayIntegrityUnavailableAndNoFakeFixOnAppFlags() = runBlocking {
        val module = BankingAuditModule(RuntimeEnvironment.getApplication())
        val result = module.run(ScanContext(ScanMode.STANDARD, setOf(ScanEngine.MODULE_BANKING)))
        val rootCheck = result.items.first { it.key == "bank_root_tamper_env" }
        val flagsCheck = result.items.first { it.key == "bank_hardening_flags" }
        assertTrue(rootCheck.rawValue.contains("PI: UNAVAILABLE") || rootCheck.extraDetail.contains("PlayIntegrity=UNAVAILABLE"))
        assertEquals(SettingsTarget.NONE, flagsCheck.settingsTarget)
    }

    @Test
    fun themeMode_defaultsToLightAndCyclesDeterministically() {
        assertEquals(com.example.model.ThemeMode.LIGHT, com.example.model.ThemeMode.fromName(null))
        assertEquals(com.example.model.ThemeMode.LIGHT, com.example.model.ThemeMode.fromName("unknown"))
        assertEquals(com.example.model.ThemeMode.DARK, com.example.model.ThemeMode.LIGHT.next())
        assertEquals(com.example.model.ThemeMode.AUTO, com.example.model.ThemeMode.DARK.next())
        assertEquals(com.example.model.ThemeMode.LIGHT, com.example.model.ThemeMode.AUTO.next())
    }

    @Test
    fun systemIdentityClassifier_separatesLegitSystemServicesFromSpoofs() {
        val legitPkgs = listOf(
            "com.android.phone" to "android.uid.phone",
            "com.google.android.gms" to null,
            "com.samsung.android.dialer" to "android.uid.phone",
            "com.android.systemui" to "android.uid.system"
        )
        for ((pkg, sharedUid) in legitPkgs) {
            val snap = PermissionRiskAnalyzer.AppSnapshot(
                packageName = pkg,
                isSystem = true,
                isSelf = false,
                hasLauncherIcon = false,
                installerPackage = null,
                grantedPermissions = setOf("android.permission.INTERNET", "android.permission.READ_SMS"),
                hasAccessibilityService = false,
                isActiveDeviceAdmin = false,
                isPlatformSigned = true,
                sharedUserId = sharedUid,
                uid = 1000
            )
            assertEquals(
                "Expected $pkg to be LEGITIMATE_SYSTEM",
                PermissionRiskAnalyzer.SystemIdentity.LEGITIMATE_SYSTEM,
                PermissionRiskAnalyzer.classifySystemIdentity(snap)
            )
            assertFalse(PermissionRiskAnalyzer.isSideloaded(snap))
            assertTrue(PermissionRiskAnalyzer.evaluateCombinations(snap).isEmpty())
        }

        val spoof = PermissionRiskAnalyzer.AppSnapshot(
            packageName = "com.fake.systemcleaner",
            isSystem = true,
            isSelf = false,
            hasLauncherIcon = false,
            installerPackage = "org.telegram.messenger",
            grantedPermissions = setOf("android.permission.INTERNET", "android.permission.READ_SMS"),
            hasAccessibilityService = false,
            isActiveDeviceAdmin = false,
            isPlatformSigned = false,
            sharedUserId = "android.uid.system",
            uid = 10299
        )
        assertEquals(
            PermissionRiskAnalyzer.SystemIdentity.SUSPICIOUS_MASQUERADE,
            PermissionRiskAnalyzer.classifySystemIdentity(spoof)
        )
        assertTrue(PermissionRiskAnalyzer.isSideloaded(spoof))
        assertTrue(PermissionRiskAnalyzer.evaluateCombinations(spoof).contains("SMS+NET"))
    }

    @Test
    fun launcherIconManager_idempotentAndNeverLeavesBothAliasesEnabled() {
        val ctx = RuntimeEnvironment.getApplication()
        val pm = ctx.packageManager
        val light = android.content.ComponentName(ctx.packageName, com.example.util.LauncherIconManager.ALIAS_LIGHT)
        val dark = android.content.ComponentName(ctx.packageName, com.example.util.LauncherIconManager.ALIAS_DARK)

        val r1 = com.example.util.LauncherIconManager.applyIconForDarkTheme(ctx, useDarkIcon = true)
        assertEquals(com.example.util.IconSwitchResult.APPLIED, r1)
        assertEquals(android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_ENABLED, pm.getComponentEnabledSetting(dark))
        assertEquals(android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_DISABLED, pm.getComponentEnabledSetting(light))

        // Second call with same state must be NO_CHANGE
        val r2 = com.example.util.LauncherIconManager.applyIconForDarkTheme(ctx, useDarkIcon = true)
        assertEquals(com.example.util.IconSwitchResult.NO_CHANGE, r2)

        val r3 = com.example.util.LauncherIconManager.applyIconForDarkTheme(ctx, useDarkIcon = false)
        assertEquals(com.example.util.IconSwitchResult.APPLIED, r3)
        assertEquals(android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_ENABLED, pm.getComponentEnabledSetting(light))
        assertEquals(android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_DISABLED, pm.getComponentEnabledSetting(dark))
    }

    @Test
    fun launcherAliasComponentName_resolvesWithActualApplicationIdPackageName() {
        val ctx = RuntimeEnvironment.getApplication()
        val pm = ctx.packageManager
        assertEquals("com.aistudio.titaniumguard.kvrqxm", ctx.packageName)
        assertEquals(BuildConfig.APPLICATION_ID, ctx.packageName)

        val flags = android.content.pm.PackageManager.MATCH_DISABLED_COMPONENTS or
            android.content.pm.PackageManager.GET_META_DATA
        val lightComp = android.content.ComponentName(ctx.packageName, com.example.util.LauncherIconManager.ALIAS_LIGHT)
        val darkComp = android.content.ComponentName(ctx.packageName, com.example.util.LauncherIconManager.ALIAS_DARK)

        val lightInfo = pm.getActivityInfo(lightComp, flags)
        val darkInfo = pm.getActivityInfo(darkComp, flags)
        assertEquals("com.example.MainActivity", lightInfo.targetActivity)
        assertEquals("com.example.MainActivity", darkInfo.targetActivity)
        assertTrue(lightInfo.enabled)
        assertFalse(darkInfo.enabled)
    }

    @Test
    fun isTrustedSystemPath_coversApexPrismOptAndAdservicesMainlineIsTrusted() {
        val requiredPrefixes = listOf(
            "/apex/com.android.adservices/priv-app/base.apk",
            "/system_ext/priv-app/SystemUI/SystemUI.apk",
            "/product/app/Chrome/Chrome.apk",
            "/vendor/app/VendorSvc/VendorSvc.apk",
            "/odm/app/OdmCfg/OdmCfg.apk",
            "/prism/app/CarrierApp/CarrierApp.apk",
            "/opt/oem/Helper.apk",
            "/system/priv-app/Settings/Settings.apk"
        )
        for (path in requiredPrefixes) {
            assertTrue("Expected trusted system path: $path", PermissionRiskAnalyzer.isTrustedSystemPath(path))
        }
        assertFalse(PermissionRiskAnalyzer.isTrustedSystemPath("/data/app/~~abc/com.evil/base.apk"))
        assertFalse(PermissionRiskAnalyzer.isTrustedSystemPath(""))

        val adservices = PermissionRiskAnalyzer.AppSnapshot(
            packageName = "com.google.mainline.adservices",
            isSystem = true,
            isSelf = false,
            hasLauncherIcon = false,
            installerPackage = null,
            grantedPermissions = setOf("android.permission.INTERNET"),
            hasAccessibilityService = false,
            isActiveDeviceAdmin = false,
            isPlatformSigned = false,
            uid = 10200,
            sourceDir = "/apex/com.android.adservices/priv-app/AdServicesApkGoogle/AdServicesApkGoogle.apk"
        )
        val cls = PermissionRiskAnalyzer.classifyApp(adservices)
        assertEquals(PermissionRiskAnalyzer.AppClassification.SYSTEM_TRUSTED, cls)
        assertNotEquals(PermissionRiskAnalyzer.AppClassification.MASQUERADE_SUSPECT, cls)
        assertFalse(PermissionRiskAnalyzer.isSideloaded(adservices))

        val samsungPrism = adservices.copy(
            packageName = "com.samsung.android.carrier.cfg",
            sourceDir = "/prism/app/CarrierConfig/CarrierConfig.apk"
        )
        assertEquals(PermissionRiskAnalyzer.AppClassification.OEM_PREINSTALLED, PermissionRiskAnalyzer.classifyApp(samsungPrism))
    }

    @Test
    fun suspiciousMasqueradeFlagSystemIsCountedInAnalyzeApps() {
        val spoof = PermissionRiskAnalyzer.AppSnapshot(
            packageName = "evil.fake.sys",
            isSystem = true,
            isSelf = false,
            hasLauncherIcon = false,
            installerPackage = null,
            grantedPermissions = setOf("android.permission.READ_SMS", "android.permission.INTERNET"),
            hasAccessibilityService = false,
            isActiveDeviceAdmin = true,
            dynamicDangerousPermissions = setOf("android.permission.READ_SMS"),
            isPlatformSigned = false,
            sharedUserId = "android.uid.system",
            uid = 10444
        )
        val summary = PermissionRiskAnalyzer.analyzeApps(listOf(spoof))
        assertEquals(1, summary.dangerousPermAppsCount)
        assertEquals(1, summary.sideloadedCount)
        assertEquals(1, summary.hiddenUserAppsCount)
        assertEquals(1, summary.nonSystemDeviceAdmins.size)
        assertTrue(summary.hasCriticalCombo)
    }

    @Test
    fun appLanguageAutoResolvesSystemLocaleAndCycles() {
        assertEquals(com.example.model.AppLanguage.AUTO, com.example.model.AppLanguage.fromCode(null))
        assertEquals(com.example.model.AppLanguage.AUTO, com.example.model.AppLanguage.fromCode("unknown"))
        assertEquals(com.example.model.AppLanguage.RU, com.example.model.AppLanguage.AUTO.resolved(java.util.Locale.forLanguageTag("ru-RU")))
        assertEquals(com.example.model.AppLanguage.EN, com.example.model.AppLanguage.AUTO.resolved(java.util.Locale.forLanguageTag("en-US")))
        assertEquals(com.example.model.AppLanguage.RU, com.example.model.AppLanguage.AUTO.toggled())
        assertEquals(com.example.model.AppLanguage.EN, com.example.model.AppLanguage.RU.toggled())
        assertEquals(com.example.model.AppLanguage.AUTO, com.example.model.AppLanguage.EN.toggled())
    }

    @Test
    fun regressionBugs4And5_googleMicrosoftAndSamsungSystemAppsAreNotMasqueradeOrRisky() {
        val coreNonPlatformSigned = listOf(
            "com.google.ambient.streaming" to "/product/priv-app/AmbientStreaming/base.apk",
            "com.google.audio.hearing.visualization.accessibility.scribe" to "/data/app/scribe/base.apk",
            "com.google.mainline.adservices" to "/apex/com.google.android.adservices/priv-app/base.apk",
            "com.google.mainline.telemetry" to "/data/app/telemetry/base.apk",
            "com.microsoft.appmanager" to "/data/app/appmanager/base.apk",
            "com.microsoft.skydrive" to "/data/app/skydrive/base.apk"
        )
        for ((pkg, path) in coreNonPlatformSigned) {
            val snap = PermissionRiskAnalyzer.AppSnapshot(
                packageName = pkg,
                isSystem = true,
                isSelf = false,
                hasLauncherIcon = false,
                installerPackage = null,
                grantedPermissions = setOf("android.permission.INTERNET", "android.permission.READ_SMS", "android.permission.SYSTEM_ALERT_WINDOW"),
                hasAccessibilityService = true,
                isActiveDeviceAdmin = false,
                isPlatformSigned = false,
                uid = 10200,
                sourceDir = path
            )
            assertEquals(
                "Expected $pkg to be SYSTEM_TRUSTED",
                PermissionRiskAnalyzer.AppClassification.SYSTEM_TRUSTED,
                PermissionRiskAnalyzer.classifyApp(snap)
            )
            assertFalse("$pkg must not be sideloaded", PermissionRiskAnalyzer.isSideloaded(snap))
            assertTrue("$pkg must not trigger risky combos", PermissionRiskAnalyzer.evaluateCombinations(snap).isEmpty())
        }

        val samsungOemApps = listOf(
            "com.samsung.android.spay" to "com.sec.android.app.samsungapps",
            "com.samsung.android.app.notes" to "com.sec.android.app.samsungapps",
            "com.sec.android.app.voicenote" to null,
            "com.samsung.android.app.watchmanager" to "com.android.vending"
        )
        for ((pkg, installer) in samsungOemApps) {
            val snap = PermissionRiskAnalyzer.AppSnapshot(
                packageName = pkg,
                isSystem = true,
                isSelf = false,
                hasLauncherIcon = true,
                installerPackage = installer,
                grantedPermissions = setOf("android.permission.INTERNET", "android.permission.READ_SMS", "android.permission.SYSTEM_ALERT_WINDOW"),
                hasAccessibilityService = true,
                isActiveDeviceAdmin = false,
                isPlatformSigned = false,
                uid = 10250,
                sourceDir = "/data/app/$pkg/base.apk"
            )
            assertEquals(
                "Expected $pkg to be OEM_PREINSTALLED",
                PermissionRiskAnalyzer.AppClassification.OEM_PREINSTALLED,
                PermissionRiskAnalyzer.classifyApp(snap)
            )
            assertFalse("$pkg must not be sideloaded", PermissionRiskAnalyzer.isSideloaded(snap))
            assertTrue("$pkg must not trigger risky combos", PermissionRiskAnalyzer.evaluateCombinations(snap).isEmpty())
        }

        // Security invariant: bare Google/Microsoft prefix on a USER app must NOT bypass sideload detection
        val fakeGoogleUserApp = PermissionRiskAnalyzer.AppSnapshot(
            packageName = "com.google.evil.backdoor",
            isSystem = false,
            isSelf = false,
            hasLauncherIcon = false,
            installerPackage = "com.unknown.dropper",
            grantedPermissions = setOf("android.permission.INTERNET", "android.permission.READ_SMS"),
            hasAccessibilityService = false,
            isActiveDeviceAdmin = false,
            isPlatformSigned = false,
            uid = 10333,
            sourceDir = "/data/app/evil/base.apk"
        )
        assertEquals(
            PermissionRiskAnalyzer.AppClassification.USER_SIDELOADED,
            PermissionRiskAnalyzer.classifyApp(fakeGoogleUserApp)
        )
        assertTrue(PermissionRiskAnalyzer.isSideloaded(fakeGoogleUserApp))
        assertTrue(PermissionRiskAnalyzer.evaluateCombinations(fakeGoogleUserApp).contains("SMS+NET"))
    }

    @Test
    fun regressionSideloaded_smartSwitchMigrationIsInfoButStillEvaluatesRiskyCombos() {
        val benignMigrated = PermissionRiskAnalyzer.AppSnapshot(
            packageName = "com.example.reader",
            isSystem = false,
            isSelf = false,
            hasLauncherIcon = true,
            installerPackage = "com.sec.android.easyMover",
            grantedPermissions = setOf("android.permission.INTERNET"),
            hasAccessibilityService = false,
            isActiveDeviceAdmin = false,
            uid = 10401,
            isMigrationInstallerTrusted = true
        )
        val riskyMigrated = benignMigrated.copy(
            packageName = "com.suspicious.smsgrab",
            grantedPermissions = setOf("android.permission.INTERNET", "android.permission.READ_SMS")
        )
        val summary = PermissionRiskAnalyzer.analyzeApps(listOf(benignMigrated, riskyMigrated))
        assertEquals(0, summary.sideloadedCount)
        assertEquals(2, summary.migrationCount)
        assertTrue(summary.hasCriticalCombo)
        assertTrue(summary.riskyCombos.any { it.contains("SMS+NET") })

        // Security invariant: NEVER trust bare "com.sec.android.easyMover" string if the migration tool
        // itself is unverified/spoofed (not system/platform-signed/official store).
        val spoofedMigration = benignMigrated.copy(
            packageName = "com.spoofed.dropper",
            isMigrationInstallerTrusted = false,
            grantedPermissions = setOf("android.permission.INTERNET", "android.permission.REQUEST_INSTALL_PACKAGES")
        )
        assertEquals(
            PermissionRiskAnalyzer.AppClassification.USER_SIDELOADED,
            PermissionRiskAnalyzer.classifyApp(spoofedMigration)
        )
        assertTrue(PermissionRiskAnalyzer.isSideloaded(spoofedMigration))
        assertTrue(PermissionRiskAnalyzer.evaluateCombinations(spoofedMigration).contains("INSTALL+SIDELOAD"))

        // Real sideloaded APK (null / messaging dropper installer) must still be flagged as USER_SIDELOADED + risk
        val realSideload = PermissionRiskAnalyzer.AppSnapshot(
            packageName = "com.evil.sideloaded.apk",
            isSystem = false,
            isSelf = false,
            hasLauncherIcon = false,
            installerPackage = null,
            grantedPermissions = setOf("android.permission.INTERNET", "android.permission.READ_SMS", "android.permission.REQUEST_INSTALL_PACKAGES"),
            hasAccessibilityService = false,
            isActiveDeviceAdmin = false,
            uid = 10499
        )
        assertEquals(
            PermissionRiskAnalyzer.AppClassification.USER_SIDELOADED,
            PermissionRiskAnalyzer.classifyApp(realSideload)
        )
        assertTrue(PermissionRiskAnalyzer.isSideloaded(realSideload))
        val sideloadSummary = PermissionRiskAnalyzer.analyzeApps(listOf(realSideload, spoofedMigration))
        assertEquals(2, sideloadSummary.sideloadedCount)
        assertTrue(sideloadSummary.hasCriticalCombo)

        // Direct check of cryptographic/system provenance rules for easyMover itself
        assertTrue(
            PermissionRiskAnalyzer.isVerifiedMigrationInstallerPackage(
                installerPkg = "com.sec.android.easyMover",
                installerIsSystem = true,
                installerSourceDir = "/system/priv-app/SmartSwitch/SmartSwitch.apk",
                installerInstallerPkg = null
            )
        )
        assertTrue(
            PermissionRiskAnalyzer.isVerifiedMigrationInstallerPackage(
                installerPkg = "com.sec.android.easyMover",
                installerIsSystem = false,
                installerSourceDir = "/data/app/~~abc/com.sec.android.easyMover/base.apk",
                installerInstallerPkg = "com.sec.android.app.samsungapps"
            )
        )
        assertFalse(
            PermissionRiskAnalyzer.isVerifiedMigrationInstallerPackage(
                installerPkg = "com.sec.android.easyMover",
                installerIsSystem = false,
                installerSourceDir = "/data/app/~~abc/com.sec.android.easyMover/base.apk",
                installerInstallerPkg = "org.telegram.messenger"
            )
        )
        // Regression tail #17: installerIsSystem=true on non-system path with null/empty installer MUST return false
        assertFalse(
            PermissionRiskAnalyzer.isVerifiedMigrationInstallerPackage(
                installerPkg = "com.sec.android.easyMover",
                installerIsSystem = true,
                installerSourceDir = "/data/app/~~abc/com.sec.android.easyMover/base.apk",
                installerInstallerPkg = null
            )
        )
        assertFalse(
            PermissionRiskAnalyzer.isVerifiedMigrationInstallerPackage(
                installerPkg = "com.sec.android.easyMover",
                installerIsSystem = true,
                installerSourceDir = "/data/app/~~abc/com.sec.android.easyMover/base.apk",
                installerInstallerPkg = ""
            )
        )
        assertTrue(
            PermissionRiskAnalyzer.isVerifiedMigrationInstallerPackage(
                installerPkg = "com.sec.android.easyMover",
                installerIsSystem = true,
                installerSourceDir = "/system_ext/priv-app/SmartSwitch/SmartSwitch.apk",
                installerInstallerPkg = ""
            )
        )
    }

    @Test
    fun regressionBug6_bankingClassifierExcludesSystemWalletsAndNonBankUtilities() {
        assertEquals(
            "SYSTEM_WALLET:com.google.android.apps.walletnfcrel",
            BankingAuditModule.matchBankOrExchange("com.google.android.apps.walletnfcrel", "Google Wallet")
        )
        assertEquals(
            "SYSTEM_WALLET:com.samsung.android.spay",
            BankingAuditModule.matchBankOrExchange("com.samsung.android.spay", "Samsung Wallet")
        )
        assertEquals(
            "NON_BANK_UTILITY",
            BankingAuditModule.matchBankOrExchange("com.passeswallet.app", "PassesWallet")
        )
        assertEquals(
            null,
            BankingAuditModule.matchBankOrExchange("com.example.walletnotes", "My Pocket Wallet Notes")
        )
        assertTrue(
            BankingAuditModule.matchBankOrExchange("ru.sberbankmobile", "SberBank")!!.startsWith("BANK_")
        )
        assertTrue(
            BankingAuditModule.matchBankOrExchange("com.binance.dev", "Binance")!!.startsWith("BANK_")
        )
        assertTrue(
            BankingAuditModule.matchBankOrExchange("com.acme.mybank.app", "MyBank")!!.startsWith("BANK_")
        )

        // Store-installed PassesWallet with PRODUCTIVITY category and clean flags -> VERIFIED_NON_BANK_UTILITY
        val verifiedPasses = BankingAuditModule.classifyBankCandidate(
            packageName = "com.passeswallet.app",
            label = "PassesWallet",
            appClassification = PermissionRiskAnalyzer.AppClassification.STORE_APP,
            flags = setOf("STORE_APP"),
            categoryCode = android.content.pm.ApplicationInfo.CATEGORY_PRODUCTIVITY
        )!!
        assertEquals(BankingAuditModule.BankingBucket.VERIFIED_NON_BANK_UTILITY, verifiedPasses.bucket)
        assertEquals("NON_BANK_UTILITY", verifiedPasses.matchTag)
        assertEquals("PRODUCTIVITY", verifiedPasses.categoryLabel)

        // Sideloaded or tampered PassesWallet MUST escalate back to THIRD_PARTY_BANK risk heuristic
        val sideloadedPasses = BankingAuditModule.classifyBankCandidate(
            packageName = "com.passeswallet.app",
            label = "PassesWallet",
            appClassification = PermissionRiskAnalyzer.AppClassification.USER_SIDELOADED,
            flags = setOf("USER_SIDELOADED"),
            categoryCode = android.content.pm.ApplicationInfo.CATEGORY_PRODUCTIVITY
        )!!
        assertEquals(BankingAuditModule.BankingBucket.THIRD_PARTY_BANK, sideloadedPasses.bucket)
        assertEquals("NON_BANK_UTILITY_ESCALATED", sideloadedPasses.matchTag)

        val cleartextPasses = BankingAuditModule.classifyBankCandidate(
            packageName = "com.passeswallet.app",
            label = "PassesWallet",
            appClassification = PermissionRiskAnalyzer.AppClassification.STORE_APP,
            flags = setOf("STORE_APP", "USES_CLEARTEXT"),
            categoryCode = android.content.pm.ApplicationInfo.CATEGORY_UNDEFINED
        )!!
        assertEquals(BankingAuditModule.BankingBucket.THIRD_PARTY_BANK, cleartextPasses.bucket)
        assertEquals("NON_BANK_UTILITY_ESCALATED", cleartextPasses.matchTag)

        val debuggablePasses = BankingAuditModule.classifyBankCandidate(
            packageName = "com.passeswallet.app",
            label = "PassesWallet",
            appClassification = PermissionRiskAnalyzer.AppClassification.STORE_APP,
            flags = setOf("STORE_APP", "DEBUGGABLE"),
            categoryCode = android.content.pm.ApplicationInfo.CATEGORY_UNDEFINED
        )!!
        assertEquals(BankingAuditModule.BankingBucket.THIRD_PARTY_BANK, debuggablePasses.bucket)

        val masqueradePasses = BankingAuditModule.classifyBankCandidate(
            packageName = "com.passeswallet.app",
            label = "PassesWallet",
            appClassification = PermissionRiskAnalyzer.AppClassification.MASQUERADE_SUSPECT,
            flags = setOf("MASQUERADE_SUSPECT")
        )!!
        assertEquals(BankingAuditModule.BankingBucket.THIRD_PARTY_BANK, masqueradePasses.bucket)

        // Verified preinstalled system wallets -> SYSTEM_WALLET_INFO (0 pts); sideloaded spoof -> THIRD_PARTY_BANK
        val gPay = BankingAuditModule.classifyBankCandidate(
            packageName = "com.google.android.apps.walletnfcrel",
            label = "Google Wallet",
            appClassification = PermissionRiskAnalyzer.AppClassification.SYSTEM_TRUSTED,
            flags = setOf("SYSTEM_TRUSTED")
        )!!
        assertEquals(BankingAuditModule.BankingBucket.SYSTEM_WALLET_INFO, gPay.bucket)

        val sPay = BankingAuditModule.classifyBankCandidate(
            packageName = "com.samsung.android.spay",
            label = "Samsung Wallet",
            appClassification = PermissionRiskAnalyzer.AppClassification.OEM_PREINSTALLED,
            flags = setOf("OEM_PREINSTALLED")
        )!!
        assertEquals(BankingAuditModule.BankingBucket.SYSTEM_WALLET_INFO, sPay.bucket)

        val spoofSPay = BankingAuditModule.classifyBankCandidate(
            packageName = "com.samsung.android.spay",
            label = "Samsung Wallet",
            appClassification = PermissionRiskAnalyzer.AppClassification.USER_SIDELOADED,
            flags = setOf("USER_SIDELOADED")
        )!!
        assertEquals(BankingAuditModule.BankingBucket.THIRD_PARTY_BANK, spoofSPay.bucket)
    }

    @Test
    fun regressionInfoZeroPoints_preinstalledAndMigrationChecksNeverDeductScore() {
        val sysInfo = AuditCheckItem("apps_system_services", CheckCategory.APPS, CheckStatus.INFO, weight = 0, rawValue = "4 SYSTEM (0 pts)")
        val migInfo = AuditCheckItem("apps_migration_info", CheckCategory.APPS, CheckStatus.INFO, weight = 0, rawValue = "1 MIGRATED (0 pts)")
        val bankInv = AuditCheckItem("bank_inventory", CheckCategory.BANKING, CheckStatus.INFO, weight = 0, rawValue = "0 BANK / 2 SYS-WALLET")
        val passSys = AuditCheckItem("os_version", CheckCategory.SYSTEM, CheckStatus.PASS, weight = 10, rawValue = "15")
        val passNet = AuditCheckItem("private_dns", CheckCategory.NETWORK, CheckStatus.PASS, weight = 10, rawValue = "STRICT")
        val bd = RiskScoringEngine.computeBreakdown(
            listOf(sysInfo, migInfo, bankInv, passSys, passNet),
            com.example.data.KnoxChecklistCatalog.items.map { it.key }.toSet()
        )
        assertEquals(100, bd.totalScore)
        assertEquals(0, bd.totalDeductions)
        assertTrue(bd.ledger.isEmpty())
    }

    @Test
    fun regressionBug2_faqContainsScoringMethodologyInRuAndEn() {
        val ru = com.example.localization.stringsFor(com.example.model.AppLanguage.RU)
        val en = com.example.localization.stringsFor(com.example.model.AppLanguage.EN)
        val ruText = ru.faqItems.joinToString("\n") { "${it.first}: ${it.second}" }
        val enText = en.faqItems.joinToString("\n") { "${it.first}: ${it.second}" }
        for (token in listOf("35%", "25%", "20%", "10%", "CAP 59", "CAP 45", "UNAVAILABLE", "90–100", "70–89", "50–69", "0–49", "45%", "96%")) {
            assertTrue("RU FAQ missing token: $token", ruText.contains(token))
            assertTrue("EN FAQ missing token: $token", enText.contains(token))
        }
    }

    @Test
    fun regressionBug3_riskScoringEngineCapsAndUnreadableExclusion() {
        val checks = listOf(
            AuditCheckItem("c1", CheckCategory.SYSTEM, CheckStatus.PASS, 20, "OK"),
            AuditCheckItem("c2", CheckCategory.APPS, CheckStatus.CRITICAL, 14, "CRIT1"),
            AuditCheckItem("c3", CheckCategory.APPS, CheckStatus.CRITICAL, 14, "CRIT2"),
            AuditCheckItem("u1", CheckCategory.KNOX, CheckStatus.UNREADABLE, 10, "UNAVAILABLE")
        )
        val bd = RiskScoringEngine.computeBreakdown(checks, checkedKnoxKeys = setOf("ab_enable"))
        assertEquals(RiskScoringEngine.CRITICAL_MULTI_SCORE_CAP, bd.totalScore)
        assertTrue(bd.capReason.contains("45"))
        assertEquals(1, bd.unavailableLedger.size)
        assertEquals(0, bd.unavailableLedger.first().points)
    }

    @Test
    fun launcherIconManager_repairsDualEnabledAliasCorruptionAndEnforcesInvariant() {
        val ctx = RuntimeEnvironment.getApplication()
        val pm = ctx.packageManager
        val lightCn = ComponentName(ctx, LauncherIconManager.ALIAS_LIGHT)
        val darkCn = ComponentName(ctx, LauncherIconManager.ALIAS_DARK)

        // Simulate corrupted state: both aliases enabled simultaneously
        pm.setComponentEnabledSetting(
            lightCn,
            PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
            PackageManager.DONT_KILL_APP
        )
        pm.setComponentEnabledSetting(
            darkCn,
            PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
            PackageManager.DONT_KILL_APP
        )

        val switchToDark = LauncherIconManager.applyIconForDarkTheme(ctx, useDarkIcon = true)
        assertEquals(IconSwitchResult.APPLIED, switchToDark)
        assertEquals(
            PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
            pm.getComponentEnabledSetting(darkCn)
        )
        assertEquals(
            PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
            pm.getComponentEnabledSetting(lightCn)
        )
        assertEquals(LauncherIconManager.ALIAS_DARK, LauncherIconManager.activeAlias(ctx))
        assertFalse(LauncherIconManager.needsIconSwitch(ctx, useDarkIcon = true))
        assertTrue(LauncherIconManager.needsIconSwitch(ctx, useDarkIcon = false))

        // Re-applying same target is an idempotent NO_CHANGE
        assertEquals(
            IconSwitchResult.NO_CHANGE,
            LauncherIconManager.applyIconForDarkTheme(ctx, useDarkIcon = true)
        )
    }

    @Test
    fun themePreferencesStore_roundTripsOneShotSettingsAndIconPolicy() = runBlocking {
        val ctx = RuntimeEnvironment.getApplication()
        val store = ThemePreferencesStore(ctx)
        store.saveThemeMode(ThemeMode.AUTO)
        store.saveIconSyncPolicy(IconSyncPolicy.KEEP_CURRENT)

        val loaded = store.readStoredSettingsOnce()
        assertEquals(ThemeMode.AUTO, loaded.themeMode)
        assertEquals(IconSyncPolicy.KEEP_CURRENT, loaded.iconSyncPolicy)
    }

    @Test
    fun securityRepository_handlesMissingCheckItemsGracefully() = runBlocking {
        val ctx = RuntimeEnvironment.getApplication()
        val dao = object : SecurityDao {
            override fun observeReports(): Flow<List<ScanReportEntity>> = emptyFlow()
            override suspend fun getItemsForReport(reportId: Long): List<ScanCheckItemEntity> = emptyList()
            override suspend fun insertReport(report: ScanReportEntity): Long = 1L
            override suspend fun insertCheckItems(items: List<ScanCheckItemEntity>) = Unit
            override suspend fun pruneOldReports(keepCount: Int) = Unit
            override suspend fun deleteReportById(reportId: Long) = Unit
            override suspend fun clearAllReports() = Unit
            override fun observeChecklistProgress(): Flow<List<ChecklistProgressEntity>> = emptyFlow()
            override suspend fun upsertChecklistItem(entry: ChecklistProgressEntity) = Unit
            override fun observeCveCount(): Flow<Int> = emptyFlow()
            override suspend fun countAdvisories(): Int = 0
            override suspend fun getAllAdvisories(): List<CveAdvisoryEntity> = emptyList()
            override suspend fun upsertAdvisories(advisories: List<CveAdvisoryEntity>) = Unit
        }
        val repo = SecurityRepository(ctx, dao)
        val report = ScanReportEntity(
            id = 42L,
            timestamp = 1_700_000_000_000L,
            totalScore = 68,
            systemScore = 70,
            networkScore = 80,
            knoxScore = 50,
            passedCount = 10,
            warningCount = 2,
            criticalCount = 0,
            deviceLabel = "TestDevice",
            patchLevel = "2026-01-01"
        )
        val detail = repo.loadReportDetail(report)
        assertEquals(42L, detail.reportId)
        assertTrue(detail.items.isEmpty())
        assertEquals(68, detail.breakdown.totalScore)
    }
}
