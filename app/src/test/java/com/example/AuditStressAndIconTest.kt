package com.example

import com.example.data.CveSyncManager
import com.example.data.local.CveAdvisoryEntity
import com.example.data.local.ChecklistProgressEntity
import com.example.data.local.ScanCheckItemEntity
import com.example.data.local.ScanReportEntity
import com.example.data.local.SecurityDao
import com.example.deep.AxmlManifestParser
import com.example.deep.DeepAppAnalysisEngine
import com.example.deep.DeepAppCandidate
import com.example.deep.DeepRuleset
import com.example.deep.DexStaticParser
import com.example.deep.ElfStaticParser
import com.example.domain.PermissionRiskAnalyzer
import com.example.scanner.BankingAuditModule
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.math.hypot
import kotlin.math.pow

class AuditStressAndIconTest {

    @Test
    fun fuzzAxmlParser_overflowAndNegativeOffsets_neverCrash() {
        // 1. Empty & short
        assertFalse(AxmlManifestParser.parseManifest(ByteArray(0)).parsedOk)
        assertFalse(AxmlManifestParser.parseManifest(ByteArray(7)).parsedOk)

        // 2. Valid root magic with overflowing chunkSize = Int.MAX_VALUE
        val buf = ByteBuffer.allocate(64).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(0x0003.toShort()) // CHUNK_AXML
        buf.putShort(8.toShort())
        buf.putInt(64)
        // String pool chunk with huge size
        buf.putShort(0x0001.toShort()) // CHUNK_STRING_POOL
        buf.putShort(28.toShort())
        buf.putInt(Int.MAX_VALUE)
        val res1 = AxmlManifestParser.parseManifest(buf.array())
        assertTrue(res1.components.isEmpty())

        // 3. String pool with negative stringsStart & huge stringCount
        val sp = ByteBuffer.allocate(64).order(ByteOrder.LITTLE_ENDIAN)
        sp.putShort(0x0003.toShort())
        sp.putShort(8.toShort())
        sp.putInt(64)
        sp.putShort(0x0001.toShort())
        sp.putShort(28.toShort())
        sp.putInt(40)
        sp.putInt(Int.MAX_VALUE) // stringCount
        sp.putInt(0)
        sp.putInt(0) // flags
        sp.putInt(-100) // negative stringsStart
        sp.putInt(0)
        val res2 = AxmlManifestParser.parseManifest(sp.array())
        assertTrue(res2.components.isEmpty())
    }

    @Test
    fun fuzzDexParser_overflowOffsetsAndMalformedHeaders_neverCrash() {
        assertFalse(DexStaticParser.parseDex("empty.dex", ByteArray(0)).validHeader)
        assertFalse(DexStaticParser.parseDex("bad.dex", ByteArray(112) { 0x41 }).validHeader)

        val dex = ByteArray(128)
        "dex\n039\u0000".toByteArray(Charsets.US_ASCII).copyInto(dex, 0)
        val bb = ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN)
        bb.putInt(56, Int.MAX_VALUE) // stringIdsSize
        bb.putInt(60, Int.MAX_VALUE - 2) // stringIdsOff near overflow
        val parsed = DexStaticParser.parseDex("overflow.dex", dex)
        assertTrue(parsed.validHeader)
        assertTrue(parsed.extractedStrings.isEmpty())

        // Negative stringIdsOff
        bb.putInt(60, -8)
        val parsed2 = DexStaticParser.parseDex("neg.dex", dex)
        assertTrue(parsed2.validHeader)
    }

    @Test
    fun fuzzElfParser_truncatedAndZeroSectionHeaders_neverCrash() {
        // Non-ELF random-ish bytes
        val garbage = ByteArray(256) { ((it * 73) and 0xFF).toByte() }
        val nonElf = ElfStaticParser.inspectLibrary("lib/arm64-v8a/libbad.so", garbage)
        assertFalse(nonElf.isElf)

        // Minimal 64-bit LE ELF with shCount = 0
        val elf = ByteArray(128)
        elf[0] = 0x7F; elf[1] = 'E'.code.toByte(); elf[2] = 'L'.code.toByte(); elf[3] = 'F'.code.toByte()
        elf[4] = 2 // 64-bit
        elf[5] = 1 // LE
        val info = ElfStaticParser.inspectLibrary("lib/arm64-v8a/libtiny.so", elf)
        assertTrue(info.isElf)
        assertTrue(info.is64Bit)
        assertTrue(info.isStripped)

        // 32-bit BE ELF
        elf[4] = 1; elf[5] = 2
        val info32 = ElfStaticParser.inspectLibrary("lib/armeabi-v7a/libbe.so", elf)
        assertTrue(info32.isElf)
        assertFalse(info32.is64Bit)
    }

    @Test
    fun fuzzRulesetJson_hugeStringUnicodeAndNullBytes_handledSafely() {
        val huge = "A".repeat(1_000_000)
        assertTrue(DeepRuleset.parseCustomRulesetJson(huge).isFailure)
        val unicodeNull = "{\"version\":\"1\",\"signatures\":[{\"id\":\"r\u0000\",\"title\":\"🔥\"}]}"
        // Must either parse cleanly or fail safely without throwing
        DeepRuleset.parseCustomRulesetJson(unicodeNull)
    }

    @Test
    fun fuzzDeepEngine_nullByteZipPathAndPathTraversal_flaggedSafely() = runBlocking {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            zos.putNextEntry(ZipEntry("assets/evil\u0000.dex"))
            zos.write(byteArrayOf(1, 2, 3, 4))
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("../../etc/passwd"))
            zos.write("root:x:0:0".toByteArray())
            zos.closeEntry()
        }
        val zipBytes = baos.toByteArray()
        val candidate = DeepAppCandidate(
            packageName = "com.test.fuzz",
            label = "FuzzApp",
            versionName = "1.0",
            versionCode = 1L,
            uid = 10999,
            userId = 0,
            isSystem = false,
            installerSource = "unknown",
            targetSdk = 34,
            minSdk = 24,
            hasLauncherIcon = false,
            apkSizeBytes = zipBytes.size.toLong(),
            sourceDir = "/fake/fuzz.apk",
            splitDirs = emptyList(),
            hasSpecialAccess = false,
            specialAccessTags = emptyList(),
            dangerousPerms = emptyList(),
            certSha256Hint = "",
            canReadApk = true
        )
        val report = DeepAppAnalysisEngine().analyzeStream(
            streamProvider = { ByteArrayInputStream(zipBytes) },
            candidate = candidate,
            sourceOrigin = "unit-fuzz",
            apkSizeBytes = zipBytes.size.toLong()
        )
        assertTrue(
            "Expected NULL_BYTE_PATH finding, got: ${report.findings.map { it.evidence.rawValue }}",
            report.findings.any { it.evidence.rawValue.contains("NULL_BYTE_PATH") || it.evidence.snippet.contains("NULL_BYTE_PATH") }
        )
        assertTrue(
            "Expected PATH_TRAVERSAL finding, got: ${report.findings.map { it.evidence.rawValue }}",
            report.findings.any { it.evidence.rawValue.contains("PATH_TRAVERSAL") || it.evidence.snippet.contains("PATH_TRAVERSAL") }
        )
    }

    @Test
    fun migrationTrustCache_concurrentReadsAndWrites_noRaceException() {
        val cache = ConcurrentHashMap<String, Boolean>()
        val pool = Executors.newFixedThreadPool(8)
        try {
            val futures = (0 until 8).map { tid ->
                pool.submit {
                    repeat(200) { i ->
                        val pkg = "com.sec.android.easyMover"
                        val trusted = PermissionRiskAnalyzer.isVerifiedMigrationInstallerPackage(
                            installerPkg = pkg,
                            installerIsSystem = (i + tid) % 2 == 0,
                            installerSourceDir = if (i % 3 == 0) "/system_ext/priv-app/SmartSwitch/SmartSwitch.apk" else "/data/app/fake.apk",
                            installerInstallerPkg = if (i % 2 == 0) "" else "com.android.vending"
                        )
                        cache["$pkg:$tid:$i"] = trusted
                        if (i % 3 != 0 && i % 2 == 0) {
                            assertFalse("Non-system path with empty installer MUST be false", trusted)
                        }
                    }
                }
            }
            futures.forEach(Future<*>::get)
            assertEquals(1600, cache.size)
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun cveSyncManager_rejectsOversizedLocalJsonAndMalformedData() = runBlocking {
        val dao = FakeSecurityDao()
        val mgr = CveSyncManager(dao)

        // Malformed JSON
        val badRes = mgr.importFromLocalJson(ByteArrayInputStream("{broken".toByteArray()))
        assertTrue(badRes.isFailure)

        // Valid JSON but no Android/Qualcomm/Samsung advisories
        val emptyRes = mgr.importFromLocalJson(
            ByteArrayInputStream("""{"vulnerabilities":[{"cveID":"CVE-2024-0001","vendorProject":"Acme","product":"Printer"}]}""".toByteArray())
        )
        assertTrue(emptyRes.isFailure)

        // Oversized > 12 MiB rejected cleanly
        val huge = ByteArray(12 * 1024 * 1024 + 64) { ' '.code.toByte() }
        val bigRes = mgr.importFromLocalJson(ByteArrayInputStream(huge))
        assertTrue(bigRes.isFailure)
    }

    @Test
    fun adaptiveIconXmlAndPreviews_verifyEvenOddSafeZoneSymmetryContrastAndAssets() {
        val resRoot = File("src/main/res/drawable")
        val darkFg = File(resRoot, "ic_launcher_foreground.xml").readText()
        val lightFg = File(resRoot, "ic_launcher_light_foreground.xml").readText()
        val mono = File(resRoot, "ic_launcher_monochrome.xml").readText()
        val darkBg = File(resRoot, "ic_launcher_background.xml").readText()
        val lightBg = File(resRoot, "ic_launcher_light_background.xml").readText()

        assertTrue("Monochrome must use evenOdd fillType", mono.contains("""android:fillType="evenOdd""""))
        val expectedShield = "M39,29 L69,29 Q75,29 75,35 L75,51 C75,64.8 66.2,73.8 54,79 C41.8,73.8 33,64.8 33,51 L33,35 Q33,29 39,29 Z"
        assertTrue("Dark foreground missing shield path", darkFg.contains(expectedShield))
        assertTrue("Light foreground missing shield path", lightFg.contains(expectedShield))
        assertTrue("Monochrome shield must match light/dark silhouette", mono.contains(expectedShield))

        // Verify safe zone radius <= 33.0 dp for all key vertices & sampled curves
        val pts = listOf(
            39.0 to 29.0, 69.0 to 29.0, 75.0 to 29.0, 75.0 to 35.0,
            75.0 to 51.0, 54.0 to 79.0, 33.0 to 51.0, 33.0 to 35.0, 33.0 to 29.0
        )
        val maxCtrlR = pts.maxOf { (x, y) -> hypot(x - 54.0, y - 54.0) }
        assertTrue("Safe zone control point radius $maxCtrlR must be <= 33.0 dp", maxCtrlR <= 33.0)

        // Verify symmetry around x = 54.0
        assertEquals(54.0 - 33.0, 75.0 - 54.0, 1e-6)
        assertEquals(54.0 - 39.0, 69.0 - 54.0, 1e-6)
        assertEquals(54.0 - 41.8, 66.2 - 54.0, 1e-6)

        // Verify WCAG contrast >= 4.5:1 on light and dark pairs
        assertTrue(darkBg.contains("#131820") && lightBg.contains("#F6F8FB"))
        assertTrue(wcagContrast("#F6F8FB", "#1D2430") >= 4.5)
        assertTrue(wcagContrast("#1D2430", "#46C978") >= 4.5)
        assertTrue(wcagContrast("#131820", "#EDF2F7") >= 4.5)
        assertTrue(wcagContrast("#EDF2F7", "#137333") >= 4.5)

        // Verify all 20 fallback mipmap PNGs exist & are non-empty
        val densities = listOf("mdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi")
        val names = listOf("ic_launcher.png", "ic_launcher_round.png", "ic_launcher_dark.png", "ic_launcher_dark_round.png")
        for (d in densities) {
            for (n in names) {
                val f = File("src/main/res/mipmap-$d/$n")
                assertTrue("Missing mipmap fallback: ${f.path}", f.exists() && f.length() > 100L)
            }
        }

        // Verify audit_previews/ preserved on disk
        val previews = listOf(
            "icon_dark.svg", "icon_light.svg", "icon_mono_dark.svg", "icon_mono_light.svg",
            "icon_dark_24.png", "icon_light_24.png", "icon_dark_512.png", "icon_light_512.png",
            "icon_mono_dark.png", "icon_mono_light.png", "icon_masks_sheet.png"
        )
        val previewDir = if (File("audit_previews").exists()) File("audit_previews") else File("../audit_previews")
        for (p in previews) {
            val f = File(previewDir, p)
            assertTrue("Missing preview asset: ${f.path}", f.exists() && f.length() > 100L)
        }
    }

    @Test
    fun trustedSystemPaths_allEightPresent() {
        val expected = listOf("/system/", "/system_ext/", "/product/", "/vendor/", "/odm/", "/apex/", "/prism/", "/opt/")
        assertEquals(expected, PermissionRiskAnalyzer.TRUSTED_SYSTEM_PATHS)
        expected.forEach { p ->
            assertTrue("Expected trusted system path: $p", PermissionRiskAnalyzer.isTrustedSystemPath("${p}priv-app/Foo/Foo.apk"))
        }
        assertFalse(PermissionRiskAnalyzer.isTrustedSystemPath("/data/app/~~abc/Foo/base.apk"))
    }

    @Test
    fun regressionSamsungRealDevice_systemServicesDeductZeroWhileThirdPartyAndSpoofsStayFlagged() {
        // 1. Galaxy Themes (FLAG_SYSTEM/UPDATED, self-updated installer, UID 10157) -> OEM_PREINSTALLED, NOT MASQUERADE_SUSPECT
        val galaxyThemes = PermissionRiskAnalyzer.AppSnapshot(
            packageName = "com.samsung.android.themestore",
            isSystem = true,
            isSelf = false,
            hasLauncherIcon = true,
            installerPackage = "com.samsung.android.themestore",
            grantedPermissions = setOf("android.permission.INTERNET", "android.permission.WRITE_SETTINGS"),
            hasAccessibilityService = false,
            isActiveDeviceAdmin = false,
            isPlatformSigned = false,
            uid = 10157,
            sourceDir = "/data/app/~~x/com.samsung.android.themestore/base.apk"
        )
        assertEquals(PermissionRiskAnalyzer.AppClassification.OEM_PREINSTALLED, PermissionRiskAnalyzer.classifyApp(galaxyThemes))
        assertTrue(PermissionRiskAnalyzer.evaluateCombinations(galaxyThemes).isEmpty())

        // 2. Samsung Pay Framework (OEM-reserved UID 5279, installer=com.samsung.android.spay) -> OEM_PREINSTALLED
        val spayFw = PermissionRiskAnalyzer.AppSnapshot(
            packageName = "com.samsung.android.spayfw",
            isSystem = true,
            isSelf = false,
            hasLauncherIcon = false,
            installerPackage = "com.samsung.android.spay",
            grantedPermissions = setOf("android.permission.INTERNET"),
            hasAccessibilityService = false,
            isActiveDeviceAdmin = false,
            isPlatformSigned = false,
            uid = 5279,
            sourceDir = "/data/app/~~y/com.samsung.android.spayfw/base.apk",
            isOemFirmwareSigned = true
        )
        assertEquals(PermissionRiskAnalyzer.AppClassification.OEM_PREINSTALLED, PermissionRiskAnalyzer.classifyApp(spayFw))
        assertTrue(PermissionRiskAnalyzer.systemSignals(spayFw).any { it == "OEM_RESERVED_UID=5279" })

        // 3. OEM-firmware-signed Samsung Wallet / Notes / Voice Recorder / Wearable -> OEM_PREINSTALLED (0 pts)
        val oemSignedApps = listOf(
            "com.samsung.android.app.watchmanager" to "com.samsung.android.app.watchmanager",
            "com.samsung.android.app.notes" to "com.sec.android.app.samsungapps",
            "com.samsung.android.spay" to "com.sec.android.app.samsungapps",
            "com.sec.android.app.voicenote" to "com.sec.android.app.samsungapps"
        )
        for ((pkg, installer) in oemSignedApps) {
            val snap = PermissionRiskAnalyzer.AppSnapshot(
                packageName = pkg,
                isSystem = false,
                isSelf = false,
                hasLauncherIcon = true,
                installerPackage = installer,
                grantedPermissions = setOf("android.permission.SYSTEM_ALERT_WINDOW", "android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.READ_CONTACTS"),
                hasAccessibilityService = false,
                isActiveDeviceAdmin = false,
                uid = 10360,
                sourceDir = "/data/app/~~z/$pkg/base.apk",
                isOemFirmwareSigned = true
            )
            assertEquals("Expected $pkg to be OEM_PREINSTALLED", PermissionRiskAnalyzer.AppClassification.OEM_PREINSTALLED, PermissionRiskAnalyzer.classifyApp(snap))
            assertFalse("$pkg must not be sideloaded", PermissionRiskAnalyzer.isSideloaded(snap))
            assertTrue("$pkg must not trigger penalty combos", PermissionRiskAnalyzer.evaluateCombinations(snap).isEmpty())
        }

        // 4. Verified system wallet with raw USES_CLEARTEXT stays SYSTEM_WALLET_INFO (0 pts), DEBUGGABLE still escalates!
        val spayCleartext = BankingAuditModule.classifyBankCandidate(
            packageName = "com.samsung.android.spay",
            label = "Samsung Wallet",
            appClassification = PermissionRiskAnalyzer.AppClassification.STORE_APP,
            flags = setOf("STORE_APP", "USES_CLEARTEXT")
        )!!
        assertEquals(BankingAuditModule.BankingBucket.SYSTEM_WALLET_INFO, spayCleartext.bucket)
        assertTrue(spayCleartext.rationale.contains("USES_CLEARTEXT"))

        val spayFwCleartext = BankingAuditModule.classifyBankCandidate(
            packageName = "com.samsung.android.spayfw",
            label = "Samsung Pay Framework",
            appClassification = PermissionRiskAnalyzer.AppClassification.OEM_PREINSTALLED,
            flags = setOf("OEM_PREINSTALLED", "USES_CLEARTEXT")
        )!!
        assertEquals(BankingAuditModule.BankingBucket.SYSTEM_WALLET_INFO, spayFwCleartext.bucket)

        val spayDebuggable = BankingAuditModule.classifyBankCandidate(
            packageName = "com.samsung.android.spay",
            label = "Samsung Wallet",
            appClassification = PermissionRiskAnalyzer.AppClassification.OEM_PREINSTALLED,
            flags = setOf("OEM_PREINSTALLED", "DEBUGGABLE")
        )!!
        assertEquals(BankingAuditModule.BankingBucket.THIRD_PARTY_BANK, spayDebuggable.bucket)

        // 5. Security invariants: sideloaded fake com.samsung.* (NOT OEM-signed) and non-system PassesWallet+CLEARTEXT stay flagged
        val fakeSamsung = PermissionRiskAnalyzer.AppSnapshot(
            packageName = "com.samsung.fake.dropper",
            isSystem = false,
            isSelf = false,
            hasLauncherIcon = false,
            installerPackage = "com.samsung.fake.dropper",
            grantedPermissions = setOf("android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.INTERNET"),
            hasAccessibilityService = false,
            isActiveDeviceAdmin = false,
            uid = 10991,
            sourceDir = "/data/app/~~evil/fake/base.apk",
            isOemFirmwareSigned = false
        )
        assertEquals(PermissionRiskAnalyzer.AppClassification.USER_SIDELOADED, PermissionRiskAnalyzer.classifyApp(fakeSamsung))
        assertTrue(PermissionRiskAnalyzer.evaluateCombinations(fakeSamsung).contains("INSTALL+SIDELOAD"))

        val fakeSystemSelf = fakeSamsung.copy(
            packageName = "evil.fake.sys",
            isSystem = true,
            installerPackage = "evil.fake.sys",
            uid = 10444
        )
        assertEquals(PermissionRiskAnalyzer.AppClassification.MASQUERADE_SUSPECT, PermissionRiskAnalyzer.classifyApp(fakeSystemSelf))

        val passesCleartext = BankingAuditModule.classifyBankCandidate(
            packageName = "com.passeswallet.app",
            label = "PassesWallet",
            appClassification = PermissionRiskAnalyzer.AppClassification.STORE_APP,
            flags = setOf("STORE_APP", "USES_CLEARTEXT")
        )!!
        assertEquals(BankingAuditModule.BankingBucket.THIRD_PARTY_BANK, passesCleartext.bucket)
        assertEquals("NON_BANK_UTILITY_ESCALATED", passesCleartext.matchTag)
    }

    private fun wcagContrast(hexA: String, hexB: String): Double {
        val la = relLum(hexA)
        val lb = relLum(hexB)
        return (maxOf(la, lb) + 0.05) / (minOf(la, lb) + 0.05)
    }

    private fun relLum(hex: String): Double {
        val h = hex.removePrefix("#")
        fun ch(i: Int): Double {
            val v = h.substring(i, i + 2).toInt(16) / 255.0
            return if (v <= 0.03928) v / 12.92 else ((v + 0.055) / 1.055).pow(2.4)
        }
        return 0.2126 * ch(0) + 0.7152 * ch(2) + 0.0722 * ch(4)
    }

    private class FakeSecurityDao : SecurityDao {
        override fun observeReports(): Flow<List<ScanReportEntity>> = flowOf(emptyList())
        override suspend fun getItemsForReport(reportId: Long): List<ScanCheckItemEntity> = emptyList()
        override suspend fun insertReport(report: ScanReportEntity): Long = 1L
        override suspend fun insertCheckItems(items: List<ScanCheckItemEntity>) = Unit
        override suspend fun pruneOldReports(keepCount: Int) = Unit
        override suspend fun deleteReportById(reportId: Long) = Unit
        override suspend fun clearAllReports() = Unit
        override fun observeChecklistProgress(): Flow<List<ChecklistProgressEntity>> = flowOf(emptyList())
        override suspend fun upsertChecklistItem(entry: ChecklistProgressEntity) = Unit
        override fun observeCveCount(): Flow<Int> = flowOf(0)
        override suspend fun countAdvisories(): Int = 0
        override suspend fun getAllAdvisories(): List<CveAdvisoryEntity> = emptyList()
        override suspend fun upsertAdvisories(advisories: List<CveAdvisoryEntity>) = Unit
    }
}
