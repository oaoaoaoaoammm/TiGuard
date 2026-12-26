package com.example

import com.example.deep.AxmlManifestParser
import com.example.deep.CacheAccessState
import com.example.deep.CoverageStatus
import com.example.deep.DeepAppAnalysisEngine
import com.example.deep.DeepAppCandidate
import com.example.deep.DeepReportExporter
import com.example.deep.DeepRuleset
import com.example.deep.DexStaticParser
import com.example.deep.ElfStaticParser
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class DeepAnalysisUnitTest {

    private fun buildSyntheticDex(strings: List<String>): ByteArray {
        val headerSize = 112
        val stringIdsSize = strings.size
        val stringIdsOff = headerSize
        val dataStart = stringIdsOff + stringIdsSize * 4
        val dataOut = ByteArrayOutputStream()
        val offsets = IntArray(stringIdsSize)
        for ((idx, s) in strings.withIndex()) {
            offsets[idx] = dataStart + dataOut.size()
            val utf = s.toByteArray(Charsets.UTF_8)
            // Simple ULEB128 len (< 128)
            dataOut.write(utf.size)
            dataOut.write(utf)
            dataOut.write(0)
        }
        val dataBytes = dataOut.toByteArray()
        val totalSize = dataStart + dataBytes.size
        val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)
        buf.put("dex\n035\u0000".toByteArray(Charsets.US_ASCII))
        buf.putInt(32, totalSize)
        buf.putInt(36, headerSize)
        buf.putInt(56, stringIdsSize)
        buf.putInt(60, stringIdsOff)
        buf.putInt(64, 1) // type_ids_size
        buf.putInt(88, 2) // method_ids_size
        buf.putInt(96, 1) // class_defs_size
        for (i in 0 until stringIdsSize) {
            buf.putInt(stringIdsOff + i * 4, offsets[i])
        }
        buf.position(dataStart)
        buf.put(dataBytes)
        return buf.array()
    }

    private fun buildSyntheticElf64(): ByteArray {
        val payload = "\u0000JNI_OnLoad\u0000RegisterNatives\u0000system\u0000ptrace\u0000frida-agent\u0000".toByteArray(Charsets.ISO_8859_1)
        val bytes = ByteArray(128 + payload.size)
        bytes[0] = 0x7F.toByte()
        bytes[1] = 'E'.code.toByte()
        bytes[2] = 'L'.code.toByte()
        bytes[3] = 'F'.code.toByte()
        bytes[4] = 2 // 64-bit
        bytes[5] = 1 // LE
        System.arraycopy(payload, 0, bytes, 64, payload.size)
        return bytes
    }

    @Test
    fun dexParser_detectsApiHitsPackerAndOffsets() {
        val dexBytes = buildSyntheticDex(
            listOf(
                "Ldalvik/system/DexClassLoader;",
                "Ljava/lang/Runtime;->exec",
                "chmod 755 /data/local/tmp/x",
                "libjiagu.so",
                "https://c2-test.invalid/gate",
                "AKIAIOSFODNN7EXAMPLE"
            )
        )
        val parsed = DexStaticParser.parseDex("classes.dex", dexBytes)
        assertTrue(parsed.validHeader)
        assertEquals("035", parsed.dexVersion)
        assertTrue(parsed.packerMarkers.contains("libjiagu"))
        assertTrue(parsed.apiHits.any { it.rule.ruleId == "DEX_DCL_LOADER" && it.offsetHex.startsWith("0x") })
        assertTrue(parsed.apiHits.any { it.rule.ruleId == "DEX_OS_EXEC" })
    }

    @Test
    fun elfParser_detectsJniAndDangerousImportsWithoutLoading() {
        val info = ElfStaticParser.inspectLibrary("lib/arm64-v8a/libprobe.so", buildSyntheticElf64())
        assertTrue(info.isElf)
        assertTrue(info.is64Bit)
        assertEquals("arm64-v8a", info.abi)
        assertTrue(info.hasJniOnLoad)
        assertTrue(info.hasRegisterNatives)
        assertTrue(info.dangerousImports.contains("system"))
        assertTrue(info.dangerousImports.contains("ptrace"))
        assertTrue(info.suspiciousStrings.contains("frida-agent"))
    }

    @Test
    fun rulesetParser_loadsDeclarativeJsonAndRejectsBadMatchTypes() {
        val raw = """
            {
              "version": "2026.12.9-custom",
              "provenance": "SOC Lab",
              "signatures": [
                {"id": "SOC_RULE_1", "title": "Test Sig", "severity": "HIGH", "category": "BACKDOOR", "matchType": "string", "patterns": ["evil_marker_xyz"]},
                {"id": "BAD_TYPE", "matchType": "execute_script", "patterns": ["nope"]}
              ],
              "badDomains": ["malware.example"]
            }
        """.trimIndent()
        val rs = DeepRuleset.parseCustomRulesetJson(raw).getOrThrow()
        assertEquals("2026.12.9-custom", rs.version)
        assertTrue(rs.signatures.any { it.id == "SOC_RULE_1" })
        assertFalse(rs.signatures.any { it.id == "BAD_TYPE" })
        assertTrue(rs.badDomains.contains("malware.example"))
    }

    @Test
    fun deepEngine_producesHonestCoverageCacheUnavailableAndRedactedExport() = runBlocking {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write(
                buildSyntheticDex(
                    listOf(
                        "Ldalvik/system/DexClassLoader;",
                        "Ljava/lang/Runtime;->exec",
                        "chmod",
                        "https://c2-test.invalid/beacon",
                        "AKIAIOSFODNN7EXAMPLE"
                    )
                )
            )
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("lib/arm64-v8a/libnative.so"))
            zos.write(buildSyntheticElf64())
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("assets/drop.apk"))
            zos.write(byteArrayOf(0x50, 0x4B, 0x03, 0x04))
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("res/xml/network_security_config.xml"))
            zos.write("""<network-security-config><base-config cleartextTrafficPermitted="true"><trust-anchors><certificates src="user"/></trust-anchors></base-config></network-security-config>""".toByteArray())
            zos.closeEntry()
        }
        val apkBytes = baos.toByteArray()
        val candidate = DeepAppCandidate(
            packageName = "com.example.labtarget",
            label = "LabTarget",
            versionName = "1.0",
            versionCode = 1L,
            uid = 10300,
            userId = 0,
            isSystem = false,
            installerSource = "SIDELOAD/UNKNOWN",
            targetSdk = 34,
            minSdk = 24,
            hasLauncherIcon = false,
            apkSizeBytes = apkBytes.size.toLong(),
            sourceDir = "/fake/lab.apk",
            splitDirs = emptyList(),
            hasSpecialAccess = true,
            specialAccessTags = listOf("ACCESSIBILITY"),
            dangerousPerms = listOf("READ_SMS"),
            certSha256Hint = "",
            canReadApk = true
        )

        val engine = DeepAppAnalysisEngine()
        val report = engine.analyzeStream(
            streamProvider = { ByteArrayInputStream(apkBytes) },
            candidate = candidate,
            sourceOrigin = "installed",
            apkSizeBytes = apkBytes.size.toLong()
        )

        // Honest cache unavailability (never claims "clean")
        assertEquals(CacheAccessState.UNAVAILABLE_NO_ROOT, report.cacheReport.accessState)
        assertTrue(report.coverage.any { it.moduleId == "cache_private_data" && it.status == CoverageStatus.UNAVAILABLE })
        assertTrue(report.honestSummary.contains("UNAVAILABLE") || report.honestSummary.contains("unavailable"))

        // Findings across DEX, native, assets, NSC, secrets, TI domain, YARA subset
        assertTrue(report.findings.any { it.ruleId == "DEX_DCL_LOADER" })
        assertTrue(report.findings.any { it.ruleId == "NATIVE_SUSP_IMPORTS" })
        assertTrue(report.findings.any { it.ruleId == "EMBEDDED_CODE_ARTIFACT" })
        assertTrue(report.findings.any { it.ruleId == "NSC_TRUSTS_USER_CA" })
        assertTrue(report.findings.any { it.ruleId == "LOCAL_TI_DOMAIN" })
        assertTrue(report.findings.any { it.ruleId == "SIG_YARA_DROPPER_COMBO" })
        assertTrue(report.backdoorScore > 0)

        // Redacted-by-default export checks
        val jsonRedacted = DeepReportExporter.toJson(report, includeRawSecrets = false)
        assertFalse(jsonRedacted.contains("AKIAIOSFODNN7EXAMPLE"))
        assertTrue(jsonRedacted.contains("scannerVersion"))
        assertTrue(jsonRedacted.contains("rulesetVersion"))
        assertTrue(jsonRedacted.contains("coverage"))

        val jsonRaw = DeepReportExporter.toJson(report, includeRawSecrets = true)
        assertTrue(jsonRaw.contains("AKIAIOSFODNN7EXAMPLE"))

        val html = DeepReportExporter.toHtml(report, includeRawSecrets = false)
        assertFalse(html.contains("AKIAIOSFODNN7EXAMPLE"))
        assertTrue(html.contains("Coverage Matrix"))
    }

    @Test
    fun axmlParser_rejectsInvalidMagicGracefully() {
        val parsed = AxmlManifestParser.parseManifest(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8))
        assertFalse(parsed.parsedOk)
        assertTrue(parsed.parseError.isNotBlank())
    }

    @Test
    fun deepReportExporterEscapesSingleQuoteAndRedactsSecrets() {
        val header = com.example.deep.DeepReportHeader(
            packageName = "com.example.xss'test",
            label = "O'Reilly",
            versionName = "1.0",
            versionCode = 1L,
            uid = 10123,
            userId = 0,
            profile = "u0",
            installerSource = "SIDELOAD",
            isSystem = false,
            apkPath = "/data/app/secret.apk",
            apkSha256 = "abc",
            apkSizeBytes = 100L,
            splitApkPaths = emptyList(),
            certSha256 = "def",
            targetSdk = 34,
            minSdk = 24,
            abis = emptyList(),
            timestamp = 0L,
            scannerVersion = "2.1",
            rulesetVersion = "test",
            privilegesUsed = com.example.deep.PrivilegeMode.NONE,
            sourceOrigin = "UNIT_TEST",
            isPackedOrObfuscated = false,
            hasDynamicCodeLoading = false,
            dexCount = 1,
            totalDexClasses = 1,
            totalDexMethods = 1
        )
        val secretFinding = com.example.deep.DeepFinding(
            id = "SEC-1",
            ruleId = "SECRET_AWS_ACCESS_KEY",
            moduleId = "strings_secrets",
            title = "Potential Secret <script>'x'</script>",
            category = com.example.deep.DeepCategory.VULN,
            severity = com.example.deep.DeepSeverity.CRITICAL,
            confidence = com.example.deep.DeepConfidence.CONFIRMED,
            evidence = com.example.deep.DeepEvidence(
                file = "classes.dex",
                snippet = "AKIASECRETKEY1234567",
                rawValue = "AKIASECRETKEY1234567"
            ),
            whyRisk = "leak",
            remediation = "rotate"
        )
        val report = com.example.deep.DeepAppReport(
            header = header,
            findings = listOf(secretFinding),
            components = emptyList(),
            certInfo = com.example.deep.CertInfoReport(),
            networkConfig = com.example.deep.NetworkSecurityConfigReport(),
            nativeLibs = emptyList(),
            secrets = emptyList(),
            urls = emptyList(),
            trackers = emptyList(),
            backdoorScore = 0,
            backdoorIndicators = emptyList(),
            cacheReport = com.example.deep.CacheAuditReport(
                accessState = CacheAccessState.UNAVAILABLE_NO_ROOT,
                reason = "no root"
            ),
            coverage = emptyList(),
            permissionsRequested = emptyList(),
            permissionsGranted = emptyList(),
            specialAccess = emptyList(),
            permissionCombos = emptyList(),
            limitations = emptyList(),
            honestSummary = "summary"
        )
        val json = DeepReportExporter.toJson(report, includeRawSecrets = false)
        assertFalse(json.contains("AKIASECRETKEY1234567"))
        assertTrue(json.contains("[REDACTED_SECRET]"))
        assertTrue(json.contains("[REDACTED_META]"))
        assertTrue(json.contains("[REDACTED_PATH]"))

        val html = DeepReportExporter.toHtml(report, includeRawSecrets = false)
        assertFalse(html.contains("<script>"))
        assertTrue(html.contains("&#39;"))
        assertFalse("HTML redacted export must never leak raw SECRET_* value", html.contains("AKIASECRETKEY1234567"))
        assertTrue(html.contains("[REDACTED_SECRET]"))
        assertTrue(html.contains("[REDACTED_META]"))

        val htmlRaw = DeepReportExporter.toHtml(report, includeRawSecrets = true)
        assertTrue(htmlRaw.contains("AKIASECRETKEY1234567"))
    }
}
