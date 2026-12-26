package com.example.deep

import org.json.JSONArray
import org.json.JSONObject

/**
 * Versioned, strictly declarative local ruleset for Deep App Analysis.
 * Never executes code or dynamic regex from imported JSON.
 */
data class DeepSignatureRule(
    val id: String,
    val title: String,
    val severity: DeepSeverity,
    val category: DeepCategory,
    val matchType: String, // package | cert_sha256 | apk_sha256 | string | domain | yara_all_of
    val patterns: List<String>,
    val cwe: List<String> = emptyList(),
    val masvs: List<String> = emptyList(),
    val description: String = ""
)

data class TrackerRule(
    val sdkName: String,
    val category: String,
    val markerPrefix: String,
    val cveNotes: List<String> = emptyList()
)

data class DangerousApiRule(
    val ruleId: String,
    val title: String,
    val category: DeepCategory,
    val severity: DeepSeverity,
    val confidence: DeepConfidence,
    val matchTokens: List<String>,
    val cwe: List<String>,
    val masvs: List<String>,
    val whyRisk: String,
    val preconditions: String,
    val remediation: String,
    val verify: String,
    val fpCaveat: String = ""
)

data class DeepRuleset(
    val version: String,
    val provenance: String,
    val updatedDate: String,
    val signatures: List<DeepSignatureRule>,
    val trackers: List<TrackerRule>,
    val badDomains: Set<String>
) {
    companion object {
        const val DEFAULT_RULESET_VERSION = "2026.12.1-local"
        private const val MAX_IMPORT_BYTES = 2 * 1024 * 1024

        val DANGEROUS_API_RULES: List<DangerousApiRule> = listOf(
            DangerousApiRule(
                ruleId = "DEX_DCL_LOADER",
                title = "Dynamic Code Loading (DexClassLoader / InMemoryDexClassLoader)",
                category = DeepCategory.BACKDOOR,
                severity = DeepSeverity.HIGH,
                confidence = DeepConfidence.HEURISTIC_HIGH,
                matchTokens = listOf("Ldalvik/system/DexClassLoader;", "Ldalvik/system/InMemoryDexClassLoader;", "Ldalvik/system/PathClassLoader;"),
                cwe = listOf("CWE-470", "CWE-913"),
                masvs = listOf("MASVS-CODE-4", "MSTG-CODE-8"),
                whyRisk = "Loads executable DEX/bytecode at runtime from memory, assets, or storage — static analysis cannot see post-load behavior.",
                preconditions = "Payload fetched remotely, decrypted from assets, or placed in writable app directory.",
                remediation = "Eliminate runtime DEX loading; deliver code solely via signed Play/store releases or verified split APKs.",
                verify = "jadx/baksmali: inspect callers of DexClassLoader/InMemoryDexClassLoader and trace payload source path.",
                fpCaveat = "Plugin frameworks, HotFix/Tinker, and multidex shims also reference DexClassLoader."
            ),
            DangerousApiRule(
                ruleId = "DEX_NATIVE_LOAD",
                title = "Dynamic Native Library Loading (System.load / System.loadLibrary)",
                category = DeepCategory.INTEGRITY,
                severity = DeepSeverity.MEDIUM,
                confidence = DeepConfidence.HEURISTIC_LOW,
                matchTokens = listOf("Ljava/lang/System;->load", "Ljava/lang/Runtime;->load", "System.loadLibrary"),
                cwe = listOf("CWE-427"),
                masvs = listOf("MASVS-RESILIENCE-1", "MASVS-CODE-4"),
                whyRisk = "Executes native ARM/x86 code outside Dalvik/ART bytecode visibility; System.load(path) can load dropped .so binaries.",
                preconditions = "App invokes native library from app-internal or external writable path.",
                remediation = "Use only packaged lib/<abi>/*.so with System.loadLibrary; never invoke System.load on downloaded files.",
                verify = "Inspect string arguments passed to System.load / Runtime.load.",
                fpCaveat = "Legitimate codecs, crypto, ML, and game engines routinely call System.loadLibrary."
            ),
            DangerousApiRule(
                ruleId = "DEX_REFLECTION",
                title = "Heavy Reflection Usage (Class.forName / getDeclaredMethod / setAccessible)",
                category = DeepCategory.BACKDOOR,
                severity = DeepSeverity.LOW,
                confidence = DeepConfidence.HEURISTIC_LOW,
                matchTokens = listOf("Ljava/lang/Class;->forName", "getDeclaredMethod", "setAccessible"),
                cwe = listOf("CWE-470"),
                masvs = listOf("MASVS-CODE-4"),
                whyRisk = "Can resolve hidden Android APIs or conceal call targets from static scanners and code review.",
                preconditions = "Attacker or obfuscated logic supplies dynamic class/method strings.",
                remediation = "Replace reflection with explicit typed calls where public SDK APIs exist.",
                verify = "Trace class/method name string arguments (look for Base64/XOR decryption right before forName).",
                fpCaveat = "DI frameworks (Gson, Jackson, Dagger, Kotlin reflect) generate reflection calls normally."
            ),
            DangerousApiRule(
                ruleId = "DEX_OS_EXEC",
                title = "OS Command Execution (Runtime.exec / ProcessBuilder)",
                category = DeepCategory.VULN,
                severity = DeepSeverity.HIGH,
                confidence = DeepConfidence.HEURISTIC_MEDIUM,
                matchTokens = listOf("Ljava/lang/Runtime;->exec", "Ljava/lang/ProcessBuilder;"),
                cwe = listOf("CWE-78"),
                masvs = listOf("MASVS-CODE-4", "MSTG-PLATFORM-2"),
                whyRisk = "Spawns shell subprocesses; if arguments include untrusted input, enables command injection; commonly used by root/su probes or droppers.",
                preconditions = "Shell execution path reachable with external input or privileged context.",
                remediation = "Use native Android APIs instead of shelling out; strictly allowlist executable paths and pass arg arrays.",
                verify = "Search callers of exec()/ProcessBuilder.start() and inspect invoked commands (e.g., su, sh, getprop, logcat).",
                fpCaveat = "Root checkers and integrity SDKs legitimately invoke `which su` or `getprop`."
            ),
            DangerousApiRule(
                ruleId = "DEX_SMS_TELEPHONY",
                title = "SMS & Telephony Identifier Access",
                category = DeepCategory.PRIVACY,
                severity = DeepSeverity.HIGH,
                confidence = DeepConfidence.HEURISTIC_MEDIUM,
                matchTokens = listOf("SmsManager", "getDeviceId", "getSubscriberId", "getLine1Number", "SMS_RECEIVED"),
                cwe = listOf("CWE-359"),
                masvs = listOf("MASVS-PRIVACY-1", "MASVS-PLATFORM-1"),
                whyRisk = "Enables OTP interception, silent SMS dispatch, or persistent SIM/device fingerprinting.",
                preconditions = "READ_SMS / SEND_SMS / READ_PHONE_STATE granted at runtime.",
                remediation = "Migrate to SMS Retriever API / non-persistent app-scoped identifiers.",
                verify = "Confirm runtime permissions and inspect SmsManager.sendTextMessage / BroadcastReceiver targets.",
                fpCaveat = "Dialers, carriers, and messaging apps legitimately require telephony APIs."
            ),
            DangerousApiRule(
                ruleId = "DEX_A11Y_ABUSE",
                title = "Accessibility Control APIs (performGlobalAction / AccessibilityNodeInfo)",
                category = DeepCategory.BACKDOOR,
                severity = DeepSeverity.HIGH,
                confidence = DeepConfidence.HEURISTIC_MEDIUM,
                matchTokens = listOf("AccessibilityService", "performGlobalAction", "AccessibilityNodeInfo"),
                cwe = listOf("CWE-269"),
                masvs = listOf("MASVS-PLATFORM-1"),
                whyRisk = "Allows automated tapping, reading arbitrary screen content (OTP/banking passwords), and preventing uninstallation.",
                preconditions = "User enables the Accessibility Service in system settings.",
                remediation = "Justify assistive use strictly; enforce android:canRetrieveWindowContent=\"false\" if not required.",
                verify = "Inspect res/xml/accessibility_service_config.xml and onAccessibilityEvent() handlers.",
                fpCaveat = "Screen readers, password managers, and automation tools legitimately use Accessibility."
            ),
            DangerousApiRule(
                ruleId = "DEX_WEBVIEW_BRIDGE",
                title = "WebView JavaScript Bridge / File Access APIs",
                category = DeepCategory.VULN,
                severity = DeepSeverity.HIGH,
                confidence = DeepConfidence.HEURISTIC_HIGH,
                matchTokens = listOf("addJavascriptInterface", "setAllowUniversalAccessFromFileURLs", "setAllowFileAccessFromFileURLs", "setAllowFileAccess"),
                cwe = listOf("CWE-749", "CWE-94"),
                masvs = listOf("MASVS-PLATFORM-2", "MSTG-PLATFORM-7"),
                whyRisk = "Exposes Java/Kotlin objects to untrusted JS or permits cross-origin reads of local file:// content inside WebView.",
                preconditions = "WebView loads untrusted HTTP/redirected URLs, intent deep links, or attacker-controlled HTML.",
                remediation = "Disable universal/file access, restrict origins, validate URL schemes, and audit @JavascriptInterface methods.",
                verify = "Check WebSettings flags and @JavascriptInterface annotations near loadUrl() calls.",
                fpCaveat = "Hybrid apps require addJavascriptInterface; risk depends on origin validation."
            ),
            DangerousApiRule(
                ruleId = "DEX_WEBVIEW_SSL_PROCEED",
                title = "WebView SSL Error Bypass (onReceivedSslError / proceed)",
                category = DeepCategory.VULN,
                severity = DeepSeverity.CRITICAL,
                confidence = DeepConfidence.HEURISTIC_HIGH,
                matchTokens = listOf("onReceivedSslError", "SslErrorHandler;->proceed", "SslErrorHandler"),
                cwe = listOf("CWE-295"),
                masvs = listOf("MASVS-NETWORK-1", "MSTG-NETWORK-3"),
                whyRisk = "Accepting invalid TLS certificates in WebView enables trivial active MitM credential theft and JS injection.",
                preconditions = "User on hostile Wi-Fi / active MitM proxy.",
                remediation = "Always call handler.cancel() on SSL errors in production builds.",
                verify = "Decompile WebViewClient.onReceivedSslError() and confirm handler.proceed() is never invoked.",
                fpCaveat = "Presence of onReceivedSslError class string alone may mean handler.cancel() — verify bytecode."
            ),
            DangerousApiRule(
                ruleId = "DEX_CRYPTO_MISUSE",
                title = "Weak / Misconfigured Cryptography Markers (ECB / MD5 / SHA1 / SHA1PRNG)",
                category = DeepCategory.VULN,
                severity = DeepSeverity.MEDIUM,
                confidence = DeepConfidence.HEURISTIC_MEDIUM,
                matchTokens = listOf("AES/ECB", "DES/ECB", "RSA/ECB/PKCS1Padding", "SHA1PRNG", "DESede"),
                cwe = listOf("CWE-327", "CWE-338"),
                masvs = listOf("MASVS-CRYPTO-1", "MSTG-CRYPTO-4"),
                whyRisk = "ECB leaks plaintext patterns; DES/3DES are broken; SHA1PRNG with fixed seeds produces predictable keys/nonces.",
                preconditions = "Primitive used to protect confidentiality, tokens, or auth signatures.",
                remediation = "Use AES/GCM/NoPadding (256-bit) with random 12-byte IV via AndroidKeyStore and default SecureRandom().",
                verify = "Inspect Cipher.getInstance() and MessageDigest.getInstance() call sites in jadx.",
                fpCaveat = "Legacy checksums or non-security IDs may reference MD5/SHA1."
            ),
            DangerousApiRule(
                ruleId = "DEX_TLS_BYPASS",
                title = "Custom TrustManager / HostnameVerifier Markers",
                category = DeepCategory.VULN,
                severity = DeepSeverity.HIGH,
                confidence = DeepConfidence.HEURISTIC_MEDIUM,
                matchTokens = listOf("X509TrustManager", "ALLOW_ALL_HOSTNAME_VERIFIER", "TrustAllX509TrustManager", "checkServerTrusted", "HostnameVerifier"),
                cwe = listOf("CWE-295", "CWE-297"),
                masvs = listOf("MASVS-NETWORK-1", "MSTG-NETWORK-3"),
                whyRisk = "Empty checkServerTrusted() or permissive HostnameVerifier disables TLS peer validation enabling full MitM interception.",
                preconditions = "Custom TrustManager wired to HttpsURLConnection / OkHttpClient.",
                remediation = "Remove custom trust-all managers; rely on platform CA store and optional OkHttp CertificatePinner.",
                verify = "Open every X509TrustManager and HostnameVerifier implementation in jadx to confirm real validation.",
                fpCaveat = "Certificate pinning SDKs and HTTP clients also reference X509TrustManager legitimately."
            ),
            DangerousApiRule(
                ruleId = "DEX_PENDING_INTENT_MUTABLE",
                title = "PendingIntent Mutability / Implicit Intent Signals",
                category = DeepCategory.VULN,
                severity = DeepSeverity.MEDIUM,
                confidence = DeepConfidence.HEURISTIC_LOW,
                matchTokens = listOf("FLAG_MUTABLE", "PendingIntent;->getBroadcast", "PendingIntent;->getActivity"),
                cwe = listOf("CWE-927"),
                masvs = listOf("MASVS-PLATFORM-1", "MSTG-PLATFORM-1"),
                whyRisk = "Mutable implicit PendingIntents can be hijacked by another app to redirect privileged intents or extras.",
                preconditions = "PendingIntent created without explicit ComponentName and with FLAG_MUTABLE on Android 12+.",
                remediation = "Use FLAG_IMMUTABLE by default; make intents explicit when mutability is strictly required.",
                verify = "Check flags passed to PendingIntent.getActivity/getBroadcast/getService.",
                fpCaveat = "Inline notification replies and bubbles legitimately require FLAG_MUTABLE."
            ),
            DangerousApiRule(
                ruleId = "DEX_SCREEN_CLIPBOARD",
                title = "MediaProjection / Clipboard Access APIs",
                category = DeepCategory.PRIVACY,
                severity = DeepSeverity.MEDIUM,
                confidence = DeepConfidence.HEURISTIC_LOW,
                matchTokens = listOf("MediaProjection", "ClipboardManager", "getPrimaryClip", "createVirtualDisplay"),
                cwe = listOf("CWE-200"),
                masvs = listOf("MASVS-PRIVACY-1"),
                whyRisk = "Clipboard may expose OTPs, passwords, or crypto seed phrases; MediaProjection captures live screen contents.",
                preconditions = "Foreground access (Android 10+) for clipboard or user consent dialog for MediaProjection.",
                remediation = "Avoid polling clipboard automatically; mark sensitive copied clips with EXTRA_IS_SENSITIVE.",
                verify = "Inspect addPrimaryClipChangedListener / MediaProjectionManager call sites.",
                fpCaveat = "Password managers, screen recorders, and support tools legitimately use these APIs."
            ),
            DangerousApiRule(
                ruleId = "DEX_ANTI_ANALYSIS",
                title = "Anti-Debug / Anti-Frida / Anti-Emulator Indicators",
                category = DeepCategory.BACKDOOR,
                severity = DeepSeverity.MEDIUM,
                confidence = DeepConfidence.HEURISTIC_MEDIUM,
                matchTokens = listOf("isDebuggerConnected", "frida-server", "libfrida", "xposed", "Substrate", "ro.kernel.qemu", "goldfish", "TracerPid"),
                cwe = listOf("CWE-656"),
                masvs = listOf("MASVS-RESILIENCE-2"),
                whyRisk = "Indicates active environment fingerprinting to evade dynamic analysis, sandboxes, or reverse engineering.",
                preconditions = "Checks executed at startup or prior to loading secondary payload.",
                remediation = "Document defensive RASP use; for malware triage inspect branching behavior when check triggers.",
                verify = "Cross-reference callers of Debug.isDebuggerConnected / /proc/self/maps readers.",
                fpCaveat = "Banking apps and commercial RASP SDKs commonly include anti-Frida/anti-debug checks."
            ),
            DangerousApiRule(
                ruleId = "DEX_CRYPTO_HARDCODED_SPEC",
                title = "Raw SecretKeySpec / IvParameterSpec Usage",
                category = DeepCategory.VULN,
                severity = DeepSeverity.MEDIUM,
                confidence = DeepConfidence.HEURISTIC_LOW,
                matchTokens = listOf("Ljavax/crypto/spec/SecretKeySpec;", "Ljavax/crypto/spec/IvParameterSpec;"),
                cwe = listOf("CWE-321", "CWE-329"),
                masvs = listOf("MASVS-CRYPTO-2"),
                whyRisk = "Manual construction of key/IV specs frequently indicates hardcoded keys or static IVs inside APK code.",
                preconditions = "Key/IV derived from string literal, BuildConfig constant, or zero-filled byte array.",
                remediation = "Store keys in AndroidKeyStore / StrongBox and generate unique CSPRNG IVs per encryption.",
                verify = "Trace byte[] constructor arguments passed to SecretKeySpec and IvParameterSpec.",
                fpCaveat = "Proper implementations also instantiate SecretKeySpec with runtime-derived session keys."
            ),
            DangerousApiRule(
                ruleId = "DEX_OVERLAY_INSTALL",
                title = "Overlay Window / Package Install APIs",
                category = DeepCategory.BACKDOOR,
                severity = DeepSeverity.HIGH,
                confidence = DeepConfidence.HEURISTIC_MEDIUM,
                matchTokens = listOf("TYPE_APPLICATION_OVERLAY", "REQUEST_INSTALL_PACKAGES", "PackageInstaller"),
                cwe = listOf("CWE-1021", "CWE-494"),
                masvs = listOf("MASVS-PLATFORM-1", "MASVS-CODE-4"),
                whyRisk = "Overlays enable tapjacking/phishing atop banking apps; PackageInstaller enables dropper self-updates outside stores.",
                preconditions = "SYSTEM_ALERT_WINDOW or REQUEST_INSTALL_PACKAGES special access granted.",
                remediation = "Apply filterTouchesWhenObscured on sensitive views; restrict APK installs to verified store channels.",
                verify = "Inspect WindowManager.LayoutParams flags and PackageInstaller.Session callers.",
                fpCaveat = "Chat heads, blue-light filters, and alt-stores legitimately use these APIs."
            ),
            DangerousApiRule(
                ruleId = "DEX_PREF_INJECTION",
                title = "PreferenceActivity Fragment Injection Surface",
                category = DeepCategory.VULN,
                severity = DeepSeverity.MEDIUM,
                confidence = DeepConfidence.HEURISTIC_LOW,
                matchTokens = listOf("PreferenceActivity", "isValidFragment"),
                cwe = listOf("CWE-470"),
                masvs = listOf("MASVS-PLATFORM-1"),
                whyRisk = "Exported PreferenceActivity subclasses with permissive isValidFragment() allow instantiating arbitrary Fragment classes.",
                preconditions = "Target exported PreferenceActivity via crafted EXTRA_SHOW_FRAGMENT intent.",
                remediation = "Migrate to PreferenceFragmentCompat / AndroidX or strictly allowlist class names in isValidFragment().",
                verify = "Inspect isValidFragment(String) return logic in all PreferenceActivity subclasses.",
                fpCaveat = "Non-exported or allowlisted PreferenceActivity subclasses are mitigated."
            )
        )

        val BASELINE_TRACKERS: List<TrackerRule> = listOf(
            TrackerRule("Google Firebase Analytics", "analytics", "com/google/firebase/analytics"),
            TrackerRule("Google Crashlytics", "crash-reporting", "com/google/firebase/crashlytics"),
            TrackerRule("Google AdMob / GMS Ads", "ads", "com/google/android/gms/ads"),
            TrackerRule("Meta / Facebook SDK", "ads/analytics", "com/facebook/appevents"),
            TrackerRule("AppsFlyer Attribution", "attribution", "com/appsflyer"),
            TrackerRule("Adjust SDK", "attribution", "com/adjust/sdk"),
            TrackerRule("AppMetrica (Yandex)", "analytics", "com/yandex/metrica"),
            TrackerRule("Sentry SDK", "crash-reporting", "io/sentry"),
            TrackerRule("Amplitude Analytics", "analytics", "com/amplitude/api"),
            TrackerRule("Mixpanel", "analytics", "com/mixpanel/android"),
            TrackerRule("Unity Ads", "ads", "com/unity3d/ads"),
            TrackerRule("OneSignal Push", "push/analytics", "com/onesignal"),
            TrackerRule("OkHttp (HTTP Client)", "network-lib", "okhttp3/OkHttpClient", listOf("Check version < 4.9.2 / 3.12.13 for CVE-2021-0341 / TLS hostname edge cases (heuristic — verify exact version)")),
            TrackerRule("Apache HttpClient (Legacy)", "network-lib", "org/apache/http/client", listOf("Deprecated TLS stack; verify CVE exposure and TLS 1.2/1.3 defaults")),
            TrackerRule("FastJSON", "serialization", "com/alibaba/fastjson", listOf("Historical RCE family (autoType) — verify exact library version >= 1.2.83 / 2.x"))
        )

        val BASELINE_SIGNATURES: List<DeepSignatureRule> = listOf(
            DeepSignatureRule(
                id = "SIG_KNOWN_DEBUG_SUBJECT",
                title = "Android Debug Certificate Detected",
                severity = DeepSeverity.HIGH,
                category = DeepCategory.INTEGRITY,
                matchType = "string",
                patterns = listOf("CN=Android Debug"),
                cwe = listOf("CWE-295", "CWE-489"),
                masvs = listOf("MASVS-CODE-1"),
                description = "Package appears signed with a standard debug keystore instead of a production release key."
            ),
            DeepSignatureRule(
                id = "SIG_CLEARTEXT_HTTP_SUSP",
                title = "Raw IP HTTP Endpoint Pattern",
                severity = DeepSeverity.MEDIUM,
                category = DeepCategory.MISCONFIG,
                matchType = "string",
                patterns = listOf("http://0.0.0.0", "http://127.0.0.1:27042", "ws://"),
                cwe = listOf("CWE-319"),
                masvs = listOf("MASVS-NETWORK-1"),
                description = "Plaintext HTTP/WS or Frida instrumentation endpoint literal detected in strings."
            ),
            DeepSignatureRule(
                id = "SIG_YARA_DROPPER_COMBO",
                title = "Declarative YARA-Subset: Dropper Pattern (DEX + Exec + Shell)",
                severity = DeepSeverity.HIGH,
                category = DeepCategory.BACKDOOR,
                matchType = "yara_all_of",
                patterns = listOf("DexClassLoader", "Runtime;->exec", "chmod"),
                cwe = listOf("CWE-470", "CWE-78"),
                masvs = listOf("MASVS-CODE-4"),
                description = "Co-occurrence of dynamic DEX loading, subprocess execution, and chmod marker."
            )
        )

        fun default(): DeepRuleset = DeepRuleset(
            version = DEFAULT_RULESET_VERSION,
            provenance = "Ti Guard built-in offline baseline (curated static rules)",
            updatedDate = "2026-12-25",
            signatures = BASELINE_SIGNATURES,
            trackers = BASELINE_TRACKERS,
            badDomains = setOf(
                "evil.invalid",
                "c2-test.invalid"
            )
        )

        /**
         * Safely parses user-imported declarative JSON rules (no code execution, size-capped).
         */
        fun parseCustomRulesetJson(rawJson: String): Result<DeepRuleset> = runCatching {
            require(rawJson.toByteArray(Charsets.UTF_8).size <= MAX_IMPORT_BYTES) {
                "Ruleset exceeds 2 MB limit"
            }
            val root = JSONObject(rawJson)
            val version = root.optString("version", "custom-local").take(64)
            val provenance = root.optString("provenance", "user-imported JSON").take(128)
            val updatedDate = root.optString("updatedDate", "unknown").take(32)

            val parsedSigs = mutableListOf<DeepSignatureRule>()
            val sigArr: JSONArray? = root.optJSONArray("signatures")
            if (sigArr != null) {
                for (i in 0 until minOf(sigArr.length(), 200)) {
                    val o = sigArr.optJSONObject(i) ?: continue
                    val id = o.optString("id").trim().take(64)
                    val matchType = o.optString("matchType", "string").trim()
                    if (id.isEmpty() || matchType !in setOf("package", "cert_sha256", "apk_sha256", "string", "domain", "yara_all_of")) continue
                    val patternsArr = o.optJSONArray("patterns") ?: continue
                    val patterns = buildList {
                        for (j in 0 until minOf(patternsArr.length(), 30)) {
                            val p = patternsArr.optString(j).trim().take(200)
                            if (p.isNotEmpty()) add(p)
                        }
                    }
                    if (patterns.isEmpty()) continue
                    val sev = runCatching { DeepSeverity.valueOf(o.optString("severity", "MEDIUM").uppercase()) }
                        .getOrDefault(DeepSeverity.MEDIUM)
                    val cat = runCatching { DeepCategory.valueOf(o.optString("category", "BACKDOOR").uppercase()) }
                        .getOrDefault(DeepCategory.BACKDOOR)
                    parsedSigs.add(
                        DeepSignatureRule(
                            id = id,
                            title = o.optString("title", id).take(120),
                            severity = sev,
                            category = cat,
                            matchType = matchType,
                            patterns = patterns,
                            cwe = optStringList(o.optJSONArray("cwe")),
                            masvs = optStringList(o.optJSONArray("masvs")),
                            description = o.optString("description", "").take(400)
                        )
                    )
                }
            }

            val badDomains = mutableSetOf<String>()
            root.optJSONArray("badDomains")?.let { arr ->
                for (i in 0 until minOf(arr.length(), 500)) {
                    val d = arr.optString(i).trim().lowercase().take(120)
                    if (d.isNotEmpty()) badDomains.add(d)
                }
            }

            DeepRuleset(
                version = version,
                provenance = provenance,
                updatedDate = updatedDate,
                signatures = BASELINE_SIGNATURES + parsedSigs,
                trackers = BASELINE_TRACKERS,
                badDomains = default().badDomains + badDomains
            )
        }

        private fun optStringList(arr: JSONArray?): List<String> {
            if (arr == null) return emptyList()
            return buildList {
                for (i in 0 until minOf(arr.length(), 10)) {
                    val v = arr.optString(i).trim().take(32)
                    if (v.isNotEmpty()) add(v)
                }
            }
        }
    }
}
