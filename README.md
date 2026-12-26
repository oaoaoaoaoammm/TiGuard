---
title: Ti Guard
description: Local Android security scanner for security professionals
appId: com.aistudio.titaniumguard.kvrqxm
version: 5.0
---

# Ti Guard

[![minSdk](https://img.shields.io/badge/minSdk-24-blue)](app/build.gradle.kts)
[![targetSdk](https://img.shields.io/badge/targetSdk-37-blue)](app/build.gradle.kts)
[![Kotlin](https://img.shields.io/badge/Kotlin-2.4.21-7F52FF)](gradle/libs.versions.toml)
[![Compose](https://img.shields.io/badge/Jetpack_Compose-BOM_2026.06.01-4285F4)](gradle/libs.versions.toml)
[![Version](https://img.shields.io/badge/version-5.0_(5)-137333)](app/build.gradle.kts)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Ti Guard** is a local-only, evidence-first Android security scanner built exclusively for security professionals (pentesters, security researchers, blue team/SOC, forensic analysts, AppSec engineers, and reverse engineers). It is **not** a real-time antivirus, does **not** run background monitoring, and sends **zero** scan data, device identifiers, or telemetry off-device. The sole outbound network call is a manual, user-triggered HTTPS sync of the CISA KEV catalog from `cisa.gov` `[КОД]`.

> English is the primary specification. A Russian summary and quick reference is available in [README.ru.md](README.ru.md).

<p align="center">
  <img src="docs/icon_light_512.png" width="96" alt="Ti Guard light adaptive icon" />
  &nbsp;&nbsp;
  <img src="docs/icon_dark_512.png" width="96" alt="Ti Guard dark adaptive icon" />
</p>

## Table of Contents

- [0. Application Identification](#0-application-identification)
- [1. Architecture](#1-architecture)
- [2. Data Model & Persistence](#2-data-model--persistence)
- [3. Scoring System & App Classification](#3-scoring-system--app-classification)
- [4. Scanner Modules (Detailed)](#4-scanner-modules-detailed)
  - [4.1 Deep App Analysis & `BD=.../100*` Score](#41-deep-app-analysis--bd100-score)
- [5. UI/UX & Screens](#5-uiux--screens)
- [6. Theme, Adaptive Icon & Locale](#6-theme-adaptive-icon--locale)
- [7. Network & Locality](#7-network--locality)
- [8. Self-Security & Hardening](#8-self-security--hardening)
- [9. Performance & Resource Footprint](#9-performance--resource-footprint)
- [10. Limitations & Honest Blind Spots](#10-limitations--honest-blind-spots)
- [11. In-App FAQ & Methodology](#11-in-app-faq--methodology)
- [12. Self-Audit Notice & DEVICE-ONLY Matrix](#12-self-audit-notice--device-only-matrix)
- [Download / Install](#download--install)
- [Verify (SHA-256)](#verify-sha-256)
- [License](#license)
- [Disclaimer](#disclaimer)
- [Contributing & Security](#contributing--security)

---

## 0. Application Identification

| Parameter | Value | Source |
|---|---|---|
| Launcher Name | `Ti Guard` | `[КОД]` `app/src/main/res/values/strings.xml:2` |
| `applicationId` | `com.aistudio.titaniumguard.kvrqxm` | `[КОД]` `app/build.gradle.kts:16` |
| `namespace` | `com.example` | `[КОД]` `app/build.gradle.kts:12` |
| `versionName` / `versionCode` | `5.0` / `5` | `[КОД]` `app/build.gradle.kts:19-20` |
| `minSdk` / `targetSdk` / `compileSdk` | `24` / `37` / `37` | `[КОД]` `app/build.gradle.kts:13,17-18` |
| Kotlin / AGP / KSP | `2.4.21` / `9.1.1` / `2.3.14` | `[КОД]` `gradle/libs.versions.toml` |
| UI Stack | Jetpack Compose (`BOM 2026.06.01`), Material 3 | `[КОД]` `app/build.gradle.kts:87,97` |
| Local Persistence | Room `2.7.0`, DataStore Preferences `1.1.7`, SharedPreferences | `[КОД]` `gradle/libs.versions.toml`, `SecurityDatabase.kt`, `ThemePreferencesStore.kt`, `SecurityRepository.kt` |
| Release Shrinking | `isMinifyEnabled = true`, `isShrinkResources = true` (R8) | `[КОД]` `app/build.gradle.kts:46-47` |
| Outbound Network | **1** manual call (`CveSyncManager.syncFromCisaKev()`) | `[КОД]` `app/src/main/java/com/example/data/CveSyncManager.kt:41,87` |
| Target Audience | Security professionals only (no consumer simplification) | Fixed spec |
| Positioning | Local static/telemetry security scanner; NOT antivirus, NOT real-time EDR | `[КОД]` `AndroidManifest.xml` (no background services/receivers) |

---

## 1. Architecture

Ti Guard follows a strict unidirectional MVVM + modular scanner engine architecture with zero cloud SDKs, zero DI framework magic, and manual wiring inside `MainActivity.onCreate()` `[КОД]` `app/src/main/java/com/example/MainActivity.kt:40-100`.

### Dependency Diagram

```text
+-----------------------------------------------------------------------+
| Presentation (Jetpack Compose + Material 3)                           |
|  MainActivity -> TitaniumGuardApp -> ShieldScreen / NetworkScreen /   |
|  KnoxChecklistScreen / HistoryScreen / DeepAnalysisScreen             |
|  Sheets: FindingDetailSheet, DeepReportDetailSheet,                   |
|          ScoreExplainabilitySheet, CapabilitiesLimitsSheet,           |
|          ScannerToolsSheet, IconSwitchConfirmDialog                   |
+-----------------------------------+-----------------------------------+
                                    | StateFlow / SharedFlow
+-----------------------------------v-----------------------------------+
| ViewModel Layer                                                       |
|  SecurityViewModel (scans, Room LastScan, theme, icon, CVE, SAF APK)  |
|  DeepAnalysisViewModel (app catalog, batch static analysis, export)   |
+-----------------+---------------------------------+-------------------+
                  |                                 |
+-----------------v-----------------+ +-------------v-------------------+
| Engine & Domain (Pure Kotlin)     | | Deep Static Engine (Offline)    |
|  ScanEngine (budgets, isolation)  | |  DeepAppAnalysisEngine          |
|  RiskScoringEngine (weighted+CAP) | |  AxmlManifestParser (Long bnds) |
|  PermissionRiskAnalyzer (6-class) | |  DexStaticParser (Long bnds)    |
|  ApkStructureAnalyzer (ZIP/magic) | |  ElfStaticParser (header/syms)  |
+-----------------+-----------------+ |  DeepRuleset / DeepReportExport |
                  |                   +-------------+-------------------+
+-----------------v-----------------+               |
| Scanner Modules (9 ScanModules)   |               |
|  SystemAuditScanner               |               |
|  AppPermissionScanner             |               |
|  AccessibilityAuditScanner        |               |
|  BankingAuditModule               |               |
|  NetworkAuditScanner + Deep       |               |
|  CryptoAuditModule                |               |
|  KnoxAuditModule                  |               |
|  ApkSelfIntegrityModule           |               |
|  CveCorrelationModule             |               |
+-----------------+-----------------+               |
                  |                                 |
+-----------------v---------------------------------v-------------------+
| Data & Util Layer                                                     |
|  SecurityRepository -> Room (SecurityDatabase v3, SecurityDao)        |
|  ThemePreferencesStore -> DataStore (ReplaceFileCorruptionHandler)    |
|  CveSyncManager -> HttpsURLConnection (manual cisa.gov allowlist)     |
|  LauncherIconManager (activity-alias) / SettingsNavigator             |
+-----------------------------------------------------------------------+
```

### Module Matrix

| Module / Path | Role | Inputs | Outputs | Reads / Writes |
|---|---|---|---|---|
| `engine/ScanEngine.kt` | Orchestrates 9 `ScanModule`s with timeouts & failure isolation | `ScanMode`, `enabledIds` | `Flow<ScanEngineUpdate>` | CPU/IO Dispatchers `[КОД]` |
| `domain/RiskScoringEngine.kt` | Weighted pillar scoring + CAP 59/45 + Point Ledger | `List<AuditCheckItem>`, `checkedKnoxKeys` | `ScoreBreakdown` | Pure Kotlin, stateless `[КОД]` |
| `domain/PermissionRiskAnalyzer.kt` | 6-class app provenance & accessibility trust classifier | `AppSnapshot`, installer cert/path | `AppClassification`, `AccessibilityTrust` | Pure Kotlin, stateless `[КОД]` |
| `domain/ApkStructureAnalyzer.kt` | Streaming ZIP integrity, zip-bomb, traversal, entropy | `InputStream` | `ApkInspectionReport` | Read-only stream `[КОД]` |
| `data/SecurityRepository.kt` | Single source of truth facade over Room + SharedPrefs | `AuditCheckItem`, prefs | `Flow<List<ScanReportEntity>>`, `SavedReportDetail` | Room + `titanium_guard_prefs` `[КОД]` |
| `data/ThemePreferencesStore.kt` | Crash-safe DataStore for `ThemeMode` & `IconSyncPolicy` | `ThemeMode`, `IconSyncPolicy` | `Flow<ThemeMode>`, `StoredThemeSettings` | `ti_guard_settings.preferences_pb` `[КОД]` |
| `data/CveSyncManager.kt` | Manual CISA KEV HTTPS sync + local JSON import | URL or `InputStream` | `Result<SyncResult>` | `cisa.gov` (manual) + Room `cve_advisories` `[КОД]` |
| `deep/DeepAppAnalysisEngine.kt` | 10-module static APK/DEX/ELF/AXML/NSC analyzer | `DeepAppCandidate` or SAF `Uri` | `DeepAppReport` | Read-only APK stream `[КОД]` |
| `util/LauncherIconManager.kt` | Idempotent `activity-alias` switcher with self-repair | `useDarkIcon: Boolean` | `IconSwitchResult` | `PackageManager.setComponentEnabledSetting` `[КОД]` |

---

## 2. Data Model & Persistence

### Core Models (`app/src/main/java/com/example/model/SecurityModels.kt`) `[КОД]`

| Model | Key Fields / Values | Source |
|---|---|---|
| `AppLanguage` | `AUTO`, `RU`, `EN` | `SecurityModels.kt:3` |
| `ThemeMode` | `LIGHT` (default), `DARK`, `AUTO` | `SecurityModels.kt:26` |
| `IconSyncPolicy` | `ASK_CONFIRM` (default), `ALWAYS_SWITCH`, `KEEP_CURRENT` | `SecurityModels.kt:43` |
| `LastScanState` | Sealed: `Loading`, `None`, `Available(reportId, timestamp, totalScore, passedCount, warningCount, criticalCount, scanMode, durationMs, deviceLabel)`, `Unavailable(reason)` | `SecurityModels.kt:50-69` |
| `ScanMode` | `EMERGENCY`, `STANDARD`, `DEEP` | `SecurityModels.kt:79` |
| `CheckCategory` | `SYSTEM`, `ENCRYPTION`, `BIOMETRICS`, `DEVELOPER`, `ARCHIVE`, `CVE`, `KNOX`, `APPS`, `ACCESSIBILITY`, `NETWORK`, `CRYPTO`, `BANKING` | `SecurityModels.kt:93` |
| `CheckStatus` | `PASS`, `INFO`, `UNREADABLE`, `WARNING`, `CRITICAL` | `SecurityModels.kt:108` |
| `EvidenceConfidence` | `CONFIRMED`, `HEURISTIC`, `UNAVAILABLE` | `SecurityModels.kt:116` |
| `AffectedAppEvidence` | Package name, label, installer, classification, UID, sourceDir, flags, permissions | `SecurityModels.kt:158` |
| `FindingEvidence` | `moduleClass`, `apiSource`, `rawKeyValue`, `readMethod`, `affectedApps`, `riskReasonRu/En`, `remediationStepsRu/En`, `intentAction`, `expectedSettingKey`, `adbCommand`, `limitationsRu/En`, `proofTag` | `SecurityModels.kt:176` |
| `PointLedgerEntry` | `ruleId`, `itemKey`, `moduleId`, `points`, `maxWeight`, `formula`, `severity`, `status`, `confidence`, `sourceApi`, `rawValue`, `affectedApps`, `limitations*` | `SecurityModels.kt:197` |
| `AppClassification` | `SYSTEM_TRUSTED`, `OEM_PREINSTALLED`, `OEM_MIGRATION`, `STORE_APP`, `USER_SIDELOADED`, `MASQUERADE_SUSPECT` | `PermissionRiskAnalyzer.kt:191` |

### Room Database (`titanium_guard.db`, v3) `[КОД]`

- **Path:** `app/src/main/java/com/example/data/local/SecurityDatabase.kt` (`version = 3`, `exportSchema = false`).
- **Migrations:** `MIGRATION_1_2` (adds `scanMode`, `durationMs` to `scan_reports`, creates `cve_advisories`), `MIGRATION_2_3` (creates `index_scan_reports_timestamp`). Downgrade uses `fallbackToDestructiveMigrationOnDowngrade(dropAllTables = true)`.
- **Entities & Indices (`SecurityEntities.kt`):**
  - `scan_reports`: PK `id`, `Index(value = ["timestamp"])`, stores `totalScore`, `systemScore`, `networkScore`, `knoxScore`, counts, `deviceLabel`, `patchLevel`, `scanMode`, `durationMs`.
  - `scan_check_items`: PK `id`, FK `reportId -> scan_reports.id ON DELETE CASCADE`, `Index(value = ["reportId"])`, stores `checkKey`, `category`, `status`, `weight`, `rawValue`, `extraDetail`, `settingsTarget`.
    - *Honest limitation:* full `FindingEvidence` JSON is **not** persisted in `scan_check_items`, so after cold start restored items show `forensicNoEvidence` until a fresh scan runs `[КОД]` `SecurityRepository.kt:199-213`.
  - `checklist_progress`: PK `itemKey`, `isChecked`, `updatedAt`.
  - `cve_advisories`: PK `cveId`, `title`, `affectedMinSdk`, `affectedMaxSdk`, `fixedPatchDate`, `severity`, `isKev`, `source`, `component`.
- **Retention & Transactions (`SecurityDao.kt:30-45`):** `@Transaction insertReportWithItems(...)` inserts report + items and automatically executes `pruneOldReports(MAX_SAVED_REPORTS = 100)`.

### DataStore & SharedPreferences `[КОД]`

- **DataStore (`ThemePreferencesStore.kt`):** file `ti_guard_settings`, keyed by canonical path in `ConcurrentHashMap`, protected by `ReplaceFileCorruptionHandler { emptyPreferences() }`. Keys: `theme_mode` (default `LIGHT`), `icon_sync_policy` (default `ASK_CONFIRM`).
- **SharedPreferences (`SecurityRepository.kt:261-272`):** file `titanium_guard_prefs` (`MODE_PRIVATE`). Keys: `app_language` (`AUTO`), `flag_secure_opt_in` (`false`), `scan_mode` (`STANDARD`), `enabled_modules` (all 9), `cve_sync_at` (`0L`), `cve_sync_source` (`"BUNDLED"`), `dark_theme_pref`, `theme_mode` (`LIGHT`), `icon_sync_policy` (`ASK_CONFIRM`), `use_dynamic_color` (`false`), `reduce_transparency` (`false`).

### Deep Report Export Schema (`DeepReportExporter.kt`) `[КОД]`

Both `toJson(report, includeRawSecrets = false)` and `toHtml(report, includeRawSecrets = false)` redact `SECRET_*` findings (`[REDACTED_META]` / `[REDACTED_SECRET]`) and `apkPath` (`[REDACTED_PATH]`) by default, matching `previewRedacted` in the `secrets` array `[ТЕСТ]` `DeepAnalysisUnitTest`.

```json
{
  "schemaVersion": "1.0",
  "redactedSecrets": true,
  "header": {
    "packageName": "com.example.target",
    "apkPath": "[REDACTED_PATH]",
    "apkSha256": "<hex>",
    "certSha256": "<hex>",
    "scannerVersion": "2.1.0-deep",
    "rulesetVersion": "<version>",
    "privilegesUsed": "NONE"
  },
  "backdoorSuspicionScore": 0,
  "coverage": [{ "moduleId": "archive_unpack", "status": "DONE", "durationMs": 42 }],
  "findings": [
    {
      "ruleId": "SECRET_AWS_KEY",
      "severity": "HIGH",
      "confidence": "HEURISTIC",
      "cwe": ["CWE-798"],
      "masvs": ["MASVS-STORAGE-1"],
      "evidence": { "rawValue": "[REDACTED_META]", "snippet": "[REDACTED_SECRET]" }
    }
  ],
  "cache": { "accessState": "UNAVAILABLE_NO_ROOT", "filesScanned": 0 },
  "secrets": [{ "kind": "AWS Access Key", "value": "AKIA***4567", "entropyBits": "3.85" }],
  "limitations": ["..."]
}
```

---

## 3. Scoring System & App Classification

### Scoring Formula (`RiskScoringEngine.kt:36-289`) `[КОД]`

- **Credit Factors (`creditFactor()`):** `PASS = 1.0f`, `UNREADABLE = 0.90f` (excluded from weighted denominator in `scoreItems()`), `INFO = 0.85f`, `WARNING = 0.45f`, `CRITICAL = 0.0f`.
- **Pillar Weights (raw sum `1.20 = 120%` when all pillars are readable; normalized by dividing by `activeWeight`):**
  - `Knox Checklist`: `0.25f` (always active)
  - `System` (`SYSTEM`, `ENCRYPTION`, `BIOMETRICS`, `DEVELOPER`, `ARCHIVE`, `CVE`, `KNOX`): `0.35f`
  - `Apps` (`APPS`, `ACCESSIBILITY`): `0.20f`
  - `Network`: `0.20f`
  - `Crypto`: `0.10f`
  - `Banking`: `0.10f`
- **Formula:** `rawTotalScore = round((weightedSum / activeWeight) * 100f / 100f).coerceIn(0, 100)` (where each pillar score is already `0..100`).
- **Hard Critical Caps (`RiskScoringEngine.kt:132-143,288-289`):**
  - `criticalCount == 1` → `CAP 59` (`CRITICAL_SINGLE_SCORE_CAP = 59`)
  - `criticalCount >= 2` → `CAP 45` (`CRITICAL_MULTI_SCORE_CAP = 45`)
- **Why 45 vs 96 happens:** A device with otherwise strong pillar scores (`rawTotalScore = 96`) drops to `45` if `>= 2` `CRITICAL` findings fire (e.g., ADB active or permissive SELinux). The Point Ledger displays per-item deductions via `round((lost / totalWeightedMax) * 75f)` (`>= 2` for CRITICAL, `>= 1` for WARNING), so ledger lines are an approximate breakdown and intentionally differ from `100 - totalScore` when a CAP triggers `[КОД]` `RiskScoringEngine.kt:209-210`.
- **Bands (aligned between FAQ and `TitaniumComponents.scoreAccentColor`):** `90–100`, `70–89`, `50–69`, `0–49`.

### App Provenance Classification (`PermissionRiskAnalyzer.kt:177-267`) `[КОД]`

- **`TRUSTED_SYSTEM_PATHS` (all 8):** `/system/`, `/system_ext/`, `/product/`, `/vendor/`, `/odm/`, `/apex/`, `/prism/`, `/opt/` `[ТЕСТ]` `AuditStressAndIconTest.trustedSystemPaths_allEightPresent`.
- **Classes:**
  - `SYSTEM_TRUSTED` (`INFO / 0 pts`) — core OS / Google / Microsoft / platform-signed system component.
  - `OEM_PREINSTALLED` (`INFO / 0 pts`) — OEM/vendor preinstalled component.
  - `OEM_MIGRATION` (`INFO / 0 pts`) — user app transferred via verified OEM migration installer (`isVerifiedMigrationInstallerPackage`).
  - `STORE_APP` — installed via `TRUSTED_INSTALLERS` / `KNOWN_ALT_STORES`.
  - `USER_SIDELOADED` — outside trusted stores or unverified installer.
  - `MASQUERADE_SUSPECT` — claims `FLAG_SYSTEM` or system `sharedUserId` without trusted origin/path/signature.
- **Fail-closed OEM migration rule (`PermissionRiskAnalyzer.kt:264-266`):**
  ```kotlin
  platformSigned ||
      (installerIsSystem && systemPath && (installerOfInstaller.isEmpty() || fromTrustedStore)) ||
      fromTrustedStore
  ```
  Verified negative test: `installerIsSystem = true`, `systemPath = false` (`/data/app/...`), `installerInstallerPkg = ""` or `null` → `false` `[ТЕСТ]` `SecurityEngineUnitTest`, `AuditStressAndIconTest`.
- **OEM firmware signature, reserved UID & self-update rules (`PermissionRiskAnalyzer.kt`, `AppPermissionScanner.kt`, `BankingAuditModule.kt`):**
  - `isOemReservedSystemUid(uid)` recognizes AOSP `AID_OEM_RESERVED` (`2900..2999`) and `AID_OEM_RESERVED_2` (`5000..5999`, e.g., `com.samsung.android.spayfw`, `UID=5279`). Regular apps start at `10000` and cannot claim these UIDs.
  - `collectOemFirmwareCertDigests()` collects SHA-256 signing certificates exclusively from non-debuggable `FLAG_SYSTEM` packages physically residing on `TRUSTED_SYSTEM_PATHS` with core/OEM prefixes (`isOemFirmwareSigned`). Bare package-name prefixes are **never** trusted without firmware signature, `FLAG_SYSTEM`, or reserved system UID.
  - Self-updates (`installer == packageName`) on `FLAG_SYSTEM` or `isOemFirmwareSigned` core/OEM packages are recognized as verified updates (Android enforces matching certs on self-update), fixing false `MASQUERADE_SUSPECT` alerts on apps like `com.samsung.android.themestore`.
- **Specific Package Handling (verified on disk):**

| Package | Classification / Bucket | Evidence Location |
|---|---|---|
| `com.samsung.android.spay` / `spayfw` | `SYSTEM_WALLET_INFO` (`INFO/0 pts`) when preinstalled/OEM-signed/store-installed and **not** `DEBUGGABLE` (raw `USES_CLEARTEXT` flag stays visible in `bank_inventory` & `systemWalletsInfoWithFlags`); fake/sideloaded or `DEBUGGABLE` escalates to `THIRD_PARTY_BANK` | `[КОД]` `BankingAuditModule.kt:418-425,538-555` |
| `com.google.android.apps.walletnfcrel` | `SYSTEM_WALLET_INFO` (`INFO/0 pts` if trusted & not `DEBUGGABLE`) | `[КОД]` `BankingAuditModule.kt:419,538-555` |
| `com.passeswallet.app` | `VERIFIED_NON_BANK_UTILITY` **only** if store/preinstalled AND no `DEBUGGABLE`/`USES_CLEARTEXT` AND no bank tokens in label; else escalates to `THIRD_PARTY_BANK` (`NON_BANK_UTILITY_ESCALATED`) | `[КОД]` `BankingAuditModule.kt:429,497-535` |
| `com.sec.android.easyMover` | Verified via `<queries>` + `isVerifiedMigrationInstallerPackage()`; spoofed → `USER_SIDELOADED` | `[КОД]` `AndroidManifest.xml`, `PermissionRiskAnalyzer.kt:250` |
| `com.google.ambient.streaming`, `com.microsoft.appmanager` | Handled via `CORE_SYSTEM_PREFIXES` / `OEM_VENDOR_PREFIXES` + `sourceDir` + `isPlatformSigned` / `isOemFirmwareSigned` | `[КОД]` `PermissionRiskAnalyzer.kt` |

---

## 4. Scanner Modules (Detailed)

All 9 `ScanModule`s run via `ScanEngine` on `Dispatchers.IO`/`Default` with `withTimeoutOrNull(estimatedBudgetMs)` and exception isolation `[КОД]` `ScanEngine.kt:101-144`.

| Module / Path | Modes | Key Checks / Rule IDs | Primary APIs & Raw Data | Permissions / Limits |
|---|---|---|---|---|
| `SystemAuditScanner` (`scanner/SystemAuditScanner.kt`) | E/S/D | `checkOsVersion`, `checkSecurityPatch`, `checkScreenLock`, `checkBiometrics`, `checkHardwareKeystore`, `checkStrongBox`, `checkVerifiedBoot`, `checkRootIndicators`, `checkSelinuxStatus` (bounded 16-char read), `checkStorageEncryption`, `checkFridaIndicators`, `checkDeveloperOptions`, `checkUsbDebugging`, `checkWifiDebugging`, `checkPackageVerifier`, `checkStayAwake` | `Build.*`, `KeyguardManager`, `BiometricManager`, `AndroidKeyStore`, `Settings.Global.*`, `ro.boot.*`, `/sys/fs/selinux/enforce`, loopback `127.0.0.1:5555` | No root; SELinux/HSM props often hidden → `UNAVAILABLE`; Frida/root path checks are heuristic |
| `AppPermissionScanner` (`scanner/AppPermissionScanner.kt`) | S/D | `app_visibility_limit`, `apps_risky_combos`, `apps_sideloaded`, `apps_device_admin`, `apps_remote_access`, `apps_hidden_launcher`, `apps_system_spoof`, `apps_system_services`, `apps_migration_info` | `PackageManager`, `PermissionInfo.protectionLevel`, `InstallSourceInfo`, `ConcurrentHashMap` caches | No `QUERY_ALL_PACKAGES` → partial app visibility declared honestly |
| `PermissionRiskAnalyzer` (`domain/PermissionRiskAnalyzer.kt`) | Pure | 6-class provenance, `AccessibilityTrust`, `isVerifiedMigrationInstallerPackage` | `AppSnapshot`, `TRUSTED_SYSTEM_PATHS` (8) | Pure Kotlin; zero I/O |
| `AccessibilityAuditScanner` (`scanner/AccessibilityAuditScanner.kt`) | S/D | `a11y_abuse`, `a11y_trusted_review` | `AccessibilityManager`, `Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES`, `ConcurrentHashMap` trust cache | Heuristic abuse scoring; assistive tools flagged for review, never silently ignored |
| `BankingAuditModule` (`scanner/BankingAuditModule.kt`) | S/D | `bank_inventory`, `bank_apk_integrity`, `bank_root_tamper_env`, `bank_overlay_a11y`, `bank_hardening_flags` | `ApplicationInfo.flags` (`FLAG_DEBUGGABLE`, `FLAG_USES_CLEARTEXT_TRAFFIC`, `FLAG_ALLOW_BACKUP`), installer, cert SHA-256 | Cannot inspect third-party app internals (`FLAG_SECURE`, server pinning, Play Integrity) → documented as `limitations` |
| `NetworkAuditScanner` (`scanner/NetworkAuditScanner.kt`) | E/S/D | `net_connection`, `net_wifi_security`, `net_private_dns`, `net_vpn`, `net_proxy`, `net_local_ports` | `ConnectivityManager`, `NetworkCapabilities`, `LinkProperties`, `WifiManager`, `Socket.connect(127.0.0.1:port, 55ms)` on `[5555, 27042, 27043, 8080, 8888, 9090, 22, 23]` | Strictly loopback-only (`127.0.0.1`); no LAN/external scanning; SSID/BSSID unavailable without location |
| `NetworkDeepScanners` (`scanner/NetworkDeepScanners.kt`) | Helper | `frequencyToWifiChannel`, `readGlobalSetting`, `readSystemProp`, `readCellGenerationSafely`, `enrichSnapshot`, `buildSupplementalChecks`, `formatNetworkReportForClipboard` | `Settings.Global`, `SystemProperties`, `TelephonyManager` (best-effort) | Masks sensitive fields (`[REDACTED]`) by default on clipboard copy; cell gen unavailable without `READ_PHONE_STATE` |
| `CryptoAuditModule` (`scanner/CryptoAuditModule.kt`) | S/D | `crypto_keystore_level`, `crypto_rng_provider`, `crypto_tls_defaults`, `crypto_self_hardening`, `crypto_static_dex_markers` | `AndroidKeyStore`, `KeyGenParameterSpec`, `KeyInfo.securityLevel` (null-safe `as?`), StrongBox fallback, `SecureRandom`, `SSLContext` | Cannot audit remote server cipher negotiation of banking apps |
| `KnoxAuditModule` (`scanner/KnoxAuditModule.kt`) | S/D | `knox_warranty_bit`, `knox_bootloader_integrity`, `knox_mdm_profiles`, `knox_components_visibility` | `ro.boot.*`, `DevicePolicyManager`, targeted package lookup | No Knox SDK; hidden `ro.boot.*` reported as `UNAVAILABLE` |
| `CveCorrelationModule` (`scanner/CveCorrelationModule.kt`) | D | `cve_patch_correlation` | Local Room `SecurityDao.getAllAdvisories()` + `Build.VERSION.SECURITY_PATCH` | Empty DB reports `UNREADABLE` / `UNAVAILABLE` (never clean) |
| `ApkSelfIntegrityModule` (`scanner/ApkSelfIntegrityModule.kt`) | D | `apk_self_structure`, `app_self_hardening` | `ApplicationInfo.sourceDir` + `ApkStructureAnalyzer` + SAF `OpenDocument` | Structure/entropy only; does not replace server attestation |
| `DeepAppAnalysisEngine` (`deep/DeepAppAnalysisEngine.kt`) | On-demand | 10-stage static pipeline + `permissions_combos` (detailed below in [4.1](#41-deep-app-analysis--bd100-score)) | `AxmlManifestParser`, `DexStaticParser`, `ElfStaticParser`, `DeepRuleset` | Zero code execution; bounded ZIP caps; `/data/data` cache is `UNAVAILABLE_NO_ROOT` |

### 4.1 Deep App Analysis & `BD=.../100*` Score

**Deep App Analysis** (`app/src/main/java/com/example/deep/DeepAppAnalysisEngine.kt`) is an on-demand, **strictly static**, zero-execution APK analyzer for either installed apps (via readable `sourceDir`) or user-provided APKs/ZIPs (via Android SAF picker). It **never** calls `DexClassLoader`, `System.load`, or `dlopen` on target code, never sends APK bytes/hashes off-device, and explicitly reports sandboxed private storage (`/data/data/<pkg>`) as `UNAVAILABLE` without root `[КОД]`.

#### Execution Pipeline (`analyzeStream`)

1. **Pass 1 — Container Hash & Signature Block (`computeSha256AndSigBlock`):** streams the APK to compute its full `SHA-256` and searches for the `"APK Sig Block 42"` magic marker (v2/v3/v4 signing scheme indicator).
2. **Pass 2 — Bounded ZIP Walkthrough (`archive_unpack`):** iterates entries with `ZipInputStream`, enforces hard safety limits (`DeepAnalysisLimits`), and extracts bounded byte slices for parsers:
   - `MAX_ZIP_ENTRIES = 12,000`
   - `MAX_UNCOMPRESSED_BYTES = 192 MiB`
   - `MAX_XML_BYTES = 4 MiB` (`AndroidManifest.xml`), `512 KiB` (`network_security_config*.xml`, `assets/*`, `*.html`, `*.js`)
   - `MAX_DEX_BYTES_PER_FILE = 18 MiB` (up to `8` DEX files)
   - `MAX_SO_BYTES_PER_FILE = 16 MiB` (up to `24` native libraries)
   - `APP_TIMEOUT_MS = 45,000 ms` (`MODULE_TIMEOUT_MS = 12,000 ms`)
   - Entry-level anomalies checked immediately: `NULL_BYTE_PATH`, `PATH_TRAVERSAL` (`../` or leading `/`), `NESTED_NON_ROOT_DEX`, `EMBEDDED_CODE_ARTIFACT` (`.apk`/`.dex`/`.jar`/`.so` inside `assets/`), `HIGH_ENTROPY_BLOB` (`>= 4 KiB` and Shannon entropy `> 7.75/8.0`), `MAGIC_MISMATCH_ZIP_AS_IMAGE` (`PK` magic inside `.png`/`.jpg`), `OBFUSCATED_JS_EVAL` (`eval(` + `atob(`/`unescape(`). Exceeding caps triggers `ZIP_LIMIT_HIT` (`CWE-409`, `PARTIAL` coverage).
3. **4.1 Manifest & Attack Surface (`manifest_surface`):** pure-Kotlin `AxmlManifestParser` (64-bit `Long` bounds checks) parses binary `AndroidManifest.xml` for `android:debuggable`, `allowBackup`, `usesCleartextTraffic`, `testOnly`, `uses-permission`, and exported activities/services/receivers/providers (`CWE-926`/`CWE-927`/`MASVS-PLATFORM-1`).
4. **4.2 Certificate & Integrity (`cert_integrity`):** parses `META-INF/*.RSA|DSA|EC` X.509 certificates, flags `CERT_JANUS_V1_ONLY` (v1 JAR without APK Sig Block, CVE-2017-13156) and `CERT_DEBUG_KEY` (`CN=Android Debug`).
5. **4.3 DEX / Bytecode Static (`dex_bytecode`):** pure-Kotlin `DexStaticParser` (64-bit `Long` offset checks) validates `"dex\n0XX\0"` header, counts classes/methods, detects known packer markers (`libjiagu`, `SecShell`, `bangcle`, `tencent.StubShell`, `baidu.protect`, `DexGuard`, `ijiami`, etc.), measures obfuscation entropy (`avgEntropy > 4.6` → marks `PARTIAL` coverage & static blind spot), and scans string/descriptor tables against `DeepRuleset.DANGEROUS_API_RULES` (16 rules: `DEX_DCL_LOADER`, `DEX_NATIVE_LOAD`, `DEX_REFLECTION`, `DEX_OS_EXEC`, `DEX_SMS_TELEPHONY`, `DEX_A11Y_ABUSE`, `DEX_WEBVIEW_BRIDGE`, `DEX_WEBVIEW_SSL_PROCEED`, `DEX_CRYPTO_MISUSE`, `DEX_TLS_BYPASS`, `DEX_PENDING_INTENT_MUTABLE`, `DEX_SCREEN_CLIPBOARD`, `DEX_ANTI_ANALYSIS`, `DEX_CRYPTO_HARDCODED_SPEC`, `DEX_OVERLAY_INSTALL`, `DEX_PREF_INJECTION`).
6. **4.4 Strings / Secrets / URLs (`strings_secrets`):** regex scan over DEX/JS/HTML/JSON strings (capped at `MAX_SECRETS = 80`, `MAX_URLS = 80`) for AWS keys, Google API keys, Firebase URLs, JWTs, PEM private key headers, Slack/GitHub tokens, and `Bearer` literals (redacted by default in UI/JSON/HTML exports), plus local threat-intel `badDomains` matches (`LOCAL_TI_DOMAIN`).
7. **4.5 Native ELF `.so` (`native_elf`):** pure-Kotlin `ElfStaticParser` inspects ELF header (32/64-bit, LE/BE, `.symtab` stripped check) and scans up to `2 MiB` ASCII bytes per library for dangerous imports (`system`, `execve`, `popen`, `ptrace`, `dlopen`, `dlsym`, `mprotect`, etc.) and suspicious strings (`frida-server`, `TracerPid`, `/proc/self/maps`, `/system/xbin/su`, `ro.kernel.qemu`, etc.).
8. **4.6 Resources & Assets (`resources_assets`):** emits findings for up to 15 archive/asset anomalies collected in Pass 2.
9. **4.7 Network Security Config (`network_sec_config`):** parses binary `network_security_config*.xml` via `AxmlManifestParser` and flags `NSC_TRUSTS_USER_CA` (`CWE-295`).
10. **4.8 Trackers & SDK Fingerprints (`trackers_sdk`):** matches DEX strings against 15 baseline SDK/library prefixes (`DeepRuleset.BASELINE_TRACKERS`, e.g., Firebase Analytics, Crashlytics, AdMob, Meta, AppsFlyer, Adjust, AppMetrica, Sentry, OkHttp, Apache HttpClient, FastJSON). Version detection is explicitly marked heuristic.
11. **4.9 Backdoor Heuristics & Local Signatures (`backdoor_heuristics`):** evaluates declarative `DeepRuleset.signatures` (`package`, `cert_sha256`, `apk_sha256`, `string`, `domain`, `yara_all_of`; custom JSON import capped at `2 MiB`, no dynamic regex/code execution) and computes the composite **`BD=.../100*`** score below.
12. **4.10 Permissions & Combos (`permissions_combos`):** cross-checks requested/granted permissions and special-access tags (`ACCESSIBILITY`, `OVERLAY`, `DEVICE_ADMIN`). System packages are tagged informational (`privileges != backdoor`).
13. **Section 5 — Cache / Private Data (`cache_private_data`):** always `UNAVAILABLE_NO_ROOT` (installed apps) or `UNAVAILABLE_SAF_ONLY` (SAF APK). No mock cache contents are ever generated.

#### How `BD=.../100*` (Backdoor Suspicion Score) Is Calculated

`BD` (`DeepAppReport.backdoorScore`, displayed in `DeepAnalysisScreen.kt:254` as `BD=<score>/100*` and exported as `"backdoorSuspicionScore"`) is a **heuristic composite indicator** (`0..100`), **not** a malware verdict or probability. The asterisk (`*`) explicitly reminds reviewers that the score is heuristic and must be triaged alongside `coverage`, `isPackedOrObfuscated`, and `fpCaveat` `[КОД]` `DeepAppAnalysisEngine.kt:615-626,891-939`.

- **System app rule:** if `candidate.isSystem == true`, `buildCompositeBackdoorIndicators()` returns an empty list (`BD=0/100*`) — privileged OS packages are never auto-flagged as backdoors.
- **Formula:** `backdoorScore = backdoorIndicators.sumOf { it.weight }.coerceIn(0, 100)`.
- **UI highlight threshold:** rendered in error color when `backdoorScore >= 40` (`DeepAnalysisScreen.kt:254`).
- **Indicator weights (9 rules, raw max sum `197`, clamped to `100`):**

| Rule ID | Condition | Weight | Confidence | Common FP Caveat |
|---|---|---:|---|---|
| `BD_HIDDEN_A11Y` | No launcher icon + `ACCESSIBILITY` | `+28` | `heuristic (high)` | Assistive plugins / corporate tools |
| `BD_EMBEDDED_DCL` | `EMBEDDED_CODE` or `NESTED_NON_ROOT_DEX` + `DexClassLoader` | `+26` | `heuristic (high)` | Legitimate plugin containers |
| `BD_DCL_REFLECT_EXEC` | `DexClassLoader` + Reflection + `Runtime.exec` | `+25` | `heuristic (high)` | Complex RASP / packer frameworks |
| `BD_ADMIN_SIDELOAD` | `DEVICE_ADMIN` + non-store/non-system installer | `+22` | `heuristic (high)` | Enterprise MDM installed outside stores |
| `BD_OVERLAY_A11Y` | `OVERLAY` + `ACCESSIBILITY` | `+22` | `heuristic (high)` | Automation / macro tools |
| `BD_A11Y_NET` | `ACCESSIBILITY` + `INTERNET` | `+20` | `heuristic (medium)` | Cloud-synced password managers |
| `BD_DROPPER_INSTALL` | `REQUEST_INSTALL_PACKAGES` + `INTERNET` + sideloaded | `+20` | `heuristic (medium)` | Alternative app stores |
| `BD_SMS_NET` | Any `SMS` permission + `INTERNET` | `+18` | `heuristic (medium)` | Messengers / banking OTP apps |
| `BD_EVASION_ENCRYPTED` | `DEX_ANTI_ANALYSIS` + `HIGH_ENTROPY_BLOB` | `+16` | `heuristic (medium)` | DRM / games / banking RASP SDKs |

- **Note on `sideloaded` inside `BD`:** `candidate.installerSource !in setOf("com.android.vending", "com.sec.android.app.samsungapps", "SYSTEM")`.
- **Note on independence from main score:** `BD=.../100*` is strictly per-APK inside Deep App Analysis and does **not** alter the main device scanner score (`RiskScoringEngine`, `0–100`, `CAP 59/45`). Individual `DeepFinding` entries (`MAN_*`, `CERT_*`, `SECRET_*`, `LOCAL_TI_DOMAIN`, `NATIVE_*`, `NSC_*`) are reported alongside `BD` and do **not** add directly to `BD` unless they trigger one of the 9 composite indicators above.

---

## 5. UI/UX & Screens

| Screen / Component | File | Key Elements & Security Controls |
|---|---|---|
| Navigation Shell | `ui/TitaniumGuardApp.kt` | Tab routing (`SHIELD`, `NETWORK`, `KNOX`, `HISTORY`, `DEEP`), event snackbars, `IconSwitchConfirmDialog` (`AlertDialog`) `[КОД]` |
| `ShieldScreen` | `ui/screens/ShieldScreen.kt` | Overall score from Room `LastScanState` (`None` / `Loading` / `Available` / `Unavailable`), pillar breakdown, scan mode selector, double-tap guarded run/cancel |
| `NetworkScreen` | `ui/screens/NetworkScreen.kt` | Live connection/DNS/VPN/proxy/loopback port telemetry; **`FLAG_SECURE` forced ON** (`MainActivity.kt:111-113`); redacted clipboard export |
| `KnoxChecklistScreen` | `ui/screens/KnoxChecklistScreen.kt` | Weighted Knox hardening checklist persisted in Room `checklist_progress` |
| `HistoryScreen` | `ui/screens/HistoryScreen.kt` | Persisted `scan_reports` (capped at 100), delete/clear, opens saved `SavedReportDetail` |
| `DeepAnalysisScreen` | `deep/DeepAnalysisScreen.kt` | Visible app catalog (filter/sort/multi-select), SAF APK picker, custom JSON ruleset importer (`2 MiB` cap), batch progress/cancel; **`FLAG_SECURE` forced ON** |
| `DeepReportDetailSheet` | `deep/DeepReportDetailSheet.kt` | Header hashes, per-module `ModuleCoverage`, `CWE`/`MASVS`, confidence, opt-in raw secret toggle with warning, JSON/HTML export (redacted by default) |
| `FindingDetailSheet` | `ui/components/FindingDetailSheet.kt` | Full evidence inspector: `moduleClass`, `apiSource`, `rawKeyValue`, `readMethod`, `affectedApps`, `adbCommand`, `limitations`, copy button |
| `ScoreExplainabilitySheet` / `CapabilitiesLimitsSheet` / `ScannerToolsSheet` | `ui/components/SecuritySheets.kt` | Point Ledger + unavailable ledger, FAQ/methodology, `FLAG_SECURE` opt-in toggle, theme/icon policy, module toggles, CISA KEV sync |

---

## 6. Theme, Adaptive Icon & Locale

### Theme & Launcher Icon State Flow

```text
User selects ThemeMode (LIGHT | DARK | AUTO)
          │
          ▼
LauncherIconManager.needsIconSwitch(appCtx, targetIsDark)
   ├─ false ──► Update ThemeMode immediately (DataStore + SharedPrefs)
   └─ true  ──► Check IconSyncPolicy:
                  ├─ ASK_CONFIRM   ──► Show IconSwitchConfirmDialog
                  │                     ├─ Confirm ──► pendingIconApplyDark = targetIsDark
                  │                     └─ Keep    ──► keep current alias (+ optional opt-out)
                  ├─ ALWAYS_SWITCH ──► pendingIconApplyDark = targetIsDark
                  └─ KEEP_CURRENT  ──► keep current alias
                                            │
                       MainActivity waits for !isScanning && Lifecycle.RESUMED
                                            │
                                            ▼
                       withContext(Dispatchers.IO) {
                           LauncherIconManager.applyIconForDarkTheme(appCtx, targetDark)
                       }
                       (enable target FIRST, disable other SECOND, DONT_KILL_APP)
```

- **Default Theme:** `LIGHT`. `AUTO` follows `isSystemInDarkTheme()` without process restart `[КОД]` `MainActivity.kt:122-127`.
- **Activity Aliases (`AndroidManifest.xml`, verified in APK via `aapt2 dump xmltree`):**
  - `com.example.DefaultLauncherLight` (`enabled=true`, `exported=true`, `targetActivity="com.example.MainActivity"`)
  - `com.example.DefaultLauncherDark` (`enabled=false`, `exported=true`, `targetActivity="com.example.MainActivity"`)
- **Minimalist Google Finance-Style Adaptive Icon (`108×108 dp`, 2 elements, symmetric around `x = 54.0`, max curve radius `30.56 dp` / control radius `32.65 dp <= 33.0 dp`):** `[ТЕСТ]` `AuditStressAndIconTest.adaptiveIconXmlAndPreviews_verifyEvenOddSafeZoneSymmetryContrastAndAssets`
  - `ic_launcher_background.xml` (`#131820`), `ic_launcher_light_background.xml` (`#F6F8FB`)
  - `ic_launcher_foreground.xml` (shield `#EDF2F7`, check `#137333`, `strokeWidth="6.0"`):
    ```xml
    M39,29 L69,29 Q75,29 75,35 L75,51 C75,64.8 66.2,73.8 54,79 C41.8,73.8 33,64.8 33,51 L33,35 Q33,29 39,29 Z
    M44.5,53.0 L51.0,59.5 L63.5,47.0
    ```
  - `ic_launcher_light_foreground.xml`: identical `<path>` geometry (`#1D2430` shield, `#46C978` check).
  - `ic_launcher_monochrome.xml` (`android:fillType="evenOdd"`, `#000000`):
    ```xml
    M39,29 L69,29 Q75,29 75,35 L75,51 C75,64.8 66.2,73.8 54,79 C41.8,73.8 33,64.8 33,51 L33,35 Q33,29 39,29 Z M48.879,61.621 L42.379,55.121 A3.0,3.0 0 0,1 46.621,50.879 L51.0,55.257 L61.379,44.879 A3.0,3.0 0 0,1 65.621,49.121 L53.121,61.621 A3.0,3.0 0 0,1 48.879,61.621 Z
    ```
  - Previews preserved in `docs/` and `audit_previews/` (512 px, 24 px, monochrome light/dark, 5-mask sheet):
    <p align="center"><img src="docs/icon_masks_sheet.png" width="420" alt="Adaptive icon mask sheet" /></p>
- **Locale:** `AppLanguage` (`AUTO` / `RU` / `EN`), stored in `SharedPreferences` (`app_language`), resolved via `AppStrings.kt` `[КОД]`.

---

## 7. Network & Locality

| Call | Trigger | URL | Payload Sent | Never Sent | Atomicity / Controls |
|---|---|---|---|---|---|
| `CveSyncManager.syncFromCisaKev()` (`CveSyncManager.kt:41,87`) | Manual button tap only | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | HTTP `GET` (`Accept: application/json`, `User-Agent: TiGuard-LocalScanner/2.1`) | Installed apps, SSID/BSSID, IP, paths, keys, scan results, telemetry | HTTPS-only, `ALLOWED_HOSTS = {"www.cisa.gov", "cisa.gov"}`, `instanceFollowRedirects = false`, `maxRedirects = 3`, `connectTimeout = 8s`, `readTimeout = 12s`, `MAX_BYTES = 12 MiB`, SHA-256 recorded, Room `@Insert` list transaction, cooperative `CancellationException` propagation `[КОД]` |
| Loopback Port Probe (`NetworkAuditScanner.kt:289`, `SystemAuditScanner.kt:761,942`) | Manual scan / refresh | `127.0.0.1` ports `[5555, 27042, 27043, 8080, 8888, 9090, 22, 23]` | TCP SYN only to localhost | Never scans LAN, gateway, or external IPs | `55ms`/`50ms` connect timeout; `ensureActive()` cancellation `[КОД]` |

Static grep across `app/src/main/java`: `OkHttp = 0`, `Retrofit = 0`, `WorkManager = 0`, `AlarmManager = 0`, `WakeLock = 0`, `GlobalScope = 0`, `runBlocking = 0`, `android.util.Log = 0`, `TODO/FIXME = 0` `[КОД]`.

---

## 8. Self-Security & Hardening

| Control | Where | Proof |
|---|---|---|
| Minimal Permissions | `AndroidManifest.xml` / `aapt2 dump badging` | Only 4: `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`, `USE_BIOMETRIC`, `INTERNET` (+ `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`). **No** `QUERY_ALL_PACKAGES`, **no** storage/location/camera/mic perms `[ЛОГ]` |
| Backup & Cleartext Blocked | `AndroidManifest.xml`, `res/xml/network_security_config.xml`, `backup_rules.xml`, `data_extraction_rules.xml` | `allowBackup="false"`, `usesCleartextTraffic="false"`, system CAs only, all domains excluded from cloud backup & device transfer `[КОД]` `[ЛОГ]` |
| Tapjacking Defense | `MainActivity.kt:45` | `window.decorView.filterTouchesWhenObscured = true` `[КОД]` |
| `FLAG_SECURE` | `MainActivity.kt:103-120` | Forced ON for `NETWORK` and `DEEP`; opt-in toggle for `SHIELD` `[КОД]` |
| Secret Redaction by Default | `DeepReportExporter.kt:90-95,184-203` | Both JSON & HTML redact `SECRET_*` (`[REDACTED_META]` / `[REDACTED_SECRET]`) and `apkPath` (`[REDACTED_PATH]`) `[ТЕСТ]` |
| Debuggable Check | `app-debug.apk` manifest | **`debuggable=true` in `TiGuard-5.0-debug.apk`** (explicitly labeled `-debug.apk`). Release build type uses R8 (`isMinifyEnabled = true`, `isShrinkResources = true`, `debuggable=false`) `[ЛОГ]` |
| No Dynamic Code Loading / No WebView / No Execution | `app/src/main/java` | Zero `DexClassLoader`, zero `System.load`, zero `WebView` instances, zero execution of target APK/DEX/SO `[КОД]` |
| R8 / ProGuard | `proguard-rules.pro` | `-keepattributes SourceFile,LineNumberTable`, `-renamesourcefileattribute SourceFile`, Room DB kept, `mapping.txt` generated `[ЗАМЕР]` |
| Fuzz-hardened Static Parsers | `AxmlManifestParser.kt`, `DexStaticParser.kt`, `DeepAnalysisViewModel.kt` | 64-bit `Long` bounds checks, zero `!!`, `2 MiB` ruleset import cap `[ТЕСТ]` |

---

## 9. Performance & Resource Footprint

| Metric | Value | Source |
|---|---|---|
| Debug APK (`release/TiGuard-5.0-debug.apk`) | `20,602,216 B` (`19.65 MiB`) | `[ЗАМЕР]` `ls -la` |
| Debug APK breakdown | `dex` raw `65,373,460 B` / comp `19,793,038 B`, `res` raw `203,130 B` / comp `123,661 B`, `resources.arsc` `478,312 B`, `native_lib` `60,292 B`, `manifest` raw `9,752 B` / comp `2,568 B`, `other` raw `117,469 B` / comp `35,243 B` | `[ЗАМЕР]` ZIP inspection |
| Release R8 `classes.dex` | `3,246,124 B` (`3.10 MiB` raw) / `1,634,389 B` (`1.56 MiB` zlib-9) | `[ЗАМЕР]` `minifyReleaseWithR8` |
| Release shrunk proto resources | `165,401 B` | `[ЗАМЕР]` `shrunk-resources-proto-format-release.ap_` |
| Release ART Baseline Profile | `7,548 B` | `[ЗАМЕР]` `baseline.prof` |
| R8 mapping / seeds / config | `43,400,441 B` / `91,106 B` / `48,406 B` | `[ЗАМЕР]` `app/build/outputs/mapping/release/` |
| Signed Release APK | `[ГИПОТЕЗА]` **`~2.0–2.3 MiB`** (universal APK) | `[UNAVAILABLE]` missing `my-upload-key.jks` |
| Unit / Robolectric suite | `65 tests, 0 failures, 0 errors, 0 skipped` | `[ТЕСТ]` JUnit XML |
| Kotlin compiler warnings (`src/main`) | `0` | `[ЛОГ]` Gradle |
| Android Lint debug | `0 Errors, 43 Warnings` (non-critical: AGP/dependency versions, 6 `QueryPermissionsNeeded`, 3 `PrivateApi`) | `[ЛОГ]` `lint-results-debug.xml` |
| Cold/warm/hot start, scan ms, Peak PSS, LeakCanary, Perfetto jank, wakeups | Not measurable in headless container without ADB/device | `[UNAVAILABLE]` |

---

## 10. Limitations & Honest Blind Spots

| Limitation | Cause | UI Status | Report Status |
|---|---|---|---|
| Private app storage (`/data/data/<pkg>`) | Android sandbox (`EACCES`) without root UID | `UNAVAILABLE_NO_ROOT` | Explicitly listed in `cacheReport.limitations` |
| Partial installed app list | Intentionally omits `QUERY_ALL_PACKAGES` | `app_visibility_limit` disclosure | Documented in coverage/limitations |
| Cell generation / SSID / BSSID | Requires `READ_PHONE_STATE` / location permission (not requested) | `UNAVAILABLE` | Never shown as `PASS` |
| Play Integrity / hardware attestation | Requires Play Services + server nonce | `UNAVAILABLE` | Documented honestly |
| Knox Vault / Warranty Bit / `ro.boot.*` | SELinux / lacks Samsung Knox SDK | `UNREADABLE` / `UNAVAILABLE` | Excluded from denominator |
| Shizuku / ADB / Root cache mode | Not configured / unprivileged device | Explicitly marked disabled | No simulated data |
| Persisted `FindingEvidence` after cold start | `scan_check_items` omits evidence JSON blob | `forensicNoEvidence` until rescan | Score remains accurate |
| Signed Release APK | `my-upload-key.jks` absent in build container | N/A | Only `-debug.apk` built & labeled |

---

## 11. In-App FAQ & Methodology

Available via **Capabilities & Limits / FAQ** (`SecuritySheets.kt:319`, localized RU/EN in `AppStrings.kt`) `[КОД]`. Covers: scoring formula and raw weight normalization (`120% / activeWeight`), CAP `59` / `45` (explaining `45` vs `96`), score bands (`90–100`, `70–89`, `50–69`, `0–49`), confidence levels (`confirmed`/`heuristic`/`unavailable`), coverage & limitations, `QUERY_ALL_PACKAGES` omission, single manual CISA KEV outbound request, and `FLAG_SECURE` behavior. Verified by `SecurityEngineUnitTest` `[ТЕСТ]`.

---

## 12. Self-Audit Notice & DEVICE-ONLY Matrix

> **Self-Audit Notice:** «Это self-audit, независимый ревьюер отсутствует; вердикты VERIFIED — самоаттестация агента».

**Verified in container (JDK 21):** Kotlin compilation (`0` warnings in `src/main`), `66/66` JUnit/Robolectric tests, `lintDebug` (`0` errors), `minifyReleaseWithR8`, `buildReleasePreBundle`, `lintVitalRelease` (`No issues found.`), `aapt2 dump badging`, `apksigner verify`, merged manifest attributes, icon geometry/contrast/previews, SHA-256 sums `[ТЕСТ]` `[ЛОГ]` `[ЗАМЕР]`. Note: running Robolectric `4.16.1` with API 36 requires **JDK 21** (configured in `.github/workflows/*.yml`).

**DEVICE-ONLY (`[UNAVAILABLE]` without physical device / ADB):**
- Real launcher behavior on Samsung One UI / Xiaomi MIUI/HyperOS / Pixel / Oppo / Vivo / OnePlus (Android 10–15) during `activity-alias` switch.
- Physical Samsung Knox / Warranty Bit / Secure Folder / work profile / dual apps behavior.
- Peak PSS, LeakCanary heap dumps, Perfetto traces, Battery Historian, cold/warm/hot start timings, `adb install`.
- Live HTTPS sync against `www.cisa.gov` under VPN / captive portal / corporate proxy.
- Final release APK signature using owner's upload keystore (`my-upload-key.jks`).

---

## Download / Install

> **Build Transparency:** No release upload keystore (`my-upload-key.jks`) is present in this environment. The packaged artifact below is a **debug build (`debuggable=true`) signed with the Android Debug key** and explicitly named `-debug.apk`. Do **not** treat it as a hardened production release.

- **Artifact:** `release/TiGuard-5.0-debug.apk`
- **Version:** `5.0` (`versionCode = 5`)
- **Size:** `20,602,216 bytes` (`19.65 MiB`)
- **Android Debug Signer Cert SHA-256:** `03231422fff5eb3082b5b995d0ee99de0a4fb185de6d0f6ab91579c684705738`
- **GitHub Release:** Automatically published by `.github/workflows/release.yml` on push to `main` or `v*` tag — see [CHANGELOG.md](CHANGELOG.md).

---

## Verify (SHA-256)

```bash
sha256sum -c SHA256SUMS.txt
```

Expected entry in `SHA256SUMS.txt`:

```text
57808be8349becf735d32f1e78518e80c58c51e722a34f835f796a1dd7825ade  release/TiGuard-5.0-debug.apk
```

Verify APK signature & metadata locally:

```bash
apksigner verify --verbose --print-certs release/TiGuard-5.0-debug.apk
aapt2 dump badging release/TiGuard-5.0-debug.apk
```

---

## License

Licensed under the [MIT License](LICENSE).

---

## Disclaimer

Ti Guard is a local static scanner. It is not a real-time antivirus. It does not send data off-device. It cannot read /data/data without root. It does not replace server-side protection of banks/exchanges. Findings are evidence-first with confidence confirmed/heuristic/unavailable.

---

## Contributing & Security

- Contributions should include unit/Robolectric tests, keep `src/main` Kotlin compiler warnings at `0`, never add `QUERY_ALL_PACKAGES` or background network calls, and never weaken detection heuristics without documented evidence.
- Security disclosure policy (no dedicated email contact configured): see [SECURITY.md](SECURITY.md).
