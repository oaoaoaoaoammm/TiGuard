# Changelog

## 5.0 (versionCode 5) — 2026-12-26

### Scoring & OEM System Service Fixes
- Added AOSP OEM-reserved UID ranges (`2900..2999`, `5000..5999`, e.g., `com.samsung.android.spayfw` `UID=5279`) to `PermissionRiskAnalyzer.isOemReservedSystemUid()`.
- Recognized verified self-updates (`installer == packageName`) on `FLAG_SYSTEM` or `isOemFirmwareSigned` core/OEM packages (fixes false `MASQUERADE_SUSPECT` on `com.samsung.android.themestore`).
- Added cryptographic `isOemFirmwareSigned` matching (`AppPermissionScanner.collectOemFirmwareCertDigests`) collecting SHA-256 certs exclusively from non-debuggable `FLAG_SYSTEM` packages on `TRUSTED_SYSTEM_PATHS` — never trusting bare package-name prefixes.
- Updated `BankingAuditModule` so verified non-debuggable `KNOWN_SYSTEM_WALLET_PACKAGES` stay in `SYSTEM_WALLET_INFO` (`0 pts`) while preserving raw `USES_CLEARTEXT` evidence; `DEBUGGABLE`, spoofs, and third-party `com.passeswallet.app` + `USES_CLEARTEXT` remain escalated.
- Added Samsung real-device regression test in `AuditStressAndIconTest` (`66/66` total unit/Robolectric tests passing).

### CI/CD, License & Docs
- Switched GitHub Actions (`android.yml`, `release.yml`) from JDK 17 to **JDK 21** (Temurin) to fix Robolectric `4.16.1` + API 36 `UnsupportedOperationException at DefaultSdkProvider.java:170`.
- Configured `release.yml` to automatically create/update GitHub Releases on pushes to `main` as well as `v*` tags (with ephemeral `debug.keystore` generation for CI signing checks).
- Added MIT `LICENSE` and `SECURITY.md` (no private contact email).
- Expanded `README.md` (§4.1) and `README.ru.md` with the full Deep App Analysis static pipeline and `BD=.../100*` composite scoring table.

### Known Build Notes
- No upload keystore (`my-upload-key.jks`) is bundled in this container; packaged debug artifact is `TiGuard-5.0-debug.apk` (`debuggable=true`, Android Debug V2 signature).

## 4.0 (versionCode 4) — 2026-12-26

### Security & Reliability
- Fixed secret redaction parity in `DeepReportExporter.toHtml(includeRawSecrets = false)` so `SECRET_*` findings emit `[REDACTED_META]` / `[REDACTED_SECRET]` matching JSON exports.
- Tightened `PermissionRiskAnalyzer.isVerifiedMigrationInstallerPackage()` to require a trusted system partition path when `installerIsSystem && installerOfInstaller.isEmpty()`.
- Switched `permDangerCache` and `migrationTrustCache` to `ConcurrentHashMap` in `AppPermissionScanner`, `BankingAuditModule`, and `AccessibilityAuditScanner`.
- Bounded custom ruleset JSON import in `DeepAnalysisViewModel` to `2 MiB` (prevents OOM on oversized SAF inputs) and bounded `/sys/fs/selinux/enforce` reads.
- Upgraded `AxmlManifestParser` and `DexStaticParser` offset/size bounds checks to 64-bit `Long` arithmetic and eliminated the codebase's remaining `!!` and unsafe `as KeyInfo` cast.
- Fixed swallowed `CancellationException` paths in `CveSyncManager`, `DeepAppAnalysisEngine` Pass 1, `DeepAnalysisViewModel`, and `SecurityViewModel` report restore.
- Added `NULL_BYTE_PATH` ZIP anomaly detection in `DeepAppAnalysisEngine`.
- Moved `LauncherIconManager.applyIconForDarkTheme()` IPC off the main thread onto `Dispatchers.IO` and fixed lifecycle observation via `currentStateAsState()`.
- Added log-only `StrictMode` (`BuildConfig.DEBUG` only).

### UI, Icon & Docs
- Replaced adaptive launcher icon with minimalist Google Finance-style 2-element shield + checkmark (`evenOdd` monochrome, safe zone `<= 33 dp`, symmetric around `x = 54.0`, regenerated 20 fallback mipmap PNGs and preview assets).
- Aligned `scoreAccentColor` thresholds (`>= 70 / >= 50`) and FAQ weight normalization note (`120% / activeWeight`).
- Eliminated all 3 `src/main` Kotlin compiler warnings (`ScanModule.run` parameter name `context`).
- Added `AuditStressAndIconTest` (9 new fuzz/concurrency/CISA/icon/system-path tests; total `65/65` passing).
- Added technical `README.md`, `README.ru.md`, `SHA256SUMS.txt`, `SECURITY.md`, and GitHub Actions workflows.
