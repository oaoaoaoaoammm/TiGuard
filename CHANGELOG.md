# Changelog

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

### Known Build Notes
- No upload keystore (`my-upload-key.jks`) is bundled; packaged artifact is `TiGuard-4.0-debug.apk` (`debuggable=true`, Android Debug V2 signature).
- Device-only verification (Knox, live OEM launchers, Peak PSS, LeakCanary, Perfetto) remains pending on physical hardware.
