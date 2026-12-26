---
title: Ti Guard (RU)
description: Локальный сканер безопасности Android для security-профессионалов
appId: com.aistudio.titaniumguard.kvrqxm
version: 5.0
---

# Ti Guard (Русская версия)

> Основная полная спецификация на английском языке: **[README.md](README.md)**.

**Ti Guard** — локальный evidence-first сканер безопасности Android для security-профессионалов (пентестеров, security researchers, SOC/blue team, forensic, appsec, реверсеров). Это **не** антивирус и **не** real-time EDR. Приложение не отправляет данные сканов наружу; единственный исходящий сетевой вызов — ручное обновление базы CISA KEV с `cisa.gov` по кнопке `[КОД]`.

<p align="center">
  <img src="docs/icon_light_512.png" width="96" alt="Ti Guard light icon" />
  &nbsp;&nbsp;
  <img src="docs/icon_dark_512.png" width="96" alt="Ti Guard dark icon" />
</p>

## 0. Идентификация

| Параметр | Значение | Источник |
|---|---|---|
| Имя | `Ti Guard` | `[КОД]` `app/src/main/res/values/strings.xml:2` |
| `applicationId` / `namespace` | `com.aistudio.titaniumguard.kvrqxm` / `com.example` | `[КОД]` `app/build.gradle.kts:12,16` |
| `versionName` / `versionCode` | `5.0` / `5` | `[КОД]` `app/build.gradle.kts:19-20` |
| `minSdk` / `targetSdk` / `compileSdk` | `24` / `37` / `37` | `[КОД]` `app/build.gradle.kts:13,17-18` |
| Стек | Kotlin `2.4.21`, Jetpack Compose (`BOM 2026.06.01`), Material 3, Room `2.7.0`, DataStore `1.1.7`, R8 | `[КОД]` `gradle/libs.versions.toml` |
| Разрешения | `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`, `USE_BIOMETRIC`, `INTERNET` (без `QUERY_ALL_PACKAGES`) | `[ЛОГ]` `aapt2 dump badging` |

## 1–4. Архитектура, Скоринг, Классификация и Сканеры

- **Слои:** Compose UI (`ui/`) → ViewModels (`SecurityViewModel`, `DeepAnalysisViewModel`) → `ScanEngine` + pure Kotlin domain (`RiskScoringEngine`, `PermissionRiskAnalyzer`, `ApkStructureAnalyzer`) + 9 `ScanModule`s + `DeepAppAnalysisEngine` (10 модулей, нулевое исполнение чужого кода) → `SecurityRepository` (Room v3, DataStore, SharedPrefs) `[КОД]`.
- **Скоринг (`RiskScoringEngine.kt`):** веса пилларов `Knox 0.25`, `System 0.35`, `Apps 0.20`, `Network 0.20`, `Crypto 0.10`, `Banking 0.10` (сумма `1.20 = 120%`, нормализуется делением на `activeWeight`). Жёсткие лимиты: 1 `CRITICAL` → **`CAP 59`**, ≥2 `CRITICAL` → **`CAP 45`** (причина появления `45` вместо `96`). Диапазоны: `90–100 / 70–89 / 50–69 / 0–49` `[КОД]`.
- **Классификация (`PermissionRiskAnalyzer.kt`):** `SYSTEM_TRUSTED`, `OEM_PREINSTALLED`, `OEM_MIGRATION`, `STORE_APP`, `USER_SIDELOADED`, `MASQUERADE_SUSPECT`. Все 8 `TRUSTED_SYSTEM_PATHS`: `/system/`, `/system_ext/`, `/product/`, `/vendor/`, `/odm/`, `/apex/`, `/prism/`, `/opt/`. Поддерживаются OEM-зарезервированные UID (`2900..2999`, `5000..5999`, например `spayfw UID=5279`), криптографическая сверка сертификатов `isOemFirmwareSigned` (только с не-debuggable `FLAG_SYSTEM` на read-only разделах) и self-update на системных/OEM-подписанных пакетах — системные службы не списывают `pts` (`0 pts`, сырые флаги сохраняются) `[ТЕСТ]`.
- **Сканеры:** `SystemAuditScanner`, `AppPermissionScanner`, `AccessibilityAuditScanner`, `BankingAuditModule` (доверенные `SYSTEM_WALLET` без `DEBUGGABLE` остаются `0 pts` с видимым сырым `USES_CLEARTEXT`, а сторонние `PassesWallet + USES_CLEARTEXT` и спуфы эскалируют), `NetworkAuditScanner` (порты строго `127.0.0.1`), `NetworkDeepScanners`, `CryptoAuditModule`, `KnoxAuditModule`, `CveCorrelationModule`, `ApkSelfIntegrityModule` `[КОД]` `[ТЕСТ]`.
- **Deep App Analysis и скор `BD=.../100*` (`DeepAppAnalysisEngine.kt`, подробно — [README.md §4.1](README.md#41-deep-app-analysis--bd100-score)):** строго статический zero-execution конвейер (`SHA-256` + `APK Sig Block 42` → ограниченный ZIP `12k entries / 192 MiB / 45s` → AXML манифест → X.509/Janus → DEX 16 правил + packer/entropy → секреты/URL/TI → ELF `.so` без `dlopen` → `network_security_config` → трекеры → композитные эвристики + JSON ruleset `<= 2 MiB` → `/data/data` честно `UNAVAILABLE_NO_ROOT`).
  - `BD = sum(weights).coerceIn(0, 100)` (звёздочка `*` — эвристический индикатор, не вердикт; для `isSystem=true` всегда `0`; подсветка в UI при `>= 40`). 9 правил (сырой максимум `197`, clamp до `100`): `BD_HIDDEN_A11Y (+28)`, `BD_EMBEDDED_DCL (+26)`, `BD_DCL_REFLECT_EXEC (+25)`, `BD_ADMIN_SIDELOAD (+22)`, `BD_OVERLAY_A11Y (+22)`, `BD_A11Y_NET (+20)`, `BD_DROPPER_INSTALL (+20)`, `BD_SMS_NET (+18)`, `BD_EVASION_ENCRYPTED (+16)`. На основной скор устройства (`0–100`, `CAP 59/45`) `BD` не влияет `[КОД]`.

## 5–8. UI, Тема/Иконка, Сеть и Самозащита

- **Экраны:** `ShieldScreen`, `NetworkScreen` (`FLAG_SECURE` ON), `KnoxChecklistScreen`, `HistoryScreen`, `DeepAnalysisScreen` (`FLAG_SECURE` ON), `DeepReportDetailSheet`, `FindingDetailSheet`, `ScoreExplainabilitySheet`, `CapabilitiesLimitsSheet`, `ScannerToolsSheet`, `IconSwitchConfirmDialog` `[КОД]`.
- **Тема / Иконка:** default `LIGHT`, режимы `LIGHT`/`DARK`/`AUTO` (DataStore с `ReplaceFileCorruptionHandler`). Два alias: `.DefaultLauncherLight` (`enabled=true`) и `.DefaultLauncherDark` (`enabled=false`), переключение через `Dispatchers.IO` при `!isScanning && RESUMED` с диалогом подтверждения и opt-out. Адаптивная иконка в стиле Google Finance: `evenOdd` monochrome, safe zone `30.56 dp` / `32.65 dp <= 33 dp`, симметрия `x = 54.0` `[ТЕСТ]`.
- **Сеть:** единственный исходящий вызов — `CveSyncManager.syncFromCisaKev()` (ручной, `https://www.cisa.gov/...`, `ALLOWED_HOSTS`, `instanceFollowRedirects=false`, `8s/12s` таймауты, `12 MiB` лимит, `SHA-256`). Порты — только `127.0.0.1` `[КОД]`.
- **Самозащита:** `allowBackup=false`, `usesCleartextTraffic=false`, `filterTouchesWhenObscured=true`, `FLAG_SECURE`, редакция секретов по умолчанию в JSON и HTML (`[REDACTED_META]` / `[REDACTED_SECRET]`), ноль `Log.*`/`DexClassLoader`/`WebView` `[КОД]` `[ТЕСТ]`.

## 9–12. Производительность, Ограничения и Self-Audit

- **Тесты:** `66/66 PASS` (`0` fail, `0` err, `0` skip, требуется **JDK 21** для Robolectric `4.16.1` + API 36) `[ТЕСТ]`.
- **Предупреждения:** `0` Kotlin compiler warnings в `src/main`; `lintDebug`: `0 Errors, 43 Warnings` `[ЛОГ]`.
- **Размеры:** Debug APK `20,602,216 B` (`19.65 MiB`); Release R8 `classes.dex` `3,246,124 B` (`3.10 MiB` raw / `1.56 MiB` zlib9), `shrunk-resources-proto` `165,401 B`. Подписанный release APK: `[ГИПОТЕЗА] ~2.0–2.3 MiB` (отсутствует `my-upload-key.jks`) `[ЗАМЕР]`.
- **Ограничения / DEVICE-ONLY `[UNAVAILABLE]`:** `/data/data` без root, `QUERY_ALL_PACKAGES`, Play Integrity, Samsung Knox / `ro.boot.*`, живой лаунчер, Peak PSS / LeakCanary / Perfetto, `adb install`, реальная подпись release.
- **Self-audit:** «Это self-audit, независимый ревьюер отсутствует; вердикты VERIFIED — самоаттестация агента».

## Скачивание и проверка (SHA-256)

> **Важно:** В среде сборки отсутствует `my-upload-key.jks`, поэтому приложен **debug-APK (`debuggable=true`)**, подписанный ключом Android Debug. Это НЕ production release.

- Файл: `release/TiGuard-5.0-debug.apk` (`20,602,216 B`)
- SHA-256: `57808be8349becf735d32f1e78518e80c58c51e722a34f835f796a1dd7825ade`

```bash
sha256sum -c SHA256SUMS.txt
```

## Лицензия и дисклеймер

- Лицензия: [MIT License](LICENSE).
- Ti Guard is a local static scanner. It is not a real-time antivirus. It does not send data off-device. It cannot read /data/data without root. It does not replace server-side protection of banks/exchanges. Findings are evidence-first with confidence confirmed/heuristic/unavailable.
