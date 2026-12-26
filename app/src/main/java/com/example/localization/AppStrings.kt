package com.example.localization

import com.example.model.AppLanguage
import com.example.model.CheckCategory
import com.example.model.CheckStatus
import com.example.model.ChecklistCategory
import com.example.model.EvidenceConfidence
import com.example.model.IconSyncPolicy
import com.example.model.MainTab
import com.example.model.ScanMode
import com.example.model.ThemeMode

data class CheckCopy(
    val title: String,
    val description: String,
    val recommendation: String
)

data class AppStrings(
    val appName: String,
    val subtitleDevice: String,
    val navShield: String,
    val navNetwork: String,
    val navKnox: String,
    val navHistory: String,
    val runAudit: String,
    val scanning: String,
    val scanCompleteSaved: String,
    val lastScanPrefix: String,
    val neverScanned: String,
    val statusProtected: String,
    val statusModerate: String,
    val statusAtRisk: String,
    val pillarSystem: String,
    val pillarNetwork: String,
    val pillarKnox: String,
    val s25DetectedBadge: String,
    val genericDeviceBadge: String,
    val filterAll: String,
    val filterIssues: String,
    val openSettings: String,
    val settingsUnavailable: String,
    val checksSectionTitle: String,
    val passedShort: String,
    val warningShort: String,
    val criticalShort: String,
    val infoShort: String,
    val networkHeaderTitle: String,
    val networkHeaderSubtitle: String,
    val networkConnected: String,
    val networkOffline: String,
    val refreshNetwork: String,
    val networkPrivacyNote: String,
    val metricPrivateDns: String,
    val metricVpn: String,
    val metricProxy: String,
    val metricSpeedBand: String,
    val vpnActive: String,
    val vpnInactive: String,
    val dnsStrict: String,
    val dnsAuto: String,
    val dnsOff: String,
    val dnsUnknown: String,
    val proxyNone: String,
    val proxyDetected: String,
    val validatedLabel: String,
    val captivePortalLabel: String,
    val meteredLabel: String,
    val unmeteredLabel: String,
    val interfaceLabel: String,
    val ipLabel: String,
    val quickActionsTitle: String,
    val actionPrivateDns: String,
    val actionVpn: String,
    val actionWifi: String,
    val knoxTitle: String,
    val knoxSubtitle: String,
    val knoxDisclaimer: String,
    val knoxProgressLabel: String,
    val knoxPathPrefix: String,
    val historyTitle: String,
    val historySubtitle: String,
    val historyClearAll: String,
    val historyClearConfirmTitle: String,
    val historyClearConfirmBody: String,
    val cancel: String,
    val delete: String,
    val historyEmptyTitle: String,
    val historyEmptyBody: String,
    val historyEmptyCta: String,
    val statTotalScans: String,
    val statPeakScore: String,
    val statAvgScore: String,
    val trendTitle: String,
    val trendHint: String,
    val reportDetailTitle: String,
    val historyClearedMsg: String,
    val reportDeletedMsg: String,
    val storageErrorMsg: String,
    val auditErrorMsg: String,
    val loadingLabel: String,
    val localOnlyBadge: String,
    val unreadableShort: String,
    val filterApps: String,
    val filterAccessibility: String,
    val filterCve: String,
    val filterUnreadable: String,
    val explainScoreTitle: String,
    val explainScoreSubtitle: String,
    val explainAllClean: String,
    val limitsTitle: String,
    val limitsSubtitle: String,
    val limitsDoesItems: List<String>,
    val limitsDoesNotItems: List<String>,
    val faqItems: List<Pair<String, String>>,
    val toolsSheetTitle: String,
    val flagSecureLabel: String,
    val flagSecureDesc: String,
    val modulesToggleTitle: String,
    val cveDbTitle: String,
    val cveSyncButton: String,
    val cveImportButton: String,
    val cveSyncing: String,
    val cveSyncOkMsg: String,
    val cveSyncErrorMsg: String,
    val apkInspectorTitle: String,
    val apkInspectorDesc: String,
    val apkPickButton: String,
    val apkInspectOkMsg: String,
    val apkInspectErrorMsg: String,
    val wifiSecurityLabel: String,
    val localPortsLabel: String,
    val cleanLabel: String,
    val statusLabel: (CheckStatus) -> String,
    val confidenceLabel: (EvidenceConfidence) -> String,
    val scanModeLabel: (ScanMode) -> String,
    val moduleLabel: (String) -> String,
    val tabLabel: (MainTab) -> String,
    val categoryLabel: (CheckCategory) -> String,
    val checklistCategoryLabel: (ChecklistCategory) -> String,
    val checkCopy: (String) -> CheckCopy,
    val scanStageLabel: (Int) -> String,
    val transportLabel: (String) -> String,
    val copiedToClipboardMsg: String,
    val detailsEvidenceButton: String,
    val forensicSheetTitle: String,
    val forensicSectionSource: String,
    val forensicSectionApps: String,
    val forensicSectionRisk: String,
    val forensicSectionFix: String,
    val forensicSectionLimits: String,
    val forensicModuleLabel: String,
    val forensicApiLabel: String,
    val forensicRawLabel: String,
    val forensicReadMethodLabel: String,
    val forensicIntentLabel: String,
    val forensicExpectedLabel: String,
    val forensicAdbLabel: String,
    val forensicCopyAll: String,
    val forensicCopyCmd: String,
    val forensicShowAll: String,
    val forensicShowLess: String,
    val forensicOpenApp: String,
    val forensicNoEvidence: String,
    val filterKnox: String,
    val knoxLiveTitle: String,
    val knoxLiveSubtitle: String,
    val knoxNotSamsungNote: String,
    val knoxRefreshButton: String,
    val knoxManualTitle: String,
    val dynamicColorLabel: String,
    val dynamicColorDesc: String,
    val reduceTransparencyLabel: String,
    val reduceTransparencyDesc: String,
    val filterCrypto: String,
    val filterBanking: String,
    val pillarCrypto: String,
    val pillarBanking: String,
    val ledgerTitle: String,
    val ledgerBaseLabel: String,
    val ledgerDeductionsLabel: String,
    val ledgerCapLabel: String,
    val ledgerFormulaLabel: String,
    val ledgerUnavailableTitle: String,
    val ledgerZeroPtsLabel: String,
    val forensicEvidenceTypeLabel: String,
    val forensicProofLabel: String,
    val forensicRegressionLabel: String,
    val bankReportOnlyNote: String,
    val bankDisclaimer: String,
    val netCopyReportButton: String,
    val netExportWarnTitle: String,
    val netExportWarnBody: String,
    val netExportRedactedBtn: String,
    val netExportFullBtn: String,
    val netDeepDetailsTitle: String,
    val netDeepSectionConn: String,
    val netDeepSectionWifi: String,
    val netDeepSectionIpDns: String,
    val netDeepSectionVpnProxy: String,
    val netDeepSectionPortsAdb: String,
    val netDeepSectionCellTether: String,
    val netDeepSectionActive: String,
    val themeModeTitle: String,
    val themeModeLabel: (ThemeMode) -> String,
    val themeModeHint: String,
    val iconUpdatedHint: String,
    val iconUnsupportedHint: String,
    val iconKeptHint: String,
    val iconSyncLabel: String,
    val iconSyncPolicyLabel: (IconSyncPolicy) -> String,
    val iconSwitchDialogTitle: String,
    val iconSwitchDialogBody: (Boolean) -> String,
    val iconSwitchDontAskLabel: String,
    val iconSwitchConfirmBtn: String,
    val iconSwitchKeepBtn: String,
    val lastScanUnavailable: String,
    val lastScanLoading: String,
    val networkFlagSecureBadge: String,
    val relativeNow: String,
    val relativeMinAgo: (Long) -> String,
    val relativeHourAgo: (Long) -> String,
    val relativeDayAgo: (Long) -> String
)

private val RussianStrings = AppStrings(
    appName = "Ti Guard",
    subtitleDevice = "Безопасность устройства",
    navShield = "Обзор",
    navNetwork = "Сеть",
    navKnox = "Knox",
    navHistory = "История",
    runAudit = "Проверить устройство",
    scanning = "Проверка...",
    scanCompleteSaved = "Проверка завершена и сохранена локально",
    lastScanPrefix = "Последняя проверка:",
    neverScanned = "Проверка ещё не выполнялась",
    statusProtected = "Устройство защищено",
    statusModerate = "Есть рекомендации",
    statusAtRisk = "Нужно внимание",
    pillarSystem = "Система",
    pillarNetwork = "Сеть",
    pillarKnox = "Knox",
    s25DetectedBadge = "Galaxy S25 Ultra",
    genericDeviceBadge = "Android устройство",
    filterAll = "Все",
    filterIssues = "Риски",
    openSettings = "Открыть настройки",
    settingsUnavailable = "Открыты общие настройки устройства",
    checksSectionTitle = "Модули диагностики",
    passedShort = "Норма",
    warningShort = "Внимание",
    criticalShort = "Риск",
    infoShort = "Инфо",
    networkHeaderTitle = "Сетевой радар",
    networkHeaderSubtitle = "Живой контроль Wi-Fi, VPN, Private DNS и прокси",
    networkConnected = "Подключено",
    networkOffline = "Нет сети",
    refreshNetwork = "Обновить",
    networkPrivacyNote = "Без запроса геолокации: имя Wi-Fi (SSID) не считывается для максимальной приватности.",
    metricPrivateDns = "Private DNS",
    metricVpn = "VPN-туннель",
    metricProxy = "HTTP-прокси",
    metricSpeedBand = "Канал / Частота",
    vpnActive = "Активен",
    vpnInactive = "Не активен",
    dnsStrict = "Строгий (DoT)",
    dnsAuto = "Автоматически",
    dnsOff = "Отключён",
    dnsUnknown = "Системный",
    proxyNone = "Не задан",
    proxyDetected = "Активен",
    validatedLabel = "Интернет подтверждён",
    captivePortalLabel = "Портал авторизации",
    meteredLabel = "Лимитная сеть",
    unmeteredLabel = "Безлимитная сеть",
    interfaceLabel = "Интерфейс",
    ipLabel = "Локальный IP",
    quickActionsTitle = "Быстрый переход",
    actionPrivateDns = "Private DNS",
    actionVpn = "VPN",
    actionWifi = "Wi-Fi",
    knoxTitle = "Knox и Auto Blocker",
    knoxSubtitle = "Профиль усиления защиты для One UI 7 / S25 Ultra",
    knoxDisclaimer = "Независимый чек-лист рекомендаций — не официальное приложение Samsung. Отмечайте пункты по мере настройки.",
    knoxProgressLabel = "Выполнено",
    knoxPathPrefix = "Путь:",
    historyTitle = "Локальный журнал",
    historySubtitle = "Все отчёты хранятся исключительно на устройстве",
    historyClearAll = "Очистить",
    historyClearConfirmTitle = "Очистить всю историю?",
    historyClearConfirmBody = "Все сохранённые отчёты проверок будут удалены с устройства без возможности восстановления.",
    cancel = "Отмена",
    delete = "Удалить",
    historyEmptyTitle = "История пока пуста",
    historyEmptyBody = "Запустите первый аудит безопасности на вкладке «Щит», чтобы сохранить снимок состояния и отслеживать динамику.",
    historyEmptyCta = "Перейти к аудиту",
    statTotalScans = "Сканов",
    statPeakScore = "Максимум",
    statAvgScore = "Средний",
    trendTitle = "Динамика индекса защиты",
    trendHint = "Последние сохранённые проверки",
    reportDetailTitle = "Снимок проверки",
    historyClearedMsg = "История проверок очищена",
    reportDeletedMsg = "Отчёт удалён",
    storageErrorMsg = "Не удалось обновить локальное хранилище",
    auditErrorMsg = "Ошибка при выполнении проверки",
    loadingLabel = "Загрузка...",
    localOnlyBadge = "Локально на устройстве",
    unreadableShort = "Скрыто",
    filterApps = "Приложения",
    filterAccessibility = "Accessibility",
    filterCve = "CVE",
    filterUnreadable = "Недоступно",
    explainScoreTitle = "Почему такой балл?",
    explainScoreSubtitle = "Вклад каждой находки в итоговый индекс",
    explainAllClean = "Значимых штрафов нет — базовые проверки пройдены.",
    limitsTitle = "Честно о возможностях",
    limitsSubtitle = "Что реально проверяет сканер, а что недоступно без root",
    limitsDoesItems = listOf(
        "Аудит ОС, патчей, Verified Boot, шифрования, KeyStore/StrongBox и root/Frida-эвристик.",
        "Проверка приложений (через <queries> без QUERY_ALL_PACKAGES): опасные комбинации прав, sideload, hidden apps, Device Admin.",
        "Аудит включённых Accessibility Services с отделением TalkBack и менеджеров паролей.",
        "Сеть: Private DNS, VPN, прокси, шифрование Wi-Fi (если ОС разрешает), безопасный тест localhost-портов.",
        "Анализ структуры APK/ZIP через системный выбор файла (magic bytes, zip-bomb, энтропия Шеннона, опасные схемы).",
        "Офлайн-корреляция патча и SDK с локальной SQLite-базой Android Bulletin / CISA KEV."
    ),
    limitsDoesNotItems = listOf(
        "Не является real-time антивирусом и не сканирует память чужих приложений.",
        "Не может напрямую чистить кэш, удалять приложения или менять системные настройки за вас.",
        "Статус Play Protect в реальном времени недоступен через публичный API (читается только старый флаг).",
        "Имя Wi-Fi (SSID) не запрашивается, чтобы не требовать опасное разрешение геолокации.",
        "Синхронизация CISA KEV запускается только вручную — скрытого трафика и телеметрии нет."
    ),
    faqItems = listOf(
        "Методология и расчёт баллов (Scoring & Methodology)" to "Взвешенное среднее читаемых направлений (0–100; при всех модулях сырая сумма 120% нормализуется делением на activeWeight = 1.20): System 35%, Knox-чеклист 25%, Apps/A11y 20%, Network 20%, Crypto 10%, Banking 10%. Коэффициенты статуса: PASS=1.0, INFO=0.85, WARNING=0.45, CRITICAL=0.0. Пункты UNAVAILABLE исключаются из знаменателя веса (0 pts), чтобы недоступные API не выглядели как «Норма».",
        "Как работают списания (-pts) и жёсткие лимиты (CAP)?" to "Формула строки ledger: round((weight × (1 - factor) / totalWeightedMax) × 75), минимум 2 pts для CRITICAL и 1 pt для WARNING/INFO. Жёсткий потолок: 1 CRITICAL → CAP 59%, ≥2 CRITICAL → CAP 45%. Поэтому сумма -pts в ledger может отличаться от (rawTotalBeforeCap - totalScore), когда сработал CAP. Системные/OEM компоненты и перенос через Smart Switch (easyMover) имеют weight=0 (0 pts, инфо).",
        "Диапазоны баллов и уровни достоверности" to "90–100: минимальные найденные риски; 70–89: умеренные замечания/советы; 50–69: существенные риски или 1 CRITICAL (CAP 59); 0–49: множественные CRITICAL (CAP 45) или критичные пробелы. Уровни: CONFIRMED — прямой флаг/сигнатура/байты; HEURISTIC — паттерн (всегда проверяйте fpCaveat); UNAVAILABLE — API закрыт ОС/SELinux. Даже 100% НЕ гарантирует полную безопасность.",
        "Почему 45% и 96% могут различаться и меняется ли балл при перезапуске?" to "Главный экран показывает ОДИН источник правды — последний сохранённый полный отчёт ScanReport из локальной БД Room. При перезапуске, смене сети или переключении вкладки балл НЕ прыгает и НЕ пересчитывается частично (ранее быстрый старт считал только System/Network/Knox без Apps/Crypto/Banking). До первого сканирования отображается «—». Повторное сканирование может изменить балл при обновлении ОС, установке приложений, смене Wi-Fi/VPN или включении чеклиста Knox.",
        "Какие API и источники читаются?" to "PackageManager / InstallSourceInfo (через <queries>, без QUERY_ALL_PACKAGES), AccessibilityManager, DevicePolicyManager, UserManager, ConnectivityManager, LinkProperties, NetworkCapabilities, WifiInfo (без SSID/Location), Settings.Global/Secure, SystemProperties (ro.boot.*), AndroidKeyStore/KeyInfo, SSLContext, loopback TCP 127.0.0.1 и локальные read-only парсеры AXML/DEX/ELF/ZIP.",
        "Что недоступно без root / Shizuku?" to "Чтение /data/data/<pkg>, приватных SQLite/кэша чужих приложений, Knox eFuse/TIMA attestation при блокировке SELinux, Play Integrity, живой статус Play Protect, PID владельца открытого порта, динамические порты беспроводной отладки Android 11+, SSID/BSSID без ACCESS_FINE_LOCATION. Все такие пункты помечаются UNAVAILABLE и исключаются из знаменателя веса.",
        "Сетевой трафик и приватность" to "Единственный исходящий вызов — ручное нажатие «Обновить из CISA KEV» (HTTPS cisa.gov, строгий allowlist редиректов, User-Agent TiGuard-LocalScanner/2.1, до 12 MB, SHA-256). Вкладки Сеть и Анализ принудительно включают FLAG_SECURE. Телеметрии, фоновых задач и отправки APK/отчётов наружу нет.",
        "Deep App Analysis и экспорт" to "Статический read-only разбор 10 модулей без исполнения DEX/SO, без Frida/обхода pinning/перехвата трафика. Лимиты защиты от zip-bomb: 12 000 entries, 192 MB, таймаут 45 с. Экспорт JSON/HTML по умолчанию маскирует секреты и путь к APK."
    ),
    toolsSheetTitle = "Инструменты и приватность",
    flagSecureLabel = "Защита экрана (FLAG_SECURE)",
    flagSecureDesc = "Запрещает скриншоты и превью в списке недавних приложений. Выключено по умолчанию — включите на телефоне (при трансляции экрана даёт чёрный кадр).",
    modulesToggleTitle = "Модули сканирования",
    cveDbTitle = "Офлайн-база CVE / KEV",
    cveSyncButton = "Обновить из CISA KEV",
    cveImportButton = "Импорт JSON",
    cveSyncing = "Обновление...",
    cveSyncOkMsg = "Локальная база CVE / KEV обновлена",
    cveSyncErrorMsg = "Не удалось обновить базу CVE (проверьте сеть или файл)",
    apkInspectorTitle = "Инспектор APK / ZIP",
    apkInspectorDesc = "Выберите файл через системный проводник без разрешения на доступ ко всей памяти. Код не запускается.",
    apkPickButton = "Выбрать APK / ZIP",
    apkInspectOkMsg = "Файл проверен локально",
    apkInspectErrorMsg = "Не удалось разобрать выбранный файл",
    wifiSecurityLabel = "Шифрование Wi-Fi",
    localPortsLabel = "Локальные порты",
    cleanLabel = "Чисто",
    statusLabel = { status ->
        when (status) {
            CheckStatus.PASS -> "Норма"
            CheckStatus.WARNING -> "Совет"
            CheckStatus.CRITICAL -> "Риск"
            CheckStatus.INFO -> "Инфо"
            CheckStatus.UNREADABLE -> "Недоступно"
        }
    },
    confidenceLabel = { conf ->
        when (conf) {
            EvidenceConfidence.CONFIRMED -> "Подтверждено"
            EvidenceConfidence.HEURISTIC -> "Эвристика"
            EvidenceConfidence.UNAVAILABLE -> "Нет API"
        }
    },
    scanModeLabel = { mode ->
        when (mode) {
            ScanMode.EMERGENCY -> "Экстренный"
            ScanMode.STANDARD -> "Стандарт"
            ScanMode.DEEP -> "Глубокий"
        }
    },
    moduleLabel = { id ->
        when (id) {
            "device_system" -> "Система и шифрование"
            "knox_audit" -> "Knox и загрузчик"
            "crypto_audit" -> "Криптография и Keystore"
            "banking_audit" -> "Банки и среда"
            "app_permissions" -> "Права приложений"
            "accessibility_audit" -> "Accessibility"
            "network_audit" -> "Сеть и порты"
            "apk_structure" -> "Самопроверка APK"
            "cve_correlation" -> "База CVE / KEV"
            else -> id
        }
    },
    tabLabel = { tab ->
        when (tab) {
            MainTab.SHIELD -> "Обзор"
            MainTab.DEEP -> "Анализ"
            MainTab.NETWORK -> "Сеть"
            MainTab.KNOX -> "Knox"
            MainTab.HISTORY -> "История"
        }
    },
    categoryLabel = { cat ->
        when (cat) {
            CheckCategory.SYSTEM -> "Система"
            CheckCategory.ENCRYPTION -> "Ключи"
            CheckCategory.BIOMETRICS -> "Биометрия"
            CheckCategory.DEVELOPER -> "Отладка"
            CheckCategory.NETWORK -> "Сеть"
            CheckCategory.APPS -> "Приложения"
            CheckCategory.ACCESSIBILITY -> "Accessibility"
            CheckCategory.ARCHIVE -> "APK"
            CheckCategory.CVE -> "CVE"
            CheckCategory.KNOX -> "Knox"
            CheckCategory.CRYPTO -> "Крипто"
            CheckCategory.BANKING -> "Банки"
        }
    },
    checklistCategoryLabel = { cat ->
        when (cat) {
            ChecklistCategory.AUTO_BLOCKER -> "Auto Blocker"
            ChecklistCategory.KNOX_VAULT -> "Knox и папка"
            ChecklistCategory.ANTI_THEFT -> "Антивор"
            ChecklistCategory.PRIVACY_PERMISSIONS -> "Приватность"
            ChecklistCategory.HARDWARE -> "Аппаратная защита"
        }
    },
    checkCopy = { key -> russianCheckCopy(key) },
    scanStageLabel = { stage ->
        when (stage) {
            0 -> "Проверка версии ОС и патчей..."
            1 -> "Тест KeyStore и StrongBox..."
            2 -> "Аудит блокировки и биометрии..."
            3 -> "Проверка ADB, root и Play Protect..."
            else -> "Анализ Wi-Fi, VPN и Private DNS..."
        }
    },
    transportLabel = { transport ->
        when (transport) {
            "WIFI" -> "Wi-Fi"
            "CELLULAR" -> "Мобильная сеть"
            "ETHERNET" -> "Ethernet"
            "BLUETOOTH" -> "Bluetooth"
            "VPN" -> "VPN"
            else -> "Нет подключения"
        }
    },
    copiedToClipboardMsg = "Скопировано в буфер обмена (локально)",
    detailsEvidenceButton = "Детали / Источник",
    forensicSheetTitle = "Доказательства и исправление",
    forensicSectionSource = "Модуль и источник",
    forensicSectionApps = "Затронутые приложения",
    forensicSectionRisk = "Почему это риск",
    forensicSectionFix = "Как исправить",
    forensicSectionLimits = "Ограничения проверки",
    forensicModuleLabel = "Модуль",
    forensicApiLabel = "API / Ключ",
    forensicRawLabel = "Сырое значение",
    forensicReadMethodLabel = "Метод чтения",
    forensicIntentLabel = "Intent",
    forensicExpectedLabel = "Ожидается",
    forensicAdbLabel = "ADB / Shell команда",
    forensicCopyAll = "Копировать всё",
    forensicCopyCmd = "Копировать",
    forensicShowAll = "Показать все",
    forensicShowLess = "Свернуть список",
    forensicOpenApp = "Открыть приложение",
    forensicNoEvidence = "Для этого архивного снимка расширенные метаданные не сохранялись.",
    filterKnox = "Knox",
    knoxLiveTitle = "Живая проверка платформы",
    knoxLiveSubtitle = "Реальные свойства загрузчика, MDM, профилей и видимых пакетов Knox",
    knoxNotSamsungNote = "Устройство не Samsung: аппаратный Samsung Knox (eFuse / Warranty Bit) не применим. Проверяются только общие флаги загрузчика и MDM.",
    knoxRefreshButton = "Обновить",
    knoxManualTitle = "Чек-лист усиления (вручную)",
    dynamicColorLabel = "Цвета системы (Material You)",
    dynamicColorDesc = "На Android 12+ подстраивает акценты под ваши обои вместо фирменной палитры.",
    reduceTransparencyLabel = "Меньше прозрачности",
    reduceTransparencyDesc = "Плотные непрозрачные карточки (Solid Glass) для максимального контраста и скорости.",
    filterCrypto = "Крипто",
    filterBanking = "Банки",
    pillarCrypto = "Крипто",
    pillarBanking = "Банки",
    ledgerTitle = "Реестр баллов (Point Ledger)",
    ledgerBaseLabel = "До лимита",
    ledgerDeductionsLabel = "Сумма списаний",
    ledgerCapLabel = "Лимит критич.",
    ledgerFormulaLabel = "Формула",
    ledgerUnavailableTitle = "0 pts — недоступные проверки",
    ledgerZeroPtsLabel = "0 pts • недоступно",
    forensicEvidenceTypeLabel = "Тип доказательства",
    forensicProofLabel = "Доказательство",
    forensicRegressionLabel = "Регресс-проверка",
    bankReportOnlyNote = "Это настройка сборки самого приложения. Пользователь не может исправить её локально — обновите приложение или сообщите в банк/разработчику.",
    bankDisclaimer = "Локальная оценка среды и конфигурации: не гарантирует защиту от всех атак и не заменяет защиту на стороне банка/биржи.",
    netCopyReportButton = "Скопировать сетевой отчёт",
    netExportWarnTitle = "Чувствительные сетевые данные",
    netExportWarnBody = "Отчёт может содержать IPv4/IPv6, шлюз, DNS, DHCP и адрес прокси. Не отправляйте эти поля публично.",
    netExportRedactedBtn = "Без IP/DNS/прокси",
    netExportFullBtn = "Включая всё",
    netDeepDetailsTitle = "Детальный сетевой аудит",
    netDeepSectionConn = "1. Активное подключение",
    netDeepSectionWifi = "2. Wi-Fi (без геолокации)",
    netDeepSectionIpDns = "3. IP / Шлюз / DNS",
    netDeepSectionVpnProxy = "4. VPN / Прокси / Private DNS",
    netDeepSectionPortsAdb = "5. Порты (loopback) и ADB",
    netDeepSectionCellTether = "6. Мобильная сеть / Tethering",
    netDeepSectionActive = "7. Активные соединения",
    themeModeTitle = "Тема оформления и иконка",
    themeModeLabel = { mode ->
        when (mode) {
            ThemeMode.LIGHT -> "Светлая"
            ThemeMode.DARK -> "Тёмная"
            ThemeMode.AUTO -> "Авто"
        }
    },
    themeModeHint = "Иконка приложения подстраивается под выбранную тему (часть лаунчеров обновляет её через пару секунд).",
    iconUpdatedHint = "Иконка приложения обновлена — на некоторых лаунчерах значок сменится через несколько секунд",
    iconUnsupportedHint = "Лаунчер не позволяет сменить иконку автоматически — тема сохранена",
    iconKeptHint = "Тема обновлена, текущая иконка лаунчера сохранена",
    iconSyncLabel = "Иконка при смене темы",
    iconSyncPolicyLabel = { policy ->
        when (policy) {
            IconSyncPolicy.ASK_CONFIRM -> "Спрашивать"
            IconSyncPolicy.ALWAYS_SWITCH -> "Менять сразу"
            IconSyncPolicy.KEEP_CURRENT -> "Не менять"
        }
    },
    iconSwitchDialogTitle = "Сменить иконку приложения?",
    iconSwitchDialogBody = { targetDark ->
        val variant = if (targetDark) "тёмную (Dark Shield)" else "светлую (Light Shield)"
        "Тема приложения уже переключена.\n\nЗаменить иконку на рабочем столе на $variant? Некоторые лаунчеры (One UI, Pixel, HyperOS) обновляют значок с задержкой 1–5 с или игнорируют смену alias."
    },
    iconSwitchDontAskLabel = "Не спрашивать больше (доступно в Инструментах)",
    iconSwitchConfirmBtn = "Продолжить и сменить",
    iconSwitchKeepBtn = "Оставить текущую",
    lastScanUnavailable = "Сохранённый отчёт недоступен",
    lastScanLoading = "Загрузка последнего отчёта...",
    networkFlagSecureBadge = "FLAG_SECURE активен",
    relativeNow = "только что",
    relativeMinAgo = { m -> "$m мин назад" },
    relativeHourAgo = { h -> "$h ч назад" },
    relativeDayAgo = { d -> "$d дн назад" }
)

private val EnglishStrings = AppStrings(
    appName = "Ti Guard",
    subtitleDevice = "Device Security",
    navShield = "Overview",
    navNetwork = "Network",
    navKnox = "Knox",
    navHistory = "History",
    runAudit = "Scan Device",
    scanning = "Scanning...",
    scanCompleteSaved = "Scan completed and saved locally",
    lastScanPrefix = "Last scan:",
    neverScanned = "No scan recorded yet",
    statusProtected = "Device protected",
    statusModerate = "Tips available",
    statusAtRisk = "Action needed",
    pillarSystem = "System",
    pillarNetwork = "Network",
    pillarKnox = "Knox",
    s25DetectedBadge = "Galaxy S25 Ultra",
    genericDeviceBadge = "Android device",
    filterAll = "All",
    filterIssues = "Issues",
    openSettings = "Open Settings",
    settingsUnavailable = "Opened general device settings",
    checksSectionTitle = "Diagnostic Modules",
    passedShort = "Pass",
    warningShort = "Warn",
    criticalShort = "Risk",
    infoShort = "Info",
    networkHeaderTitle = "Network Radar",
    networkHeaderSubtitle = "Live Wi-Fi, VPN, Private DNS & proxy monitor",
    networkConnected = "Connected",
    networkOffline = "Offline",
    refreshNetwork = "Refresh",
    networkPrivacyNote = "Zero location permissions: Wi-Fi SSID is intentionally not read to protect your privacy.",
    metricPrivateDns = "Private DNS",
    metricVpn = "VPN Tunnel",
    metricProxy = "HTTP Proxy",
    metricSpeedBand = "Link / Band",
    vpnActive = "Active",
    vpnInactive = "Inactive",
    dnsStrict = "Strict (DoT)",
    dnsAuto = "Opportunistic",
    dnsOff = "Off",
    dnsUnknown = "System",
    proxyNone = "None",
    proxyDetected = "Active",
    validatedLabel = "Internet validated",
    captivePortalLabel = "Captive portal",
    meteredLabel = "Metered",
    unmeteredLabel = "Unmetered",
    interfaceLabel = "Interface",
    ipLabel = "Local IP",
    quickActionsTitle = "Quick Jump",
    actionPrivateDns = "Private DNS",
    actionVpn = "VPN",
    actionWifi = "Wi-Fi",
    knoxTitle = "Knox & Auto Blocker",
    knoxSubtitle = "Hardening blueprint for One UI 7 / S25 Ultra",
    knoxDisclaimer = "Independent security checklist — not an official Samsung app. Check off items as you configure them.",
    knoxProgressLabel = "Completed",
    knoxPathPrefix = "Path:",
    historyTitle = "Local Journal",
    historySubtitle = "All audit snapshots stay strictly on this device",
    historyClearAll = "Clear All",
    historyClearConfirmTitle = "Clear all history?",
    historyClearConfirmBody = "All saved security snapshots will be permanently removed from this device.",
    cancel = "Cancel",
    delete = "Delete",
    historyEmptyTitle = "No history yet",
    historyEmptyBody = "Run your first security audit on the Shield tab to capture a baseline snapshot and track progress.",
    historyEmptyCta = "Go to Shield",
    statTotalScans = "Scans",
    statPeakScore = "Peak",
    statAvgScore = "Average",
    trendTitle = "Security Score Trend",
    trendHint = "Recent local snapshots",
    reportDetailTitle = "Audit Snapshot",
    historyClearedMsg = "Scan history cleared",
    reportDeletedMsg = "Report deleted",
    storageErrorMsg = "Could not update local storage",
    auditErrorMsg = "Scan encountered an error",
    loadingLabel = "Loading...",
    localOnlyBadge = "Stored locally on device",
    unreadableShort = "Hidden",
    filterApps = "Apps",
    filterAccessibility = "Accessibility",
    filterCve = "CVE",
    filterUnreadable = "Unreadable",
    explainScoreTitle = "Why this score?",
    explainScoreSubtitle = "Exact deduction contributed by each finding",
    explainAllClean = "No major deductions — core checks passed.",
    limitsTitle = "Capabilities & Limits",
    limitsSubtitle = "Honest breakdown of what is checked without root",
    limitsDoesItems = listOf(
        "OS, patch age, Verified Boot, storage encryption, KeyStore/StrongBox, and root/Frida heuristics.",
        "App audit via <queries> (no QUERY_ALL_PACKAGES): risky permission combos, sideloads, hidden icons, Device Admins.",
        "Enabled Accessibility Services check separating TalkBack and password managers.",
        "Network: Private DNS, VPN, proxy, Wi-Fi cipher (if OS allows), loopback-only port probe.",
        "APK/ZIP structure check via system file picker (magic bytes, zip-bomb, Shannon entropy, dangerous schemes).",
        "Offline patch & SDK correlation against local SQLite Android Bulletin / CISA KEV database."
    ),
    limitsDoesNotItems = listOf(
        "Not a real-time antivirus and does not scan other apps' private memory.",
        "Cannot silently change settings, uninstall apps, or clear other apps' caches.",
        "Live Play Protect state is unavailable via public Android API (legacy flag only).",
        "Wi-Fi SSID is intentionally unread to avoid requesting dangerous location permission.",
        "CISA KEV updates run only on explicit button tap — zero background telemetry."
    ),
    faqItems = listOf(
        "Scoring & Methodology" to "Weighted average over readable pillars (0–100; raw sum 120% when all pillars are readable, normalized by dividing by activeWeight = 1.20): System 35%, Knox checklist 25%, Apps/A11y 20%, Network 20%, Crypto 10%, Banking 10%. Status credit factors: PASS=1.0, INFO=0.85, WARNING=0.45, CRITICAL=0.0. UNAVAILABLE checks are excluded from the weighted denominator (0 pts) so blocked APIs never masquerade as Pass.",
        "Point Ledger (-pts) & Critical Caps" to "Ledger formula: round((weight × (1 - factor) / totalWeightedMax) × 75), min 2 pts for CRITICAL and 1 pt for WARNING/INFO. Hard caps: 1 CRITICAL → CAP 59%, ≥2 CRITICAL → CAP 45%. Therefore summed -pts may differ from (rawTotalBeforeCap - totalScore) whenever a CAP triggers. Preinstalled system/OEM apps and Smart Switch (easyMover) migrations carry weight=0 (0 pts info).",
        "Score Ranges & Confidence Levels" to "90–100: minimal detected risks; 70–89: moderate tips/notes; 50–69: significant risks or 1 CRITICAL (CAP 59); 0–49: multiple CRITICALs (CAP 45) or severe gaps. Confidence: CONFIRMED (direct flag/cert/bytes), HEURISTIC (pattern — check fpCaveat), UNAVAILABLE (blocked by OS/SELinux). Even 100% NEVER certifies a device as safe.",
        "Why 45% vs 96% differ & restart stability" to "Overview uses a SINGLE source of truth: the last saved full ScanReport stored in Room. Cold start, restarts, or network changes never substitute a partial fast scan (previously fast-init scored only System/Network/Knox without Apps/Crypto/Banking). Before the first scan, Overview shows '—'. Only an explicit rescan can change the saved score (OS patch, new apps, Wi-Fi/VPN change, or Knox checklist).",
        "Which APIs & sources are read?" to "PackageManager / InstallSourceInfo (targeted <queries>, no QUERY_ALL_PACKAGES), AccessibilityManager, DevicePolicyManager, UserManager, ConnectivityManager, LinkProperties, NetworkCapabilities, WifiInfo (no SSID/Location), Settings.Global/Secure, SystemProperties (ro.boot.*), AndroidKeyStore/KeyInfo, SSLContext, loopback TCP 127.0.0.1, and read-only AXML/DEX/ELF/ZIP parsers.",
        "What is UNAVAILABLE without root / Shizuku?" to "Private /data/data/<pkg> storage & SQLite/cache of other apps, SELinux-masked Knox eFuse/TIMA attestation, Play Integrity, live Play Protect state, owning PID of open ports, dynamic Android 11+ wireless-debug ports, and Wi-Fi SSID/BSSID without location permission. All are reported UNAVAILABLE and excluded from the weighted denominator.",
        "Outbound network & privacy" to "Only one user-triggered request exists: manual CISA KEV sync (HTTPS cisa.gov, strict redirect host allowlist, User-Agent TiGuard-LocalScanner/2.1, 12 MB cap, SHA-256). Network and Deep tabs force FLAG_SECURE. Zero telemetry, zero background jobs, zero APK/report uploads.",
        "Deep App Analysis & export" to "10-module static read-only inspection (no DEX/SO execution, no Frida, no pinning bypass, no traffic interception). Zip-bomb caps: 12,000 entries, 192 MB, 45s timeout. JSON/HTML exports redact secrets and APK paths by default."
    ),
    toolsSheetTitle = "Tools & Privacy",
    flagSecureLabel = "Screen protection (FLAG_SECURE)",
    flagSecureDesc = "Blocks screenshots and recent-apps previews. Off by default — enable on your phone (blanks out screen capture / streaming emulators).",
    modulesToggleTitle = "Scan Modules",
    cveDbTitle = "Offline CVE / KEV Database",
    cveSyncButton = "Sync CISA KEV",
    cveImportButton = "Import JSON",
    cveSyncing = "Syncing...",
    cveSyncOkMsg = "Offline CVE / KEV database updated",
    cveSyncErrorMsg = "Could not update CVE database (check connection or file)",
    apkInspectorTitle = "APK / ZIP Inspector",
    apkInspectorDesc = "Pick any archive via SAF without broad storage permissions. Nothing is executed.",
    apkPickButton = "Pick APK / ZIP",
    apkInspectOkMsg = "Archive analyzed locally",
    apkInspectErrorMsg = "Could not analyze selected file",
    wifiSecurityLabel = "Wi-Fi Cipher",
    localPortsLabel = "Loopback Ports",
    cleanLabel = "Clean",
    statusLabel = { status ->
        when (status) {
            CheckStatus.PASS -> "Pass"
            CheckStatus.WARNING -> "Tip"
            CheckStatus.CRITICAL -> "Risk"
            CheckStatus.INFO -> "Info"
            CheckStatus.UNREADABLE -> "Unreadable"
        }
    },
    confidenceLabel = { conf ->
        when (conf) {
            EvidenceConfidence.CONFIRMED -> "Confirmed"
            EvidenceConfidence.HEURISTIC -> "Heuristic"
            EvidenceConfidence.UNAVAILABLE -> "No API"
        }
    },
    scanModeLabel = { mode ->
        when (mode) {
            ScanMode.EMERGENCY -> "Emergency"
            ScanMode.STANDARD -> "Standard"
            ScanMode.DEEP -> "Deep"
        }
    },
    moduleLabel = { id ->
        when (id) {
            "device_system" -> "System & Crypto"
            "knox_audit" -> "Knox & Bootloader"
            "crypto_audit" -> "Crypto & Keystore"
            "banking_audit" -> "Banking Environment"
            "app_permissions" -> "App Permissions"
            "accessibility_audit" -> "Accessibility"
            "network_audit" -> "Network & Ports"
            "apk_structure" -> "Self APK Check"
            "cve_correlation" -> "CVE / KEV DB"
            else -> id
        }
    },
    tabLabel = { tab ->
        when (tab) {
            MainTab.SHIELD -> "Overview"
            MainTab.DEEP -> "Deep"
            MainTab.NETWORK -> "Network"
            MainTab.KNOX -> "Knox"
            MainTab.HISTORY -> "History"
        }
    },
    categoryLabel = { cat ->
        when (cat) {
            CheckCategory.SYSTEM -> "System"
            CheckCategory.ENCRYPTION -> "Keys"
            CheckCategory.BIOMETRICS -> "Biometrics"
            CheckCategory.DEVELOPER -> "Developer"
            CheckCategory.NETWORK -> "Network"
            CheckCategory.APPS -> "Apps"
            CheckCategory.ACCESSIBILITY -> "Accessibility"
            CheckCategory.ARCHIVE -> "APK"
            CheckCategory.CVE -> "CVE"
            CheckCategory.KNOX -> "Knox"
            CheckCategory.CRYPTO -> "Crypto"
            CheckCategory.BANKING -> "Banking"
        }
    },
    checklistCategoryLabel = { cat ->
        when (cat) {
            ChecklistCategory.AUTO_BLOCKER -> "Auto Blocker"
            ChecklistCategory.KNOX_VAULT -> "Knox & Vault"
            ChecklistCategory.ANTI_THEFT -> "Anti-Theft"
            ChecklistCategory.PRIVACY_PERMISSIONS -> "Privacy"
            ChecklistCategory.HARDWARE -> "Hardware"
        }
    },
    checkCopy = { key -> englishCheckCopy(key) },
    scanStageLabel = { stage ->
        when (stage) {
            0 -> "Checking OS & security patch..."
            1 -> "Probing KeyStore & StrongBox..."
            2 -> "Auditing lock screen & biometrics..."
            3 -> "Inspecting ADB, root & verifier..."
            else -> "Analyzing Wi-Fi, VPN & Private DNS..."
        }
    },
    transportLabel = { transport ->
        when (transport) {
            "WIFI" -> "Wi-Fi"
            "CELLULAR" -> "Cellular"
            "ETHERNET" -> "Ethernet"
            "BLUETOOTH" -> "Bluetooth"
            "VPN" -> "VPN"
            else -> "Offline"
        }
    },
    copiedToClipboardMsg = "Copied to clipboard (local)",
    detailsEvidenceButton = "Details & Evidence",
    forensicSheetTitle = "Evidence & Remediation",
    forensicSectionSource = "Module & Source",
    forensicSectionApps = "Affected Apps",
    forensicSectionRisk = "Why It Is a Risk",
    forensicSectionFix = "How to Fix",
    forensicSectionLimits = "Limitations",
    forensicModuleLabel = "Module",
    forensicApiLabel = "API / Key",
    forensicRawLabel = "Raw Value",
    forensicReadMethodLabel = "Read Method",
    forensicIntentLabel = "Intent",
    forensicExpectedLabel = "Expected",
    forensicAdbLabel = "ADB / Shell Command",
    forensicCopyAll = "Copy Details",
    forensicCopyCmd = "Copy",
    forensicShowAll = "Show all",
    forensicShowLess = "Show less",
    forensicOpenApp = "Open App Info",
    forensicNoEvidence = "Extended forensic evidence was not saved for this archived snapshot.",
    filterKnox = "Knox",
    knoxLiveTitle = "Live Platform Check",
    knoxLiveSubtitle = "Actual bootloader properties, MDM admins, profiles & visible Knox packages",
    knoxNotSamsungNote = "Non-Samsung device detected: hardware Samsung Knox (eFuse / Warranty Bit) is not applicable. Showing real bootloader and MDM checks only.",
    knoxRefreshButton = "Refresh",
    knoxManualTitle = "Hardening Checklist (Manual)",
    dynamicColorLabel = "Dynamic Color (Material You)",
    dynamicColorDesc = "On Android 12+ adapts accents to your wallpaper instead of the curated brand palette.",
    reduceTransparencyLabel = "Reduce Transparency",
    reduceTransparencyDesc = "Switches Liquid Glass cards to solid opaque M3 surfaces for max contrast and speed.",
    filterCrypto = "Crypto",
    filterBanking = "Banking",
    pillarCrypto = "Crypto",
    pillarBanking = "Banking",
    ledgerTitle = "Point Ledger",
    ledgerBaseLabel = "Pre-cap",
    ledgerDeductionsLabel = "Total deducted",
    ledgerCapLabel = "Critical cap",
    ledgerFormulaLabel = "Formula",
    ledgerUnavailableTitle = "0 pts — unavailable checks",
    ledgerZeroPtsLabel = "0 pts • unavailable",
    forensicEvidenceTypeLabel = "Evidence type",
    forensicProofLabel = "Proof tag",
    forensicRegressionLabel = "Regression check",
    bankReportOnlyNote = "Build-time setting inside the app itself. Users cannot patch it locally — check for updates or report to the bank/developer.",
    bankDisclaimer = "Local environment assessment only: does not guarantee protection from all attacks or replace bank/exchange-side controls.",
    netCopyReportButton = "Copy network report",
    netExportWarnTitle = "Sensitive network data",
    netExportWarnBody = "The report can include IPv4/IPv6, gateway, DNS, DHCP, and proxy addresses. Avoid sharing these publicly.",
    netExportRedactedBtn = "Redact IP/DNS/Proxy",
    netExportFullBtn = "Include all",
    netDeepDetailsTitle = "Detailed network audit",
    netDeepSectionConn = "1. Active connection",
    netDeepSectionWifi = "2. Wi-Fi (no location perm)",
    netDeepSectionIpDns = "3. IP / Gateway / DNS",
    netDeepSectionVpnProxy = "4. VPN / Proxy / Private DNS",
    netDeepSectionPortsAdb = "5. Loopback ports & ADB",
    netDeepSectionCellTether = "6. Cellular / Tethering",
    netDeepSectionActive = "7. Active connections",
    themeModeTitle = "Theme & App Icon",
    themeModeLabel = { mode ->
        when (mode) {
            ThemeMode.LIGHT -> "Light"
            ThemeMode.DARK -> "Dark"
            ThemeMode.AUTO -> "Auto"
        }
    },
    themeModeHint = "App launcher icon adapts to the active theme (some launchers refresh with a short delay).",
    iconUpdatedHint = "App icon updated — some launchers take a few seconds to refresh the home screen",
    iconUnsupportedHint = "Launcher blocked automatic icon change — app theme is saved",
    iconKeptHint = "App theme updated; current launcher icon kept",
    iconSyncLabel = "Launcher icon sync",
    iconSyncPolicyLabel = { policy ->
        when (policy) {
            IconSyncPolicy.ASK_CONFIRM -> "Ask first"
            IconSyncPolicy.ALWAYS_SWITCH -> "Auto switch"
            IconSyncPolicy.KEEP_CURRENT -> "Keep current"
        }
    },
    iconSwitchDialogTitle = "Switch home screen icon?",
    iconSwitchDialogBody = { targetDark ->
        val variant = if (targetDark) "Dark Shield" else "Light Shield"
        "The app theme is already applied.\n\nSwitch the launcher icon to $variant? Some OEM launchers (One UI, Pixel, HyperOS) take 1–5s to redraw or ignore dynamic alias switches."
    },
    iconSwitchDontAskLabel = "Don't ask again (changeable in Tools)",
    iconSwitchConfirmBtn = "Continue & switch",
    iconSwitchKeepBtn = "Keep current",
    lastScanUnavailable = "Saved report unavailable",
    lastScanLoading = "Loading last report...",
    networkFlagSecureBadge = "FLAG_SECURE active",
    relativeNow = "just now",
    relativeMinAgo = { m -> "${m}m ago" },
    relativeHourAgo = { h -> "${h}h ago" },
    relativeDayAgo = { d -> "${d}d ago" }
)

fun stringsFor(language: AppLanguage): AppStrings =
    if (language.resolved() == AppLanguage.RU) RussianStrings else EnglishStrings

private fun russianCheckCopy(key: String): CheckCopy = when (key) {
    "os_version" -> CheckCopy(
        "Версия Android",
        "Актуальность платформы влияет на изоляцию приложений и защиту ядра.",
        "Поддерживайте обновление One UI и Android до последней доступной версии."
    )
    "security_patch" -> CheckCopy(
        "Патч безопасности",
        "Возраст установленного ежемесячного обновления безопасности Android.",
        "Проверьте «Обновление ПО → Загрузка и установка», если патчу больше 60 дней."
    )
    "screen_lock" -> CheckCopy(
        "Блокировка экрана",
        "Защищённый PIN-код, пароль или графический ключ шифруют данные устройства.",
        "Включите надёжный PIN (от 6 цифр) или буквенно-цифровой пароль."
    )
    "biometrics" -> CheckCopy(
        "Биометрия (Class 3)",
        "Аппаратная проверка готовности ультразвукового сканера отпечатка / биометрии.",
        "Добавьте отпечаток пальца для быстрой и защищённой разблокировки."
    )
    "hardware_keystore" -> CheckCopy(
        "Аппаратный Keystore",
        "Пробная генерация ключа подтверждает работу защищённого аппаратного модуля (TEE).",
        "Ключи шифрования защищены аппаратно от извлечения из памяти."
    )
    "strongbox" -> CheckCopy(
        "Модуль StrongBox",
        "Выделенный чип безопасности (Knox Vault / StrongBox) для криптоключей.",
        "Присутствие выделенного чипа резко повышает стойкость к физическим атакам."
    )
    "verified_boot" -> CheckCopy(
        "Целостность загрузки",
        "Проверка тегов сборки и состояния Verified Boot / блокировки загрузчика.",
        "Для максимальной защиты загрузчик должен оставаться заблокированным (green)."
    )
    "root_check" -> CheckCopy(
        "Проверка root-признаков",
        "Поиск типичных бинарников su и модификаций системного окружения.",
        "При обнаружении root важные банковские и Knox-функции могут быть ослаблены."
    )
    "dev_options" -> CheckCopy(
        "Параметры разработчика",
        "Включённый режим разработчика расширяет поверхность локальной атаки.",
        "Отключите «Параметры разработчика», если не занимаетесь отладкой приложений."
    )
    "usb_debugging" -> CheckCopy(
        "Отладка по USB (ADB)",
        "Позволяет подключать смартфон к ПК для выполнения привилегированных команд.",
        "Обязательно выключите отладку по USB для защиты данных при подключении кабелей."
    )
    "wifi_debugging" -> CheckCopy(
        "Беспроводная отладка",
        "Разрешает ADB-подключение по локальной Wi-Fi сети.",
        "Отключайте сразу после использования, особенно вне домашней сети."
    )
    "package_verifier" -> CheckCopy(
        "Проверка приложений (Play Protect)",
        "Системный флаг контроля установки потенциально опасных APK-файлов.",
        "Держите проверку приложений включённой для защиты от вредоносных пакетов."
    )
    "stay_awake" -> CheckCopy(
        "Не выключать экран при зарядке",
        "Оставляет экран разблокированным, пока устройство подключено к питанию.",
        "Отключите опцию, чтобы устройство не оставалось открытым на зарядке."
    )
    "net_connection" -> CheckCopy(
        "Активное подключение",
        "Проверка доступности интернета и отсутствия перехвата Captive Portal.",
        "Будьте осторожны в публичных Wi-Fi сетях со страницей входа."
    )
    "net_vpn" -> CheckCopy(
        "VPN-защита",
        "Шифрованный туннель скрывает трафик от провайдера и открытых Wi-Fi сетей.",
        "Используйте проверенный VPN в кафе, отелях, аэропортах и общественных сетях."
    )
    "net_private_dns" -> CheckCopy(
        "Private DNS (DNS-over-TLS)",
        "Шифрует DNS-запросы, защищая историю посещённых доменов от подмены.",
        "Укажите надёжный DoT-сервер (например, dns.adguard-dns.com или one.one.one.one)."
    )
    "net_proxy" -> CheckCopy(
        "HTTP-прокси",
        "Обнаружение настроенного системного прокси-сервера, способного читать трафик.",
        "Если вы не настраивали прокси вручную, немедленно удалите его в параметрах сети."
    )
    "device_env" -> CheckCopy(
        "Среда выполнения",
        "Идентификация модели устройства и признак запуска в эмуляторе.",
        "Используется для прозрачности диагностики без скрытой подмены данных."
    )
    "selinux_status" -> CheckCopy(
        "Статус SELinux",
        "Принудительная изоляция процессов Android (enforcing vs permissive).",
        "На Android 10+ прямое чтение часто закрыто песочницей — это норма."
    )
    "storage_encryption" -> CheckCopy(
        "Шифрование хранилища",
        "Проверка активного пофайлового шифрования пользовательских данных (FBE).",
        "Для защиты ключей держите надёжный PIN-код или пароль экрана."
    )
    "frida_check" -> CheckCopy(
        "Индикаторы Frida / перехвата",
        "Эвристика по карте памяти процесса и локальным портам 27042/27043.",
        "Сигнал возможной отладки/инструментации; проверьте запущенные инструменты."
    )
    "apps_risky_combos" -> CheckCopy(
        "Комбинации прав приложений",
        "Статистически рискованные пары: SMS+интернет, Accessibility+интернет, Admin+sideload, Overlay+личные права.",
        "Проверьте перечисленные приложения и отзовите лишние разрешения в настройках."
    )
    "apps_sideloaded" -> CheckCopy(
        "Приложения вне магазинов",
        "Приложения, установленные не из Google Play / Galaxy Store (из видимых через <queries>).",
        "Убедитесь, что вы доверяете источнику каждого APK-файла."
    )
    "apps_device_admin" -> CheckCopy(
        "Администраторы устройства",
        "Несистемные приложения с правами Device Admin, способные затруднить удаление.",
        "Оставьте права администратора только доверенным корпоративным или антивор-сервисам."
    )
    "apps_remote_access" -> CheckCopy(
        "Удалённый доступ",
        "Поиск популярных программ удалённого управления (AnyDesk, TeamViewer, RustDesk и др.).",
        "Если вы не ставили их сами, удалите — мошенники часто используют их для перехвата экрана."
    )
    "apps_hidden_launcher" -> CheckCopy(
        "Приложения без иконки",
        "Видимые пользовательские пакеты без ярлыка в меню (плагины и помощники тоже сюда попадают).",
        "Просмотрите список в настройках и удалите незнакомые утилиты."
    )
    "apps_system_spoof" -> CheckCopy(
        "Маскировка под системную службу",
        "Пакет с FLAG_SYSTEM или system sharedUserId без платформенной подписи и OEM-происхождения.",
        "Срочно проверьте список приложений и удалите незнакомый пакет."
    )
    "apps_system_services" -> CheckCopy(
        "Системные службы (0 баллов)",
        "Информационный список легитимных системных и OEM-служб — не влияет на риск-скор.",
        "Действий не требуется."
    )
    "a11y_abuse" -> CheckCopy(
        "Службы Accessibility",
        "Сторонние службы специальных возможностей вне белого списка TalkBack/менеджеров паролей.",
        "Accessibility даёт чтение экрана и клики — оставьте только действительно нужные службы."
    )
    "a11y_trusted_review" -> CheckCopy(
        "Разрешённые Accessibility",
        "Обнаружены известные легитимные помощники или менеджеры паролей.",
        "Они не помечены как риск, но периодически проверяйте список активных служб."
    )
    "net_wifi_security" -> CheckCopy(
        "Шифрование Wi-Fi",
        "Тип защиты текущей сети (WPA3/WPA2/OWE/Open/WEP). SSID намеренно не считывается.",
        "Избегайте открытых (OPEN) и устаревших WEP-сетей без активного VPN."
    )
    "net_local_ports" -> CheckCopy(
        "Открытые порты localhost",
        "Бережная проверка 127.0.0.1 на порты отладки/прокси (5555, 27042, 8080, 22, 23).",
        "Если открыт порт 5555 (ADB) или 27042 (Frida), отключите отладку по сети."
    )
    "apk_self_structure" -> CheckCopy(
        "Структура и целостность APK",
        "Самопроверка собственного пакета: magic bytes, лимиты zip-bomb и энтропия Шеннона.",
        "При аномалиях переустановите приложение из доверенного источника."
    )
    "app_self_hardening" -> CheckCopy(
        "Самозащита сканера",
        "Проверка флагов отладки, запрета резервных копий и открытого HTTP-трафика.",
        "Локальные отчёты не отправляются в облако. FLAG_SECURE можно включить в «Инструментах»."
    )
    "cve_patch_correlation" -> CheckCopy(
        "Корреляция CVE / KEV (патч)",
        "Сравнение даты патча безопасности Android с локальной SQLite-базой бюллетеней и CISA KEV.",
        "Установите последнее обновление ПО, если патч старее найденных бюллетеней."
    )
    "cve_heuristic_notes" -> CheckCopy(
        "Эвристические совпадения CVE",
        "Уязвимости, сопоставленные только по диапазону SDK (без точной даты фикса OEM).",
        "Проверьте заметки к обновлению производителя — это предположение, а не факт."
    )
    "knox_warranty_bit" -> CheckCopy(
        "Knox Warranty Bit (eFuse)",
        "Проверка аппаратного бита целостности Samsung Knox. На не-Samsung — не применимо; при SELinux-блокировке честно показывается «Недоступно».",
        "На Samsung проверьте вручную: Сведения о телефоне → Сведения о ПО → Версия Knox."
    )
    "knox_bootloader_integrity" -> CheckCopy(
        "Загрузчик / vbmeta / OEM Unlock",
        "Чтение ro.boot.flash.locked, ro.boot.vbmeta.device_state, ro.boot.veritymode и oem_unlock_allowed.",
        "Выключите «Разблокировка загрузчика OEM» в параметрах разработчика и держите загрузчик заблокированным."
    )
    "knox_mdm_profiles" -> CheckCopy(
        "MDM, профили и Защищённая папка",
        "Живой опрос DevicePolicyManager, UserManager и CrossProfileApps на предмет администраторов и профилей.",
        "Отключите незнакомых администраторов устройства в настройках безопасности."
    )
    "knox_components_visibility" -> CheckCopy(
        "Системные пакеты Samsung Knox",
        "Целевая проверка видимости пакетов Knox через <queries> (без QUERY_ALL_PACKAGES).",
        "Часть пакетов может скрываться правилами видимости Android 11+ — это не означает их удаление."
    )
    "net_adb_wireless" -> CheckCopy(
        "Беспроводная отладка / ADB TCP",
        "Проверка Settings.Global(adb_wifi_enabled/wifi_debug_enabled), service.adb.tcp.port и loopback 127.0.0.1:5555.",
        "Выключите «Беспроводную отладку», отзовите разрешения и выполните adb disconnect && adb usb."
    )
    "net_tethering_hotspot" -> CheckCopy(
        "Точка доступа / Tethering",
        "Эвристика по именам сетевых интерфейсов (ap/swlan/rndis/usb/bt-pan/p2p).",
        "Отключайте точку доступа и модем, когда они не нужны."
    )
    "net_cellular_hardening" -> CheckCopy(
        "Мобильная сеть / 2G / Data Saver",
        "Проверка поколения сети (если доступно), роуминга, режима полёта и экономии трафика.",
        "По возможности отключите 2G в настройках SIM/мобильной сети."
    )
    "net_active_connections" -> CheckCopy(
        "Активные соединения (чужие UID)",
        "Перечисление чужих TCP/UDP-сокетов и /proc/net/tcp запрещено SELinux без root/Usage Access.",
        "Используйте встроенный VPN/фаервол для контроля соединений приложений."
    )
    "crypto_keystore_level" -> CheckCopy(
        "Уровень аппаратной защиты Keystore",
        "Тестовый неэкспортируемый ключ AES-256-GCM в AndroidKeyStore (проверяет StrongBox / TEE / Software).",
        "Keystore защищает от извлечения ключа, но не от вызова хуком (Frida) внутри процесса."
    )
    "crypto_rng_provider" -> CheckCopy(
        "Провайдер SecureRandom",
        "Проверка стандартного генератора случайных чисел ОС (исключение устаревшего SHA1PRNG).",
        "Приложения должны использовать SecureRandom() без фиксированного seed."
    )
    "crypto_tls_defaults" -> CheckCopy(
        "Параметры TLS по умолчанию",
        "Инспекция defaultSSLParameters (TLS 1.3/1.2 vs TLS 1.0/1.1 и слабые шифры RC4/DES/NULL).",
        "Обновляйте Android и Google Play System Update для актуального Conscrypt."
    )
    "crypto_self_hardening" -> CheckCopy(
        "Харденинг Ti Guard (флаги)",
        "Проверка allowBackup, usesCleartextTraffic и debuggable у самого приложения.",
        "Параметр сборки приложения — в релизе должны быть false."
    )
    "apps_migration_info" -> CheckCopy(
        "Перенос OEM / Smart Switch (инфо)",
        "Приложения, восстановленные через Smart Switch (com.sec.android.easyMover) или аналогичные утилиты миграции OEM. 0 штрафных баллов; опасные комбинации прав всё равно проверяются.",
        "Проверьте список только если не пользовались переносом данных с прошлого устройства."
    )
    "crypto_static_dex_markers" -> CheckCopy(
        "Статические крипто-маркеры в APK (эвристика)",
        "Ограниченное чтение строк .dex и network_security_config.xml без запуска кода.",
        "Невозможно исправить локально: проверьте обновления или сообщите разработчику."
    )
    "bank_inventory" -> CheckCopy(
        "Обнаруженные банки / биржи (эвристика)",
        "Локальный поиск финансовых приложений по ключевым словам без отправки списка наружу.",
        "Используйте только официальные магазины приложений (Play / Galaxy Store)."
    )
    "bank_apk_integrity" -> CheckCopy(
        "Целостность и подпись банковских APK",
        "Локальное чтение SHA-256 сертификата, схемы подписи, источника установки и debuggable.",
        "При sideload или подозрении на подмену переустановите из официального магазина."
    )
    "bank_root_tamper_env" -> CheckCopy(
        "Среда: root / хуки / Play Integrity",
        "Локальные индикаторы su, Magisk/LSPosed, test-keys, отладчика и /proc/self/maps. Play Integrity честно UNAVAILABLE.",
        "Используйте неподдельную подписанную прошивку для банков и бирж."
    )
    "bank_overlay_a11y" -> CheckCopy(
        "Overlay и Accessibility при наличии банков",
        "Перекрёстная проверка активных служб Accessibility, которые могут читать экран или имитировать клики.",
        "Оставьте включёнными только доверенные службы специальных возможностей."
    )
    "bank_hardening_flags" -> CheckCopy(
        "Флаги сборки банковских приложений",
        "Проверка allowBackup, usesCleartextTraffic и debuggable у найденных финансовых приложений.",
        "Пользователь не может исправить локально — сообщите в банк/обновите приложение."
    )
    else -> CheckCopy(key, "Системная проверка устройства.", "Проверьте настройки безопасности.")
}

private fun englishCheckCopy(key: String): CheckCopy = when (key) {
    "os_version" -> CheckCopy(
        "Android Version",
        "Current OS generation governs app sandboxing and kernel hardening.",
        "Keep One UI and Android updated to the latest available release."
    )
    "security_patch" -> CheckCopy(
        "Security Patch Level",
        "Age of the installed monthly Android security bulletin.",
        "Check Software Update if the patch is older than 60 days."
    )
    "screen_lock" -> CheckCopy(
        "Screen Lock",
        "A secure PIN, password, or pattern protects device encryption keys.",
        "Enable a strong 6+ digit PIN or alphanumeric password."
    )
    "biometrics" -> CheckCopy(
        "Biometrics (Class 3)",
        "Verifies strong hardware biometric readiness and enrollment.",
        "Enroll a fingerprint for fast hardware-backed authentication."
    )
    "hardware_keystore" -> CheckCopy(
        "Hardware Keystore",
        "Creates an ephemeral test key to confirm TEE hardware protection.",
        "Cryptographic keys stay isolated from regular Android memory."
    )
    "strongbox" -> CheckCopy(
        "StrongBox Module",
        "Checks for a dedicated tamper-resistant chip (Knox Vault / StrongBox).",
        "A dedicated secure element boosts resilience against physical attacks."
    )
    "verified_boot" -> CheckCopy(
        "Verified Boot & Build",
        "Inspects build tags and read-only Verified Boot / bootloader lock state.",
        "Bootloader should remain locked (green) for full platform integrity."
    )
    "root_check" -> CheckCopy(
        "Root Indicators",
        "Checks common su paths and modified system environment markers.",
        "Rooted environments weaken Knox isolation and sensitive app protections."
    )
    "dev_options" -> CheckCopy(
        "Developer Options",
        "Enabled developer tools expand the local attack surface.",
        "Turn off Developer Options when not actively debugging apps."
    )
    "usb_debugging" -> CheckCopy(
        "USB Debugging (ADB)",
        "Allows privileged shell access over USB cables.",
        "Disable USB debugging to protect against untrusted chargers or PCs."
    )
    "wifi_debugging" -> CheckCopy(
        "Wireless Debugging",
        "Allows ADB connections over local Wi-Fi.",
        "Turn it off right after debugging, especially on shared networks."
    )
    "package_verifier" -> CheckCopy(
        "Package Verifier (Play Protect)",
        "System setting that scans newly installed APKs for known threats.",
        "Keep package verification enabled to block harmful installs."
    )
    "stay_awake" -> CheckCopy(
        "Stay Awake on Charge",
        "Keeps the screen unlocked whenever the phone is charging.",
        "Disable this option so your phone locks automatically while charging."
    )
    "net_connection" -> CheckCopy(
        "Connection Integrity",
        "Checks active internet validation and captive portal interception.",
        "Use caution on public Wi-Fi hotspots requiring sign-in pages."
    )
    "net_vpn" -> CheckCopy(
        "VPN Protection",
        "Encrypted tunnel shields traffic on public Wi-Fi and untrusted ISPs.",
        "Enable a trusted VPN on café, hotel, airport, or shared networks."
    )
    "net_private_dns" -> CheckCopy(
        "Private DNS (DNS-over-TLS)",
        "Encrypts DNS lookups to prevent spoofing and eavesdropping.",
        "Set a strict DoT provider (e.g., dns.adguard-dns.com or one.one.one.one)."
    )
    "net_proxy" -> CheckCopy(
        "HTTP Proxy",
        "Detects a configured system proxy capable of relaying or inspecting traffic.",
        "Remove any proxy server you did not configure yourself."
    )
    "device_env" -> CheckCopy(
        "Runtime Environment",
        "Identifies device hardware model and emulator detection state.",
        "Shown transparently so diagnostics reflect the real execution environment."
    )
    "selinux_status" -> CheckCopy(
        "SELinux Status",
        "Mandatory process isolation mode (enforcing vs permissive).",
        "Direct reads are commonly sandboxed on Android 10+ — this is expected."
    )
    "storage_encryption" -> CheckCopy(
        "Storage Encryption",
        "Checks active File-Based Encryption (FBE) protecting user data.",
        "Pair FBE with a strong PIN or alphanumeric screen lock."
    )
    "frida_check" -> CheckCopy(
        "Frida / Hooking Signals",
        "Heuristic check across process memory maps and loopback ports 27042/27043.",
        "Signals active instrumentation; inspect debugging tools if unexpected."
    )
    "apps_risky_combos" -> CheckCopy(
        "Risky Permission Combos",
        "Flags combinations like SMS+Internet, Accessibility+Internet, Admin+Sideload, Overlay+Sensitive.",
        "Review listed apps and revoke unnecessary permissions in Settings."
    )
    "apps_sideloaded" -> CheckCopy(
        "Sideloaded Apps",
        "Visible apps installed outside Google Play / Galaxy Store (via <queries>).",
        "Verify you trust the source of every sideloaded APK."
    )
    "apps_device_admin" -> CheckCopy(
        "Active Device Admins",
        "Non-system apps granted Device Administrator privileges.",
        "Keep Device Admin enabled only for trusted enterprise or anti-theft tools."
    )
    "apps_remote_access" -> CheckCopy(
        "Remote-Access Apps",
        "Detects common remote-control apps (AnyDesk, TeamViewer, RustDesk, etc.).",
        "Uninstall if unexpected — scammers often abuse remote-control apps."
    )
    "apps_hidden_launcher" -> CheckCopy(
        "Hidden-Icon Apps",
        "Visible user apps without a launcher icon (plugins and helpers can be benign).",
        "Audit your app list in Settings and remove unfamiliar packages."
    )
    "apps_system_spoof" -> CheckCopy(
        "System Service Masquerade",
        "Package claiming FLAG_SYSTEM or system sharedUserId without platform signature/OEM provenance.",
        "Inspect flagged packages immediately and uninstall unfamiliar apps."
    )
    "apps_system_services" -> CheckCopy(
        "System Services (0 pts)",
        "Informational list of legitimate system and OEM services — deducts 0 penalty points.",
        "No action required."
    )
    "a11y_abuse" -> CheckCopy(
        "Accessibility Abuse Check",
        "Enabled third-party Accessibility Services outside known assistive/password tools.",
        "Accessibility can read screen content and tap UI — disable unknown services."
    )
    "a11y_trusted_review" -> CheckCopy(
        "Allowed Assistive Services",
        "Known assistive tools or password managers using Accessibility.",
        "Excluded from risk alerts, but review active services periodically."
    )
    "net_wifi_security" -> CheckCopy(
        "Wi-Fi Encryption",
        "Active Wi-Fi cipher (WPA3/WPA2/OWE/Open/WEP). SSID is intentionally unread.",
        "Avoid OPEN or WEP networks unless protected by a trusted VPN."
    )
    "net_local_ports" -> CheckCopy(
        "Localhost TCP Ports",
        "Gentle 127.0.0.1 check for debug/hook ports (5555, 27042, 8080, 22, 23).",
        "Disable wireless debugging if port 5555 or instrumentation ports are open."
    )
    "apk_self_structure" -> CheckCopy(
        "Self APK Structure",
        "Inspects own archive for magic bytes, zip-bomb ratios, and Shannon entropy.",
        "Reinstall from a trusted store if integrity anomalies appear."
    )
    "app_self_hardening" -> CheckCopy(
        "Scanner Self-Hardening",
        "Confirms backup disabled, cleartext blocked, and FLAG_SECURE support.",
        "Local reports never leave the device."
    )
    "cve_patch_correlation" -> CheckCopy(
        "CVE / KEV Patch Correlation",
        "Matches Android security patch date against local SQLite Bulletin / CISA KEV DB.",
        "Install the latest system update if your patch lags behind listed fixes."
    )
    "cve_heuristic_notes" -> CheckCopy(
        "Heuristic CVE Notes",
        "Advisories matched solely by SDK range without exact OEM fix date.",
        "Verify vendor patch notes — shown as a hypothesis, not a confirmed flaw."
    )
    "knox_warranty_bit" -> CheckCopy(
        "Knox Warranty Bit (eFuse)",
        "Inspects Samsung Knox integrity bit. Reports N/A on non-Samsung devices and Unavailable when masked by SELinux.",
        "On Samsung, check manually: About phone → Software information → Knox version."
    )
    "knox_bootloader_integrity" -> CheckCopy(
        "Bootloader / vbmeta / OEM Unlock",
        "Reads ro.boot.flash.locked, ro.boot.vbmeta.device_state, ro.boot.veritymode, and oem_unlock_allowed.",
        "Turn off OEM unlocking in Developer options and keep the bootloader locked."
    )
    "knox_mdm_profiles" -> CheckCopy(
        "MDM, Profiles & Secure Folder",
        "Live check of DevicePolicyManager, UserManager, and CrossProfileApps for admins and managed profiles.",
        "Revoke any unfamiliar Device Admin app inside Security settings."
    )
    "knox_components_visibility" -> CheckCopy(
        "Samsung Knox System Packages",
        "Targeted package visibility check via <queries> (no QUERY_ALL_PACKAGES).",
        "Some Knox packages may be hidden by Android 11+ package visibility rules."
    )
    "net_adb_wireless" -> CheckCopy(
        "Wireless Debugging / ADB TCP",
        "Checks Settings.Global(adb_wifi_enabled/wifi_debug_enabled), service.adb.tcp.port, and 127.0.0.1:5555.",
        "Disable Wireless debugging, revoke authorizations, and run adb disconnect && adb usb."
    )
    "net_tethering_hotspot" -> CheckCopy(
        "Hotspot / Tethering",
        "Interface-prefix heuristic (ap/swlan/rndis/usb/bt-pan/p2p).",
        "Disable hotspot and tethering when not actively needed."
    )
    "net_cellular_hardening" -> CheckCopy(
        "Cellular / 2G / Data Saver",
        "Checks cellular generation (when visible), roaming, airplane mode, and background restriction.",
        "Disable 2G in SIM/mobile network settings when supported."
    )
    "net_active_connections" -> CheckCopy(
        "Active Connections (foreign UIDs)",
        "Enumerating foreign TCP/UDP sockets and /proc/net/tcp is blocked by SELinux without root/Usage Access.",
        "Use an on-device VPN firewall for per-app live traffic visibility."
    )
    "crypto_keystore_level" -> CheckCopy(
        "Android Keystore Hardware Level",
        "Ephemeral AES-256-GCM key probe in AndroidKeyStore (reports StrongBox / TEE / Software).",
        "Keystore enforces non-extractability, not non-usability if the app process is hooked."
    )
    "crypto_rng_provider" -> CheckCopy(
        "SecureRandom Provider",
        "Checks default OS CSPRNG provider and excludes legacy SHA1PRNG.",
        "Apps should call default SecureRandom() with no fixed seed."
    )
    "crypto_tls_defaults" -> CheckCopy(
        "Default TLS Protocol & Ciphers",
        "Inspects SSLContext.getDefault().defaultSSLParameters (TLS 1.3/1.2 vs legacy protocols/ciphers).",
        "Install Android & Google Play System Updates to keep Conscrypt current."
    )
    "crypto_self_hardening" -> CheckCopy(
        "Ti Guard Hardening Flags",
        "Checks allowBackup, usesCleartextTraffic, and debuggable on this app.",
        "Build-time manifest flags — release builds should keep all three false."
    )
    "apps_migration_info" -> CheckCopy(
        "OEM Migration / Smart Switch (Info)",
        "Apps restored via Smart Switch (com.sec.android.easyMover) or OEM transfer tools. 0 penalty points; dangerous permission combos are still inspected.",
        "Review only if you did not migrate data from a previous phone."
    )
    "crypto_static_dex_markers" -> CheckCopy(
        "APK Static Crypto Markers (Heuristic)",
        "Bounded read-only scan of .dex and network_security_config.xml without executing code.",
        "Cannot be fixed locally: check app updates or report to the developer."
    )
    "bank_inventory" -> CheckCopy(
        "Detected Banking / Exchange Apps (Heuristic)",
        "Local keyword scan for finance/exchange apps — never leaves the device.",
        "Install banking apps strictly from official app stores."
    )
    "bank_apk_integrity" -> CheckCopy(
        "Banking APK Integrity & Signature",
        "Reads signing SHA-256 digest, signing scheme, installer source, and debuggable flag locally.",
        "Reinstall from an official store if sideloaded or suspicious."
    )
    "bank_root_tamper_env" -> CheckCopy(
        "Environment: Root / Hooks / Play Integrity",
        "Local indicators (su, Magisk/LSPosed, test-keys, debugger, /proc/self/maps). Play Integrity is honestly UNAVAILABLE.",
        "Use an unmodified signed OS image for banking and exchange apps."
    )
    "bank_overlay_a11y" -> CheckCopy(
        "Overlay & Accessibility Exposure",
        "Cross-checks active Accessibility services alongside detected financial apps.",
        "Keep only trusted Accessibility services enabled."
    )
    "bank_hardening_flags" -> CheckCopy(
        "Banking App Hardening Flags",
        "Checks allowBackup, usesCleartextTraffic, and debuggable on matched financial apps.",
        "Users cannot patch these locally — report to the bank or update the app."
    )
    else -> CheckCopy(key, "Device security diagnostic.", "Review your device security settings.")
}
