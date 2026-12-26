package com.example.data

import com.example.model.ChecklistCategory
import com.example.model.ChecklistItemDef
import com.example.model.SettingsTarget

object KnoxChecklistCatalog {
    val items: List<ChecklistItemDef> = listOf(
        // Auto Blocker
        ChecklistItemDef(
            key = "ab_enable",
            category = ChecklistCategory.AUTO_BLOCKER,
            weight = 12,
            settingsTarget = SettingsTarget.SECURITY_SETTINGS,
            titleRu = "Включить Auto Blocker",
            titleEn = "Enable Auto Blocker",
            pathRu = "Настройки → Безопасность и конфиденциальность → Автоблокировка",
            pathEn = "Settings → Security and privacy → Auto Blocker",
            descRu = "Блокирует установку APK из неизвестных источников, вредоносные команды по USB и проверяет приложения.",
            descEn = "Blocks sideloaded APKs, malicious USB commands, and enforces app security checks."
        ),
        ChecklistItemDef(
            key = "ab_max_restrictions",
            category = ChecklistCategory.AUTO_BLOCKER,
            weight = 10,
            settingsTarget = SettingsTarget.SECURITY_SETTINGS,
            titleRu = "Максимальные ограничения",
            titleEn = "Maximum Restrictions",
            pathRu = "Автоблокировка → Максимальные ограничения",
            pathEn = "Auto Blocker → Maximum restrictions",
            descRu = "Отключает автозагрузку вложений, убирает метаданные локации при отправке фото и блокирует опасные ссылки.",
            descEn = "Hardens messaging, removes location metadata when sharing photos, and blocks 2G/unsafe links."
        ),
        ChecklistItemDef(
            key = "ab_usb_commands",
            category = ChecklistCategory.AUTO_BLOCKER,
            weight = 8,
            settingsTarget = SettingsTarget.SECURITY_SETTINGS,
            titleRu = "Блокировка команд по кабелю USB",
            titleEn = "Block USB Cable Commands",
            pathRu = "Автоблокировка → Блокировать команды по кабелю USB",
            pathEn = "Auto Blocker → Block commands by USB cable",
            descRu = "Защищает S25 Ultra от juice-jacking атак при зарядке в публичных местах и на чужих ПК.",
            descEn = "Protects against juice-jacking attacks on public chargers or untrusted computers."
        ),

        // Knox Vault & Secure Folder
        ChecklistItemDef(
            key = "knox_secure_folder",
            category = ChecklistCategory.KNOX_VAULT,
            weight = 12,
            settingsTarget = SettingsTarget.SECURITY_SETTINGS,
            titleRu = "Настроить Папку Knox (Secure Folder)",
            titleEn = "Set up Secure Folder (Knox)",
            pathRu = "Безопасность → Доп. настройки безопасности → Папка Knox",
            pathEn = "Security → More security settings → Secure Folder",
            descRu = "Изолированный зашифрованный контейнер для банковских приложений, документов и личных фото.",
            descEn = "Hardware-isolated encrypted vault for banking apps, IDs, and private photos."
        ),
        ChecklistItemDef(
            key = "knox_encrypt_folder",
            category = ChecklistCategory.KNOX_VAULT,
            weight = 6,
            settingsTarget = SettingsTarget.SECURITY_SETTINGS,
            titleRu = "Скрыть и зашифровать Папку Knox",
            titleEn = "Hide & Lock Secure Folder",
            pathRu = "Папка Knox → Настройки → Автоблокировка при выкл. экрана",
            pathEn = "Secure Folder → Settings → Auto lock when screen turns off",
            descRu = "Скройте иконку с главного экрана и включите мгновенную блокировку контейнера.",
            descEn = "Hide the launcher icon and enforce instant locking when the screen turns off."
        ),
        ChecklistItemDef(
            key = "knox_passkeys",
            category = ChecklistCategory.KNOX_VAULT,
            weight = 8,
            settingsTarget = SettingsTarget.SECURITY_SETTINGS,
            titleRu = "Ключи доступа (Passkeys) в Samsung Pass",
            titleEn = "Passkeys in Knox Vault / Samsung Pass",
            pathRu = "Безопасность → Доп. настройки → Samsung Pass",
            pathEn = "Security → More security settings → Samsung Pass",
            descRu = "Хранит биометрические ключи входа в аппаратном чипе Knox Vault вместо обычных паролей.",
            descEn = "Stores phishing-resistant passkeys inside the isolated Knox Vault hardware chip."
        ),

        // Anti-Theft
        ChecklistItemDef(
            key = "theft_detection",
            category = ChecklistCategory.ANTI_THEFT,
            weight = 10,
            settingsTarget = SettingsTarget.SECURITY_SETTINGS,
            titleRu = "Защита от кражи (Theft Detection Lock)",
            titleEn = "Theft Detection Lock",
            pathRu = "Безопасность → Защита утерянного устройства → Защита от кражи",
            pathEn = "Security → Lost device protection → Theft protection",
            descRu = "Автоматически блокирует экран при резком вырывании смартфона из рук и при уходе в офлайн.",
            descEn = "Auto-locks the display if snatched or taken offline for an extended period."
        ),
        ChecklistItemDef(
            key = "theft_find_offline",
            category = ChecklistCategory.ANTI_THEFT,
            weight = 8,
            settingsTarget = SettingsTarget.SECURITY_SETTINGS,
            titleRu = "Поиск офлайн и защита выключения",
            titleEn = "Offline Finding & Power-off Lock",
            pathRu = "Безопасность → Защита утерянного устройства → Find My Mobile",
            pathEn = "Security → Lost device protection → Find My Mobile",
            descRu = "Требует PIN/отпечаток для выключения телефона и позволяет находить его без сети.",
            descEn = "Requires biometric/PIN to power off and enables encrypted offline location beacons."
        ),
        ChecklistItemDef(
            key = "theft_auto_factory_reset",
            category = ChecklistCategory.ANTI_THEFT,
            weight = 6,
            settingsTarget = SettingsTarget.SECURITY_SETTINGS,
            titleRu = "Блокировка сети и защиты настроек",
            titleEn = "Lock Network & Security (Quick Panel)",
            pathRu = "Экран блокировки → Параметры защитной блокировки",
            pathEn = "Lock screen → Secure lock settings",
            descRu = "Включите «Блокировать сеть и безопасность», чтобы вор не смог включить авиарежим.",
            descEn = "Prevents toggling airplane mode, Wi-Fi, or mobile data from the locked screen."
        ),

        // Privacy & Permissions
        ChecklistItemDef(
            key = "priv_camera_mic_access",
            category = ChecklistCategory.PRIVACY_PERMISSIONS,
            weight = 6,
            settingsTarget = SettingsTarget.PRIVACY_SETTINGS,
            titleRu = "Аудит разрешений камеры и микрофона",
            titleEn = "Review Camera & Mic Permissions",
            pathRu = "Безопасность → Диспетчер разрешений",
            pathEn = "Security → Permission manager",
            descRu = "Оставьте доступ «Только при использовании» и проверьте панель использования за 24 часа.",
            descEn = "Restrict sensitive access to 'While using app' and audit the 24-hour privacy dashboard."
        ),
        ChecklistItemDef(
            key = "priv_clipboard_alert",
            category = ChecklistCategory.PRIVACY_PERMISSIONS,
            weight = 4,
            settingsTarget = SettingsTarget.PRIVACY_SETTINGS,
            titleRu = "Оповещение о чтении буфера обмена",
            titleEn = "Alert When Clipboard Accessed",
            pathRu = "Безопасность → Доп. настройки конфиденциальности",
            pathEn = "Security → More privacy settings",
            descRu = "Показывает уведомление, если приложение читает скопированные пароли или номера карт.",
            descEn = "Notifies you whenever an app peeks at passwords or card numbers in the clipboard."
        ),
        ChecklistItemDef(
            key = "priv_lockscreen_notifs",
            category = ChecklistCategory.PRIVACY_PERMISSIONS,
            weight = 6,
            settingsTarget = SettingsTarget.APP_NOTIFICATIONS,
            titleRu = "Скрыть содержимое уведомлений",
            titleEn = "Hide Sensitive Lockscreen Content",
            pathRu = "Уведомления → Уведомления на экране блокировки",
            pathEn = "Notifications → Lock screen notifications",
            descRu = "Скрывает SMS-коды подтверждения и сообщения на заблокированном дисплее.",
            descEn = "Hides one-time codes and message previews until the screen is unlocked."
        ),

        // Hardware
        ChecklistItemDef(
            key = "hw_sim_pin",
            category = ChecklistCategory.HARDWARE,
            weight = 6,
            settingsTarget = SettingsTarget.SECURITY_SETTINGS,
            titleRu = "PIN-код на SIM / eSIM",
            titleEn = "SIM / eSIM PIN Lock",
            pathRu = "Безопасность → Доп. настройки безопасности → Блокировка SIM",
            pathEn = "Security → More security settings → SIM card security",
            descRu = "Не позволит перехватить SMS-коды банков, если SIM-карту переставят в другой телефон.",
            descEn = "Stops attackers from hijacking bank SMS codes by moving your SIM card."
        ),
        ChecklistItemDef(
            key = "hw_maintenance_mode",
            category = ChecklistCategory.HARDWARE,
            weight = 4,
            settingsTarget = SettingsTarget.GENERAL_SETTINGS,
            titleRu = "Проверить режим обслуживания (Maintenance)",
            titleEn = "Know Maintenance Mode (Repair)",
            pathRu = "Обслуживание устройства → Режим обслуживания",
            pathEn = "Device care → Maintenance mode",
            descRu = "Перед сдачей S25 Ultra в сервис всегда включайте изоляцию личных файлов и аккаунтов.",
            descEn = "Always enable Maintenance Mode before handing your phone in for repair."
        )
    )
}
