package com.example.scanner

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.provider.Settings
import android.telephony.TelephonyManager
import androidx.core.content.ContextCompat
import com.example.model.AuditCheckItem
import com.example.model.CheckCategory
import com.example.model.CheckStatus
import com.example.model.EvidenceConfidence
import com.example.model.FindingEvidence
import com.example.model.NetworkSnapshot
import com.example.model.SettingsTarget
import com.example.util.SettingsNavigator
import java.net.Inet4Address
import java.net.Inet6Address

/**
 * Modular local-only network forensic collectors and report formatter.
 * Strictly zero extra permissions, zero LAN/external probing, zero telemetry.
 */
object NetworkDeepScanners {

    fun frequencyToWifiChannel(freqMhz: Int?): Int? = when {
        freqMhz == null || freqMhz <= 0 -> null
        freqMhz == 2484 -> 14
        freqMhz in 2412..2472 -> (freqMhz - 2407) / 5
        freqMhz in 5160..5885 -> (freqMhz - 5000) / 5
        freqMhz in 5955..7115 -> (freqMhz - 5950) / 5
        else -> null
    }

    fun readGlobalSetting(context: Context, key: String): String = runCatching {
        Settings.Global.getString(context.contentResolver, key)?.takeIf { it.isNotBlank() } ?: "UNAVAILABLE"
    }.getOrDefault("UNAVAILABLE")

    fun readSystemProp(key: String): String = runCatching {
        val cls = Class.forName("android.os.SystemProperties")
        val get = cls.getMethod("get", String::class.java, String::class.java)
        (get.invoke(null, key, "") as? String)?.trim().orEmpty()
    }.getOrDefault("").ifBlank { "UNAVAILABLE" }

    @SuppressLint("MissingPermission")
    private fun readCellGenerationSafely(
        context: Context,
        tm: TelephonyManager?
    ): String {
        val hasPhoneState = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.READ_PHONE_STATE
        ) == PackageManager.PERMISSION_GRANTED
        val hasBasicPhoneState = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.READ_BASIC_PHONE_STATE
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            false
        }
        if (!hasPhoneState && !hasBasicPhoneState) {
            return "CELLULAR (PERM RESTRICTED)"
        }
        return runCatching {
            val netType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                tm?.dataNetworkType
            } else {
                @Suppress("DEPRECATION")
                tm?.networkType
            }
            when (netType) {
                TelephonyManager.NETWORK_TYPE_NR -> "5G NR"
                TelephonyManager.NETWORK_TYPE_LTE -> "4G LTE"
                TelephonyManager.NETWORK_TYPE_HSPAP,
                TelephonyManager.NETWORK_TYPE_HSPA,
                TelephonyManager.NETWORK_TYPE_UMTS -> "3G"
                TelephonyManager.NETWORK_TYPE_EDGE,
                TelephonyManager.NETWORK_TYPE_GPRS -> "2G (WEAK)"
                else -> "CELLULAR (TYPE HIDDEN)"
            }
        }.getOrDefault("CELLULAR (PERM RESTRICTED)")
    }

    fun enrichSnapshot(
        context: Context,
        base: NetworkSnapshot,
        caps: NetworkCapabilities?,
        linkProps: LinkProperties?,
        activeWifiInfo: WifiInfo?
    ): NetworkSnapshot {
        val isNotRoaming = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING) ?: true
        } else {
            true
        }
        val ipv4s = runCatching {
            linkProps?.linkAddresses
                ?.mapNotNull { it.address as? Inet4Address }
                ?.mapNotNull { it.hostAddress }
                .orEmpty()
        }.getOrDefault(emptyList())
        val ipv6s = runCatching {
            linkProps?.linkAddresses
                ?.mapNotNull { it.address as? Inet6Address }
                ?.mapNotNull { it.hostAddress?.substringBefore('%') }
                .orEmpty()
        }.getOrDefault(emptyList())
        val prefixes = runCatching {
            linkProps?.linkAddresses
                ?.map { "${it.address.hostAddress?.substringBefore('%')}/${it.prefixLength}" }
                .orEmpty()
        }.getOrDefault(emptyList())
        val gateways = runCatching {
            linkProps?.routes
                ?.mapNotNull { route -> route.gateway?.hostAddress?.substringBefore('%') }
                ?.filter { it.isNotBlank() && it != "0.0.0.0" && it != "::" }
                ?.distinct()
                .orEmpty()
        }.getOrDefault(emptyList())
        val dnsServers = runCatching {
            linkProps?.dnsServers
                ?.mapNotNull { it.hostAddress?.substringBefore('%') }
                ?.distinct()
                .orEmpty()
        }.getOrDefault(emptyList())

        val rssi = activeWifiInfo?.rssi?.takeIf { it in -126..0 }
        val freq = activeWifiInfo?.frequency?.takeIf { it > 0 }
        val channel = frequencyToWifiChannel(freq)

        val airplaneOn = runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 0) == 1
        }.getOrDefault(false)

        val dataSaver = runCatching {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            when (cm?.restrictBackgroundStatus) {
                ConnectivityManager.RESTRICT_BACKGROUND_STATUS_ENABLED -> "ENABLED"
                ConnectivityManager.RESTRICT_BACKGROUND_STATUS_WHITELISTED -> "WHITELISTED"
                ConnectivityManager.RESTRICT_BACKGROUND_STATUS_DISABLED -> "DISABLED"
                else -> "UNAVAILABLE"
            }
        }.getOrDefault("UNAVAILABLE")

        val tm = runCatching { context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager }.getOrNull()
        val roaming = runCatching { tm?.isNetworkRoaming == true }.getOrDefault(!isNotRoaming)
        val cellGen = if (base.transportType == "CELLULAR") {
            readCellGenerationSafely(context, tm)
        } else {
            "NONE"
        }

        val adbWifi = readGlobalSetting(context, "adb_wifi_enabled").let {
            if (it == "UNAVAILABLE") readGlobalSetting(context, "wifi_debug_enabled") else it
        }
        val adbTcpPort = readSystemProp("service.adb.tcp.port")
        val globalProxy = readGlobalSetting(context, Settings.Global.HTTP_PROXY)

        val dhcpServer = if (base.transportType == "WIFI") {
            runCatching {
                val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                @Suppress("DEPRECATION")
                val ip = wm?.dhcpInfo?.serverAddress ?: 0
                if (ip != 0) {
                    "${ip and 0xFF}.${ip shr 8 and 0xFF}.${ip shr 16 and 0xFF}.${ip shr 24 and 0xFF}"
                } else "UNAVAILABLE"
            }.getOrDefault("UNAVAILABLE")
        } else "N/A"

        val vpnAlwaysOn = readGlobalSetting(context, "always_on_vpn_app")
        val vpnLockdown = readGlobalSetting(context, "always_on_vpn_lockdown")

        val tetheringState = runCatching {
            val tetherIfaces = java.net.NetworkInterface.getNetworkInterfaces()?.toList()
                ?.map { it.name }
                ?.filter { name ->
                    name.startsWith("ap") || name.startsWith("wlan1") || name.startsWith("swlan") ||
                        name.startsWith("rndis") || name.startsWith("usb") || name.startsWith("bt-pan") ||
                        name.startsWith("p2p")
                }.orEmpty()
            if (tetherIfaces.isNotEmpty()) "POSSIBLE: ${tetherIfaces.joinToString(",")}" else "NONE_DETECTED"
        }.getOrDefault("UNAVAILABLE")

        return base.copy(
            isNotRoaming = isNotRoaming,
            ipAddresses = ipv4s,
            ipv6Addresses = ipv6s,
            linkPrefixes = prefixes,
            gatewayAddresses = gateways,
            dnsServers = dnsServers,
            dhcpServer = dhcpServer,
            proxyPacUrl = linkProps?.httpProxy?.pacFileUrl?.toString()?.takeIf { it != "null" }.orEmpty(),
            globalHttpProxySetting = globalProxy,
            wifiRssiDbm = rssi,
            wifiChannel = channel,
            airplaneModeOn = airplaneOn,
            dataSaverState = dataSaver,
            cellularGeneration = cellGen,
            isRoaming = roaming,
            vpnAlwaysOnHint = vpnAlwaysOn,
            vpnLockdownHint = vpnLockdown,
            vpnPackageHint = if (vpnAlwaysOn != "UNAVAILABLE") vpnAlwaysOn else "UNAVAILABLE",
            tetheringState = tetheringState,
            wifiDirectState = if (tetheringState.contains("p2p")) "INTERFACE_PRESENT" else "UNAVAILABLE_NO_PERMISSION",
            adbWifiEnabled = adbWifi,
            adbTcpPortProp = adbTcpPort
        )
    }

    fun buildSupplementalChecks(moduleId: String, s: NetworkSnapshot): List<AuditCheckItem> {
        val adbNetActive = s.adbWifiEnabled == "1" ||
            (s.adbTcpPortProp != "UNAVAILABLE" && s.adbTcpPortProp != "-1" && s.adbTcpPortProp != "0") ||
            5555 in s.openLocalPorts

        val tetherSuspicious = s.tetheringState.startsWith("POSSIBLE:")
        val cellularWeak = s.cellularGeneration.contains("2G")

        return listOf(
            AuditCheckItem(
                key = "net_adb_wireless",
                category = CheckCategory.NETWORK,
                status = if (adbNetActive) CheckStatus.CRITICAL else CheckStatus.PASS,
                weight = 10,
                rawValue = if (adbNetActive) "ACTIVE (wifi=${s.adbWifiEnabled}, tcp=${s.adbTcpPortProp})" else "OFF",
                extraDetail = "adb_wifi_enabled=${s.adbWifiEnabled} • service.adb.tcp.port=${s.adbTcpPortProp}",
                settingsTarget = SettingsTarget.DEVELOPER_OPTIONS,
                confidence = if (s.adbWifiEnabled == "UNAVAILABLE" && s.adbTcpPortProp == "UNAVAILABLE") {
                    EvidenceConfidence.UNAVAILABLE
                } else EvidenceConfidence.CONFIRMED,
                moduleId = moduleId,
                evidence = FindingEvidence(
                    moduleClass = "AdbNetworkScanner",
                    apiSource = "Settings.Global(adb_wifi_enabled/wifi_debug_enabled) + SystemProperties(service.adb.tcp.port) + 127.0.0.1:5555",
                    rawKeyValue = "adb_wifi_enabled=${s.adbWifiEnabled}; service.adb.tcp.port=${s.adbTcpPortProp}; port5555Open=${5555 in s.openLocalPorts}",
                    readMethod = "Settings.Global.getString + reflection SystemProperties + loopback socket",
                    riskReasonRu = "ADB поверх Wi-Fi/TCP (порт 5555 или динамический порт) позволяет выполнять shell-команды по локальной сети; при уже выполненном сопряжении злоумышленник может подключиться без повторного подтверждения.",
                    riskReasonEn = "ADB over Wi-Fi/TCP (port 5555 or dynamic port) exposes privileged shell commands on the local network; paired hosts can reconnect without prompting.",
                    remediationStepsRu = "Настройки → Параметры разработчика → Беспроводная отладка → Выкл. → Отозвать разрешения на отладку. С ПК: `adb disconnect && adb usb`.",
                    remediationStepsEn = "Settings → Developer options → Wireless debugging → Off → Revoke debugging authorizations. From PC: `adb disconnect && adb usb`.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.DEVELOPER_OPTIONS),
                    expectedSettingKey = "adb_wifi_enabled=0; service.adb.tcp.port=-1",
                    adbCommand = "adb disconnect && adb usb && adb shell settings put global adb_wifi_enabled 0",
                    limitationsRu = "Список сопряжённых хостов (paired devices) недоступен сторонним приложениям без root/system-привилегий.",
                    limitationsEn = "Paired wireless debugging hosts cannot be listed by non-root third-party apps.",
                    evidenceType = "Settings key / system property / loopback socket",
                    proofTag = "[КОД]",
                    regressionTestRu = "Отключить беспроводную отладку и перезапустить аудит: статус должен стать PASS (OFF).",
                    regressionTestEn = "Turn off wireless debugging and re-run audit: status must become PASS (OFF)."
                )
            ),
            AuditCheckItem(
                key = "net_tethering_hotspot",
                category = CheckCategory.NETWORK,
                status = if (tetherSuspicious) CheckStatus.WARNING else CheckStatus.INFO,
                weight = 4,
                rawValue = s.tetheringState,
                extraDetail = "NetworkInterface name heuristic",
                settingsTarget = SettingsTarget.NETWORK_SETTINGS,
                confidence = if (tetherSuspicious) EvidenceConfidence.HEURISTIC else EvidenceConfidence.UNAVAILABLE,
                moduleId = moduleId,
                evidence = FindingEvidence(
                    moduleClass = "TetheringHotspotScanner",
                    apiSource = "java.net.NetworkInterface.getNetworkInterfaces()",
                    rawKeyValue = "tetheringState=${s.tetheringState}; wifiDirect=${s.wifiDirectState}",
                    readMethod = "Interface prefix heuristic (ap/swlan/wlan1/rndis/usb/bt-pan/p2p)",
                    riskReasonRu = "Активная точка доступа или USB/Bluetooth-модем расширяют поверхность атаки устройства и позволяют соседним устройствам обращаться к открытым локальным портам.",
                    riskReasonEn = "An active hotspot or USB/Bluetooth tether widens the device attack surface to neighboring devices.",
                    remediationStepsRu = "Настройки → Подключения → Точка доступа и модем → Выкл.",
                    remediationStepsEn = "Settings → Network & internet → Hotspot & tethering → Off.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.NETWORK_SETTINGS),
                    expectedSettingKey = "hotspot/tethering=OFF",
                    limitationsRu = "Прямой API состояния точки доступа ограничен системными разрешениями; эвристика по именам интерфейсов может давать false positive на некоторых OEM.",
                    limitationsEn = "Official hotspot state APIs require system privileges; interface prefix matching may false-positive on some OEMs.",
                    evidenceType = "NetworkInterface heuristic",
                    proofTag = "[КОД]"
                )
            ),
            AuditCheckItem(
                key = "net_cellular_hardening",
                category = CheckCategory.NETWORK,
                status = when {
                    cellularWeak -> CheckStatus.WARNING
                    s.airplaneModeOn -> CheckStatus.PASS
                    s.transportType == "CELLULAR" -> CheckStatus.INFO
                    else -> CheckStatus.INFO
                },
                weight = if (cellularWeak) 6 else 0,
                rawValue = if (s.airplaneModeOn) "AIRPLANE_ON" else "${s.cellularGeneration} • dataSaver=${s.dataSaverState}",
                extraDetail = "roaming=${s.isRoaming} • airplane=${s.airplaneModeOn}",
                settingsTarget = SettingsTarget.NETWORK_SETTINGS,
                confidence = if (s.cellularGeneration.contains("HIDDEN") || s.cellularGeneration.contains("PERM")) {
                    EvidenceConfidence.UNAVAILABLE
                } else EvidenceConfidence.CONFIRMED,
                moduleId = moduleId,
                evidence = FindingEvidence(
                    moduleClass = "CellularDataScanner",
                    apiSource = "TelephonyManager.networkType + ConnectivityManager.restrictBackgroundStatus + Settings.Global.AIRPLANE_MODE_ON",
                    rawKeyValue = "cellGen=${s.cellularGeneration}; roaming=${s.isRoaming}; dataSaver=${s.dataSaverState}; airplane=${s.airplaneModeOn}",
                    readMethod = "Public TelephonyManager/ConnectivityManager APIs (no READ_PHONE_STATE requested)",
                    riskReasonRu = "Устаревшие сети 2G (EDGE/GPRS) не поддерживают взаимную аутентификацию базовой станции и уязвимы к перехвату (IMSI catcher / downgrade).",
                    riskReasonEn = "Legacy 2G networks (EDGE/GPRS) lack mutual tower authentication and are vulnerable to downgrade/interception attacks.",
                    remediationStepsRu = "Настройки → Подключения → Мобильные сети → включите запрет 2G (если доступно на Android 14+/One UI).",
                    remediationStepsEn = "Settings → Network & internet → SIMs → Allow 2G → Off (if supported on your Android/OEM build).",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.NETWORK_SETTINGS),
                    expectedSettingKey = "allow_2g=false; cellular!=2G",
                    limitationsRu = "Без READ_PHONE_STATE многие прошивки скрывают точное поколение сотовой сети.",
                    limitationsEn = "Without READ_PHONE_STATE many builds hide exact cellular generation.",
                    evidenceType = "Telephony / Settings API",
                    proofTag = "[КОД]"
                )
            ),
            AuditCheckItem(
                key = "net_active_connections",
                category = CheckCategory.NETWORK,
                status = CheckStatus.UNREADABLE,
                weight = 0,
                rawValue = "UNAVAILABLE (NO USAGE ACCESS / ROOT)",
                extraDetail = "Foreign app sockets and /proc/net/tcp are blocked by SELinux",
                settingsTarget = SettingsTarget.PRIVACY_SETTINGS,
                confidence = EvidenceConfidence.UNAVAILABLE,
                moduleId = moduleId,
                evidence = FindingEvidence(
                    moduleClass = "ActiveConnectionScanner",
                    apiSource = "NetworkStatsManager / /proc/net/tcp",
                    rawKeyValue = "activeConnectionsState=${s.activeConnectionsState}",
                    readMethod = "Not queried (requires Usage Access or root; foreign sockets strictly forbidden)",
                    riskReasonRu = "Сторонний сканер без root не может перечислять живые TCP/UDP-соединения чужих приложений и не выдаёт чужой трафик за свой.",
                    riskReasonEn = "Non-root scanners cannot enumerate live TCP/UDP sockets owned by other apps and never fabricate or misattribute foreign traffic.",
                    remediationStepsRu = "Для контроля соединений используйте встроенный VPN/фаервол на устройстве (например RethinkDNS / NetGuard) с явным согласием.",
                    remediationStepsEn = "For live connection visibility, use an on-device VPN firewall with explicit user consent.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.PRIVACY_SETTINGS),
                    limitationsRu = "Ограничение безопасности Android/SELinux: доступ к чужим сокетам закрыт начиная с Android 10.",
                    limitationsEn = "Android/SELinux restriction: foreign socket enumeration is blocked on Android 10+.",
                    evidenceType = "OS policy limitation",
                    proofTag = "[КОД]"
                )
            )
        )
    }

    /**
     * Builds a structured local network report for clipboard copy.
     * Sensitive fields (IPv4/IPv6/gateway/DNS/DHCP/proxy host) are redacted unless user opts in.
     */
    fun formatNetworkReportForClipboard(
        s: NetworkSnapshot,
        includeSensitiveFields: Boolean
    ): String = buildString {
        fun mask(value: String): String = if (includeSensitiveFields) value else "[REDACTED]"
        appendLine("=== Ti Guard — Local Network Audit ===")
        appendLine("SensitiveFields: ${if (includeSensitiveFields) "INCLUDED" else "REDACTED"}")
        appendLine()
        appendLine("[1. Inventory]")
        appendLine("  connected=${s.isConnected} | transport=${s.transportType} | validated=${s.isValidated}")
        appendLine("  captivePortal=${s.isCaptivePortal} | metered=${s.isMetered} | notRoaming=${s.isNotRoaming}")
        appendLine("  interface=${s.interfaceName.ifBlank { "none" }} | downKbps=${s.downKbps} | upKbps=${s.upKbps}")
        appendLine("[2. Wi-Fi]")
        appendLine("  security=${s.wifiSecurityType} | freqMhz=${s.wifiFrequencyMhz ?: "n/a"} | channel=${s.wifiChannel ?: "n/a"} | speedMbps=${s.wifiLinkSpeedMbps ?: "n/a"} | rssi=${s.wifiRssiDbm ?: "n/a"}")
        appendLine("  SSID=${s.wifiSsidState} | BSSID=${s.wifiBssidState} | macRandom=${s.wifiMacRandomizedState}")
        appendLine("[3. IP / DNS]")
        appendLine("  ipv4=${mask(s.ipAddresses.joinToString(",").ifBlank { "none" })}")
        appendLine("  ipv6=${mask(s.ipv6Addresses.joinToString(",").ifBlank { "none" })}")
        appendLine("  prefixes=${mask(s.linkPrefixes.joinToString(",").ifBlank { "none" })}")
        appendLine("  gateways=${mask(s.gatewayAddresses.joinToString(",").ifBlank { "none" })}")
        appendLine("  dnsServers=${mask(s.dnsServers.joinToString(",").ifBlank { "none" })}")
        appendLine("  dhcpServer=${mask(s.dhcpServer)}")
        appendLine("  privateDnsMode=${s.privateDnsMode} | host=${mask(s.privateDnsHost.ifBlank { "none" })}")
        appendLine("[4. VPN / Proxy]")
        appendLine("  vpnActive=${s.isVpnActive} | alwaysOn=${s.vpnAlwaysOnHint} | lockdown=${s.vpnLockdownHint}")
        appendLine("  hasProxy=${s.hasProxy} | proxy=${mask(s.proxyHost.ifBlank { "none" })} | globalHttpProxy=${mask(s.globalHttpProxySetting)}")
        appendLine("[5. Loopback Ports & ADB]")
        appendLine("  loopbackOpen=${s.openLocalPorts.joinToString(",").ifBlank { "none" }}")
        appendLine("  adbWifiEnabled=${s.adbWifiEnabled} | service.adb.tcp.port=${s.adbTcpPortProp}")
        appendLine("  pairedWireless=${s.pairedWirelessDevicesState}")
        appendLine("[6. Cellular / Tethering]")
        appendLine("  cellGen=${s.cellularGeneration} | roaming=${s.isRoaming} | dataSaver=${s.dataSaverState} | airplane=${s.airplaneModeOn}")
        appendLine("  tethering=${s.tetheringState} | wifiDirect=${s.wifiDirectState}")
        appendLine("[7. Active Connections]")
        appendLine("  state=${s.activeConnectionsState}")
    }
}
