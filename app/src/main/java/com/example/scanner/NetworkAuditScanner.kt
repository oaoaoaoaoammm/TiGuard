package com.example.scanner

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.provider.Settings
import com.example.engine.ModuleResult
import com.example.engine.ScanContext
import com.example.engine.ScanEngine
import com.example.engine.ScanModule
import com.example.model.AuditCheckItem
import com.example.model.CheckCategory
import com.example.model.CheckStatus
import com.example.model.EvidenceConfidence
import com.example.model.FindingEvidence
import com.example.model.NetworkSnapshot
import com.example.model.ScanMode
import com.example.model.SettingsTarget
import com.example.util.SettingsNavigator
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.FlowPreview
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.buffer
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.debounce
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flowOn
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.Socket

class NetworkAuditScanner(private val context: Context) : ScanModule {

    override val id: String = ScanEngine.MODULE_NETWORK
    override val category: CheckCategory = CheckCategory.NETWORK
    override val supportedModes: Set<ScanMode> = setOf(
        ScanMode.STANDARD,
        ScanMode.DEEP
    )
    override val estimatedBudgetMs: Long = 1800L
    override val dispatcher: CoroutineDispatcher = Dispatchers.IO

    override suspend fun run(context: ScanContext): ModuleResult {
        val startNs = System.nanoTime()
        val openPorts = scanCuratedLocalhostPortsSuspend()
        val snap = captureSnapshot(probeLocalPorts = false).copy(openLocalPorts = openPorts)
        val checks = evaluateNetworkChecks(snap)
        return ModuleResult(
            moduleId = id,
            items = checks,
            durationMs = (System.nanoTime() - startNs) / 1_000_000L,
            networkSnapshot = snap
        )
    }

    private val connectivityManager =
        runCatching {
            context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        }.getOrNull()

    @OptIn(FlowPreview::class)
    fun observeNetwork(): Flow<NetworkSnapshot> = callbackFlow {
        trySend(captureSnapshot())

        val cm = connectivityManager
        if (cm == null) {
            awaitClose { }
            return@callbackFlow
        }

        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                trySend(captureSnapshot())
            }

            override fun onLost(network: Network) {
                trySend(captureSnapshot())
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                trySend(captureSnapshot())
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                trySend(captureSnapshot())
            }
        }

        val registered = runCatching {
            cm.registerDefaultNetworkCallback(callback)
            true
        }.getOrDefault(false)

        awaitClose {
            if (registered) {
                runCatching { cm.unregisterNetworkCallback(callback) }
            }
        }
    }
        .buffer(Channel.CONFLATED)
        .debounce(250L)
        .distinctUntilChanged { old, new ->
            old.isConnected == new.isConnected &&
                old.transportType == new.transportType &&
                old.isVpnActive == new.isVpnActive &&
                old.isValidated == new.isValidated &&
                old.isCaptivePortal == new.isCaptivePortal &&
                old.privateDnsMode == new.privateDnsMode &&
                old.privateDnsHost == new.privateDnsHost &&
                old.hasProxy == new.hasProxy &&
                old.proxyHost == new.proxyHost &&
                old.wifiSecurityType == new.wifiSecurityType &&
                old.interfaceName == new.interfaceName &&
                old.ipAddresses == new.ipAddresses
        }
        .flowOn(Dispatchers.IO)

    fun captureSnapshot(probeLocalPorts: Boolean = false): NetworkSnapshot {
        return runCatching { captureSnapshotInternal(probeLocalPorts) }.getOrElse { NetworkSnapshot() }
    }

    private fun captureSnapshotInternal(probeLocalPorts: Boolean): NetworkSnapshot {
        val cm = connectivityManager ?: return NetworkSnapshot()
        val activeNetwork = runCatching { cm.activeNetwork }.getOrNull()
        val caps = activeNetwork?.let { runCatching { cm.getNetworkCapabilities(it) }.getOrNull() }
        val linkProps = activeNetwork?.let { runCatching { cm.getLinkProperties(it) }.getOrNull() }

        val hasVpn = runCatching {
            val activeIsVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            @Suppress("DEPRECATION")
            val anyVpn = cm.allNetworks.any { net ->
                runCatching {
                    cm.getNetworkCapabilities(net)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
                }.getOrDefault(false)
            }
            activeIsVpn || anyVpn
        }.getOrDefault(false)

        val transport = when {
            caps == null -> "NONE"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WIFI"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "CELLULAR"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ETHERNET"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH) -> "BLUETOOTH"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
            else -> "NONE"
        }

        val isConnected = caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        val isValidated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
        val isCaptivePortal = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true
        val isMetered = caps != null && !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)

        val settingDnsMode = runCatching {
            Settings.Global.getString(context.contentResolver, "private_dns_mode").orEmpty()
        }.getOrDefault("")
        val settingDnsHost = runCatching {
            Settings.Global.getString(context.contentResolver, "private_dns_specifier").orEmpty()
        }.getOrDefault("")

        val isLinkDnsActive = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            linkProps?.isPrivateDnsActive == true
        } else {
            false
        }
        val linkDnsServer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            linkProps?.privateDnsServerName.orEmpty()
        } else {
            ""
        }

        val dnsMode = when {
            settingDnsMode.equals("hostname", true) || linkDnsServer.isNotBlank() -> "hostname"
            settingDnsMode.equals("off", true) -> "off"
            settingDnsMode.equals("opportunistic", true) || isLinkDnsActive -> "opportunistic"
            else -> "unknown"
        }
        val dnsHost = linkDnsServer.ifBlank { settingDnsHost }

        val proxy = linkProps?.httpProxy
        val pacUrl = proxy?.pacFileUrl?.toString().orEmpty()
        val hasHostProxy = proxy != null && !proxy.host.isNullOrBlank()
        val hasPacProxy = pacUrl.isNotBlank() && pacUrl != "null"
        val hasProxy = hasHostProxy || hasPacProxy
        val proxyHost = when {
            hasHostProxy && proxy.port > 0 -> "${proxy.host}:${proxy.port}"
            hasHostProxy -> proxy.host.orEmpty()
            hasPacProxy -> "PAC: $pacUrl"
            else -> ""
        }

        // Read basic link speed, frequency & security cipher without requesting location permission (SSID never read)
        var linkSpeedMbps: Int? = null
        var frequencyMhz: Int? = null
        var wifiSecurity = "UNREADABLE"
        var activeWifiInfo: WifiInfo? = null
        if (transport == "WIFI") {
            val transportInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                caps?.transportInfo as? WifiInfo
            } else {
                null
            }
            activeWifiInfo = transportInfo ?: runCatching {
                val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                @Suppress("DEPRECATION")
                wm?.connectionInfo
            }.getOrNull()

            if (activeWifiInfo != null) {
                if (activeWifiInfo.linkSpeed > 0) linkSpeedMbps = activeWifiInfo.linkSpeed
                if (activeWifiInfo.frequency > 0) frequencyMhz = activeWifiInfo.frequency
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    wifiSecurity = runCatching {
                        when (activeWifiInfo.currentSecurityType) {
                            WifiInfo.SECURITY_TYPE_SAE,
                            WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE,
                            WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE_192_BIT -> "WPA3"
                            WifiInfo.SECURITY_TYPE_PSK, WifiInfo.SECURITY_TYPE_EAP -> "WPA2"
                            WifiInfo.SECURITY_TYPE_OWE -> "OWE (Enhanced Open)"
                            WifiInfo.SECURITY_TYPE_OPEN -> "OPEN"
                            WifiInfo.SECURITY_TYPE_WEP -> "WEP"
                            else -> "UNREADABLE"
                        }
                    }.getOrDefault("UNREADABLE")
                }
            }
        }

        val ipv4s = runCatching {
            linkProps?.linkAddresses
                ?.mapNotNull { it.address as? Inet4Address }
                ?.mapNotNull { it.hostAddress }
                .orEmpty()
        }.getOrDefault(emptyList())

        val openPorts = if (probeLocalPorts) scanCuratedLocalhostPorts() else emptyList()

        val base = NetworkSnapshot(
            isConnected = isConnected,
            transportType = transport,
            isVpnActive = hasVpn,
            isValidated = isValidated,
            isCaptivePortal = isCaptivePortal,
            isMetered = isMetered,
            privateDnsMode = dnsMode,
            privateDnsHost = dnsHost,
            hasProxy = hasProxy,
            proxyHost = proxyHost,
            wifiSecurityType = wifiSecurity,
            downKbps = caps?.linkDownstreamBandwidthKbps?.coerceAtLeast(0) ?: 0,
            upKbps = caps?.linkUpstreamBandwidthKbps?.coerceAtLeast(0) ?: 0,
            wifiLinkSpeedMbps = linkSpeedMbps,
            wifiFrequencyMhz = frequencyMhz,
            interfaceName = linkProps?.interfaceName.orEmpty(),
            ipAddresses = ipv4s,
            openLocalPorts = openPorts,
            updatedAt = System.currentTimeMillis()
        )
        return NetworkDeepScanners.enrichSnapshot(context, base, caps, linkProps, activeWifiInfo)
    }

    /**
     * Strictly loopback-only check against a tiny curated list of high-risk debug/hook ports.
     * Never scans LAN or external hosts; 55ms socket connect timeout per port.
     */
    suspend fun scanCuratedLocalhostPortsSuspend(): List<Int> {
        val open = mutableListOf<Int>()
        for (port in CURATED_LOCAL_PORTS) {
            currentCoroutineContext().ensureActive()
            if (isLocalPortOpen(port)) open.add(port)
        }
        return open
    }

    fun scanCuratedLocalhostPorts(): List<Int> = CURATED_LOCAL_PORTS.filter(::isLocalPortOpen)

    private fun isLocalPortOpen(port: Int): Boolean = runCatching {
        Socket().use { socket ->
            socket.connect(InetSocketAddress("127.0.0.1", port), 55)
            true
        }
    }.getOrDefault(false)

    fun evaluateNetworkChecks(snapshot: NetworkSnapshot): List<AuditCheckItem> {
        val connStatus = when {
            !snapshot.isConnected -> CheckStatus.INFO
            snapshot.isCaptivePortal -> CheckStatus.WARNING
            snapshot.isValidated -> CheckStatus.PASS
            else -> CheckStatus.WARNING
        }
        val connValue = when {
            !snapshot.isConnected -> "OFFLINE"
            snapshot.isCaptivePortal -> "CAPTIVE PORTAL"
            snapshot.isValidated -> "${snapshot.transportType} • VALIDATED"
            else -> "${snapshot.transportType} • LIMITED"
        }

        val dnsStatus = when (snapshot.privateDnsMode) {
            "hostname" -> CheckStatus.PASS
            "opportunistic" -> CheckStatus.WARNING
            "off" -> CheckStatus.CRITICAL
            else -> CheckStatus.WARNING
        }
        val dnsValue = when {
            snapshot.privateDnsMode == "hostname" && snapshot.privateDnsHost.isNotBlank() ->
                snapshot.privateDnsHost
            snapshot.privateDnsMode == "hostname" -> "STRICT (DoT)"
            snapshot.privateDnsMode == "opportunistic" -> "AUTO"
            snapshot.privateDnsMode == "off" -> "OFF"
            else -> "SYSTEM"
        }

        val vpnStatus = if (snapshot.isVpnActive) CheckStatus.PASS else CheckStatus.WARNING
        val vpnValue = if (snapshot.isVpnActive) "TUNNEL ACTIVE" else "NO VPN"

        val proxyStatus = if (snapshot.hasProxy) CheckStatus.WARNING else CheckStatus.PASS
        val proxyValue = if (snapshot.hasProxy) snapshot.proxyHost else "NONE"

        val wifiCipherStatus = when (snapshot.wifiSecurityType) {
            "WPA3", "OWE (Enhanced Open)" -> CheckStatus.PASS
            "WPA2" -> CheckStatus.INFO
            "OPEN", "WEP" -> CheckStatus.CRITICAL
            else -> if (snapshot.transportType == "WIFI") CheckStatus.UNREADABLE else CheckStatus.INFO
        }
        val wifiCipherValue = if (snapshot.transportType == "WIFI") {
            snapshot.wifiSecurityType
        } else "N/A (${snapshot.transportType})"

        val openPorts = snapshot.openLocalPorts
        val portRisk = when {
            5555 in openPorts || 23 in openPorts || 27042 in openPorts || 27043 in openPorts -> CheckStatus.CRITICAL
            openPorts.isNotEmpty() -> CheckStatus.WARNING
            else -> CheckStatus.PASS
        }
        val portValue = if (openPorts.isEmpty()) "CLEAN" else "${openPorts.size} OPEN"

        return listOf(
            AuditCheckItem(
                key = "net_connection",
                category = CheckCategory.NETWORK,
                status = connStatus,
                weight = 8,
                rawValue = connValue,
                extraDetail = if (snapshot.interfaceName.isNotBlank()) "if=${snapshot.interfaceName}" else "",
                settingsTarget = SettingsTarget.WIFI_SETTINGS,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "NetworkAuditScanner",
                    apiSource = "ConnectivityManager.getNetworkCapabilities(activeNetwork) + LinkProperties",
                    rawKeyValue = "connected=${snapshot.isConnected}; transport=${snapshot.transportType}; validated=${snapshot.isValidated}; captive=${snapshot.isCaptivePortal}; metered=${snapshot.isMetered}; if=${snapshot.interfaceName.ifBlank { "none" }}; ipv4=${snapshot.ipAddresses.joinToString(",").ifBlank { "none" }}",
                    readMethod = "ConnectivityManager.activeNetwork",
                    riskReasonRu = "Портал авторизации (Captive Portal) или неподтверждённый выход в интернет могут указывать на перехват трафика в публичной сети Wi-Fi или сбой маршрутизации.",
                    riskReasonEn = "A captive portal or unvalidated connection may indicate traffic interception on public Wi-Fi or broken routing.",
                    remediationStepsRu = "Настройки → Подключения → Wi-Fi: проверьте сеть. Для публичного Wi-Fi включайте VPN и избегайте входа в банки без проверенного шифрования.",
                    remediationStepsEn = "Settings → Connections → Wi-Fi: verify the active network. Use a VPN on public Wi-Fi and avoid sensitive logins on captive portals.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.WIFI_SETTINGS),
                    expectedSettingKey = "NET_CAPABILITY_VALIDATED=true, NET_CAPABILITY_CAPTIVE_PORTAL=false",
                    limitationsRu = "Проверка выполняется без разрешения LOCATION, поэтому SSID и BSSID не запрашиваются.",
                    limitationsEn = "Runs without LOCATION permission, so SSID and BSSID are never read."
                )
            ),
            AuditCheckItem(
                key = "net_wifi_security",
                category = CheckCategory.NETWORK,
                status = wifiCipherStatus,
                weight = 8,
                rawValue = wifiCipherValue,
                extraDetail = if (wifiCipherStatus == CheckStatus.UNREADABLE) {
                    "SSID & cipher hidden by Android without location permission"
                } else "Wi-Fi security type reported by OS",
                settingsTarget = SettingsTarget.WIFI_SETTINGS,
                confidence = if (wifiCipherStatus == CheckStatus.UNREADABLE) {
                    EvidenceConfidence.UNAVAILABLE
                } else EvidenceConfidence.CONFIRMED,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "NetworkAuditScanner",
                    apiSource = "WifiInfo.getCurrentSecurityType() (Android 12+ / API 31+)",
                    rawKeyValue = "transport=${snapshot.transportType}; wifiSecurityType=${snapshot.wifiSecurityType}; linkSpeedMbps=${snapshot.wifiLinkSpeedMbps ?: "n/a"}; freqMhz=${snapshot.wifiFrequencyMhz ?: "n/a"}",
                    readMethod = "NetworkCapabilities.transportInfo as WifiInfo (fallback WifiManager.connectionInfo)",
                    riskReasonRu = "Открытые сети Wi-Fi и устаревший WEP позволяют пассивный перехват и подмену трафика в радиоэфире. WPA3 и OWE обеспечивают устойчивое шифрование.",
                    riskReasonEn = "Open Wi-Fi and legacy WEP allow passive eavesdropping and spoofing. WPA3 and OWE provide modern encryption.",
                    remediationStepsRu = "Настройки → Подключения → Wi-Fi: переключитесь на сеть с WPA2/WPA3 или включите VPN в текущей сети.",
                    remediationStepsEn = "Settings → Connections → Wi-Fi: switch to a WPA2/WPA3 network or enable a trusted VPN.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.WIFI_SETTINGS),
                    expectedSettingKey = "WifiInfo.currentSecurityType in [SAE/WPA3, OWE, PSK/WPA2]",
                    limitationsRu = "Приложение намеренно не запрашивает ACCESS_FINE_LOCATION; на некоторых прошивках и API < 31 тип шифрования возвращается как UNREADABLE.",
                    limitationsEn = "ACCESS_FINE_LOCATION is intentionally omitted; on some OEM builds or API < 31 Android returns UNREADABLE."
                )
            ),
            AuditCheckItem(
                key = "net_private_dns",
                category = CheckCategory.NETWORK,
                status = dnsStatus,
                weight = 14,
                rawValue = dnsValue,
                extraDetail = "mode=${snapshot.privateDnsMode}",
                settingsTarget = SettingsTarget.PRIVATE_DNS_SETTINGS,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "NetworkAuditScanner",
                    apiSource = "Settings.Global(private_dns_mode, private_dns_specifier) + LinkProperties(isPrivateDnsActive, privateDnsServerName)",
                    rawKeyValue = "private_dns_mode=${snapshot.privateDnsMode}; private_dns_specifier=${snapshot.privateDnsHost.ifBlank { "empty" }}",
                    readMethod = "Settings.Global.getString + LinkProperties (API 28+)",
                    riskReasonRu = "Когда Private DNS выключен (off) или работает в режиме opportunistic, DNS-запросы могут уходить в открытом виде (UDP:53) и быть подменены провайдером или точкой доступа.",
                    riskReasonEn = "When Private DNS is off or opportunistic, DNS queries can leak in plaintext (UDP:53) and be spoofed or logged.",
                    remediationStepsRu = "Настройки → Подключения → Другие настройки сети → Персональный DNS → задайте имя хоста (например dns.quad9.net или dns.adguard-dns.com).",
                    remediationStepsEn = "Settings → Network & internet → Private DNS → Private DNS provider hostname (e.g. dns.quad9.net or dns.adguard-dns.com).",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.PRIVATE_DNS_SETTINGS),
                    expectedSettingKey = "private_dns_mode=hostname",
                    adbCommand = "adb shell settings put global private_dns_mode hostname && adb shell settings put global private_dns_specifier dns.quad9.net",
                    limitationsRu = "Проверка подтверждает конфигурацию DoT в Android, но не перехватывает пакеты для проверки сторонних DoH-резолверов внутри приложений.",
                    limitationsEn = "Confirms Android DoT configuration only; does not inspect packets for in-app DoH resolvers."
                )
            ),
            AuditCheckItem(
                key = "net_vpn",
                category = CheckCategory.NETWORK,
                status = vpnStatus,
                weight = 10,
                rawValue = vpnValue,
                extraDetail = if (snapshot.isVpnActive) "TRANSPORT_VPN detected" else "Traffic unencrypted to ISP",
                settingsTarget = SettingsTarget.VPN_SETTINGS,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "NetworkAuditScanner",
                    apiSource = "ConnectivityManager.getNetworkCapabilities(network).hasTransport(TRANSPORT_VPN)",
                    rawKeyValue = "isVpnActive=${snapshot.isVpnActive}; activeTransport=${snapshot.transportType}",
                    readMethod = "ConnectivityManager.allNetworks + activeNetwork",
                    riskReasonRu = "Без активного VPN-туннеля провайдер и владелец Wi-Fi видят IP-адреса назначения, SNI и метаданные соединений (кроме зашифрованного содержимого TLS).",
                    riskReasonEn = "Without an active VPN tunnel, the ISP or Wi-Fi operator can observe destination IPs, TLS SNI, and connection metadata.",
                    remediationStepsRu = "Настройки → Подключения → Другие настройки сети → VPN: настройте доверенный VPN (например WireGuard) и при желании включите «Постоянный VPN».",
                    remediationStepsEn = "Settings → Network & internet → VPN: configure a trusted VPN (e.g. WireGuard) and optionally enable Always-on VPN.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.VPN_SETTINGS),
                    expectedSettingKey = "TRANSPORT_VPN=true",
                    limitationsRu = "Сканер видит только наличие транспорта TRANSPORT_VPN в ОС, но не оценивает политику логирования или криптостойкость самого VPN-сервера.",
                    limitationsEn = "Detects only OS-level TRANSPORT_VPN; cannot evaluate the VPN provider's logging policy or server security."
                )
            ),
            AuditCheckItem(
                key = "net_proxy",
                category = CheckCategory.NETWORK,
                status = proxyStatus,
                weight = 8,
                rawValue = proxyValue,
                extraDetail = if (snapshot.hasProxy) "HTTP/PAC proxy configured" else "Direct connection",
                settingsTarget = SettingsTarget.WIFI_SETTINGS,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "NetworkAuditScanner",
                    apiSource = "LinkProperties.getHttpProxy() (host, port, pacFileUrl)",
                    rawKeyValue = "hasProxy=${snapshot.hasProxy}; proxy=${snapshot.proxyHost.ifBlank { "none" }}",
                    readMethod = "ConnectivityManager.getLinkProperties(activeNetwork)",
                    riskReasonRu = "Неизвестный HTTP/PAC-прокси может использоваться для перехвата и модификации трафика (MITM), особенно если в системе установлен пользовательский CA-сертификат.",
                    riskReasonEn = "An unexpected HTTP/PAC proxy can intercept or alter traffic (MITM), especially if paired with a user CA certificate.",
                    remediationStepsRu = "Настройки → Wi-Fi → настройки текущей сети → Дополнительно → Прокси → «Нет». Если прокси корпоративный — проверьте его адрес.",
                    remediationStepsEn = "Settings → Wi-Fi → active network → Advanced → Proxy → None (unless intentionally managed by your organization).",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.WIFI_SETTINGS),
                    expectedSettingKey = "LinkProperties.httpProxy=null",
                    limitationsRu = "Показывает только системный прокси активной сети; прозрачные прокси на уровне роутера или VPN не видны.",
                    limitationsEn = "Reports only the active network's configured proxy; transparent router-level or VPN proxies are invisible."
                )
            ),
            AuditCheckItem(
                key = "net_local_ports",
                category = CheckCategory.NETWORK,
                status = portRisk,
                weight = 8,
                rawValue = portValue,
                extraDetail = if (openPorts.isEmpty()) {
                    "Loopback-only check (5555,27042,27043,8080,8888,9090,22,23) clean"
                } else {
                    "127.0.0.1 open: ${openPorts.joinToString(", ")}"
                },
                settingsTarget = SettingsTarget.DEVELOPER_OPTIONS,
                confidence = EvidenceConfidence.CONFIRMED,
                moduleId = id,
                evidence = FindingEvidence(
                    moduleClass = "NetworkAuditScanner",
                    apiSource = "Loopback TCP Socket probe on 127.0.0.1 (timeout 55ms)",
                    rawKeyValue = "probed=${CURATED_LOCAL_PORTS.joinToString(",")}; open=${openPorts.joinToString(",").ifBlank { "none" }}",
                    readMethod = "java.net.Socket.connect(127.0.0.1:port, 55ms)",
                    riskReasonRu = if (5555 in openPorts) {
                        "Открытый порт 127.0.0.1:5555 указывает на активный демон ADB поверх TCP (adb tcpip 5555 / беспроводная отладка). Любой процесс на устройстве или в той же сети (если слушается 0.0.0.0) может атаковать ADB."
                    } else {
                        "Открытые локальные порты (5555=ADB TCP, 27042/27043=Frida, 23=Telnet, 22=SSH, 8080/8888/9090=прокси) могут говорить об активной отладке, перехвате или локальном прокси."
                    },
                    riskReasonEn = if (5555 in openPorts) {
                        "Open 127.0.0.1:5555 indicates ADB over TCP is active (adb tcpip 5555 / wireless debugging). This dramatically expands the local and network attack surface."
                    } else {
                        "Open loopback ports (5555=ADB TCP, 27042/27043=Frida, 23=Telnet, 22=SSH, 8080/8888/9090=proxies) may indicate active debugging, instrumentation, or local proxies."
                    },
                    remediationStepsRu = "1) Для порта 5555: Настройки → Для разработчиков → Беспроводная отладка → Выкл.\n2) С ПК выполните `adb disconnect`, затем `adb usb` (сбросит TCP-режим на USB).\n3) На Android 11+ беспроводная отладка использует случайный порт сопряжения — обязательно проверьте также флаг `adb_wifi_enabled`.",
                    remediationStepsEn = "1) For port 5555: Settings → Developer options → Wireless debugging → Off.\n2) From your computer run `adb disconnect`, then `adb usb` to stop TCP mode.\n3) On Android 11+ wireless debugging uses a dynamic pairing port — verify `adb_wifi_enabled` is also 0.",
                    intentAction = SettingsNavigator.primaryIntentAction(SettingsTarget.DEVELOPER_OPTIONS),
                    expectedSettingKey = "127.0.0.1:[5555,27042,27043,8080,8888,9090,22,23]=closed",
                    adbCommand = "adb disconnect && adb usb && adb shell settings put global adb_wifi_enabled 0",
                    limitationsRu = "Проверяется СТРОГО loopback 127.0.0.1 (без сканирования LAN). Случайные динамические порты беспроводной отладки Android 11+ не перебираются; приложение не видит PID/владельца порта из-за ограничений SELinux.",
                    limitationsEn = "Checks strictly 127.0.0.1 loopback (no LAN scan). Dynamic Android 11+ wireless debugging ports are not brute-forced, and SELinux prevents non-root apps from resolving the owning PID."
                )
            )
        ) + NetworkDeepScanners.buildSupplementalChecks(id, snapshot)
    }

    companion object {
        private val CURATED_LOCAL_PORTS = listOf(5555, 27042, 27043, 8080, 8888, 9090, 22, 23)
    }
}
