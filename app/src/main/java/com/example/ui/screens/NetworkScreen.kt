package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Http
import androidx.compose.material.icons.rounded.PrivacyTip
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.TextButton
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import com.example.localization.AppStrings
import com.example.model.AuditCheckItem
import com.example.model.SettingsTarget
import com.example.scanner.NetworkDeepScanners
import com.example.ui.SecurityUiState
import com.example.ui.components.AuditCheckRowCard
import com.example.ui.components.TitaniumCard
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.LocalIsDarkTheme
import com.example.ui.theme.geminiGradientColors
import com.example.ui.theme.liquidBorderBrush
import com.example.ui.theme.liquidSurfaceColor

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun NetworkScreen(
    state: SecurityUiState,
    strings: AppStrings,
    onRefreshNetwork: () -> Unit,
    onOpenSettings: (SettingsTarget) -> Unit,
    onInspectDetails: (AuditCheckItem) -> Unit,
    modifier: Modifier = Modifier,
    onCopyText: (String) -> Unit = {}
) {
    val snap = state.networkSnapshot
    var showDeepTable by remember { mutableStateOf(false) }
    var showExportDialog by remember { mutableStateOf(false) }

    val dnsLabel = when (snap.privateDnsMode) {
        "hostname" -> strings.dnsStrict
        "opportunistic" -> strings.dnsAuto
        "off" -> strings.dnsOff
        else -> strings.dnsUnknown
    }
    val dnsColor = when (snap.privateDnsMode) {
        "hostname" -> MaterialTheme.colorScheme.secondary
        "opportunistic" -> MaterialTheme.colorScheme.tertiary
        "off" -> MaterialTheme.colorScheme.error
        else -> MaterialTheme.colorScheme.tertiary
    }
    val dnsBg = when (snap.privateDnsMode) {
        "hostname" -> MaterialTheme.colorScheme.secondaryContainer
        "opportunistic" -> MaterialTheme.colorScheme.tertiaryContainer
        "off" -> MaterialTheme.colorScheme.errorContainer
        else -> MaterialTheme.colorScheme.tertiaryContainer
    }
    val speedText = when {
        snap.wifiLinkSpeedMbps != null -> {
            val band = snap.wifiFrequencyMhz?.let { freq ->
                when {
                    freq >= 5900 -> " · 6 GHz"
                    freq >= 5000 -> " · 5 GHz"
                    freq >= 2400 -> " · 2.4 GHz"
                    else -> ""
                }
            }.orEmpty()
            "${snap.wifiLinkSpeedMbps} Mbps$band"
        }
        snap.downKbps > 0 -> "${snap.downKbps / 1000} Mbps est."
        else -> "—"
    }

    val isDark = LocalIsDarkTheme.current
    val gradientStops = geminiGradientColors()

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .background(Color.Transparent),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Minimal frosted liquid glass header card with delicate One UI concentric arcs
        item {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(28.dp))
                    .background(liquidSurfaceColor(strong = false))
                    .border(1.dp, liquidBorderBrush(), RoundedCornerShape(28.dp))
            ) {
                Canvas(modifier = Modifier.matchParentSize()) {
                    if (size.width <= 2f || size.height <= 2f) return@Canvas
                    val origin = Offset(size.width * 0.92f, size.height * 0.24f)
                    listOf(52.dp, 98.dp, 146.dp).forEachIndexed { idx, radiusDp ->
                        val ringColor = gradientStops[idx.coerceAtMost(gradientStops.lastIndex)]
                        drawCircle(
                            color = ringColor.copy(alpha = (if (isDark) 0.20f else 0.14f) - idx * 0.03f),
                            radius = radiusDp.toPx(),
                            center = origin,
                            style = Stroke(width = 1.25.dp.toPx())
                        )
                    }
                }

                Column(modifier = Modifier.padding(20.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            modifier = Modifier
                                .weight(1f, fill = false)
                                .clip(RoundedCornerShape(50))
                                .background(liquidSurfaceColor(strong = true))
                                .border(1.dp, liquidBorderBrush(), RoundedCornerShape(50))
                                .padding(horizontal = 11.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(
                                        if (snap.isConnected) MaterialTheme.colorScheme.secondary
                                        else MaterialTheme.colorScheme.error
                                    )
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = if (snap.isConnected) strings.networkConnected else strings.networkOffline,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurface,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
                            )
                        }

                        Spacer(modifier = Modifier.width(8.dp))

                        FilledTonalButton(
                            onClick = onRefreshNetwork,
                            shape = RoundedCornerShape(50),
                            colors = ButtonDefaults.filledTonalButtonColors(
                                containerColor = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.88f),
                                contentColor = MaterialTheme.colorScheme.onPrimaryContainer
                            ),
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                            modifier = Modifier
                                .minimumInteractiveComponentSize()
                                .testTag("refresh_network_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Refresh,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(modifier = Modifier.width(5.dp))
                            Text(
                                text = strings.refreshNetwork,
                                style = MaterialTheme.typography.labelLarge,
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(14.dp))
                    Text(
                        text = strings.networkHeaderTitle,
                        style = MaterialTheme.typography.headlineMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(modifier = Modifier.height(3.dp))
                    Text(
                        text = strings.networkHeaderSubtitle,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Spacer(modifier = Modifier.height(14.dp))
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        NetworkPillChip(
                            text = strings.transportLabel(snap.transportType),
                            fg = MaterialTheme.colorScheme.primary
                        )
                        NetworkPillChip(
                            text = if (snap.isCaptivePortal) {
                                strings.captivePortalLabel
                            } else if (snap.isValidated) {
                                strings.validatedLabel
                            } else if (snap.isMetered) {
                                strings.meteredLabel
                            } else strings.unmeteredLabel,
                            fg = if (snap.isCaptivePortal) {
                                MaterialTheme.colorScheme.tertiary
                            } else MaterialTheme.colorScheme.secondary
                        )
                        NetworkPillChip(
                            text = "${strings.wifiSecurityLabel}: ${snap.wifiSecurityType}",
                            fg = when (snap.wifiSecurityType) {
                                "WPA3", "OWE (Enhanced Open)" -> MaterialTheme.colorScheme.secondary
                                "OPEN", "WEP" -> MaterialTheme.colorScheme.error
                                else -> MaterialTheme.colorScheme.onSurfaceVariant
                            }
                        )
                        NetworkPillChip(
                            text = if (snap.openLocalPorts.isEmpty()) {
                                "${strings.localPortsLabel}: ${strings.cleanLabel}"
                            } else {
                                "${strings.localPortsLabel}: ${snap.openLocalPorts.joinToString(",")}"
                            },
                            fg = if (snap.openLocalPorts.isEmpty()) {
                                MaterialTheme.colorScheme.secondary
                            } else MaterialTheme.colorScheme.error
                        )
                        NetworkPillChip(
                            text = strings.networkFlagSecureBadge,
                            fg = MaterialTheme.colorScheme.primary
                        )
                    }
                }
            }
        }

        // 2x2 Frosted Telemetry Grid
        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    NetworkMetricTile(
                        icon = Icons.Rounded.Dns,
                        title = strings.metricPrivateDns,
                        value = dnsLabel,
                        subValue = snap.privateDnsHost.ifBlank { "mode=${snap.privateDnsMode}" },
                        accent = dnsColor,
                        iconBg = dnsBg,
                        modifier = Modifier.weight(1f)
                    )
                    NetworkMetricTile(
                        icon = Icons.Rounded.VpnKey,
                        title = strings.metricVpn,
                        value = if (snap.isVpnActive) strings.vpnActive else strings.vpnInactive,
                        subValue = if (snap.isVpnActive) "TRANSPORT_VPN" else "Direct ISP",
                        accent = if (snap.isVpnActive) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.tertiary,
                        iconBg = if (snap.isVpnActive) MaterialTheme.colorScheme.secondaryContainer else MaterialTheme.colorScheme.tertiaryContainer,
                        modifier = Modifier.weight(1f)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    NetworkMetricTile(
                        icon = Icons.Rounded.Http,
                        title = strings.metricProxy,
                        value = if (snap.hasProxy) strings.proxyDetected else strings.proxyNone,
                        subValue = snap.proxyHost.ifBlank { "No HTTP relay" },
                        accent = if (snap.hasProxy) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.secondary,
                        iconBg = if (snap.hasProxy) MaterialTheme.colorScheme.tertiaryContainer else MaterialTheme.colorScheme.secondaryContainer,
                        modifier = Modifier.weight(1f)
                    )
                    NetworkMetricTile(
                        icon = Icons.Rounded.Speed,
                        title = strings.metricSpeedBand,
                        value = speedText,
                        subValue = if (snap.interfaceName.isNotBlank()) "${strings.interfaceLabel}: ${snap.interfaceName}" else "—",
                        accent = MaterialTheme.colorScheme.primary,
                        iconBg = MaterialTheme.colorScheme.primaryContainer,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // Quick jumps
        item {
            TitaniumCard {
                Text(
                    text = strings.quickActionsTitle,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    QuickNavButton(
                        label = strings.actionPrivateDns,
                        icon = Icons.Rounded.Dns,
                        onClick = { onOpenSettings(SettingsTarget.PRIVATE_DNS_SETTINGS) },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("jump_private_dns")
                    )
                    QuickNavButton(
                        label = strings.actionVpn,
                        icon = Icons.Rounded.VpnKey,
                        onClick = { onOpenSettings(SettingsTarget.VPN_SETTINGS) },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("jump_vpn")
                    )
                    QuickNavButton(
                        label = strings.actionWifi,
                        icon = Icons.Rounded.Wifi,
                        onClick = { onOpenSettings(SettingsTarget.WIFI_SETTINGS) },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("jump_wifi")
                    )
                }
                if (snap.ipAddresses.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(12.dp))
                    Text(
                        text = "${strings.ipLabel}: ${snap.ipAddresses.joinToString(", ")}",
                        style = MaterialTheme.typography.labelMedium.copy(
                            fontFamily = JetBrainsMonoFontFamily
                        ),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }

        // Minimal frosted privacy info card
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(20.dp))
                    .background(MaterialTheme.colorScheme.primaryContainer.copy(alpha = if (isDark) 0.40f else 0.55f))
                    .border(1.dp, liquidBorderBrush(MaterialTheme.colorScheme.primary.copy(alpha = 0.35f)), RoundedCornerShape(20.dp))
                    .padding(14.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = Icons.Rounded.PrivacyTip,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp)
                )
                Spacer(modifier = Modifier.width(12.dp))
                Text(
                    text = strings.networkPrivacyNote,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }
        }

        // Hyper-detailed 7-section collapsible network telemetry table + redacted export
        item {
            TitaniumCard(contentPadding = PaddingValues(14.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextButton(
                        onClick = { showDeepTable = !showDeepTable },
                        modifier = Modifier.minimumInteractiveComponentSize()
                    ) {
                        Text(
                            text = strings.netDeepDetailsTitle,
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Spacer(Modifier.width(4.dp))
                        Icon(
                            imageVector = if (showDeepTable) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary
                        )
                    }
                    OutlinedButton(
                        onClick = { showExportDialog = true },
                        shape = RoundedCornerShape(50),
                        border = BorderStroke(1.dp, liquidBorderBrush()),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("copy_network_report_button")
                    ) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(5.dp))
                        Text(
                            text = strings.forensicCopyCmd,
                            style = MaterialTheme.typography.labelSmall,
                            maxLines = 1,
                            softWrap = false
                        )
                    }
                }
                if (showDeepTable) {
                    Spacer(Modifier.height(6.dp))
                    NetDetailSection(
                        title = strings.netDeepSectionConn,
                        rows = listOf(
                            "transport" to snap.transportType,
                            "validated / captive" to "${snap.isValidated} / ${snap.isCaptivePortal}",
                            "metered / notRoaming" to "${snap.isMetered} / ${snap.isNotRoaming}",
                            "interface" to snap.interfaceName.ifBlank { "none" },
                            "down / up kbps" to "${snap.downKbps} / ${snap.upKbps}"
                        )
                    )
                    NetDetailSection(
                        title = strings.netDeepSectionWifi,
                        rows = listOf(
                            "security (API 31+)" to snap.wifiSecurityType,
                            "SSID / BSSID" to "${snap.wifiSsidState} / ${snap.wifiBssidState}",
                            "freq / ch / speed / RSSI" to "${snap.wifiFrequencyMhz ?: "n/a"} MHz / ch ${snap.wifiChannel ?: "n/a"} / ${snap.wifiLinkSpeedMbps ?: "n/a"} Mbps / ${snap.wifiRssiDbm ?: "n/a"} dBm",
                            "MAC randomization" to snap.wifiMacRandomizedState
                        )
                    )
                    NetDetailSection(
                        title = strings.netDeepSectionIpDns,
                        rows = listOf(
                            "IPv4 / prefixes" to "${snap.ipAddresses.joinToString(",").ifBlank { "none" }} (${snap.linkPrefixes.joinToString(",").ifBlank { "n/a" }})",
                            "IPv6" to snap.ipv6Addresses.joinToString(",").ifBlank { "none" },
                            "gateway" to snap.gatewayAddresses.joinToString(",").ifBlank { "none" },
                            "DNS servers" to snap.dnsServers.joinToString(",").ifBlank { "none" },
                            "DHCP server" to snap.dhcpServer,
                            "Private DNS" to "${snap.privateDnsMode} (${snap.privateDnsHost.ifBlank { "empty" }})"
                        )
                    )
                    NetDetailSection(
                        title = strings.netDeepSectionVpnProxy,
                        rows = listOf(
                            "TRANSPORT_VPN" to "${snap.isVpnActive}",
                            "always-on / lockdown" to "${snap.vpnAlwaysOnHint} / ${snap.vpnLockdownHint}",
                            "HTTP proxy / PAC" to "${snap.proxyHost.ifBlank { "none" }} / ${snap.proxyPacUrl.ifBlank { "none" }}",
                            "Global.HTTP_PROXY" to snap.globalHttpProxySetting
                        )
                    )
                    NetDetailSection(
                        title = strings.netDeepSectionPortsAdb,
                        rows = listOf(
                            "loopback open" to snap.openLocalPorts.joinToString(",").ifBlank { "none" },
                            "adb_wifi_enabled" to snap.adbWifiEnabled,
                            "service.adb.tcp.port" to snap.adbTcpPortProp,
                            "paired hosts" to snap.pairedWirelessDevicesState
                        )
                    )
                    NetDetailSection(
                        title = strings.netDeepSectionCellTether,
                        rows = listOf(
                            "cellular / roaming" to "${snap.cellularGeneration} / ${snap.isRoaming}",
                            "dataSaver / airplane" to "${snap.dataSaverState} / ${snap.airplaneModeOn}",
                            "tethering / Wi-Fi Direct" to "${snap.tetheringState} / ${snap.wifiDirectState}"
                        )
                    )
                    NetDetailSection(
                        title = strings.netDeepSectionActive,
                        rows = listOf(
                            "foreign sockets" to snap.activeConnectionsState
                        )
                    )
                }
            }
        }

        // Network security check cards
        items(state.networkChecks, key = { it.key }) { item ->
            AuditCheckRowCard(
                item = item,
                strings = strings,
                onOpenSettings = onOpenSettings,
                onInspectDetails = onInspectDetails
            )
        }
    }

    if (showExportDialog) {
        AlertDialog(
            onDismissRequest = { showExportDialog = false },
            containerColor = MaterialTheme.colorScheme.surfaceContainerLowest,
            title = { Text(strings.netExportWarnTitle) },
            text = { Text(strings.netExportWarnBody) },
            confirmButton = {
                TextButton(onClick = {
                    showExportDialog = false
                    onCopyText(NetworkDeepScanners.formatNetworkReportForClipboard(snap, includeSensitiveFields = false))
                }) {
                    Text(strings.netExportRedactedBtn)
                }
            },
            dismissButton = {
                TextButton(onClick = {
                    showExportDialog = false
                    onCopyText(NetworkDeepScanners.formatNetworkReportForClipboard(snap, includeSensitiveFields = true))
                }) {
                    Text(strings.netExportFullBtn, color = MaterialTheme.colorScheme.error)
                }
            }
        )
    }
}

@Composable
private fun NetDetailSection(
    title: String,
    rows: List<Pair<String, String>>
) {
    Column(modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Text(
            text = title,
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.primary
        )
        Spacer(Modifier.height(2.dp))
        rows.forEach { (k, v) ->
            Text(
                text = "$k = $v",
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun NetworkPillChip(text: String, fg: Color) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(liquidSurfaceColor(strong = true))
            .border(1.dp, liquidBorderBrush(), RoundedCornerShape(50))
            .padding(horizontal = 11.dp, vertical = 5.dp)
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = fg,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun NetworkMetricTile(
    icon: ImageVector,
    title: String,
    value: String,
    subValue: String,
    accent: Color,
    iconBg: Color,
    modifier: Modifier = Modifier
) {
    TitaniumCard(
        modifier = modifier,
        contentPadding = PaddingValues(14.dp)
    ) {
        Box(
            modifier = Modifier
                .size(36.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(iconBg.copy(alpha = 0.88f)),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = accent,
                modifier = Modifier.size(19.dp)
            )
        }
        Spacer(modifier = Modifier.height(10.dp))
        Text(
            text = title,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
        Spacer(modifier = Modifier.height(2.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.titleMedium,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
        Spacer(modifier = Modifier.height(2.dp))
        Text(
            text = subValue,
            style = MaterialTheme.typography.labelSmall,
            color = accent,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun QuickNavButton(
    label: String,
    icon: ImageVector,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    OutlinedButton(
        onClick = onClick,
        shape = RoundedCornerShape(18.dp),
        border = BorderStroke(1.dp, liquidBorderBrush()),
        colors = ButtonDefaults.outlinedButtonColors(
            containerColor = liquidSurfaceColor(strong = false),
            contentColor = MaterialTheme.colorScheme.onSurface
        ),
        contentPadding = PaddingValues(horizontal = 6.dp, vertical = 12.dp),
        modifier = modifier.minimumInteractiveComponentSize()
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(20.dp)
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}
