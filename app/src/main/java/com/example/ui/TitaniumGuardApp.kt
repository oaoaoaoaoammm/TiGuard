package com.example.ui

import android.content.ClipData
import android.content.ClipboardManager
import androidx.activity.compose.BackHandler
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AdminPanelSettings
import androidx.compose.material.icons.outlined.BugReport
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material.icons.outlined.WifiTethering
import androidx.compose.material.icons.rounded.AdminPanelSettings
import androidx.compose.material.icons.rounded.BrightnessAuto
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.WifiTethering
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.material3.ripple
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.deep.DeepAnalysisScreen
import com.example.deep.DeepAnalysisViewModel
import com.example.localization.AppStrings
import com.example.localization.stringsFor
import com.example.model.AuditCheckItem
import com.example.model.MainTab
import com.example.model.SettingsTarget
import com.example.model.ThemeMode
import com.example.ui.components.FindingDetailSheet
import com.example.ui.components.GoogleShieldLogoMark
import com.example.ui.components.LanguageTogglePill
import com.example.ui.screens.HistoryScreen
import com.example.ui.screens.KnoxChecklistScreen
import com.example.ui.screens.NetworkScreen
import com.example.ui.screens.ShieldScreen
import com.example.ui.theme.ExpressiveEffectsSpringColor
import com.example.ui.theme.LiquidAuraBlueDark
import com.example.ui.theme.LiquidAuraBlueLight
import com.example.ui.theme.LiquidAuraCyanDark
import com.example.ui.theme.LiquidAuraCyanLight
import com.example.ui.theme.LiquidAuraIndigoDark
import com.example.ui.theme.LiquidAuraIndigoLight
import com.example.ui.theme.LocalIsDarkTheme
import com.example.ui.theme.liquidBorderBrush
import com.example.ui.theme.liquidSurfaceColor
import com.example.util.SettingsNavigator
import kotlinx.coroutines.launch

@Composable
fun TitaniumGuardApp(
    viewModel: SecurityViewModel,
    isDarkTheme: Boolean,
    onToggleTheme: () -> Unit,
    onSelectThemeMode: (ThemeMode) -> Unit = {},
    deepViewModel: DeepAnalysisViewModel? = null
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val strings = remember(state.language) { stringsFor(state.language) }
    val snackbarHostState = remember { SnackbarHostState() }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val currentStrings by rememberUpdatedState(strings)

    var inspectedItem by remember { mutableStateOf<AuditCheckItem?>(null) }

    LaunchedEffect(viewModel) {
        viewModel.events.collect { event ->
            val msg = when (event) {
                SecurityEvent.AUDIT_SAVED -> currentStrings.scanCompleteSaved
                SecurityEvent.AUDIT_ERROR -> currentStrings.auditErrorMsg
                SecurityEvent.HISTORY_CLEARED -> currentStrings.historyClearedMsg
                SecurityEvent.REPORT_DELETED -> currentStrings.reportDeletedMsg
                SecurityEvent.STORAGE_ERROR -> currentStrings.storageErrorMsg
                SecurityEvent.CVE_SYNC_OK -> currentStrings.cveSyncOkMsg
                SecurityEvent.CVE_SYNC_ERROR -> currentStrings.cveSyncErrorMsg
                SecurityEvent.APK_INSPECT_OK -> currentStrings.apkInspectOkMsg
                SecurityEvent.APK_INSPECT_ERROR -> currentStrings.apkInspectErrorMsg
                SecurityEvent.COPIED_TO_CLIPBOARD -> currentStrings.copiedToClipboardMsg
                SecurityEvent.ICON_UPDATED_HINT -> currentStrings.iconUpdatedHint
                SecurityEvent.ICON_UNSUPPORTED_HINT -> currentStrings.iconUnsupportedHint
                SecurityEvent.ICON_KEPT_HINT -> currentStrings.iconKeptHint
            }
            snackbarHostState.currentSnackbarData?.dismiss()
            snackbarHostState.showSnackbar(msg)
        }
    }

    val openSettings: (SettingsTarget) -> Unit = remember(context) {
        { target ->
            val exact = SettingsNavigator.open(context, target)
            if (!exact && target != SettingsTarget.GENERAL_SETTINGS && target != SettingsTarget.NONE) {
                scope.launch {
                    snackbarHostState.currentSnackbarData?.dismiss()
                    snackbarHostState.showSnackbar(currentStrings.settingsUnavailable)
                }
            }
        }
    }

    val openAppDetails: (String) -> Unit = remember(context) {
        { pkg ->
            val ok = SettingsNavigator.openAppDetails(context, pkg)
            if (!ok) {
                scope.launch {
                    snackbarHostState.currentSnackbarData?.dismiss()
                    snackbarHostState.showSnackbar(currentStrings.settingsUnavailable)
                }
            }
        }
    }

    val copyText: (String) -> Unit = remember(context, viewModel) {
        { text ->
            val cm = context.getSystemService(ClipboardManager::class.java)
            cm?.setPrimaryClip(ClipData.newPlainText("Ti Guard", text))
            viewModel.notifyCopied()
        }
    }

    BackHandler(enabled = inspectedItem != null || state.selectedReportDetail != null || state.selectedTab != MainTab.SHIELD) {
        when {
            inspectedItem != null -> inspectedItem = null
            state.selectedReportDetail != null -> viewModel.closeReportDetail()
            else -> viewModel.selectTab(MainTab.SHIELD)
        }
    }

    val bgBase = MaterialTheme.colorScheme.background
    val isDark = LocalIsDarkTheme.current

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .background(bgBase)
            .drawWithCache {
                // Static ambient liquid aura behind frosted cards (0 FPS idle drain)
                val w = size.width
                val h = size.height
                if (w <= 2f || h <= 2f) {
                    return@drawWithCache onDrawBehind { }
                }
                val maxDim = size.maxDimension.coerceAtLeast(1f)
                val auraBlue = if (isDark) LiquidAuraBlueDark else LiquidAuraBlueLight
                val auraCyan = if (isDark) LiquidAuraCyanDark else LiquidAuraCyanLight
                val auraIndigo = if (isDark) LiquidAuraIndigoDark else LiquidAuraIndigoLight

                val c1 = Offset(w * 0.12f, h * 0.08f)
                val r1 = maxDim * 0.56f
                val b1 = Brush.radialGradient(
                    colors = listOf(auraBlue.copy(alpha = if (isDark) 0.24f else 0.16f), Color.Transparent),
                    center = c1,
                    radius = r1
                )

                val c2 = Offset(w * 0.92f, h * 0.18f)
                val r2 = maxDim * 0.52f
                val b2 = Brush.radialGradient(
                    colors = listOf(auraCyan.copy(alpha = if (isDark) 0.20f else 0.16f), Color.Transparent),
                    center = c2,
                    radius = r2
                )

                val c3 = Offset(w * 0.52f, h * 0.86f)
                val r3 = maxDim * 0.58f
                val b3 = Brush.radialGradient(
                    colors = listOf(auraIndigo.copy(alpha = if (isDark) 0.20f else 0.12f), Color.Transparent),
                    center = c3,
                    radius = r3
                )

                onDrawBehind {
                    drawCircle(brush = b1, center = c1, radius = r1)
                    drawCircle(brush = b2, center = c2, radius = r2)
                    drawCircle(brush = b3, center = c3, radius = r3)
                }
            }
    ) {
        val isExpanded = maxWidth >= 840.dp

        Scaffold(
            containerColor = Color.Transparent,
            contentWindowInsets = WindowInsets.safeDrawing,
            snackbarHost = { SnackbarHost(snackbarHostState) },
            topBar = {
                GoogleTopBar(
                    strings = strings,
                    state = state,
                    isDarkTheme = isDarkTheme,
                    onToggleTheme = onToggleTheme,
                    onToggleLanguage = viewModel::toggleLanguage
                )
            },
            bottomBar = {
                if (!isExpanded) {
                    FloatingLiquidNavBar(
                        selectedTab = state.selectedTab,
                        strings = strings,
                        onSelectTab = viewModel::selectTab
                    )
                }
            }
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                if (isExpanded) {
                    NavigationRail(
                        containerColor = Color.Transparent,
                        contentColor = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.fillMaxHeight()
                    ) {
                        Spacer(modifier = Modifier.weight(1f))
                        MainTab.entries.forEach { tab ->
                            val selected = state.selectedTab == tab
                            NavigationRailItem(
                                selected = selected,
                                onClick = { viewModel.selectTab(tab) },
                                icon = {
                                    Icon(
                                        imageVector = tabIcon(tab, selected),
                                        contentDescription = strings.tabLabel(tab)
                                    )
                                },
                                label = {
                                    Text(
                                        text = strings.tabLabel(tab),
                                        style = MaterialTheme.typography.labelSmall,
                                        maxLines = 1,
                                        softWrap = false,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                },
                                colors = NavigationRailItemDefaults.colors(
                                    selectedIconColor = MaterialTheme.colorScheme.onPrimaryContainer,
                                    selectedTextColor = MaterialTheme.colorScheme.onSurface,
                                    indicatorColor = MaterialTheme.colorScheme.primaryContainer,
                                    unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                    unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
                                ),
                                modifier = Modifier.testTag("rail_${tab.name.lowercase()}")
                            )
                        }
                        Spacer(modifier = Modifier.weight(1f))
                    }
                }

                Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.TopCenter
                ) {
                    val contentModifier = Modifier
                        .fillMaxSize()
                        .widthIn(max = 720.dp)

                    when (state.selectedTab) {
                        MainTab.SHIELD -> ShieldScreen(
                            state = state,
                            strings = strings,
                            onRunAudit = viewModel::runFullAudit,
                            onCancelAudit = viewModel::cancelAudit,
                            onSelectMode = viewModel::setScanMode,
                            onSelectThemeMode = onSelectThemeMode,
                            onSelectIconSyncPolicy = viewModel::setIconSyncPolicy,
                            onToggleFlagSecure = viewModel::setFlagSecure,
                            onToggleDynamicColor = viewModel::setUseDynamicColor,
                            onToggleReduceTransparency = viewModel::setReduceTransparency,
                            onToggleModule = viewModel::toggleModuleEnabled,
                            onSyncCveOnline = viewModel::syncCveDatabaseOnline,
                            onImportCveStream = viewModel::importCveFromStream,
                            onEnsureCveBaseline = viewModel::ensureCveBaselineLoaded,
                            onInspectApkUri = viewModel::inspectApkUri,
                            onOpenSettings = openSettings,
                            onInspectDetails = { inspectedItem = it },
                            onCopyText = copyText,
                            modifier = contentModifier
                        )
                        MainTab.DEEP -> if (deepViewModel != null) {
                            DeepAnalysisScreen(
                                viewModel = deepViewModel,
                                onCopyText = copyText,
                                modifier = contentModifier
                            )
                        }
                        MainTab.NETWORK -> NetworkScreen(
                            state = state,
                            strings = strings,
                            onRefreshNetwork = viewModel::refreshNetwork,
                            onOpenSettings = openSettings,
                            onInspectDetails = { inspectedItem = it },
                            onCopyText = copyText,
                            modifier = contentModifier
                        )
                        MainTab.KNOX -> KnoxChecklistScreen(
                            state = state,
                            strings = strings,
                            onToggleItem = viewModel::toggleChecklistItem,
                            onRefreshKnox = viewModel::refreshKnoxStatus,
                            onOpenSettings = openSettings,
                            onInspectDetails = { inspectedItem = it },
                            modifier = contentModifier
                        )
                        MainTab.HISTORY -> HistoryScreen(
                            state = state,
                            strings = strings,
                            onOpenReport = viewModel::openReportDetail,
                            onCloseReport = viewModel::closeReportDetail,
                            onDeleteReport = viewModel::deleteReport,
                            onClearAll = viewModel::clearAllHistory,
                            onGoToShield = { viewModel.selectTab(MainTab.SHIELD) },
                            onOpenSettings = openSettings,
                            onInspectDetails = { inspectedItem = it },
                            modifier = contentModifier
                        )
                    }
                }
            }
        }

        inspectedItem?.let { item ->
            FindingDetailSheet(
                item = item,
                language = state.language,
                strings = strings,
                onOpenSettings = openSettings,
                onOpenAppDetails = openAppDetails,
                onCopyText = copyText,
                onDismiss = { inspectedItem = null }
            )
        }

        state.pendingIconConfirmDark?.let { targetDark ->
            IconSwitchConfirmDialog(
                targetDark = targetDark,
                strings = strings,
                onConfirm = { dontAsk -> viewModel.confirmIconSwitch(applyIcon = true, dontAskAgain = dontAsk) },
                onKeepCurrent = { dontAsk -> viewModel.confirmIconSwitch(applyIcon = false, dontAskAgain = dontAsk) }
            )
        }
    }
}

@Composable
private fun IconSwitchConfirmDialog(
    targetDark: Boolean,
    strings: AppStrings,
    onConfirm: (dontAskAgain: Boolean) -> Unit,
    onKeepCurrent: (dontAskAgain: Boolean) -> Unit
) {
    var dontAskAgain by remember(targetDark) { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = { onKeepCurrent(false) },
        modifier = Modifier.testTag("icon_switch_dialog"),
        title = {
            Text(
                text = strings.iconSwitchDialogTitle,
                style = MaterialTheme.typography.titleMedium
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = strings.iconSwitchDialogBody(targetDark),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .minimumInteractiveComponentSize()
                        .clip(RoundedCornerShape(10.dp))
                        .clickable { dontAskAgain = !dontAskAgain }
                        .padding(vertical = 4.dp)
                        .testTag("icon_switch_dont_ask_row")
                ) {
                    Checkbox(
                        checked = dontAskAgain,
                        onCheckedChange = { dontAskAgain = it },
                        modifier = Modifier.testTag("icon_switch_dont_ask_checkbox")
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = strings.iconSwitchDontAskLabel,
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onConfirm(dontAskAgain) },
                modifier = Modifier.testTag("icon_switch_confirm_button")
            ) {
                Text(strings.iconSwitchConfirmBtn)
            }
        },
        dismissButton = {
            TextButton(
                onClick = { onKeepCurrent(dontAskAgain) },
                modifier = Modifier.testTag("icon_switch_keep_button")
            ) {
                Text(strings.iconSwitchKeepBtn)
            }
        }
    )
}

@Composable
private fun FloatingLiquidNavBar(
    selectedTab: MainTab,
    strings: AppStrings,
    onSelectTab: (MainTab) -> Unit
) {
    val isDark = LocalIsDarkTheme.current
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        contentAlignment = Alignment.Center
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 520.dp),
            shape = RoundedCornerShape(32.dp),
            color = liquidSurfaceColor(strong = true),
            border = androidx.compose.foundation.BorderStroke(1.dp, liquidBorderBrush()),
            shadowElevation = if (isDark) 0.dp else 10.dp,
            tonalElevation = 0.dp
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 6.dp, vertical = 5.dp),
                horizontalArrangement = Arrangement.spacedBy(4.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                MainTab.entries.forEach { tab ->
                    val selected = selectedTab == tab
                    val pillColor by animateColorAsState(
                        targetValue = if (selected) {
                            MaterialTheme.colorScheme.primaryContainer.copy(alpha = if (isDark) 0.92f else 0.96f)
                        } else Color.Transparent,
                        animationSpec = ExpressiveEffectsSpringColor,
                        label = "nav_pill"
                    )
                    val contentColor by animateColorAsState(
                        targetValue = if (selected) {
                            MaterialTheme.colorScheme.onPrimaryContainer
                        } else MaterialTheme.colorScheme.onSurfaceVariant,
                        animationSpec = ExpressiveEffectsSpringColor,
                        label = "nav_fg"
                    )
                    val interactionSource = remember { MutableInteractionSource() }

                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .minimumInteractiveComponentSize()
                            .clip(RoundedCornerShape(26.dp))
                            .background(pillColor)
                            .clickable(
                                interactionSource = interactionSource,
                                indication = ripple(bounded = true, color = MaterialTheme.colorScheme.primary.copy(alpha = 0.16f)),
                                role = Role.Tab,
                                onClick = { onSelectTab(tab) }
                            )
                            .padding(vertical = 7.dp, horizontal = 4.dp)
                            .testTag("nav_${tab.name.lowercase()}"),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(2.dp)
                        ) {
                            Icon(
                                imageVector = tabIcon(tab, selected),
                                contentDescription = strings.tabLabel(tab),
                                tint = contentColor,
                                modifier = Modifier.size(21.dp)
                            )
                            Text(
                                text = strings.tabLabel(tab),
                                style = MaterialTheme.typography.labelSmall,
                                color = contentColor,
                                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun GoogleTopBar(
    strings: AppStrings,
    state: SecurityUiState,
    isDarkTheme: Boolean,
    onToggleTheme: () -> Unit,
    onToggleLanguage: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .statusBarsPadding()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.weight(1f)
        ) {
            GoogleShieldLogoMark(
                modifier = Modifier.size(38.dp)
            )
            Spacer(modifier = Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = strings.appName,
                    style = MaterialTheme.typography.titleLarge,
                    color = MaterialTheme.colorScheme.onBackground,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .clip(CircleShape)
                            .background(
                                if (state.isScanning) MaterialTheme.colorScheme.primary
                                else MaterialTheme.colorScheme.secondary
                            )
                    )
                    Text(
                        text = strings.localOnlyBadge,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }

        Spacer(modifier = Modifier.width(6.dp))

        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            IconButton(
                onClick = onToggleTheme,
                modifier = Modifier.testTag("theme_toggle_button")
            ) {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(liquidSurfaceColor(strong = false))
                        .border(1.dp, liquidBorderBrush(), CircleShape),
                    contentAlignment = Alignment.Center
                ) {
                    val themeIcon = when (state.themeMode) {
                        ThemeMode.LIGHT -> Icons.Rounded.LightMode
                        ThemeMode.DARK -> Icons.Rounded.DarkMode
                        ThemeMode.AUTO -> Icons.Rounded.BrightnessAuto
                    }
                    Icon(
                        imageVector = themeIcon,
                        contentDescription = strings.themeModeLabel(state.themeMode),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(19.dp)
                    )
                }
            }
            LanguageTogglePill(
                current = state.language,
                onToggle = onToggleLanguage
            )
        }
    }
}

private fun tabIcon(tab: MainTab, selected: Boolean) = when (tab) {
    MainTab.SHIELD -> if (selected) Icons.Rounded.VerifiedUser else Icons.Outlined.VerifiedUser
    MainTab.DEEP -> if (selected) Icons.Rounded.BugReport else Icons.Outlined.BugReport
    MainTab.NETWORK -> if (selected) Icons.Rounded.WifiTethering else Icons.Outlined.WifiTethering
    MainTab.KNOX -> if (selected) Icons.Rounded.AdminPanelSettings else Icons.Outlined.AdminPanelSettings
    MainTab.HISTORY -> if (selected) Icons.Rounded.History else Icons.Outlined.History
}
