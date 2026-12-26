package com.example.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.HelpOutline
import androidx.compose.material.icons.rounded.AdminPanelSettings
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Smartphone
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.material3.ripple
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.localization.AppStrings
import com.example.model.AuditCheckItem
import com.example.model.CheckCategory
import com.example.model.CheckStatus
import com.example.model.LastScanState
import com.example.model.ScanMode
import com.example.model.SettingsTarget
import com.example.model.ThemeMode
import com.example.ui.SecurityUiState
import com.example.ui.components.AuditCheckRowCard
import com.example.ui.components.CapabilitiesLimitsSheet
import com.example.ui.components.ScannerToolsSheet
import com.example.ui.components.ScoreExplainabilitySheet
import com.example.ui.components.TitaniumCard
import com.example.ui.components.TitaniumRadarGauge
import com.example.ui.components.formatTimestamp
import com.example.ui.components.scoreAccentColor
import com.example.ui.theme.ExpressiveEffectsSpringColor
import com.example.ui.theme.LiquidAuraBlueDark
import com.example.ui.theme.LiquidAuraBlueLight
import com.example.ui.theme.LiquidAuraCyanDark
import com.example.ui.theme.LiquidAuraCyanLight
import com.example.ui.theme.LocalIsDarkTheme
import com.example.ui.theme.geminiGradientColors
import com.example.ui.theme.liquidBorderBrush
import com.example.ui.theme.liquidSurfaceColor
import java.io.InputStream

private enum class AuditFilter {
    ALL,
    ISSUES,
    SYSTEM,
    KNOX,
    CRYPTO,
    BANKING,
    APPS,
    ACCESSIBILITY,
    ENCRYPTION,
    CVE,
    UNREADABLE
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ShieldScreen(
    state: SecurityUiState,
    strings: AppStrings,
    onRunAudit: () -> Unit,
    onSelectMode: (ScanMode) -> Unit,
    onToggleFlagSecure: (Boolean) -> Unit,
    onToggleDynamicColor: (Boolean) -> Unit,
    onToggleReduceTransparency: (Boolean) -> Unit,
    onToggleModule: (String, Boolean) -> Unit,
    onSyncCveOnline: () -> Unit,
    onImportCveStream: (() -> InputStream) -> Unit,
    onEnsureCveBaseline: () -> Unit,
    onInspectApkUri: (Uri) -> Unit,
    onOpenSettings: (SettingsTarget) -> Unit,
    onInspectDetails: (AuditCheckItem) -> Unit,
    modifier: Modifier = Modifier,
    onCancelAudit: () -> Unit = {},
    onSelectThemeMode: (ThemeMode) -> Unit = {},
    onSelectIconSyncPolicy: (com.example.model.IconSyncPolicy) -> Unit = {},
    onCopyText: (String) -> Unit = {}
) {
    val haptic = LocalHapticFeedback.current
    val context = LocalContext.current
    var activeFilter by rememberSaveable { mutableStateOf(AuditFilter.ALL) }
    var showExplainSheet by rememberSaveable { mutableStateOf(false) }
    var showLimitsSheet by rememberSaveable { mutableStateOf(false) }
    var showToolsSheet by rememberSaveable { mutableStateOf(false) }

    val apkPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) onInspectApkUri(uri)
    }

    val cveJsonLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            onImportCveStream {
                context.contentResolver.openInputStream(uri)
                    ?: error("Cannot open selected JSON")
            }
        }
    }

    val filteredChecks = remember(state.allChecks, activeFilter) {
        when (activeFilter) {
            AuditFilter.ALL -> state.allChecks
            AuditFilter.ISSUES -> state.allChecks.filter {
                it.status == CheckStatus.CRITICAL || it.status == CheckStatus.WARNING
            }
            AuditFilter.SYSTEM -> state.allChecks.filter { it.category == CheckCategory.SYSTEM }
            AuditFilter.KNOX -> state.allChecks.filter { it.category == CheckCategory.KNOX }
            AuditFilter.CRYPTO -> state.allChecks.filter { it.category == CheckCategory.CRYPTO }
            AuditFilter.BANKING -> state.allChecks.filter { it.category == CheckCategory.BANKING }
            AuditFilter.APPS -> state.allChecks.filter { it.category == CheckCategory.APPS }
            AuditFilter.ACCESSIBILITY -> state.allChecks.filter { it.category == CheckCategory.ACCESSIBILITY }
            AuditFilter.ENCRYPTION -> state.allChecks.filter { it.category == CheckCategory.ENCRYPTION }
            AuditFilter.CVE -> state.allChecks.filter { it.category == CheckCategory.CVE }
            AuditFilter.UNREADABLE -> state.allChecks.filter { it.status == CheckStatus.UNREADABLE }
        }
    }

    val lastSaved = state.lastScanState as? LastScanState.Available
    val hasSavedScan = lastSaved != null
    val score = lastSaved?.totalScore ?: 0
    val statusHeadline = when {
        state.isScanning -> strings.moduleLabel(state.currentScanModuleId)
        !hasSavedScan -> if (state.lastScanState is LastScanState.Loading) strings.loadingLabel else strings.neverScanned
        score >= 90 -> strings.statusProtected
        score >= 70 -> strings.statusProtected
        score >= 50 -> strings.statusModerate
        else -> strings.statusAtRisk
    }
    val lastScanLabel = remember(state.lastScanState, state.language, strings) {
        when (val ls = state.lastScanState) {
            is LastScanState.Loading -> strings.lastScanLoading
            is LastScanState.None -> strings.neverScanned
            is LastScanState.Unavailable -> "${strings.lastScanUnavailable} (${ls.reason})"
            is LastScanState.Available -> {
                val rel = formatRelativeTime(ls.timestamp, strings)
                val dur = if (ls.durationMs > 0L) " • ${ls.durationMs}ms" else ""
                "${strings.lastScanPrefix} ${formatTimestamp(ls.timestamp, state.language)} ($rel) • ${strings.scanModeLabel(ls.scanMode)}$dur"
            }
        }
    }

    val isDark = LocalIsDarkTheme.current
    val gradientStops = geminiGradientColors()
    val heroBaseColor = liquidSurfaceColor(strong = false)

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .background(Color.Transparent)
            .testTag("shield_lazy_list"),
        contentPadding = PaddingValues(top = 4.dp, bottom = 20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Minimal frosted liquid glass hero card
        item {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp)
                    .clip(RoundedCornerShape(28.dp))
                    .background(heroBaseColor)
                    .border(1.dp, liquidBorderBrush(), RoundedCornerShape(28.dp))
            ) {
                Spacer(
                    modifier = Modifier
                        .matchParentSize()
                        .drawWithCache {
                            val w = size.width
                            val h = size.height
                            if (w <= 2f || h <= 2f) {
                                return@drawWithCache onDrawBehind { }
                            }
                            val maxDim = size.maxDimension.coerceAtLeast(1f)
                            val blueOrb = if (isDark) LiquidAuraBlueDark else LiquidAuraBlueLight
                            val cyanOrb = if (isDark) LiquidAuraCyanDark else LiquidAuraCyanLight

                            val c1 = Offset(w * 0.14f, h * 0.14f)
                            val r1 = maxDim * 0.60f
                            val b1 = Brush.radialGradient(
                                colors = listOf(blueOrb.copy(alpha = if (isDark) 0.18f else 0.12f), Color.Transparent),
                                center = c1,
                                radius = r1
                            )

                            val c2 = Offset(w * 0.88f, h * 0.22f)
                            val r2 = maxDim * 0.56f
                            val b2 = Brush.radialGradient(
                                colors = listOf(cyanOrb.copy(alpha = if (isDark) 0.14f else 0.12f), Color.Transparent),
                                center = c2,
                                radius = r2
                            )

                            onDrawBehind {
                                drawCircle(brush = b1, center = c1, radius = r1)
                                drawCircle(brush = b2, center = c2, radius = r2)
                            }
                        }
                )

                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 18.dp, vertical = 18.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    // Device identity badge + Android release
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
                                .padding(horizontal = 12.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                imageVector = if (state.deviceIdentity?.isS25Ultra == true) {
                                    Icons.Rounded.Smartphone
                                } else Icons.Rounded.Devices,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(15.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = if (state.deviceIdentity?.isS25Ultra == true) {
                                    strings.s25DetectedBadge
                                } else {
                                    state.deviceIdentity?.displayLabel ?: strings.genericDeviceBadge
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        state.deviceIdentity?.let { id ->
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = "Android ${id.androidRelease}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                softWrap = false
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(12.dp))

                    // Minimal two-line liquid capsule scan mode selector (never truncates RU labels)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(24.dp))
                            .background(MaterialTheme.colorScheme.surfaceContainer.copy(alpha = if (isDark) 0.55f else 0.72f))
                            .border(1.dp, liquidBorderBrush(), RoundedCornerShape(24.dp))
                            .padding(4.dp),
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        ScanMode.entries.forEach { mode ->
                            val selected = state.scanMode == mode
                            val pillBg by animateColorAsState(
                                targetValue = if (selected) {
                                    liquidSurfaceColor(strong = true)
                                } else Color.Transparent,
                                animationSpec = ExpressiveEffectsSpringColor,
                                label = "mode_pill"
                            )
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .minimumInteractiveComponentSize()
                                    .clip(RoundedCornerShape(20.dp))
                                    .background(pillBg)
                                    .then(
                                        if (selected) {
                                            Modifier.border(
                                                1.dp,
                                                liquidBorderBrush(MaterialTheme.colorScheme.primary.copy(alpha = 0.5f)),
                                                RoundedCornerShape(20.dp)
                                            )
                                        } else Modifier
                                    )
                                    .clickable { onSelectMode(mode) }
                                    .padding(vertical = 7.dp, horizontal = 4.dp)
                                    .testTag("scan_mode_${mode.name.lowercase()}"),
                                contentAlignment = Alignment.Center
                            ) {
                                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                    Text(
                                        text = strings.scanModeLabel(mode),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = if (selected) {
                                            MaterialTheme.colorScheme.primary
                                        } else MaterialTheme.colorScheme.onSurfaceVariant,
                                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                                        maxLines = 1,
                                        softWrap = false,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = mode.estimatedSecondsLabel,
                                        style = MaterialTheme.typography.labelSmall.copy(
                                            fontSize = 10.sp,
                                            lineHeight = 12.sp
                                        ),
                                        color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.85f),
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                }
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(14.dp))

                    TitaniumRadarGauge(
                        score = score,
                        hasScore = hasSavedScan,
                        isScanning = state.isScanning,
                        scanProgress = state.scanProgress,
                        statusText = if (state.isScanning) strings.scanning else statusHeadline,
                        subtitleText = if (state.isScanning) strings.moduleLabel(state.currentScanModuleId) else lastScanLabel
                    )

                    if (!state.isScanning) {
                        val savedBadgeText = when (val ls = state.lastScanState) {
                            is LastScanState.Available ->
                                "${strings.reportDetailTitle}: ${ls.totalScore}% • ${strings.passedShort} ${ls.passedCount} / ${strings.warningShort} ${ls.warningCount} / ${strings.criticalShort} ${ls.criticalCount}"
                            is LastScanState.None -> strings.neverScanned
                            is LastScanState.Unavailable -> strings.lastScanUnavailable
                            is LastScanState.Loading -> strings.lastScanLoading
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = savedBadgeText,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.testTag("last_scan_state_label")
                        )
                    }

                    Spacer(modifier = Modifier.height(10.dp))

                    // Overflow-safe FlowRow for status counts (from last saved scan when available)
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterHorizontally),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        SummaryCountBadge(
                            count = lastSaved?.passedCount ?: 0,
                            label = strings.passedShort,
                            color = MaterialTheme.colorScheme.secondary,
                            bg = MaterialTheme.colorScheme.secondaryContainer
                        )
                        SummaryCountBadge(
                            count = lastSaved?.warningCount ?: 0,
                            label = strings.warningShort,
                            color = MaterialTheme.colorScheme.tertiary,
                            bg = MaterialTheme.colorScheme.tertiaryContainer
                        )
                        SummaryCountBadge(
                            count = lastSaved?.criticalCount ?: 0,
                            label = strings.criticalShort,
                            color = MaterialTheme.colorScheme.error,
                            bg = MaterialTheme.colorScheme.errorContainer
                        )
                        if (state.scoreBreakdown.unreadableCount > 0 && hasSavedScan) {
                            SummaryCountBadge(
                                count = state.scoreBreakdown.unreadableCount,
                                label = strings.unreadableShort,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                bg = MaterialTheme.colorScheme.surfaceContainerHigh
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(16.dp))

                    // Crisp Google x Samsung blue liquid capsule primary CTA
                    val ctaContentColor = if (isDark) Color(0xFF0A1424) else Color.White
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(52.dp)
                            .alpha(if (state.isScanning) 0.72f else 1f)
                            .clip(RoundedCornerShape(50))
                            .background(Brush.horizontalGradient(colors = gradientStops))
                            .border(
                                1.dp,
                                Color.White.copy(alpha = if (isDark) 0.25f else 0.35f),
                                RoundedCornerShape(50)
                            )
                            .clickable(
                                enabled = true,
                                role = Role.Button,
                                interactionSource = null,
                                indication = ripple(color = ctaContentColor.copy(alpha = 0.25f)),
                                onClick = {
                                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                    if (state.isScanning) onCancelAudit() else onRunAudit()
                                }
                            )
                            .testTag("run_audit_button"),
                        contentAlignment = Alignment.Center
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.Center,
                            modifier = Modifier.padding(horizontal = 16.dp)
                        ) {
                            Icon(
                                imageVector = if (state.isScanning) Icons.Rounded.Radar else Icons.Rounded.VerifiedUser,
                                contentDescription = null,
                                tint = ctaContentColor,
                                modifier = Modifier.size(20.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = if (state.isScanning) "${strings.scanning} (${strings.cancel})" else strings.runAudit,
                                style = MaterialTheme.typography.titleMedium,
                                color = ctaContentColor,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))

                    // Secondary liquid action pills (explainability, honest limits, tools)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedButton(
                            onClick = { showExplainSheet = true },
                            shape = RoundedCornerShape(50),
                            border = BorderStroke(1.dp, liquidBorderBrush()),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                            modifier = Modifier
                                .weight(1f)
                                .minimumInteractiveComponentSize()
                                .testTag("explain_score_button")
                        ) {
                            Icon(Icons.AutoMirrored.Rounded.HelpOutline, null, Modifier.size(16.dp))
                            Spacer(Modifier.width(5.dp))
                            Text(
                                text = strings.explainScoreTitle,
                                style = MaterialTheme.typography.labelSmall,
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        OutlinedButton(
                            onClick = { showLimitsSheet = true },
                            shape = RoundedCornerShape(50),
                            border = BorderStroke(1.dp, liquidBorderBrush()),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                            modifier = Modifier
                                .minimumInteractiveComponentSize()
                                .testTag("limits_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Policy,
                                contentDescription = strings.limitsTitle,
                                modifier = Modifier.size(17.dp)
                            )
                        }
                        OutlinedButton(
                            onClick = {
                                onEnsureCveBaseline()
                                showToolsSheet = true
                            },
                            shape = RoundedCornerShape(50),
                            border = BorderStroke(1.dp, liquidBorderBrush()),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                            modifier = Modifier
                                .minimumInteractiveComponentSize()
                                .testTag("tools_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Tune,
                                contentDescription = strings.toolsSheetTitle,
                                modifier = Modifier.size(17.dp)
                            )
                        }
                    }
                }
            }
        }

        // Spacious 2x2 liquid glass pillar metric grid (zero Russian text clipping)
        item {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    PillarMetricCard(
                        icon = Icons.Rounded.VerifiedUser,
                        label = strings.pillarSystem,
                        score = state.scoreBreakdown.systemScore,
                        loaded = hasSavedScan,
                        modifier = Modifier.weight(1f)
                    )
                    PillarMetricCard(
                        icon = Icons.Rounded.Apps,
                        label = strings.filterApps,
                        score = state.scoreBreakdown.appScore,
                        loaded = hasSavedScan,
                        modifier = Modifier.weight(1f)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    PillarMetricCard(
                        icon = Icons.Rounded.Wifi,
                        label = strings.pillarNetwork,
                        score = state.scoreBreakdown.networkScore,
                        loaded = hasSavedScan,
                        modifier = Modifier.weight(1f)
                    )
                    PillarMetricCard(
                        icon = Icons.Rounded.AdminPanelSettings,
                        label = strings.pillarKnox,
                        score = state.scoreBreakdown.knoxScore,
                        loaded = true,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // Section header & translucent filter chips
        item {
            Column(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = strings.checksSectionTitle,
                    style = MaterialTheme.typography.headlineSmall,
                    color = MaterialTheme.colorScheme.onBackground,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)
                )
                val chips = remember(strings) {
                    listOf(
                        AuditFilter.ALL to strings.filterAll,
                        AuditFilter.ISSUES to strings.filterIssues,
                        AuditFilter.SYSTEM to strings.categoryLabel(CheckCategory.SYSTEM),
                        AuditFilter.APPS to strings.filterApps,
                        AuditFilter.ACCESSIBILITY to strings.filterAccessibility,
                        AuditFilter.ENCRYPTION to strings.categoryLabel(CheckCategory.ENCRYPTION),
                        AuditFilter.KNOX to strings.filterKnox,
                        AuditFilter.CRYPTO to strings.filterCrypto,
                        AuditFilter.BANKING to strings.filterBanking,
                        AuditFilter.CVE to strings.filterCve,
                        AuditFilter.UNREADABLE to strings.filterUnreadable
                    )
                }
                LazyRow(
                    contentPadding = PaddingValues(horizontal = 16.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    items(chips, key = { it.first.name }) { (filter, label) ->
                        FilterChip(
                            selected = activeFilter == filter,
                            onClick = { activeFilter = filter },
                            shape = RoundedCornerShape(50),
                            label = {
                                Text(
                                    text = label,
                                    style = MaterialTheme.typography.labelLarge,
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Ellipsis
                                )
                            },
                            colors = FilterChipDefaults.filterChipColors(
                                containerColor = liquidSurfaceColor(strong = false),
                                labelColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                selectedContainerColor = MaterialTheme.colorScheme.primaryContainer,
                                selectedLabelColor = MaterialTheme.colorScheme.onPrimaryContainer
                            ),
                            border = FilterChipDefaults.filterChipBorder(
                                enabled = true,
                                selected = activeFilter == filter,
                                borderColor = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.8f),
                                selectedBorderColor = Color.Transparent
                            ),
                            modifier = Modifier.testTag("filter_chip_${filter.name.lowercase()}")
                        )
                    }
                }
            }
        }

        if (activeFilter == AuditFilter.BANKING) {
            item {
                Text(
                    text = strings.bankDisclaimer,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 16.dp)
                )
            }
        }

        items(filteredChecks, key = { it.key }) { item ->
            AuditCheckRowCard(
                item = item,
                strings = strings,
                onOpenSettings = onOpenSettings,
                onInspectDetails = onInspectDetails,
                modifier = Modifier.padding(horizontal = 16.dp)
            )
        }
    }

    if (showExplainSheet) {
        ScoreExplainabilitySheet(
            breakdown = state.scoreBreakdown,
            language = state.language,
            strings = strings,
            onCopyText = onCopyText,
            onDismiss = { showExplainSheet = false }
        )
    }

    if (showLimitsSheet) {
        CapabilitiesLimitsSheet(
            strings = strings,
            onDismiss = { showLimitsSheet = false }
        )
    }

    if (showToolsSheet) {
        ScannerToolsSheet(
            language = state.language,
            strings = strings,
            flagSecureEnabled = state.flagSecureEnabled,
            themeMode = state.themeMode,
            iconSyncPolicy = state.iconSyncPolicy,
            useDynamicColor = state.useDynamicColor,
            reduceTransparency = state.reduceTransparency,
            enabledModules = state.enabledModules,
            cveStatus = state.cveStatus,
            lastApkReport = state.lastApkReport,
            isInspectingApk = state.isInspectingApk,
            onToggleFlagSecure = onToggleFlagSecure,
            onSelectThemeMode = onSelectThemeMode,
            onSelectIconSyncPolicy = onSelectIconSyncPolicy,
            onToggleDynamicColor = onToggleDynamicColor,
            onToggleReduceTransparency = onToggleReduceTransparency,
            onToggleModule = onToggleModule,
            onSyncCveOnline = onSyncCveOnline,
            onPickCveJson = { cveJsonLauncher.launch(arrayOf("application/json", "*/*")) },
            onPickApkFile = {
                apkPickerLauncher.launch(
                    arrayOf(
                        "application/vnd.android.package-archive",
                        "application/zip",
                        "application/octet-stream",
                        "*/*"
                    )
                )
            },
            onDismiss = { showToolsSheet = false }
        )
    }
}

@Composable
private fun SummaryCountBadge(
    count: Int,
    label: String,
    color: Color,
    bg: Color
) {
    Row(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(bg.copy(alpha = 0.88f))
            .padding(horizontal = 10.dp, vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Text(
            text = count.toString(),
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.Bold,
            color = color,
            maxLines = 1,
            softWrap = false
        )
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = color,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun PillarMetricCard(
    icon: ImageVector,
    label: String,
    score: Int,
    loaded: Boolean,
    modifier: Modifier = Modifier
) {
    val accent = if (loaded) scoreAccentColor(score) else MaterialTheme.colorScheme.onSurfaceVariant
    TitaniumCard(
        modifier = modifier,
        contentPadding = PaddingValues(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(30.dp)
                    .clip(CircleShape)
                    .background(accent.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = accent,
                    modifier = Modifier.size(16.dp)
                )
            }
            Text(
                text = if (loaded) "$score%" else "—",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
                fontWeight = FontWeight.Bold,
                maxLines = 1,
                softWrap = false
            )
        }
        Spacer(modifier = Modifier.height(7.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
        Spacer(modifier = Modifier.height(6.dp))
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(4.dp)
                .clip(RoundedCornerShape(50))
                .background(MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha = 0.85f))
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth(if (loaded) (score / 100f).coerceIn(0f, 1f) else 0f)
                    .height(4.dp)
                    .clip(RoundedCornerShape(50))
                    .background(accent)
            )
        }
    }
}

private fun formatRelativeTime(timestampMs: Long, strings: AppStrings): String {
    val diffMin = ((System.currentTimeMillis() - timestampMs).coerceAtLeast(0L)) / 60_000L
    return when {
        diffMin < 1L -> strings.relativeNow
        diffMin < 60L -> strings.relativeMinAgo(diffMin)
        diffMin < 1440L -> strings.relativeHourAgo(diffMin / 60L)
        else -> strings.relativeDayAgo(diffMin / 1440L)
    }
}
