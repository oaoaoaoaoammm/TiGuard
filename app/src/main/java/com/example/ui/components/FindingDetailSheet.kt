package com.example.ui.components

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
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.localization.AppStrings
import com.example.model.AffectedAppEvidence
import com.example.model.AppLanguage
import com.example.model.AuditCheckItem
import com.example.model.SettingsTarget
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.liquidBorderBrush
import com.example.ui.theme.liquidSurfaceColor

/**
 * Progressive-disclosure Forensic Detail Bottom Sheet showing the exact module, API/key,
 * raw flag value, affected apps table, risk rationale, RU/EN remediation steps, Intent,
 * ADB shell command, limitations, and one-tap local clipboard copy.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun FindingDetailSheet(
    item: AuditCheckItem,
    language: AppLanguage,
    strings: AppStrings,
    onOpenSettings: (SettingsTarget) -> Unit,
    onOpenAppDetails: (String) -> Unit,
    onCopyText: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val copy = strings.checkCopy(item.key)
    val ev = item.evidence
    val accent = statusAccentColor(item.status)
    var showAllApps by remember(item.key) { mutableStateOf(false) }

    val resolvedLang = language.resolved()
    val riskReason = if (ev != null) {
        if (resolvedLang == AppLanguage.RU) ev.riskReasonRu else ev.riskReasonEn
    } else copy.description
    val remediation = if (ev != null) {
        if (resolvedLang == AppLanguage.RU) ev.remediationStepsRu else ev.remediationStepsEn
    } else copy.recommendation
    val limitations = if (ev != null) {
        if (resolvedLang == AppLanguage.RU) ev.limitationsRu else ev.limitationsEn
    } else strings.forensicNoEvidence

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surfaceContainerLowest,
        contentColor = MaterialTheme.colorScheme.onSurface
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .padding(horizontal = 16.dp)
                .testTag("finding_detail_sheet"),
            contentPadding = PaddingValues(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // Header
            item {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        StatusPill(status = item.status, text = strings.statusLabel(item.status))
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(50))
                                .background(MaterialTheme.colorScheme.surfaceContainerHigh)
                                .padding(horizontal = 10.dp, vertical = 4.dp)
                        ) {
                            Text(
                                text = strings.confidenceLabel(item.confidence),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        text = copy.title,
                        style = MaterialTheme.typography.headlineSmall,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(3.dp))
                    Text(
                        text = "${strings.forensicSheetTitle} • ${item.rawValue}",
                        style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = accent
                    )
                }
            }

            // 1. Module & Source
            item {
                ForensicSectionCard(
                    icon = Icons.Rounded.Policy,
                    title = strings.forensicSectionSource
                ) {
                    if (ev == null) {
                        Text(
                            text = strings.forensicNoEvidence,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        ForensicKeyValue(strings.forensicModuleLabel, "${ev.moduleClass} (${item.moduleId})")
                        ForensicKeyValue(strings.forensicApiLabel, ev.apiSource)
                        ForensicKeyValue(strings.forensicReadMethodLabel, ev.readMethod)
                        ForensicKeyValue(strings.forensicEvidenceTypeLabel, ev.evidenceType)
                        ForensicKeyValue(strings.forensicProofLabel, ev.proofTag)
                        ForensicMonoBox(label = strings.forensicRawLabel, content = ev.rawKeyValue)
                    }
                }
            }

            // 2. Affected Apps (if any)
            if (ev != null && ev.affectedApps.isNotEmpty()) {
                val visibleApps = if (showAllApps) ev.affectedApps else ev.affectedApps.take(5)
                item {
                    ForensicSectionCard(
                        icon = Icons.Rounded.Apps,
                        title = "${strings.forensicSectionApps} (${ev.affectedApps.size})"
                    ) {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            visibleApps.forEach { app ->
                                AffectedAppCard(
                                    app = app,
                                    strings = strings,
                                    onOpenApp = { onOpenAppDetails(app.packageName) }
                                )
                            }
                            if (ev.affectedApps.size > 5) {
                                TextButton(
                                    onClick = { showAllApps = !showAllApps },
                                    modifier = Modifier.align(Alignment.CenterHorizontally)
                                ) {
                                    Text(
                                        text = if (showAllApps) {
                                            strings.forensicShowLess
                                        } else {
                                            "${strings.forensicShowAll} (${ev.affectedApps.size})"
                                        }
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // 3. Why it is a risk
            item {
                ForensicSectionCard(
                    icon = Icons.Rounded.Shield,
                    title = strings.forensicSectionRisk
                ) {
                    Text(
                        text = riskReason,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    if (item.extraDetail.isNotBlank()) {
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = item.extraDetail,
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                }
            }

            // 4. How to fix + Intent + Expected + ADB command
            item {
                ForensicSectionCard(
                    icon = Icons.Rounded.Build,
                    title = strings.forensicSectionFix
                ) {
                    Text(
                        text = remediation,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    if (ev != null) {
                        if (ev.expectedSettingKey.isNotBlank()) {
                            Spacer(modifier = Modifier.height(8.dp))
                            ForensicKeyValue(strings.forensicExpectedLabel, ev.expectedSettingKey)
                        }
                        if (ev.intentAction.isNotBlank()) {
                            ForensicKeyValue(strings.forensicIntentLabel, ev.intentAction)
                        }
                        if (ev.adbCommand.isNotBlank()) {
                            Spacer(modifier = Modifier.height(6.dp))
                            ForensicMonoBox(
                                label = strings.forensicAdbLabel,
                                content = ev.adbCommand,
                                onCopy = { onCopyText(ev.adbCommand) },
                                copyLabel = strings.forensicCopyCmd
                            )
                        }
                    }
                    if (item.settingsTarget != SettingsTarget.NONE) {
                        Spacer(modifier = Modifier.height(10.dp))
                        Button(
                            onClick = { onOpenSettings(item.settingsTarget) },
                            shape = RoundedCornerShape(50),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.primary,
                                contentColor = MaterialTheme.colorScheme.onPrimary
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp)
                                .testTag("forensic_open_settings_${item.key}")
                        ) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Rounded.OpenInNew,
                                contentDescription = null,
                                modifier = Modifier.size(17.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = strings.openSettings,
                                style = MaterialTheme.typography.labelLarge,
                                maxLines = 1,
                                softWrap = false,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    } else if (item.category == com.example.model.CheckCategory.BANKING ||
                        item.category == com.example.model.CheckCategory.CRYPTO
                    ) {
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            text = strings.bankReportOnlyNote,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.tertiary
                        )
                    }
                    if (ev != null) {
                        val regText = if (resolvedLang == AppLanguage.RU) ev.regressionTestRu else ev.regressionTestEn
                        if (regText.isNotBlank()) {
                            Spacer(modifier = Modifier.height(8.dp))
                            ForensicKeyValue(strings.forensicRegressionLabel, regText)
                        }
                    }
                }
            }

            // 5. Limitations
            if (limitations.isNotBlank()) {
                item {
                    ForensicSectionCard(
                        icon = Icons.Rounded.Info,
                        title = strings.forensicSectionLimits
                    ) {
                        Text(
                            text = limitations,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }

            // 6. Copy full forensic report (local clipboard only)
            item {
                val reportText = remember(item, language) {
                    buildForensicClipboardText(item, copy.title, riskReason, remediation, limitations)
                }
                OutlinedButton(
                    onClick = { onCopyText(reportText) },
                    shape = RoundedCornerShape(50),
                    border = BorderStroke(1.dp, liquidBorderBrush(MaterialTheme.colorScheme.primary)),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("forensic_copy_all_${item.key}")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.ContentCopy,
                        contentDescription = null,
                        modifier = Modifier.size(17.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = strings.forensicCopyAll,
                        style = MaterialTheme.typography.labelLarge,
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }
        }
    }
}

@Composable
private fun ForensicSectionCard(
    icon: ImageVector,
    title: String,
    content: @Composable () -> Unit
) {
    TitaniumCard(
        backgroundColor = liquidSurfaceColor(strong = false),
        contentPadding = PaddingValues(14.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(18.dp)
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface
            )
        }
        Spacer(modifier = Modifier.height(8.dp))
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.6f))
        Spacer(modifier = Modifier.height(8.dp))
        content()
    }
}

@Composable
private fun ForensicKeyValue(label: String, value: String) {
    Column(modifier = Modifier.padding(vertical = 3.dp)) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
            color = MaterialTheme.colorScheme.onSurface
        )
    }
}

@Composable
private fun ForensicMonoBox(
    label: String,
    content: String,
    onCopy: (() -> Unit)? = null,
    copyLabel: String = "Copy"
) {
    Column(modifier = Modifier.padding(top = 4.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (onCopy != null) {
                Row(
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .clip(RoundedCornerShape(50))
                        .clickable(onClick = onCopy)
                        .padding(horizontal = 8.dp, vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Terminal,
                        contentDescription = copyLabel,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(14.dp)
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(
                        text = copyLabel,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
        }
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(12.dp))
                .background(MaterialTheme.colorScheme.surfaceContainer)
                .border(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.7f), RoundedCornerShape(12.dp))
                .padding(10.dp)
        ) {
            Text(
                text = content,
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.onSurface
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AffectedAppCard(
    app: AffectedAppEvidence,
    strings: AppStrings,
    onOpenApp: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(MaterialTheme.colorScheme.surfaceContainer.copy(alpha = 0.75f))
            .border(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.7f), RoundedCornerShape(16.dp))
            .clickable(onClick = onOpenApp)
            .padding(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = app.appLabel,
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = app.packageName,
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.primary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Icon(
                imageVector = Icons.AutoMirrored.Rounded.OpenInNew,
                contentDescription = strings.forensicOpenApp,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(16.dp)
            )
        }
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = "UID=${app.uid} • ${app.profile} • targetSdk=${app.targetSdk} • minSdk=${app.minSdk}",
            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = "installer=${app.installerSource} • rule=${app.riskRuleId}",
            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (app.signingSha256.isNotBlank()) {
            Text(
                text = "sig=${app.signingSchemes} • SHA-256=${app.signingSha256}",
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        if (app.flags.isNotEmpty() || app.specialAccess.isNotEmpty()) {
            Spacer(modifier = Modifier.height(6.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(5.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                (app.flags + app.specialAccess).distinct().take(8).forEach { badge ->
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(50))
                            .background(MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.85f))
                            .padding(horizontal = 8.dp, vertical = 2.dp)
                    ) {
                        Text(
                            text = badge,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                            maxLines = 1
                        )
                    }
                }
            }
        }
        if (app.grantedPermissions.isNotEmpty()) {
            Spacer(modifier = Modifier.height(5.dp))
            Text(
                text = "granted(${app.grantedPermissions.size}): ${app.grantedPermissions.take(8).joinToString(", ")}",
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis
            )
        }
        if (app.evidence.isNotBlank()) {
            Spacer(modifier = Modifier.height(3.dp))
            Text(
                text = app.evidence,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

private fun buildForensicClipboardText(
    item: AuditCheckItem,
    title: String,
    riskReason: String,
    remediation: String,
    limitations: String
): String = buildString {
    appendLine("Ti Guard — Finding Report")
    appendLine("Title: $title (${item.key})")
    appendLine("Status: ${item.status} | Confidence: ${item.confidence} | Impact: -${item.pointsImpact} pts")
    appendLine("Value: ${item.rawValue}")
    if (item.extraDetail.isNotBlank()) appendLine("Detail: ${item.extraDetail}")
    item.evidence?.let { ev ->
        appendLine("Module: ${ev.moduleClass} (${item.moduleId})")
        appendLine("API/Source: ${ev.apiSource}")
        appendLine("Read Method: ${ev.readMethod}")
        appendLine("Raw Key/Value: ${ev.rawKeyValue}")
        if (ev.expectedSettingKey.isNotBlank()) appendLine("Expected: ${ev.expectedSettingKey}")
        if (ev.intentAction.isNotBlank()) appendLine("Intent: ${ev.intentAction}")
        if (ev.adbCommand.isNotBlank()) appendLine("ADB: ${ev.adbCommand}")
        if (ev.affectedApps.isNotEmpty()) {
            appendLine("Affected Apps (${ev.affectedApps.size}):")
            ev.affectedApps.take(25).forEach { app ->
                appendLine("  - ${app.packageName} (UID=${app.uid}, ${app.profile}, installer=${app.installerSource}, targetSdk=${app.targetSdk}, flags=${app.flags.joinToString(",")}, rule=${app.riskRuleId})")
            }
        }
    }
    appendLine("Risk: $riskReason")
    appendLine("Fix: $remediation")
    if (limitations.isNotBlank()) appendLine("Limitations: $limitations")
}
