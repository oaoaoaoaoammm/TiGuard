package com.example.deep

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.HelpOutline
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.Cancel
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.ui.components.TitaniumCard
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.liquidBorderBrush

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DeepAnalysisScreen(
    viewModel: DeepAnalysisViewModel,
    onCopyText: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    var showPreScanDialog by remember { mutableStateOf(false) }
    var showFaqDialog by remember { mutableStateOf(false) }

    val apkPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri -> if (uri != null) viewModel.analyzeSafApk(uri) }

    val rulesPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri -> if (uri != null) viewModel.importRulesetUri(uri) }

    val filteredCandidates = remember(state.candidates, state.searchQuery, state.activeFilter, state.sortMode) {
        val q = state.searchQuery.trim().lowercase()
        val base = state.candidates.filter { app ->
            val matchText = q.isEmpty() ||
                app.packageName.lowercase().contains(q) ||
                app.label.lowercase().contains(q)
            val matchFilter = when (state.activeFilter) {
                DeepAppFilter.ALL -> true
                DeepAppFilter.USER -> !app.isSystem
                DeepAppFilter.SYSTEM -> app.isSystem
                DeepAppFilter.SIDELOAD -> !app.isSystem && com.example.domain.PermissionRiskAnalyzer.isSideloadedInstaller(app.installerSource)
                DeepAppFilter.SPECIAL_ACCESS -> app.hasSpecialAccess
                DeepAppFilter.NO_LAUNCHER -> !app.hasLauncherIcon
                DeepAppFilter.UNREADABLE -> !app.canReadApk
            }
            matchText && matchFilter
        }
        when (state.sortMode) {
            DeepAppSort.LABEL -> base.sortedBy { it.label.lowercase() }
            DeepAppSort.SIZE_DESC -> base.sortedByDescending { it.apkSizeBytes }
            DeepAppSort.TARGET_SDK_ASC -> base.sortedBy { it.targetSdk }
            DeepAppSort.SYSTEM_FIRST -> base.sortedByDescending { it.isSystem }
        }
    }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .testTag("deep_analysis_list"),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        // Technical Audience & Availability Matrix Header
        item {
            TitaniumCard(contentPadding = PaddingValues(14.dp)) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                        Icon(Icons.Rounded.BugReport, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(8.dp))
                        Column {
                            Text("Deep App Analysis", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.onSurface)
                            Text("FOR SECURITY PROFESSIONALS • STATIC-ONLY • LOCAL", style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontSize = 9.sp), color = MaterialTheme.colorScheme.primary)
                        }
                    }
                    TextButton(
                        onClick = { showFaqDialog = true },
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("deep_faq_button")
                    ) {
                        Icon(Icons.AutoMirrored.Rounded.HelpOutline, null, Modifier.size(16.dp))
                        Spacer(Modifier.width(3.dp))
                        Text("FAQ", style = MaterialTheme.typography.labelSmall)
                    }
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Matrix: APK=direct/SAF • /data/data cache=UNAVAILABLE (no root/EACCES) • Shizuku=not configured • FLAG_SECURE=ON • ruleset=v${state.ruleset.version}",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp),
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (state.rulesetStatusMsg.isNotBlank()) {
                    Text(state.rulesetStatusMsg, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.secondary)
                }
                if (state.lastExportMsg.isNotBlank()) {
                    Text(state.lastExportMsg, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                }
                Spacer(Modifier.height(8.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(
                        onClick = { apkPicker.launch(arrayOf("application/vnd.android.package-archive", "application/zip", "*/*")) },
                        shape = RoundedCornerShape(50),
                        border = BorderStroke(1.dp, liquidBorderBrush()),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("deep_pick_saf_apk")
                    ) {
                        Icon(Icons.Rounded.FolderOpen, null, Modifier.size(14.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("SAF APK/ZIP", style = MaterialTheme.typography.labelSmall)
                    }
                    OutlinedButton(
                        onClick = { rulesPicker.launch(arrayOf("application/json", "*/*")) },
                        shape = RoundedCornerShape(50),
                        border = BorderStroke(1.dp, liquidBorderBrush()),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("deep_import_rules")
                    ) {
                        Icon(Icons.Rounded.UploadFile, null, Modifier.size(14.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Import Rules", style = MaterialTheme.typography.labelSmall)
                    }
                    OutlinedButton(
                        onClick = viewModel::refreshCandidates,
                        shape = RoundedCornerShape(50),
                        border = BorderStroke(1.dp, liquidBorderBrush()),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        modifier = Modifier.minimumInteractiveComponentSize()
                    ) {
                        Icon(Icons.Rounded.Refresh, null, Modifier.size(14.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Reload (${state.candidates.size})", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }

        // Batch Progress Banner (honest module & app status, cancellable)
        if (state.batchProgress.isRunning) {
            item {
                val p = state.batchProgress
                TitaniumCard(contentPadding = PaddingValues(12.dp), borderColor = MaterialTheme.colorScheme.primary) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("[${p.currentAppIndex}/${p.totalApps}] ${p.currentAppLabel}", style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily), maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                        TextButton(
                            onClick = viewModel::cancelBatch,
                            modifier = Modifier
                                .minimumInteractiveComponentSize()
                                .testTag("deep_cancel_batch")
                        ) {
                            Icon(Icons.Rounded.Cancel, null, Modifier.size(14.dp))
                            Spacer(Modifier.width(3.dp))
                            Text("Cancel", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                    Text("module=${p.currentModuleId} (${p.currentModuleStatus})", style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp), color = MaterialTheme.colorScheme.primary)
                    Spacer(Modifier.height(6.dp))
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
            }
        }

        // Completed Per-App Reports
        if (state.reports.isNotEmpty()) {
            item {
                Text("Reports (${state.reports.size})", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onBackground)
            }
            items(state.reports, key = { "${it.header.packageName}_${it.header.timestamp}" }) { rep ->
                val crit = rep.findings.count { it.severity == DeepSeverity.CRITICAL }
                val high = rep.findings.count { it.severity == DeepSeverity.HIGH }
                val done = rep.coverage.count { it.status == CoverageStatus.DONE }
                val unavail = rep.coverage.count { it.status == CoverageStatus.UNAVAILABLE || it.status == CoverageStatus.FAILED }
                val displayLabel = rep.header.label.ifBlank { rep.header.packageName }
                TitaniumCard(
                    contentPadding = PaddingValues(12.dp),
                    onClick = { viewModel.selectReport(rep) },
                    borderColor = if (crit > 0) MaterialTheme.colorScheme.error.copy(alpha = 0.5f) else null
                ) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.Top) {
                        Column(Modifier.weight(1f).padding(end = 8.dp)) {
                            Text(
                                text = displayLabel,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = rep.header.packageName,
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp),
                                color = MaterialTheme.colorScheme.primary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Text("BD=${rep.backdoorScore}/100*", style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontWeight = FontWeight.Bold), color = if (rep.backdoorScore >= 40) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Spacer(Modifier.height(2.dp))
                    Text("C:$crit H:$high total:${rep.findings.size} • cov=$done done/${unavail} unavail • sha256=${rep.header.apkSha256.take(12)}…", style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp), color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (rep.header.isPackedOrObfuscated || rep.header.hasDynamicCodeLoading) {
                        Text("⚠ packed=${rep.header.isPackedOrObfuscated} DCL=${rep.header.hasDynamicCodeLoading} (static blind spots)", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.tertiary)
                    }
                }
            }
        }

        // App Selection Controls
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Select Apps (${state.selectedPackages.size} selected)", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onBackground)
                    if (state.selectedPackages.isNotEmpty()) {
                        Button(
                            onClick = { showPreScanDialog = true },
                            enabled = !state.batchProgress.isRunning,
                            shape = RoundedCornerShape(50),
                            modifier = Modifier
                                .minimumInteractiveComponentSize()
                                .testTag("deep_start_batch")
                        ) {
                            Text("Analyze (${state.selectedPackages.size})", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
                OutlinedTextField(
                    value = state.searchQuery,
                    onValueChange = viewModel::updateSearch,
                    leadingIcon = { Icon(Icons.Rounded.Search, null, Modifier.size(18.dp)) },
                    placeholder = { Text("Search packageName or label") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth().testTag("deep_search_input")
                )
                LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    items(DeepAppFilter.entries) { f ->
                        FilterChip(
                            selected = state.activeFilter == f,
                            onClick = { viewModel.setFilter(f) },
                            label = { Text(f.name.replace('_', ' '), style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                }
                LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    items(DeepAppSort.entries) { s ->
                        FilterChip(
                            selected = state.sortMode == s,
                            onClick = { viewModel.setSort(s) },
                            label = { Text("sort:${s.name.lowercase()}", style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                }
            }
        }

        items(filteredCandidates, key = { it.packageName }) { app ->
            val selected = app.packageName in state.selectedPackages
            val displayLabel = app.label.ifBlank { app.packageName }
            TitaniumCard(
                contentPadding = PaddingValues(10.dp),
                borderColor = if (selected) MaterialTheme.colorScheme.primary else null,
                onClick = { viewModel.toggleSelection(app.packageName) }
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = selected, onCheckedChange = { viewModel.toggleSelection(app.packageName) })
                    Column(Modifier.weight(1f)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                text = displayLabel,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f, fill = false)
                            )
                            if (app.isSystem) {
                                Box(
                                    Modifier.clip(RoundedCornerShape(4.dp)).background(MaterialTheme.colorScheme.secondaryContainer).padding(horizontal = 5.dp, vertical = 1.dp)
                                ) {
                                    Text("SYSTEM", style = MaterialTheme.typography.labelSmall.copy(fontSize = 9.sp), color = MaterialTheme.colorScheme.onSecondaryContainer)
                                }
                            }
                            if (!app.canReadApk) {
                                Box(
                                    Modifier.clip(RoundedCornerShape(4.dp)).background(MaterialTheme.colorScheme.errorContainer).padding(horizontal = 5.dp, vertical = 1.dp)
                                ) {
                                    Text("UNREADABLE", style = MaterialTheme.typography.labelSmall.copy(fontSize = 9.sp), color = MaterialTheme.colorScheme.onErrorContainer)
                                }
                            }
                        }
                        Text(app.packageName, style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp), color = MaterialTheme.colorScheme.primary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(
                            text = "${app.installerSource} • tgt=${app.targetSdk} • ${app.apkSizeBytes / (1024 * 1024)}MB • perms=${app.dangerousPerms.size}${if (app.hasSpecialAccess) " • ${app.specialAccessTags.joinToString(",")}" else ""}",
                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp),
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1, overflow = TextOverflow.Ellipsis
                        )
                        if (!app.canReadApk) {
                            Text("Reason: ${app.readFailureReason} — use SAF APK picker.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.error)
                        }
                    }
                }
            }
        }
    }

    if (showPreScanDialog) {
        AlertDialog(
            onDismissRequest = { showPreScanDialog = false },
            title = { Text("Confirm Local Static Analysis (${state.selectedPackages.size})") },
            text = {
                Text(
                    "Scope: APK container, AndroidManifest.xml (AXML), signing certificates, classes*.dex, lib/*/*.so headers, resources/assets, network_security_config.xml, trackers, composite backdoor heuristics.\n\n" +
                        "Unavailable without root: /data/data/<pkg> cache, shared_prefs, SQLite databases (will be reported UNAVAILABLE).\n\n" +
                        "Guarantees: strictly local, zero code execution, zero network upload, privileges=none."
                )
            },
            confirmButton = {
                Button(onClick = { showPreScanDialog = false; viewModel.startBatchAnalysis() }) { Text("Start Analysis") }
            },
            dismissButton = {
                TextButton(onClick = { showPreScanDialog = false }) { Text("Cancel") }
            }
        )
    }

    if (showFaqDialog) {
        AlertDialog(
            onDismissRequest = { showFaqDialog = false },
            title = { Text("Deep Analysis FAQ (Security Pros)") },
            text = {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.height(340.dp)) {
                    item {
                        Text("1. Why no QUERY_ALL_PACKAGES?", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelLarge)
                        Text("Ti Guard intentionally avoids QUERY_ALL_PACKAGES for least-privilege compliance. Visible packages come from targeted <queries>; use SAF APK/ZIP picker to inspect any hidden/external APK or split archive.", style = MaterialTheme.typography.bodySmall)
                    }
                    item {
                        Text("2. Why is /data/data/<pkg> UNAVAILABLE?", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelLarge)
                        Text("Without root UID, Android SELinux/DAC blocks private storage (EACCES). Ti Guard never simulates cache data. Shizuku/ADB shell can assist package metadata/pm path where granted, not private app sandboxes.", style = MaterialTheme.typography.bodySmall)
                    }
                    item {
                        Text("3. What is parsed statically?", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelLarge)
                        Text("AXML binary manifest, APK Sig Block v2/v3 heuristic + META-INF X.509 cert (Janus v1-only check), DEX headers & string pool (API rules, offset, obfuscation entropy, packers), ELF32/64 headers & libc imports, assets magic/entropy, network_security_config.xml.", style = MaterialTheme.typography.bodySmall)
                    }
                    item {
                        Text("4. Limits & non-claims", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelLarge)
                        Text("Zero execution, zero Frida/hooks, zero pinning bypass, zero traffic interception. Packed/obfuscated APKs and DexClassLoader limit static coverage. Absence of findings NEVER certifies an app as safe or backdoor-free.", style = MaterialTheme.typography.bodySmall)
                    }
                    item {
                        Text("5. System apps policy", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelLarge)
                        Text("SYSTEM apps are labeled explicitly and never auto-flagged as backdoors for OS privileges; professionals can still select and audit them.", style = MaterialTheme.typography.bodySmall)
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showFaqDialog = false }) { Text("Close") }
            }
        )
    }

    state.activeReport?.let { rep ->
        DeepReportDetailSheet(
            report = rep,
            showRawSecrets = state.showRawSecrets,
            onToggleRawSecrets = viewModel::setShowRawSecrets,
            onCopyText = onCopyText,
            onExportToUri = { uri, asHtml, raw -> viewModel.exportReportToUri(uri, rep, asHtml, raw) },
            onDismiss = { viewModel.selectReport(null) }
        )
    }
}
