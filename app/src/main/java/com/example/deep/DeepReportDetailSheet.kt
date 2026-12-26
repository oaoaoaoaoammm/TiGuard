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
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.ui.components.TitaniumCard
import com.example.ui.theme.JetBrainsMonoFontFamily
import com.example.ui.theme.liquidBorderBrush
import com.example.ui.theme.liquidSurfaceColor

private enum class ReportTab(val label: String) {
    OVERVIEW("Coverage"),
    FINDINGS("Findings"),
    COMPONENTS("AXML"),
    CERT_NSC("Cert/NSC"),
    NATIVE_SEC("DEX/SO/Sec"),
    CACHE("Cache")
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun DeepReportDetailSheet(
    report: DeepAppReport,
    showRawSecrets: Boolean,
    onToggleRawSecrets: (Boolean) -> Unit,
    onCopyText: (String) -> Unit,
    onExportToUri: (android.net.Uri, Boolean, Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var tab by remember { mutableStateOf(ReportTab.OVERVIEW) }
    var search by remember { mutableStateOf("") }
    var severityFilter by remember { mutableStateOf<DeepSeverity?>(null) }
    var pendingRawExport by remember { mutableStateOf(false) }
    var includeRawInExport by remember { mutableStateOf(false) }
    var pendingFormatHtml by remember { mutableStateOf(false) }
    var showRawWarn by remember { mutableStateOf(false) }

    val exportJsonLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) onExportToUri(uri, false, includeRawInExport)
    }
    val exportHtmlLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/html")
    ) { uri ->
        if (uri != null) onExportToUri(uri, true, includeRawInExport)
    }

    val h = report.header
    val filteredFindings = remember(report.findings, search, severityFilter) {
        val q = search.trim().lowercase()
        report.findings.filter { f ->
            (severityFilter == null || f.severity == severityFilter) &&
                (q.isEmpty() ||
                    f.title.lowercase().contains(q) ||
                    f.ruleId.lowercase().contains(q) ||
                    f.moduleId.lowercase().contains(q) ||
                    f.evidence.rawValue.lowercase().contains(q) ||
                    f.cwe.any { it.lowercase().contains(q) })
        }
    }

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
                .padding(horizontal = 14.dp),
            contentPadding = PaddingValues(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                            Text(
                                text = h.label.ifBlank { h.packageName },
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = h.packageName,
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = MaterialTheme.colorScheme.primary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = "v${h.versionName} (${h.versionCode}) • min${h.minSdk}/tgt${h.targetSdk} • ${h.sourceOrigin}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        if (h.isSystem) {
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(6.dp))
                                    .background(MaterialTheme.colorScheme.secondaryContainer)
                                    .padding(horizontal = 6.dp, vertical = 2.dp)
                            ) {
                                Text("SYSTEM", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSecondaryContainer)
                            }
                        }
                    }

                    // Honest summary bar (never claims "safe / clean")
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(MaterialTheme.colorScheme.surfaceContainerHigh)
                            .border(1.dp, liquidBorderBrush(), RoundedCornerShape(12.dp))
                            .padding(10.dp)
                    ) {
                        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Text(
                                text = report.honestSummary,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = "FLAG_SECURE active • scanner=${h.scannerVersion} • ruleset=${h.rulesetVersion} • priv=${h.privilegesUsed.label}",
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp),
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                    }

                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        OutlinedButton(
                            onClick = { pendingFormatHtml = false; pendingRawExport = true },
                            shape = RoundedCornerShape(50),
                            border = BorderStroke(1.dp, liquidBorderBrush()),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            modifier = Modifier
                                .minimumInteractiveComponentSize()
                                .testTag("export_deep_json")
                        ) {
                            Icon(Icons.Rounded.Download, null, Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("JSON", style = MaterialTheme.typography.labelSmall)
                        }
                        OutlinedButton(
                            onClick = { pendingFormatHtml = true; pendingRawExport = true },
                            shape = RoundedCornerShape(50),
                            border = BorderStroke(1.dp, liquidBorderBrush()),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            modifier = Modifier
                                .minimumInteractiveComponentSize()
                                .testTag("export_deep_html")
                        ) {
                            Icon(Icons.Rounded.Code, null, Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("HTML", style = MaterialTheme.typography.labelSmall)
                        }
                        OutlinedButton(
                            onClick = {
                                if (!showRawSecrets) showRawWarn = true else onToggleRawSecrets(false)
                            },
                            shape = RoundedCornerShape(50),
                            border = BorderStroke(1.dp, liquidBorderBrush()),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            modifier = Modifier
                                .minimumInteractiveComponentSize()
                                .testTag("toggle_raw_secrets")
                        ) {
                            Icon(if (showRawSecrets) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility, null, Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(if (showRawSecrets) "Hide Raw" else "Show Raw", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }

            item {
                LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    items(ReportTab.entries) { rt ->
                        FilterChip(
                            selected = tab == rt,
                            onClick = { tab = rt },
                            label = { Text(rt.label, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                }
            }

            when (tab) {
                ReportTab.OVERVIEW -> {
                    item {
                        TitaniumCard(contentPadding = PaddingValues(12.dp)) {
                            Text("Artifact Identity", style = MaterialTheme.typography.titleSmall)
                            Spacer(Modifier.height(4.dp))
                            MonoRow("APK SHA-256", h.apkSha256)
                            MonoRow("Cert SHA-256", h.certSha256)
                            MonoRow("Installer", h.installerSource)
                            MonoRow("DEX / Classes / Methods", "${h.dexCount} / ${h.totalDexClasses} / ${h.totalDexMethods}")
                            MonoRow("ABIs", h.abis.joinToString(",").ifBlank { "none" })
                            MonoRow("Packed / DCL", "packed=${h.isPackedOrObfuscated} • DCL=${h.hasDynamicCodeLoading}")
                            MonoRow("Backdoor Heuristic", "${report.backdoorScore}/100 (composite indicator, NOT verdict)")
                        }
                    }
                    if (report.backdoorIndicators.isNotEmpty()) {
                        item {
                            TitaniumCard(contentPadding = PaddingValues(12.dp)) {
                                Text("Backdoor Heuristic Indicators", style = MaterialTheme.typography.titleSmall)
                                Spacer(Modifier.height(4.dp))
                                report.backdoorIndicators.forEach { ind ->
                                    Text("• [${ind.weight}pt | ${ind.confidence.label}] ${ind.title}", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
                                    Text("  evidence=${ind.evidence} | FP: ${ind.fpCaveat}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                        }
                    }
                    item {
                        TitaniumCard(contentPadding = PaddingValues(12.dp)) {
                            Text("Coverage Matrix", style = MaterialTheme.typography.titleSmall)
                            Spacer(Modifier.height(4.dp))
                            report.coverage.forEach { c ->
                                Row(
                                    modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(c.title, style = MaterialTheme.typography.labelSmall, modifier = Modifier.weight(1f))
                                    Text(
                                        text = "${c.status.label} (${c.findingsCount})",
                                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontWeight = FontWeight.Bold),
                                        color = when (c.status) {
                                            CoverageStatus.DONE -> MaterialTheme.colorScheme.secondary
                                            CoverageStatus.PARTIAL -> MaterialTheme.colorScheme.tertiary
                                            CoverageStatus.FAILED -> MaterialTheme.colorScheme.error
                                            else -> MaterialTheme.colorScheme.onSurfaceVariant
                                        }
                                    )
                                }
                                if (c.reason.isNotBlank()) {
                                    Text(c.reason, style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp), color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                        }
                    }
                    item {
                        TitaniumCard(contentPadding = PaddingValues(12.dp)) {
                            Text("Permissions (${report.permissionsRequested.size} req / ${report.permissionsGranted.size} dang granted)", style = MaterialTheme.typography.titleSmall)
                            if (report.specialAccess.isNotEmpty()) {
                                Text("Special Access: ${report.specialAccess.joinToString(", ")}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.error)
                            }
                            report.permissionCombos.forEach { combo ->
                                Text("• $combo", style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily))
                            }
                        }
                    }
                    item {
                        TitaniumCard(contentPadding = PaddingValues(12.dp)) {
                            Text("Limitations", style = MaterialTheme.typography.titleSmall)
                            report.limitations.forEach { l ->
                                Text("• $l", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }

                ReportTab.FINDINGS -> {
                    item {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            OutlinedTextField(
                                value = search,
                                onValueChange = { search = it },
                                placeholder = { Text("Filter ruleId / CWE / raw / module") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                item {
                                    FilterChip(selected = severityFilter == null, onClick = { severityFilter = null }, label = { Text("ALL (${report.findings.size})") })
                                }
                                items(DeepSeverity.entries) { sev ->
                                    val cnt = report.findings.count { it.severity == sev }
                                    FilterChip(selected = severityFilter == sev, onClick = { severityFilter = sev }, label = { Text("${sev.label} ($cnt)") })
                                }
                            }
                        }
                    }
                    items(filteredFindings, key = { it.id }) { f ->
                        FindingProCard(f = f, onCopy = { onCopyText(DeepReportExporter.formatSingleEvidence(f)) })
                    }
                }

                ReportTab.COMPONENTS -> {
                    if (report.components.isEmpty()) {
                        item { Text("No parsed components (AXML unavailable or empty).", style = MaterialTheme.typography.bodySmall) }
                    }
                    items(report.components) { c ->
                        TitaniumCard(contentPadding = PaddingValues(10.dp)) {
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text("${c.type.uppercase()} • exp=${c.exported}", style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontWeight = FontWeight.Bold), color = if (c.riskRuleId.isNotEmpty()) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.secondary)
                                if (c.permission.isNotBlank()) Text("perm", style = MaterialTheme.typography.labelSmall)
                            }
                            Text(c.name, style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily))
                            if (c.deepLinks.isNotEmpty()) Text("deepLinks: ${c.deepLinks.joinToString(", ")}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                            if (c.authorities.isNotBlank()) Text("authorities=${c.authorities} grantUri=${c.grantUriPermissions}", style = MaterialTheme.typography.labelSmall)
                            if (c.evidence.isNotBlank()) Text(c.evidence, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.error)
                        }
                    }
                }

                ReportTab.CERT_NSC -> {
                    item {
                        TitaniumCard(contentPadding = PaddingValues(12.dp)) {
                            Text("Signing Certificate", style = MaterialTheme.typography.titleSmall)
                            MonoRow("SHA-256", report.certInfo.sha256)
                            MonoRow("Schemes", report.certInfo.schemesDetected.joinToString(", ").ifBlank { "UNAVAILABLE" })
                            MonoRow("Janus v1-only", report.certInfo.hasJanusRisk.toString())
                            MonoRow("Debug key", report.certInfo.isDebugCert.toString())
                            if (report.certInfo.fullDump.isNotBlank()) {
                                Spacer(Modifier.height(4.dp))
                                Text(report.certInfo.fullDump, style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp))
                            }
                        }
                    }
                    item {
                        TitaniumCard(contentPadding = PaddingValues(12.dp)) {
                            Text("Network Security Config", style = MaterialTheme.typography.titleSmall)
                            MonoRow("Present", report.networkConfig.present.toString())
                            MonoRow("Cleartext default", report.networkConfig.cleartextDefault)
                            MonoRow("Pin sets", report.networkConfig.pinSetCount.toString())
                            MonoRow("Trusts user CAs", report.networkConfig.trustsUserCas.toString())
                            if (report.networkConfig.rawSummary.isNotBlank()) {
                                MonoRow("Summary", report.networkConfig.rawSummary)
                            }
                        }
                    }
                }

                ReportTab.NATIVE_SEC -> {
                    item {
                        TitaniumCard(contentPadding = PaddingValues(12.dp)) {
                            Text("Native ELF Libraries (${report.nativeLibs.size})", style = MaterialTheme.typography.titleSmall)
                            if (report.nativeLibs.isEmpty()) Text("No .so libraries in base APK.", style = MaterialTheme.typography.labelSmall)
                            report.nativeLibs.forEach { lib ->
                                HorizontalDivider(Modifier.padding(vertical = 4.dp), color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
                                Text("${lib.path} (${lib.sizeBytes / 1024} KB • ${if (lib.is64Bit) "ELF64" else "ELF32"} • stripped=${lib.isStripped})", style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontWeight = FontWeight.Bold))
                                Text("H=${"%.2f".format(lib.entropyBits)} • JNI_OnLoad=${lib.hasJniOnLoad} • RegNatives=${lib.hasRegisterNatives}", style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp))
                                if (lib.dangerousImports.isNotEmpty()) Text("imports: ${lib.dangerousImports.joinToString(",")}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.tertiary)
                                if (lib.suspiciousStrings.isNotEmpty()) Text("strings: ${lib.suspiciousStrings.joinToString(",")}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.error)
                            }
                        }
                    }
                    item {
                        TitaniumCard(contentPadding = PaddingValues(12.dp)) {
                            Text("Trackers / SDK Fingerprints (${report.trackers.size})", style = MaterialTheme.typography.titleSmall)
                            report.trackers.forEach { tr ->
                                Text("• ${tr.sdkName} [${tr.category} | ver=${tr.versionHint}]", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.SemiBold)
                                tr.cveMatches.forEach { note -> Text("  $note", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.tertiary) }
                            }
                        }
                    }
                    item {
                        TitaniumCard(contentPadding = PaddingValues(12.dp)) {
                            Text("Secrets (${report.secrets.size}) — ${if (showRawSecrets) "RAW OPT-IN" else "REDACTED"}", style = MaterialTheme.typography.titleSmall)
                            report.secrets.take(40).forEach { s ->
                                Text("• [${s.kind}] ${if (showRawSecrets) s.rawValue else s.previewRedacted} (${s.location}, H=${"%.2f".format(s.entropyBits)})", style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp))
                            }
                        }
                    }
                    item {
                        TitaniumCard(contentPadding = PaddingValues(12.dp)) {
                            Text("Extracted URLs (${report.urls.size})", style = MaterialTheme.typography.titleSmall)
                            report.urls.take(40).forEach { u ->
                                Text(u, style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp), color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }

                ReportTab.CACHE -> {
                    item {
                        TitaniumCard(contentPadding = PaddingValues(12.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Rounded.Lock, null, tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text(report.cacheReport.accessState.label, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.error)
                            }
                            Spacer(Modifier.height(6.dp))
                            Text(report.cacheReport.reason, style = MaterialTheme.typography.bodySmall)
                            Spacer(Modifier.height(6.dp))
                            Text(report.cacheReport.limitations, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Spacer(Modifier.height(6.dp))
                            Text("Zero mock/simulated cache rows are displayed. To inspect runtime storage legally, use a rooted forensic lab with explicit per-app confirmation.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                        }
                    }
                }
            }
        }
    }

    if (showRawWarn) {
        AlertDialog(
            onDismissRequest = { showRawWarn = false },
            title = { Text("Show Raw Secret Strings?") },
            text = { Text("Raw extracted tokens/credentials will appear on screen. FLAG_SECURE is active on Deep Analysis. Do not screenshot or share.") },
            confirmButton = {
                TextButton(onClick = { showRawWarn = false; onToggleRawSecrets(true) }) { Text("Reveal Raw", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = {
                TextButton(onClick = { showRawWarn = false }) { Text("Keep Redacted") }
            }
        )
    }

    if (pendingRawExport) {
        AlertDialog(
            onDismissRequest = { pendingRawExport = false },
            title = { Text("Export ${if (pendingFormatHtml) "HTML" else "JSON"} Report") },
            text = {
                Column {
                    Text("Includes APK/Cert SHA-256, scanner/ruleset version, coverage matrix, and CWE/MASVS evidence. Secrets are redacted by default.")
                    Spacer(Modifier.height(8.dp))
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .minimumInteractiveComponentSize()
                            .clickable { includeRawInExport = !includeRawInExport }
                    ) {
                        Checkbox(checked = includeRawInExport, onCheckedChange = { includeRawInExport = it })
                        Text("Include raw secrets (opt-in, sensitive)", style = MaterialTheme.typography.labelSmall)
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    pendingRawExport = false
                    val base = h.packageName.replace(".", "_")
                    if (pendingFormatHtml) exportHtmlLauncher.launch("tiguard_${base}.html")
                    else exportJsonLauncher.launch("tiguard_${base}.json")
                }) { Text("Choose Save Path") }
            },
            dismissButton = {
                TextButton(onClick = { pendingRawExport = false }) { Text("Cancel") }
            }
        )
    }
}

@Composable
private fun FindingProCard(f: DeepFinding, onCopy: () -> Unit) {
    val sevColor = when (f.severity) {
        DeepSeverity.CRITICAL -> MaterialTheme.colorScheme.error
        DeepSeverity.HIGH -> Color(0xFFE8710A)
        DeepSeverity.MEDIUM -> MaterialTheme.colorScheme.tertiary
        DeepSeverity.LOW -> MaterialTheme.colorScheme.primary
        DeepSeverity.INFO -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    TitaniumCard(contentPadding = PaddingValues(12.dp), borderColor = sevColor.copy(alpha = 0.45f)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text("[${f.severity.label}] ${f.ruleId}", style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontWeight = FontWeight.Bold), color = sevColor, modifier = Modifier.weight(1f))
            TextButton(
                onClick = onCopy,
                contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
                modifier = Modifier.minimumInteractiveComponentSize()
            ) {
                Icon(Icons.Rounded.ContentCopy, null, Modifier.size(13.dp))
                Spacer(Modifier.width(3.dp))
                Text("Evidence", style = MaterialTheme.typography.labelSmall)
            }
        }
        Text(f.title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onSurface)
        Text("${f.moduleId} • ${f.category.label} • ${f.confidence.label} • ${f.cwe.joinToString(",")} • ${f.masvs.joinToString(",")}", style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp), color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(4.dp))
        Text("file=${f.evidence.file} ${f.evidence.offset} ${f.evidence.rawValue}", style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp), color = MaterialTheme.colorScheme.primary)
        if (f.evidence.snippet.isNotBlank()) {
            Box(
                modifier = Modifier.fillMaxWidth().padding(top = 3.dp).clip(RoundedCornerShape(8.dp))
                    .background(MaterialTheme.colorScheme.surfaceContainerHigh).padding(6.dp)
            ) {
                Text(f.evidence.snippet, style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontSize = 10.sp), color = MaterialTheme.colorScheme.onSurface, maxLines = 4, overflow = TextOverflow.Ellipsis)
            }
        }
        Spacer(Modifier.height(4.dp))
        Text("Risk: ${f.whyRisk}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface)
        Text("Fix: ${f.remediation}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.secondary)
        if (f.fpCaveat.isNotBlank()) Text("FP caveat: ${f.fpCaveat}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun MonoRow(label: String, value: String) {
    Column(modifier = Modifier.padding(vertical = 2.dp)) {
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily, fontSize = 11.sp), color = MaterialTheme.colorScheme.onSurface)
    }
}
