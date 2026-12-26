package com.example.deep

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.InputStream

data class DeepAnalysisUiState(
    val isLoadingApps: Boolean = false,
    val candidates: List<DeepAppCandidate> = emptyList(),
    val selectedPackages: Set<String> = emptySet(),
    val searchQuery: String = "",
    val activeFilter: DeepAppFilter = DeepAppFilter.ALL,
    val sortMode: DeepAppSort = DeepAppSort.LABEL,
    val ruleset: DeepRuleset = DeepRuleset.default(),
    val rulesetStatusMsg: String = "",
    val batchProgress: DeepBatchProgress = DeepBatchProgress(),
    val reports: List<DeepAppReport> = emptyList(),
    val activeReport: DeepAppReport? = null,
    val showRawSecrets: Boolean = false,
    val lastExportMsg: String = ""
)

enum class DeepAppFilter {
    ALL,
    USER,
    SYSTEM,
    SIDELOAD,
    SPECIAL_ACCESS,
    NO_LAUNCHER,
    UNREADABLE
}

class DeepAnalysisViewModel(
    private val appContext: Context
) : ViewModel() {

    private val _uiState = MutableStateFlow(DeepAnalysisUiState())
    val uiState: StateFlow<DeepAnalysisUiState> = _uiState.asStateFlow()

    private var activeRuleset: DeepRuleset = DeepRuleset.default()
    private val engine = DeepAppAnalysisEngine(appContext) { activeRuleset }
    private var batchJob: Job? = null

    init {
        refreshCandidates()
    }

    fun refreshCandidates() {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoadingApps = true) }
            val apps = try {
                withContext(Dispatchers.IO) { DeepAppCatalog.loadVisibleApps(appContext) }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                emptyList()
            }
            _uiState.update { it.copy(isLoadingApps = false, candidates = apps) }
        }
    }

    fun updateSearch(query: String) {
        _uiState.update { it.copy(searchQuery = query) }
    }

    fun setFilter(filter: DeepAppFilter) {
        _uiState.update { it.copy(activeFilter = filter) }
    }

    fun setSort(sort: DeepAppSort) {
        _uiState.update { it.copy(sortMode = sort) }
    }

    fun toggleSelection(packageName: String) {
        _uiState.update { cur ->
            val next = cur.selectedPackages.toMutableSet()
            if (!next.add(packageName)) next.remove(packageName)
            cur.copy(selectedPackages = next)
        }
    }

    fun clearSelection() {
        _uiState.update { it.copy(selectedPackages = emptySet()) }
    }

    fun selectReport(report: DeepAppReport?) {
        _uiState.update { it.copy(activeReport = report, showRawSecrets = false) }
    }

    fun setShowRawSecrets(show: Boolean) {
        _uiState.update { it.copy(showRawSecrets = show) }
    }

    fun clearExportMsg() {
        _uiState.update { it.copy(lastExportMsg = "") }
    }

    fun startBatchAnalysis() {
        val state = _uiState.value
        val targets = state.candidates.filter { it.packageName in state.selectedPackages }
        if (targets.isEmpty() || state.batchProgress.isRunning) return

        batchJob?.cancel()
        batchJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    batchProgress = DeepBatchProgress(
                        isRunning = true,
                        currentAppIndex = 0,
                        totalApps = targets.size,
                        currentAppLabel = targets.first().label,
                        currentModuleId = "init"
                    )
                )
            }
            try {
                targets.forEachIndexed { idx, candidate ->
                    _uiState.update {
                        it.copy(
                            batchProgress = it.batchProgress.copy(
                                currentAppIndex = idx + 1,
                                currentAppLabel = "${candidate.label} (${candidate.packageName})",
                                currentModuleId = "archive_unpack",
                                currentModuleStatus = "running"
                            )
                        )
                    }
                    val report = engine.analyzeInstalledCandidate(candidate) { modId, modStatus ->
                        _uiState.update {
                            it.copy(
                                batchProgress = it.batchProgress.copy(
                                    currentModuleId = modId,
                                    currentModuleStatus = modStatus
                                )
                            )
                        }
                    }
                    _uiState.update { cur ->
                        val updatedReports = (listOf(report) + cur.reports.filterNot { it.header.packageName == report.header.packageName })
                            .take(25)
                        cur.copy(
                            reports = updatedReports,
                            batchProgress = cur.batchProgress.copy(completedCount = idx + 1)
                        )
                    }
                }
                _uiState.update {
                    it.copy(
                        batchProgress = it.batchProgress.copy(isRunning = false, isCancelled = false),
                        activeReport = it.reports.firstOrNull()
                    )
                }
            } catch (_: CancellationException) {
                _uiState.update {
                    it.copy(batchProgress = it.batchProgress.copy(isRunning = false, isCancelled = true))
                }
            }
        }
    }

    fun cancelBatch() {
        batchJob?.cancel()
        _uiState.update {
            it.copy(batchProgress = it.batchProgress.copy(isRunning = false, isCancelled = true))
        }
    }

    fun analyzeSafApk(uri: Uri) {
        if (_uiState.value.batchProgress.isRunning) return
        batchJob = viewModelScope.launch {
            val (name, size) = queryDisplayMeta(uri)
            _uiState.update {
                it.copy(
                    batchProgress = DeepBatchProgress(
                        isRunning = true,
                        currentAppIndex = 1,
                        totalApps = 1,
                        currentAppLabel = name,
                        currentModuleId = "archive_unpack",
                        currentModuleStatus = "running"
                    )
                )
            }
            try {
                val report = engine.analyzeDocumentUri(uri, name, size) { modId, status ->
                    _uiState.update {
                        it.copy(batchProgress = it.batchProgress.copy(currentModuleId = modId, currentModuleStatus = status))
                    }
                }
                _uiState.update { cur ->
                    val updated = (listOf(report) + cur.reports).take(25)
                    cur.copy(
                        reports = updated,
                        activeReport = report,
                        batchProgress = cur.batchProgress.copy(isRunning = false, completedCount = 1)
                    )
                }
            } catch (_: CancellationException) {
                _uiState.update {
                    it.copy(batchProgress = it.batchProgress.copy(isRunning = false, isCancelled = true))
                }
            }
        }
    }

    fun importRulesetUri(uri: Uri) {
        viewModelScope.launch {
            val res = try {
                withContext(Dispatchers.IO) {
                    val raw = appContext.contentResolver.openInputStream(uri)?.use { inp ->
                        readBoundedUtf8(inp, MAX_RULESET_BYTES)
                    } ?: error("Cannot open JSON ruleset")
                    DeepRuleset.parseCustomRulesetJson(raw)
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                Result.failure(t)
            }
            res.onSuccess { rs ->
                activeRuleset = rs
                _uiState.update {
                    it.copy(
                        ruleset = rs,
                        rulesetStatusMsg = "Loaded ruleset v${rs.version} (${rs.signatures.size} rules)"
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(rulesetStatusMsg = "Ruleset import failed: ${err.message ?: err.javaClass.simpleName}")
                }
            }
        }
    }

    fun exportReportToUri(uri: Uri, report: DeepAppReport, asHtml: Boolean, includeRawSecrets: Boolean) {
        viewModelScope.launch {
            val ok = try {
                withContext(Dispatchers.IO) {
                    val payload = if (asHtml) {
                        DeepReportExporter.toHtml(report, includeRawSecrets)
                    } else {
                        DeepReportExporter.toJson(report, includeRawSecrets)
                    }
                    appContext.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(payload.toByteArray(Charsets.UTF_8))
                    } ?: error("Cannot write output stream")
                    true
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                false
            }
            _uiState.update {
                it.copy(
                    lastExportMsg = if (ok) {
                        "Exported ${if (asHtml) "HTML" else "JSON"} (${if (includeRawSecrets) "RAW" else "REDACTED"})"
                    } else "Export failed"
                )
            }
        }
    }

    private fun readBoundedUtf8(stream: InputStream, maxBytes: Int): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (true) {
            val n = stream.read(buf)
            if (n <= 0) break
            total += n
            require(total <= maxBytes) { "Ruleset exceeds ${maxBytes / (1024 * 1024)} MB limit" }
            out.write(buf, 0, n)
        }
        return out.toString(Charsets.UTF_8.name())
    }

    companion object {
        private const val MAX_RULESET_BYTES = 2 * 1024 * 1024
    }

    private fun queryDisplayMeta(uri: Uri): Pair<String, Long> {
        var name = "selected.apk"
        var size = 0L
        runCatching {
            appContext.contentResolver.query(uri, null, null, null, null)?.use { c ->
                val nIdx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sIdx = c.getColumnIndex(OpenableColumns.SIZE)
                if (c.moveToFirst()) {
                    if (nIdx >= 0) name = c.getString(nIdx) ?: name
                    if (sIdx >= 0) size = c.getLong(sIdx)
                }
            }
        }
        return name to size
    }

    class Factory(private val context: Context) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            require(modelClass.isAssignableFrom(DeepAnalysisViewModel::class.java)) {
                "Unknown ViewModel class"
            }
            return DeepAnalysisViewModel(context.applicationContext) as T
        }
    }
}
