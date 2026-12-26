package com.example.ui

import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.example.data.CveSyncManager
import com.example.data.SecurityRepository
import com.example.data.ThemePreferencesStore
import com.example.data.local.ScanReportEntity
import com.example.domain.RiskScoringEngine
import com.example.engine.ScanEngine
import com.example.model.ApkInspectionReport
import com.example.model.AppLanguage
import com.example.model.AuditCheckItem
import com.example.model.CheckCategory
import com.example.model.CveSyncStatus
import com.example.model.IconSyncPolicy
import com.example.model.KnoxDeviceStatus
import com.example.model.LastScanState
import com.example.model.MainTab
import com.example.model.NetworkSnapshot
import com.example.model.SavedReportDetail
import com.example.model.ScanMode
import com.example.model.ScoreBreakdown
import com.example.model.ThemeMode
import com.example.scanner.ApkSelfIntegrityModule
import com.example.scanner.DeviceIdentity
import com.example.scanner.KnoxAuditModule
import com.example.scanner.NetworkAuditScanner
import com.example.scanner.SystemAuditScanner
import com.example.util.IconSwitchResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.InputStream
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

enum class SecurityEvent {
    AUDIT_SAVED,
    AUDIT_ERROR,
    HISTORY_CLEARED,
    REPORT_DELETED,
    STORAGE_ERROR,
    CVE_SYNC_OK,
    CVE_SYNC_ERROR,
    APK_INSPECT_OK,
    APK_INSPECT_ERROR,
    COPIED_TO_CLIPBOARD,
    ICON_UPDATED_HINT,
    ICON_UNSUPPORTED_HINT,
    ICON_KEPT_HINT
}

data class SecurityUiState(
    val language: AppLanguage = AppLanguage.AUTO,
    val selectedTab: MainTab = MainTab.SHIELD,
    val scanMode: ScanMode = ScanMode.STANDARD,
    val enabledModules: Set<String> = ScanEngine.ALL_MODULE_IDS.toSet(),
    val flagSecureEnabled: Boolean = false,
    val themeMode: ThemeMode = ThemeMode.LIGHT,
    val darkThemePref: Boolean? = null,
    val iconSyncPolicy: IconSyncPolicy = IconSyncPolicy.ASK_CONFIRM,
    val pendingIconConfirmDark: Boolean? = null,
    val pendingIconApplyDark: Boolean? = null,
    val useDynamicColor: Boolean = false,
    val reduceTransparency: Boolean = false,
    val lastScanState: LastScanState = LastScanState.Loading,
    val deviceIdentity: DeviceIdentity? = null,
    val hasInitialScanLoaded: Boolean = false,
    val isScanning: Boolean = false,
    val scanProgress: Float = 0f,
    val currentScanModuleId: String = "",
    val lastScanDurationMs: Long = 0L,
    val allChecks: List<AuditCheckItem> = emptyList(),
    val networkChecks: List<AuditCheckItem> = emptyList(),
    val knoxChecks: List<AuditCheckItem> = emptyList(),
    val knoxStatus: KnoxDeviceStatus = KnoxDeviceStatus(),
    val networkSnapshot: NetworkSnapshot = NetworkSnapshot(),
    val checkedKnoxKeys: Set<String> = emptySet(),
    val reports: List<ScanReportEntity> = emptyList(),
    val lastScanTimestamp: Long? = null,
    val scoreBreakdown: ScoreBreakdown = ScoreBreakdown(),
    val selectedReportDetail: SavedReportDetail? = null,
    val cveStatus: CveSyncStatus = CveSyncStatus(),
    val lastApkReport: ApkInspectionReport? = null,
    val isInspectingApk: Boolean = false
)

class SecurityViewModel(
    private val scanEngine: ScanEngine,
    private val systemScanner: SystemAuditScanner,
    private val networkScanner: NetworkAuditScanner,
    private val knoxModule: KnoxAuditModule,
    private val apkModule: ApkSelfIntegrityModule,
    private val cveSyncManager: CveSyncManager,
    private val repository: SecurityRepository,
    private val themeStore: ThemePreferencesStore? = null
) : ViewModel() {

    private val _uiState = MutableStateFlow(
        SecurityUiState(
            language = repository.loadLanguage(),
            scanMode = repository.loadScanMode(),
            enabledModules = repository.loadEnabledModules(),
            flagSecureEnabled = repository.loadFlagSecure(),
            themeMode = repository.loadThemeMode(),
            darkThemePref = repository.loadDarkThemePref(),
            iconSyncPolicy = repository.loadIconSyncPolicy(),
            useDynamicColor = repository.loadUseDynamicColor(),
            reduceTransparency = repository.loadReduceTransparency(),
            cveStatus = CveSyncStatus(
                lastUpdatedAt = repository.loadLastCveSyncAt(),
                lastSource = repository.loadLastCveSource()
            )
        )
    )
    val uiState: StateFlow<SecurityUiState> = _uiState.asStateFlow()

    private val _events = MutableSharedFlow<SecurityEvent>(extraBufferCapacity = 12)
    val events: SharedFlow<SecurityEvent> = _events.asSharedFlow()

    private val detailRequestSeq = AtomicLong(0L)
    private val auditInFlight = AtomicBoolean(false)
    private var auditJob: Job? = null
    private var restoredReportId: Long = -1L
    private val cveSyncInFlight = AtomicBoolean(false)
    private val apkInspectInFlight = AtomicBoolean(false)
    private val userModifiedTheme = AtomicBoolean(false)
    private val userModifiedIconPolicy = AtomicBoolean(false)

    init {
        restoreThemeStoreOnce()
        loadInitialFastDiagnostics()
        observeRepository()
        observeLiveNetwork()
    }

    private fun restoreThemeStoreOnce() {
        val store = themeStore ?: return
        viewModelScope.launch {
            val stored = store.readStoredSettingsOnce()
            val storedMode = stored.themeMode
            val storedPolicy = stored.iconSyncPolicy
            _uiState.update { current ->
                val resolvedMode = if (storedMode != null && !userModifiedTheme.get()) storedMode else current.themeMode
                val resolvedPolicy = if (storedPolicy != null && !userModifiedIconPolicy.get()) storedPolicy else current.iconSyncPolicy
                current.copy(
                    themeMode = resolvedMode,
                    darkThemePref = when (resolvedMode) {
                        ThemeMode.DARK -> true
                        ThemeMode.LIGHT -> false
                        ThemeMode.AUTO -> null
                    },
                    iconSyncPolicy = resolvedPolicy
                )
            }
        }
    }

    private fun loadInitialFastDiagnostics() {
        viewModelScope.launch {
            try {
                // Load hardware identity, live network snapshot, and Knox status ONLY.
                // Never overwrite Overview scoreBreakdown/allChecks with a partial fast scan —
                // the single source of truth for Overview is the last saved ScanReport in Room.
                val (identity, netSnap, knoxSnap) = withContext(Dispatchers.IO) {
                    val id = systemScanner.inspectDeviceIdentity()
                    val net = networkScanner.captureSnapshot(probeLocalPorts = false)
                    val knox = knoxModule.inspectKnoxStatus()
                    Triple(id, net, knox)
                }
                val netChecks = networkScanner.evaluateNetworkChecks(netSnap)
                val knoxChecks = knoxModule.evaluateChecks(knoxSnap)
                _uiState.update { current ->
                    current.copy(
                        deviceIdentity = identity,
                        hasInitialScanLoaded = true,
                        networkSnapshot = netSnap,
                        networkChecks = if (current.networkChecks.isEmpty()) netChecks else current.networkChecks,
                        knoxStatus = knoxSnap,
                        knoxChecks = if (current.knoxChecks.isEmpty()) knoxChecks else current.knoxChecks
                    )
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                _uiState.update { it.copy(hasInitialScanLoaded = true) }
            }
        }
    }

    private fun observeRepository() {
        viewModelScope.launch {
            repository.reports
                .catch { ex ->
                    _uiState.update {
                        it.copy(lastScanState = LastScanState.Unavailable(ex.javaClass.simpleName))
                    }
                    _events.tryEmit(SecurityEvent.STORAGE_ERROR)
                }
                .collect { reports ->
                    val latest = reports.firstOrNull()
                    if (latest == null) {
                        restoredReportId = -1L
                        _uiState.update { current ->
                            current.copy(
                                reports = emptyList(),
                                lastScanTimestamp = null,
                                lastScanState = LastScanState.None,
                                selectedReportDetail = null,
                                allChecks = if (current.isScanning) current.allChecks else emptyList(),
                                scoreBreakdown = if (current.isScanning) current.scoreBreakdown else ScoreBreakdown(
                                    knoxScore = RiskScoringEngine.computeKnoxScore(current.checkedKnoxKeys)
                                )
                            )
                        }
                        return@collect
                    }

                    val lastState = LastScanState.Available(
                        reportId = latest.id,
                        timestamp = latest.timestamp,
                        totalScore = latest.totalScore,
                        passedCount = latest.passedCount,
                        warningCount = latest.warningCount,
                        criticalCount = latest.criticalCount,
                        scanMode = ScanMode.fromName(latest.scanMode),
                        durationMs = latest.durationMs,
                        deviceLabel = latest.deviceLabel
                    )
                    _uiState.update { current ->
                        val activeDetail = current.selectedReportDetail
                        val keepDetail = if (activeDetail != null && reports.none { it.id == activeDetail.reportId }) {
                            null
                        } else activeDetail
                        current.copy(
                            reports = reports,
                            lastScanTimestamp = latest.timestamp,
                            lastScanState = lastState,
                            selectedReportDetail = keepDetail
                        )
                    }

                    // Restore exact saved ScanReport once on cold start/process death so Overview
                    // immediately displays the real last scan score without jumping (e.g. 45 -> 96 -> 45).
                    if (!auditInFlight.get() && restoredReportId != latest.id) {
                        restoredReportId = latest.id
                        val detail = try {
                            repository.loadReportDetail(latest)
                        } catch (ce: CancellationException) {
                            throw ce
                        } catch (_: Throwable) {
                            null
                        }
                        if (detail != null && !auditInFlight.get() && restoredReportId == latest.id) {
                            _uiState.update { current ->
                                if (current.allChecks.isNotEmpty() && current.lastScanTimestamp == latest.timestamp && current.scoreBreakdown.totalScore == latest.totalScore) {
                                    current
                                } else {
                                    current.copy(
                                        allChecks = detail.items,
                                        scoreBreakdown = detail.breakdown,
                                        networkChecks = detail.items.filter { it.category == CheckCategory.NETWORK }.ifEmpty { current.networkChecks },
                                        knoxChecks = detail.items.filter { it.category == CheckCategory.KNOX }.ifEmpty { current.knoxChecks }
                                    )
                                }
                            }
                        }
                    }
                }
        }
        viewModelScope.launch {
            repository.checkedKeys
                .catch { _events.tryEmit(SecurityEvent.STORAGE_ERROR) }
                .collect { checked ->
                    _uiState.update { current ->
                        // Update Knox checklist pillar score live without silently mutating the last saved scan's totalScore.
                        current.copy(
                            checkedKnoxKeys = checked,
                            scoreBreakdown = current.scoreBreakdown.copy(
                                knoxScore = RiskScoringEngine.computeKnoxScore(checked)
                            )
                        )
                    }
                }
        }
        viewModelScope.launch {
            repository.cveCount
                .catch { /* non-fatal */ }
                .collect { count ->
                    _uiState.update { current ->
                        current.copy(cveStatus = current.cveStatus.copy(advisoryCount = count))
                    }
                }
        }
    }

    private fun observeLiveNetwork() {
        viewModelScope.launch {
            networkScanner.observeNetwork()
                .catch { /* keep last known snapshot */ }
                .collect { snapshot ->
                    _uiState.update { current ->
                        if (current.isScanning) return@update current
                        val mergedSnap = snapshot.copy(openLocalPorts = current.networkSnapshot.openLocalPorts)
                        if (ScanEngine.MODULE_NETWORK !in current.enabledModules) {
                            return@update current.copy(networkSnapshot = mergedSnap)
                        }
                        val netChecks = networkScanner.evaluateNetworkChecks(mergedSnap)
                        // Keep live network telemetry fresh on the Network tab WITHOUT overwriting
                        // the Overview totalScore from the last saved ScanReport.
                        current.copy(
                            networkSnapshot = mergedSnap,
                            networkChecks = netChecks
                        )
                    }
                }
        }
    }

    fun selectTab(tab: MainTab) {
        _uiState.update { it.copy(selectedTab = tab) }
    }

    fun toggleLanguage() {
        val next = _uiState.value.language.toggled()
        repository.saveLanguage(next)
        _uiState.update { it.copy(language = next) }
    }

    fun setDarkTheme(dark: Boolean) {
        setThemeMode(if (dark) ThemeMode.DARK else ThemeMode.LIGHT)
    }

    fun setThemeMode(mode: ThemeMode) {
        selectThemeMode(
            mode = mode,
            targetIsDark = mode == ThemeMode.DARK,
            iconNeedsSwitch = false
        )
    }

    fun selectThemeMode(
        mode: ThemeMode,
        targetIsDark: Boolean,
        iconNeedsSwitch: Boolean
    ) {
        userModifiedTheme.set(true)
        val darkPref = when (mode) {
            ThemeMode.DARK -> true
            ThemeMode.LIGHT -> false
            ThemeMode.AUTO -> null
        }
        repository.saveDarkThemePref(darkPref)
        repository.saveThemeMode(mode)
        _uiState.update { current ->
            val confirmDark: Boolean?
            val applyDark: Boolean?
            if (!iconNeedsSwitch) {
                confirmDark = null
                applyDark = null
            } else {
                when (current.iconSyncPolicy) {
                    IconSyncPolicy.ASK_CONFIRM -> {
                        confirmDark = targetIsDark
                        applyDark = null
                    }
                    IconSyncPolicy.ALWAYS_SWITCH -> {
                        confirmDark = null
                        applyDark = targetIsDark
                    }
                    IconSyncPolicy.KEEP_CURRENT -> {
                        confirmDark = null
                        applyDark = null
                    }
                }
            }
            current.copy(
                themeMode = mode,
                darkThemePref = darkPref,
                pendingIconConfirmDark = confirmDark,
                pendingIconApplyDark = applyDark
            )
        }
        val store = themeStore ?: return
        viewModelScope.launch {
            runCatching { store.saveThemeMode(mode) }
        }
    }

    fun cycleThemeMode() {
        setThemeMode(_uiState.value.themeMode.next())
    }

    fun confirmIconSwitch(applyIcon: Boolean, dontAskAgain: Boolean) {
        val targetDark = _uiState.value.pendingIconConfirmDark
        if (dontAskAgain) {
            setIconSyncPolicy(if (applyIcon) IconSyncPolicy.ALWAYS_SWITCH else IconSyncPolicy.KEEP_CURRENT)
        }
        _uiState.update { current ->
            current.copy(
                pendingIconConfirmDark = null,
                pendingIconApplyDark = if (applyIcon && targetDark != null) targetDark else null
            )
        }
        if (!applyIcon) {
            _events.tryEmit(SecurityEvent.ICON_KEPT_HINT)
        }
    }

    fun consumePendingIconSwitch() {
        _uiState.update { it.copy(pendingIconApplyDark = null) }
    }

    fun setIconSyncPolicy(policy: IconSyncPolicy) {
        userModifiedIconPolicy.set(true)
        repository.saveIconSyncPolicy(policy)
        _uiState.update { it.copy(iconSyncPolicy = policy) }
        val store = themeStore ?: return
        viewModelScope.launch {
            runCatching { store.saveIconSyncPolicy(policy) }
        }
    }

    fun notifyIconSwitchResult(result: IconSwitchResult) {
        when (result) {
            IconSwitchResult.APPLIED -> _events.tryEmit(SecurityEvent.ICON_UPDATED_HINT)
            IconSwitchResult.UNSUPPORTED -> _events.tryEmit(SecurityEvent.ICON_UNSUPPORTED_HINT)
            IconSwitchResult.NO_CHANGE -> Unit
        }
    }

    fun setUseDynamicColor(enabled: Boolean) {
        repository.saveUseDynamicColor(enabled)
        _uiState.update { it.copy(useDynamicColor = enabled) }
    }

    fun setReduceTransparency(enabled: Boolean) {
        repository.saveReduceTransparency(enabled)
        _uiState.update { it.copy(reduceTransparency = enabled) }
    }

    fun setScanMode(mode: ScanMode) {
        repository.saveScanMode(mode)
        _uiState.update { it.copy(scanMode = mode) }
    }

    fun toggleModuleEnabled(moduleId: String, enabled: Boolean) {
        val currentSet = _uiState.value.enabledModules.toMutableSet()
        if (enabled) {
            currentSet.add(moduleId)
        } else if (currentSet.size > 1) {
            currentSet.remove(moduleId)
        }
        repository.saveEnabledModules(currentSet)
        _uiState.update { it.copy(enabledModules = currentSet) }
    }

    fun setFlagSecure(enabled: Boolean) {
        repository.saveFlagSecure(enabled)
        _uiState.update { it.copy(flagSecureEnabled = enabled) }
    }

    fun notifyCopied() {
        _events.tryEmit(SecurityEvent.COPIED_TO_CLIPBOARD)
    }

    fun refreshKnoxStatus() {
        viewModelScope.launch {
            try {
                val snap = withContext(Dispatchers.IO) { knoxModule.inspectKnoxStatus() }
                val checks = knoxModule.evaluateChecks(snap)
                _uiState.update { current ->
                    current.copy(
                        knoxStatus = snap,
                        knoxChecks = checks
                    )
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                _events.tryEmit(SecurityEvent.AUDIT_ERROR)
            }
        }
    }

    fun refreshNetwork() {
        viewModelScope.launch {
            try {
                val snapshot = withContext(Dispatchers.IO) {
                    networkScanner.captureSnapshot(probeLocalPorts = true)
                }
                val netChecks = networkScanner.evaluateNetworkChecks(snapshot)
                _uiState.update { current ->
                    current.copy(
                        networkSnapshot = snapshot,
                        networkChecks = netChecks
                    )
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                _events.tryEmit(SecurityEvent.AUDIT_ERROR)
            }
        }
    }

    fun toggleChecklistItem(itemKey: String, checked: Boolean) {
        viewModelScope.launch {
            try {
                repository.setChecklistChecked(itemKey, checked)
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                _events.tryEmit(SecurityEvent.STORAGE_ERROR)
            }
        }
    }

    fun cancelAudit() {
        auditJob?.cancel()
    }

    fun runFullAudit() {
        if (!auditInFlight.compareAndSet(false, true)) return

        val mode = _uiState.value.scanMode
        val enabledIds = _uiState.value.enabledModules
        val startNs = System.nanoTime()

        val newJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isScanning = true,
                    scanProgress = 0.05f,
                    currentScanModuleId = ScanEngine.MODULE_DEVICE_SYSTEM
                )
            }
            try {
                var finalResults = emptyList<com.example.engine.ModuleResult>()
                scanEngine.runScan(mode, enabledIds).collect { update ->
                    _uiState.update {
                        it.copy(
                            scanProgress = update.progress,
                            currentScanModuleId = update.currentModuleId
                        )
                    }
                    if (update.isFinished) finalResults = update.completedResults
                }

                val durationMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
                val allItems = finalResults.flatMap { it.items }
                val identity = finalResults.firstNotNullOfOrNull { it.deviceIdentity }
                    ?: _uiState.value.deviceIdentity
                    ?: withContext(Dispatchers.Default) { systemScanner.inspectDeviceIdentity() }
                val netSnap = finalResults.firstNotNullOfOrNull { it.networkSnapshot }
                    ?: _uiState.value.networkSnapshot
                val freshKnox = withContext(Dispatchers.IO) { knoxModule.inspectKnoxStatus() }

                val breakdown = RiskScoringEngine.computeBreakdown(allItems, _uiState.value.checkedKnoxKeys)
                val annotatedItems = RiskScoringEngine.annotateItemsWithImpact(allItems, breakdown)

                val savedAt = System.currentTimeMillis()
                var savedOk = true
                try {
                    val savedId = repository.saveScanReport(
                        deviceLabel = identity.displayLabel,
                        patchLevel = identity.patchLevel,
                        breakdown = breakdown,
                        items = annotatedItems,
                        scanMode = mode,
                        durationMs = durationMs
                    )
                    restoredReportId = savedId
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Throwable) {
                    savedOk = false
                    _events.tryEmit(SecurityEvent.STORAGE_ERROR)
                }

                _uiState.update { current ->
                    current.copy(
                        deviceIdentity = identity,
                        hasInitialScanLoaded = true,
                        allChecks = annotatedItems,
                        networkSnapshot = netSnap,
                        networkChecks = annotatedItems.filter { it.category == CheckCategory.NETWORK },
                        knoxStatus = freshKnox,
                        knoxChecks = annotatedItems.filter { it.category == CheckCategory.KNOX },
                        scoreBreakdown = breakdown,
                        scanProgress = 1f,
                        lastScanDurationMs = durationMs,
                        lastScanTimestamp = if (savedOk) savedAt else current.lastScanTimestamp
                    )
                }
                if (savedOk) _events.tryEmit(SecurityEvent.AUDIT_SAVED)
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                _events.tryEmit(SecurityEvent.AUDIT_ERROR)
            } finally {
                auditJob = null
                auditInFlight.set(false)
                _uiState.update { it.copy(isScanning = false) }
            }
        }
        auditJob = newJob
    }

    fun syncCveDatabaseOnline() {
        if (!cveSyncInFlight.compareAndSet(false, true)) return
        viewModelScope.launch {
            _uiState.update { it.copy(cveStatus = it.cveStatus.copy(isSyncing = true, lastError = null)) }
            try {
                cveSyncManager.ensureBaselineSeeded()
                val res = cveSyncManager.syncFromCisaKev()
                res.onSuccess { syncRes ->
                    val now = System.currentTimeMillis()
                    repository.saveCveSyncMeta(now, syncRes.source)
                    _uiState.update {
                        it.copy(
                            cveStatus = it.cveStatus.copy(
                                isSyncing = false,
                                lastUpdatedAt = now,
                                lastSource = syncRes.source,
                                lastError = null
                            )
                        )
                    }
                    _events.tryEmit(SecurityEvent.CVE_SYNC_OK)
                }.onFailure { err ->
                    _uiState.update {
                        it.copy(cveStatus = it.cveStatus.copy(isSyncing = false, lastError = err.message ?: err.javaClass.simpleName))
                    }
                    _events.tryEmit(SecurityEvent.CVE_SYNC_ERROR)
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                _uiState.update { it.copy(cveStatus = it.cveStatus.copy(isSyncing = false, lastError = t.javaClass.simpleName)) }
                _events.tryEmit(SecurityEvent.CVE_SYNC_ERROR)
            } finally {
                cveSyncInFlight.set(false)
            }
        }
    }

    fun importCveFromStream(streamProvider: () -> InputStream) {
        if (!cveSyncInFlight.compareAndSet(false, true)) return
        viewModelScope.launch {
            _uiState.update { it.copy(cveStatus = it.cveStatus.copy(isSyncing = true, lastError = null)) }
            try {
                val res = withContext(Dispatchers.IO) {
                    streamProvider().use { cveSyncManager.importFromLocalJson(it) }
                }
                res.onSuccess { syncRes ->
                    val now = System.currentTimeMillis()
                    repository.saveCveSyncMeta(now, syncRes.source)
                    _uiState.update {
                        it.copy(
                            cveStatus = it.cveStatus.copy(
                                isSyncing = false,
                                lastUpdatedAt = now,
                                lastSource = syncRes.source,
                                lastError = null
                            )
                        )
                    }
                    _events.tryEmit(SecurityEvent.CVE_SYNC_OK)
                }.onFailure { err ->
                    _uiState.update {
                        it.copy(cveStatus = it.cveStatus.copy(isSyncing = false, lastError = err.message ?: err.javaClass.simpleName))
                    }
                    _events.tryEmit(SecurityEvent.CVE_SYNC_ERROR)
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                _uiState.update { it.copy(cveStatus = it.cveStatus.copy(isSyncing = false, lastError = t.javaClass.simpleName)) }
                _events.tryEmit(SecurityEvent.CVE_SYNC_ERROR)
            } finally {
                cveSyncInFlight.set(false)
            }
        }
    }

    fun ensureCveBaselineLoaded() {
        viewModelScope.launch { runCatching { cveSyncManager.ensureBaselineSeeded() } }
    }

    fun inspectApkUri(uri: Uri) {
        if (!apkInspectInFlight.compareAndSet(false, true)) return
        viewModelScope.launch {
            _uiState.update { it.copy(isInspectingApk = true) }
            try {
                val report = withContext(Dispatchers.IO) { apkModule.inspectDocumentUri(uri) }
                _uiState.update { it.copy(lastApkReport = report, isInspectingApk = false) }
                _events.tryEmit(if (report.error == null) SecurityEvent.APK_INSPECT_OK else SecurityEvent.APK_INSPECT_ERROR)
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                _uiState.update { it.copy(isInspectingApk = false) }
                _events.tryEmit(SecurityEvent.APK_INSPECT_ERROR)
            } finally {
                apkInspectInFlight.set(false)
            }
        }
    }

    fun clearApkReport() {
        _uiState.update { it.copy(lastApkReport = null) }
    }

    fun openReportDetail(report: ScanReportEntity) {
        val requestId = detailRequestSeq.incrementAndGet()
        viewModelScope.launch {
            try {
                val detail = repository.loadReportDetail(report)
                val stillLatest = detailRequestSeq.get() == requestId
                val stillExists = _uiState.value.reports.any { it.id == report.id }
                if (stillLatest && stillExists) {
                    _uiState.update { it.copy(selectedReportDetail = detail) }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                _events.tryEmit(SecurityEvent.STORAGE_ERROR)
            }
        }
    }

    fun closeReportDetail() {
        detailRequestSeq.incrementAndGet()
        _uiState.update { it.copy(selectedReportDetail = null) }
    }

    fun deleteReport(reportId: Long) {
        detailRequestSeq.incrementAndGet()
        viewModelScope.launch {
            try {
                repository.deleteReport(reportId)
                _uiState.update { current ->
                    if (current.selectedReportDetail?.reportId == reportId) {
                        current.copy(selectedReportDetail = null)
                    } else current
                }
                _events.tryEmit(SecurityEvent.REPORT_DELETED)
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                _events.tryEmit(SecurityEvent.STORAGE_ERROR)
            }
        }
    }

    fun clearAllHistory() {
        detailRequestSeq.incrementAndGet()
        viewModelScope.launch {
            try {
                repository.clearAllReports()
                _uiState.update { it.copy(selectedReportDetail = null) }
                _events.tryEmit(SecurityEvent.HISTORY_CLEARED)
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                _events.tryEmit(SecurityEvent.STORAGE_ERROR)
            }
        }
    }

    class Factory(
        private val scanEngine: ScanEngine,
        private val systemScanner: SystemAuditScanner,
        private val networkScanner: NetworkAuditScanner,
        private val knoxModule: KnoxAuditModule,
        private val apkModule: ApkSelfIntegrityModule,
        private val cveSyncManager: CveSyncManager,
        private val repository: SecurityRepository,
        private val themeStore: ThemePreferencesStore? = null
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            require(modelClass.isAssignableFrom(SecurityViewModel::class.java)) {
                "Unknown ViewModel class: ${modelClass.name}"
            }
            return SecurityViewModel(
                scanEngine = scanEngine,
                systemScanner = systemScanner,
                networkScanner = networkScanner,
                knoxModule = knoxModule,
                apkModule = apkModule,
                cveSyncManager = cveSyncManager,
                repository = repository,
                themeStore = themeStore
            ) as T
        }
    }
}
