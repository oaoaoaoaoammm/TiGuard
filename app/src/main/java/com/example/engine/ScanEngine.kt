package com.example.engine

import com.example.model.AuditCheckItem
import com.example.model.CheckCategory
import com.example.model.CheckStatus
import com.example.model.EvidenceConfidence
import com.example.model.NetworkSnapshot
import com.example.model.ScanMode
import com.example.model.SettingsTarget
import com.example.scanner.DeviceIdentity
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

data class ModuleResult(
    val moduleId: String,
    val items: List<AuditCheckItem>,
    val durationMs: Long,
    val networkSnapshot: NetworkSnapshot? = null,
    val deviceIdentity: DeviceIdentity? = null
)

data class ScanContext(
    val mode: ScanMode,
    val enabledModules: Set<String>
)

interface ScanModule {
    val id: String
    val category: CheckCategory
    val supportedModes: Set<ScanMode>
    val estimatedBudgetMs: Long
    val dispatcher: CoroutineDispatcher get() = Dispatchers.Default

    suspend fun run(context: ScanContext): ModuleResult
}

data class ScanEngineUpdate(
    val moduleIndex: Int,
    val totalModules: Int,
    val currentModuleId: String,
    val progress: Float,
    val completedResults: List<ModuleResult>,
    val isFinished: Boolean = false
)

/**
 * Orchestrates independent ScanModules with deterministic progress,
 * per-module time budgets, and failure isolation so one bad API never kills a scan.
 */
class ScanEngine(
    private val modules: List<ScanModule>
) {
    fun activeModulesFor(mode: ScanMode, enabledIds: Set<String>): List<ScanModule> {
        return modules.filter { mod ->
            mode in mod.supportedModes && (enabledIds.isEmpty() || mod.id in enabledIds)
        }
    }

    fun runScan(mode: ScanMode, enabledIds: Set<String>): Flow<ScanEngineUpdate> = flow {
        val active = activeModulesFor(mode, enabledIds)
        val total = active.size.coerceAtLeast(1)
        val accumulated = mutableListOf<ModuleResult>()
        val scanContext = ScanContext(mode = mode, enabledModules = enabledIds)

        if (active.isEmpty()) {
            emit(
                ScanEngineUpdate(
                    moduleIndex = 0,
                    totalModules = 0,
                    currentModuleId = "",
                    progress = 1f,
                    completedResults = emptyList(),
                    isFinished = true
                )
            )
            return@flow
        }

        active.forEachIndexed { idx, module ->
            currentCoroutineContext().ensureActive()
            emit(
                ScanEngineUpdate(
                    moduleIndex = idx,
                    totalModules = total,
                    currentModuleId = module.id,
                    progress = (idx.toFloat() / total).coerceIn(0.05f, 0.96f),
                    completedResults = accumulated.toList(),
                    isFinished = false
                )
            )

            val startNs = System.nanoTime()
            val result = try {
                val timed = withTimeoutOrNull(module.estimatedBudgetMs) {
                    withContext(module.dispatcher) {
                        module.run(scanContext)
                    }
                }
                timed ?: ModuleResult(
                    moduleId = module.id,
                    items = listOf(
                        AuditCheckItem(
                            key = "${module.id}_timeout",
                            category = module.category,
                            status = CheckStatus.UNREADABLE,
                            weight = 0,
                            rawValue = "BUDGET EXCEEDED",
                            extraDetail = "Stopped safely at ${module.estimatedBudgetMs}ms",
                            settingsTarget = SettingsTarget.GENERAL_SETTINGS,
                            confidence = EvidenceConfidence.UNAVAILABLE,
                            moduleId = module.id
                        )
                    ),
                    durationMs = (System.nanoTime() - startNs) / 1_000_000L
                )
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                ModuleResult(
                    moduleId = module.id,
                    items = listOf(
                        AuditCheckItem(
                            key = "${module.id}_error",
                            category = module.category,
                            status = CheckStatus.UNREADABLE,
                            weight = 0,
                            rawValue = "UNREADABLE",
                            extraDetail = t.javaClass.simpleName,
                            settingsTarget = SettingsTarget.SECURITY_SETTINGS,
                            confidence = EvidenceConfidence.UNAVAILABLE,
                            moduleId = module.id
                        )
                    ),
                    durationMs = (System.nanoTime() - startNs) / 1_000_000L
                )
            }
            accumulated.add(result)
        }

        emit(
            ScanEngineUpdate(
                moduleIndex = total,
                totalModules = total,
                currentModuleId = active.last().id,
                progress = 1f,
                completedResults = accumulated.toList(),
                isFinished = true
            )
        )
    }.flowOn(Dispatchers.Default)

    companion object {
        const val MODULE_DEVICE_SYSTEM = "device_system"
        const val MODULE_APPS = "app_permissions"
        const val MODULE_ACCESSIBILITY = "accessibility_audit"
        const val MODULE_NETWORK = "network_audit"
        const val MODULE_APK_SELF = "apk_structure"
        const val MODULE_CVE = "cve_correlation"
        const val MODULE_KNOX = "knox_audit"
        const val MODULE_CRYPTO = "crypto_audit"
        const val MODULE_BANKING = "banking_audit"

        val ALL_MODULE_IDS = listOf(
            MODULE_DEVICE_SYSTEM,
            MODULE_APPS,
            MODULE_ACCESSIBILITY,
            MODULE_NETWORK,
            MODULE_APK_SELF,
            MODULE_CVE,
            MODULE_KNOX,
            MODULE_CRYPTO,
            MODULE_BANKING
        )
    }
}
