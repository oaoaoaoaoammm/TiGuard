package com.example.domain

import com.example.data.KnoxChecklistCatalog
import com.example.model.AuditCheckItem
import com.example.model.CheckCategory
import com.example.model.CheckStatus
import com.example.model.LedgerSeverity
import com.example.model.PointLedgerEntry
import com.example.model.ScoreBreakdown
import com.example.model.ScoreImpact
import kotlin.math.roundToInt

/**
 * Pure-Kotlin explainable scoring engine (zero Android framework dependencies).
 * Produces both pillar scores and a reconciled Point Ledger so every single
 * deduction (`-pts`) and unavailable check (`0 pts`) is auditable down to its
 * source API, raw value, formula, affected app/setting, remediation, and limits.
 */
object RiskScoringEngine {

    private val SYSTEM_CATEGORIES = setOf(
        CheckCategory.SYSTEM,
        CheckCategory.ENCRYPTION,
        CheckCategory.BIOMETRICS,
        CheckCategory.DEVELOPER,
        CheckCategory.ARCHIVE,
        CheckCategory.CVE,
        CheckCategory.KNOX
    )

    private val APP_CATEGORIES = setOf(
        CheckCategory.APPS,
        CheckCategory.ACCESSIBILITY
    )

    fun creditFactor(status: CheckStatus): Float = when (status) {
        CheckStatus.PASS -> 1.0f
        CheckStatus.INFO -> 0.85f
        CheckStatus.UNREADABLE -> 0.90f // Don't punish users for APIs Android hides
        CheckStatus.WARNING -> 0.45f
        CheckStatus.CRITICAL -> 0.0f
    }

    private fun severityOf(item: AuditCheckItem): LedgerSeverity = when {
        item.status == CheckStatus.CRITICAL && item.weight >= 12 -> LedgerSeverity.BLOCKER
        item.status == CheckStatus.CRITICAL -> LedgerSeverity.CRITICAL
        item.status == CheckStatus.WARNING && item.weight >= 10 -> LedgerSeverity.MAJOR
        item.status == CheckStatus.WARNING -> LedgerSeverity.MINOR
        else -> LedgerSeverity.INFO
    }

    private fun hasReadableWeighted(items: List<AuditCheckItem>): Boolean =
        items.any { it.weight > 0 && it.status != CheckStatus.UNREADABLE }

    fun scoreItems(items: List<AuditCheckItem>): Int {
        val weighted = items.filter { it.weight > 0 && it.status != CheckStatus.UNREADABLE }
        if (weighted.isEmpty()) {
            return if (items.any { it.status == CheckStatus.UNREADABLE }) 0 else 100
        }
        var earned = 0f
        var max = 0f
        for (item in weighted) {
            max += item.weight
            earned += item.weight * creditFactor(item.status)
        }
        return if (max <= 0f) 100 else ((earned / max) * 100f).roundToInt().coerceIn(0, 100)
    }

    fun computeKnoxScore(checkedKnoxKeys: Set<String>): Int {
        val totalKnoxWeight = KnoxChecklistCatalog.items.sumOf { it.weight }.coerceAtLeast(1)
        val doneKnoxWeight = KnoxChecklistCatalog.items
            .filter { it.key in checkedKnoxKeys }
            .sumOf { it.weight }
        return ((doneKnoxWeight.toFloat() / totalKnoxWeight) * 100f).roundToInt()
            .coerceIn(0, 100)
    }

    fun computeBreakdown(
        allChecks: List<AuditCheckItem>,
        checkedKnoxKeys: Set<String>
    ): ScoreBreakdown {
        val systemItems = allChecks.filter { it.category in SYSTEM_CATEGORIES }
        val networkItems = allChecks.filter { it.category == CheckCategory.NETWORK }
        val appItems = allChecks.filter { it.category in APP_CATEGORIES }
        val cryptoItems = allChecks.filter { it.category == CheckCategory.CRYPTO }
        val bankingItems = allChecks.filter { it.category == CheckCategory.BANKING }

        val systemReadable = hasReadableWeighted(systemItems)
        val networkReadable = hasReadableWeighted(networkItems)
        val appReadable = hasReadableWeighted(appItems)
        val cryptoReadable = hasReadableWeighted(cryptoItems)
        val bankingReadable = hasReadableWeighted(bankingItems)

        val systemScore = scoreItems(systemItems)
        val networkScore = scoreItems(networkItems)
        val appScore = if (appItems.isEmpty()) 100 else scoreItems(appItems)
        val cryptoScore = if (cryptoItems.isEmpty()) 100 else scoreItems(cryptoItems)
        val bankingScore = if (bankingItems.isEmpty()) 100 else scoreItems(bankingItems)
        val knoxScore = computeKnoxScore(checkedKnoxKeys)

        // Weighted average over readable pillars + Knox so unreadable OS-hidden pillars
        // never masquerade as 100% clean or arbitrarily distort active pillar ratios.
        var weightedSum = knoxScore * 0.25f
        var activeWeight = 0.25f
        if (systemReadable) {
            weightedSum += systemScore * 0.35f
            activeWeight += 0.35f
        }
        if (appReadable) {
            weightedSum += appScore * 0.20f
            activeWeight += 0.20f
        }
        if (networkReadable) {
            weightedSum += networkScore * 0.20f
            activeWeight += 0.20f
        }
        if (cryptoReadable) {
            weightedSum += cryptoScore * 0.10f
            activeWeight += 0.10f
        }
        if (bankingReadable) {
            weightedSum += bankingScore * 0.10f
            activeWeight += 0.10f
        }
        val rawTotalScore = if (activeWeight > 0f) {
            (weightedSum / activeWeight).roundToInt().coerceIn(0, 100)
        } else {
            knoxScore
        }

        val criticalCount = allChecks.count { it.status == CheckStatus.CRITICAL }
        val totalScore = when {
            criticalCount >= 2 -> rawTotalScore.coerceAtMost(CRITICAL_MULTI_SCORE_CAP)
            criticalCount == 1 -> rawTotalScore.coerceAtMost(CRITICAL_SINGLE_SCORE_CAP)
            else -> rawTotalScore
        }
        val capReason = when {
            criticalCount >= 2 && rawTotalScore > CRITICAL_MULTI_SCORE_CAP ->
                "CAP $CRITICAL_MULTI_SCORE_CAP: $criticalCount CRITICAL findings"
            criticalCount == 1 && rawTotalScore > CRITICAL_SINGLE_SCORE_CAP ->
                "CAP $CRITICAL_SINGLE_SCORE_CAP: 1 CRITICAL finding"
            else -> ""
        }

        val totalWeightedMax = allChecks
            .filter { it.weight > 0 && it.status != CheckStatus.UNREADABLE }
            .sumOf { it.weight }
            .coerceAtLeast(1)

        val impacts = mutableListOf<ScoreImpact>()
        val ledger = mutableListOf<PointLedgerEntry>()
        val unavailableLedger = mutableListOf<PointLedgerEntry>()

        for (item in allChecks) {
            val ev = item.evidence
            val affectedSummary = when {
                ev != null && ev.affectedApps.isNotEmpty() ->
                    "${ev.affectedApps.size} app(s): ${ev.affectedApps.take(3).joinToString { it.packageName }}"
                ev != null && ev.expectedSettingKey.isNotBlank() -> ev.expectedSettingKey
                else -> item.key
            }

            if (item.status == CheckStatus.UNREADABLE) {
                unavailableLedger.add(
                    PointLedgerEntry(
                        ruleId = "RULE_${item.key.uppercase()}",
                        itemKey = item.key,
                        moduleId = item.moduleId,
                        moduleClass = ev?.moduleClass ?: item.moduleId,
                        category = item.category,
                        points = 0,
                        maxWeight = item.weight,
                        pointsLostRaw = 0f,
                        formula = "0 pts (UNREADABLE — excluded from weighted denominator)",
                        severity = LedgerSeverity.INFO,
                        status = item.status,
                        confidence = item.confidence,
                        evidenceType = ev?.evidenceType ?: "API / Settings",
                        sourceApi = ev?.apiSource ?: "OS API unavailable",
                        rawValue = item.rawValue,
                        rawDetail = ev?.rawKeyValue ?: item.extraDetail,
                        readMethod = ev?.readMethod ?: "Protected/restricted Android API",
                        affectedSummary = affectedSummary,
                        affectedApps = ev?.affectedApps.orEmpty(),
                        whyRiskRu = ev?.riskReasonRu.orEmpty(),
                        whyRiskEn = ev?.riskReasonEn.orEmpty(),
                        remediationRu = ev?.remediationStepsRu.orEmpty(),
                        remediationEn = ev?.remediationStepsEn.orEmpty(),
                        intentAction = ev?.intentAction.orEmpty(),
                        settingsTarget = item.settingsTarget,
                        expectedSettingKey = ev?.expectedSettingKey.orEmpty(),
                        adbCommand = ev?.adbCommand.orEmpty(),
                        limitationsRu = ev?.limitationsRu.orEmpty(),
                        limitationsEn = ev?.limitationsEn.orEmpty(),
                        proofTag = ev?.proofTag ?: "[КОД]",
                        regressionTestRu = ev?.regressionTestRu.orEmpty(),
                        regressionTestEn = ev?.regressionTestEn.orEmpty()
                    )
                )
                continue
            }

            if (item.weight <= 0 || item.status == CheckStatus.PASS) continue

            val factor = creditFactor(item.status)
            val lost = item.weight * (1.0f - factor)
            if (lost <= 0.01f) continue

            val normalized = ((lost / totalWeightedMax) * 75f).roundToInt()
                .coerceAtLeast(if (item.status == CheckStatus.CRITICAL) 2 else 1)

            impacts.add(
                ScoreImpact(
                    checkKey = item.key,
                    category = item.category,
                    status = item.status,
                    confidence = item.confidence,
                    maxWeight = item.weight,
                    pointsLost = lost,
                    normalizedDeduction = normalized,
                    rawValue = item.rawValue
                )
            )
            ledger.add(
                PointLedgerEntry(
                    ruleId = "RULE_${item.key.uppercase()}",
                    itemKey = item.key,
                    moduleId = item.moduleId,
                    moduleClass = ev?.moduleClass ?: item.moduleId,
                    category = item.category,
                    points = -normalized,
                    maxWeight = item.weight,
                    pointsLostRaw = lost,
                    formula = "round((${item.weight} × (1 - $factor) / $totalWeightedMax) × 75) = -$normalized pts",
                    severity = severityOf(item),
                    status = item.status,
                    confidence = item.confidence,
                    evidenceType = ev?.evidenceType ?: "API / Settings",
                    sourceApi = ev?.apiSource ?: "Android API",
                    rawValue = item.rawValue,
                    rawDetail = ev?.rawKeyValue ?: item.extraDetail,
                    readMethod = ev?.readMethod ?: "Direct Android API read",
                    affectedSummary = affectedSummary,
                    affectedApps = ev?.affectedApps.orEmpty(),
                    whyRiskRu = ev?.riskReasonRu.orEmpty(),
                    whyRiskEn = ev?.riskReasonEn.orEmpty(),
                    remediationRu = ev?.remediationStepsRu.orEmpty(),
                    remediationEn = ev?.remediationStepsEn.orEmpty(),
                    intentAction = ev?.intentAction.orEmpty(),
                    settingsTarget = item.settingsTarget,
                    expectedSettingKey = ev?.expectedSettingKey.orEmpty(),
                    adbCommand = ev?.adbCommand.orEmpty(),
                    limitationsRu = ev?.limitationsRu.orEmpty(),
                    limitationsEn = ev?.limitationsEn.orEmpty(),
                    proofTag = ev?.proofTag ?: "[КОД]",
                    regressionTestRu = ev?.regressionTestRu.orEmpty(),
                    regressionTestEn = ev?.regressionTestEn.orEmpty()
                )
            )
        }

        val sortedImpacts = impacts.sortedWith(compareByDescending<ScoreImpact> { it.pointsLost }.thenBy { it.checkKey })
        val sortedLedger = ledger.sortedWith(compareByDescending<PointLedgerEntry> { it.pointsLostRaw }.thenBy { it.itemKey })
        val sortedUnavailable = unavailableLedger.sortedBy { it.itemKey }
        val totalDeductions = sortedLedger.sumOf { kotlin.math.abs(it.points) }

        return ScoreBreakdown(
            totalScore = totalScore,
            systemScore = systemScore,
            networkScore = networkScore,
            knoxScore = knoxScore,
            appScore = appScore,
            cryptoScore = cryptoScore,
            bankingScore = bankingScore,
            passedCount = allChecks.count { it.status == CheckStatus.PASS },
            warningCount = allChecks.count { it.status == CheckStatus.WARNING },
            criticalCount = criticalCount,
            unreadableCount = allChecks.count { it.status == CheckStatus.UNREADABLE },
            rawTotalBeforeCap = rawTotalScore,
            totalDeductions = totalDeductions,
            capReason = capReason,
            impacts = sortedImpacts,
            ledger = sortedLedger,
            unavailableLedger = sortedUnavailable
        )
    }

    const val CRITICAL_SINGLE_SCORE_CAP = 59
    const val CRITICAL_MULTI_SCORE_CAP = 45

    fun annotateItemsWithImpact(
        items: List<AuditCheckItem>,
        breakdown: ScoreBreakdown
    ): List<AuditCheckItem> {
        val impactMap = breakdown.impacts.associateBy { it.checkKey }
        return items.map { item ->
            val impact = impactMap[item.key]
            if (impact != null) item.copy(pointsImpact = impact.normalizedDeduction) else item.copy(pointsImpact = 0)
        }
    }
}
