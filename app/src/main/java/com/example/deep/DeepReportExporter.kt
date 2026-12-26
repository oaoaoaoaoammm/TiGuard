package com.example.deep

import org.json.JSONArray
import org.json.JSONObject

/**
 * Redacted-by-default JSON and HTML report exporters matching the documented
 * professional schema (hashes, scanner/ruleset version, coverage matrix,
 * verifiable evidence, CWE, OWASP MASVS/MSTG).
 */
object DeepReportExporter {

    fun toJson(report: DeepAppReport, includeRawSecrets: Boolean = false): String {
        val root = JSONObject()
        val h = report.header
        root.put("schemaVersion", "1.0")
        root.put("redactedSecrets", !includeRawSecrets)
        root.put(
            "header",
            JSONObject().apply {
                put("packageName", h.packageName)
                put("label", h.label)
                put("versionName", h.versionName)
                put("versionCode", h.versionCode)
                put("uid", h.uid)
                put("userId", h.userId)
                put("profile", h.profile)
                put("installerSource", h.installerSource)
                put("isSystem", h.isSystem)
                put("apkPath", if (includeRawSecrets) h.apkPath else "[REDACTED_PATH]")
                put("apkSha256", h.apkSha256)
                put("apkSizeBytes", h.apkSizeBytes)
                put("certSha256", h.certSha256)
                put("targetSdk", h.targetSdk)
                put("minSdk", h.minSdk)
                put("abis", JSONArray(h.abis))
                put("timestamp", h.timestamp)
                put("scannerVersion", h.scannerVersion)
                put("rulesetVersion", h.rulesetVersion)
                put("privilegesUsed", h.privilegesUsed.label)
                put("sourceOrigin", h.sourceOrigin)
                put("isPackedOrObfuscated", h.isPackedOrObfuscated)
                put("hasDynamicCodeLoading", h.hasDynamicCodeLoading)
                put("dexCount", h.dexCount)
                put("totalDexClasses", h.totalDexClasses)
                put("totalDexMethods", h.totalDexMethods)
            }
        )
        root.put("honestSummary", report.honestSummary)
        root.put("backdoorSuspicionScore", report.backdoorScore)

        val covArr = JSONArray()
        for (c in report.coverage) {
            covArr.put(
                JSONObject().apply {
                    put("moduleId", c.moduleId)
                    put("title", c.title)
                    put("status", c.status.label)
                    put("findingsCount", c.findingsCount)
                    put("durationMs", c.durationMs)
                    put("reason", c.reason)
                    put("limitations", c.limitations)
                }
            )
        }
        root.put("coverage", covArr)

        val findArr = JSONArray()
        for (f in report.findings) {
            findArr.put(
                JSONObject().apply {
                    put("id", f.id)
                    put("ruleId", f.ruleId)
                    put("moduleId", f.moduleId)
                    put("title", f.title)
                    put("category", f.category.label)
                    put("severity", f.severity.label)
                    put("confidence", f.confidence.label)
                    put("cwe", JSONArray(f.cwe))
                    put("masvs", JSONArray(f.masvs))
                    put(
                        "evidence",
                        JSONObject().apply {
                            put("file", f.evidence.file)
                            put("class", f.evidence.className)
                            put("method", f.evidence.methodName)
                            put("line", f.evidence.line ?: JSONObject.NULL)
                            put("offset", f.evidence.offset)
                            val isSecretRule = f.ruleId.startsWith("SECRET_")
                            put("snippet", when {
                                includeRawSecrets -> f.evidence.snippet
                                isSecretRule -> "[REDACTED_SECRET]"
                                else -> f.evidence.snippet.take(120)
                            })
                            put("rawValue", if (isSecretRule && !includeRawSecrets) "[REDACTED_META]" else f.evidence.rawValue)
                        }
                    )
                    put("whyRisk", f.whyRisk)
                    put("preconditions", f.preconditions)
                    put("remediation", f.remediation)
                    put("verify", f.verify)
                    put("limitations", f.limitations)
                    put("fpCaveat", f.fpCaveat)
                }
            )
        }
        root.put("findings", findArr)

        root.put(
            "cacheAudit",
            JSONObject().apply {
                put("accessState", report.cacheReport.accessState.label)
                put("reason", report.cacheReport.reason)
                put("privilegeUsed", report.cacheReport.privilegeUsed.label)
                put("filesScanned", report.cacheReport.filesScanned)
                put("limitations", report.cacheReport.limitations)
            }
        )

        val secArr = JSONArray()
        for (s in report.secrets) {
            secArr.put(
                JSONObject().apply {
                    put("kind", s.kind)
                    put("value", if (includeRawSecrets) s.rawValue else s.previewRedacted)
                    put("location", s.location)
                    put("entropyBits", "%.2f".format(s.entropyBits))
                    put("confidence", s.confidence.label)
                }
            )
        }
        root.put("secrets", secArr)
        root.put("limitations", JSONArray(report.limitations))
        return root.toString(2)
    }

    fun toHtml(report: DeepAppReport, includeRawSecrets: Boolean = false): String {
        val h = report.header
        fun esc(s: String): String = s
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&#39;")

        val sb = StringBuilder(4096)
        sb.append(
            """<!doctype html><html lang="en"><head><meta charset="utf-8">
            <title>Ti Guard Deep Report - ${esc(h.packageName)}</title>
            <style>
            body{font-family:system-ui,-apple-system,sans-serif;background:#0d1117;color:#e6edf3;padding:20px;line-height:1.45}
            h1,h2{color:#58a6ff}code,pre{background:#161b22;padding:2px 6px;border-radius:4px;font-family:ui-monospace,monospace;font-size:12px}
            table{width:100%;border-collapse:collapse;margin:12px 0;font-size:13px}
            th,td{border:1px solid #30363d;padding:6px 8px;text-align:left;vertical-align:top}
            th{background:#161b22}.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:12px;margin:10px 0}
            .CRITICAL{color:#ff7b72}.HIGH{color:#ffa657}.MEDIUM{color:#e3b341}.LOW{color:#79c0ff}.INFO{color:#8b949e}
            </style></head><body>"""
        )
        sb.append("<h1>Ti Guard — Deep App Analysis Report</h1>")
        sb.append("<p><strong>Summary:</strong> ${esc(report.honestSummary)}</p>")
        sb.append("<div class='card'><table>")
        sb.append("<tr><th>Package</th><td><code>${esc(h.packageName)}</code> (${esc(h.label)})</td></tr>")
        sb.append("<tr><th>Version / SDK</th><td>${esc(h.versionName)} (${h.versionCode}) • minSdk ${h.minSdk} / targetSdk ${h.targetSdk}</td></tr>")
        sb.append("<tr><th>APK SHA-256</th><td><code>${esc(h.apkSha256)}</code></td></tr>")
        sb.append("<tr><th>Cert SHA-256</th><td><code>${esc(h.certSha256)}</code></td></tr>")
        sb.append("<tr><th>Scanner / Ruleset</th><td>${esc(h.scannerVersion)} / ${esc(h.rulesetVersion)}</td></tr>")
        sb.append("<tr><th>Privileges / Origin</th><td>${esc(h.privilegesUsed.label)} / ${esc(h.sourceOrigin)}</td></tr>")
        sb.append("<tr><th>Cache Audit</th><td>${esc(report.cacheReport.accessState.label)} — ${esc(report.cacheReport.reason)}</td></tr>")
        sb.append("<tr><th>Backdoor Heuristic Score</th><td>${report.backdoorScore}/100 (heuristic composite, not a verdict)</td></tr>")
        sb.append("</table></div>")

        sb.append("<h2>Coverage Matrix</h2><table><tr><th>Module</th><th>Status</th><th>Hits</th><th>Reason</th></tr>")
        for (c in report.coverage) {
            sb.append("<tr><td>${esc(c.title)}</td><td><code>${esc(c.status.label)}</code></td><td>${c.findingsCount}</td><td>${esc(c.reason)}</td></tr>")
        }
        sb.append("</table>")

        sb.append("<h2>Findings (${report.findings.size})</h2>")
        for (f in report.findings) {
            sb.append("<div class='card'>")
            sb.append("<strong class='${f.severity.label}'>[${esc(f.severity.label)}]</strong> ${esc(f.title)} <code>${esc(f.ruleId)}</code><br>")
            sb.append("<small>Module: ${esc(f.moduleId)} • Confidence: ${esc(f.confidence.label)} • CWE: ${esc(f.cwe.joinToString(","))} • MASVS: ${esc(f.masvs.joinToString(","))}</small><br>")
            val isSecretRule = f.ruleId.startsWith("SECRET_")
            val displayRaw = if (isSecretRule && !includeRawSecrets) "[REDACTED_META]" else f.evidence.rawValue
            val displaySnippet = when {
                includeRawSecrets -> f.evidence.snippet
                isSecretRule -> "[REDACTED_SECRET]"
                else -> f.evidence.snippet.take(120)
            }
            sb.append("<div><strong>Evidence:</strong> <code>${esc(f.evidence.file)} ${esc(f.evidence.offset)} ${esc(displayRaw)}</code></div>")
            if (f.evidence.snippet.isNotBlank()) {
                sb.append("<pre>${esc(displaySnippet)}</pre>")
            }
            sb.append("<div><strong>Risk:</strong> ${esc(f.whyRisk)}</div>")
            sb.append("<div><strong>Remediation:</strong> ${esc(f.remediation)}</div>")
            if (f.fpCaveat.isNotBlank()) sb.append("<div><small>FP Caveat: ${esc(f.fpCaveat)}</small></div>")
            sb.append("</div>")
        }

        if (report.secrets.isNotEmpty()) {
            sb.append("<h2>Secrets (${report.secrets.size})</h2><table><tr><th>Kind</th><th>Value</th><th>Location</th><th>Entropy</th></tr>")
            for (s in report.secrets) {
                val valText = if (includeRawSecrets) s.rawValue else s.previewRedacted
                sb.append("<tr><td>${esc(s.kind)}</td><td><code>${esc(valText)}</code></td><td>${esc(s.location)}</td><td>${"%.2f".format(s.entropyBits)}</td></tr>")
            }
            sb.append("</table>")
        }

        sb.append("<h2>Limitations</h2><ul>")
        for (l in report.limitations) sb.append("<li>${esc(l)}</li>")
        sb.append("</ul></body></html>")
        return sb.toString()
    }

    fun formatSingleEvidence(finding: DeepFinding): String = buildString {
        appendLine("[${finding.severity.label}] ${finding.title} (${finding.ruleId})")
        appendLine("module=${finding.moduleId} category=${finding.category.label} confidence=${finding.confidence.label}")
        if (finding.cwe.isNotEmpty()) appendLine("CWE=${finding.cwe.joinToString(",")} MASVS=${finding.masvs.joinToString(",")}")
        appendLine("file=${finding.evidence.file} class=${finding.evidence.className} method=${finding.evidence.methodName} offset=${finding.evidence.offset}")
        appendLine("raw=${finding.evidence.rawValue}")
        if (finding.evidence.snippet.isNotBlank()) appendLine("snippet=${finding.evidence.snippet}")
        appendLine("whyRisk=${finding.whyRisk}")
        appendLine("remediation=${finding.remediation}")
        if (finding.fpCaveat.isNotBlank()) appendLine("fpCaveat=${finding.fpCaveat}")
    }
}
