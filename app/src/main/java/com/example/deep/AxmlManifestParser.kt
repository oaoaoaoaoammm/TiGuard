package com.example.deep

import java.nio.ByteBuffer
import java.nio.ByteOrder

data class ParsedManifest(
    val parsedOk: Boolean = false,
    val packageName: String = "",
    val sharedUserId: String = "",
    val debuggable: Boolean? = null,
    val allowBackup: Boolean? = null,
    val usesCleartextTraffic: Boolean? = null,
    val networkSecurityConfigRef: String = "",
    val fullBackupContentRef: String = "",
    val dataExtractionRulesRef: String = "",
    val requestLegacyExternalStorage: Boolean? = null,
    val extractNativeLibs: Boolean? = null,
    val testOnly: Boolean? = null,
    val usesPermissions: List<String> = emptyList(),
    val usesFeatures: List<String> = emptyList(),
    val components: List<ComponentSurfaceEntry> = emptyList(),
    val parseError: String = ""
)

/**
 * Safe, pure-Kotlin parser for Android Binary XML (AXML / ResXMLTree).
 * Never executes code, validates all offsets and bounds, caps element count.
 */
object AxmlManifestParser {

    private const val CHUNK_AXML = 0x0003
    private const val CHUNK_STRING_POOL = 0x0001
    private const val CHUNK_START_TAG = 0x0102
    private const val CHUNK_END_TAG = 0x0103
    private const val TYPE_STRING = 0x03
    private const val TYPE_INT_DEC = 0x10
    private const val TYPE_INT_HEX = 0x11
    private const val TYPE_INT_BOOLEAN = 0x12
    private const val TYPE_REFERENCE = 0x01
    private const val MAX_ELEMENTS = 4_000
    private const val MAX_STRINGS = 16_000

    private data class ParsedElement(
        val tag: String,
        val attrs: Map<String, String>
    )

    fun parseManifest(bytes: ByteArray, targetSdk: Int = 31): ParsedManifest {
        val elements = parseElements(bytes)
            .getOrElse { err ->
                return ParsedManifest(parsedOk = false, parseError = err.message ?: err.javaClass.simpleName)
            }

        var pkgName = ""
        var sharedUid = ""
        var debuggable: Boolean? = null
        var allowBackup: Boolean? = null
        var cleartext: Boolean? = null
        var nscRef = ""
        var backupRef = ""
        var dataExtRef = ""
        var legacyExt: Boolean? = null
        var extractNative: Boolean? = null
        var testOnly: Boolean? = null
        val perms = linkedSetOf<String>()
        val features = linkedSetOf<String>()
        val components = mutableListOf<ComponentSurfaceEntry>()

        // Active component builder state
        var activeCompType: String? = null
        var activeName = ""
        var activeExportedRaw: String? = null
        var activePerm = ""
        var activeAuth = ""
        var activeGrantUri = false
        var activeAffinity = ""
        var activeLaunchMode = ""
        var activeFgType = ""
        var activeFilters = mutableListOf<String>()
        var activeDeepLinks = mutableListOf<String>()
        var inIntentFilter = false
        var currentFilterTokens = mutableListOf<String>()

        fun flushComponent() {
            val type = activeCompType ?: return
            val hasFilters = activeFilters.isNotEmpty()
            val rawExported = activeExportedRaw
            val exportedStr = when {
                rawExported != null -> rawExported
                hasFilters && targetSdk < 31 -> "implicit-true"
                hasFilters -> "unspecified(filters)"
                else -> "false"
            }
            val (ruleId, riskNote) = classifyComponentRisk(
                type = type,
                exported = exportedStr,
                permission = activePerm,
                grantUri = activeGrantUri,
                authorities = activeAuth,
                deepLinks = activeDeepLinks,
                taskAffinity = activeAffinity,
                fgType = activeFgType
            )
            components.add(
                ComponentSurfaceEntry(
                    type = type,
                    name = activeName,
                    exported = exportedStr,
                    permission = activePerm,
                    intentFilters = activeFilters.toList().take(12),
                    deepLinks = activeDeepLinks.toList().take(12),
                    authorities = activeAuth,
                    grantUriPermissions = activeGrantUri,
                    taskAffinity = activeAffinity,
                    launchMode = activeLaunchMode,
                    riskRuleId = ruleId,
                    evidence = riskNote
                )
            )
            activeCompType = null
            activeName = ""
            activeExportedRaw = null
            activePerm = ""
            activeAuth = ""
            activeGrantUri = false
            activeAffinity = ""
            activeLaunchMode = ""
            activeFgType = ""
            activeFilters = mutableListOf()
            activeDeepLinks = mutableListOf()
            inIntentFilter = false
        }

        for (ev in elements) {
            when (ev.tag) {
                "manifest" -> {
                    ev.attrs["package"]?.let { pkgName = it }
                    ev.attrs["sharedUserId"]?.let { sharedUid = it }
                }
                "uses-permission", "uses-permission-sdk-23" -> {
                    ev.attrs["name"]?.takeIf { it.isNotBlank() }?.let { perms.add(it) }
                }
                "uses-feature" -> {
                    ev.attrs["name"]?.takeIf { it.isNotBlank() }?.let { features.add(it) }
                }
                "application" -> {
                    debuggable = ev.attrs["debuggable"]?.toBoolOrNull() ?: debuggable
                    allowBackup = ev.attrs["allowBackup"]?.toBoolOrNull() ?: allowBackup
                    cleartext = ev.attrs["usesCleartextTraffic"]?.toBoolOrNull() ?: cleartext
                    ev.attrs["networkSecurityConfig"]?.let { nscRef = it }
                    ev.attrs["fullBackupContent"]?.let { backupRef = it }
                    ev.attrs["dataExtractionRules"]?.let { dataExtRef = it }
                    legacyExt = ev.attrs["requestLegacyExternalStorage"]?.toBoolOrNull() ?: legacyExt
                    extractNative = ev.attrs["extractNativeLibs"]?.toBoolOrNull() ?: extractNative
                    testOnly = ev.attrs["testOnly"]?.toBoolOrNull() ?: testOnly
                }
                "activity", "activity-alias", "service", "receiver", "provider" -> {
                    activeCompType = ev.tag
                    activeName = ev.attrs["name"].orEmpty()
                    activeExportedRaw = ev.attrs["exported"]
                    activePerm = ev.attrs["permission"].orEmpty()
                    activeAuth = ev.attrs["authorities"].orEmpty()
                    activeGrantUri = ev.attrs["grantUriPermissions"]?.toBoolOrNull() ?: false
                    activeAffinity = ev.attrs["taskAffinity"].orEmpty()
                    activeLaunchMode = ev.attrs["launchMode"].orEmpty()
                    activeFgType = ev.attrs["foregroundServiceType"].orEmpty()
                    activeFilters = mutableListOf()
                    activeDeepLinks = mutableListOf()
                }
                "/activity", "/activity-alias", "/service", "/receiver", "/provider" -> {
                    flushComponent()
                }
                "intent-filter" -> {
                    if (activeCompType != null) {
                        inIntentFilter = true
                        currentFilterTokens = mutableListOf()
                    }
                }
                "/intent-filter" -> {
                    if (inIntentFilter && currentFilterTokens.isNotEmpty()) {
                        activeFilters.add(currentFilterTokens.joinToString(" | "))
                    }
                    inIntentFilter = false
                }
                "action" -> if (inIntentFilter) {
                    ev.attrs["name"]?.let { currentFilterTokens.add("A:${it.substringAfterLast('.')}") }
                }
                "category" -> if (inIntentFilter) {
                    ev.attrs["name"]?.let { currentFilterTokens.add("C:${it.substringAfterLast('.')}") }
                }
                "data" -> if (inIntentFilter) {
                    val scheme = ev.attrs["scheme"].orEmpty()
                    val host = ev.attrs["host"].orEmpty()
                    val path = ev.attrs["path"] ?: ev.attrs["pathPrefix"] ?: ev.attrs["pathPattern"].orEmpty()
                    if (scheme.isNotEmpty() || host.isNotEmpty()) {
                        val dl = buildString {
                            if (scheme.isNotEmpty()) append("$scheme://")
                            append(host.ifEmpty { "*" })
                            if (path.isNotEmpty()) append(path)
                        }
                        activeDeepLinks.add(dl)
                        currentFilterTokens.add("D:$dl")
                    }
                }
            }
        }
        flushComponent()

        return ParsedManifest(
            parsedOk = true,
            packageName = pkgName,
            sharedUserId = sharedUid,
            debuggable = debuggable,
            allowBackup = allowBackup,
            usesCleartextTraffic = cleartext,
            networkSecurityConfigRef = nscRef,
            fullBackupContentRef = backupRef,
            dataExtractionRulesRef = dataExtRef,
            requestLegacyExternalStorage = legacyExt,
            extractNativeLibs = extractNative,
            testOnly = testOnly,
            usesPermissions = perms.toList(),
            usesFeatures = features.toList(),
            components = components
        )
    }

    fun parseNetworkSecurityConfig(bytes: ByteArray): NetworkSecurityConfigReport {
        val textAttempt = runCatching {
            val asText = bytes.toString(Charsets.UTF_8)
            if (asText.contains("<network-security-config")) {
                parseTextNsc(asText)
            } else null
        }.getOrNull()
        if (textAttempt != null) return textAttempt

        val elements = parseElements(bytes).getOrElse {
            return NetworkSecurityConfigReport(present = true, cleartextDefault = "PARSE_ERROR", rawSummary = it.message.orEmpty())
        }
        var cleartextDefault = "UNSPECIFIED"
        var trustsUser = false
        var pinSetCount = 0
        val domains = mutableListOf<String>()
        var inBase = false
        var inDomain = false
        for (ev in elements) {
            when (ev.tag) {
                "base-config" -> {
                    inBase = true
                    ev.attrs["cleartextTrafficPermitted"]?.let { cleartextDefault = it }
                }
                "/base-config" -> inBase = false
                "domain-config" -> {
                    inDomain = true
                    ev.attrs["cleartextTrafficPermitted"]?.let { domains.add("domain-config(cleartext=$it)") }
                }
                "/domain-config" -> inDomain = false
                "pin-set" -> pinSetCount++
                "pin" -> if (pinSetCount == 0) pinSetCount = 1
                "certificates" -> {
                    val src = ev.attrs["src"].orEmpty()
                    if (src.equals("user", ignoreCase = true) || src.equals("1")) {
                        trustsUser = true
                    }
                }
            }
        }
        val summary = "cleartext=$cleartextDefault; domains=${domains.size}; pinSets=$pinSetCount; trustsUserCA=$trustsUser; baseSeen=$inBase; domainSeen=$inDomain"
        return NetworkSecurityConfigReport(
            present = true,
            cleartextDefault = cleartextDefault,
            domainConfigs = domains.take(20),
            pinSetCount = pinSetCount,
            trustsUserCas = trustsUser,
            rawSummary = summary
        )
    }

    private fun parseTextNsc(text: String): NetworkSecurityConfigReport {
        val cleartextMatch = Regex("""cleartextTrafficPermitted\s*=\s*"(true|false)"""").find(text)?.groupValues?.get(1) ?: "UNSPECIFIED"
        val pinCount = Regex("""<pin-set\b""").findAll(text).count()
        val trustsUser = Regex("""<certificates\b[^>]*src\s*=\s*"user"""").containsMatchIn(text)
        val domains = Regex("""<domain\b[^>]*>([^<]{1,100})</domain>""").findAll(text).map { it.groupValues[1].trim() }.toList().take(20)
        return NetworkSecurityConfigReport(
            present = true,
            cleartextDefault = cleartextMatch,
            domainConfigs = domains,
            pinSetCount = pinCount,
            trustsUserCas = trustsUser,
            rawSummary = "cleartext=$cleartextMatch; domains=${domains.size}; pinSets=$pinCount; trustsUserCA=$trustsUser"
        )
    }

    private fun classifyComponentRisk(
        type: String,
        exported: String,
        permission: String,
        grantUri: Boolean,
        authorities: String,
        deepLinks: List<String>,
        taskAffinity: String,
        fgType: String
    ): Pair<String, String> {
        val isExp = exported == "true" || exported == "implicit-true"
        return when {
            type == "provider" && isExp && permission.isBlank() && grantUri ->
                "COMP_EXPORTED_PROVIDER_URI" to "Exported ContentProvider without permission AND grantUriPermissions=true (auth=$authorities) — potential arbitrary file/data disclosure."
            type == "provider" && isExp && permission.isBlank() ->
                "COMP_EXPORTED_PROVIDER" to "Exported ContentProvider without android:permission (auth=$authorities)."
            type == "service" && isExp && permission.isBlank() ->
                "COMP_EXPORTED_SERVICE" to "Exported Service without permission${if (fgType.isNotBlank()) " (fgType=$fgType)" else ""}."
            type == "receiver" && isExp && permission.isBlank() ->
                "COMP_EXPORTED_RECEIVER" to "Exported BroadcastReceiver without permission — any app may send crafted intents."
            (type == "activity" || type == "activity-alias") && isExp && deepLinks.isNotEmpty() ->
                "COMP_EXPORTED_DEEPLINK" to "Exported activity handles deep links (${deepLinks.take(3).joinToString(",")}) — verify URI/intent validation."
            (type == "activity" || type == "activity-alias") && isExp && permission.isBlank() && taskAffinity.isNotBlank() ->
                "COMP_TASK_AFFINITY" to "Exported activity with custom taskAffinity=$taskAffinity — review task hijacking (StrandHogg) exposure."
            isExp && permission.isBlank() ->
                "COMP_EXPORTED_NO_PERM" to "Exported $type without enforcing android:permission."
            else -> "" to ""
        }
    }

    private fun parseElements(bytes: ByteArray): Result<List<ParsedElement>> = runCatching {
        require(bytes.size >= 8) { "AXML too short (${bytes.size} bytes)" }
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val rootType = buf.short.toInt() and 0xFFFF
        val rootHeaderSize = buf.short.toInt() and 0xFFFF
        val rootSize = buf.int
        require(rootType == CHUNK_AXML) { "Invalid AXML magic: 0x${rootType.toString(16)}" }
        require(rootHeaderSize >= 8 && rootSize <= bytes.size) { "Truncated AXML chunk" }

        var offset = rootHeaderSize
        var strings: List<String> = emptyList()
        val output = mutableListOf<ParsedElement>()

        while (offset + 8 <= bytes.size && output.size < MAX_ELEMENTS) {
            val type = buf.getShort(offset).toInt() and 0xFFFF
            val headerSize = buf.getShort(offset + 2).toInt() and 0xFFFF
            val chunkSize = buf.getInt(offset + 4)
            val chunkEndLong = offset.toLong() + chunkSize.toLong()
            if (chunkSize < 8 || chunkEndLong > bytes.size.toLong()) break

            when (type) {
                CHUNK_STRING_POOL -> {
                    strings = parseStringPool(bytes, offset, chunkSize)
                }
                CHUNK_START_TAG -> {
                    val extOffsetLong = offset.toLong() + headerSize.toLong()
                    if (extOffsetLong + 20L <= chunkEndLong && extOffsetLong + 20L <= bytes.size.toLong()) {
                        val extOffset = extOffsetLong.toInt()
                        val nameIdx = buf.getInt(extOffset + 4)
                        val attrSize = (buf.getShort(extOffset + 10).toInt() and 0xFFFF).coerceAtLeast(20)
                        val attrCount = (buf.getShort(extOffset + 12).toInt() and 0xFFFF).coerceAtMost(64)
                        val tagName = strings.getOrElse(nameIdx) { "" }
                        val attrs = linkedMapOf<String, String>()
                        var aOff = extOffset + 20
                        for (i in 0 until attrCount) {
                            if (aOff.toLong() + 20L > chunkEndLong) break
                            val attrNameIdx = buf.getInt(aOff + 4)
                            val rawValIdx = buf.getInt(aOff + 8)
                            val valType = buf.get(aOff + 15).toInt() and 0xFF
                            val valData = buf.getInt(aOff + 16)
                            val key = strings.getOrElse(attrNameIdx) { "" }
                            if (key.isNotEmpty()) {
                                val value = when {
                                    rawValIdx in strings.indices -> strings[rawValIdx]
                                    valType == TYPE_STRING && valData in strings.indices -> strings[valData]
                                    valType == TYPE_INT_BOOLEAN -> (valData != 0).toString()
                                    valType == TYPE_INT_DEC -> valData.toString()
                                    valType == TYPE_INT_HEX -> "0x${valData.toString(16)}"
                                    valType == TYPE_REFERENCE -> "@0x${valData.toString(16)}"
                                    else -> ""
                                }
                                attrs[key] = value
                            }
                            aOff += attrSize
                        }
                        if (tagName.isNotEmpty()) output.add(ParsedElement(tagName, attrs))
                    }
                }
                CHUNK_END_TAG -> {
                    if (offset + headerSize + 8 <= bytes.size) {
                        val nameIdx = buf.getInt(offset + headerSize + 4)
                        val tagName = strings.getOrElse(nameIdx) { "" }
                        if (tagName.isNotEmpty()) output.add(ParsedElement("/$tagName", emptyMap()))
                    }
                }
            }
            offset += chunkSize
        }
        output
    }

    private fun parseStringPool(bytes: ByteArray, poolOffset: Int, poolSize: Int): List<String> {
        if (poolSize < 28) return emptyList()
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val stringCount = (buf.getInt(poolOffset + 8)).coerceIn(0, MAX_STRINGS)
        val flags = buf.getInt(poolOffset + 16)
        val stringsStart = buf.getInt(poolOffset + 20)
        val isUtf8 = (flags and (1 shl 8)) != 0
        val offsetsBase = poolOffset + 28
        val poolEndLong = poolOffset.toLong() + poolSize.toLong()
        val dataBaseLong = poolOffset.toLong() + stringsStart.toLong()
        if (stringsStart < 0 || dataBaseLong < poolOffset.toLong() || dataBaseLong >= poolEndLong) return emptyList()
        val dataBase = dataBaseLong.toInt()
        val poolEnd = poolEndLong.coerceAtMost(bytes.size.toLong()).toInt()

        val result = ArrayList<String>(stringCount)
        for (i in 0 until stringCount) {
            val offEntryLong = offsetsBase.toLong() + i.toLong() * 4L
            if (offEntryLong + 4L > poolEndLong) break
            val rel = buf.getInt(offEntryLong.toInt())
            val sPosLong = dataBaseLong + rel.toLong()
            if (rel < 0 || sPosLong < dataBaseLong || sPosLong >= poolEnd.toLong()) {
                result.add("")
                continue
            }
            val sPos = sPosLong.toInt()
            val s = if (isUtf8) readUtf8String(bytes, sPos, poolOffset + poolSize)
            else readUtf16String(bytes, sPos, poolOffset + poolSize)
            result.add(s)
        }
        return result
    }

    private fun readUtf8String(bytes: ByteArray, start: Int, limit: Int): String {
        var pos = start
        // skip UTF-16 length (1 or 2 bytes)
        if (pos >= limit) return ""
        val u16 = bytes[pos].toInt() and 0xFF
        pos += if ((u16 and 0x80) != 0) 2 else 1
        if (pos >= limit) return ""
        var byteLen = bytes[pos].toInt() and 0xFF
        pos++
        if ((byteLen and 0x80) != 0 && pos < limit) {
            byteLen = ((byteLen and 0x7F) shl 8) or (bytes[pos].toInt() and 0xFF)
            pos++
        }
        val end = (pos + byteLen.coerceIn(0, 1024)).coerceAtMost(limit)
        return String(bytes, pos, (end - pos).coerceAtLeast(0), Charsets.UTF_8)
    }

    private fun readUtf16String(bytes: ByteArray, start: Int, limit: Int): String {
        var pos = start
        if (pos + 2 > limit) return ""
        var charLen = (bytes[pos].toInt() and 0xFF) or ((bytes[pos + 1].toInt() and 0xFF) shl 8)
        pos += 2
        if ((charLen and 0x8000) != 0 && pos + 2 <= limit) {
            val low = (bytes[pos].toInt() and 0xFF) or ((bytes[pos + 1].toInt() and 0xFF) shl 8)
            charLen = ((charLen and 0x7FFF) shl 16) or low
            pos += 2
        }
        val byteLen = (charLen.coerceIn(0, 512) * 2)
        val end = (pos + byteLen).coerceAtMost(limit)
        return String(bytes, pos, (end - pos).coerceAtLeast(0), Charsets.UTF_16LE)
    }

    private fun String.toBoolOrNull(): Boolean? = when (lowercase()) {
        "true" -> true
        "false" -> false
        else -> null
    }
}
