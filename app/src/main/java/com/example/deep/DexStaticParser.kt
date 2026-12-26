package com.example.deep

import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.ln

data class DexParseResult(
    val fileName: String,
    val validHeader: Boolean,
    val dexVersion: String = "",
    val stringCount: Int = 0,
    val typeCount: Int = 0,
    val fieldCount: Int = 0,
    val methodCount: Int = 0,
    val classCount: Int = 0,
    val packerMarkers: List<String> = emptyList(),
    val obfuscationEntropy: Double = 0.0,
    val extractedStrings: List<String> = emptyList(),
    val apiHits: List<DexApiHit> = emptyList(),
    val error: String = ""
)

data class DexApiHit(
    val rule: DangerousApiRule,
    val dexFile: String,
    val matchedToken: String,
    val stringIndex: Int,
    val offsetHex: String,
    val snippet: String
)

/**
 * Pure-Kotlin static DEX header & string-table inspector.
 * NEVER loads or executes Dalvik bytecode. Strictly bounds-checked.
 */
object DexStaticParser {

    private val KNOWN_PACKER_MARKERS = listOf(
        "libjiagu", "com.qihoo.util", "qihoo",
        "libDexHelper", "com.secneo.apkwrapper", "SecShell",
        "libsecexe", "libsecmain", "com.bangcle",
        "libsgmain", "libtup", "tencent.StubShell",
        "com.baidu.protect", "DexGuard", "com.ijiami"
    )

    fun parseDex(fileName: String, bytes: ByteArray): DexParseResult {
        if (bytes.size < 112) {
            return DexParseResult(fileName, validHeader = false, error = "DEX too short (${bytes.size} bytes)")
        }
        // Validate magic: "dex\n0XX\0"
        val isDex = bytes[0] == 'd'.code.toByte() &&
            bytes[1] == 'e'.code.toByte() &&
            bytes[2] == 'x'.code.toByte() &&
            bytes[3] == '\n'.code.toByte() &&
            bytes[7] == 0.toByte()
        if (!isDex) {
            return DexParseResult(fileName, validHeader = false, error = "Invalid DEX magic header")
        }

        val dexVersion = String(bytes, 4, 3, Charsets.US_ASCII)
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val stringIdsSize = buf.getInt(56).coerceAtLeast(0)
        val stringIdsOff = buf.getInt(60).coerceAtLeast(0)
        val typeIdsSize = buf.getInt(64).coerceAtLeast(0)
        val fieldIdsSize = buf.getInt(80).coerceAtLeast(0)
        val methodIdsSize = buf.getInt(88).coerceAtLeast(0)
        val classDefsSize = buf.getInt(96).coerceAtLeast(0)

        val maxToRead = minOf(stringIdsSize, DeepAnalysisLimits.MAX_STRINGS_PER_DEX)
        val strings = ArrayList<String>(minOf(maxToRead, 4096))
        val packerHits = linkedSetOf<String>()
        val apiHits = mutableListOf<DexApiHit>()
        val hitRuleCount = HashMap<String, Int>()
        val shortClassNames = StringBuilder()

        for (i in 0 until maxToRead) {
            val idPosLong = stringIdsOff.toLong() + i.toLong() * 4L
            if (idPosLong < 0L || idPosLong + 4L > bytes.size.toLong()) break
            val dataOff = buf.getInt(idPosLong.toInt())
            if (dataOff <= 0 || dataOff >= bytes.size) continue
            val s = readMutf8String(bytes, dataOff, maxLen = 512)
            if (s.isEmpty()) continue
            strings.add(s)

            // Sample short descriptor names to estimate obfuscation entropy
            if (shortClassNames.length < 4096 && s.startsWith("L") && s.endsWith(";") && s.length < 48) {
                shortClassNames.append(s.substringAfterLast('/').removeSuffix(";"))
            }

            // Packer markers
            for (pm in KNOWN_PACKER_MARKERS) {
                if (s.contains(pm, ignoreCase = true)) {
                    packerHits.add(pm)
                }
            }

            // Dangerous API rules (cap per rule per DEX so output stays dense & actionable)
            for (rule in DeepRuleset.DANGEROUS_API_RULES) {
                val cur = hitRuleCount[rule.ruleId] ?: 0
                if (cur >= 3) continue
                val matched = rule.matchTokens.firstOrNull { token -> s.contains(token) }
                if (matched != null) {
                    hitRuleCount[rule.ruleId] = cur + 1
                    apiHits.add(
                        DexApiHit(
                            rule = rule,
                            dexFile = fileName,
                            matchedToken = matched,
                            stringIndex = i,
                            offsetHex = "0x${dataOff.toString(16)}",
                            snippet = s.take(180)
                        )
                    )
                }
            }
        }

        val entropy = shannonEntropy(shortClassNames.toString().toByteArray(Charsets.UTF_8))

        return DexParseResult(
            fileName = fileName,
            validHeader = true,
            dexVersion = dexVersion,
            stringCount = stringIdsSize,
            typeCount = typeIdsSize,
            fieldCount = fieldIdsSize,
            methodCount = methodIdsSize,
            classCount = classDefsSize,
            packerMarkers = packerHits.toList(),
            obfuscationEntropy = entropy,
            extractedStrings = strings,
            apiHits = apiHits
        )
    }

    private fun readMutf8String(bytes: ByteArray, start: Int, maxLen: Int): String {
        var pos = start
        // Skip ULEB128 utf16_size
        var shift = 0
        while (pos < bytes.size && shift < 35) {
            val b = bytes[pos++].toInt() and 0xFF
            if ((b and 0x80) == 0) break
            shift += 7
        }
        val endLimit = minOf(bytes.size, pos + maxLen)
        var end = pos
        while (end < endLimit && bytes[end] != 0.toByte()) {
            end++
        }
        if (end <= pos) return ""
        return runCatching {
            String(bytes, pos, end - pos, Charsets.UTF_8)
        }.getOrDefault("")
    }

    fun shannonEntropy(data: ByteArray): Double {
        if (data.isEmpty()) return 0.0
        val counts = IntArray(256)
        for (b in data) counts[b.toInt() and 0xFF]++
        val len = data.size.toDouble()
        var entropy = 0.0
        for (c in counts) {
            if (c == 0) continue
            val p = c / len
            entropy -= p * (ln(p) / ln(2.0))
        }
        return entropy
    }
}
