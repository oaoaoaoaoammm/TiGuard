package com.example.domain

import com.example.model.ApkInspectionReport
import java.io.BufferedInputStream
import java.io.InputStream
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import kotlin.math.ln

/**
 * Pure-Kotlin defensive APK/ZIP structure analyzer.
 * Never executes archive contents. Enforces strict zip-bomb entry, ratio,
 * uncompressed byte, and time budgets.
 */
object ApkStructureAnalyzer {

    const val MAX_ENTRIES = 10_000
    const val MAX_COMPRESSION_RATIO = 100.0
    const val MAX_TOTAL_UNCOMPRESSED_BYTES = 250L * 1024L * 1024L
    const val MAX_RAW_ARCHIVE_BYTES = 250L * 1024L * 1024L
    const val MAX_ANALYSIS_MS = 2500L
    private const val SAMPLE_BYTES_PER_ENTRY = 32 * 1024
    private const val MAX_SAMPLED_ENTRIES = 16
    private const val MAX_RECORDED_HITS = 12

    private val DECOY_EXTENSIONS = setOf(
        "pdf", "jpg", "jpeg", "png", "gif", "doc", "docx", "xls", "xlsx", "txt", "mp4", "mp3"
    )

    private val NESTED_ARCHIVE_EXTENSIONS = setOf(
        ".apk", ".xapk", ".apks", ".zip", ".jar"
    )

    private val SUSPICIOUS_SCHEMES = listOf("javascript:", "data:text/html")

    fun hasDoubleExtension(fileName: String): Boolean {
        val clean = fileName.substringAfterLast('/').substringAfterLast('\\').lowercase(Locale.US)
        val parts = clean.split('.').filter { it.isNotBlank() }
        if (parts.size < 3) return false
        val last = parts.last()
        val prev = parts[parts.size - 2]
        return (last == "apk" || last == "zip" || last == "xapk" || last == "apks") &&
            prev in DECOY_EXTENSIONS
    }

    fun isPathTraversalEntry(entryName: String): Boolean {
        if (entryName.isEmpty()) return false
        if (entryName.startsWith("/") || entryName.startsWith("\\")) return true
        if (entryName.contains('\\')) return true
        if (entryName.length >= 2 && entryName[1] == ':' && entryName[0].isLetter()) return true
        return entryName.split('/').any { it == ".." }
    }

    fun isNestedArchiveEntry(entryNameLow: String): Boolean {
        if (entryNameLow.endsWith("/")) return false
        if (NESTED_ARCHIVE_EXTENSIONS.any { entryNameLow.endsWith(it) }) return true
        return (entryNameLow.startsWith("assets/") || entryNameLow.startsWith("res/raw/")) &&
            entryNameLow.endsWith(".so")
    }

    fun isNonRootDexEntry(entryNameLow: String): Boolean =
        entryNameLow.endsWith(".dex") && (entryNameLow.contains('/') || entryNameLow.contains('\\'))

    fun isZipMagic(header: ByteArray): Boolean {
        if (header.size < 4) return false
        val b0 = header[0].toInt() and 0xFF
        val b1 = header[1].toInt() and 0xFF
        val b2 = header[2].toInt() and 0xFF
        val b3 = header[3].toInt() and 0xFF
        // PK\x03\x04 (local header) or PK\x05\x06 (empty archive) or PK\x07\x08 (spanned)
        return b0 == 0x50 && b1 == 0x4B &&
            ((b2 == 0x03 && b3 == 0x04) || (b2 == 0x05 && b3 == 0x06) || (b2 == 0x07 && b3 == 0x08))
    }

    fun shannonEntropy(bytes: ByteArray, length: Int = bytes.size): Double {
        if (length <= 0) return 0.0
        val counts = IntArray(256)
        for (i in 0 until length) {
            counts[bytes[i].toInt() and 0xFF]++
        }
        var entropy = 0.0
        val lenD = length.toDouble()
        for (c in counts) {
            if (c > 0) {
                val p = c / lenD
                entropy -= p * (ln(p) / ln(2.0))
            }
        }
        return entropy.coerceIn(0.0, 8.0)
    }

    fun analyzeStream(
        displayName: String,
        sizeBytes: Long,
        streamProvider: () -> InputStream
    ): ApkInspectionReport {
        val startNs = System.nanoTime()
        val doubleExt = hasDoubleExtension(displayName)
        var magicOk = false
        var entryCount = 0
        var totalUncompressed = 0L
        var maxRatio = 0.0
        var zipBomb = false
        var maxEntropy = 0.0
        var unknownSizeEntries = 0
        val schemeHits = linkedSetOf<String>()
        val pathTraversalHits = linkedSetOf<String>()
        val nestedArchiveHits = linkedSetOf<String>()
        val nonRootDexHits = linkedSetOf<String>()

        return try {
            // Single stream open with mark/reset supports one-shot SAF pipes and enforces raw byte budget
            var sampledEntries = 0
            val sampleBuf = ByteArray(SAMPLE_BYTES_PER_ENTRY)
            streamProvider().use { raw ->
                val boundedRaw = BoundedInputStream(raw, MAX_RAW_ARCHIVE_BYTES)
                val bis = BufferedInputStream(boundedRaw)
                bis.mark(8)
                val header = ByteArray(4)
                val read = readHeaderFully(bis, header)
                magicOk = read == 4 && isZipMagic(header)
                if (!magicOk) {
                    return ApkInspectionReport(
                        displayName = displayName,
                        sizeBytes = sizeBytes,
                        magicMatchesArchive = false,
                        hasDoubleExtension = doubleExt,
                        entryCount = 0,
                        totalUncompressedBytes = 0L,
                        maxCompressionRatio = 0.0,
                        zipBombSuspected = false,
                        maxEntropyBits = 0.0,
                        suspiciousSchemeHits = emptyList(),
                        analysisTimeMs = elapsedMs(startNs)
                    )
                }
                bis.reset()

                ZipInputStream(bis).use { zis ->
                    var entry: ZipEntry? = zis.nextEntry
                    while (entry != null) {
                        if (Thread.currentThread().isInterrupted) break
                        entryCount++
                        if (entryCount > MAX_ENTRIES || boundedRaw.limitExceeded || elapsedMs(startNs) > MAX_ANALYSIS_MS) {
                            zipBomb = entryCount > MAX_ENTRIES || boundedRaw.limitExceeded
                            break
                        }

                        val rawName = entry.name.orEmpty()
                        val nameLow = rawName.lowercase(Locale.US)
                        if (isPathTraversalEntry(rawName) && pathTraversalHits.size < MAX_RECORDED_HITS) {
                            pathTraversalHits.add(rawName.take(80))
                        }
                        if (isNestedArchiveEntry(nameLow) && nestedArchiveHits.size < MAX_RECORDED_HITS) {
                            nestedArchiveHits.add(rawName.take(80))
                        }
                        if (isNonRootDexEntry(nameLow) && nonRootDexHits.size < MAX_RECORDED_HITS) {
                            nonRootDexHits.add(rawName.take(80))
                        }

                        val reportedSize = entry.size
                        val compSize = entry.compressedSize
                        if (reportedSize < 0L) {
                            unknownSizeEntries++
                        } else if (reportedSize > 0L) {
                            totalUncompressed += reportedSize
                            if (compSize > 0L) {
                                val ratio = reportedSize.toDouble() / compSize.toDouble()
                                if (ratio > maxRatio) maxRatio = ratio
                                if (ratio > MAX_COMPRESSION_RATIO && reportedSize > 1024 * 1024L) {
                                    zipBomb = true
                                    break
                                }
                            }
                            if (totalUncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES) {
                                zipBomb = true
                                break
                            }
                        }

                        val shouldSample = sampledEntries < MAX_SAMPLED_ENTRIES && !entry.isDirectory &&
                            (nameLow.endsWith(".xml") || nameLow.endsWith(".dex") ||
                                nameLow.endsWith(".html") || nameLow.endsWith(".js") ||
                                nameLow.endsWith(".json"))

                        if (shouldSample) {
                            sampledEntries++
                            val readBytes = readBounded(zis, sampleBuf)
                            if (readBytes > 0) {
                                if (reportedSize < 0L) {
                                    totalUncompressed += readBytes
                                }
                                if (readBytes >= 64) {
                                    val ent = shannonEntropy(sampleBuf, readBytes)
                                    if (ent > maxEntropy) maxEntropy = ent
                                }
                                if (nameLow.endsWith(".xml") || nameLow.endsWith(".html") ||
                                    nameLow.endsWith(".js") || nameLow.endsWith(".json")
                                ) {
                                    val textSample = String(sampleBuf, 0, readBytes, Charsets.ISO_8859_1)
                                        .lowercase(Locale.US)
                                    for (scheme in SUSPICIOUS_SCHEMES) {
                                        if (scheme in textSample) {
                                            schemeHits.add(scheme)
                                        }
                                    }
                                }
                            }
                        }
                        zis.closeEntry()
                        if (boundedRaw.limitExceeded) {
                            zipBomb = true
                            break
                        }
                        entry = zis.nextEntry
                    }
                }
            }

            ApkInspectionReport(
                displayName = displayName,
                sizeBytes = sizeBytes,
                magicMatchesArchive = true,
                hasDoubleExtension = doubleExt,
                entryCount = entryCount,
                totalUncompressedBytes = totalUncompressed,
                maxCompressionRatio = maxRatio,
                zipBombSuspected = zipBomb,
                maxEntropyBits = maxEntropy,
                suspiciousSchemeHits = schemeHits.toList(),
                analysisTimeMs = elapsedMs(startNs),
                pathTraversalHits = pathTraversalHits.toList(),
                nestedArchiveHits = nestedArchiveHits.toList(),
                nonRootDexHits = nonRootDexHits.toList(),
                unknownSizeEntries = unknownSizeEntries
            )
        } catch (t: Throwable) {
            ApkInspectionReport(
                displayName = displayName,
                sizeBytes = sizeBytes,
                magicMatchesArchive = magicOk,
                hasDoubleExtension = doubleExt,
                entryCount = entryCount,
                totalUncompressedBytes = totalUncompressed,
                maxCompressionRatio = maxRatio,
                zipBombSuspected = zipBomb,
                maxEntropyBits = maxEntropy,
                suspiciousSchemeHits = schemeHits.toList(),
                analysisTimeMs = elapsedMs(startNs),
                error = t.javaClass.simpleName,
                pathTraversalHits = pathTraversalHits.toList(),
                nestedArchiveHits = nestedArchiveHits.toList(),
                nonRootDexHits = nonRootDexHits.toList(),
                unknownSizeEntries = unknownSizeEntries
            )
        }
    }

    private class BoundedInputStream(
        private val delegate: InputStream,
        private val maxBytes: Long
    ) : InputStream() {
        var bytesRead: Long = 0L
            private set
        var limitExceeded: Boolean = false
            private set

        override fun read(): Int {
            if (bytesRead >= maxBytes) {
                limitExceeded = true
                return -1
            }
            val b = delegate.read()
            if (b != -1) bytesRead++
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            val remaining = maxBytes - bytesRead
            if (remaining <= 0L) {
                limitExceeded = true
                return -1
            }
            val allowed = len.toLong().coerceAtMost(remaining).toInt()
            val n = delegate.read(b, off, allowed)
            if (n > 0) bytesRead += n
            return n
        }

        override fun skip(n: Long): Long {
            val remaining = maxBytes - bytesRead
            if (remaining <= 0L) {
                limitExceeded = true
                return 0L
            }
            val skipped = delegate.skip(n.coerceAtMost(remaining))
            if (skipped > 0L) bytesRead += skipped
            return skipped
        }

        override fun available(): Int = delegate.available()
        override fun close() = delegate.close()
    }

    private fun readHeaderFully(stream: InputStream, header: ByteArray): Int =
        readBounded(stream, header)

    private fun readBounded(stream: InputStream, buffer: ByteArray): Int {
        var total = 0
        while (total < buffer.size) {
            val n = stream.read(buffer, total, buffer.size - total)
            if (n <= 0) break
            total += n
        }
        return total
    }

    private fun elapsedMs(startNs: Long): Long = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(0L)
}
