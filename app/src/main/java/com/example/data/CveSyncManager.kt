package com.example.data

import com.example.data.local.CveAdvisoryEntity
import com.example.data.local.SecurityDao
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.URL
import java.security.MessageDigest
import java.util.Locale
import javax.net.ssl.HttpsURLConnection

/**
 * Strictly manual HTTPS sync manager for CISA Known Exploited Vulnerabilities (KEV) JSON.
 * Never called automatically in background or cold start.
 * Enforces HTTPS-only, strict cisa.gov host allowlist on redirects, system CA verification,
 * SHA-256 integrity recording, strict size cap, newest-first sorting, and atomic DB upsert.
 */
class CveSyncManager(private val dao: SecurityDao) {

    data class SyncResult(
        val importedCount: Int,
        val source: String,
        val sha256Short: String = ""
    )

    suspend fun ensureBaselineSeeded(): Int = withContext(Dispatchers.IO) {
        val existing = dao.countAdvisories()
        if (existing == 0) {
            dao.upsertAdvisories(CveBaselineCatalog.baselineAdvisories)
            CveBaselineCatalog.baselineAdvisories.size
        } else {
            existing
        }
    }

    suspend fun syncFromCisaKev(): Result<SyncResult> = withContext(Dispatchers.IO) {
        try {
            val payloadBytes = fetchWithBackoff(CISA_KEV_URL, MAX_ATTEMPTS)
            val digest = sha256Short(payloadBytes)
            val payload = String(payloadBytes, Charsets.UTF_8)
            val parsed = parseCisaKevJson(payload)
            if (parsed.isEmpty()) error("Feed contained no valid Android/Qualcomm/Samsung advisories")
            dao.upsertAdvisories(parsed)
            Result.success(SyncResult(importedCount = parsed.size, source = "CISA_KEV_HTTPS", sha256Short = digest))
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    suspend fun importFromLocalJson(stream: InputStream): Result<SyncResult> = withContext(Dispatchers.IO) {
        try {
            val bytes = readBoundedBytes(stream, MAX_BYTES)
            val digest = sha256Short(bytes)
            val text = String(bytes, Charsets.UTF_8)
            val parsed = parseCisaKevJson(text)
            if (parsed.isEmpty()) error("No Android/Qualcomm/Samsung advisories found in file")
            dao.upsertAdvisories(parsed)
            Result.success(SyncResult(importedCount = parsed.size, source = "LOCAL_JSON", sha256Short = digest))
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    private suspend fun fetchWithBackoff(initialUrlStr: String, attempts: Int): ByteArray {
        var lastErr: Throwable? = null
        for (attempt in 1..attempts) {
            try {
                return fetchFollowingAllowlistedRedirects(initialUrlStr, maxRedirects = 3)
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                lastErr = t
                if (attempt < attempts) {
                    delay(900L * attempt)
                }
            }
        }
        throw lastErr ?: IllegalStateException("Sync failed")
    }

    private fun fetchFollowingAllowlistedRedirects(startUrl: String, maxRedirects: Int): ByteArray {
        var currentUrl = URL(startUrl)
        repeat(maxRedirects + 1) { hop ->
            require(currentUrl.protocol.equals("https", ignoreCase = true)) { "HTTPS required" }
            val host = currentUrl.host.lowercase(Locale.US)
            require(host in ALLOWED_HOSTS) { "Disallowed redirect host: $host" }

            val conn = (currentUrl.openConnection() as HttpsURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 8_000
                readTimeout = 12_000
                instanceFollowRedirects = false // Manually validate redirect target host & scheme
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "TiGuard-LocalScanner/2.1")
            }
            try {
                val code = conn.responseCode
                if (code in 300..399) {
                    if (hop >= maxRedirects) error("Too many redirects")
                    val loc = conn.getHeaderField("Location").orEmpty().trim()
                    if (loc.isEmpty()) error("Redirect missing Location header")
                    currentUrl = URL(currentUrl, loc)
                    return@repeat
                }
                if (code !in 200..299) error("HTTP $code")
                if (conn.contentLengthLong > MAX_BYTES) error("Feed exceeds max size limit")
                return conn.inputStream.use { readBoundedBytes(it, MAX_BYTES) }
            } finally {
                conn.disconnect()
            }
        }
        error("Too many redirects")
    }

    private fun readBoundedBytes(stream: InputStream, maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        BufferedInputStream(stream).use { bis ->
            while (!Thread.currentThread().isInterrupted) {
                val n = bis.read(buf)
                if (n <= 0) break
                total += n
                if (total > maxBytes) error("Feed exceeds max size limit")
                out.write(buf, 0, n)
            }
        }
        return out.toByteArray()
    }

    companion object {
        const val CISA_KEV_URL =
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        private val ALLOWED_HOSTS = setOf("www.cisa.gov", "cisa.gov")
        private const val MAX_BYTES = 12 * 1024 * 1024
        private const val MAX_ATTEMPTS = 2
        private const val MAX_IMPORTED_ADVISORIES = 300
        private val DATE_REGEX = Regex("\\d{4}-\\d{2}-\\d{2}")
        private val CONTROL_CHARS = Regex("[\\p{Cntrl}]+")

        private fun sanitize(input: String, maxLen: Int): String =
            CONTROL_CHARS.replace(input, " ").trim().take(maxLen)

        fun sha256Short(bytes: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
            return digest.take(6).joinToString("") { "%02x".format(it) }
        }

        /**
         * Pure parser suitable for direct unit testing.
         * Sorts newest-first BEFORE capping so recent zero-days are never dropped.
         */
        fun parseCisaKevJson(jsonText: String): List<CveAdvisoryEntity> {
            val root = JSONObject(jsonText)
            val arr = root.optJSONArray("vulnerabilities") ?: return emptyList()
            val results = mutableListOf<CveAdvisoryEntity>()
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val cveId = sanitize(obj.optString("cveID"), 32).uppercase(Locale.US)
                val vendor = sanitize(obj.optString("vendorProject"), 40)
                val product = sanitize(obj.optString("product"), 40)
                val name = sanitize(obj.optString("vulnerabilityName"), 120)
                val dateAdded = obj.optString("dateAdded").trim()
                val blob = "$vendor $product $name".lowercase(Locale.US)

                val isAndroidRelevant = "android" in blob ||
                    ("qualcomm" in blob && ("chipset" in blob || "adreno" in blob || "snapdragon" in blob)) ||
                    ("samsung" in blob && ("mobile" in blob || "exynos" in blob || "knox" in blob || "galaxy" in blob))

                if (cveId.startsWith("CVE-") && isAndroidRelevant) {
                    results.add(
                        CveAdvisoryEntity(
                            cveId = cveId,
                            title = name.ifBlank { "$vendor $product" }.take(120),
                            affectedMinSdk = 24,
                            affectedMaxSdk = 37,
                            fixedPatchDate = if (DATE_REGEX.matches(dateAdded)) dateAdded else "unknown",
                            severity = "CRITICAL",
                            isKev = true,
                            source = "CISA_KEV_SYNC",
                            component = "$vendor / $product".take(60)
                        )
                    )
                }
            }
            return results
                .sortedWith(
                    compareByDescending<CveAdvisoryEntity> {
                        if (DATE_REGEX.matches(it.fixedPatchDate)) it.fixedPatchDate else "0000-00-00"
                    }.thenBy { it.cveId }
                )
                .take(MAX_IMPORTED_ADVISORIES)
        }
    }
}
