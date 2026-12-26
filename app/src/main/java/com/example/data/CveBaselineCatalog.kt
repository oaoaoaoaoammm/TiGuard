package com.example.data

import com.example.data.local.CveAdvisoryEntity

/**
 * Curated offline baseline of real Android Security Bulletin & CISA KEV advisories.
 * Lazily seeded into local Room SQLite only on first DEEP scan or explicit user action
 * (zero cold-start overhead).
 */
object CveBaselineCatalog {

    val baselineAdvisories: List<CveAdvisoryEntity> = listOf(
        CveAdvisoryEntity(
            cveId = "CVE-2025-27363",
            title = "FreeType out-of-bounds write (active exploitation)",
            affectedMinSdk = 24,
            affectedMaxSdk = 35,
            fixedPatchDate = "2025-05-01",
            severity = "CRITICAL",
            isKev = true,
            source = "CISA_KEV",
            component = "System / Media"
        ),
        CveAdvisoryEntity(
            cveId = "CVE-2024-49747",
            title = "Android Framework privilege escalation",
            affectedMinSdk = 31,
            affectedMaxSdk = 35,
            fixedPatchDate = "2024-12-01",
            severity = "HIGH",
            isKev = false,
            source = "ANDROID_BULLETIN",
            component = "Framework"
        ),
        CveAdvisoryEntity(
            cveId = "CVE-2024-43093",
            title = "Android Framework zero-day path traversal",
            affectedMinSdk = 31,
            affectedMaxSdk = 35,
            fixedPatchDate = "2024-11-01",
            severity = "CRITICAL",
            isKev = true,
            source = "CISA_KEV",
            component = "Framework"
        ),
        CveAdvisoryEntity(
            cveId = "CVE-2024-43047",
            title = "Qualcomm DSP Service memory corruption",
            affectedMinSdk = 26,
            affectedMaxSdk = 35,
            fixedPatchDate = "2024-11-01",
            severity = "CRITICAL",
            isKev = true,
            source = "CISA_KEV",
            component = "Qualcomm SoC"
        ),
        CveAdvisoryEntity(
            cveId = "CVE-2024-36971",
            title = "Linux kernel dst_negative_advice UAF",
            affectedMinSdk = 29,
            affectedMaxSdk = 35,
            fixedPatchDate = "2024-08-01",
            severity = "CRITICAL",
            isKev = true,
            source = "CISA_KEV",
            component = "Kernel"
        ),
        CveAdvisoryEntity(
            cveId = "CVE-2024-31317",
            title = "Zygote command injection privilege escalation",
            affectedMinSdk = 28,
            affectedMaxSdk = 34,
            fixedPatchDate = "2024-06-01",
            severity = "CRITICAL",
            isKev = false,
            source = "ANDROID_BULLETIN",
            component = "Framework"
        ),
        CveAdvisoryEntity(
            cveId = "CVE-2024-0044",
            title = "PackageManager run-as UID escalation",
            affectedMinSdk = 31,
            affectedMaxSdk = 34,
            fixedPatchDate = "2024-03-01",
            severity = "CRITICAL",
            isKev = false,
            source = "ANDROID_BULLETIN",
            component = "Framework"
        ),
        CveAdvisoryEntity(
            cveId = "CVE-2023-40088",
            title = "Android System Bluetooth RCE (zero-click)",
            affectedMinSdk = 30,
            affectedMaxSdk = 34,
            fixedPatchDate = "2023-12-01",
            severity = "CRITICAL",
            isKev = false,
            source = "ANDROID_BULLETIN",
            component = "System / Bluetooth"
        ),
        CveAdvisoryEntity(
            cveId = "CVE-2023-4863",
            title = "libwebp heap buffer overflow",
            affectedMinSdk = 24,
            affectedMaxSdk = 34,
            fixedPatchDate = "2023-10-01",
            severity = "CRITICAL",
            isKev = true,
            source = "CISA_KEV",
            component = "libwebp / Media"
        ),
        CveAdvisoryEntity(
            cveId = "CVE-2023-21273",
            title = "Android System privilege escalation",
            affectedMinSdk = 30,
            affectedMaxSdk = 33,
            fixedPatchDate = "2023-08-01",
            severity = "CRITICAL",
            isKev = false,
            source = "ANDROID_BULLETIN",
            component = "System"
        ),
        CveAdvisoryEntity(
            cveId = "CVE-2023-20963",
            title = "WorkSource Parcel mismatch privilege escalation",
            affectedMinSdk = 31,
            affectedMaxSdk = 33,
            fixedPatchDate = "2023-03-01",
            severity = "CRITICAL",
            isKev = true,
            source = "CISA_KEV",
            component = "Framework"
        )
    )
}
