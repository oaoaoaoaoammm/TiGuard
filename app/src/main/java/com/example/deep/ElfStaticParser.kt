package com.example.deep

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Pure-Kotlin read-only ELF header and symbol/string scanner for native .so libraries.
 * Never loads native libraries (no System.load / dlopen).
 */
object ElfStaticParser {

    private val DANGEROUS_NATIVE_IMPORTS = listOf(
        "system", "execve", "execl", "popen", "fork",
        "ptrace", "dlopen", "dlsym", "mprotect",
        "socket", "connect", "getprop", "__system_property_get"
    )

    private val SUSPICIOUS_NATIVE_STRINGS = listOf(
        "frida-agent", "frida-server", "libfrida", "TracerPid",
        "/proc/self/maps", "/system/xbin/su", "DexClassLoader",
        "ro.debuggable", "ro.kernel.qemu", "curl ", "wget "
    )

    fun inspectLibrary(path: String, bytes: ByteArray): NativeLibraryInfo {
        val abi = path.substringAfter("lib/", "").substringBefore("/", "unknown")
        val isElf = bytes.size >= 64 &&
            bytes[0] == 0x7F.toByte() &&
            bytes[1] == 'E'.code.toByte() &&
            bytes[2] == 'L'.code.toByte() &&
            bytes[3] == 'F'.code.toByte()

        if (!isElf) {
            return NativeLibraryInfo(
                path = path,
                abi = abi,
                sizeBytes = bytes.size.toLong(),
                isElf = false,
                is64Bit = false,
                isStripped = true,
                hasJniOnLoad = false,
                hasRegisterNatives = false,
                entropyBits = DexStaticParser.shannonEntropy(bytes.copyOfRange(0, minOf(bytes.size, 65_536)))
            )
        }

        val elfClass = bytes[4].toInt() and 0xFF // 1 = 32-bit, 2 = 64-bit
        val is64 = elfClass == 2
        val dataEnc = bytes[5].toInt() and 0xFF // 1 = LE, 2 = BE
        val order = if (dataEnc == 2) ByteOrder.BIG_ENDIAN else ByteOrder.LITTLE_ENDIAN
        val buf = ByteBuffer.wrap(bytes).order(order)

        // Heuristic stripped detection: check whether section header table contains ".symtab"
        val shCount = runCatching {
            if (is64 && bytes.size >= 64) buf.getShort(60).toInt() and 0xFFFF
            else if (!is64 && bytes.size >= 52) buf.getShort(48).toInt() and 0xFFFF
            else 0
        }.getOrDefault(0)

        // Sample up to 2 MB of ASCII bytes for safe symbol/string matching
        val scanLen = minOf(bytes.size, 2 * 1024 * 1024)
        val asciiText = String(bytes, 0, scanLen, Charsets.ISO_8859_1)
        val hasSymtab = asciiText.contains(".symtab") || shCount == 0
        val isStripped = !hasSymtab || shCount == 0

        val hasJniOnLoad = asciiText.contains("JNI_OnLoad")
        val hasRegisterNatives = asciiText.contains("RegisterNatives")
        val dangerousImports = DANGEROUS_NATIVE_IMPORTS.filter { token ->
            asciiText.contains("\u0000$token\u0000") || asciiText.contains(token)
        }
        val suspStrings = SUSPICIOUS_NATIVE_STRINGS.filter { asciiText.contains(it, ignoreCase = true) }

        val sampleEntropyBytes = if (bytes.size <= 131_072) bytes else bytes.copyOfRange(0, 131_072)
        val entropy = DexStaticParser.shannonEntropy(sampleEntropyBytes)

        return NativeLibraryInfo(
            path = path,
            abi = abi,
            sizeBytes = bytes.size.toLong(),
            isElf = true,
            is64Bit = is64,
            isStripped = isStripped,
            hasJniOnLoad = hasJniOnLoad,
            hasRegisterNatives = hasRegisterNatives,
            dangerousImports = dangerousImports.take(16),
            suspiciousStrings = suspStrings.take(16),
            entropyBits = entropy
        )
    }
}
