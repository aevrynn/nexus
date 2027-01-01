package org.nexus.android.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.core.CoreArtifactVerifier
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import kotlin.io.path.createTempDirectory

class CoreArtifactVerifierTest {
    private val core = "libnxd.so"
    private val module = "libnxd-wireguard.so"

    private fun elf() = ByteArray(65536 + 13).apply {
        byteArrayOf(0x7f, 0x45, 0x4c, 0x46, 2, 1, 1).copyInto(this)
        this[16] = 3
        this[18] = 183.toByte()
    }

    private fun entry(file: File): String {
        val hash = MessageDigest.getInstance("SHA-256").digest(file.readBytes())
            .joinToString("") { "%02x".format(it) }
        return "$hash  ${file.name}\n"
    }

    private fun withBundle(test: (File, String) -> Unit) {
        val dir = createTempDirectory("nxd-test").toFile()
        try {
            val bin = dir.resolve(core).apply { writeBytes(elf()) }
            assertTrue(bin.setExecutable(true))
            val lib = dir.resolve(module).apply { writeBytes(elf().apply { this[lastIndex] = 1 }) }
            dir.resolve("libnexus_workspace.so").writeBytes(byteArrayOf())
            test(dir, entry(bin) + entry(lib))
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun rejects(dir: File, manifest: String) = assertThrows(IllegalArgumentException::class.java) {
        CoreArtifactVerifier.verifyBundle(dir, manifest)
    }

    @Test
    fun verifiesAllInstalledFilesAndRejectsUnlistedModules() = withBundle { dir, manifest ->
        assertEquals(dir.resolve(core), CoreArtifactVerifier.verifyBundle(dir, manifest))
        dir.resolve("libnxd-extra.so").writeBytes(elf())
        rejects(dir, manifest)
        dir.resolve("libnxd-extra.so").delete()
        dir.resolve(module).delete()
        rejects(dir, manifest)
    }

    @Test
    fun rejectsMissingMalformedDuplicateAndEscapingEntries() = withBundle { dir, manifest ->
        val first = entry(dir.resolve(core))
        for (bad in listOf("", first, manifest + first, manifest.replace(module, "../$module"),
            manifest.replace(module, core), manifest.replace("  ", " "), "x" + manifest.drop(1),
            manifest.replace(module, "libnxd-.so"), manifest + "\n")) {
            rejects(dir, bad)
        }
    }

    @Test
    fun rejectsTamperingEvenAfterTheFirstBuffer() = withBundle { dir, manifest ->
        for (name in listOf(core, module)) {
            val file = dir.resolve(name)
            val original = file.readBytes()
            file.appendBytes(byteArrayOf(2))
            assertTrue(rejects(dir, manifest).message.orEmpty().contains(name))
            file.writeBytes(original)
        }
        val lib = dir.resolve(module)
        lib.delete()
        Files.createSymbolicLink(lib.toPath(), dir.resolve(core).toPath())
        rejects(dir, entry(dir.resolve(core)) + entry(lib))
    }

    @Test
    fun rejectsBadElfWithMatchingChecksumAndMissingExecutePermission() = withBundle { dir, manifest ->
        val bin = dir.resolve(core)
        assertTrue(bin.setExecutable(false, false))
        rejects(dir, manifest)
        assertTrue(bin.setExecutable(true))
        val lib = dir.resolve(module)
        for (bad in listOf(ByteArray(63), elf().apply { this[18] = 62 }, elf().apply { this[16] = 2 },
            elf().apply { this[5] = 2 }, elf().apply { this[4] = 1 })) {
            lib.writeBytes(bad)
            rejects(dir, entry(bin) + entry(lib))
        }
    }
}
