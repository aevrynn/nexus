package org.nexus.android.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.core.CoreArtifactVerifier
import java.io.File
import kotlin.io.path.createTempDirectory

class CoreArtifactVerifierTest {
    private fun makeFakeElf(machine: Int): ByteArray {
        val bytes = ByteArray(64)
        bytes[0] = 0x7f
        bytes[1] = 'E'.code.toByte()
        bytes[2] = 'L'.code.toByte()
        bytes[3] = 'F'.code.toByte()
        bytes[4] = 2 // ELFCLASS64
        bytes[5] = 1 // ELFDATA2LSB
        bytes[18] = (machine and 0xff).toByte()
        bytes[19] = ((machine ushr 8) and 0xff).toByte()
        return bytes
    }

    @Test
    fun verifiesAarch64ElfAndSha256() {
        val dir = createTempDirectory("nexus-art-").toFile()
        try {
            val bin = File(dir, "libnxp.so")
            bin.writeBytes(makeFakeElf(183))
            val sha = CoreArtifactVerifier.computeSha256Hex(bin)
            val ok = CoreArtifactVerifier.verifyCoreBinary(bin, sha, requireArm64Elf = true)
            assertTrue(ok.valid)
            assertTrue(ok.isAarch64Elf)

            // Also accept GNU sha256sum format emitted by Gradle syncNexusCore ("<hex>  libnxp.so\n").
            val okWithFilename = CoreArtifactVerifier.verifyCoreBinary(bin, "$sha  libnxp.so\n", requireArm64Elf = true)
            assertTrue(okWithFilename.valid)

            val badSha = CoreArtifactVerifier.verifyCoreBinary(bin, "0".repeat(64), requireArm64Elf = true)
            assertFalse(badSha.valid)
            assertEquals("sha256 mismatch", badSha.reason)

            for (malformed in listOf("", "   \n", "abcd", "z".repeat(64))) {
                val res = CoreArtifactVerifier.verifyCoreBinary(bin, malformed, requireArm64Elf = true)
                assertFalse(res.valid)
                assertEquals("invalid expected sha256", res.reason)
            }

            val noShaValidArch = CoreArtifactVerifier.verifyCoreBinary(bin, null, requireArm64Elf = true)
            assertTrue(noShaValidArch.valid)

            val x86 = File(dir, "x86.so")
            x86.writeBytes(makeFakeElf(62))
            val badArch = CoreArtifactVerifier.verifyCoreBinary(x86, null, requireArm64Elf = true)
            assertFalse(badArch.valid)
        } finally {
            dir.deleteRecursively()
        }
    }
}
