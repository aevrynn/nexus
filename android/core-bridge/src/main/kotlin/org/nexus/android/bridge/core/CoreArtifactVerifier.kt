package org.nexus.android.bridge.core

import java.io.File
import java.nio.file.Files
import java.security.MessageDigest

internal object CoreArtifactVerifier {
    const val EXECUTABLE = "libnxd.so"
    const val MANIFEST = "nxd.sha256"
    private val checksum = Regex("""([a-f0-9]{64})  (libnxd(?:-[a-z0-9]+)?\.so)""")
    private val header = byteArrayOf(0x7f, 0x45, 0x4c, 0x46, 2, 1, 1)
    private const val HEX = "0123456789abcdef"

    /** Gradle checks ELF layout and dependencies. Match those exact APK-signed
     * bytes before exec, including modules that nxd will load only on demand. */
    fun verifyBundle(nativeDirectory: File, manifest: String): File {
        val artifacts = mutableMapOf<String, String>()
        for (line in manifest.removeSuffix("\n").lineSequence()) {
            val (hash, name) = requireNotNull(checksum.matchEntire(line)) {
                "Invalid entry in $MANIFEST"
            }.destructured
            require(artifacts.put(name, hash) == null) { "Duplicate checksum for $name" }
        }
        require(EXECUTABLE in artifacts && artifacts.size > 1) { "Incomplete $MANIFEST" }
        val installed = requireNotNull(nativeDirectory.list()) { "Cannot inspect installed native libraries" }
            .filterTo(mutableSetOf()) { it.startsWith("libnxd") && it.endsWith(".so") }
        require(installed == artifacts.keys) {
            "Unexpected nxd libraries: missing=${artifacts.keys - installed}, extra=${installed - artifacts.keys}"
        }
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(64 * 1024)
        for ((name, expected) in artifacts) {
            val file = nativeDirectory.resolve(name)
            require(file.isFile && !Files.isSymbolicLink(file.toPath())) { "Invalid library: $name" }
            file.inputStream().use { input ->
                var offset = 0
                while (offset < 64) {
                    val n = input.read(buffer, offset, 64 - offset)
                    require(n > 0) { "Truncated ELF: $name" }
                    offset += n
                }
                require(header.indices.all { buffer[it] == header[it] } &&
                    buffer[16].toInt() == 3 && buffer[17].toInt() == 0 &&
                    buffer[18] == 183.toByte() && buffer[19].toInt() == 0
                ) { "Expected ARM64 ELF64 ET_DYN: $name" }
                digest.update(buffer, 0, offset)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    digest.update(buffer, 0, n)
                }
            }
            val actual = digest.digest()
            require(actual.indices.all { i ->
                val byte = actual[i].toInt() and 0xff
                HEX[byte ushr 4] == expected[2 * i] && HEX[byte and 15] == expected[2 * i + 1]
            }) { "SHA-256 mismatch: $name" }
        }
        return nativeDirectory.resolve(EXECUTABLE).also {
            require(it.canExecute()) { "Missing executable permission: $EXECUTABLE" }
        }
    }
}
