package org.nexus.android.bridge.core

import android.content.Context
import android.content.pm.ApplicationInfo
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.io.FileNotFoundException
import org.nexus.android.bridge.ignoreFailure

data class CoreValidationResult(val ok: Boolean, val output: String)

/**
 * Manages the native aarch64-linux-musl Nexus sidecar binary packaged in nativeLibraryDir/libnexus.so.
 * Android 10+ W^X requires execution directly from nativeLibraryDir with useLegacyPackaging = true.
 */
class CoreProcessSupervisor(
    private val context: Context,
    private val nativeLibDirOverride: File? = null,
) {
    private class Child(val process: Process) {
        val exited = CompletableDeferred<Int>()
    }

    @Volatile private var child: Child? = null

    fun binaryFile(): File = File(nativeLibDirOverride?.absolutePath ?: context.applicationInfo.nativeLibraryDir, "libnexus.so")

    fun hasExecutableBinary(): Boolean = runCatching {
        val bin = binaryFile()
        bin.isFile && bin.canExecute()
    }.getOrDefault(false)

    fun isRunning(): Boolean = child?.process?.isAlive == true

    private fun verifyCoreBinary(bin: File): CoreValidationResult? {
        if (!bin.isFile || !bin.canExecute()) {
            return CoreValidationResult(false, "Missing executable core binary")
        }
        val isDebuggable = runCatching {
            (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        }.getOrDefault(false)
        val expectedSha = try {
            context.assets.open(SHA256_ASSET_NAME).bufferedReader(Charsets.UTF_8).use { it.readText() }
        } catch (_: FileNotFoundException) {
            if (!isDebuggable && nativeLibDirOverride == null) {
                return CoreValidationResult(false, "Missing core checksum asset: $SHA256_ASSET_NAME")
            }
            null
        } catch (err: Throwable) {
            return CoreValidationResult(
                false,
                "Failed to read core checksum asset: ${err.message ?: err.javaClass.simpleName}",
            )
        }
        val check = CoreArtifactVerifier.verifyCoreBinary(bin, expectedSha, requireArm64Elf = true)
        return if (check.valid) null else CoreValidationResult(false, "Core integrity check failed: ${check.reason}")
    }

    @Synchronized
    fun start(
        configFile: File,
        tunFdSocket: File? = null,
        isConfigDir: Boolean = false,
        hostOverrideFile: File? = null,
        workingDir: File = context.filesDir,
        onLogLine: ((String) -> Unit)? = null,
        onExit: ((Int) -> Unit)? = null,
    ): Boolean {
        if (isRunning()) return true
        val bin = binaryFile()
        val verifyErr = verifyCoreBinary(bin)
        if (verifyErr != null) {
            onLogLine?.invoke("[error] core: ${verifyErr.output}")
            return false
        }

        val cmd = buildList {
            add(bin.absolutePath)
            add("run")
            add(if (isConfigDir) "--config-dir" else "--config")
            add(configFile.absolutePath)
            if (hostOverrideFile != null) {
                add("--host-override")
                add(hostOverrideFile.absolutePath)
            }
        }
        workingDir.mkdirs()
        val builder = ProcessBuilder(cmd)
            .directory(workingDir)
            .redirectErrorStream(true)
        if (tunFdSocket != null) {
            builder.environment()["NEXUS_TUN_FD_SOCK"] = tunFdSocket.absolutePath
        }
        val proc = runCatching { builder.start() }.getOrNull() ?: return false
        val started = Child(proc)
        child = started

        Thread({
            ignoreFailure {
                proc.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                    while (true) {
                        val line = reader.readLine() ?: break
                        onLogLine?.invoke(line)
                    }
                }
            }
            val exitCode = runCatching { proc.waitFor() }.getOrDefault(-1)
            started.exited.complete(exitCode)
            val unexpected = synchronized(this@CoreProcessSupervisor) {
                if (child === started) {
                    child = null
                    true
                } else {
                    false
                }
            }
            if (unexpected) {
                onExit?.invoke(exitCode)
            }
        }, "nexus-core-log").apply {
            isDaemon = true
            start()
        }
        return true
    }

    suspend fun stop() {
        val stopping = synchronized(this) {
            val current = child ?: return
            child = null
            current
        }
        stopping.process.destroy()
        // The log reader already owns the process exit notification.
        if (withTimeoutOrNull(45_000L) { stopping.exited.await() } == null) {
            stopping.process.destroyForcibly()
            withTimeoutOrNull(1_000L) { stopping.exited.await() }
        }
    }

    companion object {
        private const val SHA256_ASSET_NAME = "nexus-core.sha256"
    }
}
