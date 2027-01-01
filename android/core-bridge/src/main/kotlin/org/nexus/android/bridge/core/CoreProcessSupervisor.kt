package org.nexus.android.bridge.core

import android.content.Context
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import org.nexus.android.bridge.ignoreFailure

/**
 * Manages the native aarch64-linux-android Nexus sidecar binary packaged in nativeLibraryDir/libnxd.so.
 * Android 10+ W^X requires execution directly from nativeLibraryDir with useLegacyPackaging = true.
 */
class CoreProcessSupervisor(private val context: Context) {
    private class Child(val process: Process) {
        val exited = CompletableDeferred<Int>()
    }

    @Volatile private var child: Child? = null

    private fun nativeDirectory(): File = File(context.applicationInfo.nativeLibraryDir)

    fun hasExecutableBinary(): Boolean = runCatching {
        val bin = nativeDirectory().resolve(CoreArtifactVerifier.EXECUTABLE)
        bin.isFile && bin.canExecute()
    }.getOrDefault(false)

    fun isRunning(): Boolean = child?.process?.isAlive == true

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
        val bin = try {
            val manifest = context.assets.open(CoreArtifactVerifier.MANIFEST)
                .bufferedReader(Charsets.UTF_8).use { it.readText() }
            CoreArtifactVerifier.verifyBundle(nativeDirectory(), manifest)
        } catch (err: Exception) {
            onLogLine?.invoke("[error] nxd integrity check failed: ${err.message ?: err.javaClass.simpleName}")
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
        builder.environment().apply {
            remove("LD_PRELOAD")
            remove("LD_LIBRARY_PATH")
            if (tunFdSocket != null) put("NEXUS_TUN_FD_SOCK", tunFdSocket.absolutePath)
            else remove("NEXUS_TUN_FD_SOCK")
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
        }, "nxd-log").apply {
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
}
