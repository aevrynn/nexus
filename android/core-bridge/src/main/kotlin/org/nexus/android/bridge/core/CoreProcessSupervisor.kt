package org.nexus.android.bridge.core

import android.content.Context
import android.content.pm.ApplicationInfo
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.util.concurrent.TimeUnit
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

    suspend fun runCoreCommand(
        args: List<String>,
        timeoutSeconds: Long = 10L,
        maxBytes: Int = MAX_COMPOSE_OUTPUT_BYTES,
        emptyOkMsg: String = "",
    ): CoreValidationResult = withContext(Dispatchers.IO) {
        val bin = binaryFile()
        verifyCoreBinary(bin)?.let { return@withContext it }
        runBoundedCommand(
            command = listOf(bin.absolutePath) + args,
            timeoutSeconds = timeoutSeconds,
            maxBytes = maxBytes,
            emptyOkMsg = emptyOkMsg,
        )
    }

    suspend fun composeWorkspace(
        workspaceFile: File,
        hostFile: File,
        secretsDir: File,
        activeTargetId: String = "",
        emitKdlFile: File,
        previousSecretFiles: List<String> = emptyList(),
        gcSecrets: Boolean = false,
    ): CoreValidationResult = runCoreCommand(
        args = buildList {
            add("workspace"); add("compose")
            add("--workspace"); add(workspaceFile.absolutePath)
            add("--host"); add(hostFile.absolutePath)
            add("--secrets-dir"); add(secretsDir.absolutePath)
            if (activeTargetId.isNotBlank()) {
                add("--active"); add(activeTargetId)
            }
            if (gcSecrets) add("--gc-secrets")
            previousSecretFiles.forEach { prev ->
                if (prev.isNotBlank()) {
                    add("--previous-secret"); add(prev)
                }
            }
            add("--emit-kdl"); add(emitKdlFile.absolutePath)
            add("--json-result")
        },
        timeoutSeconds = 12L,
    )

    suspend fun composeRawKdlOverride(
        rawKdlFile: File,
        hostFile: File,
        secretsDir: File? = null,
        workspaceDnsFile: File? = null,
        untrusted: Boolean = false,
        overrideDns: Boolean = false,
        emitKdlFile: File,
    ): CoreValidationResult = runCoreCommand(
        args = buildList {
            add("workspace"); add("compose")
            add("--host-override")
            add("--raw-kdl"); add(rawKdlFile.absolutePath)
            add("--host"); add(hostFile.absolutePath)
            if (secretsDir != null) {
                add("--secrets-dir"); add(secretsDir.absolutePath)
            }
            if (workspaceDnsFile != null) {
                add("--workspace"); add(workspaceDnsFile.absolutePath)
            }
            if (untrusted) add("--untrusted")
            if (overrideDns) add("--override-dns")
            add("--emit-kdl"); add(emitKdlFile.absolutePath)
            add("--json-result")
        },
        timeoutSeconds = 12L,
    )

    suspend fun refreshSubscription(
        workspaceFile: File,
        subscriptionId: String,
        payloadFile: File,
        format: String = "auto",
        nowMs: Long = System.currentTimeMillis(),
        outWorkspaceFile: File? = null,
    ): CoreValidationResult = runCoreCommand(
        args = buildList {
            add("workspace"); add("refresh-subscription")
            add("--workspace"); add(workspaceFile.absolutePath)
            add("--subscription-id"); add(subscriptionId)
            add("--payload"); add(payloadFile.absolutePath)
            add("--format"); add(format.ifBlank { "auto" })
            if (nowMs > 0L) {
                add("--now-ms"); add(nowMs.toString())
            }
            if (outWorkspaceFile != null) {
                add("--out-workspace"); add(outWorkspaceFile.absolutePath)
            }
            add("--json-result")
        },
        timeoutSeconds = 15L,
    )

    suspend fun convertOvpnConfig(
        ovpnFile: File,
        secretsDir: File,
        emitNodesJson: Boolean = true,
    ): CoreValidationResult = runCoreCommand(
        args = buildList {
            add("convert-config")
            add("--from"); add("ovpn")
            if (emitNodesJson) add("--emit-nodes-json")
            add("--secrets-dir"); add(secretsDir.absolutePath)
            add(ovpnFile.absolutePath)
        },
        timeoutSeconds = 15L,
    )

    suspend fun explainRule(
        configFile: File,
        inbound: String,
        target: String,
        routeMode: String = "rule",
    ): CoreValidationResult = withContext(Dispatchers.IO) {
        if (!configFile.isFile) {
            return@withContext CoreValidationResult(false, "配置未就绪")
        }
        val bin = binaryFile()
        verifyCoreBinary(bin)?.let { return@withContext it }
        val normalizedTarget = normalizeExplainAuthority(target)
        if (normalizedTarget.isEmpty()) {
            return@withContext CoreValidationResult(false, "目标主机无效")
        }
        val safeMode = when (routeMode.trim().lowercase()) {
            "global", "direct" -> routeMode.trim().lowercase()
            else -> "rule"
        }
        val args = listOf(
            bin.absolutePath,
            "rule",
            "explain",
            configFile.absolutePath,
            inbound.ifBlank { "tun-in" },
            "tcp",
            normalizedTarget,
            "--oneline",
            "route-mode=$safeMode",
        )
        runBoundedCommand(args, timeoutSeconds = 3L, maxBytes = MAX_VALIDATION_OUTPUT_BYTES, emptyOkMsg = "")
    }

    private fun normalizeExplainAuthority(raw: String): String {
        val trimmed = raw.trim().substringAfter("://").substringBefore('/').trim()
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() }) return ""
        if (trimmed.startsWith("[")) {
            return if (trimmed.contains("]:")) trimmed else "$trimmed:443"
        }
        val firstColon = trimmed.indexOf(':')
        val lastColon = trimmed.lastIndexOf(':')
        if (firstColon >= 0 && firstColon != lastColon) {
            return "[$trimmed]:443"
        }
        return if (lastColon > 0 && trimmed.substring(lastColon + 1).toIntOrNull() in 1..65535) {
            trimmed
        } else {
            "${trimmed.trimEnd(':')}:443"
        }
    }

    private fun runBoundedCommand(
        command: List<String>,
        timeoutSeconds: Long,
        maxBytes: Int,
        emptyOkMsg: String,
    ): CoreValidationResult = runCatching {
        val proc = ProcessBuilder(command)
            .redirectErrorStream(true)
            .start()
        val captured = ByteArrayOutputStream()
        val reader = Thread({
            ignoreFailure {
                val buf = ByteArray(4096)
                proc.inputStream.use { input ->
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        val remaining = maxBytes - captured.size()
                        if (remaining > 0) {
                            captured.write(buf, 0, minOf(n, remaining))
                        }
                    }
                }
            }
        }, "nexus-core-drain").apply {
            isDaemon = true
            start()
        }
        val finished = proc.waitFor(timeoutSeconds, TimeUnit.SECONDS)
        if (!finished) {
            proc.destroyForcibly()
            proc.waitFor(500, TimeUnit.MILLISECONDS)
            reader.join(250)
            CoreValidationResult(false, "nexus command timed out")
        } else {
            reader.join(500)
            val text = String(captured.toByteArray(), Charsets.UTF_8).trim()
            CoreValidationResult(
                proc.exitValue() == 0,
                text.ifBlank {
                    if (proc.exitValue() == 0) emptyOkMsg else "exit ${proc.exitValue()}"
                },
            )
        }
    }.getOrElse { err ->
        CoreValidationResult(false, err.message ?: "failed to run nexus core command")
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
        private const val MAX_VALIDATION_OUTPUT_BYTES = 4096
        private const val MAX_COMPOSE_OUTPUT_BYTES = 8 * 1024 * 1024
    }
}
