package org.nexus.android.ui

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.nexus.android.bridge.workspace.RouteExplanation
import org.nexus.android.bridge.profile.SecretFileIO
import org.nexus.android.bridge.workspace.ComposeResult
import org.nexus.android.bridge.workspace.explainRoute
import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicReference

private val KDL_INBOUND_TAG_REGEX = Regex("""(?m)^\s*inbound\s+"([^"]+)"\s+type=""")

internal data class ExplainSnapshot(
    val configFile: File,
    val inboundTag: String,
    val runDir: File,
    val secretsDir: File,
) {
    fun cleanup() {
        SecretFileIO.wipeAndDeleteDir(runDir)
    }
}

/**
 * Extracts the active inbound tag declared inside [kdl], preferring [preferred] when it exists
 * so route diagnostics use the same inbound as the selected snapshot.
 */
internal fun extractInboundTagFromKdl(kdl: String, preferred: String = ""): String {
    val tags = KDL_INBOUND_TAG_REGEX.findAll(kdl).map { it.groupValues[1] }.toList()
    if (tags.isEmpty()) return preferred.trim()
    val pref = preferred.trim()
    return if (pref.isNotEmpty() && pref in tags) pref else tags.first()
}

/**
 * Prepares an isolated KDL snapshot and private `secretsDir`
 * inside [runDir] (NEVER passing the live shared `socketPaths.secretsDir` used by live/boot compose).
 */
internal suspend fun WorkspaceCoordinator.prepareExplainSnapshotInDir(
    runDir: File,
    running: Boolean,
    composeOverride: (suspend (emitKdlFile: File, secretsDir: File, workDir: File) -> ComposeResult)? = null,
): ExplainSnapshot? = withContext(Dispatchers.IO) {
    if (isStorageBlocked) return@withContext null
    composeMutex.withLock {
        val snapshot = File(runDir, "explain.kdl")
        val explainSecretsDir = File(runDir, "secrets").apply {
            mkdirs()
            SecretFileIO.restrictDir0700(this)
        }
        suspend fun composeOffline(): ExplainSnapshot? {
            val composed = if (composeOverride != null) {
                composeOverride(snapshot, explainSecretsDir, runDir)
            } else {
                composeForLaunchLocked(
                    emitKdlFile = snapshot,
                    updateLastCompose = false,
                    secretsDirOverride = explainSecretsDir,
                )
            }
            if (!composed.ok || !snapshot.isFile) return null
            val kdl = runCatching { snapshot.readText(Charsets.UTF_8) }.getOrNull() ?: return null
            return ExplainSnapshot(
                configFile = snapshot,
                inboundTag = extractInboundTagFromKdl(kdl, preferred = composed.activeInboundTag),
                runDir = runDir,
                secretsDir = explainSecretsDir,
            )
        }

        if (!running || !socketPaths.composedConfigFile.isFile) {
            return@withLock composeOffline()
        }
        val kdl = runCatching { socketPaths.composedConfigFile.readText(Charsets.UTF_8) }.getOrNull()
            ?: return@withLock null
        val inbound = extractInboundTagFromKdl(kdl, preferred = lastCompose.activeInboundTag)
        if (inbound.isBlank()) {
            return@withLock composeOffline()
        }
        SecretFileIO.atomicWriteSecret0600(snapshot, kdl)
        ExplainSnapshot(
            configFile = snapshot,
            inboundTag = inbound,
            runDir = runDir,
            secretsDir = explainSecretsDir,
        )
    }
}

/**
 * Prepares a self-contained Explain snapshot directory; callers must invoke [ExplainSnapshot.cleanup].
 */
internal suspend fun WorkspaceCoordinator.prepareExplainSnapshot(
    running: Boolean,
): ExplainSnapshot? {
    if (isStorageBlocked) return null
    val runDirRef = AtomicReference<File?>(null)
    return try {
        val runDir = withContext(Dispatchers.IO) {
            SecretFileIO.createUniquePrivateSubdir(socketPaths.runtimeDir, "explain") { created ->
                runDirRef.set(created)
            }
        }
        val snap = prepareExplainSnapshotInDir(runDir, running)
        if (snap == null) {
            withContext(NonCancellable + Dispatchers.IO) { SecretFileIO.wipeAndDeleteDir(runDir) }
        }
        snap
    } catch (err: Throwable) {
        val runDir = runDirRef.get()
        if (runDir != null) {
            withContext(NonCancellable + Dispatchers.IO) { SecretFileIO.wipeAndDeleteDir(runDir) }
        }
        if (err is IOException || err is SecurityException) null else throw err
    }
}

suspend fun WorkspaceCoordinator.explainRule(
    target: String,
    routeMode: String,
    running: Boolean,
): RouteExplanation? = explainRuleInternal(
    target = target,
    routeMode = routeMode,
    running = running,
)

internal suspend fun WorkspaceCoordinator.explainRuleInternal(
    target: String,
    routeMode: String,
    running: Boolean,
    composeOverride: (suspend (emitKdlFile: File, secretsDir: File, workDir: File) -> ComposeResult)? = null,
    explainOverride: (suspend (configFile: File, inbound: String, target: String, routeMode: String) -> RouteExplanation)? = null,
): RouteExplanation? {
    if (isStorageBlocked) return null
    val runDirRef = AtomicReference<File?>(null)
    return try {
        val runDir = withContext(Dispatchers.IO) {
            SecretFileIO.createUniquePrivateSubdir(socketPaths.runtimeDir, "explain") { created ->
                runDirRef.set(created)
            }
        }
        val snap = prepareExplainSnapshotInDir(runDir, running, composeOverride) ?: return null
        if (explainOverride != null) {
            explainOverride(snap.configFile, snap.inboundTag, target, routeMode)
        } else {
            explainRoute(snap.configFile, snap.inboundTag, normalizeExplainTarget(target), routeMode).getOrNull()
        }
    } catch (_: IOException) {
        null
    } catch (_: SecurityException) {
        null
    } finally {
        val runDir = runDirRef.get()
        if (runDir != null) {
            withContext(NonCancellable + Dispatchers.IO) {
                SecretFileIO.wipeAndDeleteDir(runDir)
            }
        }
    }
}
