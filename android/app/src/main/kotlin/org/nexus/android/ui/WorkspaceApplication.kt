package org.nexus.android.ui

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.collect
import org.nexus.android.bridge.vpn.NexusVpnService
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.nexus.android.bridge.ipc.ControlOperationResult
import org.nexus.android.bridge.profile.SecretFileIO
import org.nexus.android.bridge.workspace.ComposeResult
import org.nexus.android.bridge.workspace.WorkspaceDefaults
import java.io.IOException

internal data class ReloadRollback(
    val previous: ComposeResult,
    val previousKdl: String?,
    val previousGcSafe: Boolean,
    val nextGcSafe: Boolean,
)

// Only a definite rejection permits rollback. Lost replies can mean that the
// runtime has already switched, so keep both generations until confirmation.
internal fun WorkspaceCoordinator.completeReload(result: ControlOperationResult): ControlOperationResult {
    val rollback = reloadRollback
    if (rollback != null && result.state != "pending") {
        reloadRollback = null
        if (result.ok && !result.restartRequired) {
            collectPreviousSecrets = rollback.nextGcSafe
        } else if (!result.restartRequired) {
            val file = socketPaths.composedConfigFile
            try {
                if (file.isFile && file.readText() == lastCompose.kdl) {
                    if (rollback.previousKdl == null) {
                        if (!file.delete()) throw IOException("无法删除未生效的配置")
                    } else if (rollback.previousKdl != lastCompose.kdl) {
                        SecretFileIO.atomicWriteSecret0600(file, rollback.previousKdl)
                    }
                    collectPreviousSecrets = rollback.previousGcSafe
                    lastCompose = rollback.previous
                }
            } catch (_: IOException) {
                return result.copy(state = "invalid", detail = "无法恢复上一份配置").also { recordReload(it) }
            }
        }
    }
    if (result.state == "pending" && result.operationId <= 0L) reloadRollback = null
    recordReload(result)
    return result
}

// Serialize writing the composed file with the operation that consumes it.
internal suspend fun WorkspaceCoordinator.reloadCurrentRunning(): ControlOperationResult = withContext(Dispatchers.IO) {
    composeMutex.withLock {
        if (isStorageBlocked) return@withLock ControlOperationResult(false, "invalid", detail = storageBlockReason)
        if (pendingReload.value != null) {
            reloadAfterPending = true
            return@withLock ControlOperationResult(false, "pending")
        }
        val previous = lastCompose
        val safe = collectPreviousSecrets
        val target = socketPaths.composedConfigFile
        val oldKdl = try {
            if (target.isFile) target.readText() else null
        } catch (_: IOException) {
            return@withLock ControlOperationResult(false, "invalid", detail = "无法读取上一份配置")
        }
        val compose = composeForLaunchLocked(currentKdl = oldKdl)
        if (!compose.ok) return@withLock ControlOperationResult(false, "invalid", detail = compose.errors.firstOrNull().orEmpty())
        reloadRollback = ReloadRollback(previous, oldKdl, safe, collectPreviousSecrets)
        collectPreviousSecrets = false
        // VpnService.Builder routes are immutable once establish() has returned.
        if (NexusVpnService.runningState.value && compose.needsTailscaleRoutes != NexusVpnService.hasTailscaleRoutes) {
            return@withLock completeReload(
                ControlOperationResult(false, "restart_required", restartRequired = true, restartReasons = listOf("tailscale-routes")),
            )
        }
        // Once the new KDL is published, finish this single IPC request even
        // when the initiating screen disappears. Do not retry a lost reply.
        withContext(NonCancellable) {
            val result = try {
                controlClient.reloadDetailed()
            } catch (_: IOException) {
                ControlOperationResult(false, "pending")
            }
            completeReload(result)
        }
    }
}

internal fun restartMessage(onRestartNeeded: (() -> Unit)?): String {
    if (onRestartNeeded == null) return "需要重连"
    onRestartNeeded()
    return "正在重连"
}

internal fun ControlOperationResult.feedback(success: String, onRestartNeeded: (() -> Unit)? = null): String = when {
    restartRequired -> "配置已保存 · " + restartMessage(onRestartNeeded)
    ok -> success
    state == "pending" -> "配置已保存 · 生效待确认"
    state == "invalid" -> "配置已保存 · 校验失败" + detail.takeIf { it.isNotBlank() }?.let { " · $it" }.orEmpty()
    else -> "配置已保存 · 重载失败" + errorCode.takeIf { it.isNotBlank() }?.let { " · $it" }.orEmpty()
}

internal suspend fun WorkspaceCoordinator.finishChange(
    running: Boolean,
    message: String,
    onRestartNeeded: (() -> Unit)? = null,
): Pair<WorkspaceUiState, String> {
    val feedback = if (running) reloadCurrentRunning().feedback(message, onRestartNeeded) else message
    return loadInitialState() to feedback
}

internal suspend fun WorkspaceCoordinator.finishSave(running: Boolean, message: String): WorkspaceSaveResult {
    val (state, feedback) = finishChange(running, message)
    return WorkspaceSaveResult(state, feedback, saved = true)
}

internal suspend fun WorkspaceCoordinator.finishSchemeChange(running: Boolean, message: String): Pair<WorkspaceUiState, String> {
    if (running) {
        val result = reloadCurrentRunning()
        if (!result.ok) return loadInitialState() to result.feedback(message)
        val reply = controlClient.setOutboundMode("rule", WorkspaceDefaults.CANONICAL_PROXY_GROUP_TAG)
        if (!reply.ok) return loadInitialState() to "方案已保存 · 模式切换失败"
    }
    withContext(Dispatchers.IO) { telemetryStore.setOutboundMode("rule") }
    return loadInitialState() to message
}

internal suspend fun WorkspaceCoordinator.observeReload(
    startedAt: Long,
    publish: (WorkspaceUiState, String) -> Unit,
) {
    pendingReload.collect { ticket ->
        if (ticket == null) return@collect
        val outcome = controlClient.followOperation(ticket, 60_000L)
        if (NexusVpnService.startedAtMs.value != startedAt || !NexusVpnService.runningState.value) return@collect
        val (completed, changed) = withContext(Dispatchers.IO) {
            composeMutex.withLock {
                if (pendingReload.value !== ticket) return@withLock null
                val changed = reloadAfterPending
                reloadAfterPending = false
                if (outcome.state == "pending") {
                    pendingReload.value = null
                    reloadRollback = null
                    outcome to false
                } else {
                    completeReload(outcome) to changed
                }
            }
        } ?: return@collect
        val message = when {
            completed.state == "pending" -> "无法确认配置是否生效，请检查运行状态"
            changed -> reloadCurrentRunning().feedback("配置已生效")
            else -> completed.feedback("配置已生效")
        }
        publish(loadInitialState(), message)
    }
}
