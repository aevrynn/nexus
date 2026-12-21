package org.nexus.android.ui

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.collectLatest
import org.nexus.android.bridge.vpn.NexusVpnService
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.nexus.android.bridge.ipc.ControlOperationResult
import org.nexus.android.bridge.workspace.WorkspaceDefaults

// Serialize writing the composed file with the operation that consumes it.
internal suspend fun WorkspaceCoordinator.reloadCurrentRunning(): ControlOperationResult = withContext(Dispatchers.IO) {
    composeMutex.withLock {
        if (isStorageBlocked) return@withLock ControlOperationResult(false, "invalid", detail = storageBlockReason)
        val compose = composeForLaunchLocked()
        if (compose.ok) performReload()
        else ControlOperationResult(false, "invalid", detail = compose.errors.firstOrNull().orEmpty())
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
    pendingReload.collectLatest { ticket ->
        if (ticket == null) return@collectLatest
        val outcome = controlClient.followOperation(ticket, 60_000L)
        if (NexusVpnService.startedAtMs.value != startedAt || !NexusVpnService.runningState.value) return@collectLatest
        composeMutex.withLock {
            if (pendingReload.value !== ticket) return@withLock
            val initial = loadInitialState()
            if (outcome.state == "pending") {
                publish(initial, "无法确认配置是否生效，请检查运行状态")
                pendingReload.value = null
            } else {
                recordReload(outcome)
                publish(initial.copy(runtimeHealth = initial.runtimeHealth.copy(
                    restartRequired = outcome.restartRequired, restartReasons = outcome.restartReasons,
                )), outcome.feedback("配置已生效"))
            }
        }
    }
}
