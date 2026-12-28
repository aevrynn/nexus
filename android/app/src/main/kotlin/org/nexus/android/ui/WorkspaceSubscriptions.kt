package org.nexus.android.ui

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.nexus.android.bridge.workspace.SubscriptionItem
import org.nexus.android.bridge.workspace.SubscriptionKind
import org.nexus.android.bridge.workspace.WorkspaceJsonCodec

internal suspend fun WorkspaceCoordinator.addAndRefreshSubscription(
    name: String,
    url: String,
    kind: SubscriptionKind = SubscriptionKind.NODE_LIST,
    running: Boolean,
): Pair<WorkspaceUiState, String> = saveSubscription(
    SubscriptionItem(id = "", name = name, kind = kind, url = url.trim()),
    fetchNow = true,
    running = running,
)

private data class RefreshOutcome(val saved: Boolean, val message: String)

private suspend fun WorkspaceCoordinator.refreshOne(initial: SubscriptionItem): RefreshOutcome = withContext(Dispatchers.IO) {
    val (payload, usage) = try {
        SubscriptionHttpFetcher.fetchPayload(initial)
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (err: Exception) {
        currentCoroutineContext().ensureActive()
        return@withContext RefreshOutcome(false, "订阅更新失败: ${err.message.orEmpty()}")
    }
    currentCoroutineContext().ensureActive()
    // Rebase onto unrelated edits made while downloading. Never apply payloads
    // from a stale URL, changed filter, or a deleted subscription.
    val base = workspaceStore.loadOrInit()
    val sub = base.subscriptions.firstOrNull { it.id == initial.id }
        ?: return@withContext RefreshOutcome(false, "未找到订阅")
    if (sub != initial) return@withContext RefreshOutcome(false, "订阅已变更，请重新更新")
    val now = System.currentTimeMillis()
    val updated = composer.refreshSubscription(workspaceStore.workspaceJson(base), sub.id, payload, now)
    currentCoroutineContext().ensureActive()
    if (!updated.ok) {
        val error = updated.errors.firstOrNull().orEmpty()
        return@withContext RefreshOutcome(false, error.takeIf { it.isNotBlank() }?.let { "更新失败: $it" } ?: "订阅更新失败")
    }
    val refreshed = try {
        WorkspaceJsonCodec.decode(updated.workspaceJson)
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        return@withContext RefreshOutcome(false, "订阅更新数据无效")
    }
    val merged = SubscriptionHttpFetcher.mergeSubscriptionHeaders(refreshed.subscriptions, sub.id, usage, now)
    val saved = workspaceMutex.withLock {
        currentCoroutineContext().ensureActive()
        workspaceStore.saveIfUnchanged(base, refreshed.copy(subscriptions = merged), bumpRevision = false)
    }
    if (!saved) return@withContext RefreshOutcome(false, "工作区已变更，请重试更新")
    val warning = if (updated.brokenDetourIds.isNotEmpty()) " · ${updated.brokenDetourIds.size} 前置失效" else ""
    RefreshOutcome(true, "已更新 · 保留 ${updated.matchedNodes} 新增 ${updated.addedNodes}$warning")
}

internal suspend fun WorkspaceCoordinator.refreshSubscription(
    subId: String,
    running: Boolean,
): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    val sub = withWorkspaceLock { workspaceStore.loadOrInit().subscriptions.firstOrNull { it.id == subId } }
        ?: return@guardWorkspaceMutation loadInitialState() to "未找到订阅"
    val result = refreshOne(sub)
    finishChange(running && result.saved, result.message)
}

suspend fun WorkspaceCoordinator.refreshAllSubscriptions(
    running: Boolean,
): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    val subs = withWorkspaceLock { workspaceStore.loadOrInit().subscriptions.filter { it.enabled && it.url.isNotBlank() } }
    if (subs.isEmpty()) return@guardWorkspaceMutation loadInitialState() to "无可用订阅"
    var saved = 0
    var lastMessage = ""
    for (sub in subs) {
        val result = refreshOne(sub)
        lastMessage = result.message
        if (result.saved) saved++
    }
    finishChange(running && saved > 0, if (saved > 0) "已更新 $saved/${subs.size} 订阅" else lastMessage)
}
