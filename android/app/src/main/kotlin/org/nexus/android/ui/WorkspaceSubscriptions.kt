package org.nexus.android.ui

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.nexus.android.bridge.profile.SecretFileIO
import org.nexus.android.bridge.workspace.SubscriptionInfoParser
import org.nexus.android.bridge.workspace.SubscriptionItem
import org.nexus.android.bridge.workspace.SubscriptionKind
import org.nexus.android.bridge.workspace.WorkspaceJsonCodec
import org.nexus.android.bridge.workspace.WorkspaceStore
import java.io.File

internal suspend fun WorkspaceCoordinator.addAndRefreshSubscription(
    name: String,
    url: String,
    kind: SubscriptionKind = SubscriptionKind.NODE_LIST,
    running: Boolean,
): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    val sub = withWorkspaceLock {
        val doc = workspaceStore.loadOrInit()
        val id = WorkspaceStore.makeUniqueId(name.ifBlank { "sub" }, doc.subscriptions.map { it.id }.toSet())
        val created = SubscriptionItem(
            id = id,
            name = name.ifBlank { id },
            kind = kind,
            url = url.trim(),
            enabled = true,
        )
        workspaceStore.save(doc.copy(subscriptions = doc.subscriptions + created))
        created
    }
    refreshSubscription(sub.id, running)
}

internal suspend fun WorkspaceCoordinator.refreshSubscription(subId: String, running: Boolean): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    val (changed, msg) = withContext(Dispatchers.IO) {
        val initialSub = workspaceMutex.withLock {
            workspaceStore.loadOrInit().subscriptions.firstOrNull { it.id == subId }
        } ?: return@withContext false to "未找到订阅"
        try {
            val (payload, headers) = SubscriptionHttpFetcher.fetchPayload(initialSub)
            currentCoroutineContext().ensureActive()
            val parsedHeaders = SubscriptionInfoParser.parseHeaders(headers)
            val now = System.currentTimeMillis()
            workspaceMutex.withLock {
                val doc = workspaceStore.loadOrInit()
                val sub = doc.subscriptions.firstOrNull { it.id == subId }
                    ?: return@withLock false to "未找到订阅"
                if (sub != initialSub) return@withLock false to "订阅已变更，请重新更新"
                if (supervisor.hasExecutableBinary()) {
                    // Primary path: single canonical Core parser & 5-tier matcher (URI/Base64/SIP008/Clash/Sing-Box).
                    val tmpWs = File(socketPaths.runtimeDir, ".refresh-in-${System.nanoTime()}.json")
                    val tmpOut = File(socketPaths.runtimeDir, ".refresh-out-${System.nanoTime()}.json")
                    try {
                        workspaceStore.writeCoreInputFile(tmpWs, doc)
                        val coreRes = composer.refreshSubscription(
                            workspaceFile = tmpWs,
                            subscriptionId = sub.id,
                            payloadContent = payload,
                            format = "auto",
                            nowMs = now,
                            outWorkspaceFile = tmpOut,
                        )
                        if (!coreRes.ok) {
                            val coreErr = coreRes.errors.firstOrNull().orEmpty()
                            return@withLock false to if (coreErr.isNotBlank()) "更新失败: $coreErr" else "订阅更新失败"
                        }
                        currentCoroutineContext().ensureActive()
                        val outJson = if (tmpOut.isFile) tmpOut.readText(Charsets.UTF_8) else coreRes.workspaceJson
                        val refreshedDoc = WorkspaceJsonCodec.decode(outJson)
                        val mergedSubs = SubscriptionHttpFetcher.mergeSubscriptionHeaders(refreshedDoc.subscriptions, sub.id, parsedHeaders, now)
                        workspaceStore.save(refreshedDoc.copy(subscriptions = mergedSubs), bumpRevision = false)
                        val warn = if (coreRes.brokenDetourIds.isNotEmpty()) " · ${coreRes.brokenDetourIds.size} 前置失效" else ""
                        true to "已更新 · 保留 ${coreRes.matchedNodes} 新增 ${coreRes.addedNodes}$warn"
                    } finally {
                        SecretFileIO.wipeAndDeleteFile(tmpWs)
                        SecretFileIO.wipeAndDeleteFile(tmpOut)
                    }
                } else {
                    // Fallback strictly for environments where arm64 `libnexus.so` is absent/non-executable (e.g. JVM tests).
                    val (nextDoc, msg) = SubscriptionHttpFetcher.applyFallbackRefresh(doc, sub, payload, parsedHeaders, now)
                    if (nextDoc == null) return@withLock false to msg
                    workspaceStore.save(nextDoc)
                    true to msg
                }
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (err: Exception) {
            false to "订阅更新失败: ${err.message}"
        }
    }
    finishChange(running && changed, msg)
}
