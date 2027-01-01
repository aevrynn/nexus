package org.nexus.android.ui

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.nexus.android.bridge.model.RuntimeSocketPaths
import org.nexus.android.bridge.profile.SecretFileIO
import org.nexus.android.bridge.workspace.OvpnImportBridge
import org.nexus.android.bridge.workspace.SyncOutcome
import org.nexus.android.bridge.workspace.UdpProbeClient
import org.nexus.android.bridge.workspace.UdpProbeKind
import org.nexus.android.bridge.workspace.UdpProbeResult
import org.nexus.android.bridge.workspace.WebDavConfig
import org.nexus.android.bridge.workspace.WebDavSyncClient
import org.nexus.android.bridge.workspace.WorkspaceDocument
import org.nexus.android.bridge.workspace.WorkspaceJsonCodec
import org.nexus.android.bridge.workspace.WorkspaceSyncBridge
import java.io.File

/**
 * Coordinates `nexus://share/v1/...` Workspace v2 DAG sharing, E2EE WebDAV v2 sync
 * (`nexus-workspace-v2.enc`), and UDP protocol probes.
 */
class WorkspaceSyncCoordinator(
    private val coordinator: WorkspaceCoordinator,
    private val socketPaths: RuntimeSocketPaths,
) {
    internal val managedSecretsDir: File = coordinator.storagePaths?.secretsDir ?: socketPaths.secretsDir
    private val syncBridge = WorkspaceSyncBridge(managedSecretsDir)
    private val webDavClient = WebDavSyncClient()
    private val udpProbeClient = UdpProbeClient()
    private val backupDir = File(socketPaths.dataDir, "backups")

    suspend fun exportShareUri(targetId: String): Pair<String?, String> {
        if (coordinator.isStorageBlocked) return null to "存储已锁定 · ${coordinator.storageBlockReason}"
        val json = withContext(Dispatchers.IO) { coordinator.workspaceStore.workspaceJson() }
        val res = syncBridge.exportShare(json, listOf(targetId))
        return if (res.ok && res.uri.isNotBlank()) {
            res.uri to "已复制分享链接 (${res.exportedCount})"
        } else {
            null to "导出失败: ${res.errors.firstOrNull() ?: "不支持"}"
        }
    }

    suspend fun importShareUri(uri: String, running: Boolean, english: Boolean = false): Pair<WorkspaceUiState, String> {
        val trimmed = uri.trim()
        if (OvpnImportBridge.looksLikeOvpnConfig(trimmed)) {
            return coordinator.importOvpnConfig(trimmed, "clipboard", running, english).let { it.state to it.message }
        }
        if (!trimmed.startsWith(WorkspaceSyncBridge.SHARE_URI_PREFIX)) {
            return coordinator.importShareUri(trimmed, running, english)
        }
        return coordinator.guardWorkspaceMutation {
            val (saved, message) = withContext(Dispatchers.IO) {
                val store = coordinator.workspaceStore
                val base = store.loadOrInit()
                val res = syncBridge.importShare(store.workspaceJson(base), trimmed)
                if (!res.ok) return@withContext false to "导入失败: ${res.errors.firstOrNull() ?: "格式无效"}"
                val imported = try {
                    WorkspaceJsonCodec.decode(res.workspaceJson)
                } catch (err: CancellationException) {
                    throw err
                } catch (_: Exception) {
                    return@withContext false to "导入数据无效"
                }
                coordinator.workspaceMutex.withLock {
                    currentCoroutineContext().ensureActive()
                    if (store.saveIfUnchanged(base, imported)) true to "已导入 ${res.importedIds.size} 项"
                    else false to "工作区已变更，请重试导入"
                }
            }
            coordinator.finishChange(running && saved, message)
        }
    }

    // Only the short local commit holds both locks. Transfers and native work are
    // cancellable and never block editing. A forced remote choice still has to
    // refer to the same local workspace the user saw when starting the pull.
    private suspend fun commitSync(
        state: WorkspaceUiState,
        outcome: SyncOutcome.Success,
        replacement: WorkspaceDocument? = null,
    ): Boolean = coordinator.workspaceMutex.withLock {
        coordinator.hostMutex.withLock {
            val context = currentCoroutineContext()
            context.ensureActive()
            coordinator.hostStore.commitSyncIfUnchanged(
                socketPaths, state.host, state.document, replacement, outcome.etag, outcome.revision,
            ) {
                context.ensureActive()
                if (replacement != null) {
                    WebDavSyncClient.createPrePullBackupJson(
                        coordinator.workspaceStore.exportPortableJson(state.document), backupDir,
                    )
                    context.ensureActive()
                }
            }
        }
    }

    suspend fun pushWebDav(forceOverwrite: Boolean): Triple<WorkspaceUiState, SyncConflictUi?, String> {
        val state = coordinator.loadInitialState()
        if (state.isStorageBlocked) return Triple(state, null, "存储已锁定 · ${state.storageError}")
        val a = state.host.android
        if (a.webdavUrl.isBlank()) return Triple(state, null, "未填 WebDAV 地址")
        if (a.syncPassphrase.isBlank()) return Triple(state, null, "未设同步口令")

        val json = withContext(Dispatchers.IO) { coordinator.workspaceStore.workspaceJson(state.document) }
        val sealed = syncBridge.sealSync(
            workspaceJson = json,
            passphrase = a.syncPassphrase,
            deviceLabel = a.syncDeviceLabel.ifBlank { "Android" },
        )
        if (!sealed.ok) {
            return Triple(state, null, "加密失败: ${sealed.errors.firstOrNull() ?: "未知错误"}")
        }
        val outcome = webDavClient.pushEnvelope(
            config = WebDavConfig(a.webdavUrl, a.webdavUsername, a.webdavPassword),
            envelopeJson = sealed.envelopeJson,
            localRevision = sealed.revision.takeIf { it > 0L } ?: state.document.revision,
            expectedEtag = a.lastSyncedEtag,
            forceOverwrite = forceOverwrite,
        )
        return when (outcome) {
            is SyncOutcome.Success -> {
                val committed = try {
                    withContext(Dispatchers.IO) { commitSync(state, outcome) }
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: Exception) {
                    return Triple(coordinator.loadInitialState(), null, "已上传，但无法保存本地同步状态")
                }
                if (!committed) return Triple(coordinator.loadInitialState(), null, "已上传，但工作区或同步设置已变更，请重新同步")
                Triple(coordinator.loadInitialState(), null, "已上传 · rev ${outcome.revision}")
            }
            is SyncOutcome.Conflict -> {
                val conflict = SyncConflictUi(
                    direction = "push",
                    remoteRevision = outcome.remoteRevision,
                    remoteDevice = outcome.remoteDevice,
                    remoteEtag = outcome.remoteEtag,
                    message = outcome.message,
                )
                Triple(state, conflict, outcome.message)
            }
            is SyncOutcome.NotFound -> Triple(state, null, outcome.message)
            is SyncOutcome.Error -> Triple(state, null, outcome.message)
        }
    }

    suspend fun pullWebDav(
        forceOverwrite: Boolean,
        running: Boolean,
    ): Triple<WorkspaceUiState, SyncConflictUi?, String> {
        val state = coordinator.loadInitialState()
        if (state.isStorageBlocked) return Triple(state, null, "存储已锁定 · ${state.storageError}")
        val a = state.host.android
        if (a.webdavUrl.isBlank()) return Triple(state, null, "未填 WebDAV 地址")
        if (a.syncPassphrase.isBlank()) return Triple(state, null, "未设同步口令")

        val outcome = webDavClient.pullEnvelope(
            config = WebDavConfig(a.webdavUrl, a.webdavUsername, a.webdavPassword),
            localRevision = state.document.revision,
            lastSyncedRevision = a.lastSyncedRevision,
            lastSyncedEtag = a.lastSyncedEtag,
            forceOverwrite = forceOverwrite,
        )
        when (outcome) {
            is SyncOutcome.NotFound -> return Triple(state, null, outcome.message)
            is SyncOutcome.Error -> return Triple(state, null, outcome.message)
            is SyncOutcome.Conflict -> {
                val conflict = SyncConflictUi(
                    direction = "pull",
                    remoteRevision = outcome.remoteRevision,
                    remoteDevice = outcome.remoteDevice,
                    remoteEtag = outcome.remoteEtag,
                    message = outcome.message,
                )
                return Triple(state, conflict, outcome.message)
            }
            is SyncOutcome.Success -> {
                val error = try {
                    restorePull(state, outcome)
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: Exception) {
                    return Triple(coordinator.loadInitialState(), null, "下载失败，无法备份或保存工作区")
                }
                if (error != null) return Triple(coordinator.loadInitialState(), null, error)
                val (applied, feedback) = coordinator.finishChange(running, "已下载")
                return Triple(applied, null, feedback)
            }
        }
    }

    private suspend fun restorePull(state: WorkspaceUiState, outcome: SyncOutcome.Success): String? =
        withContext(Dispatchers.IO) {
            // The JNI open call restores bundled credentials before returning.
            // Keep them isolated until the matching SQLite transaction commits.
            val dir = SecretFileIO.createUniquePrivateSubdir(managedSecretsDir, "sync")
            var keepSecrets = false
            try {
                val opened = WorkspaceSyncBridge(dir).openSync(outcome.envelopeJson, state.host.android.syncPassphrase)
                currentCoroutineContext().ensureActive()
                if (!opened.ok) return@withContext "解密失败: ${opened.errors.firstOrNull() ?: "口令错误"}"
                val replacement = WorkspaceJsonCodec.decode(opened.workspaceJson)
                if (opened.revision != outcome.revision || replacement.revision != opened.revision)
                    return@withContext "远端工作区版本不一致"
                if (!commitSync(state, outcome, replacement)) return@withContext "工作区或同步设置已变更，请重新同步"
                keepSecrets = opened.restoredSecretFiles.isNotEmpty()
                null
            } finally {
                if (!keepSecrets) SecretFileIO.wipeAndDeleteDir(dir)
            }
        }

    suspend fun runUdpProbe(kind: UdpProbeKind, running: Boolean): Pair<UdpProbeResult, String> {
        val host = withContext(Dispatchers.IO) { coordinator.hostMutex.withLock { coordinator.hostStore.load(socketPaths).android } }
        val socks = when {
            !running -> ""
            host.enableLocalProxy && host.localListen.isNotBlank() -> host.localListen
            host.enableSocks && host.socksListen.isNotBlank() -> host.socksListen
            else -> ""
        }
        val res = udpProbeClient.probe(kind = kind, socks5Listen = socks)
        val msg = if (res.ok) {
            "${kind.label} · ${res.rttMs} ms"
        } else {
            "${kind.label} 失败: ${res.error}"
        }
        return res to msg
    }
}
