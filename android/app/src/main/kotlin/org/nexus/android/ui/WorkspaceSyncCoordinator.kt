package org.nexus.android.ui

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.nexus.android.bridge.core.CoreProcessSupervisor
import org.nexus.android.bridge.model.RuntimeSocketPaths
import org.nexus.android.bridge.profile.SecretFileIO
import org.nexus.android.bridge.workspace.OvpnImportBridge
import org.nexus.android.bridge.workspace.SyncOutcome
import org.nexus.android.bridge.workspace.UdpProbeClient
import org.nexus.android.bridge.workspace.UdpProbeKind
import org.nexus.android.bridge.workspace.UdpProbeResult
import org.nexus.android.bridge.workspace.WebDavConfig
import org.nexus.android.bridge.workspace.WebDavSyncClient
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
    supervisor: CoreProcessSupervisor,
    syncBridgeOverride: WorkspaceSyncBridge? = null,
) {
    internal val managedSecretsDir: File = coordinator.storagePaths?.secretsDir ?: socketPaths.secretsDir
    private val syncBridge = syncBridgeOverride ?: WorkspaceSyncBridge(
        supervisor = supervisor,
        tempDir = socketPaths.runtimeDir,
        secretsDir = managedSecretsDir,
    )
    private val webDavClient = WebDavSyncClient()
    private val udpProbeClient = UdpProbeClient(supervisor)
    private val backupDir = File(socketPaths.dataDir, "backups")

    suspend fun exportShareUri(targetId: String): Pair<String?, String> {
        if (coordinator.isStorageBlocked) return null to "存储已锁定 · ${coordinator.storageBlockReason}"
        val tmpWs = File(socketPaths.runtimeDir, ".export-ws-${System.nanoTime()}.json")
        return try {
            withContext(Dispatchers.IO) { coordinator.workspaceStore.writeCoreInputFile(tmpWs) }
            val res = syncBridge.exportShare(tmpWs, listOf(targetId))
            if (res.ok && res.uri.isNotBlank()) {
                res.uri to "已复制分享链接 (${res.exportedCount})"
            } else {
                null to "导出失败: ${res.errors.firstOrNull() ?: "不支持"}"
            }
        } finally {
            SecretFileIO.wipeAndDeleteFile(tmpWs)
        }
    }

    suspend fun importShareUri(uri: String, running: Boolean, english: Boolean = false): Pair<WorkspaceUiState, String> {
        val trimmed = uri.trim()
        if (OvpnImportBridge.looksLikeOvpnConfig(trimmed)) {
            return coordinator.importOvpnConfig(trimmed, "clipboard", running, english).let { it.state to it.message }
        }
        if (!trimmed.startsWith(WorkspaceSyncBridge.SHARE_URI_PREFIX)) {
            return coordinator.importShareUri(trimmed, running)
        }
        return coordinator.guardWorkspaceMutation {
            val tmpWs = File(socketPaths.runtimeDir, ".import-in-${System.nanoTime()}.json")
            val tmpOut = File(socketPaths.runtimeDir, ".import-share-${System.nanoTime()}.json")
            try {
                withContext(Dispatchers.IO) { coordinator.workspaceStore.writeCoreInputFile(tmpWs) }
                val res = syncBridge.importShare(tmpWs, trimmed, outWorkspaceFile = tmpOut)
                if (!res.ok) {
                    return@guardWorkspaceMutation coordinator.loadInitialState() to "导入失败: ${res.errors.firstOrNull() ?: "格式无效"}"
                }
                val importedJson = withContext(Dispatchers.IO) {
                    if (tmpOut.isFile) tmpOut.readText(Charsets.UTF_8) else res.workspaceJson
                }
                if (importedJson.isBlank()) {
                    return@guardWorkspaceMutation coordinator.loadInitialState() to "导入内容为空"
                }
                val _ = runCatching {
                    coordinator.withWorkspaceLock {
                        coordinator.workspaceStore.importPortableJson(importedJson)
                    }
                }.getOrElse { err ->
                    return@guardWorkspaceMutation coordinator.loadInitialState() to "解析失败: ${err.message ?: err.javaClass.simpleName}"
                }
                coordinator.finishChange(running, "已导入 ${res.importedIds.size} 项")
            } finally {
                SecretFileIO.wipeAndDeleteFile(tmpWs)
                SecretFileIO.wipeAndDeleteFile(tmpOut)
            }
        }
    }

    suspend fun pushWebDav(forceOverwrite: Boolean): Triple<WorkspaceUiState, SyncConflictUi?, String> {
        val state = coordinator.loadInitialState()
        if (state.isStorageBlocked) return Triple(state, null, "存储已锁定 · ${state.storageError}")
        val a = state.host.android
        if (a.webdavUrl.isBlank()) return Triple(state, null, "未填 WebDAV 地址")
        if (a.syncPassphrase.isBlank()) return Triple(state, null, "未设同步口令")

        val tmpWs = File(socketPaths.runtimeDir, ".seal-ws-${System.nanoTime()}.json")
        val envFile = File(socketPaths.runtimeDir, ".seal-env-${System.nanoTime()}.enc")
        return try {
            withContext(Dispatchers.IO) { coordinator.workspaceStore.writeCoreInputFile(tmpWs, state.document) }
            val sealed = syncBridge.sealSync(
                workspaceFile = tmpWs,
                passphrase = a.syncPassphrase,
                deviceLabel = a.syncDeviceLabel.ifBlank { "Android" },
                outEnvelopeFile = envFile,
                secretsDir = managedSecretsDir,
            )
            if (!sealed.ok) {
                return Triple(state, null, "加密失败: ${sealed.errors.firstOrNull() ?: "未知错误"}")
            }
            val envelopeJson = withContext(Dispatchers.IO) {
                if (envFile.isFile) envFile.readText(Charsets.UTF_8) else sealed.envelopeJson
            }
            val outcome = webDavClient.pushEnvelope(
                config = WebDavConfig(a.webdavUrl, a.webdavUsername, a.webdavPassword),
                envelopeJson = envelopeJson,
                localRevision = sealed.revision.takeIf { it > 0L } ?: state.document.revision,
                expectedEtag = a.lastSyncedEtag,
                forceOverwrite = forceOverwrite,
            )
            when (outcome) {
                is SyncOutcome.Success -> {
                    val (nextState, _) = coordinator.mutateHost { cur ->
                        cur.copy(
                            android = cur.android.copy(
                                lastSyncedEtag = outcome.etag,
                                lastSyncedRevision = outcome.revision,
                            ),
                        )
                    }
                    Triple(nextState, null, "已上传 · rev ${outcome.revision}")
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
        } finally {
            SecretFileIO.wipeAndDeleteFile(tmpWs)
            SecretFileIO.wipeAndDeleteFile(envFile)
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
                val envFile = File(socketPaths.runtimeDir, ".pull-env-${System.nanoTime()}.enc")
                val wsOut = File(socketPaths.runtimeDir, ".pull-ws-${System.nanoTime()}.json")
                try {
                    withContext(Dispatchers.IO) {
                        SecretFileIO.atomicWriteSecret0600(envFile, outcome.envelopeJson)
                    }
                    val opened = syncBridge.openSync(
                        envelopeFile = envFile,
                        passphrase = a.syncPassphrase,
                        outWorkspaceFile = wsOut,
                        secretsDir = managedSecretsDir,
                    )
                    if (!opened.ok) {
                        return Triple(state, null, "解密失败: ${opened.errors.firstOrNull() ?: "口令错误"}")
                    }
                    val decryptedJson = withContext(Dispatchers.IO) {
                        if (wsOut.isFile) wsOut.readText(Charsets.UTF_8) else opened.workspaceJson
                    }
                    if (decryptedJson.isBlank()) {
                        return Triple(state, null, "远端为空")
                    }
                    val imported = runCatching {
                        coordinator.withWorkspaceLock {
                            WorkspaceJsonCodec.decode(decryptedJson)
                            WebDavSyncClient.createPrePullBackupJson(
                                coordinator.workspaceStore.exportPortableJson(),
                                backupDir,
                            )
                            coordinator.workspaceStore.importPortableJson(decryptedJson, bumpRevision = false)
                        }
                    }.getOrElse { err ->
                        return Triple(state, null, "格式无效: ${err.message ?: err.javaClass.simpleName}")
                    }
                    val syncedRev = outcome.revision.takeIf { it > 0L } ?: imported.revision
                    val (nextState, _) = coordinator.mutateHost { cur ->
                        cur.copy(
                            android = cur.android.copy(
                                lastSyncedEtag = outcome.etag,
                                lastSyncedRevision = syncedRev,
                            ),
                        )
                    }
                    if (running && imported.outbounds.isNotEmpty()) {
                        val (applied, feedback) = coordinator.finishChange(true, "已下载")
                        return Triple(applied, null, feedback)
                    }
                    return Triple(nextState, null, "已下载")
                } finally {
                    SecretFileIO.wipeAndDeleteFile(envFile)
                    SecretFileIO.wipeAndDeleteFile(wsOut)
                }
            }
        }
    }

    suspend fun runUdpProbe(kind: UdpProbeKind, running: Boolean): Pair<UdpProbeResult, String> {
        val host = withContext(Dispatchers.IO) { coordinator.hostStore.load(socketPaths).android }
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
