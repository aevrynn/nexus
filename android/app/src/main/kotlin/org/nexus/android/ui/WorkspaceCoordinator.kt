package org.nexus.android.ui

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.nexus.android.bridge.core.CoreProcessSupervisor
import org.nexus.android.bridge.ipc.NexusControlClient
import org.nexus.android.bridge.ipc.ReloadResult
import org.nexus.android.bridge.model.AndroidStoragePaths
import org.nexus.android.bridge.model.EndpointParser
import org.nexus.android.bridge.model.RuntimeSocketPaths
import org.nexus.android.bridge.model.ShareLinkParser
import org.nexus.android.bridge.profile.SecretFileIO
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.AndroidHostConfigStore
import org.nexus.android.bridge.workspace.ComposeResult
import org.nexus.android.bridge.workspace.HostRuntimeAction
import org.nexus.android.bridge.workspace.NexusClientDatabase
import org.nexus.android.bridge.workspace.RoutingRuleItem
import org.nexus.android.bridge.workspace.SubscriptionInfoParser
import org.nexus.android.bridge.workspace.SubscriptionItem
import org.nexus.android.bridge.workspace.SubscriptionKind
import org.nexus.android.bridge.workspace.TelemetryStore
import org.nexus.android.bridge.workspace.WorkspaceComposer
import org.nexus.android.bridge.workspace.WorkspaceDefaults
import org.nexus.android.bridge.workspace.WorkspaceDocument
import org.nexus.android.bridge.workspace.WorkspaceJsonCodec
import org.nexus.android.bridge.workspace.WorkspaceOutbound
import org.nexus.android.bridge.workspace.WorkspaceStore
import org.nexus.android.bridge.workspace.WorkspaceTags
import java.io.File
import java.net.URL
import java.util.UUID

/**
 * Coordinates unified SQLite 3 (WAL) Workspace v2 storage (`NexusClientDatabase`), Core
 * `nexus workspace compose` & `refresh-subscription`, 1ms `PUT /v1/groups/{tag}` hot-switching
 * across both VPN/TUN and Proxy-Only modes, and standardized Android storage operations.
 */
class WorkspaceCoordinator(
    private val dataDir: File,
    internal val socketPaths: RuntimeSocketPaths,
    val db: NexusClientDatabase,
    internal val supervisor: CoreProcessSupervisor,
    internal val controlClient: NexusControlClient,
    val storagePaths: AndroidStoragePaths? = null,
) {
    val workspaceStore = WorkspaceStore(dataDir, db)
    val hostStore = AndroidHostConfigStore(
        file = storagePaths?.hostConfigFile ?: File(dataDir, "host.json"),
        db = db,
        secretFile = storagePaths?.syncSecretsFile ?: File(dataDir, ".sync-secrets.json"),
    )
    val telemetryStore = TelemetryStore(db)
    val composer = WorkspaceComposer(supervisor)
    private val hostMutex = Mutex()
    internal val workspaceMutex = Mutex()
    internal val composeMutex = Mutex()

    @Volatile
    internal var lastCompose: ComposeResult = ComposeResult(ok = false)

    @Volatile
    private var lastReloadRestartRequired: Boolean = false

    @Volatile
    private var lastReloadRestartReasons: List<String> = emptyList()

    @Volatile
    internal var storageBlockReason: String = ""

    val isStorageBlocked: Boolean get() = storageBlockReason.isNotBlank()

    fun clearPendingRestart() {
        lastReloadRestartRequired = false
        lastReloadRestartReasons = emptyList()
    }

    internal suspend fun performReload(): ReloadResult {
        val res = controlClient.reloadDetailed()
        if (res.restartRequired) {
            lastReloadRestartRequired = true
            lastReloadRestartReasons = res.restartReasons
        } else if (res.ok) {
            lastReloadRestartRequired = false
            lastReloadRestartReasons = emptyList()
        }
        return res
    }

    internal suspend fun reloadCurrentRunning(): ReloadResult? {
        val compose = composeForLaunch()
        return if (compose.ok) performReload() else null
    }

    suspend fun loadInitialState(): WorkspaceUiState = withContext(Dispatchers.IO) {
        runStorageGuarded(onBlocked = { blockedState() }) {
            val doc = workspaceStore.loadOrInit()
            val host = hostMutex.withLock { hostStore.load(socketPaths) }
            val telemetry = telemetryStore.load()
            storageBlockReason = ""
            val storageInfo = StorageInfoUi(
                dataPath = (storagePaths?.dataDir ?: dataDir).absolutePath,
                cachePath = (storagePaths?.cacheDir ?: socketPaths.cacheDir).absolutePath,
                logsPath = (storagePaths?.logsDir ?: socketPaths.logsDir).absolutePath,
                usage = storagePaths?.computeUsage() ?: org.nexus.android.bridge.model.StorageUsageBreakdown(0L, 0L, 0L),
            )
            WorkspaceUiState(
                document = doc,
                host = host,
                outboundMode = telemetry.outboundMode,
                selectorTag = lastCompose.selectorTag,
                selectorMembers = lastCompose.selectorMembers,
                storageInfo = storageInfo,
                runtimeHealth = RuntimeHealthUi(
                    restartRequired = lastReloadRestartRequired,
                    restartReasons = lastReloadRestartReasons,
                ),
            )
        }
    }

    suspend fun composeForLaunch(): ComposeResult = withContext(Dispatchers.IO) {
        if (isStorageBlocked) return@withContext ComposeResult(ok = false, errors = listOf(storageBlockReason))
        composeMutex.withLock { composeForLaunchLocked() }
    }

    internal suspend fun composeForLaunchLocked(
        emitKdlFile: File = socketPaths.composedConfigFile,
        updateLastCompose: Boolean = true,
        secretsDirOverride: File? = null,
        workDirOverride: File? = null,
    ): ComposeResult {
        val runId = UUID.randomUUID().toString()
        val workDir = workDirOverride ?: socketPaths.runtimeDir
        val effectiveSecretsDir = secretsDirOverride ?: socketPaths.secretsDir
        workDir.mkdirs()
        val composeWsFile = File(workDir, ".compose-ws-$runId.json")
        val composeHostFile = File(workDir, ".compose-host-$runId.json")
        return try {
            runStorageGuarded(onBlocked = { ComposeResult(ok = false, errors = listOf(it)) }) {
                val doc = workspaceStore.loadOrInit()
                val host = hostMutex.withLock { hostStore.writeCoreHostFileWithConfig(composeHostFile, socketPaths) }
                val inboundTag = AndroidHostConfig.selectActiveInboundTag(host)
                val activeRaw = doc.activeRawConfig()
                val rawResult = if (activeRaw != null) {
                    if (activeRaw.overrideDns) workspaceStore.writeCoreInputFile(composeWsFile, doc)
                    composer.composeRawKdlOverride(
                        rawKdlContent = activeRaw.kdl,
                        hostFile = composeHostFile,
                        secretsDir = effectiveSecretsDir,
                        workspaceDnsFile = if (activeRaw.overrideDns) composeWsFile else null,
                        untrusted = activeRaw.untrusted,
                        overrideDns = activeRaw.overrideDns,
                        emitKdlFile = emitKdlFile,
                    )
                } else {
                    workspaceStore.writeCoreInputFile(composeWsFile, doc)
                    composer.composeWorkspace(
                        workspaceFile = composeWsFile,
                        hostFile = composeHostFile,
                        secretsDir = effectiveSecretsDir,
                        emitKdlFile = emitKdlFile,
                        gcSecrets = updateLastCompose && secretsDirOverride == null,
                    )
                }
                rawResult.copy(activeInboundTag = inboundTag).also { if (updateLastCompose && it.ok) lastCompose = it }
            }
        } finally {
            SecretFileIO.wipeAndDeleteFile(composeWsFile)
            SecretFileIO.wipeAndDeleteFile(composeHostFile)
        }
    }

    suspend fun selectGroupTarget(
        groupId: String,
        targetId: String,
        running: Boolean,
        onRestartNeeded: () -> Unit = {},
    ): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
        val doc = withContext(Dispatchers.IO) { workspaceStore.loadOrInit() }
        val group = doc.groups.firstOrNull { it.id == groupId || it.tag == groupId }
            ?: doc.canonicalProxyGroup()
        val resolvedTargetId = WorkspaceComposer.resolveIdFromTag(targetId, doc)
        val targetTag = WorkspaceComposer.resolveImmutableTag(resolvedTargetId, doc)
            .ifBlank { targetId }
        val targetLabel = doc.resolveTargetName(resolvedTargetId)

        withContext(Dispatchers.IO) {
            workspaceStore.updateGroupSelectedTarget(group.id, resolvedTargetId)
        }
        if (running && targetTag.isNotBlank()) {
            val reply = controlClient.selectOutbound(group.tag, targetTag)
            if (reply.ok) {
                return@guardWorkspaceMutation loadInitialState() to "已切换 · $targetLabel"
            }
            val compose = composeForLaunch()
            if (compose.ok) {
                val reload = performReload()
                if (!reload.ok) onRestartNeeded()
                return@guardWorkspaceMutation loadInitialState() to "已切换 · $targetLabel"
            }
            return@guardWorkspaceMutation loadInitialState() to "切换失败: ${compose.errors.firstOrNull() ?: "校验未通过"}"
        }
        loadInitialState() to "已选中 · $targetLabel"
    }

    suspend fun persistLiveGroupSelection(groupTag: String, memberTag: String): WorkspaceUiState = guardWorkspaceState {
        withContext(Dispatchers.IO) {
            val doc = workspaceStore.loadOrInit()
            val group = doc.groups.firstOrNull { it.tag == groupTag || it.id == groupTag } ?: return@withContext
            val targetId = if (memberTag == "--auto") "" else WorkspaceComposer.resolveIdFromTag(memberTag, doc)
            workspaceStore.updateGroupSelectedTarget(group.id, targetId)
        }
        loadInitialState()
    }

    suspend fun importShareUri(uri: String, running: Boolean): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
        val lines = SecretFileIO.decodeSubscriptionLines(uri).ifEmpty { listOf(uri.trim()) }
        val parsedList = lines.mapNotNull { ShareLinkParser.parse(it).getOrNull() }
        if (parsedList.isEmpty()) {
            val singleErr = ShareLinkParser.parse(uri).exceptionOrNull()?.message ?: "链接无效"
            return@guardWorkspaceMutation loadInitialState() to "解析失败: $singleErr"
        }
        val (lastItem, addedCount) = withContext(Dispatchers.IO) {
            workspaceMutex.withLock {
                val doc = workspaceStore.loadOrInit()
                val ids = doc.outbounds.map { it.id }.toMutableSet()
                val baseOrder = doc.outbounds.size
                val added = parsedList.mapIndexed { idx, parsed ->
                    val id = WorkspaceStore.makeUniqueId(WorkspaceStore.newOutboundId("ob"), ids)
                    ids.add(id)
                    WorkspaceDefaults.fromParsedOutbound(id = id, parsed = parsed, sortOrder = baseOrder + idx)
                }
                val last = added.last()
                val nextGroups = doc.groups.map { g ->
                    if (g.id == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID && g.selectedTarget.isBlank()) {
                        g.copy(selectedTarget = last.id)
                    } else g
                }
                workspaceStore.save(doc.copy(outbounds = doc.outbounds + added, groups = nextGroups))
                last to added.size
            }
        }
        if (running) reloadCurrentRunning()
        val msg = if (addedCount > 1) "已导入 $addedCount 个出站" else "已导入 · ${lastItem.displayName}"
        loadInitialState() to msg
    }

    suspend fun saveOutbound(
        outbound: WorkspaceOutbound,
        isEdit: Boolean,
        running: Boolean,
    ): WorkspaceSaveResult = guardWorkspaceSave {
        val savedItem = withContext(Dispatchers.IO) {
            workspaceMutex.withLock {
                val doc = workspaceStore.loadOrInit()
                if (outbound.detourTarget.isNotBlank() && doc.hasDetourCycle(outbound.id, outbound.detourTarget)) {
                    return@withLock null
                }
                val exists = isEdit && doc.outbounds.any { it.id == outbound.id }
                val resolved = if (exists) {
                    outbound.copy(detourBroken = false)
                } else {
                    val uid = WorkspaceStore.makeUniqueId(
                        outbound.id.ifBlank { WorkspaceStore.newOutboundId("ob") },
                        doc.outbounds.map { it.id }.toSet(),
                    )
                    outbound.copy(
                        id = uid,
                        tag = WorkspaceTags.makeCollisionFreeTag("ob_", uid),
                        detourBroken = false,
                        sortOrder = doc.outbounds.size,
                    )
                }
                val nextList = if (exists) {
                    doc.outbounds.map { if (it.id == resolved.id) resolved else it }
                } else {
                    doc.outbounds + resolved
                }
                val nextGroups = doc.groups.map { g ->
                    if (g.id == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID && g.selectedTarget.isBlank()) {
                        g.copy(selectedTarget = resolved.id)
                    } else g
                }
                workspaceStore.save(doc.copy(outbounds = nextList, groups = nextGroups))
                resolved
            }
        } ?: return@guardWorkspaceSave WorkspaceSaveResult(loadInitialState(), "前置出站存在环路", saved = false)
        if (running) reloadCurrentRunning()
        WorkspaceSaveResult(loadInitialState(), "已保存 · ${savedItem.displayName}", saved = true)
    }

    suspend fun deleteOutbound(outboundId: String, running: Boolean): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
        withContext(Dispatchers.IO) {
            workspaceMutex.withLock {
                val doc = workspaceStore.loadOrInit()
                val nextOutbounds = doc.outbounds.filterNot { it.id == outboundId }.map { ob ->
                    if (ob.detourTarget == outboundId) ob.copy(detourBroken = true) else ob
                }
                val fallbackId = nextOutbounds.firstOrNull()?.id.orEmpty()
                val nextGroups = doc.groups.map { g ->
                    g.copy(
                        staticMembers = g.staticMembers.filterNot { it == outboundId },
                        selectedTarget = if (g.selectedTarget == outboundId) fallbackId else g.selectedTarget,
                    )
                }
                workspaceStore.save(doc.copy(outbounds = nextOutbounds, groups = nextGroups))
            }
        }
        if (running) reloadCurrentRunning()
        loadInitialState() to "已删除出站"
    }

    suspend fun toggleOutboundPin(outboundId: String): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
        val nextPin = withWorkspaceLock {
            val doc = workspaceStore.loadOrInit()
            val target = doc.outbounds.firstOrNull { it.id == outboundId } ?: return@withWorkspaceLock false
            val pinned = !target.pinned
            db.setOutboundPinned(outboundId, pinned)
            pinned
        }
        loadInitialState() to if (nextPin) "已置顶" else "已取消置顶"
    }

    suspend fun addAndRefreshSubscription(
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

    suspend fun refreshSubscription(subId: String, running: Boolean): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
        val (changed, msg) = withContext(Dispatchers.IO) {
            val initialSub = workspaceMutex.withLock {
                workspaceStore.loadOrInit().subscriptions.firstOrNull { it.id == subId }
            } ?: return@withContext false to "未找到订阅"
            runCatching {
                val (payload, headers) = SubscriptionHttpFetcher.fetchPayload(initialSub)
                val parsedHeaders = SubscriptionInfoParser.parseHeaders(headers)
                val now = System.currentTimeMillis()
                workspaceMutex.withLock {
                    val doc = workspaceStore.loadOrInit()
                    val sub = doc.subscriptions.firstOrNull { it.id == subId }
                        ?: return@withLock false to "未找到订阅"
                    if (supervisor.hasExecutableBinary()) {
                        // Primary path: single canonical Core parser & 5-tier matcher (URI/Base64/SIP008/Clash/Sing-Box).
                        val tmpWs = File(socketPaths.runtimeDir, ".refresh-in-${System.nanoTime()}.json")
                        val tmpOut = File(socketPaths.runtimeDir, ".refresh-out-${System.nanoTime()}.json")
                        val coreRes = try {
                            workspaceStore.writeCoreInputFile(tmpWs, doc)
                            composer.refreshSubscription(
                                workspaceFile = tmpWs,
                                subscriptionId = sub.id,
                                payloadContent = payload,
                                format = "auto",
                                nowMs = now,
                                outWorkspaceFile = tmpOut,
                            )
                        } finally {
                            SecretFileIO.wipeAndDeleteFile(tmpWs)
                        }
                        if (!coreRes.ok) {
                            SecretFileIO.wipeAndDeleteFile(tmpOut)
                            val coreErr = coreRes.errors.firstOrNull().orEmpty()
                            return@withLock false to if (coreErr.isNotBlank()) "更新失败: $coreErr" else "订阅更新失败"
                        }
                        val outJson = try {
                            if (tmpOut.isFile) tmpOut.readText(Charsets.UTF_8) else coreRes.workspaceJson
                        } finally {
                            SecretFileIO.wipeAndDeleteFile(tmpOut)
                        }
                        val refreshedDoc = WorkspaceJsonCodec.decode(outJson)
                        val mergedSubs = SubscriptionHttpFetcher.mergeSubscriptionHeaders(refreshedDoc.subscriptions, sub.id, parsedHeaders, now)
                        workspaceStore.save(refreshedDoc.copy(subscriptions = mergedSubs), bumpRevision = false)
                        val warn = if (coreRes.brokenDetourIds.isNotEmpty()) " · ${coreRes.brokenDetourIds.size} 前置失效" else ""
                        true to "已更新 · 保留 ${coreRes.matchedNodes} 新增 ${coreRes.addedNodes}$warn"
                    } else {
                        // Fallback strictly for environments where arm64 `libnexus.so` is absent/non-executable (e.g. JVM tests).
                        val (nextDoc, msg) = SubscriptionHttpFetcher.applyFallbackRefresh(doc, sub, payload, parsedHeaders, now)
                        if (nextDoc == null) return@withLock false to msg
                        workspaceStore.save(nextDoc)
                        true to msg
                    }
                }
            }.getOrElse { err -> false to "订阅更新失败: ${err.message}" }
        }
        if (running && changed) reloadCurrentRunning()
        loadInitialState() to msg
    }

    suspend fun mutateHost(
        running: Boolean = false,
        onRestartNeeded: (() -> Unit)? = null,
        transform: (AndroidHostConfig) -> AndroidHostConfig,
    ): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
        val (action, notice) = withContext(Dispatchers.IO) {
            hostMutex.withLock {
                val prev = hostStore.load(socketPaths)
                val (normalized, warn) = AndroidHostConfig.normalizeForSave(transform(prev))
                val reconciled = AndroidHostConfig.clearStaleInboundsOnEdit(prev, normalized)
                val bound = reconciled.boundToPaths(socketPaths)
                hostStore.save(bound)
                AndroidHostConfig.classifyRuntimeAction(prev, bound) to warn
            }
        }
        if (!running) return@guardWorkspaceMutation loadInitialState() to (notice ?: "设置已保存")
        when (action) {
            HostRuntimeAction.NONE -> loadInitialState() to (notice ?: "已生效")
            HostRuntimeAction.RELOAD_CORE -> {
                val compose = composeForLaunch()
                val reload = if (compose.ok) performReload() else null
                if (reload?.ok == true) {
                    loadInitialState() to (notice ?: "已重载")
                } else {
                    onRestartNeeded?.invoke()
                    loadInitialState() to (notice ?: "正在重连")
                }
            }
            HostRuntimeAction.RESTART_VPN -> {
                onRestartNeeded?.invoke()
                loadInitialState() to (notice ?: "正在重连")
            }
        }
    }

    suspend fun updateHost(
        nextHost: AndroidHostConfig,
        running: Boolean = false,
        onRestartNeeded: (() -> Unit)? = null,
    ): Pair<WorkspaceUiState, String> = mutateHost(running = running, onRestartNeeded = onRestartNeeded) { nextHost }

    companion object {
        fun buildRuleFromConnection(
            targetHost: String,
            action: String,
            outbound: String,
        ): RoutingRuleItem {
            val clean = EndpointParser.stripPortAndBrackets(targetHost)
            val target = when {
                action == "reject" -> "block"
                action == "bypass" || outbound.equals("direct", ignoreCase = true) -> "direct"
                else -> WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID
            }
            val isV4 = EndpointParser.isIpv4Literal(clean)
            val isV6 = EndpointParser.isIpv6Literal(clean)
            val isIp = isV4 || isV6
            val cidr = if (isV4) "$clean/32" else if (isV6) "$clean/128" else ""
            return RoutingRuleItem(
                id = WorkspaceStore.newRuleId("conn"),
                enabled = true,
                scope = if (isIp) "routing_only" else "both",
                target = target,
                domains = if (!isIp && clean.isNotEmpty()) listOf("domain:$clean") else emptyList(),
                ips = if (cidr.isNotEmpty()) listOf(cidr) else emptyList(),
            )
        }

        internal fun urlOriginKey(url: URL): String = SubscriptionHttpFetcher.urlOriginKey(url)
        internal fun sanitizeHeaderValue(raw: String): String = SubscriptionHttpFetcher.sanitizeHeaderValue(raw)
        internal fun sanitizeRequestHeaders(headers: Map<String, String>): Map<String, String> =
            SubscriptionHttpFetcher.sanitizeRequestHeaders(headers)
    }
}
