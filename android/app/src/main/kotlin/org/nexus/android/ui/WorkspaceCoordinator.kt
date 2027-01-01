package org.nexus.android.ui

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.nexus.android.bridge.core.CoreProcessSupervisor
import org.nexus.android.bridge.ipc.NexusControlClient
import org.nexus.android.bridge.ipc.ControlOperationResult
import org.nexus.android.bridge.model.AndroidStoragePaths
import org.nexus.android.bridge.model.EndpointParser
import org.nexus.android.bridge.model.RuntimeSocketPaths
import org.nexus.android.bridge.model.ShareLinkParser
import org.nexus.android.bridge.profile.SecretFileIO
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.AndroidHostConfigStore
import org.nexus.android.bridge.workspace.AndroidHostKey
import org.nexus.android.bridge.workspace.AndroidRunMode
import org.nexus.android.bridge.workspace.HostSecretKey
import org.nexus.android.bridge.workspace.ComposeResult
import org.nexus.android.bridge.workspace.HostRuntimeAction
import org.nexus.android.bridge.workspace.NexusClientDatabase
import org.nexus.android.bridge.workspace.RoutingRuleItem
import org.nexus.android.bridge.workspace.TelemetryStore
import org.nexus.android.bridge.workspace.WorkspaceComposer
import org.nexus.android.bridge.workspace.WorkspaceDefaults
import org.nexus.android.bridge.workspace.WorkspaceOutbound
import org.nexus.android.bridge.workspace.WorkspaceStore
import org.nexus.android.bridge.workspace.WorkspaceTags
import java.io.File

/**
 * Coordinates unified SQLite 3 (WAL) Workspace v2 storage (`NexusClientDatabase`), Core
 * JNI composition and subscription refresh, `PUT /v1/groups/{tag}` hot-switching
 * across both VPN/TUN and Proxy-Only modes, and standardized Android storage operations.
 */
class WorkspaceCoordinator(
    private val dataDir: File,
    internal val socketPaths: RuntimeSocketPaths,
    val db: NexusClientDatabase,
    internal val supervisor: CoreProcessSupervisor,
    internal val controlClient: NexusControlClient,
    val storagePaths: AndroidStoragePaths? = null,
    hostKey: HostSecretKey = AndroidHostKey,
) {
    val workspaceStore = WorkspaceStore(db)
    val hostStore = AndroidHostConfigStore(
        file = storagePaths?.hostConfigFile ?: File(dataDir, "host.json"),
        db = db,
        secretFile = storagePaths?.syncSecretsFile ?: File(dataDir, ".sync-secrets.json"),
        secretKey = hostKey,
    )
    val telemetryStore = TelemetryStore(db)
    val composer = WorkspaceComposer()
    internal val hostMutex = Mutex()
    private val selectionMutex = Mutex()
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

    internal val pendingReload = kotlinx.coroutines.flow.MutableStateFlow<ControlOperationResult?>(null)

    // Only a successfully applied, structured configuration has a complete
    // native secret manifest. Raw and custom KDL can reference additional files.
    internal var collectPreviousSecrets = false
    internal var reloadRollback: ReloadRollback? = null
    internal var reloadAfterPending = false

    internal fun recordReload(res: ControlOperationResult) {
        pendingReload.value = res.takeIf { it.state == "pending" && it.operationId > 0L }
        if (res.restartRequired) {
            lastReloadRestartRequired = true
            lastReloadRestartReasons = res.restartReasons
        } else if (res.ok) {
            lastReloadRestartRequired = false
            lastReloadRestartReasons = emptyList()
        }
    }

    suspend fun loadInitialState(): WorkspaceUiState = withContext(Dispatchers.IO) {
        runStorageGuarded(onBlocked = { blockedState() }) {
            val doc = workspaceStore.loadOrInit()
            val host = hostMutex.withLock { hostStore.load(socketPaths) }
            val telemetry = telemetryStore.load()
            storageBlockReason = ""
            WorkspaceUiState(
                document = doc,
                host = host,
                outboundMode = telemetry.outboundMode,
                selectorTag = lastCompose.selectorTag,
                selectorMembers = lastCompose.selectorMembers,
                runtimeHealth = RuntimeHealthUi(
                    restartRequired = lastReloadRestartRequired,
                    restartReasons = lastReloadRestartReasons,
                ),
            )
        }
    }

    suspend fun composeForLaunch(): ComposeResult = withContext(Dispatchers.IO) {
        if (isStorageBlocked) return@withContext ComposeResult(ok = false, errors = listOf(storageBlockReason))
        composeMutex.withLock {
            val result = composeForLaunchLocked()
            if (result.ok) {
                pendingReload.value = null
                reloadAfterPending = false
                reloadRollback = null
            }
            result
        }
    }

    internal suspend fun composeForLaunchLocked(
        emitKdlFile: File = socketPaths.composedConfigFile,
        updateLastCompose: Boolean = true,
        secretsDirOverride: File? = null,
        currentKdl: String? = null,
    ): ComposeResult = runStorageGuarded(onBlocked = { ComposeResult(ok = false, errors = listOf(it)) }) {
        val doc = workspaceStore.loadOrInit()
        val host = hostMutex.withLock { hostStore.load(socketPaths) }
        val inboundTag = AndroidHostConfig.selectActiveInboundTag(host)
        val activeRaw = doc.activeRawConfig()
        val effectiveSecretsDir = secretsDirOverride ?: socketPaths.secretsDir
        val hostJson = host.toCoreJson(indentSpaces = 0)
        val previous = lastCompose
        val protectedFiles = previous.secretFiles.takeIf {
            updateLastCompose && secretsDirOverride == null && collectPreviousSecrets &&
                previous.ok && emitKdlFile == socketPaths.composedConfigFile && currentKdl == previous.kdl
        }
        val rawResult = if (activeRaw != null) {
            composer.composeRawKdlOverride(
                rawKdlContent = activeRaw.kdl,
                hostJson = hostJson,
                secretsDir = effectiveSecretsDir,
                workspaceDnsJson = if (activeRaw.overrideDns) workspaceStore.workspaceJson(doc) else null,
                untrusted = activeRaw.untrusted || activeRaw.subscriptionId.isNotEmpty(),
                overrideDns = activeRaw.overrideDns,
                emitKdlFile = emitKdlFile,
            )
        } else {
            composer.composeWorkspace(
                workspace = doc,
                paths = socketPaths,
                hostJson = hostJson,
                secretsDir = effectiveSecretsDir,
                emitKdlFile = emitKdlFile,
                previousSecretFiles = protectedFiles,
            )
        }
        rawResult.copy(
            activeInboundTag = inboundTag,
            needsTailscaleRoutes = rawResult.hasTailscaleEndpoint &&
                host.android.runMode == AndroidRunMode.VPN && host.android.bypassLan,
        ).also {
            if (updateLastCompose && it.ok) {
                lastCompose = it
                collectPreviousSecrets = activeRaw == null && doc.outbounds.none { ob -> ob.customKdl.isNotBlank() }
            }
        }
    }

    suspend fun selectGroupTarget(
        groupId: String,
        targetId: String,
        running: Boolean,
        onRestartNeeded: (() -> Unit)? = null,
    ): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
        selectionMutex.withLock {
            val doc = withWorkspaceLock { workspaceStore.loadOrInit() }
            val group = doc.groups.firstOrNull { it.id == groupId || it.tag == groupId }
                ?: return@guardWorkspaceMutation loadInitialState() to "未找到策略组"
            val targetIdResolved = WorkspaceComposer.resolveIdFromTag(targetId, doc)
            val targetTag = WorkspaceComposer.resolveImmutableTag(targetIdResolved, doc).ifBlank { targetId }
            val label = doc.resolveTargetName(targetIdResolved)
            val live = running && targetTag.isNotBlank()
            val selected = live && controlClient.selectOutbound(group.tag, targetTag).ok
            withWorkspaceLock { workspaceStore.updateGroupSelectedTarget(group.id, targetIdResolved) }
            if (!live) return@guardWorkspaceMutation loadInitialState() to "已选中 · $label"
            if (selected) return@guardWorkspaceMutation loadInitialState() to "已切换 · $label"

            val reload = reloadCurrentRunning()
            if (!reload.ok && !reload.restartRequired && reload.state != "pending") {
                withWorkspaceLock {
                    val current = workspaceStore.loadOrInit().groups.firstOrNull { it.id == group.id }
                    if (current?.selectedTarget == targetIdResolved) {
                        workspaceStore.updateGroupSelectedTarget(group.id, group.selectedTarget)
                    }
                }
                return@guardWorkspaceMutation loadInitialState() to "切换失败 · $label"
            }
            val feedback = reload.feedback("已切换 · $label", onRestartNeeded)
            loadInitialState() to feedback
        }
    }

    suspend fun selectLive(groupTag: String, memberTag: String): WorkspaceUiState? = selectionMutex.withLock {
        if (isStorageBlocked) return@withLock null
        val reply = if (memberTag == "--auto") controlClient.resetGroupAuto(groupTag)
            else controlClient.selectOutbound(groupTag, memberTag)
        if (!reply.ok) return@withLock null
        guardWorkspaceState {
            withWorkspaceLock {
                val doc = workspaceStore.loadOrInit()
                val group = doc.groups.firstOrNull { it.tag == groupTag || it.id == groupTag } ?: return@withWorkspaceLock
                val targetId = if (memberTag == "--auto") "" else WorkspaceComposer.resolveIdFromTag(memberTag, doc)
                workspaceStore.updateGroupSelectedTarget(group.id, targetId)
            }
            loadInitialState()
        }
    }

    suspend fun importShareUri(
        uri: String, running: Boolean, english: Boolean = false,
    ): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
        val lines = SecretFileIO.decodeSubscriptionLines(uri)
        var firstError: String? = null
        val parsedList = lines.mapNotNull { line ->
            ShareLinkParser.parse(line).onFailure { error ->
                if (firstError == null) firstError = error.message ?: if (english) "Invalid URI" else "无效链接"
            }.getOrNull()
        }
        val skipped = lines.size - parsedList.size
        val warning = when {
            skipped == 0 -> ""
            english -> " · Skipped $skipped · $firstError"
            else -> " · 跳过 $skipped 条 · $firstError"
        }
        if (parsedList.isEmpty()) {
            val failure = if (english) "No valid URIs" else "无有效分享链接"
            return@guardWorkspaceMutation loadInitialState() to (failure + warning)
        }
        val addedCount = withContext(Dispatchers.IO) {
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
                added.size
            }
        }
        val msg = if (english) "Imported $addedCount" else "已导入 $addedCount 个出站"
        val (state, feedback) = finishChange(running, msg)
        state to (feedback + warning)
    }

    suspend fun saveOutbound(
        outbound: WorkspaceOutbound,
        isEdit: Boolean,
        running: Boolean,
        english: Boolean = false,
    ): WorkspaceSaveResult = guardWorkspaceSave(english) {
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
        } ?: return@guardWorkspaceSave WorkspaceSaveResult(
            loadInitialState(), if (english) "The detour creates a loop" else "前置出站存在环路", saved = false,
        )
        finishSave(running, if (english) "Saved · ${savedItem.displayName}" else "已保存 · ${savedItem.displayName}")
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
        finishChange(running, "已删除出站")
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
            HostRuntimeAction.RELOAD_CORE -> finishChange(true, notice ?: "已重载", onRestartNeeded)
            HostRuntimeAction.RESTART_VPN -> {
                val status = restartMessage(onRestartNeeded)
                loadInitialState() to listOfNotNull(notice, status).joinToString(" · ")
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
    }
}
