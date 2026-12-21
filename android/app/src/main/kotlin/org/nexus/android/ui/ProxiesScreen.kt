package org.nexus.android.ui

import android.content.ClipboardManager
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import org.nexus.android.bridge.vpn.VpnNetworkGeneration
import org.nexus.android.bridge.ipc.OutboundGroupSnapshot
import org.nexus.android.bridge.ipc.OutboundProbeResult
import org.nexus.android.bridge.workspace.WorkspaceGroup
import org.nexus.android.bridge.workspace.WorkspaceOutbound
import org.nexus.android.ui.theme.NexusTheme

/**
 * Tab 2 — Outbounds (`出站`): segmented switcher hosting `策略组 | 出站 | 订阅`.
 * 100% KDL-unaware normal flow.
 */
@Composable
fun ProxiesScreen(
    running: Boolean,
    workspaceState: WorkspaceUiState,
    workspaceActions: WorkspaceUiActions,
    onFetchGroups: suspend () -> List<OutboundGroupSnapshot>?,
    onSelectMember: suspend (group: String, member: String) -> Boolean,
    onResetAuto: suspend (group: String) -> Boolean,
    onProbeGroup: suspend (group: String) -> Boolean,
    onProbeOutbound: (suspend (outboundTag: String) -> OutboundProbeResult)?,
    windowSizeClass: NexusWindowSizeClass,
    contentPadding: PaddingValues,
    onOpenOverview: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val layoutDirection = LocalLayoutDirection.current
    val ext = NexusTheme.colors

    var subTab by rememberSaveable { mutableIntStateOf(0) }
    var selectedSubFilter by rememberSaveable { mutableStateOf("all") }
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var sortMode by rememberSaveable { mutableStateOf("default") }
    val network by VpnNetworkGeneration.current.collectAsState()
    val probe = remember(running, network, subTab) { GroupProbeTask() }
    DisposableEffect(probe) { onDispose { probe.cancel() } }
    var feedback by remember(running, network, subTab) { mutableStateOf("") }
    var liveLatencies by remember(running, network) { mutableStateOf<Map<String, Long>>(emptyMap()) }

    var showOutboundEditor by rememberSaveable { mutableStateOf(false) }
    var editingOutboundId by rememberSaveable { mutableStateOf<String?>(null) }
    var showGroupEditor by rememberSaveable { mutableStateOf(false) }
    var editingGroupId by rememberSaveable { mutableStateOf<String?>(null) }
    val editingOutbound = remember(editingOutboundId, workspaceState.document.outbounds) {
        editingOutboundId?.let { id -> workspaceState.document.outbounds.firstOrNull { it.id == id } }
    }
    val editingGroup = remember(editingGroupId, workspaceState.document.groups) {
        editingGroupId?.let { id -> workspaceState.document.groups.firstOrNull { it.id == id } }
    }

    LaunchedEffect(running, network, subTab) {
        if (running && subTab == 1) {
            onFetchGroups()?.let { liveLatencies = deriveLiveLatencies(it) }
                ?: run { feedback = "策略组刷新失败" }
        }
    }

    val startPad = contentPadding.calculateStartPadding(layoutDirection) + 16.dp
    val endPad = contentPadding.calculateEndPadding(layoutDirection) + 16.dp
    val topPad = contentPadding.calculateTopPadding() + 8.dp
    val bottomPad = contentPadding.calculateBottomPadding()

    val proxiesSubTabs = listOf(nxT("策略组", "Groups"), nxT("出站", "Outbounds"), nxT("订阅", "Feeds"))
    Column(
        modifier = modifier
            .fillMaxSize()
            .consumeWindowInsets(contentPadding)
            .imePadding(),
    ) {
        SegmentedSubTabBar(
            tabs = proxiesSubTabs,
            selectedIndex = subTab,
            onSelect = { subTab = it },
            modifier = Modifier.padding(start = startPad, end = endPad, top = topPad, bottom = 6.dp),
        )

        if (feedback.isNotEmpty()) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = ext.wellSurface,
                border = BorderStroke(0.75.dp, ext.hairline),
                modifier = Modifier.fillMaxWidth().padding(start = startPad, end = endPad, top = 4.dp, bottom = 4.dp),
            ) {
                Text(
                    text = feedback,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                )
            }
        }

        when (subTab) {
            0 -> GroupsScreen(
                onFetchGroups = onFetchGroups,
                onSelectMember = onSelectMember,
                onResetAuto = onResetAuto,
                onProbeGroup = onProbeGroup,
                onProbeOutbound = onProbeOutbound,
                windowSizeClass = windowSizeClass,
                contentPadding = PaddingValues(top = 6.dp, bottom = bottomPad),
                running = running,
                onOpenOverview = onOpenOverview,
                workspaceState = workspaceState,
                onAddGroup = { editingGroupId = null; showGroupEditor = true },
                onEditGroup = { grp -> editingGroupId = grp.id; showGroupEditor = true },
                onDeleteGroup = { gid -> scope.launch { feedback = workspaceActions.onDeleteGroup(gid) } },
                onSelectStandbyTarget = { gid, tid ->
                    scope.launch { feedback = workspaceActions.onSelectGroupTarget(gid, tid) }
                },
                onFeedback = { feedback = it },
                modifier = Modifier.weight(1f),
            )

            1 -> {
                val listState = rememberLazyListState()
                LazyColumn(
                    state = listState,
                    modifier = Modifier.weight(1f).fillMaxSize(),
                    contentPadding = PaddingValues(start = startPad, end = endPad, top = 6.dp, bottom = bottomPad + 20.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    outboundsPillarItems(
                        state = workspaceState,
                        actions = workspaceActions,
                        scope = scope,
                        context = context,
                        selectedSubTab = selectedSubFilter,
                        onSelectSubTab = { selectedSubFilter = it },
                        searchQuery = searchQuery,
                        onSearchChange = { searchQuery = it },
                        sortMode = sortMode,
                        onCycleSort = {
                            sortMode = when (sortMode) {
                                "default" -> "latency"
                                "latency" -> "name"
                                "name" -> "protocol"
                                else -> "default"
                            }
                        },
                        outboundLatencies = liveLatencies,
                        isProbing = probe.running,
                        probeProgress = probe.progress,
                        onProbeAll = {
                            if (probe.running) {
                                probe.cancel()
                                feedback = "已取消测速"
                            } else if (running) probe.start(scope) {
                                val liveGroups = onFetchGroups()
                                currentCoroutineContext().ensureActive()
                                if (liveGroups == null) {
                                    feedback = "策略组刷新失败"
                                    return@start
                                }
                                val automatic = liveGroups.firstOrNull {
                                    !it.mode.equals("selector", true) && !it.mode.equals("select", true)
                                }
                                if (automatic != null) {
                                    val ok = onProbeGroup(automatic.tag)
                                    currentCoroutineContext().ensureActive()
                                    val fresh = if (ok) onFetchGroups() else null
                                    currentCoroutineContext().ensureActive()
                                    if (fresh != null) liveLatencies = deriveLiveLatencies(fresh)
                                    feedback = when {
                                        !ok -> "测速失败"
                                        fresh == null -> "测速结果刷新失败"
                                        else -> "测速完成"
                                    }
                                } else if (onProbeOutbound != null) {
                                    val tags = liveGroups.asSequence().flatMap { it.members.asSequence() }
                                        .map { it.name }.distinct().take(PROBE_BATCH_LIMIT).toList()
                                    val result = measure(tags, onProbeOutbound)
                                    liveLatencies = liveLatencies + result.mapValues { it.value.second }
                                    feedback = if (result.isEmpty()) "测速失败" else "测速完成 (${result.size}/${tags.size})"
                                } else feedback = "无可测速组"
                            } else feedback = "请先连接"
                        },
                        onCreateOutbound = { editingOutboundId = null; showOutboundEditor = true },
                        onEditOutbound = { ob -> editingOutboundId = ob.id; showOutboundEditor = true },
                        onImportClipboard = {
                            val clip = context.getSystemService(ClipboardManager::class.java)
                                ?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
                            if (clip.isEmpty()) {
                                feedback = "剪贴板为空"
                            } else {
                                scope.launch { feedback = workspaceActions.onImportShareUri(clip) }
                            }
                        },
                        onFeedback = { feedback = it },
                    )
                }
            }

            else -> {
                val subListState = rememberLazyListState()
                LazyColumn(
                    state = subListState,
                    modifier = Modifier.weight(1f).fillMaxSize(),
                    contentPadding = PaddingValues(start = startPad, end = endPad, top = 6.dp, bottom = bottomPad + 20.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    item(key = "subscriptions_pane", contentType = "subscriptions_pane") {
                        SubscriptionsPane(
                            state = workspaceState,
                            actions = workspaceActions,
                            onFeedback = { feedback = it },
                        )
                    }
                }
            }
        }
    }

    if (showOutboundEditor) {
        ProfileEditorSheet(
            editingOutbound = editingOutbound,
            defaultSubId = selectedSubFilter,
            workspaceState = workspaceState,
            workspaceActions = workspaceActions,
            onFeedback = { feedback = it },
            onDismiss = { showOutboundEditor = false },
        )
    }

    if (showGroupEditor) {
        GroupEditorSheet(
            editingGroup = editingGroup,
            workspaceState = workspaceState,
            workspaceActions = workspaceActions,
            onFeedback = { feedback = it },
            onDismiss = { showGroupEditor = false },
        )
    }
}
