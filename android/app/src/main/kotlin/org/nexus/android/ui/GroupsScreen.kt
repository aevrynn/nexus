package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.grid.rememberLazyGridState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import org.nexus.android.R
import org.nexus.android.bridge.ipc.OutboundGroupSnapshot
import org.nexus.android.bridge.ipc.OutboundProbeResult
import org.nexus.android.bridge.workspace.WorkspaceDefaults
import org.nexus.android.bridge.workspace.WorkspaceGroup
import org.nexus.android.ui.theme.NexusTheme

@Composable
fun GroupsScreen(
    onFetchGroups: suspend () -> List<OutboundGroupSnapshot>?,
    onSelectMember: suspend (group: String, member: String) -> Boolean,
    onResetAuto: suspend (group: String) -> Boolean,
    onProbeGroup: suspend (group: String) -> Boolean,
    onProbeOutbound: (suspend (outboundTag: String) -> OutboundProbeResult)? = null,
    windowSizeClass: NexusWindowSizeClass,
    contentPadding: PaddingValues,
    running: Boolean = true,
    onOpenOverview: (() -> Unit)? = null,
    workspaceState: WorkspaceUiState? = null,
    onAddGroup: (() -> Unit)? = null,
    onEditGroup: ((WorkspaceGroup) -> Unit)? = null,
    onDeleteGroup: ((String) -> Unit)? = null,
    onSelectStandbyTarget: ((groupId: String, targetId: String) -> Unit)? = null,
    onFeedback: ((String) -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    val scope = rememberCoroutineScope()
    val haptic = LocalHapticFeedback.current
    val layoutDirection = LocalLayoutDirection.current
    val railListState = rememberLazyListState()
    val memberGridState = rememberLazyGridState()

    var loadFailed by remember(running) { mutableStateOf(false) }
    val refreshLock = remember(running) { kotlinx.coroutines.sync.Mutex() }
    var groups by remember(running) { mutableStateOf<List<OutboundGroupSnapshot>>(emptyList()) }
    var selectedTag by rememberSaveable { mutableStateOf("") }
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var sortMode by rememberSaveable { mutableStateOf(GROUPS_SORT_DEFAULT) }
    var hideTimeout by rememberSaveable { mutableStateOf(false) }
    var probingGroup by remember(running) { mutableStateOf<String?>(null) }
    var probingMembers by remember { mutableStateOf<Set<String>>(emptySet()) }
    var feedback by remember { mutableStateOf("") }

    fun emitFeedback(msg: String) {
        if (onFeedback != null) onFeedback(msg) else feedback = msg
    }

    suspend fun reload() = refreshLock.withLock {
        if (!running) return@withLock
        val loaded = onFetchGroups()
        loadFailed = loaded == null
        if (loaded == null) {
            if (groups.isNotEmpty()) emitFeedback("策略组刷新失败，已保留上次结果")
            return@withLock
        }
        groups = loaded
        if (selectedTag.isEmpty() || loaded.none { it.tag == selectedTag }) {
            selectedTag = loaded.firstOrNull()?.tag.orEmpty()
        }
    }

    LaunchedEffect(running) { reload() }

    val activeGroup = groups.firstOrNull { it.tag == selectedTag }
    val matchingWorkspaceGroup = remember(activeGroup, workspaceState?.document?.groups) {
        val tag = activeGroup?.tag ?: return@remember null
        workspaceState?.document?.groups?.firstOrNull { it.tag == tag || it.id == tag }
    }
    val filteredMembers = remember(activeGroup?.members, searchQuery, sortMode, hideTimeout) {
        visibleMembers(activeGroup?.members.orEmpty(), searchQuery, sortMode, hideTimeout)
    }
    val probeVisible = activeGroup?.mode?.let { it.equals("selector", true) || it.equals("select", true) } == true
    val isProbing = probingGroup != null && probingGroup == selectedTag
    LaunchedEffect(selectedTag, searchQuery, sortMode, hideTimeout) {
        memberGridState.scrollToItem(0)
    }

    val isExpanded = windowSizeClass == NexusWindowSizeClass.EXPANDED
    val startPad = contentPadding.calculateStartPadding(layoutDirection) + 16.dp
    val endPad = contentPadding.calculateEndPadding(layoutDirection) + 16.dp
    val topPad = contentPadding.calculateTopPadding()
    val bottomPad = contentPadding.calculateBottomPadding()

    if (groups.isEmpty()) {
        val docGroups = workspaceState?.document?.groups.orEmpty()
        if (!loadFailed && workspaceState != null && docGroups.isNotEmpty()) {
            StandbyGroupsList(
                workspaceState = workspaceState,
                contentPadding = PaddingValues(start = startPad, end = endPad, top = topPad, bottom = bottomPad),
                onAddGroup = onAddGroup,
                onEditGroup = onEditGroup,
                onDeleteGroup = onDeleteGroup,
                onSelectTarget = onSelectStandbyTarget,
                modifier = modifier,
            )
            return
        }
        val openOverview = if (!running) onOpenOverview else null
        Box(
            modifier = modifier
                .fillMaxSize()
                .consumeWindowInsets(contentPadding)
                .padding(top = topPad, bottom = bottomPad, start = startPad, end = endPad),
        ) {
            EmptyStateCard(
                title = if (loadFailed) "策略组加载失败" else if (openOverview != null) "未连接" else "暂无策略组",
                iconRes = R.drawable.ic_nav_groups,
                actionLabel = if (openOverview != null) "前往连接" else "刷新",
                onAction = {
                    if (openOverview != null) openOverview() else scope.launch { reload() }
                },
            )
        }
        return
    }

    Box(
        modifier = modifier
            .fillMaxSize()
            .consumeWindowInsets(contentPadding)
            .imePadding(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(start = startPad, end = endPad),
            horizontalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            if (isExpanded && groups.size > 1) {
                LazyColumn(
                    state = railListState,
                    modifier = Modifier.width(248.dp).fillMaxHeight(),
                    contentPadding = PaddingValues(top = topPad, bottom = bottomPad),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    item(key = "rail_header", contentType = "header") {
                        Text(
                            text = "策略组 (${groups.size})",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp),
                        )
                    }
                    items(items = groups, key = { it.tag }, contentType = { "group_rail_item" }) { group ->
                        GroupRailCard(
                            group = group,
                            selected = group.tag == selectedTag,
                            onClick = {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                selectedTag = group.tag
                            },
                        )
                    }
                }
            }

            Column(
                modifier = Modifier.weight(1f).fillMaxHeight().padding(top = topPad),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (!isExpanded && groups.size > 1) {
                    GroupChipRow(
                        groups = groups,
                        selectedTag = selectedTag,
                        onSelectTag = { selectedTag = it },
                    )
                }

                if (activeGroup != null) {
                    GroupSummaryStrip(group = activeGroup, isProbing = isProbing)
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedTextField(
                        value = searchQuery,
                        onValueChange = { searchQuery = it },
                        placeholder = { Text(nxT("搜索节点", "Find node"), maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        shape = RoundedCornerShape(10.dp),
                        leadingIcon = { Icon(painterResource(R.drawable.ic_search), null, Modifier.size(18.dp)) },
                        trailingIcon = {
                            if (searchQuery.isNotEmpty()) {
                                IconButton(onClick = { searchQuery = "" }) {
                                    Icon(painterResource(R.drawable.ic_close), "清除", Modifier.size(18.dp))
                                }
                            }
                        },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    if (matchingWorkspaceGroup != null && onEditGroup != null) {
                        FilledTonalIconButton(onClick = { onEditGroup(matchingWorkspaceGroup) }) {
                            Icon(painterResource(R.drawable.ic_edit), "编辑组", Modifier.size(18.dp))
                        }
                    }
                    if (onAddGroup != null) {
                        FilledTonalIconButton(onClick = onAddGroup) {
                            Icon(painterResource(R.drawable.ic_add), "新建组", Modifier.size(18.dp))
                        }
                    }
                    FilledTonalIconButton(onClick = { scope.launch { reload() } }) {
                        Icon(painterResource(R.drawable.ic_refresh), "刷新", Modifier.size(18.dp))
                    }
                }

                GroupFilterToolbar(
                    sortMode = sortMode,
                    hideTimeout = hideTimeout,
                    showResetAuto = activeGroup?.manualOverride == true,
                    isProbing = isProbing,
                    probeCount = if (probeVisible) filteredMembers.size else null,
                    probeEnabled = probingGroup == null && filteredMembers.isNotEmpty(),
                    onProbeGroup = if (activeGroup != null && (!probeVisible || onProbeOutbound != null)) {
                        {
                            if (probingGroup == null && filteredMembers.isNotEmpty()) scope.launch {
                                probingGroup = activeGroup.tag
                                try {
                                    val lbl = formatCanonicalGroupLabel(activeGroup.tag, activeGroup.displayName)
                                    if (probeVisible && onProbeOutbound != null) {
                                        emitFeedback("测速中 (${filteredMembers.size})…")
                                        val probed = probeMembersSequentially(filteredMembers, onProbeOutbound)
                                        if (probed.isNotEmpty()) {
                                            groups = applyMemberProbeMap(groups, activeGroup.tag, probed)
                                            emitFeedback("$lbl 测速完成 (${probed.size}/${filteredMembers.size})")
                                        } else emitFeedback("测速失败")
                                    } else {
                                        emitFeedback("整组测速中…")
                                        if (onProbeGroup(activeGroup.tag)) {
                                            reload()
                                            if (!loadFailed) emitFeedback("$lbl 测速完成")
                                        } else emitFeedback("未能确认测速结果")
                                    }
                                } finally {
                                    probingGroup = null
                                }
                            }
                        }
                    } else null,
                    onSortChange = { sortMode = it },
                    onToggleHideTimeout = { hideTimeout = !hideTimeout },
                    onResetAuto = {
                        val tag = activeGroup?.tag ?: return@GroupFilterToolbar
                        scope.launch {
                            val ok = onResetAuto(tag)
                            emitFeedback(if (ok) "已恢复自动" else "恢复失败")
                            reload()
                        }
                    },
                )

                if (onFeedback == null && feedback.isNotEmpty()) {
                    val ext = NexusTheme.colors
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = ext.wellSurface,
                        border = BorderStroke(0.75.dp, ext.hairline),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = feedback,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
                        )
                    }
                }

                if (filteredMembers.isEmpty()) {
                    EmptyStateCard(
                        title = if (activeGroup?.members.isNullOrEmpty()) nxT("暂无节点", "No nodes") else nxT("无匹配节点", "No matches"),
                        iconRes = R.drawable.ic_nav_groups,
                        actionLabel = if (searchQuery.isNotEmpty() || hideTimeout) nxT("清除筛选", "Clear filters") else null,
                        onAction = if (searchQuery.isNotEmpty() || hideTimeout) {
                            { searchQuery = ""; hideTimeout = false }
                        } else null,
                    )
                } else {
                    val largeFont = LocalDensity.current.fontScale >= 1.5f
                    val gridCells = when (windowSizeClass) {
                        NexusWindowSizeClass.COMPACT -> GridCells.Fixed(if (largeFont) 1 else 2)
                        NexusWindowSizeClass.MEDIUM -> GridCells.Fixed(if (largeFont) 1 else 2)
                        NexusWindowSizeClass.EXPANDED -> GridCells.Adaptive(minSize = if (largeFont) 240.dp else 196.dp)
                    }
                    LazyVerticalGrid(
                        state = memberGridState,
                        columns = gridCells,
                        modifier = Modifier.weight(1f).fillMaxWidth(),
                        contentPadding = PaddingValues(bottom = bottomPad + 16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        items(
                            items = filteredMembers,
                            key = { "${activeGroup?.tag.orEmpty()}:${it.name}" },
                            contentType = { "member_card" },
                        ) { member ->
                            val probingThis = member.name in probingMembers
                            GroupMemberCard(
                                member = member,
                                isProbing = probingThis,
                                onSelect = {
                                    val g = activeGroup?.tag ?: return@GroupMemberCard
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    scope.launch {
                                        val ok = onSelectMember(g, member.name)
                                        emitFeedback(if (ok) "已切换 ${member.label}" else "切换失败")
                                        reload()
                                    }
                                },
                                onProbe = if (onProbeOutbound != null) {
                                    {
                                        if (member.name !in probingMembers) {
                                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                            scope.launch {
                                                probingMembers = probingMembers + member.name
                                                try {
                                                    val res = onProbeOutbound(member.name)
                                                    if (res.ok) {
                                                        val fail = isLatencyFailed(res.latencyMs, res.state)
                                                        val nextMs = if (fail) 0L else res.latencyMs
                                                        groups = applyMemberProbeMap(groups, activeGroup?.tag.orEmpty(), mapOf(member.name to (res.state to nextMs)))
                                                        val stateLabel = when (res.state.trim().lowercase()) {
                                                            "healthy", "ok", "up" -> "可用"
                                                            "timeout" -> "超时"
                                                            else -> "不可用"
                                                        }
                                                        emitFeedback(if (nextMs > 0L) "${member.label} $nextMs ms" else "${member.label} $stateLabel")
                                                    } else emitFeedback("${member.label} 测速失败")
                                                } finally {
                                                    probingMembers = probingMembers - member.name
                                                }
                                            }
                                        }
                                    }
                                } else null,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun StandbyGroupsList(
    workspaceState: WorkspaceUiState,
    contentPadding: PaddingValues,
    onAddGroup: (() -> Unit)?,
    onEditGroup: ((WorkspaceGroup) -> Unit)?,
    onDeleteGroup: ((String) -> Unit)?,
    onSelectTarget: ((groupId: String, targetId: String) -> Unit)?,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    var pickingForGroupId by rememberSaveable { mutableStateOf<String?>(null) }
    val pickingForGroup = remember(pickingForGroupId, workspaceState.document.groups) {
        pickingForGroupId?.let { id -> workspaceState.document.groups.firstOrNull { it.id == id } }
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = contentPadding,
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        if (onAddGroup != null) {
            item(key = "standby_groups_bar", contentType = "standby_groups_bar") {
                Button(
                    onClick = onAddGroup,
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                ) {
                    Icon(painterResource(R.drawable.ic_add), null, Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("新建策略组", fontWeight = FontWeight.Bold)
                }
            }
        }
        items(
            items = workspaceState.document.groups,
            key = { it.id },
            contentType = { "standby_group_card" },
        ) { grp ->
            val selectedLabel = grp.selectedTarget.takeIf { it.isNotBlank() }
                ?.let { workspaceState.document.resolveTargetName(it) }
                ?: "自动"
            OpticalCard(cornerRadius = 16.dp) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        val groupTitle = formatCanonicalGroupLabel(grp.tag, grp.displayName)
                        Text(groupTitle, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                        StatusPill(formatGroupModeLabel(grp.mode), ext.wellSurface, MaterialTheme.colorScheme.onSurfaceVariant)
                        if (onEditGroup != null) {
                            IconButton(onClick = { onEditGroup(grp) }) {
                                Icon(painterResource(R.drawable.ic_edit), "编辑", tint = ext.muted, modifier = Modifier.size(18.dp))
                            }
                        }
                        if (onDeleteGroup != null && grp.id != WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID) {
                            IconButton(onClick = { onDeleteGroup(grp.id) }) {
                                Icon(painterResource(R.drawable.ic_delete), "删除", tint = ext.muted, modifier = Modifier.size(18.dp))
                            }
                        }
                    }
                    if (onSelectTarget != null) {
                        PickerTriggerRow(
                            label = "当前出口",
                            valueText = selectedLabel,
                            onClick = { pickingForGroupId = grp.id },
                        )
                    }
                }
            }
        }
    }

    pickingForGroup?.let { grp ->
        SingleTargetPickerModal(
            title = formatCanonicalGroupLabel(grp.tag, grp.displayName),
            options = remember(workspaceState.document, grp.id) {
                buildGroupMemberOptions(workspaceState.document, excludeGroupId = grp.id)
            },
            selectedId = grp.selectedTarget,
            onSelect = { targetId -> onSelectTarget?.invoke(grp.id, targetId) },
            onDismiss = { pickingForGroupId = null },
        )
    }
}
