package org.nexus.android.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import org.nexus.android.R
import org.nexus.android.bridge.ipc.OutboundGroupSnapshot
import org.nexus.android.bridge.workspace.OutboundKind
import org.nexus.android.bridge.workspace.WorkspaceDefaults
import org.nexus.android.bridge.workspace.WorkspaceOutbound
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

internal fun deriveLiveLatencies(groups: List<OutboundGroupSnapshot>): Map<String, Long> =
    buildMap {
        groups.forEach { g ->
            g.members.forEach { m ->
                if (m.latencyMs > 0L) {
                    put(m.name, m.latencyMs)
                    if (m.displayName.isNotBlank()) put(m.displayName, m.latencyMs)
                }
            }
        }
    }

@Composable
internal fun OutboundKindBadge(outbound: WorkspaceOutbound, modifier: Modifier = Modifier) {
    val ext = NexusTheme.colors
    val badge = shortOutboundBadge(outbound)
    val (bg, fg) = when (outbound.kind) {
        OutboundKind.PROTOCOL -> ext.telemetryDownloadContainer to ext.telemetryDownload
        OutboundKind.CUSTOM_KDL -> ext.warningContainer to ext.warning
    }
    StatusPill(text = badge, containerColor = bg, contentColor = fg, mono = true, modifier = modifier)
}

private fun isEndpointOutbound(ob: WorkspaceOutbound): Boolean =
    ob.node.protocol.lowercase() in setOf("wireguard", "tailscale", "openvpn", "openvpn-client", "openconnect", "masque-client")

internal fun filterAndSortOutbounds(
    outbounds: List<WorkspaceOutbound>,
    selectedSubTab: String,
    knownSubIds: Set<String>,
    searchQuery: String,
    sortMode: String,
    latencies: Map<String, Long> = emptyMap(),
): List<WorkspaceOutbound> {
    val q = searchQuery.trim().lowercase()
    val filtered = outbounds.filter { ob ->
        val effSub = ob.subscriptionId.ifBlank { "manual" }
        val subOk = when (selectedSubTab) {
            "", "all" -> true
            "manual" -> effSub == "manual" || effSub !in knownSubIds
            "endpoints" -> isEndpointOutbound(ob)
            else -> effSub == selectedSubTab
        }
        if (!subOk) return@filter false
        if (q.isEmpty()) return@filter true
        val hay = buildString {
            append(ob.name).append(' ').append(shortOutboundBadge(ob))
            if (ob.kind == OutboundKind.PROTOCOL) {
                append(' ').append(ob.node.server).append(':').append(ob.node.port)
            }
        }.lowercase()
        hay.contains(q)
    }
    val pinnedFirst = compareByDescending<WorkspaceOutbound> { it.pinned }
    return when (sortMode) {
        "latency" -> filtered.sortedWith(
            pinnedFirst.thenBy { ob ->
                latencies[ob.tag]?.takeIf { it > 0L }
                    ?: latencies[ob.id]?.takeIf { it > 0L }
                    ?: latencies[ob.name]?.takeIf { it > 0L }
                    ?: Long.MAX_VALUE
            },
        )
        "name" -> filtered.sortedWith(pinnedFirst.thenBy { it.displayName.lowercase() })
        "protocol" -> filtered.sortedWith(pinnedFirst.thenBy { shortOutboundBadge(it) })
        else -> filtered.sortedWith(pinnedFirst.thenBy { it.sortOrder })
    }
}

/**
 * Virtualized `LazyListScope` emitter for the Nodes sub-tab (Workspace v2 leaf outbounds).
 */
internal fun LazyListScope.outboundsPillarItems(
    state: WorkspaceUiState,
    actions: WorkspaceUiActions,
    scope: CoroutineScope,
    context: Context,
    selectedSubTab: String,
    onSelectSubTab: (String) -> Unit,
    searchQuery: String,
    onSearchChange: (String) -> Unit,
    sortMode: String,
    onCycleSort: () -> Unit,
    outboundLatencies: Map<String, Long> = emptyMap(),
    isProbing: Boolean = false,
    probeProgress: String = "",
    onProbeAll: () -> Unit = {},
    onCreateOutbound: () -> Unit,
    onEditOutbound: (WorkspaceOutbound) -> Unit,
    onImportClipboard: () -> Unit,
    onFeedback: (String) -> Unit,
) {
    val doc = state.document
    val knownSubIds = doc.subscriptions.map { it.id }.toSet()
    val subNames = doc.subscriptions.associate { it.id to it.displayName }
    val filtered = filterAndSortOutbounds(doc.outbounds, selectedSubTab, knownSubIds, searchQuery, sortMode, outboundLatencies)
    val activeTargetId = state.activeSelectedTargetId

    item(key = "nodes_console_toolbar", contentType = "nodes_header") {
        NodesToolbarCard(
            state = state,
            selectedSubTab = selectedSubTab,
            onSelectSubTab = onSelectSubTab,
            searchQuery = searchQuery,
            onSearchChange = onSearchChange,
            sortMode = sortMode,
            onCycleSort = onCycleSort,
            isProbing = isProbing,
            probeProgress = probeProgress,
            onProbeAll = onProbeAll,
            onCreateOutbound = onCreateOutbound,
            onImportClipboard = onImportClipboard,
            onRefreshSubs = {
                scope.launch {
                    val msg = if (selectedSubTab != "all" && selectedSubTab != "manual" && selectedSubTab in knownSubIds) {
                        actions.onRefreshSubscription(selectedSubTab)
                    } else {
                        actions.onRefreshAllSubscriptions()
                    }
                    onFeedback(msg)
                }
            },
        )
    }

    if (filtered.isEmpty()) {
        item(key = "nodes_empty", contentType = "empty") {
            EmptyStateCard(
                title = "暂无出站",
                iconRes = R.drawable.ic_nav_groups,
                actionLabel = "新建出站",
                onAction = onCreateOutbound,
            )
        }
    } else {
        items(
            items = filtered,
            key = { it.id },
            contentType = { "outbound_item" },
        ) { outbound ->
            val rtt = outboundLatencies[outbound.tag]
                ?: outboundLatencies[outbound.id]
                ?: outboundLatencies[outbound.name]
                ?: -1L
            val detourName = outbound.detourTarget.takeIf { it.isNotBlank() }
                ?.let { formatCanonicalGroupLabel(it, doc.resolveTargetName(it)) }
                .orEmpty()
            OutboundListRow(
                outbound = outbound,
                subLabel = subNames[outbound.subscriptionId].orEmpty(),
                detourLabel = detourName,
                latencyMs = rtt,
                active = outbound.id == activeTargetId || outbound.tag == activeTargetId,
                onSelect = {
                    scope.launch {
                        onFeedback(actions.onSelectGroupTarget(WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID, outbound.id))
                    }
                },
                onEdit = { onEditOutbound(outbound) },
                onTogglePin = { scope.launch { onFeedback(actions.onToggleOutboundPin(outbound.id)) } },
                onExportShare = {
                    scope.launch {
                        val (uri, note) = actions.onExportShareUri(outbound.id)
                        if (!uri.isNullOrBlank()) {
                            context.getSystemService(ClipboardManager::class.java)
                                ?.setPrimaryClip(ClipData.newPlainText("nexus-share", uri))
                        }
                        onFeedback(note)
                    }
                },
                onDelete = { scope.launch { onFeedback(actions.onDeleteOutbound(outbound.id)) } },
            )
        }
    }
}

@Composable
private fun NodesToolbarCard(
    state: WorkspaceUiState,
    selectedSubTab: String,
    onSelectSubTab: (String) -> Unit,
    searchQuery: String,
    onSearchChange: (String) -> Unit,
    sortMode: String,
    onCycleSort: () -> Unit,
    isProbing: Boolean,
    probeProgress: String,
    onProbeAll: () -> Unit,
    onCreateOutbound: () -> Unit,
    onImportClipboard: () -> Unit,
    onRefreshSubs: () -> Unit,
) {
    val doc = state.document
    val knownSubIds = remember(doc.subscriptions) { doc.subscriptions.map { it.id }.toSet() }
    val subCounts = remember(doc.outbounds) { doc.outbounds.groupingBy { it.subscriptionId }.eachCount() }
    val manualCount = remember(doc.outbounds, knownSubIds) {
        doc.outbounds.count { it.subscriptionId.isBlank() || it.subscriptionId !in knownSubIds }
    }
    val endpointCount = remember(doc.outbounds) { doc.outbounds.count(::isEndpointOutbound) }
    val sortLabel = when (sortMode) {
        "latency" -> "按延迟"
        "name" -> "按名称"
        "protocol" -> "按协议"
        else -> "默认排序"
    }

    OpticalCard(cornerRadius = 16.dp) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = onSearchChange,
                    placeholder = { Text("搜索出站…", maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    shape = RoundedCornerShape(10.dp),
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                EditorChoiceChip(if (isProbing) "取消 $probeProgress".trimEnd() else "测速", selected = isProbing, onClick = onProbeAll)
                EditorChoiceChip(sortLabel, selected = sortMode != "default", onClick = onCycleSort)
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = onCreateOutbound,
                    shape = RoundedCornerShape(10.dp),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Icon(painterResource(R.drawable.ic_add), null, Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("新建出站", fontWeight = FontWeight.Bold, maxLines = 1)
                }
                FilledTonalButton(
                    onClick = onImportClipboard,
                    shape = RoundedCornerShape(10.dp),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Icon(painterResource(R.drawable.ic_paste), null, Modifier.size(15.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("剪贴板导入", maxLines = 1)
                }
                if (doc.subscriptions.isNotEmpty()) {
                    OutlinedButton(
                        enabled = !state.isRefreshingSub,
                        onClick = onRefreshSubs,
                        shape = RoundedCornerShape(10.dp),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                        modifier = Modifier.heightIn(min = 48.dp),
                    ) {
                        Icon(painterResource(R.drawable.ic_refresh), "更新订阅", Modifier.size(16.dp))
                    }
                }
            }

            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                EditorChoiceChip("全部 (${doc.outbounds.size})", selected = selectedSubTab == "all" || selectedSubTab.isEmpty()) { onSelectSubTab("all") }
                EditorChoiceChip("手动 ($manualCount)", selected = selectedSubTab == "manual") { onSelectSubTab("manual") }
                EditorChoiceChip("端点 ($endpointCount)", selected = selectedSubTab == "endpoints") { onSelectSubTab("endpoints") }
                doc.subscriptions.forEach { sub ->
                    val cnt = subCounts[sub.id] ?: 0
                    EditorChoiceChip("${sub.displayName} ($cnt)", selected = selectedSubTab == sub.id) { onSelectSubTab(sub.id) }
                }
            }
        }
    }
}

@Composable
private fun OutboundListRow(
    outbound: WorkspaceOutbound,
    subLabel: String,
    detourLabel: String,
    latencyMs: Long,
    active: Boolean,
    onSelect: () -> Unit,
    onEdit: () -> Unit,
    onTogglePin: () -> Unit,
    onExportShare: () -> Unit,
    onDelete: () -> Unit,
) {
    val ext = NexusTheme.colors
    val primary = MaterialTheme.colorScheme.primary
    val haptic = LocalHapticFeedback.current
    var menuOpen by remember { mutableStateOf(false) }

    OpticalCard(
        modifier = Modifier.fillMaxWidth(),
        cornerRadius = 12.dp,
        borderColor = if (active) primary else ext.hairline,
        borderWidth = if (active) 1.5.dp else 0.75.dp,
        accentTint = if (active) primary.copy(alpha = if (ext.isDark) 0.16f else 0.10f) else Color.Transparent,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .then(
                    if (active) {
                        Modifier.drawBehind {
                            drawRect(
                                color = primary,
                                topLeft = Offset.Zero,
                                size = Size(3.dp.toPx(), size.height),
                            )
                        }
                    } else {
                        Modifier
                    },
                )
                .padding(end = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = 52.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .clickable { haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove); onSelect() }
                    .padding(start = if (active) 15.dp else 14.dp, end = 6.dp, top = 12.dp, bottom = 12.dp),
                verticalArrangement = Arrangement.spacedBy(5.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (active) {
                        Box(
                            modifier = Modifier.size(18.dp).background(primary, CircleShape),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(painterResource(R.drawable.ic_check), null, tint = MaterialTheme.colorScheme.onPrimary, modifier = Modifier.size(11.dp))
                        }
                    }
                    Text(
                        text = outbound.displayName,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = if (active) FontWeight.Bold else FontWeight.SemiBold,
                        color = if (active) primary else MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    if (outbound.pinned) {
                        StatusPill("置顶", MaterialTheme.colorScheme.primaryContainer, MaterialTheme.colorScheme.onPrimaryContainer)
                    }
                    if (subLabel.isNotEmpty()) {
                        StatusPill(subLabel, ext.wellSurface, MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    LatencyReadoutText(latencyMs = latencyMs, state = if (latencyMs > 0L) "healthy" else "unknown")
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    OutboundKindBadge(outbound)
                    val meta = if (outbound.kind == OutboundKind.PROTOCOL) {
                        shortOutboundEndpoint(outbound)
                    } else {
                        "自定义出站"
                    }
                    Text(
                        text = meta,
                        style = NexusNumericStyles.monoBadge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    if (outbound.detourBroken) {
                        StatusPill("前置失效", ext.dangerContainer, ext.danger)
                    } else if (detourLabel.isNotEmpty()) {
                        StatusPill("前置:$detourLabel", ext.insetSurface, MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            CompactRowIconBtn(R.drawable.ic_edit, "编辑", MaterialTheme.colorScheme.onSurfaceVariant, onEdit)
            Box {
                CompactRowIconBtn(R.drawable.ic_more_vert, "更多", MaterialTheme.colorScheme.onSurfaceVariant) { menuOpen = true }
                DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                    DropdownMenuItem(
                        text = { Text(if (outbound.pinned) "取消置顶" else "置顶") },
                        onClick = { menuOpen = false; onTogglePin() },
                    )
                    DropdownMenuItem(
                        text = { Text("复制分享") },
                        leadingIcon = { Icon(painterResource(R.drawable.ic_share), null, Modifier.size(16.dp)) },
                        onClick = { menuOpen = false; onExportShare() },
                    )
                    DropdownMenuItem(
                        text = { Text("删除") },
                        leadingIcon = { Icon(painterResource(R.drawable.ic_delete), null, Modifier.size(16.dp)) },
                        onClick = { menuOpen = false; onDelete() },
                    )
                }
            }
        }
    }
}

@Composable
private fun CompactRowIconBtn(
    iconRes: Int,
    contentDesc: String,
    tint: Color,
    onClick: () -> Unit,
) {
    Box(
        modifier = Modifier
            .minimumInteractiveComponentSize()
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .size(32.dp)
                .clip(CircleShape)
                .background(NexusTheme.colors.wellSurface),
            contentAlignment = Alignment.Center,
        ) {
            Icon(painterResource(iconRes), contentDesc, tint = tint, modifier = Modifier.size(16.dp))
        }
    }
}
