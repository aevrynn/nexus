package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.material3.SheetValue
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.retain.retain
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.R
import org.nexus.android.bridge.workspace.WorkspaceDocument
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

data class TargetPickerOption(
    val id: String,
    val label: String,
    val badge: String = "",
    val subtitle: String = "",
)

private fun List<TargetPickerOption>.matching(query: String): List<TargetPickerOption> {
    val text = query.trim()
    if (text.isEmpty()) return this
    return filter {
        it.label.contains(text, ignoreCase = true) || it.badge.contains(text, ignoreCase = true) ||
            it.subtitle.contains(text, ignoreCase = true)
    }
}

internal fun buildRoutingTargetOptions(doc: WorkspaceDocument): List<TargetPickerOption> = buildList {
    add(TargetPickerOption("direct", "直连", "直连"))
    add(TargetPickerOption("block", "拦截", "拦截"))
    doc.groups.forEach { g ->
        add(TargetPickerOption(g.id, formatCanonicalGroupLabel(g.tag, g.displayName), formatGroupModeLabel(g.mode)))
    }
    doc.outbounds.forEach { ob ->
        add(
            TargetPickerOption(
                id = ob.id,
                label = ob.displayName,
                badge = shortOutboundBadge(ob),
                subtitle = shortOutboundEndpoint(ob),
            ),
        )
    }
}

internal fun buildLeafDetourOptions(
    doc: WorkspaceDocument,
    excludeOutboundId: String = "",
    english: Boolean = false,
): List<TargetPickerOption> = buildList {
    add(TargetPickerOption("", if (english) "None" else "无前置"))
    doc.outbounds.forEach { ob ->
        if (ob.id != excludeOutboundId && !doc.hasDetourCycle(excludeOutboundId, ob.id)) {
            add(
                TargetPickerOption(
                    id = ob.id,
                    label = ob.displayName,
                    badge = shortOutboundBadge(ob),
                    subtitle = shortOutboundEndpoint(ob),
                ),
            )
        }
    }
}

internal fun buildGroupMemberOptions(
    doc: WorkspaceDocument,
    excludeGroupId: String = "",
): List<TargetPickerOption> = buildList {
    doc.groups.filter { it.id != excludeGroupId }.forEach { g ->
        add(TargetPickerOption(g.id, formatCanonicalGroupLabel(g.tag, g.displayName), formatGroupModeLabel(g.mode)))
    }
    doc.outbounds.forEach { ob ->
        add(
            TargetPickerOption(
                id = ob.id,
                label = ob.displayName,
                badge = shortOutboundBadge(ob),
                subtitle = shortOutboundEndpoint(ob),
            ),
        )
    }
    add(TargetPickerOption("direct", "直连", "直连"))
    add(TargetPickerOption("block", "拦截", "拦截"))
}

@Composable
internal fun PickerTriggerRow(
    label: String,
    valueText: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(10.dp),
        color = ext.wellSurface,
        border = BorderStroke(0.75.dp, ext.hairline),
        modifier = modifier.fillMaxWidth().minimumInteractiveComponentSize().heightIn(min = 48.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(label, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(
                text = valueText,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            Icon(painterResource(R.drawable.ic_chevron_right), null, tint = ext.muted, modifier = Modifier.size(16.dp))
        }
    }
}

/**
 * Virtualized `LazyColumn` single-target picker modal (scales smoothly to 5,000+ nodes).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun SingleTargetPickerModal(
    title: String,
    options: List<TargetPickerOption>,
    selectedId: String,
    onSelect: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val ext = NexusTheme.colors
    val primary = MaterialTheme.colorScheme.primary
    val sheetState = rememberBottomSheetState(initialValue = SheetValue.Hidden, enabledValues = setOf(SheetValue.Hidden, SheetValue.Expanded))
    var query by rememberSaveable { mutableStateOf("") }
    val filtered = remember(options, query) { options.matching(query) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
        containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().imePadding().padding(horizontal = 16.dp).padding(bottom = 20.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                IconButton(onClick = onDismiss) {
                    Icon(painterResource(R.drawable.ic_close), nxT("关闭", "Close"), Modifier.size(20.dp))
                }
            }
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text(nxT("搜索", "Search")) },
                leadingIcon = { Icon(painterResource(R.drawable.ic_search), null, Modifier.size(18.dp)) },
                singleLine = true,
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth(),
            )
            LazyColumn(
                modifier = Modifier.fillMaxWidth().weight(1f, fill = false).heightIn(max = 380.dp),
                contentPadding = PaddingValues(vertical = 4.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                items(
                    items = filtered,
                    key = { it.id.ifEmpty { "__none__" } },
                    contentType = { "single_target_option" },
                ) { opt ->
                    val active = opt.id == selectedId
                    Surface(
                        onClick = { onSelect(opt.id); onDismiss() },
                        shape = RoundedCornerShape(10.dp),
                        color = if (active) primary.copy(alpha = if (ext.isDark) 0.18f else 0.10f) else ext.wellSurface,
                        border = BorderStroke(1.dp, if (active) primary else ext.hairline),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(opt.label, style = MaterialTheme.typography.bodyMedium, fontWeight = if (active) FontWeight.Bold else FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                if (opt.subtitle.isNotBlank()) {
                                    Text(opt.subtitle, style = NexusNumericStyles.monoBadge, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                            }
                            if (opt.badge.isNotBlank()) {
                                StatusPill(opt.badge, ext.insetSurface, MaterialTheme.colorScheme.onSurfaceVariant, mono = opt.badge.all { it.code < 128 })
                            }
                            if (active) {
                                Icon(painterResource(R.drawable.ic_check), null, tint = primary, modifier = Modifier.size(16.dp))
                            }
                        }
                    }
                }
            }
        }
    }
}

/**
 * Virtualized `LazyColumn` multi-target picker modal for policy group static members.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun MultiTargetPickerModal(
    title: String,
    options: List<TargetPickerOption>,
    selectedIds: List<String>,
    onConfirm: (List<String>) -> Unit,
    onDismiss: () -> Unit,
) {
    val ext = NexusTheme.colors
    val sheetState = rememberBottomSheetState(initialValue = SheetValue.Hidden, enabledValues = setOf(SheetValue.Hidden, SheetValue.Expanded))
    var query by rememberSaveable { mutableStateOf("") }
    var picked by retain(selectedIds) { mutableStateOf(selectedIds) }
    val pickedSet = remember(picked) { picked.toSet() }
    val filtered = remember(options, query) { options.matching(query) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
        containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().imePadding().padding(horizontal = 16.dp).padding(bottom = 20.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text("$title (${picked.size})", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                IconButton(onClick = onDismiss) {
                    Icon(painterResource(R.drawable.ic_close), nxT("关闭", "Close"), Modifier.size(20.dp))
                }
            }
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text(nxT("搜索", "Search")) },
                leadingIcon = { Icon(painterResource(R.drawable.ic_search), null, Modifier.size(18.dp)) },
                singleLine = true,
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth(),
            )
            LazyColumn(
                modifier = Modifier.fillMaxWidth().weight(1f, fill = false).heightIn(max = 360.dp),
                contentPadding = PaddingValues(vertical = 4.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                items(
                    items = filtered,
                    key = { it.id },
                    contentType = { "multi_target_option" },
                ) { opt ->
                    val checked = opt.id in pickedSet
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = ext.wellSurface,
                        border = BorderStroke(1.dp, if (checked) MaterialTheme.colorScheme.primary else ext.hairline),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .toggleable(
                                    value = checked,
                                    role = Role.Checkbox,
                                    onValueChange = { next ->
                                        picked = if (next) (picked + opt.id).distinct() else picked.filterNot { it == opt.id }
                                    },
                                )
                                .padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = null,
                            )
                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(opt.label, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                if (opt.subtitle.isNotBlank()) {
                                    Text(opt.subtitle, style = NexusNumericStyles.monoBadge, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                            }
                            if (opt.badge.isNotBlank()) {
                                StatusPill(opt.badge, ext.insetSurface, MaterialTheme.colorScheme.onSurfaceVariant, mono = opt.badge.all { it.code < 128 })
                            }
                        }
                    }
                }
            }
            Button(
                onClick = { onConfirm(picked); onDismiss() },
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
            ) { Text(nxT("确认 (${picked.size})", "Confirm (${picked.size})"), fontWeight = FontWeight.Bold) }
        }
    }
}
