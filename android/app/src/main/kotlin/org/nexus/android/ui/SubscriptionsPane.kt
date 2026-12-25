package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.retain.retain
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.nexus.android.R
import org.nexus.android.bridge.workspace.FullConfigMode
import org.nexus.android.bridge.workspace.SubscriptionItem
import org.nexus.android.bridge.workspace.SubscriptionKind
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

private val SUB_EXPIRE_FORMATTER: DateTimeFormatter = DateTimeFormatter.ISO_LOCAL_DATE
private val SUB_UPDATED_FORMATTER: DateTimeFormatter = DateTimeFormatter.ofPattern("MM-dd HH:mm")

/**
 * Workspace v2 Subscriptions Manager (Proxies -> 订阅).
 * Subscriptions are strictly subscription feeds — never labeled "Groups" / "分组".
 */
@Composable
internal fun SubscriptionsPane(
    state: WorkspaceUiState,
    actions: WorkspaceUiActions,
    onFeedback: (String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    var editingSubId by retain { mutableStateOf("") }
    var subName by retain { mutableStateOf("") }
    var subUrl by retain { mutableStateOf("") }
    var kindWire by retain { mutableStateOf(SubscriptionKind.NODE_LIST.wire) }
    var autoMin by retain { mutableStateOf("0") }
    var incRegex by retain { mutableStateOf("") }
    var excRegex by retain { mutableStateOf("") }
    var userAgent by retain { mutableStateOf("") }
    var defaultDetourId by retain { mutableStateOf("") }
    var showDetourPicker by retain { mutableStateOf(false) }

    fun resetForm() {
        editingSubId = ""; subName = ""; subUrl = ""
        kindWire = SubscriptionKind.NODE_LIST.wire
        autoMin = "0"; incRegex = ""; excRegex = ""; userAgent = ""; defaultDetourId = ""
    }

    val detourDisplay = remember(defaultDetourId, state.document) {
        if (defaultDetourId.isBlank()) "无前置" else state.document.resolveTargetName(defaultDetourId)
    }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        OpticalCard(cornerRadius = 16.dp) {
            Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = if (editingSubId.isEmpty()) "添加订阅" else "编辑订阅",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.weight(1f),
                    )
                    if (editingSubId.isNotEmpty()) {
                        OutlinedButton(
                            onClick = { resetForm() },
                            shape = RoundedCornerShape(10.dp),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                        ) { Text("取消") }
                    }
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    EditorChoiceChip("出站订阅", kindWire == SubscriptionKind.NODE_LIST.wire) { kindWire = SubscriptionKind.NODE_LIST.wire }
                    EditorChoiceChip("完整配置", kindWire == SubscriptionKind.FULL_CONFIG.wire) { kindWire = SubscriptionKind.FULL_CONFIG.wire }
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(subName, { subName = it }, label = { Text("名称") }, shape = RoundedCornerShape(10.dp), singleLine = true, modifier = Modifier.weight(0.38f))
                    OutlinedTextField(subUrl, { subUrl = it }, label = { Text("订阅链接") }, shape = RoundedCornerShape(10.dp), singleLine = true, modifier = Modifier.weight(0.62f))
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(incRegex, { incRegex = it }, label = { Text("包含正则") }, shape = RoundedCornerShape(10.dp), singleLine = true, modifier = Modifier.weight(0.36f))
                    OutlinedTextField(excRegex, { excRegex = it }, label = { Text("排除正则") }, shape = RoundedCornerShape(10.dp), singleLine = true, modifier = Modifier.weight(0.36f))
                    OutlinedTextField(autoMin, { autoMin = it.filter(Char::isDigit) }, label = { Text("更新间隔 (分)") }, shape = RoundedCornerShape(10.dp), singleLine = true, modifier = Modifier.weight(0.32f))
                }

                PickerTriggerRow(
                    label = "默认前置",
                    valueText = detourDisplay,
                    onClick = { showDetourPicker = true },
                )

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(userAgent, { userAgent = it }, label = { Text("User-Agent") }, shape = RoundedCornerShape(10.dp), singleLine = true, modifier = Modifier.weight(1f))
                    Button(
                        enabled = subUrl.isNotBlank() && !state.isRefreshingSub,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.heightIn(min = 48.dp),
                        onClick = {
                            val existing = state.document.subscriptions.firstOrNull { it.id == editingSubId }
                            val isUpdate = existing != null
                            val item = SubscriptionItem(
                                id = editingSubId,
                                name = subName.trim().ifEmpty { "订阅" },
                                kind = SubscriptionKind.fromWire(kindWire),
                                fullConfigMode = existing?.fullConfigMode ?: FullConfigMode.IMPORTED_GRAPH,
                                defaultDetourTarget = defaultDetourId,
                                defaultDetourBroken = false,
                                includeRegex = incRegex.trim(),
                                excludeRegex = excRegex.trim(),
                                url = subUrl.trim(),
                                moreUrls = existing?.moreUrls.orEmpty(),
                                enabled = existing?.enabled ?: true,
                                autoUpdateMinutes = autoMin.toIntOrNull() ?: 0,
                                userAgent = userAgent.trim(),
                                requestHeaders = existing?.requestHeaders.orEmpty(),
                                usage = existing?.usage ?: org.nexus.android.bridge.workspace.SubscriptionUsage(),
                                updatedAtMs = existing?.updatedAtMs ?: 0L,
                            )
                            resetForm()
                            scope.launch { onFeedback(actions.onSaveSubscription(item, !isUpdate)) }
                        },
                    ) { Text(if (editingSubId.isNotEmpty()) "保存" else "添加并更新") }
                }
            }
        }

        if (state.document.subscriptions.isEmpty()) {
            EmptyStateCard(title = "暂无订阅", iconRes = R.drawable.ic_nav_groups)
        } else {
            val subCounts = remember(state.document.outbounds) {
                state.document.outbounds.groupingBy { it.subscriptionId }.eachCount()
            }
            state.document.subscriptions.forEach { sub ->
                key(sub.id) {
                    val count = subCounts[sub.id] ?: 0
                    val detourName = sub.defaultDetourTarget.takeIf { it.isNotBlank() }
                        ?.let { state.document.resolveTargetName(it) }
                        .orEmpty()
                    SubscriptionRowCard(
                        sub = sub,
                        nodeCount = count,
                        detourLabel = detourName,
                        editing = editingSubId == sub.id,
                        busy = state.isRefreshingSub,
                        onEdit = {
                            editingSubId = sub.id
                            subName = sub.name
                            subUrl = sub.url
                            kindWire = sub.kind.wire
                            autoMin = "${sub.autoUpdateMinutes}"
                            incRegex = sub.includeRegex
                            excRegex = sub.excludeRegex
                            userAgent = sub.userAgent
                            defaultDetourId = sub.defaultDetourTarget
                        },
                        onRefresh = { scope.launch { onFeedback(actions.onRefreshSubscription(sub.id)) } },
                        onDelete = {
                            if (editingSubId == sub.id) resetForm()
                            scope.launch { onFeedback(actions.onDeleteSubscription(sub.id)) }
                        },
                    )
                }
            }
        }
    }

    if (showDetourPicker) {
        val english = LocalNexusLang.current
        SingleTargetPickerModal(
            title = nxT("默认前置出站", "Default upstream outbound"),
            options = remember(state.document, english) { buildLeafDetourOptions(state.document, english = english) },
            selectedId = defaultDetourId,
            onSelect = { defaultDetourId = it },
            onDismiss = { showDetourPicker = false },
        )
    }
}

@Composable
private fun SubscriptionRowCard(
    sub: SubscriptionItem,
    nodeCount: Int,
    detourLabel: String,
    editing: Boolean,
    busy: Boolean,
    onEdit: () -> Unit,
    onRefresh: () -> Unit,
    onDelete: () -> Unit,
) {
    val ext = NexusTheme.colors
    OpticalCard(cornerRadius = 16.dp) {
        Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = sub.usage.profileTitle.ifBlank { sub.displayName },
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.ExtraBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false),
                        )
                        if (sub.kind == SubscriptionKind.FULL_CONFIG) {
                            StatusPill(
                                text = "完整",
                                containerColor = MaterialTheme.colorScheme.primaryContainer,
                                contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                            )
                        }
                    }
                    val meta = buildList {
                        add("$nodeCount 出站")
                        if (sub.usage.expireUnixSec > 0L) {
                            add(
                                Instant.ofEpochSecond(sub.usage.expireUnixSec)
                                    .atZone(ZoneId.systemDefault())
                                    .toLocalDate()
                                    .format(SUB_EXPIRE_FORMATTER),
                            )
                        }
                        if (sub.updatedAtMs > 0L) {
                            add(
                                Instant.ofEpochMilli(sub.updatedAtMs)
                                    .atZone(ZoneId.systemDefault())
                                    .format(SUB_UPDATED_FORMATTER),
                            )
                        }
                        if (sub.autoUpdateMinutes > 0) add("每 ${sub.autoUpdateMinutes} 分")
                    }.joinToString(" · ")
                    Text(meta, style = NexusNumericStyles.monoBadge, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                IconButton(onClick = onEdit) {
                    Icon(painterResource(R.drawable.ic_edit), "编辑", tint = if (editing) MaterialTheme.colorScheme.primary else ext.muted, modifier = Modifier.size(18.dp))
                }
                OutlinedButton(
                    enabled = !busy,
                    onClick = onRefresh,
                    shape = RoundedCornerShape(10.dp),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                ) { Text("更新") }
                IconButton(onClick = onDelete) {
                    Icon(painterResource(R.drawable.ic_delete), "删除", tint = ext.muted, modifier = Modifier.size(18.dp))
                }
            }
            if (sub.defaultDetourBroken) {
                StatusPill("默认前置失效", ext.dangerContainer, ext.danger)
            } else if (detourLabel.isNotEmpty()) {
                StatusPill("默认前置: $detourLabel", ext.wellSurface, MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (sub.usage.hasQuota) {
                val used = sub.usage.usedBytes
                val total = sub.usage.totalBytes.coerceAtLeast(1L)
                val rem = (total - used).coerceAtLeast(0L)
                val quotaColor = quotaTierColor(classifyQuotaTier(used, total), ext)
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = ext.wellSurface,
                    border = BorderStroke(0.75.dp, ext.hairline),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = "${formatTrafficBytes(used)} / ${formatTrafficBytes(sub.usage.totalBytes)}",
                            style = NexusNumericStyles.monoBadge,
                            fontWeight = FontWeight.Bold,
                            color = quotaColor,
                        )
                        NexusProportionBar(used, rem, quotaColor, ext.insetSurface)
                    }
                }
            }
        }
    }
}
