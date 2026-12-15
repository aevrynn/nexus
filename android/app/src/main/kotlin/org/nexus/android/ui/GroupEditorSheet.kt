package org.nexus.android.ui

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.SheetValue
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.nexus.android.R
import org.nexus.android.bridge.workspace.GroupFilter
import org.nexus.android.bridge.workspace.GroupProbeConfig
import org.nexus.android.bridge.workspace.WorkspaceDefaults
import org.nexus.android.bridge.workspace.WorkspaceGroup
import org.nexus.android.bridge.workspace.WorkspaceStore
import org.nexus.android.bridge.workspace.WorkspaceTags
import org.nexus.android.ui.theme.NexusTheme

private val GROUP_MODES = listOf(
    "selector" to "手动选择",
    "url-test" to "自动测速",
    "fallback" to "故障转移",
    "load-balance" to "负载均衡",
)

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
internal fun GroupEditorSheet(
    editingGroup: WorkspaceGroup?,
    workspaceState: WorkspaceUiState,
    workspaceActions: WorkspaceUiActions,
    onFeedback: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val isEdit = editingGroup != null
    val scope = rememberCoroutineScope()
    val ext = NexusTheme.colors
    val sheetState = rememberBottomSheetState(initialValue = SheetValue.Hidden, enabledValues = setOf(SheetValue.Hidden, SheetValue.Expanded))
    val initialFilter = editingGroup?.filters?.firstOrNull()

    val editKey = editingGroup?.id ?: "__new__"
    var name by rememberSaveable(editKey) { mutableStateOf(editingGroup?.name ?: "") }
    var mode by rememberSaveable(editKey) { mutableStateOf(editingGroup?.mode ?: "selector") }
    var staticMembers by rememberSaveable(editKey, stateSaver = StringListSaver) { mutableStateOf(editingGroup?.staticMembers.orEmpty()) }
    var filterScope by rememberSaveable(editKey) { mutableStateOf(initialFilter?.subscriptionId ?: "") }
    var includeRegex by rememberSaveable(editKey) { mutableStateOf(initialFilter?.includeRegex ?: "") }
    var excludeRegex by rememberSaveable(editKey) { mutableStateOf(initialFilter?.excludeRegex ?: "") }
    var probeUrl by rememberSaveable(editKey) { mutableStateOf(editingGroup?.probe?.url ?: "https://www.gstatic.com/generate_204") }
    var probeSec by rememberSaveable(editKey) { mutableStateOf("${(editingGroup?.probe?.intervalMs ?: 300_000L) / 1000L}") }
    var toleranceMs by rememberSaveable(editKey) { mutableStateOf("${editingGroup?.probe?.toleranceMs ?: 50}") }
    var expectedStatus by rememberSaveable(editKey) { mutableStateOf(editingGroup?.probe?.expectedStatus ?: "") }
    var interruptOld by rememberSaveable(editKey) { mutableStateOf(editingGroup?.interruptExistConnections ?: false) }
    var showMemberPicker by rememberSaveable(editKey) { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf("") }
    var saving by remember { mutableStateOf(false) }

    ModalBottomSheet(
        onDismissRequest = { if (!saving) onDismiss() },
        sheetState = sheetState,
        shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
        containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp)
                .padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = if (isEdit) "编辑策略组" else "新建策略组",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.weight(1f),
                )
                IconButton(onClick = { if (!saving) onDismiss() }) {
                    Icon(painterResource(R.drawable.ic_close), "关闭", Modifier.size(20.dp))
                }
            }

            OutlinedTextField(
                value = name,
                onValueChange = { name = it; errorMsg = "" },
                label = { Text("组名称") },
                shape = RoundedCornerShape(8.dp),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            Text("策略", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            FlowRow(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                GROUP_MODES.forEach { (key, label) ->
                    EditorChoiceChip(label, selected = mode == key) { mode = key }
                }
            }

            PickerTriggerRow(
                label = "成员",
                valueText = if (staticMembers.isEmpty()) "未选" else "${staticMembers.size} 项",
                onClick = { showMemberPicker = true },
            )

            Text("订阅筛选", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                EditorChoiceChip("不启用", selected = filterScope.isEmpty()) { filterScope = "" }
                EditorChoiceChip("全部订阅", selected = filterScope == "*") { filterScope = "*" }
                EditorChoiceChip("手动出站", selected = filterScope == "manual") { filterScope = "manual" }
                workspaceState.document.subscriptions.forEach { sub ->
                    EditorChoiceChip(sub.displayName, selected = filterScope == sub.id) { filterScope = sub.id }
                }
            }

            if (filterScope.isNotEmpty()) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(includeRegex, { includeRegex = it }, label = { Text("包含正则") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(1f))
                    OutlinedTextField(excludeRegex, { excludeRegex = it }, label = { Text("排除正则") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(1f))
                }
            }

            if (mode != "selector") {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(probeUrl, { probeUrl = it }, label = { Text("测速 URL") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.54f))
                    OutlinedTextField(probeSec, { probeSec = it.filter(Char::isDigit) }, label = { Text("间隔 (秒)") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.23f))
                    OutlinedTextField(toleranceMs, { toleranceMs = it.filter(Char::isDigit) }, label = { Text("容差 (ms)") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.23f))
                }
                OutlinedTextField(
                    value = expectedStatus,
                    onValueChange = { expectedStatus = it },
                    label = { Text("期望状态码 (可选，如 200-399 / 204)") },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }

            Surface(shape = RoundedCornerShape(8.dp), color = ext.wellSurface, modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp)) {
                    EditorSwitchRow("切换断开旧连接", interruptOld) { interruptOld = it }
                }
            }

            if (errorMsg.isNotEmpty()) {
                Surface(shape = RoundedCornerShape(8.dp), color = ext.dangerContainer, modifier = Modifier.fillMaxWidth()) {
                    Text(errorMsg, style = MaterialTheme.typography.bodySmall, color = ext.danger, modifier = Modifier.padding(10.dp))
                }
            }

            Button(
                enabled = !saving,
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                onClick = {
                    val primaryFilter = if (filterScope.isNotEmpty()) {
                        listOf(GroupFilter(subscriptionId = filterScope, includeRegex = includeRegex.trim(), excludeRegex = excludeRegex.trim()))
                    } else emptyList()
                    val extraFilters = editingGroup?.filters?.drop(1).orEmpty()
                    val filters = primaryFilter + extraFilters
                    if (staticMembers.isEmpty() && filters.isEmpty()) {
                        errorMsg = "请选择成员或筛选"; return@Button
                    }
                    saving = true
                    val gid = editingGroup?.id ?: WorkspaceStore.newGroupId()
                    val tag = editingGroup?.tag ?: if (gid == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID) {
                        WorkspaceDefaults.CANONICAL_PROXY_GROUP_TAG
                    } else {
                        WorkspaceTags.makeCollisionFreeTag("grp_", gid)
                    }
                    val existingProbe = editingGroup?.probe ?: GroupProbeConfig()
                    val built = WorkspaceGroup(
                        id = gid,
                        tag = tag,
                        name = name.trim().ifEmpty { "策略组" },
                        sourceName = editingGroup?.sourceName.orEmpty(),
                        mode = mode,
                        subscriptionId = editingGroup?.subscriptionId.orEmpty(),
                        staticMembers = staticMembers,
                        filters = filters,
                        probe = existingProbe.copy(
                            url = probeUrl.trim().ifEmpty { "https://www.gstatic.com/generate_204" },
                            intervalMs = (probeSec.toLongOrNull() ?: 300L).coerceAtLeast(1L) * 1000L,
                            toleranceMs = (toleranceMs.toIntOrNull() ?: 50).coerceAtLeast(0),
                            expectedStatus = expectedStatus.trim(),
                        ),
                        interruptExistConnections = interruptOld,
                        selectedTarget = editingGroup?.selectedTarget.orEmpty(),
                        sortOrder = editingGroup?.sortOrder ?: workspaceState.document.groups.size,
                    )
                    scope.launch {
                        val msg = workspaceActions.onSaveGroup(built, isEdit)
                        saving = false
                        onFeedback(msg)
                        onDismiss()
                    }
                },
            ) {
                Text(if (saving) "保存中…" else "保存", fontWeight = FontWeight.Bold)
            }
        }
    }

    if (showMemberPicker) {
        MultiTargetPickerModal(
            title = "选择成员",
            options = remember(workspaceState.document, editingGroup?.id) {
                buildGroupMemberOptions(workspaceState.document, excludeGroupId = editingGroup?.id.orEmpty())
            },
            selectedIds = staticMembers,
            onConfirm = { staticMembers = it },
            onDismiss = { showMemberPicker = false },
        )
    }
}
