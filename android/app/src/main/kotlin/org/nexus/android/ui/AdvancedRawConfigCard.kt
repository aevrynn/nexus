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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.TextButton
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.runtime.retain.retain
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.nexus.android.R
import org.nexus.android.bridge.workspace.RawConfigItem
import org.nexus.android.bridge.workspace.WorkspaceStore
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

/**
 * Settings -> Advanced -> Raw Config (`原始配置`) manager.
 * Strictly isolated here — NEVER surfaced in Overview / Proxies / Routing / Traffic normal tabs.
 */
@Composable
internal fun AdvancedRawConfigCard(
    state: WorkspaceUiState,
    actions: WorkspaceUiActions,
    onFeedback: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val scope = rememberCoroutineScope()
    val ext = NexusTheme.colors
    val doc = state.document
    val activeRawId = doc.activeRawConfigId

    var deleteId by rememberSaveable { mutableStateOf<String?>(null) }
    var showEditor by rememberSaveable { mutableStateOf(false) }
    var editingRawId by rememberSaveable { mutableStateOf<String?>(null) }
    val editingRaw = remember(editingRawId, doc.rawConfigs) {
        editingRawId?.let { id -> doc.rawConfigs.firstOrNull { it.id == id } }
    }

    OpticalCard(cornerRadius = 16.dp, modifier = modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(nxT("高级 · 原始配置", "Raw configurations"), style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                FilledTonalButton(
                    onClick = { editingRawId = null; showEditor = true },
                    shape = RoundedCornerShape(10.dp),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                ) { Text(nxT("新增", "Add")) }
            }

            if (doc.rawConfigs.isEmpty()) {
                Text(nxT("无原始配置", "No raw configurations"), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                doc.rawConfigs.forEach { rc ->
                    val active = rc.id == activeRawId
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = if (active) ext.warningContainer else ext.wellSurface,
                        border = BorderStroke(0.75.dp, if (active) ext.warning.copy(alpha = 0.45f) else ext.hairline),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(start = 12.dp, end = 4.dp, top = 8.dp, bottom = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = rc.displayName,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                val flags = buildList {
                                    if (active) add(nxT("已启用", "Active"))
                                    if (rc.untrusted) add(nxT("未验证", "Untrusted"))
                                    if (rc.overrideDns) add(nxT("覆盖 DNS", "Override DNS"))
                                }.joinToString(" · ")
                                if (flags.isNotEmpty()) {
                                    Text(flags, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                            if (active) {
                                OutlinedButton(
                                    onClick = { scope.launch { onFeedback(actions.onExitRawConfig()) } },
                                    shape = RoundedCornerShape(10.dp),
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                ) { Text(nxT("退出", "Exit")) }
                            } else {
                                FilledTonalButton(
                                    onClick = { scope.launch { onFeedback(actions.onActivateRawConfig(rc.id)) } },
                                    shape = RoundedCornerShape(10.dp),
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                ) { Text(nxT("启用", "Use")) }
                            }
                            IconButton(onClick = { editingRawId = rc.id; showEditor = true }) {
                                Icon(painterResource(R.drawable.ic_edit), nxT("编辑", "Edit"), tint = ext.muted, modifier = Modifier.size(18.dp))
                            }
                            IconButton(onClick = { deleteId = rc.id }) {
                                Icon(painterResource(R.drawable.ic_delete), nxT("删除", "Delete"), tint = ext.muted, modifier = Modifier.size(18.dp))
                            }
                        }
                    }
                }
            }
        }
    }

    doc.rawConfigs.firstOrNull { it.id == deleteId }?.let { item ->
        val active = item.id == activeRawId
        AlertDialog(
            onDismissRequest = { deleteId = null },
            title = { Text(nxT("删除原始配置？", "Delete raw configuration?")) },
            text = {
                Text(if (active) nxT("删除「${item.displayName}」后将切回工作区。", "Deleting “${item.displayName}” will switch back to the workspace.")
                     else nxT("删除「${item.displayName}」后无法撤销。", "Deleting “${item.displayName}” cannot be undone."))
            },
            dismissButton = { TextButton(onClick = { deleteId = null }) { Text(nxT("取消", "Cancel")) } },
            confirmButton = {
                TextButton(onClick = {
                    deleteId = null
                    scope.launch { onFeedback(actions.onDeleteRawConfig(item.id)) }
                }) { Text(nxT("删除", "Delete"), color = MaterialTheme.colorScheme.error) }
            },
        )
    }

    if (showEditor) {
        RawConfigEditorSheet(
            editingRaw = editingRaw,
            onSave = actions.onSaveRawConfig,
            onFeedback = onFeedback,
            onDismiss = { showEditor = false },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun RawConfigEditorSheet(
    editingRaw: RawConfigItem?,
    onSave: suspend (RawConfigItem, Boolean) -> WorkspaceSaveResult,
    onFeedback: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var saving by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    val isEdit = editingRaw != null
    val ext = NexusTheme.colors
    val sheetState = rememberBottomSheetState(initialValue = SheetValue.Hidden, enabledValues = setOf(SheetValue.Hidden, SheetValue.Expanded))

    val editKey = editingRaw?.id ?: "__new__"
    var name by retain(editKey) { mutableStateOf(editingRaw?.name ?: "") }
    var kdl by retain(editKey) { mutableStateOf(editingRaw?.kdl ?: "") }
    var untrusted by retain(editKey) { mutableStateOf(editingRaw?.untrusted ?: true) }
    var overrideDns by retain(editKey) { mutableStateOf(editingRaw?.overrideDns ?: false) }

    ModalBottomSheet(
        onDismissRequest = { if (!saving) onDismiss() },
        sheetState = sheetState,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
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
                Text(if (isEdit) nxT("编辑原始配置", "Edit raw configuration") else nxT("新增原始配置", "Add raw configuration"), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                IconButton(enabled = !saving, onClick = onDismiss) {
                    Icon(painterResource(R.drawable.ic_close), nxT("关闭", "Close"), Modifier.size(20.dp))
                }
            }
            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                label = { Text(nxT("名称", "Name")) },
                shape = RoundedCornerShape(10.dp),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = kdl,
                onValueChange = { kdl = it },
                label = { Text(nxT("配置内容", "Configuration")) },
                textStyle = NexusNumericStyles.codeBlock,
                shape = RoundedCornerShape(10.dp),
                minLines = 7,
                maxLines = 14,
                modifier = Modifier.fillMaxWidth(),
            )
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = ext.wellSurface,
                border = BorderStroke(0.75.dp, ext.hairline),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    EditorSwitchRow(nxT("未验证（沙箱隔离）", "Untrusted (sandboxed)"), untrusted) { untrusted = it }
                    if (!untrusted) {
                        Text(
                            text = nxT("关闭沙箱后允许原始 KDL 引用本地文件，仅对完全可信配置关闭。", "Disabling the sandbox allows KDL to access local files. Only do this for trusted configurations."),
                            style = MaterialTheme.typography.labelSmall,
                            color = ext.warning,
                        )
                    }
                    HorizontalDivider(color = ext.hairline)
                    EditorSwitchRow(nxT("覆盖 DNS", "Override DNS"), overrideDns) { overrideDns = it }
                }
            }
            if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
            Button(
                enabled = !saving && kdl.isNotBlank(),
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                onClick = {
                    val item = RawConfigItem(
                        id = editingRaw?.id ?: WorkspaceStore.newRawConfigId(),
                        name = name.trim().ifEmpty { "原始配置" },
                        subscriptionId = editingRaw?.subscriptionId.orEmpty(),
                        untrusted = untrusted,
                        overrideDns = overrideDns,
                        kdl = kdl.trim(),
                    )
                    saving = true
                    error = ""
                    scope.launch {
                        try {
                            val result = onSave(item, isEdit)
                            if (result.saved) {
                                onFeedback(result.message)
                                onDismiss()
                            } else error = result.message
                        } finally {
                            saving = false
                        }
                    }
                },
            ) { Text(if (saving) nxT("保存中…", "Saving…") else nxT("保存", "Save"), fontWeight = FontWeight.Bold) }
        }
    }
}
