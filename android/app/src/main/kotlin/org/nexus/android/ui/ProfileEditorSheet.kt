package org.nexus.android.ui

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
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
import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.nexus.android.R
import org.nexus.android.bridge.workspace.NodeConfig
import org.nexus.android.bridge.workspace.OutboundKind
import org.nexus.android.bridge.workspace.WorkspaceJsonCodec
import org.nexus.android.bridge.workspace.WorkspaceOutbound
import org.nexus.android.bridge.workspace.WorkspaceStore
import org.nexus.android.bridge.workspace.WorkspaceTags
import org.nexus.android.ui.theme.NexusTheme

/**
 * Leaf Outbound Editor (Workspace v2, 100% KDL-unaware):
 * - 13 native protocols + TLS/REALITY/ECH/PQ-KEM/Fragment + Transports + Multiplex
 * - Optional leaf-only upstream detour (`前置代理`) via virtualized `SingleTargetPickerModal`
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun ProfileEditorSheet(
    editingOutbound: WorkspaceOutbound?,
    defaultSubId: String,
    workspaceState: WorkspaceUiState,
    workspaceActions: WorkspaceUiActions,
    onFeedback: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val isEdit = editingOutbound != null
    val isCustomKdl = editingOutbound != null &&
        editingOutbound.kind == OutboundKind.CUSTOM_KDL &&
        editingOutbound.customKdl.isNotBlank()
    val scope = rememberCoroutineScope()
    val haptic = LocalHapticFeedback.current
    val ext = NexusTheme.colors
    val sheetState = rememberBottomSheetState(initialValue = SheetValue.Hidden, enabledValues = setOf(SheetValue.Hidden, SheetValue.Expanded))

    val editKey = editingOutbound?.id ?: "__new__"
    var name by rememberSaveable(editKey) { mutableStateOf(editingOutbound?.name ?: "") }
    var subId by rememberSaveable(editKey, defaultSubId) {
        mutableStateOf(
            editingOutbound?.subscriptionId
                ?: defaultSubId.takeIf { it != "all" && it != "manual" }.orEmpty(),
        )
    }
    val nodeSaver = remember {
        Saver<NodeConfig, String>(
            save = { WorkspaceJsonCodec.encodeNodeConfig(it) },
            restore = { WorkspaceJsonCodec.decodeNodeConfig(it) },
        )
    }
    var nodeDraft by rememberSaveable(editKey, stateSaver = nodeSaver) {
        mutableStateOf(editingOutbound?.node ?: NodeConfig())
    }
    var detourTarget by rememberSaveable(editKey) { mutableStateOf(editingOutbound?.detourTarget ?: "") }
    var showDetourPicker by rememberSaveable(editKey) { mutableStateOf(false) }
    var showOvpnImport by rememberSaveable(editKey) { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf("") }
    var saving by remember { mutableStateOf(false) }

    val detourDisplay = remember(detourTarget, workspaceState.document) {
        if (detourTarget.isBlank()) "无前置"
        else workspaceState.document.resolveTargetName(detourTarget)
    }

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
                    text = if (isEdit) "编辑出站" else "新建出站",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.weight(1f),
                )
                if (!isEdit) {
                    EditorChoiceChip(".ovpn", selected = false) { showOvpnImport = true }
                }
                IconButton(onClick = { if (!saving) onDismiss() }) {
                    Icon(painterResource(R.drawable.ic_close), "关闭", Modifier.size(20.dp))
                }
            }

            OutlinedTextField(
                value = name,
                onValueChange = { name = it; errorMsg = "" },
                label = { Text("节点名称") },
                placeholder = { Text("例如 HK-01") },
                shape = RoundedCornerShape(8.dp),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            if (workspaceState.document.subscriptions.isNotEmpty()) {
                Text("所属订阅", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    EditorChoiceChip("手动", selected = subId.isEmpty()) { subId = "" }
                    workspaceState.document.subscriptions.forEach { s ->
                        EditorChoiceChip(s.displayName, selected = subId == s.id) { subId = s.id }
                    }
                }
            }

            if (!nodeDraft.protocol.equals("tailscale", ignoreCase = true)) {
                PickerTriggerRow(
                    label = "前置出站",
                    valueText = detourDisplay,
                    onClick = { showDetourPicker = true },
                )
            }

            if (isCustomKdl) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text(
                            text = "导入的自定义出站",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold,
                        )
                        val epSummary = listOfNotNull(
                            nodeDraft.protocol.takeIf { it.isNotBlank() },
                            nodeDraft.server.takeIf { it.isNotBlank() }?.let { "$it:${nodeDraft.port}" },
                        ).joinToString(" · ")
                        if (epSummary.isNotBlank()) {
                            Text(
                                text = epSummary,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Text(
                            text = "仅可改名称与前置",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            } else {
                NodeProtocolFields(
                    node = nodeDraft,
                    onChange = { nodeDraft = it; errorMsg = "" },
                    onRequestImportOvpn = { showOvpnImport = true },
                )
            }

            if (errorMsg.isNotEmpty()) {
                Surface(shape = RoundedCornerShape(8.dp), color = ext.dangerContainer, modifier = Modifier.fillMaxWidth()) {
                    Text(errorMsg, style = MaterialTheme.typography.bodySmall, color = ext.danger, modifier = Modifier.padding(10.dp))
                }
            }

            Spacer(Modifier.height(2.dp))
            Button(
                enabled = !saving,
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp),
                onClick = {
                    val result = buildEditedOutbound(
                        editingOutbound = editingOutbound,
                        name = name,
                        subId = subId,
                        detourTarget = detourTarget,
                        nodeDraft = nodeDraft,
                        document = workspaceState.document,
                    )
                    val built = result.getOrElse { err ->
                        errorMsg = err.message ?: "配置无效"
                        return@Button
                    }
                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                    saving = true
                    scope.launch {
                        try {
                            val result = workspaceActions.onSaveOutbound(built, isEdit)
                            if (result.saved) {
                                onFeedback(result.message)
                                onDismiss()
                            } else errorMsg = result.message
                        } finally {
                            saving = false
                        }
                    }
                },
            ) {
                Text(if (saving) "保存中…" else "保存", fontWeight = FontWeight.Bold)
            }
        }
    }

    if (showDetourPicker) {
        SingleTargetPickerModal(
            title = "选择前置出站",
            options = remember(workspaceState.document, editingOutbound?.id) {
                buildLeafDetourOptions(workspaceState.document, excludeOutboundId = editingOutbound?.id.orEmpty())
            },
            selectedId = detourTarget,
            onSelect = { detourTarget = it },
            onDismiss = { showDetourPicker = false },
        )
    }

    if (showOvpnImport) {
        OvpnImportSheet(
            onImportOvpn = workspaceActions.onImportOvpnConfig,
            onFeedback = { msg ->
                onFeedback(msg)
                onDismiss()
            },
            onDismiss = { showOvpnImport = false },
        )
    }
}

internal fun buildEditedOutbound(
    editingOutbound: WorkspaceOutbound?,
    name: String,
    subId: String,
    detourTarget: String,
    nodeDraft: NodeConfig,
    document: org.nexus.android.bridge.workspace.WorkspaceDocument,
): Result<WorkspaceOutbound> {
    val targetId = editingOutbound?.id ?: WorkspaceStore.newOutboundId()
    if (detourTarget.isNotBlank() && document.hasDetourCycle(targetId, detourTarget)) {
        return Result.failure(IllegalArgumentException("前置出站成环"))
    }
    if (editingOutbound != null && editingOutbound.kind == OutboundKind.CUSTOM_KDL && editingOutbound.customKdl.isNotBlank()) {
        if (nodeDraft != editingOutbound.node) {
            return Result.failure(IllegalArgumentException("仅可改名称与前置"))
        }
        val finalName = name.trim().ifEmpty { editingOutbound.name.ifBlank { editingOutbound.id } }
        return Result.success(
            editingOutbound.copy(
                name = finalName,
                subscriptionId = subId,
                detourTarget = detourTarget,
                detourBroken = false,
            ),
        )
    }
    val proto = nodeDraft.protocol.trim().lowercase()
    val normalizedNode = when (proto) {
        "tor" -> nodeDraft.copy(
            server = nodeDraft.server.ifBlank { "127.0.0.1" },
            port = if (nodeDraft.port in 1..65535) nodeDraft.port else 9050,
        )
        "shadowsocks" -> nodeDraft.copy(
            method = nodeDraft.method.trim().ifBlank { SS_METHODS.first() },
        )
        else -> nodeDraft
    }
    val isWireGuardWithPeers = (proto == "wireguard" || proto == "wg") &&
        normalizedNode.extra.wgPeers.any { it.server.isNotBlank() && it.port in 1..65535 }
    val isTailscale = proto == "tailscale"
    if (isTailscale) {
        val hasTsConfig = normalizedNode.extra.tsAuthKey.isNotBlank() ||
            normalizedNode.extra.tsControlUrl.isNotBlank() ||
            normalizedNode.extra.tsHostname.isNotBlank() ||
            normalizedNode.server.isNotBlank()
        if (!hasTsConfig) {
            return Result.failure(IllegalArgumentException("缺少 Auth Key 或地址"))
        }
    } else if (!isWireGuardWithPeers && (normalizedNode.server.isBlank() || normalizedNode.port !in 1..65535)) {
        return Result.failure(IllegalArgumentException("地址或端口无效"))
    }
    val fallbackHost = normalizedNode.server.ifBlank {
        normalizedNode.extra.wgPeers.firstOrNull { it.server.isNotBlank() }?.server
            ?: normalizedNode.extra.tsHostname.ifBlank { proto }
    }
    val finalName = name.trim().ifEmpty { "${normalizedNode.protocol.uppercase()}-$fallbackHost" }
    return Result.success(
        WorkspaceOutbound(
            id = targetId,
            tag = editingOutbound?.tag ?: WorkspaceTags.makeCollisionFreeTag("ob_", targetId),
            name = finalName,
            subscriptionId = subId,
            kind = OutboundKind.PROTOCOL,
            node = normalizedNode,
            customKdl = "",
            detourTarget = detourTarget,
            detourBroken = false,
            pinned = editingOutbound?.pinned ?: false,
            sortOrder = editingOutbound?.sortOrder ?: document.outbounds.size,
        ),
    )
}
