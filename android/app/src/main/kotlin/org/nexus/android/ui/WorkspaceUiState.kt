package org.nexus.android.ui

import org.nexus.android.bridge.ipc.LiveStatusSnapshot
import org.nexus.android.bridge.ipc.RuntimeComponentsSnapshot
import org.nexus.android.bridge.model.StorageUsageBreakdown
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.DnsConfig
import org.nexus.android.bridge.workspace.RawConfigItem
import org.nexus.android.bridge.workspace.RoutingRuleItem
import org.nexus.android.bridge.workspace.RoutingSchemeItem
import org.nexus.android.bridge.workspace.RuleSetAsset
import org.nexus.android.bridge.workspace.SubscriptionItem
import org.nexus.android.bridge.workspace.SubscriptionKind
import org.nexus.android.bridge.workspace.UdpProbeKind
import org.nexus.android.bridge.workspace.UdpProbeResult
import org.nexus.android.bridge.workspace.WorkspaceDefaults
import org.nexus.android.bridge.workspace.WorkspaceDocument
import org.nexus.android.bridge.workspace.WorkspaceGroup
import org.nexus.android.bridge.workspace.WorkspaceOutbound

data class RuntimeHealthUi(
    val restartRequired: Boolean = false,
    val restartReasons: List<String> = emptyList(),
    val components: RuntimeComponentsSnapshot = RuntimeComponentsSnapshot(),
) {
    val hasDegradedComponents: Boolean get() = !components.allHealthy
    val needsAttention: Boolean get() = restartRequired || hasDegradedComponents
}

internal fun resolveRuntimeHealthUi(
    running: Boolean,
    liveStatus: LiveStatusSnapshot?,
    workspaceHealth: RuntimeHealthUi,
): RuntimeHealthUi {
    if (!running) return RuntimeHealthUi()
    val restartRequired = (liveStatus?.restartRequired == true) || workspaceHealth.restartRequired
    val reasons = buildList {
        liveStatus?.restartReasons?.forEach { if (it.isNotBlank() && it !in this) add(it) }
        workspaceHealth.restartReasons.forEach { if (it.isNotBlank() && it !in this) add(it) }
    }
    val components = liveStatus?.components ?: workspaceHealth.components
    return RuntimeHealthUi(
        restartRequired = restartRequired,
        restartReasons = reasons,
        components = components,
    )
}

internal fun formatRestartReasonLabel(reason: String): String = when (reason.trim().lowercase()) {
    "listeners", "inbounds" -> "监听入站"
    "dns", "dns-listen", "dns-fakeip", "dns-root" -> "DNS 引擎"
    "tun" -> "TUN"
    "mesh-identity", "tailscale-routes" -> "Mesh 端点"
    "endpoints" -> "端点"
    "workers" -> "工作线程"
    "control", "control_api" -> "控制接口"
    "state" -> "状态存储"
    "log" -> "日志配置"
    "ntp" -> "NTP"
    "services" -> "本地服务"
    "routing" -> "路由"
    "outbounds" -> "出站"
    "certificate-provider" -> "证书提供者"
    else -> reason.trim().ifEmpty { "配置变更" }
}

data class SyncConflictUi(
    val direction: String, // "push" | "pull"
    val remoteRevision: Long,
    val remoteDevice: String,
    val remoteEtag: String,
    val message: String,
)

/**
 * Unannotated container holding Workspace v2 `WorkspaceDocument` so Compose Strong Skipping
 * uses O(1) reference equality (`===`) instead of O(N) deep `.equals()`.
 */
data class WorkspaceUiState(
    val document: WorkspaceDocument = WorkspaceDocument(),
    val host: AndroidHostConfig = AndroidHostConfig(),
    val outboundMode: String = "rule",
    val selectorTag: String = "proxy",
    val selectorMembers: List<String> = emptyList(),
    val isRefreshingSub: Boolean = false,
    val isSyncing: Boolean = false,
    val syncConflict: SyncConflictUi? = null,
    val isProbingUdp: Boolean = false,
    val udpProbeResult: UdpProbeResult? = null,
    val runtimeHealth: RuntimeHealthUi = RuntimeHealthUi(),
    val storageError: String = "",
) {
    val isStorageBlocked: Boolean
        get() = storageError.isNotBlank()

    val activeSelectedTargetId: String
        get() = document.canonicalProxyGroup().selectedTarget
            .ifBlank { document.outbounds.firstOrNull()?.id.orEmpty() }

    val activeTargetTitle: String
        get() = document.activeRawConfig()?.displayName
            ?: activeSelectedTargetId.takeIf { it.isNotBlank() }?.let { document.resolveTargetName(it) }
            ?: ""

    val activeRoutingScheme: RoutingSchemeItem
        get() = document.activeRoutingScheme()

    val hasAnyOutbound: Boolean
        get() = document.outbounds.isNotEmpty() || document.isRawConfigActive

    // An empty default proxy group falls back to block. Leave intentional
    // direct, custom routing and raw configurations under the user's control.
    val needsOutboundSetup: Boolean
        get() = !isStorageBlocked && !hasAnyOutbound && !outboundMode.equals("direct", true) &&
            document.activeConfigMode == WorkspaceDocument.CONFIG_MODE_WORKSPACE &&
            document.groups.all { it.staticMembers.isEmpty() } && activeRoutingScheme == initialRoute

    private companion object {
        val initialRoute = WorkspaceDefaults.defaultRoutingSchemes().single()
    }
}

data class WorkspaceSaveResult(val state: WorkspaceUiState, val message: String, val saved: Boolean)

data class WorkspaceUiActions(
    // Proxies: Groups / Nodes / Subscriptions
    val onSelectGroupTarget: suspend (groupId: String, targetId: String) -> String = { _, _ -> "" },
    val onSaveOutbound: suspend (outbound: WorkspaceOutbound, isEdit: Boolean) -> WorkspaceSaveResult = { _, _ -> WorkspaceSaveResult(WorkspaceUiState(), "", false) },
    val onDeleteOutbound: suspend (outboundId: String) -> String = { "" },
    val onToggleOutboundPin: suspend (outboundId: String) -> String = { "" },
    val onSaveGroup: suspend (group: WorkspaceGroup, isEdit: Boolean) -> String = { _, _ -> "" },
    val onDeleteGroup: suspend (groupId: String) -> String = { "" },
    val onAddSubscription: suspend (name: String, url: String, kind: SubscriptionKind) -> String = { _, _, _ -> "" },
    val onSaveSubscription: suspend (sub: SubscriptionItem, fetchNow: Boolean) -> String = { _, _ -> "" },
    val onDeleteSubscription: suspend (subId: String) -> String = { "" },
    val onRefreshSubscription: suspend (subId: String) -> String = { "" },
    val onRefreshAllSubscriptions: suspend () -> String = { "" },
    // Routing: Schemes / Rules / RuleSets / DNS
    val onSelectRoutingScheme: suspend (schemeId: String) -> String = { "" },
    val onCreateRoutingScheme: suspend (name: String, domainStrategy: String, defaultTarget: String) -> String = { _, _, _ -> "" },
    val onDuplicateRoutingScheme: suspend (schemeId: String) -> String = { "" },
    val onDeleteRoutingScheme: suspend (schemeId: String) -> String = { "" },
    val onUpdateRoutingScheme: suspend (schemeId: String, domainStrategy: String, defaultTarget: String) -> String = { _, _, _ -> "" },
    val onAddRoutingRule: suspend (RoutingRuleItem) -> String = { "" },
    val onToggleRoutingRule: suspend (ruleId: String, enabled: Boolean) -> String = { _, _ -> "" },
    val onDeleteRoutingRule: suspend (ruleId: String) -> String = { "" },
    val onSaveRuleSetAsset: suspend (RuleSetAsset) -> String = { "" },
    val onDeleteRuleSetAsset: suspend (tag: String) -> String = { "" },
    val onUpdateDns: suspend (DnsConfig) -> String = { "" },
    // Settings -> Advanced -> Raw Configs (NEVER exposed in normal tabs)
    val onSaveRawConfig: suspend (rawConfig: RawConfigItem, isEdit: Boolean) -> WorkspaceSaveResult = { _, _ -> WorkspaceSaveResult(WorkspaceUiState(), "", false) },
    val onDeleteRawConfig: suspend (rawId: String) -> String = { "" },
    val onActivateRawConfig: suspend (rawId: String) -> String = { "" },
    val onExitRawConfig: suspend () -> String = { "" },
    // Settings -> Host / Storage / Sync / Share / Diagnostics
    val onUpdateHost: suspend (AndroidHostConfig) -> String = { "" },
    val onStorageUsage: suspend () -> StorageUsageBreakdown? = { null },
    val onClearCache: suspend () -> String = { "" },
    val onRequestExportBackup: () -> Unit = {},
    val onRequestImportBackup: () -> Unit = {},
    val onUpdateSyncSettings: suspend (
        url: String,
        username: String,
        password: String,
        passphrase: String,
        deviceLabel: String,
    ) -> String = { _, _, _, _, _ -> "" },
    val onImportWorkspaceJson: suspend (String) -> String = { "" },
    val onImportOvpnConfig: suspend (content: String, nameHint: String) -> WorkspaceSaveResult = { _, _ ->
        WorkspaceSaveResult(WorkspaceUiState(), "", saved = false)
    },
    val onExportShareUri: suspend (targetId: String) -> Pair<String?, String> = { null to "" },
    val onImportShareUri: suspend (uri: String) -> String = { "" },
    val onPushWebDav: suspend (forceOverwrite: Boolean) -> String = { "" },
    val onPullWebDav: suspend (forceOverwrite: Boolean) -> String = { "" },
    val onDismissSyncConflict: () -> Unit = {},
    val onRunUdpProbe: suspend (UdpProbeKind) -> String = { "" },
)
