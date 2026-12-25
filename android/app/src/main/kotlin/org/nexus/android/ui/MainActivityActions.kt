package org.nexus.android.ui

/**
 * Factory wiring `WorkspaceUiActions` to `WorkspaceCoordinator` and `WorkspaceSyncCoordinator`
 * (extracted from `MainActivity` to keep both files clean and strictly under 500 lines).
 */
internal fun buildMainWorkspaceActions(
    running: Boolean,
    english: Boolean,
    workspaceCoordinator: WorkspaceCoordinator,
    syncCoordinator: WorkspaceSyncCoordinator,
    applyWorkspace: (WorkspaceUiState, SyncConflictUi?) -> Unit,
    updateState: ((WorkspaceUiState) -> WorkspaceUiState) -> Unit,
    clearLaunchError: () -> Unit,
    onRestartNeeded: () -> Unit,
    onRequestExportBackup: () -> Unit,
    onRequestImportBackup: () -> Unit,
): WorkspaceUiActions = WorkspaceUiActions(
    onSelectGroupTarget = { groupId, targetId ->
        clearLaunchError()
        workspaceCoordinator.selectGroupTarget(groupId, targetId, running, onRestartNeeded)
            .let { (n, m) -> applyWorkspace(n, null); m }
    },
    onSaveOutbound = { ob, isEdit ->
        workspaceCoordinator.saveOutbound(ob, isEdit, running, english).also { applyWorkspace(it.state, null) }
    },
    onDeleteOutbound = { id ->
        workspaceCoordinator.deleteOutbound(id, running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onToggleOutboundPin = { id ->
        workspaceCoordinator.toggleOutboundPin(id).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onSaveGroup = { g, isEdit ->
        workspaceCoordinator.saveGroup(g, isEdit, running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onDeleteGroup = { id ->
        workspaceCoordinator.deleteGroup(id, running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onAddSubscription = { name, url, kind ->
        updateState { it.copy(isRefreshingSub = true) }
        try { workspaceCoordinator.addAndRefreshSubscription(name, url, kind, running).let { (n, m) -> applyWorkspace(n, null); m } }
        finally { updateState { it.copy(isRefreshingSub = false) } }
    },
    onSaveSubscription = { sub, fetchNow ->
        updateState { it.copy(isRefreshingSub = fetchNow) }
        try { workspaceCoordinator.saveSubscription(sub, fetchNow, running).let { (n, m) -> applyWorkspace(n, null); m } }
        finally { updateState { it.copy(isRefreshingSub = false) } }
    },
    onDeleteSubscription = { id ->
        workspaceCoordinator.deleteSubscription(id, running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onRefreshSubscription = { id ->
        updateState { it.copy(isRefreshingSub = true) }
        try { workspaceCoordinator.refreshSubscription(id, running).let { (n, m) -> applyWorkspace(n, null); m } }
        finally { updateState { it.copy(isRefreshingSub = false) } }
    },
    onRefreshAllSubscriptions = {
        updateState { it.copy(isRefreshingSub = true) }
        try { workspaceCoordinator.refreshAllSubscriptions(running).let { (n, m) -> applyWorkspace(n, null); m } }
        finally { updateState { it.copy(isRefreshingSub = false) } }
    },
    onSelectRoutingScheme = { id ->
        workspaceCoordinator.selectRoutingScheme(id, running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onCreateRoutingScheme = { name, strategy, target ->
        workspaceCoordinator.createRoutingScheme(name, strategy, target, running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onDuplicateRoutingScheme = { id ->
        workspaceCoordinator.duplicateRoutingScheme(id, running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onDeleteRoutingScheme = { id ->
        workspaceCoordinator.deleteRoutingScheme(id, running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onUpdateRoutingScheme = { id, strategy, target ->
        workspaceCoordinator.updateRoutingScheme(id, strategy, target, running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onAddRoutingRule = { rule ->
        workspaceCoordinator.addRoutingRule(rule, running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onToggleRoutingRule = { id, en ->
        workspaceCoordinator.toggleRoutingRule(id, en, running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onDeleteRoutingRule = { id ->
        workspaceCoordinator.deleteRoutingRule(id, running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onSaveRuleSetAsset = { asset ->
        workspaceCoordinator.saveRuleSetAsset(asset, running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onDeleteRuleSetAsset = { tag ->
        workspaceCoordinator.deleteRuleSetAsset(tag, running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onUpdateDns = { dns ->
        workspaceCoordinator.updateDns(dns, running, onRestartNeeded).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onSaveRawConfig = { rc, isEdit ->
        workspaceCoordinator.saveRawConfig(rc, isEdit, running).also { applyWorkspace(it.state, null) }
    },
    onDeleteRawConfig = { id ->
        workspaceCoordinator.deleteRawConfig(id, running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onActivateRawConfig = { id ->
        workspaceCoordinator.activateRawConfig(id, running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onExitRawConfig = {
        workspaceCoordinator.exitRawConfig(running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onUpdateHost = { host ->
        workspaceCoordinator.updateHost(host, running, onRestartNeeded).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onStorageUsage = {
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            workspaceCoordinator.storagePaths?.computeUsage()
        }
    },
    onClearCache = {
        workspaceCoordinator.clearCache(running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onRequestExportBackup = onRequestExportBackup,
    onRequestImportBackup = onRequestImportBackup,
    onUpdateSyncSettings = { u, user, pw, pass, dev ->
        workspaceCoordinator.mutateHost { cur ->
            cur.copy(android = cur.android.copy(webdavUrl = u, webdavUsername = user, webdavPassword = pw, syncPassphrase = pass, syncDeviceLabel = dev))
        }.let { (n, m) -> applyWorkspace(n, null); m }
    },
    onImportWorkspaceJson = { json ->
        workspaceCoordinator.importPortableWorkspaceJson(json, running).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onImportOvpnConfig = { content, nameHint ->
        workspaceCoordinator.importOvpnConfig(content, nameHint, running, english).also { applyWorkspace(it.state, null) }
    },
    onExportShareUri = { targetId -> syncCoordinator.exportShareUri(targetId) },
    onImportShareUri = { uri ->
        syncCoordinator.importShareUri(uri, running, english).let { (n, m) -> applyWorkspace(n, null); m }
    },
    onPushWebDav = { force ->
        updateState { it.copy(isSyncing = true) }
        try { syncCoordinator.pushWebDav(force).let { (n, c, m) -> applyWorkspace(n, c); updateState { it.copy(syncConflict = c) }; m } }
        finally { updateState { it.copy(isSyncing = false) } }
    },
    onPullWebDav = { force ->
        updateState { it.copy(isSyncing = true) }
        try { syncCoordinator.pullWebDav(force, running).let { (n, c, m) -> applyWorkspace(n, c); updateState { it.copy(syncConflict = c) }; m } }
        finally { updateState { it.copy(isSyncing = false) } }
    },
    onDismissSyncConflict = { updateState { it.copy(syncConflict = null) } },
    onRunUdpProbe = { kind ->
        updateState { it.copy(isProbingUdp = true) }
        try { syncCoordinator.runUdpProbe(kind, running).let { (r, m) -> updateState { it.copy(udpProbeResult = r) }; m } }
        finally { updateState { it.copy(isProbingUdp = false) } }
    },
)
