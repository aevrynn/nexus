#if os(macOS) || os(iOS)
import Foundation
import NexusCoreBridge

/// Workspace v2 entity CRUD, Routing Schemes, Raw Config (Settings -> Advanced only),
/// and standardized macOS/iOS Storage & Path management actions for `NexusAppModel`.
extension NexusAppModel {
    func ensureStorageWritable() -> Bool {
        if let err = storageErrorMessage {
            actionErrorMessage = ClientStorageGuard.formatBlockedWriteMessage(err)
            return false
        }
        return true
    }

    @discardableResult
    func saveWorkspaceDocument(_ next: WorkspaceDocument, successStatus: String? = nil) async -> Bool {
        guard ensureStorageWritable() else { return false }
        let modeBefore = currentActiveConfigMode
        let normalized = next.normalizedForRestore()
        let store = WorkspaceStore(rootDirectory: resolvedPaths.dataDir, database: clientDatabase)
        do {
            workspace = try await store.save(normalized)
            if currentActiveConfigMode != modeBefore {
                cancelPendingSelectionAndReplayTasks()
            }
            actionErrorMessage = nil
            if let successStatus { statusSummary = successStatus }
            refreshStorageBreakdown()
            return true
        } catch {
            actionErrorMessage = "保存失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
            return false
        }
    }

    @discardableResult
    func persistGroupSelectedTarget(
        groupTag: String,
        memberTag: String,
        expectedConfigMode: String? = nil,
        expectedGroupID: String? = nil,
        selectionKey: String? = nil,
        expectedGeneration: UInt64? = nil,
        reportMissingGroupError: Bool = true
    ) async -> Bool {
        func isCurrent() -> Bool {
            guard !Task.isCancelled else { return false }
            if let expectedConfigMode, currentActiveConfigMode != expectedConfigMode { return false }
            if let selectionKey, let expectedGeneration, groupSelectionGenerations[selectionKey] != expectedGeneration {
                return false
            }
            return true
        }
        guard isCurrent(), ensureStorageWritable() else { return false }
        let store = WorkspaceStore(rootDirectory: resolvedPaths.dataDir, database: clientDatabase)

        let effectiveExpectedMode = expectedConfigMode ?? currentActiveConfigMode

        // Resolve the active config BEFORE resolving group tags so raw KDL tags (e.g. "proxy")
        // never overwrite a managed workspace group row.
        if let rawConfig = workspace.activeRawConfig {
            let rawConfigID = rawConfig.id
            do {
                let updated = try await store.updateRawConfigGroupSelection(
                    rawConfigId: rawConfigID,
                    groupTag: groupTag,
                    memberTag: memberTag,
                    expectedConfigMode: effectiveExpectedMode
                )
                guard isCurrent(), workspace.activeRawConfig?.id == rawConfigID else { return false }
                guard updated else {
                    if reportMissingGroupError { actionErrorMessage = "保存失败：未找到原始配置" }
                    return false
                }
                return true
            } catch is CancellationError {
                return false
            } catch {
                guard isCurrent() else { return false }
                actionErrorMessage = "保存失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
                return false
            }
        }

        let targetIdx: Int? = if let expectedGroupID {
            workspace.groups.firstIndex(where: { $0.id == expectedGroupID })
        } else {
            workspace.groups.firstIndex(where: { $0.tag == groupTag || $0.id == groupTag })
        }
        guard let idx = targetIdx else {
            if reportMissingGroupError, isCurrent() { actionErrorMessage = "保存失败：未找到策略组" }
            return false
        }
        let resolvedTargetId: String
        if let ob = workspace.outbounds.first(where: { $0.tag == memberTag || $0.id == memberTag }) {
            resolvedTargetId = ob.id
        } else if let grp = workspace.groups.first(where: { $0.tag == memberTag || $0.id == memberTag }) {
            resolvedTargetId = grp.id
        } else {
            resolvedTargetId = memberTag
        }
        let groupID = workspace.groups[idx].id
        do {
            let updated = try await store.updateGroupSelectedTarget(
                groupIdOrTag: groupID,
                selectedTarget: resolvedTargetId,
                expectedConfigMode: effectiveExpectedMode
            )
            guard isCurrent() else { return false }
            guard updated, let currentIdx = workspace.groups.firstIndex(where: { $0.id == groupID }) else {
                if reportMissingGroupError { actionErrorMessage = "保存失败：未找到策略组" }
                return false
            }
            workspace.groups[currentIdx].selectedTarget = resolvedTargetId
            return true
        } catch is CancellationError {
            return false
        } catch {
            guard isCurrent() else { return false }
            actionErrorMessage = "保存失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
            return false
        }
    }

    // MARK: - Outbounds, Groups & Subscriptions

    func importShareLink(_ rawURI: String) async {
        guard ensureStorageWritable() else { return }
        do {
            let parsed = try ShareLinkParser.parse(rawURI)
            let newID = WorkspaceStore.newOutboundID(existing: Set(workspace.outbounds.map(\.id)))
            let item = parsed.toWorkspaceOutbound(id: newID, sortOrder: workspace.outbounds.count)
            let next = try workspace.upsertingManualOutbound(item)
            let status = "已导入 \(item.displayName)"
            if await saveWorkspaceDocument(next, successStatus: status) {
                await applyWorkspaceAfterMutation(successStatus: status)
            }
        } catch {
            actionErrorMessage = "链接无效：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
    }

    func deleteOutbound(_ id: String) async {
        let next = workspace.removingOutbound(id: id)
        if await saveWorkspaceDocument(next, successStatus: "节点已删除") {
            await applyWorkspaceAfterMutation(successStatus: "节点已删除")
        }
    }

    func togglePinOutbound(_ id: String) async {
        var next = workspace
        guard let idx = next.outbounds.firstIndex(where: { $0.id == id }) else { return }
        next.outbounds[idx].pinned.toggle()
        await saveWorkspaceDocument(next)
    }

    func setOutboundDetour(outboundId: String, targetId: String) async {
        if !targetId.isEmpty && workspace.wouldCreateDetourCycle(outboundId: outboundId, targetId: targetId) {
            actionErrorMessage = "前置形成环路"
            return
        }
        var next = workspace
        guard let idx = next.outbounds.firstIndex(where: { $0.id == outboundId }) else { return }
        next.outbounds[idx].detourTarget = targetId
        next.outbounds[idx].detourBroken = false
        if await saveWorkspaceDocument(next, successStatus: "前置已更新") {
            await applyWorkspaceAfterMutation(successStatus: "前置已更新")
        }
    }

    func createGroup(_ group: WorkspaceGroup) async {
        var next = workspace
        next.groups.append(group)
        await saveWorkspaceDocument(next, successStatus: "已新建 \(group.displayName)")
    }

    func addSubscription(name: String, url: String, kind: WorkspaceSubscriptionKind) async {
        let safeURL = SubscriptionInfoParser.sanitizeSafeURL(url)
        guard !safeURL.isEmpty else {
            actionErrorMessage = "订阅链接无效"
            return
        }
        var next = workspace
        let sub = WorkspaceSubscriptionItem(
            id: WorkspaceStore.newSubscriptionID(),
            name: name,
            kind: kind,
            url: safeURL,
            updatedAtMs: Int64(Date().timeIntervalSince1970 * 1000)
        )
        next.subscriptions.append(sub)
        await saveWorkspaceDocument(next, successStatus: "已添加订阅")
    }

    func refreshSubscription(_ id: String) async {
        await fetchAndRefreshSubscription(id)
    }

    func deleteSubscription(_ id: String) async {
        var next = workspace
        next.subscriptions.removeAll { $0.id == id }
        next.outbounds.removeAll { $0.subscriptionId == id }
        if await saveWorkspaceDocument(next, successStatus: "订阅已删除") {
            await applyWorkspaceAfterMutation(successStatus: "订阅已删除")
        }
    }

    // MARK: - Routing Schemes & Simple DNS

    func selectRoutingScheme(_ id: String) async {
        guard ensureStorageWritable() else { return }
        guard workspace.routingSchemes.contains(where: { $0.id == id }) else { return }
        var next = workspace
        next.activeRoutingSchemeId = id
        guard await saveWorkspaceDocument(next) else { return }
        if outboundMode != "rule" {
            await setOutboundMode("rule")
        }
        if isRunning {
            await reloadConfig()
        }
    }

    func createRoutingScheme(name: String) async {
        var next = workspace
        let scheme = WorkspaceRoutingScheme(
            id: WorkspaceStore.newRoutingSchemeID(),
            name: name,
            domainStrategy: "as-is",
            defaultTarget: WorkspaceDocument.canonicalProxyGroupId,
            rules: WorkspaceDocument.defaultRoutingSchemes()[0].rules
        )
        next.routingSchemes.append(scheme)
        next.activeRoutingSchemeId = scheme.id
        await saveWorkspaceDocument(next, successStatus: "已新建方案")
    }

    func duplicateRoutingScheme(_ id: String) async {
        guard let source = workspace.routingSchemes.first(where: { $0.id == id }) else { return }
        var copy = source
        copy.id = WorkspaceStore.newRoutingSchemeID()
        copy.name = "\(source.name) 副本"
        var next = workspace
        next.routingSchemes.append(copy)
        next.activeRoutingSchemeId = copy.id
        await saveWorkspaceDocument(next, successStatus: "已复制方案")
    }

    func deleteRoutingScheme(_ id: String) async {
        guard workspace.routingSchemes.count > 1 else { return }
        var next = workspace
        next.routingSchemes.removeAll { $0.id == id }
        if next.activeRoutingSchemeId == id {
            next.activeRoutingSchemeId = next.routingSchemes.first?.id ?? "rs_default"
        }
        await saveWorkspaceDocument(next, successStatus: "方案已删除")
    }

    func updateRoutingScheme(_ scheme: WorkspaceRoutingScheme) async {
        var next = workspace
        guard let idx = next.routingSchemes.firstIndex(where: { $0.id == scheme.id }) else { return }
        next.routingSchemes[idx] = scheme
        if await saveWorkspaceDocument(next, successStatus: "方案已保存") {
            await applyWorkspaceAfterMutation(successStatus: "方案已保存")
        }
    }

    func updateSimpleDns(_ simple: WorkspaceSimpleDnsConfig) async {
        var next = workspace
        next.dns.mode = "simple"
        next.dns.simple = simple
        if await saveWorkspaceDocument(next, successStatus: "DNS 已保存") {
            await applyWorkspaceAfterMutation(successStatus: "DNS 已保存")
        }
    }

    // MARK: - Raw Config (Settings -> Advanced ONLY)

    func addRawConfig(name: String, kdl: String, overrideDns: Bool) async {
        var next = workspace
        let item = WorkspaceRawConfig(
            id: WorkspaceStore.newRawConfigID(),
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            untrusted: false,
            overrideDns: overrideDns,
            kdl: kdl
        )
        next.rawConfigs.append(item)
        await saveWorkspaceDocument(next, successStatus: "原始配置已保存")
    }

    func activateRawConfig(_ id: String) async {
        guard ensureStorageWritable() else { return }
        guard workspace.rawConfigs.contains(where: { $0.id == id }) else { return }
        var next = workspace
        next.activeConfigMode = "raw_config:\(id)"
        guard await saveWorkspaceDocument(next, successStatus: "已启用原始配置") else { return }
        cancelPendingSelectionAndReplayTasks()
        if isRunning {
            let reloadOutcome = await reloadConfig()
            if RawSelectionReplayPolicy.shouldReplayAfterRawActivation(reloadOutcome: reloadOutcome) {
                await restoreActiveRawConfigSelectionsIfNeeded(force: true)
            }
        } else {
            await applyWorkspaceAfterMutation(successStatus: "已启用原始配置")
        }
    }

    func exitRawConfigMode() async {
        guard ensureStorageWritable() else { return }
        var next = workspace
        next.activeConfigMode = "workspace"
        guard await saveWorkspaceDocument(next, successStatus: "已恢复标准模式") else { return }
        cancelPendingSelectionAndReplayTasks()
        await applyWorkspaceAfterMutation(successStatus: "已恢复标准模式")
    }

    func deleteRawConfig(_ id: String) async {
        var next = workspace
        next.rawConfigs.removeAll { $0.id == id }
        let wasActive = (next.activeConfigMode == "raw_config:\(id)")
        if wasActive {
            next.activeConfigMode = "workspace"
        }
        if await saveWorkspaceDocument(next, successStatus: "原始配置已删除") {
            if wasActive { cancelPendingSelectionAndReplayTasks() }
            try? await clientDatabase.deleteHostKV(WorkspaceStore.rawConfigSelectionsKey(for: id))
            await applyWorkspaceAfterMutation(successStatus: "原始配置已删除")
        }
    }

    // MARK: - Storage & Standardized Paths

    func refreshStorageBreakdown() {
        storageBreakdown = AppleStoragePaths.computeStorageBreakdown(paths: resolvedPaths)
    }

    func compactDatabase() async {
        guard ensureStorageWritable() else { return }
        do {
            try await clientDatabase.shrinkMemory()
            residentMemoryMiB = TunnelMemoryMonitor.currentResidentMemoryMiB()
            refreshStorageBreakdown()
            actionErrorMessage = nil
            statusSummary = "内存已回收"
        } catch {
            actionErrorMessage = "回收失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
    }

    func clearLocalCache() async {
        do {
            _ = try AppleStoragePaths.clearCacheDirectory(paths: resolvedPaths)
            refreshStorageBreakdown()
            actionErrorMessage = nil
            statusSummary = "本地缓存已清理"
        } catch {
            actionErrorMessage = "清理失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
    }

    func applyPathOverrides(_ overrides: ApplePathOverrides) async {
        do {
            let defaults = AppleStoragePaths.resolve(
                platform: resolvedPaths.platform,
                overrides: ApplePathOverrides(),
                isSandboxed: resolvedPaths.isSandboxed
            )
            let privilegedActive = hostConfig.desktop.enableTun || daemonState.isRegisteredOrPending
            try AppleStoragePaths.validateOverrides(
                overrides,
                platform: resolvedPaths.platform,
                isSandboxed: resolvedPaths.isSandboxed,
                privilegedTunActive: privilegedActive,
                defaultPaths: defaults
            )
            let nextPaths = AppleStoragePaths.resolve(
                platform: resolvedPaths.platform,
                overrides: overrides,
                isSandboxed: resolvedPaths.isSandboxed
            )
            try await clientDatabase.checkpointAndClose()
            try AppleStoragePaths.saveOverrides(
                overrides,
                to: bootstrapConfigDir,
                platform: resolvedPaths.platform,
                isSandboxed: resolvedPaths.isSandboxed,
                privilegedTunActive: privilegedActive,
                defaultPaths: defaults
            )
            cancelPendingSelectionAndReplayTasks()
            pendingBackupRestore = nil
            pendingCredentialReentryProfiles = []
            pathOverrides = overrides
            resolvedPaths = nextPaths
            let nextVault = WorkspaceSecretVault.live(
                workspaceID: WorkspaceSecretVault.workspaceID(forDatabaseURL: nextPaths.databaseURL)
            )
            workspaceSecretVault = nextVault
            clientDatabase = NexusClientDatabase(dbURL: nextPaths.databaseURL, secretVault: nextVault)
            composerBridge = Self.makeComposerBridge(paths: nextPaths, secretVault: nextVault, embeddedHooks: embeddedCoreHooks)
            session = ControlSocketSession(socketPath: nextPaths.controlSocketPath)
            var nextHost = hostConfig
            nextHost.applyResolvedPaths(nextPaths)
            hostConfig = nextHost
            await loadWorkspaceState()
            if !isStorageBlocked {
                actionErrorMessage = nil
                statusSummary = "路径已更新"
            }
        } catch {
            actionErrorMessage = NexusDisplayCopy.friendlyErrorMessage(error)
        }
    }

    func resetPathOverridesToDefault() async {
        await applyPathOverrides(ApplePathOverrides())
    }

    func exportWorkspaceBackupJSON() -> String? {
        guard !isStorageBlocked else { return nil }
        // Never export credentials, credential-bearing subscription URLs, raw KDL, or Keychain refs
        // to plaintext clipboard backups; record exact redacted fields for restore completeness checks.
        let backup = WorkspaceSecretVault.createRedactedBackup(from: workspace)
        return try? backup.encodeCanonicalJSON(pretty: true)
    }

    func importWorkspaceBackupJSON(_ rawJSON: String) async {
        guard ensureStorageWritable() else { return }
        do {
            let backup = try WorkspaceRedactedBackup.decode(from: rawJSON)
            let restored = try workspaceSecretVault.prepareBackupRestore(backup: backup, existing: workspace)
            if restored.requiresCredentialReentry {
                // Do NOT replace or commit the workspace while redacted credentials remain unresolved.
                pendingBackupRestore = restored
                let names = restored.profilesRequiringCredentialReentry.map(\.displayName)
                pendingCredentialReentryProfiles = names
                actionErrorMessage = "待补全凭据：\(names.joined(separator: "、"))"
                return
            }
            let status = restored.preservedOutboundIDs.isEmpty ? "备份已导入" : "备份已导入（已保留本机凭据）"
            guard await saveWorkspaceDocument(restored.document, successStatus: status) else { return }
            pendingBackupRestore = nil
            pendingCredentialReentryProfiles = []
            await applyWorkspaceAfterMutation(successStatus: status)
        } catch let secretError as WorkspaceSecretError {
            actionErrorMessage = "导入备份失败：\(NexusDisplayCopy.friendlyErrorMessage(secretError))"
        } catch {
            actionErrorMessage = "导入备份失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
    }

    func completePendingBackupRestore(reenteredValues: [String: String]) async {
        guard ensureStorageWritable(), let pending = pendingBackupRestore else { return }
        do {
            let updated = try pending.applyingReenteredCredentials(reenteredValues)
            if updated.requiresCredentialReentry {
                pendingBackupRestore = updated
                let names = updated.profilesRequiringCredentialReentry.map(\.displayName)
                pendingCredentialReentryProfiles = names
                actionErrorMessage = "仍有待补全凭据：\(names.joined(separator: "、"))"
                return
            }
            let status = updated.preservedOutboundIDs.isEmpty ? "备份已导入" : "备份已导入（已保留本机凭据）"
            guard await saveWorkspaceDocument(updated.document, successStatus: status) else { return }
            pendingBackupRestore = nil
            pendingCredentialReentryProfiles = []
            await applyWorkspaceAfterMutation(successStatus: status)
        } catch let secretError as WorkspaceSecretError {
            actionErrorMessage = "导入备份失败：\(NexusDisplayCopy.friendlyErrorMessage(secretError))"
        } catch {
            actionErrorMessage = "导入备份失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
    }

    func cancelPendingBackupRestore() {
        pendingBackupRestore = nil
        pendingCredentialReentryProfiles = []
    }
}
#endif
