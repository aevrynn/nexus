#if os(macOS) || os(iOS)
import Foundation
import NexusCoreBridge

/// Runtime component health and reload-restart state helpers for `NexusAppModel`.
extension NexusAppModel {
    var effectiveRestartRequired: Bool {
        isRunning && (statusRestartRequired || pendingReloadRestartRequired)
    }

    var effectiveRestartReasons: [String] {
        guard isRunning else { return [] }
        var seen: Set<String> = []
        var merged: [String] = []
        for reason in statusRestartReasons + pendingReloadRestartReasons where !reason.isEmpty {
            if seen.insert(reason).inserted { merged.append(reason) }
        }
        return merged
    }

    func applyReloadResult(_ result: ReloadOperationResult) {
        if result.restartRequired {
            pendingReloadRestartRequired = true
            pendingReloadRestartReasons = result.restartReasons
            statusSummary = NexusDisplayCopy.restartRequiredSummary(reasons: result.restartReasons)
        } else {
            pendingReloadRestartRequired = false
            pendingReloadRestartReasons = []
            statusSummary = "已重载"
        }
    }

    var currentActiveConfigMode: String {
        workspace.effectiveActiveConfigMode
    }

    func closeConnections(ids: [String]?) async {
        let client = httpControl
        var failure: String?
        if let ids {
            for start in stride(from: 0, to: ids.count, by: 256) {
                guard !Task.isCancelled, isRunning, client === httpControl else { return }
                let batch = Array(ids[start...].prefix(256))
                do {
                    let failed = try await client.closeBatch(ids: batch)
                    guard !Task.isCancelled, isRunning, client === httpControl else { return }
                    if !failed.isEmpty { failure = "部分连接未能断开" }
                    if let id = selectedConnectionDetail?.id, batch.contains(id), !failed.contains(id) {
                        dismissConnectionDetail()
                    }
                } catch {
                    failure = "断开失败 · \(NexusDisplayCopy.friendlyErrorMessage(error))"
                    if error is URLError { break }
                }
            }
        } else {
            do {
                try await client.closeAllConnections()
                dismissConnectionDetail()
            } catch {
                failure = "断开全部失败 · \(NexusDisplayCopy.friendlyErrorMessage(error))"
            }
        }
        guard !Task.isCancelled, client === httpControl else { return }
        actionErrorMessage = failure
        await refreshGroupsAndMetrics()
    }

    func toggleRunning() async {
        guard !isChangingConnection else { return }
        isChangingConnection = true
        defer { isChangingConnection = false }
        if isRunning {
            await stopService()
        } else {
            await startService()
        }
    }

    func restartService() async {
        guard !isChangingConnection else { return }
        isChangingConnection = true
        defer { isChangingConnection = false }
        await startService(restarting: true)
    }

    private func startService(restarting: Bool = false) async {
        guard ensureStorageWritable() else { return }
        do {
            _ = try await composeAndPublishActiveWorkspace()
        } catch {
            actionErrorMessage = "生成运行配置失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
            return
        }
        guard !Task.isCancelled else { return }
        // Leave the current service running if the next configuration cannot be published.
        if restarting { await stopService() }
        #if os(macOS)
        if daemonState == .notRegistered && tunElevationMode == .persistentDaemon {
            try? daemonController.register()
            daemonState = daemonController.status()
        }
        #endif
        await refreshStatus()
        await refreshGroupsAndMetrics()
    }

    private func stopService() async {
        embeddedCoreHooks?.requestStop()
        #if os(macOS)
        if daemonState == .enabled {
            try? await daemonController.unregister()
            daemonState = daemonController.status()
        }
        #endif
        statusRevision &+= 1
        metricsRevision &+= 1
        stopLiveStreams()
        cancelPendingSelectionAndReplayTasks()
        isRunning = false
        connectedSince = nil
        uptimeSeconds = 0
        pendingReloadRestartRequired = false
        pendingReloadRestartReasons = []
        statusSummary = "已停止"
        if !isStorageBlocked { actionErrorMessage = nil }
    }

    func cancelPendingSelectionAndReplayTasks() {
        rawSelectionReplayGeneration &+= 1
        rawSelectionReplayTask?.cancel()
        rawSelectionReplayTask = nil
        lastRestoredRawConfigId = nil
        for (key, task) in groupSelectionTasks {
            groupSelectionGenerations[key, default: 0] &+= 1
            task.cancel()
        }
        groupSelectionTasks.removeAll()
    }

    func selectionKey(for group: String, configMode: String? = nil) -> String {
        "\(configMode ?? currentActiveConfigMode)\u{1F}\(group)"
    }

    func refreshGroupSnapshot(allowingSelectionKey: String? = nil) async {
        let configModeBefore = currentActiveConfigMode
        let generationsBefore = groupSelectionGenerations
        let activeTasksBefore = Set(groupSelectionTasks.keys)
        let client = httpControl
        if let fetched = try? await client.groups(), !Task.isCancelled, client === httpControl {
            applyRefreshedGroups(
                fetched,
                configModeBefore: configModeBefore,
                generationsBefore: generationsBefore,
                activeTasksBefore: activeTasksBefore,
                allowingSelectionKey: allowingSelectionKey
            )
        }
    }

    func refreshGroupsAndMetrics(allowingSelectionKey: String? = nil) async {
        metricsRevision &+= 1
        let revision = metricsRevision
        let client = httpControl
        let before = lastSampleAt
        await refreshGroupSnapshot(allowingSelectionKey: allowingSelectionKey)
        guard !Task.isCancelled, client === httpControl, revision == metricsRevision else { return }
        async let eps = try? client.fetchEndpoints()
        async let diag = try? client.diagnostics()
        async let conns = try? client.connections()
        async let status = try? client.metrics()
        let result = await (eps, diag, conns, status)
        guard !Task.isCancelled, client === httpControl, revision == metricsRevision else { return }
        if let endpoints = result.0 { self.endpoints = endpoints }
        if let diagnostics = result.1 { self.diagnostics = diagnostics }
        if before == lastSampleAt {
            if let conns = result.2 { connections = conns }
            if let snap = result.3 {
                metrics = snap
                recordThroughputSample(up: snap.uploadBytes, down: snap.downloadBytes)
            }
        }
        residentMemoryMiB = TunnelMemoryMonitor.currentResidentMemoryMiB()
    }

    func selectMember(group: String, member: String) async {
        guard !isStorageBlocked else {
            actionErrorMessage = ClientStorageGuard.formatBlockedWriteMessage(storageErrorMessage ?? "")
            return
        }
        let expectedConfigMode = currentActiveConfigMode
        let key = selectionKey(for: group, configMode: expectedConfigMode)
        let expectedGroupID: String? = (workspace.activeRawConfig == nil)
            ? workspace.groups.first(where: { $0.tag == group || $0.id == group })?.id
            : nil
        let gen = groupSelectionGenerations[key, default: 0] &+ 1
        groupSelectionGenerations[key] = gen
        let previousTask = groupSelectionTasks[key]
        previousTask?.cancel()
        let task = Task { @MainActor in
            _ = await previousTask?.value
            @MainActor func isStillCurrent() -> Bool {
                guard !Task.isCancelled,
                      gen == groupSelectionGenerations[key],
                      currentActiveConfigMode == expectedConfigMode
                else { return false }
                if let expectedGroupID {
                    return workspace.groups.contains(where: { $0.id == expectedGroupID })
                }
                return true
            }
            guard isStillCurrent() else { return }

            // Gate UI update and Core hot-switch on confirmed SQLite persistence first.
            let persisted = await persistGroupSelectedTarget(
                groupTag: group,
                memberTag: member,
                expectedConfigMode: expectedConfigMode,
                expectedGroupID: expectedGroupID,
                selectionKey: key,
                expectedGeneration: gen
            )
            guard persisted, isStillCurrent() else { return }

            let previousGroup = groups.first(where: { $0.tag == group })
            if let idx = groups.firstIndex(where: { $0.tag == group }) {
                let current = groups[idx]
                let memberDisplay = current.members.first(where: { $0.name == member })?.displayTitle
                groups[idx] = OutboundGroupSnapshot(
                    tag: current.tag,
                    displayName: current.displayName,
                    mode: current.mode,
                    active: member,
                    selectedDisplayName: memberDisplay,
                    manualOverride: true,
                    members: current.members
                )
            }

            guard isRunning else {
                actionErrorMessage = nil
                return
            }

            do {
                try await httpControl.selectGroup(tag: group, member: member)
                guard isStillCurrent() else { return }
                actionErrorMessage = nil
            } catch {
                guard isStillCurrent() else { return }
                do {
                    _ = try await session.selectOutbound(group: group, member: member)
                    guard isStillCurrent() else { return }
                    actionErrorMessage = nil
                } catch {
                    guard isStillCurrent() else { return }
                    if let previousGroup, let idx = groups.firstIndex(where: { $0.tag == group }) {
                        groups[idx] = previousGroup
                        if !previousGroup.active.isEmpty {
                            _ = await persistGroupSelectedTarget(
                                groupTag: group,
                                memberTag: previousGroup.active,
                                expectedConfigMode: expectedConfigMode,
                                expectedGroupID: expectedGroupID,
                                selectionKey: key,
                                expectedGeneration: gen,
                                reportMissingGroupError: false
                            )
                        }
                    }
                    actionErrorMessage = "切换失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
                }
            }
            guard isStillCurrent() else { return }
            await refreshGroupsAndMetrics(allowingSelectionKey: key)
        }
        groupSelectionTasks[key] = task
        await withTaskCancellationHandler {
            await task.value
        } onCancel: {
            task.cancel()
        }
        if groupSelectionGenerations[key] == gen {
            groupSelectionTasks[key] = nil
        }
    }

    func applyRefreshedGroups(
        _ fetched: [OutboundGroupSnapshot],
        configModeBefore: String,
        generationsBefore: [String: UInt64],
        activeTasksBefore: Set<String>,
        allowingSelectionKey: String? = nil
    ) {
        guard !Task.isCancelled, currentActiveConfigMode == configModeBefore else { return }
        let currentByTag = Dictionary(groups.map { ($0.tag, $0) }, uniquingKeysWith: { _, last in last })
        groups = fetched.map { incoming in
            let key = selectionKey(for: incoming.tag, configMode: configModeBefore)
            let genChanged = groupSelectionGenerations[key] != generationsBefore[key]
            let isOwnKey = (allowingSelectionKey != nil && key == allowingSelectionKey)
            let hasInFlight = !isOwnKey && (groupSelectionTasks[key] != nil || activeTasksBefore.contains(key))
            if (genChanged || hasInFlight), let existing = currentByTag[incoming.tag] {
                return existing
            }
            return incoming
        }
    }

    func mirrorExternalSelectorChange(groupTag: String, memberTag: String) {
        let configMode = currentActiveConfigMode
        let key = selectionKey(for: groupTag, configMode: configMode)
        guard groupSelectionTasks[key] == nil else { return }
        let gen = groupSelectionGenerations[key, default: 0] &+ 1
        groupSelectionGenerations[key] = gen
        let expectedGroupID: String? = (workspace.activeRawConfig == nil)
            ? workspace.groups.first(where: { $0.tag == groupTag || $0.id == groupTag })?.id
            : nil
        if let idx = groups.firstIndex(where: { $0.tag == groupTag }) {
            let current = groups[idx]
            let memberDisplay = current.members.first(where: { $0.name == memberTag })?.displayTitle
            groups[idx] = OutboundGroupSnapshot(
                tag: current.tag,
                displayName: current.displayName,
                mode: current.mode,
                active: memberTag,
                selectedDisplayName: memberDisplay,
                manualOverride: true,
                members: current.members
            )
        }
        let task = Task<Void, Never> { @MainActor [weak self] in
            guard let self else { return }
            await self.persistGroupSelectedTarget(
                groupTag: groupTag,
                memberTag: memberTag,
                expectedConfigMode: configMode,
                expectedGroupID: expectedGroupID,
                selectionKey: key,
                expectedGeneration: gen,
                reportMissingGroupError: false
            )
            if self.groupSelectionGenerations[key] == gen {
                self.groupSelectionTasks[key] = nil
            }
        }
        groupSelectionTasks[key] = task
    }

    private func isRawReplayStillCurrent(generation: UInt64, expectedMode: String) -> Bool {
        !Task.isCancelled
            && rawSelectionReplayGeneration == generation
            && isRunning
            && currentActiveConfigMode == expectedMode
    }

    func restoreActiveRawConfigSelectionsIfNeeded(force: Bool = false) async {
        guard !isStorageBlocked, isRunning, let rawConfig = workspace.activeRawConfig else { return }
        let rawConfigID = rawConfig.id
        let expectedMode = "raw_config:\(rawConfigID)"
        if !force && lastRestoredRawConfigId == rawConfigID { return }
        rawSelectionReplayTask?.cancel()
        rawSelectionReplayGeneration &+= 1
        let replayGen = rawSelectionReplayGeneration
        let gensBefore = groupSelectionGenerations
        let store = WorkspaceStore(rootDirectory: resolvedPaths.dataDir, database: clientDatabase)
        let task = Task<Void, Never> { @MainActor in
            let status = await RawSelectionReplayPolicy.executeReplay(
                loadSelections: {
                    try await store.loadRawConfigGroupSelections(rawConfigId: rawConfigID)
                },
                isStillCurrent: {
                    await self.isRawReplayStillCurrent(generation: replayGen, expectedMode: expectedMode)
                },
                applySelection: { groupTag, memberTag in
                    let key = await self.selectionKey(for: groupTag, configMode: expectedMode)
                    return await self.replayRawSelectionThroughQueue(
                        groupTag: groupTag,
                        memberTag: memberTag,
                        expectedMode: expectedMode,
                        expectedGenerationBefore: gensBefore[key]
                    )
                }
            )
            guard isRawReplayStillCurrent(generation: replayGen, expectedMode: expectedMode) else { return }
            if status.shouldMarkRestored {
                lastRestoredRawConfigId = rawConfigID
            }
            switch status {
            case .completedApplied(let appliedCount, _) where appliedCount > 0:
                await refreshGroupsAndMetrics()
            case .retryableApplyFailure(let appliedCount) where appliedCount > 0:
                await refreshGroupsAndMetrics()
            default:
                break
            }
        }
        rawSelectionReplayTask = task
        await withTaskCancellationHandler {
            await task.value
        } onCancel: {
            task.cancel()
        }
        if rawSelectionReplayGeneration == replayGen {
            rawSelectionReplayTask = nil
        }
    }

    /// Routes both HTTP and control-socket raw-config selection replay through the per-group
    /// selection queue (`groupSelectionTasks[key]` + `groupSelectionGenerations[key]`) and revalidates
    /// group generation before falling back to the control socket.
    /// Returns `.some(true)` if restored, `.some(false)` if failed, or `.none` if skipped/superseded.
    private func replayRawSelectionThroughQueue(
        groupTag: String,
        memberTag: String,
        expectedMode: String,
        expectedGenerationBefore: UInt64?
    ) async -> Bool? {
        let key = selectionKey(for: groupTag, configMode: expectedMode)
        if groupSelectionTasks[key] != nil || groupSelectionGenerations[key] != expectedGenerationBefore {
            return nil
        }
        let gen = groupSelectionGenerations[key, default: 0] &+ 1
        groupSelectionGenerations[key] = gen
        let work = Task<Bool, Never> { @MainActor in
            @MainActor func isStillCurrent() -> Bool {
                !Task.isCancelled
                    && isRunning
                    && currentActiveConfigMode == expectedMode
                    && groupSelectionGenerations[key] == gen
            }
            guard isStillCurrent() else { return false }
            do {
                try await httpControl.selectGroup(tag: groupTag, member: memberTag)
                return isStillCurrent()
            } catch {
                guard isStillCurrent() else { return false }
                do {
                    _ = try await session.selectOutbound(group: groupTag, member: memberTag)
                    return isStillCurrent()
                } catch {
                    return false
                }
            }
        }
        let queueTask = Task<Void, Never> { @MainActor in
            await withTaskCancellationHandler {
                _ = await work.value
            } onCancel: {
                work.cancel()
            }
        }
        groupSelectionTasks[key] = queueTask
        let restored = await withTaskCancellationHandler {
            await work.value
        } onCancel: {
            queueTask.cancel()
        }
        if groupSelectionGenerations[key] == gen {
            groupSelectionTasks[key] = nil
            return restored
        }
        return nil
    }
}
#endif
