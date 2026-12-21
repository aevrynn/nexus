#if os(macOS) || os(iOS)
import Foundation
import Observation
import NexusCoreBridge

/// Control API, Keychain, Daemon, and runtime state actions for `NexusAppModel`.
extension NexusAppModel {
    func loadWorkspaceState(rootDirectory: URL? = nil) async {
        let baseDir = rootDirectory ?? resolvedPaths.dataDir
        let db = rootDirectory.map { NexusClientDatabase(rootDirectory: $0) } ?? clientDatabase

        let elevGen = elevationSaveGeneration
        if rootDirectory == nil, let pending = elevationSaveTask { await pending.value }
        let themeGen = themeSaveGeneration
        if rootDirectory == nil, let pendingTheme = themeSaveTask { await pendingTheme.value }
        let langGen = languageSaveGeneration
        if rootDirectory == nil, let pendingLang = languageSaveTask { await pendingLang.value }

        let outcome = await ClientStorageGuard.loadOrBlock(
            rootDirectory: baseDir,
            database: db,
            defaultPlatform: resolvedPaths.platform
        )
        guard case .ready(let snapshot) = outcome else {
            if case .blocked(let message) = outcome {
                storageErrorMessage = message
                actionErrorMessage = message
            }
            refreshStorageBreakdown()
            return
        }

        storageErrorMessage = nil
        let previousMode = currentActiveConfigMode
        workspace = snapshot.workspace.normalizedForRestore()
        if currentActiveConfigMode != previousMode {
            cancelPendingSelectionAndReplayTasks()
        }
        var loadedHost = snapshot.hostConfig
        loadedHost.applyResolvedPaths(resolvedPaths)
        hostConfig = loadedHost
        rebuildControlClient(fromListen: loadedHost.controlHttpListen)

        let savedMode = await PrivilegedDaemonController.loadSavedElevationMode(from: db)
        if (rootDirectory != nil || elevationSaveGeneration == elevGen), savedMode != _storedTunElevationMode {
            withMutation(keyPath: \.tunElevationMode) { _storedTunElevationMode = savedMode }
        }
        let savedTheme = await ThemePreferenceStore.load(from: db)
        if (rootDirectory != nil || themeSaveGeneration == themeGen), savedTheme != themePreset {
            themePreset = savedTheme
        }
        let savedLang = await LanguagePreferenceStore.load(from: db)
        if (rootDirectory != nil || languageSaveGeneration == langGen), savedLang != appLanguage {
            appLanguage = savedLang
        }

        let tel = snapshot.telemetry
        if !tel.outboundMode.isEmpty, outboundModeTransition.pendingFrom == nil {
            outboundModeTransition.syncConfirmed(tel.outboundMode)
            outboundMode = outboundModeTransition.current
        }
        if tel.unreadUnexpectedCrash && !tel.lastCrashReason.isEmpty {
            hasUnreadCrashBanner = true
            actionErrorMessage = "上次异常退出：\(tel.lastCrashReason)"
        }
        refreshStorageBreakdown()
    }

    func clearActionError() {
        actionErrorMessage = nil
        if hasUnreadCrashBanner {
            hasUnreadCrashBanner = false
            let dataDir = resolvedPaths.dataDir
            let db = clientDatabase
            Task {
                let store = TelemetryStore(rootDirectory: dataDir, database: db)
                _ = try? await store.clearUnexpectedCrash()
            }
        }
    }

    func setThemePreset(_ preset: NexusThemePreset) {
        guard !isStorageBlocked else {
            actionErrorMessage = ClientStorageGuard.formatBlockedWriteMessage(storageErrorMessage ?? "")
            return
        }
        guard preset != themePreset else { return }
        themeSaveGeneration &+= 1
        themePreset = preset
        let db = clientDatabase
        let previous = themeSaveTask
        themeSaveTask = Task {
            _ = await previous?.value
            try? await ThemePreferenceStore.save(preset, to: db)
        }
    }

    func queryDnsForPalette(domain: String) async -> Result<DnsQueryResponse, Error> {
        do {
            return .success(try await httpControl.queryDns(name: domain, type: "A", server: nil))
        } catch {
            return .failure(error)
        }
    }

    func saveHostConfig() async {
        guard !isStorageBlocked else {
            actionErrorMessage = ClientStorageGuard.formatBlockedWriteMessage(storageErrorMessage ?? "")
            return
        }
        var next = hostConfig
        // Settings / Inbounds UI edits `desktop.*`; clear any stale explicit `inbounds[]` so `canonicalInbounds()` takes effect.
        next.inbounds = []
        next.applyResolvedPaths(resolvedPaths)
        let store = HostConfigStore(rootDirectory: resolvedPaths.dataDir, database: clientDatabase)
        do {
            let saved = try await store.save(next)
            hostConfig = saved
            rebuildControlClient(fromListen: saved.controlHttpListen)
            actionErrorMessage = nil
            statusSummary = "设置已保存"
            await applyWorkspaceAfterMutation(successStatus: "设置已保存")
        } catch {
            actionErrorMessage = "保存失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
    }

    func saveBearerToken(_ rawToken: String) {
        let trimmed = rawToken.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        if keychainStore.saveToken(trimmed) {
            hasStoredBearerToken = true
            rebuildControlClient(fromListen: hostConfig.controlHttpListen)
            actionErrorMessage = nil
            statusSummary = "密钥已保存"
        } else {
            actionErrorMessage = "保存密钥失败"
        }
    }

    func clearBearerToken() {
        keychainStore.deleteToken()
        hasStoredBearerToken = false
        rebuildControlClient(fromListen: hostConfig.controlHttpListen)
        actionErrorMessage = nil
        statusSummary = "密钥已清除"
    }

    func rebuildControlClient(fromListen listen: String) {
        let trimmed = listen.trimmingCharacters(in: .whitespacesAndNewlines)
        let urlString = trimmed.hasPrefix("http://") || trimmed.hasPrefix("https://")
            ? trimmed
            : "http://\(trimmed.isEmpty ? "127.0.0.1:9090" : trimmed)"
        guard let url = URL(string: urlString) else { return }
        controlEndpoint = url.absoluteString
        let token = keychainStore.loadToken()
        guard url != activeControlURL || token != activeControlToken else { return }
        activeControlURL = url
        activeControlToken = token
        let wasRunning = isRunning
        stopLiveStreams()
        httpControl = HttpControlClient(baseURL: url, bearerToken: token)
        if wasRunning { startLiveStreams() }
    }

    func refreshStatus() async {
        daemonState = daemonController.status()
        loginItemStatus = LoginItemManager.currentStatus()
        await loadWorkspaceState()
        if let snap = try? await httpControl.statusSnapshot() {
            applyStatusSnapshot(snap)
            if !isStorageBlocked { actionErrorMessage = nil }
            let modeGen = outboundModeTransition.generation
            if let modeSnap = try? await httpControl.fetchMode(), modeGen == outboundModeTransition.generation {
                outboundModeTransition.syncConfirmed(modeSnap.mode)
                outboundMode = outboundModeTransition.current
            }
            await restoreActiveRawConfigSelectionsIfNeeded()
            startLiveStreams()
            return
        }
        do {
            let text = try await session.status()
            isRunning = true
            if connectedSince == nil { connectedSince = Date() }
            if !isStorageBlocked { actionErrorMessage = nil }
            statusSummary = NexusDisplayCopy.coreStateTitle(text.trimmingCharacters(in: .whitespacesAndNewlines))
            await restoreActiveRawConfigSelectionsIfNeeded()
        } catch {
            isRunning = false
            connectedSince = nil
            uptimeSeconds = 0
            cancelPendingSelectionAndReplayTasks()
            pendingReloadRestartRequired = false
            pendingReloadRestartReasons = []
            stopLiveStreams()
            statusSummary = "未连接"
            if !isStorageBlocked { actionErrorMessage = NexusDisplayCopy.friendlyErrorMessage(error) }
        }
    }

    func setOutboundMode(_ mode: String) async {
        let (_, gen) = outboundModeTransition.begin(to: mode)
        outboundMode = outboundModeTransition.current
        let telStore = TelemetryStore(rootDirectory: resolvedPaths.dataDir, database: clientDatabase)
        do {
            let updated = try await httpControl.setMode(mode)
            guard outboundModeTransition.commit(updated.mode, for: gen) else { return }
            outboundMode = outboundModeTransition.current
            if !isStorageBlocked { _ = try? await telStore.setOutboundMode(updated.mode) }
            if !isStorageBlocked { actionErrorMessage = nil }
            let title = NexusDisplayCopy.outboundModeTitle(updated.mode)
            statusSummary = "\(title)模式"
        } catch {
            guard let reverted = outboundModeTransition.rollback(for: gen) else { return }
            outboundMode = reverted
            if !isStorageBlocked { _ = try? await telStore.setOutboundMode(reverted) }
            actionErrorMessage = "切换失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
    }

    @discardableResult
    func reloadConfig() async -> ReloadApplyOutcome {
        let published: (result: WorkspaceComposeResult, target: ApplePublishTarget)
        do {
            published = try await composeAndPublishActiveWorkspace()
        } catch {
            actionErrorMessage = "重载失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
            return .failed
        }
        let reloadResult: ReloadOperationResult
        do {
            reloadResult = try await httpControl.reloadDetailed()
        } catch {
            do {
                let raw = try await session.reload()
                reloadResult = ReloadOperationResult.parseWire(raw)
            } catch {
                actionErrorMessage = "重载失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
                return .failed
            }
        }
        let finalResult = reloadResult.isPending
            ? await pollReloadUntilTerminal(reloadResult)
            : reloadResult
        if finalResult.isBusy {
            actionErrorMessage = "重载正在进行，请稍后再试"
            return .failed
        }
        if finalResult.isFailed {
            actionErrorMessage = finalResult.detail.isEmpty ? "重载失败" : "重载失败：\(finalResult.detail)"
            return .failed
        }
        actionErrorMessage = nil
        applyReloadResult(finalResult)
        if finalResult.restartRequired {
            return .restartRequired
        }
        // Defer orphan secret GC strictly until confirmed live apply (retaining previous generation).
        _ = await composerBridge.commitAppliedSecretGeneration(
            secretsDir: published.target.secretsDir.path,
            appliedSecretFiles: published.result.secretFiles
        )
        return .appliedLive
    }

    func applyLogLevel(_ level: String, domain: String = "global") async {
        let previous = logLevel
        logLevelGeneration &+= 1
        let gen = logLevelGeneration
        logLevel = level
        do {
            try await httpControl.setLogLevel(domain: domain, level: level)
            guard gen == logLevelGeneration else { return }
            actionErrorMessage = nil
        } catch {
            do {
                _ = try await session.setLogLevel(level, domain: domain)
                guard gen == logLevelGeneration else { return }
                actionErrorMessage = nil
            } catch {
                guard gen == logLevelGeneration else { return }
                logLevel = previous
                actionErrorMessage = "日志级别失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
            }
        }
        guard gen == logLevelGeneration else { return }
        await refreshLogs()
    }

    func refreshLogs() async {
        let gen = logsGeneration
        let client = httpControl
        guard let snap = try? await client.logs(level: "trace", domain: "", search: "", limit: 200) else { return }
        guard !Task.isCancelled, gen == logsGeneration else { return }
        logs = snap.entries
    }

    func clearLogs() {
        logsGeneration &+= 1
        logs = []
    }

    func dismissConnectionDetail() {
        inspectConnectionGeneration &+= 1
        inspectConnectionTask?.cancel()
        inspectConnectionTask = nil
        selectedConnectionDetail = nil
    }

    func inspectConnection(id: String) async {
        inspectConnectionTask?.cancel()
        inspectConnectionGeneration &+= 1
        let gen = inspectConnectionGeneration
        let client = httpControl
        let task = Task<Void, Never> { @MainActor [weak self] in
            let detail = try? await client.connectionDetail(id: id)
            guard let self, gen == self.inspectConnectionGeneration, !Task.isCancelled else { return }
            if let detail {
                self.selectedConnectionDetail = detail
            } else if let cached = self.connections.first(where: { $0.id == id }) {
                self.selectedConnectionDetail = cached
            }
        }
        inspectConnectionTask = task
        await withTaskCancellationHandler {
            await task.value
        } onCancel: {
            task.cancel()
        }
        if inspectConnectionGeneration == gen {
            inspectConnectionTask = nil
        }
    }

    func resetGroupAuto(group: String) async {
        do {
            try await httpControl.resetGroupAuto(tag: group)
            actionErrorMessage = nil
        } catch {
            do {
                _ = try await session.resetGroupAuto(group: group)
                actionErrorMessage = nil
            } catch {
                actionErrorMessage = "恢复自动失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
            }
        }
        await refreshGroupsAndMetrics()
    }

    func probeGroup(group: String) async {
        await probeGroupWithSelectorFallback(group: group)
    }

    func probeOutbound(tag: String) async {
        let title = workspace.targetDisplayName(for: tag)
        guard probingOutbounds.insert(tag).inserted else { return }
        defer { probingOutbounds.remove(tag) }
        do {
            let res = try await httpControl.probeOutbound(tag: tag)
            let stateText = NexusDisplayCopy.coreStateTitle(res.state)
            lastProbeBanner = res.latencyMs.map { "\(title) · \(stateText) · \($0) ms" } ?? "\(title) · \(stateText)"
        } catch {
            lastProbeBanner = "\(title) · 测速失败"
        }
        await refreshGroupsAndMetrics()
    }

    func refreshRules() async {
        if let fetched = try? await httpControl.fetchRules() { rules = fetched }
    }

    func runDnsQuery(name: String, type: String, server: String?) async {
        dnsQueryTask?.cancel()
        dnsQueryGeneration &+= 1
        let gen = dnsQueryGeneration
        isQueryingDns = true
        dnsError = nil
        let client = httpControl
        let task = Task<Void, Never> { @MainActor [weak self] in
            do {
                let response = try await client.queryDns(name: name, type: type, server: server)
                guard let self, gen == self.dnsQueryGeneration, !Task.isCancelled else { return }
                self.dnsResponse = response
                self.dnsError = nil
                self.isQueryingDns = false
            } catch {
                guard let self, gen == self.dnsQueryGeneration, !Task.isCancelled else { return }
                self.dnsError = NexusDisplayCopy.friendlyErrorMessage(error)
                self.isQueryingDns = false
            }
        }
        dnsQueryTask = task
        await withTaskCancellationHandler {
            await task.value
        } onCancel: {
            task.cancel()
        }
        if dnsQueryGeneration == gen {
            dnsQueryTask = nil
            if isQueryingDns { isQueryingDns = false }
        }
    }

    func flushFakeIpCache() async {
        do {
            let res = try await httpControl.flushFakeIpCache()
            cacheActionMessage = "FakeIP 已刷新 (\(res.flushed))"
            actionErrorMessage = nil
        } catch {
            let msg = "FakeIP 刷新失败"
            cacheActionMessage = msg
            actionErrorMessage = msg
        }
    }

    func clearCache(scope: String = "all") async {
        let label = scope == "dns" ? "DNS 缓存" : "缓存"
        do {
            try await httpControl.clearCache(scope: scope)
            cacheActionMessage = "\(label)已清空"
            actionErrorMessage = nil
        } catch {
            let msg = "清空\(label)失败"
            cacheActionMessage = msg
            actionErrorMessage = msg
        }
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

    func registerDaemon() {
        do {
            try daemonController.register()
            daemonState = daemonController.status()
            actionErrorMessage = nil
        } catch {
            actionErrorMessage = "启用后台服务失败"
        }
    }

    func unregisterDaemon() async {
        do {
            try await daemonController.unregister()
            daemonState = daemonController.status()
            actionErrorMessage = nil
        } catch {
            actionErrorMessage = "停用后台服务失败"
        }
    }

    func registerLoginItem() {
        do {
            try LoginItemManager.register()
            loginItemStatus = LoginItemManager.currentStatus()
            actionErrorMessage = nil
        } catch {
            actionErrorMessage = "启用自启失败"
        }
    }

    func unregisterLoginItem() async {
        do {
            try await LoginItemManager.unregister()
            loginItemStatus = LoginItemManager.currentStatus()
            actionErrorMessage = nil
        } catch {
            actionErrorMessage = "取消自启失败"
        }
    }
}
#endif
