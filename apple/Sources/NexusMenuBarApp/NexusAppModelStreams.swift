#if os(macOS) || os(iOS)
import Foundation
#if canImport(Darwin)
import Darwin
#endif
import NexusCoreBridge

enum TelemetryClient { case dashboard, menu, mobile }

/// Live WebSocket stream lifecycle and 1Hz counter/structural snapshot updates for `NexusAppModel`.
extension NexusAppModel {
    func startLiveStreams() {
        guard wsStreamTask == nil, isRunning, !visibleClients.isEmpty else { return }
        let client = httpControl
        let generation = liveStreamGeneration
        wsStreamTask = Task { [weak self] in
            var backoffNs: UInt64 = 1_000_000_000
            while !Task.isCancelled {
                guard let self, self.liveStreamGeneration == generation, self.isRunning else { break }
                let sinceSeq = self.logs.last?.seq ?? 0
                do {
                    for try await event in client.streamControlWebSocket(
                        channels: ControlWsChannel.allCases,
                        since: sinceSeq,
                        intervalMs: 1000
                    ) {
                        guard !Task.isCancelled, self.liveStreamGeneration == generation else { break }
                        if case .metrics = event { backoffNs = 1_000_000_000 }
                        self.handleControlWsEvent(event)
                    }
                } catch {}
                guard !Task.isCancelled, self.liveStreamGeneration == generation, self.isRunning else { break }
                self.isWebSocketActive = false
                self.isLogStreaming = false
                let delay = backoffNs
                backoffNs = min(backoffNs * 2, 15_000_000_000)
                try? await Task.sleep(nanoseconds: delay)
            }
            guard let self, self.liveStreamGeneration == generation else { return }
            self.wsStreamTask = nil
            self.isWebSocketActive = false
            self.isLogStreaming = false
        }
    }

    func handleControlWsEvent(_ event: ControlWsEvent) {
        switch event {
        case .connected:
            isWebSocketActive = true
            isLogStreaming = !isLogPaused
        case .authOk, .subscribed, .pong:
            break
        case .log(let entry):
            if !isLogPaused { appendLogEntry(entry) }
        case .connections(let snap):
            connections = snap.connections
        case .metrics(let snap):
            applyStatusSnapshot(snap)
        case .selectorChanged(let groupTag, let memberTag):
            mirrorExternalSelectorChange(groupTag: groupTag, memberTag: memberTag)
        case .serverError(_, let message):
            if !message.isEmpty { actionErrorMessage = "连接中断" }
        }
    }

    func stopLiveStreams() {
        liveStreamGeneration &+= 1
        wsStreamTask?.cancel()
        wsStreamTask = nil
        isWebSocketActive = false
        isLogStreaming = false
        lastSampleAt = nil
        rxRateBytesPerSec = 0
        txRateBytesPerSec = 0
    }

    func toggleLogPause() {
        isLogPaused.toggle()
        if isWebSocketActive {
            isLogStreaming = !isLogPaused
            return
        }
        if isLogPaused {
            isLogStreaming = false
        } else if isRunning {
            startLiveStreams()
        }
    }

    /// Updates 1Hz counters while mutating structural status fields strictly on `!=`
    /// so steady-state ticks never cascade invalidation into root/header views.
    func applyStatusSnapshot(_ snap: StatusSnapshot) {
        let nextRunning = snap.state.lowercased() == "running"
        if isRunning != nextRunning { isRunning = nextRunning }
        if nextRunning {
            let since = connectedSince ?? Date()
            if connectedSince == nil { connectedSince = since }
            let elapsed = UInt64(max(0, Int(Date().timeIntervalSince(since))))
            if uptimeSeconds != elapsed { uptimeSeconds = elapsed }
        } else {
            if connectedSince != nil { connectedSince = nil }
            if uptimeSeconds != 0 { uptimeSeconds = 0 }
        }
        if runtimeComponents != snap.components { runtimeComponents = snap.components }
        if statusRestartRequired != snap.restartRequired { statusRestartRequired = snap.restartRequired }
        if statusRestartReasons != snap.restartReasons { statusRestartReasons = snap.restartReasons }
        if statusWorkers != snap.workers { statusWorkers = snap.workers }
        if statusListeners != snap.listeners { statusListeners = snap.listeners }
        if !nextRunning {
            cancelPendingSelectionAndReplayTasks()
            if pendingReloadRestartRequired { pendingReloadRestartRequired = false }
            if !pendingReloadRestartReasons.isEmpty { pendingReloadRestartReasons = [] }
        }
        let nextSummary = snap.hasDegradedComponents ? "部分异常" : NexusDisplayCopy.coreStateTitle(snap.state)
        if statusSummary != nextSummary { statusSummary = nextSummary }
        metrics = MetricsSnapshot(
            controlGeneration: snap.controlGeneration,
            activeSessions: snap.activeSessions,
            uploadBytes: snap.uploadBytesTotal,
            downloadBytes: snap.downloadBytesTotal
        )
        recordThroughputSample(up: snap.uploadBytesTotal, down: snap.downloadBytesTotal)
        let nextMem = TunnelMemoryMonitor.currentResidentMemoryMiB()
        if abs(residentMemoryMiB - nextMem) >= 0.05 {
            residentMemoryMiB = nextMem
        }
    }

    func recordThroughputSample(up: UInt64, down: UInt64) {
        let now = ProcessInfo.processInfo.systemUptime
        if let prev = lastSampleAt {
            let dt = max(0.2, now - prev)
            let dUp = up >= lastSampleUp ? Double(up - lastSampleUp) / dt : 0
            let dDown = down >= lastSampleDown ? Double(down - lastSampleDown) / dt : 0
            txRateBytesPerSec = dUp
            rxRateBytesPerSec = dDown
            txHistory.append(dUp)
            rxHistory.append(dDown)
            if txHistory.count > 60 { txHistory.removeFirst(txHistory.count - 60) }
            if rxHistory.count > 60 { rxHistory.removeFirst(rxHistory.count - 60) }
        }
        lastSampleUp = up
        lastSampleDown = down
        lastSampleAt = now
    }

    func appendLogEntry(_ entry: LogRingEntry) {
        if logs.last?.seq == entry.seq { return }
        logs.append(entry)
        if logs.count > 500 { logs.removeFirst(logs.count - 500) }
    }

    func showClient(_ client: TelemetryClient) async {
        guard !Task.isCancelled else { return }
        visibleClients.insert(client)
        await refreshStatus()
        guard !Task.isCancelled, visibleClients.contains(client) else { return }
        startLiveStreams()
        guard isRunning else { return }
        await refreshGroupsAndMetrics()
        if client != .menu && !Task.isCancelled && rules.isEmpty { await refreshRules() }
    }

    func hideClient(_ client: TelemetryClient) {
        guard visibleClients.remove(client) != nil, visibleClients.isEmpty else { return }
        stopLiveStreams()
        cancelProbe()
        let db = clientDatabase
        Task {
            try? await db.shrinkMemory()
            #if canImport(Darwin)
            malloc_zone_pressure_relief(nil, 0)
            #endif
        }
    }
}
#endif
