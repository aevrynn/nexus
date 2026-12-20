#if os(macOS) || os(iOS)
import Foundation
import SwiftUI
import NexusCoreBridge
import NexusSharedUI

/// Dedicated `Inbounds` (`入站`) screen hosting Local Inbounds (`Mixed / HTTP / SOCKS5`, macOS)
/// and `TUN Mode` controls inside a native grouped Form with shared Save footer bar.
struct InboundsPane: View {
    @Bindable var model: NexusAppModel
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.nexusTheme) private var theme

    var body: some View {
        ScrollViewReader { proxy in
            Form {
                if model.effectiveRestartRequired {
                    Section {
                        RuntimeHealthNoticeBanner(
                            restartRequired: true,
                            restartReasons: model.effectiveRestartReasons,
                            components: model.runtimeComponents,
                            onRestartCore: { Task { await model.restartService() } }
                        )
                    }
                    #if os(iOS)
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                    #endif
                }
                #if os(macOS)
                SettingsLocalInboundsSection(model: model)
                #endif
                SettingsTunSection(model: model)
                    #if os(iOS)
                    .listRowBackground(theme.cardSurface)
                    #endif
            }
            .formStyle(.grouped)
            .scrollContentBackground(.hidden)
            .background(theme.canvasBackground)
            .safeAreaInset(edge: .bottom) {
                saveFooterBar
            }
            .task { await model.loadWorkspaceState() }
            .task(id: model.pendingSettingsAnchor) {
                guard let anchor = model.pendingSettingsAnchor else { return }
                await Task.yield()
                guard !Task.isCancelled else { return }
                let targetAnchor = UnitPoint(x: 0.5, y: 0.1)
                if reduceMotion {
                    proxy.scrollTo(anchor, anchor: targetAnchor)
                } else {
                    withAnimation(.easeOut(duration: 0.22)) {
                        proxy.scrollTo(anchor, anchor: targetAnchor)
                    }
                }
                model.pendingSettingsAnchor = nil
            }
        }
    }

    private var saveFooterBar: some View {
        VStack(spacing: 0) {
            Rectangle()
                .fill(theme.hairlineBorder)
                .frame(height: 0.75)
            HStack(spacing: 10) {
                if let err = model.storageErrorMessage ?? model.actionErrorMessage, !err.isEmpty {
                    Label(err, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(theme.warning)
                        .lineLimit(1)
                } else {
                    Text(model.statusSummary)
                        .font(.caption)
                        .foregroundStyle(theme.secondaryInk)
                        .lineLimit(1)
                }
                Spacer(minLength: 8)
                Button("测试") {
                    Task { await model.refreshStatus() }
                }
                .buttonStyle(.bordered)
                #if os(iOS)
                .frame(minHeight: 44)
                #endif
                Button("保存") {
                    Task { await model.saveHostConfig() }
                }
                .buttonStyle(NexusProminentButtonStyle())
                .disabled(model.isStorageBlocked)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
        }
        .background(theme.cardSurface)
    }
}

/// Shared leaf host for the dedicated `Connections` (`连接`) sidebar domain (macOS & iPad regular).
struct NexusConnectionsLeaf: View {
    @Bindable var model: NexusAppModel

    var body: some View {
        ConnectionsView(
            connections: model.connections,
            selectedDetail: model.selectedConnectionDetail,
            focusSearchTrigger: model.searchFocusTrigger,
            shouldAutoFocusSearch: model.pendingSearchFocusSection == .connections,
            onConsumeSearchFocus: { model.consumeSearchFocus(for: .connections) },
            onRefresh: { Task { await model.refreshGroupsAndMetrics() } },
            onInspect: { id in Task { await model.inspectConnection(id: id) } },
            onDismissDetail: { model.dismissConnectionDetail() },
            onDiagnoseDomain: { host in model.openCommandPalette(initialQuery: host) },
            onClose: { id in Task { await model.closeConnections(ids: [id]) } },
            onCloseAll: { ids in Task { await model.closeConnections(ids: ids) } }
        )
    }
}

/// Shared leaf host for the dedicated `Logs` (`日志`) sidebar domain (macOS & iPad regular).
struct NexusLogsLeaf: View {
    @Bindable var model: NexusAppModel

    var body: some View {
        LogsPane(
            logs: model.logs,
            logLevel: $model.logLevel,
            logDomainFilter: $model.logDomainFilter,
            logSearch: $model.logSearch,
            isStreaming: model.isLogStreaming,
            isPaused: model.isLogPaused,
            focusSearchTrigger: model.searchFocusTrigger,
            shouldAutoFocusSearch: model.pendingSearchFocusSection == .logs,
            onConsumeSearchFocus: { model.consumeSearchFocus(for: .logs) },
            onApplyLevel: { lvl in Task { await model.applyLogLevel(lvl) } },
            onRefresh: { await model.refreshLogs() },
            onClear: { model.clearLogs() },
            onTogglePause: { model.toggleLogPause() }
        )
    }
}

#if os(iOS)
struct MobileTrafficLeaf: View {
    @Bindable var model: NexusAppModel

    var body: some View {
        TrafficContainerView(
            subtab: $model.trafficSubtab,
            connections: model.connections,
            selectedDetail: model.selectedConnectionDetail,
            logs: model.logs,
            logLevel: $model.logLevel,
            logDomainFilter: $model.logDomainFilter,
            logSearch: $model.logSearch,
            isStreamingLogs: model.isLogStreaming,
            isLogsPaused: model.isLogPaused,
            focusSearchTrigger: model.searchFocusTrigger,
            shouldAutoFocusSearch: model.pendingSearchFocusSection == .connections || model.pendingSearchFocusSection == .logs,
            onConsumeSearchFocus: {
                model.consumeSearchFocus(for: .connections)
                model.consumeSearchFocus(for: .logs)
            },
            onRefreshConnections: { Task { await model.refreshGroupsAndMetrics() } },
            onInspectConnection: { id in Task { await model.inspectConnection(id: id) } },
            onDismissConnectionDetail: { model.dismissConnectionDetail() },
            onDiagnoseDomain: { host in model.openCommandPalette(initialQuery: host) },
            onCloseConnection: { id in Task { await model.closeConnections(ids: [id]) } },
            onCloseAllConnections: { ids in Task { await model.closeConnections(ids: ids) } },
            onApplyLogLevel: { lvl in Task { await model.applyLogLevel(lvl) } },
            onRefreshLogs: { await model.refreshLogs() },
            onClearLogs: { model.clearLogs() },
            onToggleLogPause: { model.toggleLogPause() }
        )
    }
}

struct MobileOverviewHeroLeaf: View {
    var model: NexusAppModel
    let compact: Bool

    var body: some View {
        let nonStorageError = model.actionErrorMessage == model.storageErrorMessage ? nil : model.actionErrorMessage
        CurrentOutboundCard(
            activeProfileName: model.activeExitDisplayName,
            activeRttMs: model.activeGroupRttMs,
            isRunning: model.isRunning,
            uptimeSeconds: model.uptimeSeconds,
            outboundMode: model.outboundMode,
            subtitleText: model.activeExitProtocol,
            groupSummary: model.activeGroupCustomName,
            routingSchemes: model.workspace.routingSchemes,
            activeRoutingSchemeId: model.workspace.activeRoutingSchemeId,
            restartRequired: model.effectiveRestartRequired,
            components: model.runtimeComponents,
            hasError: !model.isRunning && (nonStorageError?.isEmpty == false),
            compact: compact,
            changingConnection: model.isChangingConnection,
            probing: model.isProbingActiveExit,
            onToggleRunning: { Task { await model.toggleRunning() } },
            onSelectMode: { mode in Task { await model.setOutboundMode(mode) } },
            onSelectRoutingScheme: { id in Task { await model.selectRoutingScheme(id) } },
            onProbeActive: model.primaryGroup == nil ? nil : { _ = Task { await model.probeActiveExit() } },
            onOpenProxies: {
                model.proxiesSubtab = .groups
                model.selectedSection = .outbounds
            }
        )
    }
}

struct MobileOverviewSessionLeaf: View {
    var model: NexusAppModel
    let compact: Bool

    private var rulesTotal: Int {
        if !model.rules.isEmpty { return model.rules.count }
        return model.workspace.routingSchemes.first(where: { $0.id == model.workspace.activeRoutingSchemeId })?.rules.count
            ?? model.workspace.routingSchemes.first?.rules.count
            ?? 0
    }

    var body: some View {
        OverviewSessionCard(
            activeSessions: model.metrics.activeSessions,
            proxySessionCount: model.proxyActiveSessionCount,
            directSessionCount: model.directActiveSessionCount,
            uploadTotalBytes: model.metrics.uploadBytes,
            downloadTotalBytes: model.metrics.downloadBytes,
            rulesCount: rulesTotal,
            tunEnabled: model.isRunning,
            tunSummary: model.isRunning ? "已接管" : "待机",
            showLocalInbounds: false,
            compact: compact,
            onOpenConnections: {
                model.trafficSubtab = .connections
                model.selectedSection = .connections
            },
            onOpenRouting: {
                model.routingSubtab = .schemes
                model.selectedSection = .routing
            },
            onOpenTunSettings: {
                if compact {
                    model.openSettings(anchor: "tun")
                } else {
                    model.openInbounds(anchor: "tun")
                }
            }
        )
    }
}

struct MobileOverviewMetricsLeaf: View {
    var model: NexusAppModel
    let compact: Bool

    var body: some View {
        OverviewMetricsSection(
            isRunning: model.isRunning,
            rxHistory: model.rxHistory,
            txHistory: model.txHistory,
            rxRateBytesPerSec: model.rxRateBytesPerSec,
            txRateBytesPerSec: model.txRateBytesPerSec,
            compact: compact
        )
    }
}
#endif
#endif
