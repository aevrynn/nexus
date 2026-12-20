#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Subtab selector for the canonical `Traffic` (`流量`) tab (`Connections | Logs`).
public enum TrafficSubtab: String, CaseIterable, Identifiable, Sendable {
    case connections = "连接"
    case logs = "日志"
    public var id: String { rawValue }
}

/// Unified FlClash Bento `Traffic` (`流量`) container switching cleanly between active `Connections` and live `Logs`.
public struct TrafficContainerView: View {
    @Binding public var subtab: TrafficSubtab
    public let connections: [ActiveConnectionSnapshot]
    public let selectedDetail: ActiveConnectionSnapshot?
    public let logs: [LogRingEntry]
    @Binding public var logLevel: String
    @Binding public var logDomainFilter: String
    @Binding public var logSearch: String
    public let isStreamingLogs: Bool
    public let isLogsPaused: Bool
    public let focusSearchTrigger: Int
    public let shouldAutoFocusSearch: Bool
    public let onConsumeSearchFocus: () -> Void
    public let onRefreshConnections: () -> Void
    public let onInspectConnection: (String) -> Void
    public let onDismissConnectionDetail: () -> Void
    public let onDiagnoseDomain: ((String) -> Void)?
    public let onCloseConnection: (String) -> Void
    public let onCloseAllConnections: ([String]?) -> Void
    public let onApplyLogLevel: (String) -> Void
    public let onRefreshLogs: @MainActor () async -> Void
    public let onClearLogs: () -> Void
    public let onToggleLogPause: (() -> Void)?
    public let onExportLogs: ((String) -> Void)?

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.nexusTheme) private var theme

    public init(
        subtab: Binding<TrafficSubtab>,
        connections: [ActiveConnectionSnapshot],
        selectedDetail: ActiveConnectionSnapshot?,
        logs: [LogRingEntry],
        logLevel: Binding<String>,
        logDomainFilter: Binding<String>,
        logSearch: Binding<String>,
        isStreamingLogs: Bool = false,
        isLogsPaused: Bool = false,
        focusSearchTrigger: Int = 0,
        shouldAutoFocusSearch: Bool = false,
        onConsumeSearchFocus: @escaping () -> Void = {},
        onRefreshConnections: @escaping () -> Void,
        onInspectConnection: @escaping (String) -> Void,
        onDismissConnectionDetail: @escaping () -> Void = {},
        onDiagnoseDomain: ((String) -> Void)? = nil,
        onCloseConnection: @escaping (String) -> Void,
        onCloseAllConnections: @escaping ([String]?) -> Void,
        onApplyLogLevel: @escaping (String) -> Void,
        onRefreshLogs: @escaping @MainActor () async -> Void,
        onClearLogs: @escaping () -> Void,
        onToggleLogPause: (() -> Void)? = nil,
        onExportLogs: ((String) -> Void)? = nil
    ) {
        self._subtab = subtab
        self.connections = connections
        self.selectedDetail = selectedDetail
        self.logs = logs
        self._logLevel = logLevel
        self._logDomainFilter = logDomainFilter
        self._logSearch = logSearch
        self.isStreamingLogs = isStreamingLogs
        self.isLogsPaused = isLogsPaused
        self.focusSearchTrigger = focusSearchTrigger
        self.shouldAutoFocusSearch = shouldAutoFocusSearch
        self.onConsumeSearchFocus = onConsumeSearchFocus
        self.onRefreshConnections = onRefreshConnections
        self.onInspectConnection = onInspectConnection
        self.onDismissConnectionDetail = onDismissConnectionDetail
        self.onDiagnoseDomain = onDiagnoseDomain
        self.onCloseConnection = onCloseConnection
        self.onCloseAllConnections = onCloseAllConnections
        self.onApplyLogLevel = onApplyLogLevel
        self.onRefreshLogs = onRefreshLogs
        self.onClearLogs = onClearLogs
        self.onToggleLogPause = onToggleLogPause
        self.onExportLogs = onExportLogs
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            subtabBentoBar
                .padding([.horizontal, .top])

            switch subtab {
            case .connections:
                ConnectionsView(
                    connections: connections,
                    selectedDetail: selectedDetail,
                    focusSearchTrigger: focusSearchTrigger,
                    shouldAutoFocusSearch: shouldAutoFocusSearch,
                    onConsumeSearchFocus: onConsumeSearchFocus,
                    onRefresh: onRefreshConnections,
                    onInspect: onInspectConnection,
                    onDismissDetail: onDismissConnectionDetail,
                    onDiagnoseDomain: onDiagnoseDomain,
                    onClose: onCloseConnection,
                    onCloseAll: onCloseAllConnections
                )
            case .logs:
                LogsPane(
                    logs: logs,
                    logLevel: $logLevel,
                    logDomainFilter: $logDomainFilter,
                    logSearch: $logSearch,
                    isStreaming: isStreamingLogs,
                    isPaused: isLogsPaused,
                    focusSearchTrigger: focusSearchTrigger,
                    shouldAutoFocusSearch: shouldAutoFocusSearch,
                    onConsumeSearchFocus: onConsumeSearchFocus,
                    onApplyLevel: onApplyLogLevel,
                    onRefresh: onRefreshLogs,
                    onClear: onClearLogs,
                    onTogglePause: onToggleLogPause,
                    onExport: onExportLogs
                )
            }
        }
        #if os(iOS)
        .sensoryFeedback(.selection, trigger: subtab)
        #endif
    }

    private var subtabBentoBar: some View {
        let outerShape = RoundedRectangle(cornerRadius: NexusCornerRadius.modeBar, style: .continuous)
        let trackShape = RoundedRectangle(cornerRadius: NexusCornerRadius.tile, style: .continuous)
        let pillShape = RoundedRectangle(cornerRadius: NexusCornerRadius.control, style: .continuous)
        let increased = contrast == .increased

        return HStack(spacing: 3) {
            ForEach(TrafficSubtab.allCases) { tab in
                let isSelected = subtab == tab
                Button {
                    subtab = tab
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: tab == .connections ? "network" : "text.alignleft")
                            .font(.caption.weight(.semibold))
                            .accessibilityHidden(true)
                        Text(tab.rawValue)
                            .font(.subheadline.weight(isSelected ? .bold : .semibold))
                        if tab == .connections {
                            Text("\(connections.count)")
                                .font(.caption2.weight(.bold).monospacedDigit())
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1)
                                .background(
                                    isSelected
                                        ? theme.accentFillInk.opacity(0.18)
                                        : theme.insetSurface,
                                    in: Capsule()
                                )
                        } else if isStreamingLogs {
                            Circle()
                                .fill(isLogsPaused ? theme.warning : (isSelected ? theme.accentFillInk : theme.signalEmerald))
                                .frame(width: 6, height: 6)
                                .accessibilityHidden(true)
                        }
                    }
                    .foregroundStyle(isSelected ? theme.accentFillInk : theme.secondaryInk)
                    .frame(maxWidth: .infinity)
                    #if os(iOS)
                    .frame(minHeight: 44)
                    #else
                    .frame(minHeight: 34)
                    #endif
                    .background(
                        isSelected ? theme.accentFill : Color.clear,
                        in: pillShape
                    )
                    .contentShape(pillShape)
                }
                .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: NexusCornerRadius.control))
                .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: isSelected)
                .accessibilityAddTraits(isSelected ? .isSelected : [])
            }
        }
        .padding(3)
        .background(theme.wellSurface, in: trackShape)
        .padding(4)
        .background(theme.cardSurface, in: outerShape)
        .overlay(
            outerShape.strokeBorder(
                increased ? theme.strongBorder : theme.hairlineBorder,
                lineWidth: increased ? 1.5 : 0.75
            )
        )
    }
}
#endif
