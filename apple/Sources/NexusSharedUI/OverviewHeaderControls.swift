#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

public struct CurrentOutboundCard: View {
    public let activeProfileName: String
    public let activeRttMs: Int64?
    public let isRunning: Bool
    public let uptimeSeconds: UInt64
    public let outboundMode: String
    public let subtitleText: String?
    public let listenSummary: String?
    public let groupSummary: String?
    public let routingSchemes: [WorkspaceRoutingScheme]
    public let activeRoutingSchemeId: String
    public let restartRequired: Bool
    public let components: RuntimeComponentsSnapshot
    public let hasError: Bool
    public let compact: Bool
    public let changingConnection: Bool
    public let probing: Bool
    public let onToggleRunning: (() -> Void)?
    public let onSelectMode: ((String) -> Void)?
    public let onSelectRoutingScheme: ((String) -> Void)?
    public let onProbeActive: (() -> Void)?
    public let onOpenProxies: (() -> Void)?

    @State private var copiedListen: Bool = false
    @State private var listenCopyNonce: Int = 0
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.nexusTheme) private var theme
    @Environment(\.nexusIsEnglish) private var isEn

    public init(
        activeProfileName: String,
        activeRttMs: Int64? = nil,
        isRunning: Bool,
        uptimeSeconds: UInt64 = 0,
        outboundMode: String = "rule",
        subtitleText: String? = nil,
        listenSummary: String? = nil,
        groupSummary: String? = nil,
        routingSchemes: [WorkspaceRoutingScheme] = [],
        activeRoutingSchemeId: String = "",
        restartRequired: Bool = false,
        components: RuntimeComponentsSnapshot = RuntimeComponentsSnapshot(),
        hasError: Bool = false,
        compact: Bool = false,
        changingConnection: Bool = false,
        probing: Bool = false,
        onToggleRunning: (() -> Void)? = nil,
        onSelectMode: ((String) -> Void)? = nil,
        onSelectRoutingScheme: ((String) -> Void)? = nil,
        onProbeActive: (() -> Void)? = nil,
        onOpenProxies: (() -> Void)? = nil
    ) {
        self.activeProfileName = activeProfileName
        self.activeRttMs = activeRttMs
        self.isRunning = isRunning
        self.uptimeSeconds = uptimeSeconds
        self.outboundMode = outboundMode
        self.subtitleText = subtitleText
        self.listenSummary = listenSummary
        self.groupSummary = groupSummary
        self.routingSchemes = routingSchemes
        self.activeRoutingSchemeId = activeRoutingSchemeId
        self.restartRequired = restartRequired
        self.components = components
        self.hasError = hasError
        self.compact = compact
        self.changingConnection = changingConnection
        self.probing = probing
        self.onToggleRunning = onToggleRunning
        self.onSelectMode = onSelectMode
        self.onSelectRoutingScheme = onSelectRoutingScheme
        self.onProbeActive = onProbeActive
        self.onOpenProxies = onOpenProxies
    }

    private var normalizedMode: String {
        let lower = outboundMode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower == "global" || lower == "direct" { return lower }
        return "rule"
    }

    private var isDirectActive: Bool {
        isRunning && normalizedMode == "direct"
    }

    private var isDegraded: Bool {
        isRunning && !components.allHealthy
    }

    private var focalTitle: String {
        if isDirectActive { return nxL("直连", "Direct", isEnglish: isEn) }
        return NexusDisplayCopy.outboundTargetDisplayTitle(activeProfileName)
    }

    private var resolvedSubtitle: String {
        guard !isDirectActive, let subtitleText, subtitleText != focalTitle else { return "" }
        return subtitleText
    }

    private var statusTint: Color {
        if hasError { return theme.danger }
        if isDegraded || (isRunning && restartRequired) { return theme.warning }
        if isRunning { return theme.signalEmerald }
        return theme.secondaryInk
    }

    private var statusLabel: String {
        if changingConnection { return nxL("切换中…", "Switching…", isEnglish: isEn) }
        if hasError { return nxL("连接异常", "Error", isEnglish: isEn) }
        if isDegraded { return nxL("部分异常", "Degraded", isEnglish: isEn) }
        if isRunning { return nxL("已连接", "Connected", isEnglish: isEn) }
        return nxL("未连接", "Disconnected", isEnglish: isEn)
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.bento, style: .continuous)
        let increased = contrast == .increased

        VStack(alignment: .leading, spacing: compact ? 14 : 18) {
            focalMiddleBlock(maxLines: dynamicTypeSize.isAccessibilitySize ? 3 : 2)
                .frame(maxWidth: .infinity, alignment: .leading)
            if !hasError && !isDegraded && !increased && !dynamicTypeSize.isAccessibilitySize {
                ConnectionRibbon(running: isRunning, switching: changingConnection, outbound: focalTitle)
            }
            connectionAction
            if let onSelectMode {
                VStack(alignment: .leading, spacing: 7) {
                    EmbeddedModeSelector(
                        activeMode: normalizedMode,
                        compact: compact,
                        onSelect: onSelectMode
                    )
                    .frame(maxWidth: .infinity, alignment: .leading)

                    if normalizedMode == "rule", routingSchemes.count > 1, let onSelectRoutingScheme {
                        ScrollView(.horizontal) {
                            HStack(spacing: 6) {
                                ForEach(routingSchemes) { scheme in
                                    let sel = scheme.id == activeRoutingSchemeId
                                    Button {
                                        onSelectRoutingScheme(scheme.id)
                                    } label: {
                                        Text(scheme.name)
                                            .font(.caption.weight(sel ? .bold : .medium))
                                            .foregroundStyle(sel ? theme.accentFillInk : theme.secondaryInk)
                                            .padding(.horizontal, 10)
                                            .padding(.vertical, 5)
                                            .background(sel ? theme.accentFill : theme.wellSurface, in: RoundedRectangle(cornerRadius: NexusCornerRadius.control, style: .continuous))
                                    }
                                    .buttonStyle(NexusPillButtonStyle())
                                    .accessibilityAddTraits(sel ? .isSelected : [])
                                }
                            }
                        }
                        .scrollIndicators(.hidden)
                    }
                }
                .disabled(changingConnection)
            }
            if hasTelemetry {
                Divider()
                #if os(iOS)
                DisclosureGroup(nxL("连接详情", "Connection details", isEnglish: isEn)) {
                    telemetry
                }
                #else
                telemetry
                #endif
            }

        }
        .padding(compact ? 16 : 22)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(theme.cardSurface, in: shape)
        .overlay(
            shape.strokeBorder(
                increased ? theme.strongBorder : theme.hairlineBorder,
                lineWidth: increased ? 1.5 : 0.75
            )
        )
        .task(id: listenCopyNonce) {
            guard listenCopyNonce > 0 else { return }
            try? await Task.sleep(for: .milliseconds(1400))
            guard !Task.isCancelled else { return }
            copiedListen = false
        }
    }

    @ViewBuilder
    private var connectionAction: some View {
        if let onToggleRunning {
            let title = isRunning ? nxL("断开连接", "Disconnect", isEnglish: isEn)
                : hasError ? nxL("重试连接", "Retry connection", isEnglish: isEn)
                : nxL("连接", "Connect", isEnglish: isEn)
            Button(action: onToggleRunning) {
                Label(changingConnection ? statusLabel : title,
                      systemImage: changingConnection ? "hourglass" : hasError && !isRunning ? "arrow.clockwise" : "power")
                    .font(.headline)
                    .frame(maxWidth: .infinity, minHeight: 32)
            }
            .disabled(changingConnection)
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .buttonBorderShape(.capsule)
            #if os(iOS)
            .sensoryFeedback(.impact(weight: .medium), trigger: isRunning)
            #endif
        }
    }

    private func focalMiddleBlock(maxLines: Int) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 7) {
                Circle()
                    .fill(statusTint)
                    .frame(width: 8, height: 8)
                    .accessibilityHidden(true)
                Text(statusLabel)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(hasError || isDegraded ? statusTint : theme.secondaryInk)
                    .lineLimit(1)
            }

            let titleLabel = Text(focalTitle)
                .font((compact ? Font.title3 : Font.title2).weight(.bold))
                .foregroundStyle(Color.primary)
                .lineLimit(maxLines)
                .truncationMode(.middle)
                .nexusTooltip(focalTitle)

            if let onOpenProxies, !isDirectActive {
                Button(action: onOpenProxies) {
                    HStack {
                        titleLabel
                        Spacer(minLength: 4)
                        Image(systemName: "chevron.forward").font(.caption).accessibilityHidden(true)
                    }
                    .frame(maxWidth: .infinity, minHeight: compact ? 44 : 32, alignment: .leading)
                    .contentShape(Rectangle())
                }
                .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: 6))
                .accessibilityHint(nxL("轻点查看或切换出站", "Tap to switch outbound", isEnglish: isEn))
            } else {
                titleLabel
            }

            if !resolvedSubtitle.isEmpty {
                Text(resolvedSubtitle)
                    .font(.caption)
                    .foregroundStyle(theme.secondaryInk)
                    .lineLimit(1)
            }
        }
    }

    private var canProbe: Bool {
        isRunning && !isDirectActive && !changingConnection && onProbeActive != nil
    }

    private var measured: Bool {
        isRunning && !isDirectActive && (activeRttMs ?? 0) > 0
    }

    private var hasTelemetry: Bool {
        canProbe || measured || !(listenSummary ?? "").isEmpty ||
            (isRunning && (uptimeSeconds > 0 || (!isDirectActive && !(groupSummary ?? "").isEmpty)))
    }

    private var telemetry: some View {
        VStack(spacing: 2) {
            if canProbe || measured {
                let testing = canProbe && probing
                let latency = measured ? "\(activeRttMs ?? 0) ms" : nxL("测试延迟", "Test latency", isEnglish: isEn)
                metaRow(
                    label: nxL("延迟", "RTT", isEnglish: isEn),
                    value: testing ? nxL("测速中…", "Testing…", isEnglish: isEn) : latency,
                    valueColor: measured && !testing
                        ? theme.rttColor(latencyMs: activeRttMs, state: "up")
                        : theme.secondaryInk,
                    accessibilityHint: canProbe ? nxL("轻点测速当前出站", "Tap to probe active exit", isEnglish: isEn) : nil,
                    tooltip: canProbe ? nxL("点击测速当前出站", "Probe active exit", isEnglish: isEn) : nil,
                    action: canProbe && !testing ? onProbeActive : nil
                )
            }
            if let listen = listenSummary, !listen.isEmpty {
                metaRow(
                    label: nxL("监听", "Listen", isEnglish: isEn),
                    value: copiedListen ? nxL("已复制", "Copied", isEnglish: isEn) : listen,
                    valueColor: copiedListen ? theme.signalEmerald : Color.primary,
                    accessibilityHint: nxL("轻点复制监听地址", "Tap to copy listen address", isEnglish: isEn),
                    tooltip: copiedListen ? nxL("已复制监听地址", "Copied", isEnglish: isEn) : nxL("点击复制监听地址", "Copy listen address", isEnglish: isEn),
                    action: {
                        NexusByteFormat.copyToClipboard(listen)
                        copiedListen = true
                        listenCopyNonce &+= 1
                    }
                )
            }
            if let grp = groupSummary, !grp.isEmpty, isRunning && !isDirectActive {
                metaRow(label: nxL("策略组", "Group", isEnglish: isEn), value: grp, valueColor: theme.secondaryInk, action: onOpenProxies)
            } else if isRunning && uptimeSeconds > 0 {
                metaRow(
                    label: nxL("时长", "Uptime", isEnglish: isEn),
                    value: NexusDisplayCopy.uptimeText(seconds: uptimeSeconds),
                    valueColor: theme.secondaryInk,
                    action: nil
                )
            }
        }
    }

    @ViewBuilder
    private func metaRow(
        label: String,
        value: String,
        valueColor: Color,
        accessibilityHint: String? = nil,
        tooltip: String? = nil,
        action: (() -> Void)?
    ) -> some View {
        let shape = RoundedRectangle(cornerRadius: 6, style: .continuous)
        let row = HStack(spacing: 10) {
            Text(label)
                .font(.caption)
                .foregroundStyle(theme.secondaryInk)
            Spacer(minLength: 6)
            Text(value)
                .font(.caption.weight(.bold).monospacedDigit())
                .foregroundStyle(valueColor)
                .lineLimit(dynamicTypeSize.isAccessibilitySize ? 3 : 2)
                .multilineTextAlignment(.trailing)
            if action != nil {
                Image(systemName: "chevron.forward").font(.caption2).foregroundStyle(theme.secondaryInk)
                    .accessibilityHidden(true)
            }
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 3)
        #if os(iOS)
        .frame(minHeight: action == nil ? 28 : 44)
        #endif
        .contentShape(shape)

        if let action {
            Button(action: action) { row }
                .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: 6))
                .nexusTooltip(tooltip ?? "")
                .accessibilityHint(accessibilityHint ?? "")
        } else {
            row
        }
    }
}

private struct EmbeddedModeSelector: View {
    let activeMode: String
    let compact: Bool
    let onSelect: (String) -> Void

    @Environment(\.nexusTheme) private var theme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.nexusIsEnglish) private var isEn

    private var modes: [(id: String, title: String)] {
        [
            ("rule", nxL("规则", "Rule", isEnglish: isEn)),
            ("global", nxL("全局", "Global", isEnglish: isEn)),
            ("direct", nxL("直连", "Direct", isEnglish: isEn)),
        ]
    }

    var body: some View {
        let wellShape = RoundedRectangle(cornerRadius: NexusCornerRadius.tile, style: .continuous)
        let layout = dynamicTypeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(spacing: 3)) : AnyLayout(HStackLayout(spacing: 3))
        layout {
            ForEach(modes, id: \.id) { item in
                let active = activeMode == item.id
                let pillShape = RoundedRectangle(cornerRadius: NexusCornerRadius.control, style: .continuous)
                Button {
                    if !active { onSelect(item.id) }
                } label: {
                    Text(item.title)
                        .font(.subheadline.weight(active ? .bold : .medium))
                        .foregroundStyle(active ? theme.accentFillInk : theme.secondaryInk)
                        .frame(maxWidth: .infinity)
                        #if os(iOS)
                        .frame(minHeight: 44)
                        #else
                        .frame(minHeight: 32)
                        #endif
                        .background(active ? theme.accentFill : Color.clear, in: pillShape)
                        .contentShape(pillShape)
                }
                .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: NexusCornerRadius.control))
                .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: activeMode)
                .accessibilityAddTraits(active ? [.isSelected] : [])
            }
        }
        .padding(3)
        .background(theme.wellSurface, in: wellShape)
        .overlay(wellShape.strokeBorder(theme.hairlineBorder, lineWidth: 0.75))
        #if os(iOS)
        .sensoryFeedback(.selection, trigger: activeMode)
        #endif
    }
}
#endif
