#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Right-hand (~38%) Session Overview & Direct Actionable Ingress/TUN Adjustment Card.
/// Uses crisp left-label / right-monospaced-digit scan rows and interactive detail triggers
/// (never passive read-only status capsules).
public struct OverviewSessionCard: View {
    public let activeSessions: UInt64
    public let proxySessionCount: Int?
    public let directSessionCount: Int?
    public let uploadTotalBytes: UInt64
    public let downloadTotalBytes: UInt64
    public let rulesCount: Int
    public let tunEnabled: Bool
    public let tunSummary: String
    public let inboundsActive: Bool
    public let inboundsSummary: String
    public let showLocalInbounds: Bool
    public let compact: Bool
    public let onOpenConnections: (() -> Void)?
    public let onOpenRouting: (() -> Void)?
    public let onOpenTunSettings: (() -> Void)?
    public let onOpenInboundsSettings: (() -> Void)?

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme
    @Environment(\.nexusIsEnglish) private var isEn

    public init(
        activeSessions: UInt64,
        proxySessionCount: Int? = nil,
        directSessionCount: Int? = nil,
        uploadTotalBytes: UInt64,
        downloadTotalBytes: UInt64,
        rulesCount: Int,
        tunEnabled: Bool,
        tunSummary: String,
        inboundsActive: Bool = false,
        inboundsSummary: String = "未开启",
        showLocalInbounds: Bool = true,
        compact: Bool = false,
        onOpenConnections: (() -> Void)? = nil,
        onOpenRouting: (() -> Void)? = nil,
        onOpenTunSettings: (() -> Void)? = nil,
        onOpenInboundsSettings: (() -> Void)? = nil
    ) {
        self.activeSessions = activeSessions
        self.proxySessionCount = proxySessionCount
        self.directSessionCount = directSessionCount
        self.uploadTotalBytes = uploadTotalBytes
        self.downloadTotalBytes = downloadTotalBytes
        self.rulesCount = rulesCount
        self.tunEnabled = tunEnabled
        self.tunSummary = tunSummary
        self.inboundsActive = inboundsActive
        self.inboundsSummary = inboundsSummary
        self.showLocalInbounds = showLocalInbounds
        self.compact = compact
        self.onOpenConnections = onOpenConnections
        self.onOpenRouting = onOpenRouting
        self.onOpenTunSettings = onOpenTunSettings
        self.onOpenInboundsSettings = onOpenInboundsSettings
    }

    private var activeSessionsText: String {
        if let p = proxySessionCount, let d = directSessionCount, activeSessions > 0, (p + d) > 0 {
            return "\(activeSessions) (\(p)/\(d))"
        }
        return "\(activeSessions)"
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.bento, style: .continuous)
        let increased = contrast == .increased

        VStack(alignment: .leading, spacing: 10) {
            Text(nxL("会话概况", "Session", isEnglish: isEn))
                .font(.subheadline.weight(.bold))
                .foregroundStyle(Color.primary)

            VStack(spacing: 4) {
                kvRow(label: nxL("活跃连接", "Active", isEnglish: isEn), value: activeSessionsText, action: onOpenConnections)
                kvRow(
                    label: nxL("本会话总计", "Session total", isEnglish: isEn),
                    value: "↑ \(NexusByteFormat.bytes(uploadTotalBytes))  ↓ \(NexusByteFormat.bytes(downloadTotalBytes))",
                    action: nil
                )
                kvRow(
                    label: nxL("规则规模", "Rules", isEnglish: isEn),
                    value: rulesCount > 0 ? (isEn ? "\(rulesCount)" : "\(rulesCount) 条") : "--",
                    action: onOpenRouting
                )
            }

            Spacer(minLength: 4)

            Rectangle()
                .fill(theme.hairlineBorder)
                .frame(height: 1)

            VStack(spacing: 8) {
                if let onOpenTunSettings {
                    ActionIngressButton(
                        title: nxL("TUN 模式", "TUN Mode", isEnglish: isEn),
                        summary: tunSummary,
                        active: tunEnabled,
                        dotColor: theme.signalEmerald,
                        action: onOpenTunSettings
                    )
                }

                if showLocalInbounds, let onOpenInboundsSettings {
                    ActionIngressButton(
                        title: "Mixed / HTTP / SOCKS5",
                        summary: inboundsSummary,
                        active: inboundsActive,
                        dotColor: theme.accentFill,
                        action: onOpenInboundsSettings
                    )
                } else if let onOpenRouting {
                    ActionIngressButton(
                        title: nxL("路由与 DNS", "Routing & DNS", isEnglish: isEn),
                        summary: rulesCount > 0 ? (isEn ? "\(rulesCount)" : "\(rulesCount) 条") : nxL("配置", "Configure", isEnglish: isEn),
                        active: rulesCount > 0,
                        dotColor: theme.accentFill,
                        action: onOpenRouting
                    )
                }
            }
        }
        .padding(compact ? 16 : 20)
        .frame(
            maxWidth: .infinity,
            minHeight: compact ? nil : 256,
            maxHeight: compact ? nil : .infinity,
            alignment: .topLeading
        )
        .background(theme.cardSurface, in: shape)
        .overlay(
            shape.strokeBorder(
                increased ? theme.strongBorder : theme.hairlineBorder,
                lineWidth: increased ? 1.5 : 0.75
            )
        )
    }

    @ViewBuilder
    private func kvRow(label: String, value: String, action: (() -> Void)?) -> some View {
        let row = HStack(spacing: 8) {
            Text(label)
                .font(.caption)
                .foregroundStyle(theme.secondaryInk)
                .lineLimit(1)
            Spacer(minLength: 6)
            Text(value)
                .font(.caption.weight(.bold).monospacedDigit())
                .foregroundStyle(Color.primary)
                .lineLimit(1)
                .minimumScaleFactor(0.85)
        }
        .padding(.horizontal, 4)
        .padding(.vertical, 5)
        .contentShape(Rectangle())

        if let action {
            Button(action: action) {
                row
                    #if os(iOS)
                    .frame(minHeight: 44)
                    .contentShape(Rectangle())
                    #endif
            }
            .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: 6))
        } else {
            row
        }
    }
}

private struct ActionIngressButton: View {
    let title: String
    let summary: String
    let active: Bool
    let dotColor: Color
    let action: () -> Void

    @Environment(\.nexusTheme) private var theme
    @Environment(\.nexusIsEnglish) private var isEn

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        Button(action: action) {
            HStack(spacing: 8) {
                Circle()
                    .fill(active ? dotColor : theme.secondaryInk.opacity(0.45))
                    .frame(width: 7, height: 7)
                    .accessibilityHidden(true)
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Color.primary)
                    .lineLimit(1)
                Spacer(minLength: 6)
                Text(summary)
                    .font(.caption2.weight(.semibold).monospacedDigit())
                    .foregroundStyle(theme.secondaryInk)
                    .lineLimit(1)
                Image(systemName: "chevron.right")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(theme.secondaryInk)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, 12)
            #if os(iOS)
            .frame(minHeight: 44)
            #else
            .frame(minHeight: 38)
            #endif
            .background(theme.wellSurface, in: shape)
            .overlay(shape.strokeBorder(theme.hairlineBorder, lineWidth: 0.75))
            .contentShape(shape)
        }
        .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: 10))
        .accessibilityLabel(isEn ? "\(title), \(summary)" : "\(title)，\(summary)")
        .accessibilityHint(nxL("打开详细设置", "Open settings", isEnglish: isEn))
    }
}

/// Conditional single-line onboarding bar shown ONLY when workspace has zero nodes.
public struct OverviewEmptyNodesStrip: View {
    public let onImportClipboard: (String) -> Void
    public let onOpenProxies: () -> Void

    @Environment(\.nexusTheme) private var theme

    public init(
        onImportClipboard: @escaping (String) -> Void,
        onOpenProxies: @escaping () -> Void
    ) {
        self.onImportClipboard = onImportClipboard
        self.onOpenProxies = onOpenProxies
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.tile, style: .continuous)
        HStack(spacing: 10) {
            Text("暂无出站")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(theme.secondaryInk)
            Spacer(minLength: 8)
            Button("粘贴导入") {
                if let raw = NexusByteFormat.readClipboardString(), !raw.isEmpty {
                    onImportClipboard(raw)
                }
            }
            .buttonStyle(NexusProminentButtonStyle())
            Button("前往出站", action: onOpenProxies)
                .buttonStyle(.bordered)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(theme.cardSurface, in: shape)
        .overlay(shape.strokeBorder(theme.hairlineBorder, lineWidth: 0.75))
    }
}

/// Use the available detail width so sidebar changes and Dynamic Type preserve view identity.
public struct OverviewColumns: Layout, Sendable {
    public let spacing: CGFloat
    public let stackBelowWidth: CGFloat
    public let forceStack: Bool

    public init(
        spacing: CGFloat = 16,
        stackBelowWidth: CGFloat = 840,
        forceStack: Bool = false
    ) {
        self.spacing = spacing
        self.stackBelowWidth = stackBelowWidth
        self.forceStack = forceStack
    }

    private func shouldStack(for width: CGFloat?) -> Bool {
        if forceStack { return true }
        guard let width, width.isFinite else { return false }
        return width < stackBelowWidth
    }

    public func sizeThatFits(
        proposal: ProposedViewSize,
        subviews: Subviews,
        cache: inout ()
    ) -> CGSize {
        guard !subviews.isEmpty else { return .zero }
        let finiteWidth = proposal.width.flatMap { $0.isFinite ? $0 : nil }
        if subviews.count != 2 || shouldStack(for: finiteWidth) {
            var totalHeight: CGFloat = 0
            var maxWidth: CGFloat = 0
            let childProposal = ProposedViewSize(width: finiteWidth, height: nil)
            for (index, subview) in subviews.enumerated() {
                let size = subview.sizeThatFits(childProposal)
                maxWidth = max(maxWidth, size.width)
                totalHeight += size.height
                if index > 0 { totalHeight += spacing }
            }
            return CGSize(width: finiteWidth ?? maxWidth, height: totalHeight)
        }

        let totalWidth = finiteWidth ?? stackBelowWidth
        let availableWidth = max(0, totalWidth - spacing)
        let leadingWidth = min(400, floor(availableWidth * 0.44))
        let trailingWidth = max(0, availableWidth - leadingWidth)

        let leadingSize = subviews[0].sizeThatFits(ProposedViewSize(width: leadingWidth, height: nil))
        let trailingSize = subviews[1].sizeThatFits(ProposedViewSize(width: trailingWidth, height: nil))
        return CGSize(width: totalWidth, height: max(leadingSize.height, trailingSize.height))
    }

    public func placeSubviews(
        in bounds: CGRect,
        proposal: ProposedViewSize,
        subviews: Subviews,
        cache: inout ()
    ) {
        guard !subviews.isEmpty else { return }
        if subviews.count != 2 || shouldStack(for: bounds.width) {
            var y = bounds.minY
            let childProposal = ProposedViewSize(width: bounds.width, height: nil)
            for (index, subview) in subviews.enumerated() {
                if index > 0 { y += spacing }
                let size = subview.sizeThatFits(childProposal)
                subview.place(
                    at: CGPoint(x: bounds.minX, y: y),
                    anchor: .topLeading,
                    proposal: ProposedViewSize(width: bounds.width, height: size.height)
                )
                y += size.height
            }
            return
        }

        let availableWidth = max(0, bounds.width - spacing)
        let leadingWidth = min(400, floor(availableWidth * 0.44))
        let trailingWidth = max(0, availableWidth - leadingWidth)

        subviews[0].place(
            at: CGPoint(x: bounds.minX, y: bounds.minY),
            anchor: .topLeading,
            proposal: ProposedViewSize(width: leadingWidth, height: nil)
        )
        subviews[1].place(
            at: CGPoint(x: bounds.minX + leadingWidth + spacing, y: bounds.minY),
            anchor: .topLeading,
            proposal: ProposedViewSize(width: trailingWidth, height: nil)
        )
    }
}
#endif
