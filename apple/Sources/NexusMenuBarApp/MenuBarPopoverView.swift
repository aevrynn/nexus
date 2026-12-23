#if os(macOS)
import AppKit
import Foundation
import SwiftUI
import NexusCoreBridge
import NexusSharedUI

/// Sage-Neutral continuous-corner macOS MenuBarExtra popover:
/// - Soft tonal neutral canvas (`canvasBackground`) with `12pt` border-first cards
/// - Hero card with status capsule, active exit headline, RTT readout, and crisp circular `power` toggle
/// - Concentric `OutboundModeBar` (`规则 | 全局 | 直连`)
/// - Active group quick picker (normalizing canonical `proxy` -> `默认`, zero `"Proxy"` noise)
/// - Clean footer actions (`打开主窗口` / `退出`)
struct MenuBarPopoverView: View {
    @Bindable var model: NexusAppModel
    @State private var selecting = false
    @Environment(\.openWindow) private var openWindow
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.nexusTheme) private var theme

    private var hasNonStorageError: Bool {
        let nonStorage = model.actionErrorMessage == model.storageErrorMessage ? nil : model.actionErrorMessage
        return !model.isRunning && (nonStorage?.isEmpty == false)
    }

    private var isDirectActive: Bool {
        model.isRunning && model.outboundMode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "direct"
    }

    private var statusTint: Color {
        if hasNonStorageError { return theme.danger }
        if model.isRunning && !model.runtimeComponents.allHealthy { return theme.warning }
        return model.isRunning ? theme.signalEmerald : theme.secondaryInk
    }

    private var statusLabel: String {
        if hasNonStorageError { return "连接异常" }
        if !model.isRunning { return "未连接" }
        if !model.runtimeComponents.allHealthy { return "部分异常" }
        if model.uptimeSeconds > 0 {
            return "已连接 · \(NexusDisplayCopy.uptimeText(seconds: model.uptimeSeconds))"
        }
        return "已连接"
    }

    private var activeExitLabel: String {
        if isDirectActive { return "直连" }
        return NexusDisplayCopy.outboundTargetDisplayTitle(model.activeExitDisplayName)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 7) {
                NexusBrandMark(size: 20)
                Text("Nexus")
                    .font(.subheadline.weight(.bold))
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 2)

            heroStatusCard

            if let storageErr = model.storageErrorMessage, !storageErr.isEmpty {
                ActionErrorBanner(
                    message: storageErr,
                    flush: false,
                    onRetry: { Task { await model.loadWorkspaceState() } },
                    onDismiss: nil
                )
            }
            if let rawConfig = model.workspace.activeRawConfig {
                RawConfigActiveBanner(
                    configName: rawConfig.displayName,
                    onExit: { Task { await model.exitRawConfigMode() } }
                )
            }
            if let err = model.actionErrorMessage, !err.isEmpty, err != model.storageErrorMessage {
                ActionErrorBanner(
                    message: err,
                    flush: false,
                    onRetry: {
                        Task {
                            await model.refreshStatus()
                            await model.refreshGroupsAndMetrics()
                        }
                    },
                    onDismiss: { model.clearActionError() }
                )
            }

            OutboundModeBar(
                outboundMode: model.outboundMode,
                compact: true,
                onSelectMode: { mode in Task { await model.setOutboundMode(mode) } }
            )

            if !isDirectActive { activeGroupCard }

            footerSection
        }
        .padding(12)
        .frame(minWidth: 300, idealWidth: 316, maxWidth: 348)
        .background(theme.canvasBackground)
        .task {
            await model.refreshStatus()
            await model.refreshGroupsAndMetrics()
        }
    }

    private var heroStatusCard: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.tile, style: .continuous)
        let increased = contrast == .increased
        let statusBg: Color = (model.isRunning || hasNonStorageError)
            ? statusTint.opacity(theme.pillFillOpacity)
            : theme.wellSurface

        return HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 7) {
                HStack(spacing: 5) {
                    Circle()
                        .fill(statusTint)
                        .frame(width: 6, height: 6)
                        .accessibilityHidden(true)
                    Text(statusLabel)
                        .font(.caption2.weight(.bold).monospacedDigit())
                        .foregroundStyle(statusTint)
                        .lineLimit(1)
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(statusBg, in: Capsule())

                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(activeExitLabel)
                        .font(.headline.weight(.bold))
                        .foregroundStyle(Color.primary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if model.isRunning && !isDirectActive, let rtt = model.activeGroupRttMs, rtt >= 0 {
                        Text("\(rtt) ms")
                            .font(.caption2.weight(.bold).monospacedDigit())
                            .foregroundStyle(theme.rttColor(latencyMs: rtt, state: "up"))
                            .lineLimit(1)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            Button {
                Task { await model.toggleRunning() }
            } label: {
                Group {
                    if model.isChangingConnection {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: hasNonStorageError ? "arrow.clockwise" : "power")
                            .font(.system(size: 18, weight: .semibold))
                    }
                }
                .frame(width: 44, height: 44)
            }
            .buttonStyle(
                PopoverPowerButtonStyle(
                    isRunning: model.isRunning,
                    hasError: hasNonStorageError
                )
            )
            .disabled(model.isChangingConnection || (!model.isRunning && model.isStorageBlocked))
            .accessibilityLabel(hasNonStorageError ? "重试连接" : (model.isRunning ? "停止服务" : "启动服务"))
        }
        .padding(14)
        .background(theme.cardSurface, in: shape)
        .overlay(
            shape.strokeBorder(
                increased ? theme.strongBorder : theme.hairlineBorder,
                lineWidth: increased ? 1.5 : 0.75
            )
        )
    }

    private func select(group: String, member: String) {
        guard !selecting else { return }
        selecting = true
        Task {
            defer { selecting = false }
            await model.selectMember(group: group, member: member)
        }
    }

    private var activeGroupCard: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.tile, style: .continuous)
        let increased = contrast == .increased

        return Group {
            if let group = model.primaryGroup {
                let isSoleCanonicalDefault = model.effectiveGroups.count <= 1
                    && NexusDisplayCopy.isCanonicalProxyGroup(tag: group.tag, displayName: group.displayName)
                let sectionLabel = isSoleCanonicalDefault ? "出站" : NexusDisplayCopy.groupDisplayTitle(group)

                VStack(alignment: .leading, spacing: 8) {
                    Text(sectionLabel)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(theme.secondaryInk)
                        .lineLimit(1)
                        .truncationMode(.middle)

                    ForEach(group.members.prefix(3)) { member in
                        let current = group.active == member.name
                        let title = NexusDisplayCopy.outboundTargetDisplayTitle(member.displayTitle, fallbackTag: member.name)
                        Button {
                            select(group: group.tag, member: member.name)
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: "checkmark")
                                    .opacity(current ? 1 : 0)
                                    .accessibilityHidden(true)
                                Text(title).lineLimit(1).truncationMode(.middle)
                                Spacer(minLength: 4)
                                if let rtt = GroupLatencySummary.effectiveLatency(member) {
                                    Text("\(rtt) ms").monospacedDigit().foregroundStyle(theme.secondaryInk)
                                }
                            }
                            .padding(.horizontal, 8)
                            .frame(minHeight: 30)
                            .background(current ? theme.accentFill.opacity(0.12) : Color.clear,
                                        in: RoundedRectangle(cornerRadius: 8))
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityAddTraits(current ? .isSelected : [])
                        .disabled(current || !group.supportsManualSelection || selecting || model.isChangingConnection)
                    }
                    if group.members.count > 3 {
                        Picker("全部出站", selection: Binding(
                            get: { group.active },
                            set: { select(group: group.tag, member: $0) }
                        )) {
                            ForEach(group.members) { member in
                                let title = NexusDisplayCopy.outboundTargetDisplayTitle(member.displayTitle, fallbackTag: member.name)
                                let rtt = GroupLatencySummary.effectiveLatency(member)
                                Text(rtt.map { "\(title) (\($0) ms)" } ?? title).tag(member.name)
                            }
                        }
                        .disabled(!group.supportsManualSelection || selecting || model.isChangingConnection)
                    }
                }
            } else {
                Text(model.isRunning ? "暂无出站" : "未连接")
                    .font(.caption)
                    .foregroundStyle(theme.secondaryInk)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .padding(14)
        .background(theme.cardSurface, in: shape)
        .overlay(
            shape.strokeBorder(
                increased ? theme.strongBorder : theme.hairlineBorder,
                lineWidth: increased ? 1.5 : 0.75
            )
        )
    }

    private var footerSection: some View {
        HStack(spacing: 8) {
            Button {
                openWindow(id: "dashboard")
                NSApp.activate()
            } label: {
                Label("打开主窗口", systemImage: "macwindow")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Color.primary)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .background(theme.cardSurface, in: Capsule())
                    .overlay(Capsule().strokeBorder(theme.hairlineBorder, lineWidth: 0.75))
            }
            .buttonStyle(NexusPillButtonStyle())

            Spacer(minLength: 8)

            Button(role: .destructive) {
                NSApp.terminate(nil)
            } label: {
                Text("退出")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(theme.danger)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .background(theme.danger.opacity(theme.pillFillOpacity), in: Capsule())
            }
            .buttonStyle(NexusPillButtonStyle())
        }
        .padding(.top, 2)
    }
}

private struct PopoverPowerButtonStyle: ButtonStyle {
    let isRunning: Bool
    let hasError: Bool

    func makeBody(configuration: Configuration) -> some View {
        PopoverPowerButtonBody(
            configuration: configuration,
            isRunning: isRunning,
            hasError: hasError
        )
    }
}

private struct PopoverPowerButtonBody: View {
    let configuration: ButtonStyleConfiguration
    let isRunning: Bool
    let hasError: Bool

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.nexusTheme) private var theme
    @State private var isHovered = false

    private var fillColor: Color {
        if hasError { return theme.dangerFill }
        if isRunning { return theme.accentFill }
        return isHovered ? theme.insetSurface : theme.wellSurface
    }

    private var inkColor: Color {
        if hasError { return Color.white }
        if isRunning { return theme.accentFillInk }
        return theme.secondaryInk
    }

    private var scaleFactor: CGFloat {
        if reduceMotion { return 1.0 }
        if configuration.isPressed { return 0.94 }
        if isHovered { return 1.025 }
        return 1.0
    }

    var body: some View {
        let increased = contrast == .increased
        configuration.label
            .foregroundStyle(inkColor)
            .frame(width: 44, height: 44)
            .background(fillColor, in: Circle())
            .overlay(
                Circle().strokeBorder(
                    (!isRunning && !hasError)
                        ? (increased ? theme.strongBorder : theme.hairlineBorder)
                        : Color.clear,
                    lineWidth: increased ? 1.5 : 1.25
                )
            )
            .contentShape(Circle())
            .onHover { isHovered = $0 }
            .scaleEffect(scaleFactor)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: configuration.isPressed)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: isHovered)
    }
}
#endif
