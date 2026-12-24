#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Subtab selector for the canonical `Outbounds` (`出站`) tab (`Groups | Outbounds | Subs`).
public enum ProxiesSubtab: String, CaseIterable, Identifiable, Sendable {
    case groups = "策略组"
    case nodes = "出站"
    case subscriptions = "订阅"
    public var id: String { rawValue }
}

/// Cross-platform `Outbounds` (`出站`) screen hosting `Groups | Outbounds | Subs`.
/// Renders `display_name` everywhere with `tag` fallback, supports standby SQLite projection when offline,
/// and sends immutable `tag` over `PUT /v1/groups/{tag}` for 1ms hot-switching.
public struct ProxiesGroupsView: View {
    @Binding public var subtab: ProxiesSubtab
    public let groups: [OutboundGroupSnapshot]
    public let workspace: WorkspaceDocument
    public let probingOutbounds: Set<String>
    public let refreshingSubscriptionIds: Set<String>
    public let lastProbeBanner: String?
    public let onCancelProbe: (() -> Void)?
    public let focusSearchTrigger: Int
    public let shouldAutoFocusSearch: Bool
    public let onConsumeSearchFocus: () -> Void
    public let onSelectMember: (String, String) -> Void
    public let onProbeGroup: (String, [String]?) -> Void
    public let onProbeOutbound: (String) -> Void
    public let onResetGroupAuto: (String) -> Void
    public let onRefresh: () -> Void
    public let onCreateGroup: (WorkspaceGroup) -> Void
    public let onImportShareLink: (String) -> Void
    public let onSaveOutbound: (WorkspaceOutbound) -> Void
    public let onImportOvpn: (String, String?) -> Void
    public let onDeleteOutbound: (String) -> Void
    public let onTogglePinOutbound: (String) -> Void
    public let onSetOutboundDetour: (String, String) -> Void
    public let onAddSubscription: (String, String, WorkspaceSubscriptionKind) -> Void
    public let onEditSubscription: ((WorkspaceSubscriptionItem) -> Void)?
    public let onRefreshSubscription: (String) -> Void
    public let onDeleteSubscription: (String) -> Void

    @State private var selectedGroupTag: String = ""
    @State private var searchText: String = ""
    @State private var sortByLatency: Bool = false
    @State private var showNewGroupSheet: Bool = false
    @FocusState private var isSearchFocused: Bool
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.nexusTheme) private var theme
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var sizeClass
    #endif

    public init(
        subtab: Binding<ProxiesSubtab> = .constant(.groups),
        groups: [OutboundGroupSnapshot],
        workspace: WorkspaceDocument = WorkspaceDocument(),
        probingOutbounds: Set<String> = [],
        refreshingSubscriptionIds: Set<String> = [],
        lastProbeBanner: String? = nil,
        onCancelProbe: (() -> Void)? = nil,
        focusSearchTrigger: Int = 0,
        shouldAutoFocusSearch: Bool = false,
        onConsumeSearchFocus: @escaping () -> Void = {},
        onSelectMember: @escaping (String, String) -> Void,
        onProbeGroup: @escaping (String, [String]?) -> Void,
        onProbeOutbound: @escaping (String) -> Void,
        onResetGroupAuto: @escaping (String) -> Void,
        onRefresh: @escaping () -> Void,
        onCreateGroup: @escaping (WorkspaceGroup) -> Void = { _ in },
        onImportShareLink: @escaping (String) -> Void = { _ in },
        onSaveOutbound: @escaping (WorkspaceOutbound) -> Void = { _ in },
        onImportOvpn: @escaping (String, String?) -> Void = { _, _ in },
        onDeleteOutbound: @escaping (String) -> Void = { _ in },
        onTogglePinOutbound: @escaping (String) -> Void = { _ in },
        onSetOutboundDetour: @escaping (String, String) -> Void = { _, _ in },
        onAddSubscription: @escaping (String, String, WorkspaceSubscriptionKind) -> Void = { _, _, _ in },
        onEditSubscription: ((WorkspaceSubscriptionItem) -> Void)? = nil,
        onRefreshSubscription: @escaping (String) -> Void = { _ in },
        onDeleteSubscription: @escaping (String) -> Void = { _ in }
    ) {
        self._subtab = subtab
        self.groups = groups
        self.workspace = workspace
        self.probingOutbounds = probingOutbounds
        self.refreshingSubscriptionIds = refreshingSubscriptionIds
        self.lastProbeBanner = lastProbeBanner
        self.onCancelProbe = onCancelProbe
        self.focusSearchTrigger = focusSearchTrigger
        self.shouldAutoFocusSearch = shouldAutoFocusSearch
        self.onConsumeSearchFocus = onConsumeSearchFocus
        self.onSelectMember = onSelectMember
        self.onProbeGroup = onProbeGroup
        self.onProbeOutbound = onProbeOutbound
        self.onResetGroupAuto = onResetGroupAuto
        self.onRefresh = onRefresh
        self.onCreateGroup = onCreateGroup
        self.onImportShareLink = onImportShareLink
        self.onSaveOutbound = onSaveOutbound
        self.onImportOvpn = onImportOvpn
        self.onDeleteOutbound = onDeleteOutbound
        self.onTogglePinOutbound = onTogglePinOutbound
        self.onSetOutboundDetour = onSetOutboundDetour
        self.onAddSubscription = onAddSubscription
        self.onEditSubscription = onEditSubscription
        self.onRefreshSubscription = onRefreshSubscription
        self.onDeleteSubscription = onDeleteSubscription
    }

    private func computeEffectiveGroups() -> [OutboundGroupSnapshot] {
        if !groups.isEmpty { return groups }
        return StandbyGroupsProjection.build(from: workspace)
    }

    private func preparedMembers(for group: OutboundGroupSnapshot) -> [OutboundMemberSnapshot] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var list = q.isEmpty ? group.members : group.members.filter {
            let title = $0.displayTitle
            return title.lowercased().contains(q) || $0.name.lowercased().contains(q)
                || $0.state.lowercased().contains(q)
                || ($0.protocolName?.lowercased().contains(q) ?? false)
                || NexusDisplayCopy.outboundTargetDisplayTitle(title, fallbackTag: $0.name).lowercased().contains(q)
        }
        if sortByLatency {
            list.sort { lhs, rhs in
                let lVal = GroupLatencySummary.effectiveLatency(lhs) ?? Int64.max
                let rVal = GroupLatencySummary.effectiveLatency(rhs) ?? Int64.max
                if lVal != rVal { return lVal < rVal }
                let lTitle = NexusDisplayCopy.outboundTargetDisplayTitle(lhs.displayTitle, fallbackTag: lhs.name)
                let rTitle = NexusDisplayCopy.outboundTargetDisplayTitle(rhs.displayTitle, fallbackTag: rhs.name)
                return lTitle < rTitle
            }
        }
        return list
    }

    private var nodeColumns: [GridItem] {
        if dynamicTypeSize.isAccessibilitySize {
            return [GridItem(.flexible(), spacing: 10)]
        }
        if isCompactLayout {
            return Array(repeating: GridItem(.flexible(), spacing: 10), count: 2)
        }
        return [GridItem(.adaptive(minimum: 210, maximum: 300), spacing: 12)]
    }

    public var body: some View {
        let resolvedGroups = computeEffectiveGroups()
        let currentActive = resolvedGroups.first(where: { $0.tag == selectedGroupTag }) ?? resolvedGroups.first
        VStack(alignment: .leading, spacing: 12) {
            Picker("出站视图", selection: $subtab) {
                ForEach(ProxiesSubtab.allCases) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()

            switch subtab {
            case .groups:
                groupsPane(resolvedGroups: resolvedGroups, currentActive: currentActive)
            case .nodes:
                ProxiesNodesPane(
                    workspace: workspace,
                    focusSearchTrigger: focusSearchTrigger,
                    shouldAutoFocusSearch: shouldAutoFocusSearch,
                    onConsumeSearchFocus: onConsumeSearchFocus,
                    onImportShareLink: onImportShareLink,
                    onSaveOutbound: onSaveOutbound,
                    onImportOvpn: onImportOvpn,
                    onDeleteOutbound: onDeleteOutbound,
                    onTogglePinOutbound: onTogglePinOutbound,
                    onSetOutboundDetour: onSetOutboundDetour
                )
            case .subscriptions:
                ProxiesSubscriptionsPane(
                    workspace: workspace,
                    refreshingSubscriptionIds: refreshingSubscriptionIds,
                    onAddSubscription: onAddSubscription,
                    onEditSubscription: onEditSubscription,
                    onRefreshSubscription: onRefreshSubscription,
                    onDeleteSubscription: onDeleteSubscription
                )
            }
        }
        .padding()
        .sheet(isPresented: $showNewGroupSheet) {
            GroupEditorSheet(
                workspace: workspace,
                onSave: { grp in
                    onCreateGroup(grp)
                    showNewGroupSheet = false
                },
                onCancel: { showNewGroupSheet = false }
            )
        }
        .onAppear { consumePendingSearchFocusIfNeeded() }
        .onChange(of: resolvedGroups.map(\.tag)) { _, tags in
            if !tags.contains(selectedGroupTag), let first = tags.first {
                selectedGroupTag = first
            }
        }
        .onChange(of: focusSearchTrigger) { _, _ in consumePendingSearchFocusIfNeeded() }
        #if os(iOS)
        .sensoryFeedback(.selection, trigger: currentActive?.active ?? "")
        #endif
    }

    @ViewBuilder
    private func groupsPane(
        resolvedGroups: [OutboundGroupSnapshot],
        currentActive: OutboundGroupSnapshot?
    ) -> some View {
        headerControls
        if let banner = lastProbeBanner, !banner.isEmpty {
            HStack {
                if onCancelProbe != nil { ProgressView().controlSize(.small) }
                Text(banner).font(.caption.monospacedDigit())
                if let onCancelProbe { Button("取消", action: onCancelProbe).buttonStyle(.bordered) }
            }
                .foregroundStyle(.secondary)
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(theme.wellSurface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        }
        if resolvedGroups.isEmpty {
            ContentUnavailableView {
                Label("暂无策略组", systemImage: "arrow.triangle.branch")
            } actions: {
                Button("新建") { showNewGroupSheet = true }
                    .buttonStyle(NexusProminentButtonStyle())
            }
        } else {
            if resolvedGroups.count > 1 {
                groupRail(resolvedGroups: resolvedGroups, activeTag: currentActive?.tag)
            }
            if let group = currentActive {
                let groupSummary = GroupLatencySummary.compute(members: group.members)
                let members = preparedMembers(for: group)
                activeGroupToolbar(group, summary: groupSummary, visible: members)
                if members.isEmpty {
                    if !searchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        ContentUnavailableView {
                            Label("没有匹配的出站", systemImage: "magnifyingglass")
                        } actions: {
                            Button("清除筛选") { searchText = "" }
                                .buttonStyle(.bordered)
                        }
                    } else {
                        ContentUnavailableView {
                            Label("暂无出站", systemImage: "tray")
                        } actions: {
                            Button("刷新", action: onRefresh)
                                .buttonStyle(.bordered)
                        }
                    }
                } else {
                    ScrollView {
                        LazyVGrid(columns: nodeColumns, spacing: isCompactLayout ? 10 : 12) {
                            ForEach(members) { member in
                                ProxyNodeCard(
                                    member: member,
                                    isActive: member.name == group.active,
                                    canSelect: group.supportsManualSelection,
                                    isProbing: probingOutbounds.contains(member.name),
                                    onSelect: { onSelectMember(group.tag, member.name) },
                                    onProbe: { onProbeOutbound(member.name) }
                                )
                            }
                        }
                        .padding(.bottom, 8)
                    }
                }
            }
        }
    }

    private func consumePendingSearchFocusIfNeeded() {
        if shouldAutoFocusSearch && subtab == .groups {
            isSearchFocused = true
            onConsumeSearchFocus()
        }
    }

    private var isCompactLayout: Bool {
        #if os(iOS)
        return sizeClass == .compact
        #else
        return false
        #endif
    }

    @ViewBuilder
    private var headerControls: some View {
        if isCompactLayout {
            VStack(alignment: .leading, spacing: 8) {
                searchField
                HStack(spacing: 8) {
                    sortToggle
                    newGroupButton
                    Spacer()
                    refreshButton
                }
            }
        } else {
            HStack(spacing: 8) {
                searchField
                sortToggle
                newGroupButton
                refreshButton
            }
        }
    }

    private var searchField: some View {
        NexusBentoSearchField(
            "名称或协议",
            text: $searchText,
            accessibilityLabel: "搜索出站",
            focus: $isSearchFocused
        )
    }

    private var sortToggle: some View {
        Toggle(isOn: $sortByLatency) {
            Label("按延迟", systemImage: "arrow.up.arrow.down")
        }
        .toggleStyle(.button)
        #if os(iOS)
        .frame(minHeight: 44)
        #endif
    }

    private var newGroupButton: some View {
        Button {
            showNewGroupSheet = true
        } label: {
            Label("新建", systemImage: "plus")
        }
        .buttonStyle(.bordered)
        #if os(iOS)
        .frame(minHeight: 44)
        #endif
    }

    private var refreshButton: some View {
        Button(action: onRefresh) {
            Label("刷新", systemImage: "arrow.clockwise")
        }
        #if os(iOS)
        .frame(minHeight: 44)
        #endif
    }

    private func groupRail(resolvedGroups: [OutboundGroupSnapshot], activeTag: String?) -> some View {
        let increased = contrast == .increased
        return ScrollView(.horizontal) {
            HStack(spacing: 8) {
                ForEach(resolvedGroups) { group in
                    let isSelected = activeTag == group.tag
                    let miniSummary = GroupLatencySummary.compute(members: group.members)
                    let pillShape = RoundedRectangle(cornerRadius: 10, style: .continuous)
                    Button {
                        selectedGroupTag = group.tag
                    } label: {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 6) {
                                Text(NexusDisplayCopy.groupDisplayTitle(group))
                                    .font(.subheadline.weight(isSelected ? .bold : .semibold))
                                    .foregroundStyle(isSelected ? theme.accentText : Color.primary)
                                Text(NexusDisplayCopy.groupModeTitle(group.mode))
                                    .font(.caption2)
                                    .foregroundStyle(theme.secondaryInk)
                            }
                            LatencySpectrumBar(summary: miniSummary, barHeight: 2)
                                .frame(minWidth: 56)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                        .background(
                            ZStack {
                                pillShape.fill(theme.cardSurface)
                                if isSelected {
                                    pillShape.fill(theme.accentFill.opacity(theme.isDark ? 0.16 : 0.10))
                                }
                            }
                        )
                        .overlay(
                            pillShape.strokeBorder(
                                isSelected ? theme.accentFill : (increased ? theme.strongBorder : theme.hairlineBorder),
                                lineWidth: (isSelected || increased) ? 1.5 : 0.75
                            )
                        )
                        .contentShape(pillShape)
                    }
                    .buttonStyle(NexusSurfaceButtonStyle(cornerRadius: 10))
                    .accessibilityAddTraits(isSelected ? .isSelected : [])
                }
            }
        }
        .scrollIndicators(.hidden)
    }

    private func activeGroupToolbar(_ group: OutboundGroupSnapshot, summary: GroupLatencySummary, visible: [OutboundMemberSnapshot]) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 10) {
                    groupTitleBlock(group, summary: summary)
                    Spacer(minLength: 8)
                    groupActionButtons(group, visible: visible)
                }
                VStack(alignment: .leading, spacing: 8) {
                    groupTitleBlock(group, summary: summary)
                    HStack(spacing: 8) { groupActionButtons(group, visible: visible) }
                }
            }
            LatencySpectrumBar(summary: summary, barHeight: 3)
        }
        .bentoCard(padding: 14, cornerRadius: NexusCornerRadius.modeBar)
    }

    private func groupTitleBlock(_ group: OutboundGroupSnapshot, summary: GroupLatencySummary) -> some View {
        let p50Part = summary.p50Ms.map { "P50 \($0) ms · " } ?? ""
        let groupTitle = NexusDisplayCopy.groupDisplayTitle(group)
        let activeLabel = group.activeDisplayTitle.isEmpty
            ? "—"
            : NexusDisplayCopy.outboundTargetDisplayTitle(group.activeDisplayTitle, fallbackTag: group.active)
        let udpPart: String = {
            guard let activeUdp = group.activeUdp, let rawUdpTitle = group.activeUdpDisplayTitle else { return "" }
            let udpLabel = NexusDisplayCopy.outboundTargetDisplayTitle(rawUdpTitle, fallbackTag: activeUdp)
            return "UDP  \(udpLabel)"
        }()
        return VStack(alignment: .leading, spacing: 2) {
            Text("\(groupTitle) · \(NexusDisplayCopy.groupModeTitle(group.mode))")
                .font(.headline)
                .lineLimit(1)
            Text(udpPart.isEmpty ? activeLabel : "TCP  " + activeLabel)
                .font(.caption)
                .lineLimit(2)
                .truncationMode(.middle)
                .nexusTooltip(activeLabel)
            if !udpPart.isEmpty {
                Text(udpPart)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .truncationMode(.middle)
                    .nexusTooltip(udpPart)
            }
            Text("\(p50Part)\(summary.healthyCount)/\(summary.totalCount)")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private func groupActionButtons(_ group: OutboundGroupSnapshot, visible: [OutboundMemberSnapshot]) -> some View {
        let targets = group.probeTargets(visible: visible)
        if group.manualOverride {
            Button("自动") { onResetGroupAuto(group.tag) }
                .buttonStyle(.bordered)
                #if os(iOS)
                .frame(minHeight: 44)
                #endif
        }
        Button {
            onProbeGroup(group.tag, targets)
        } label: {
            Label(targets.map { "测速 (\($0.count))" } ?? "整组测速", systemImage: "bolt.horizontal")
        }
        .disabled(groups.isEmpty || visible.isEmpty || onCancelProbe != nil)
        .buttonStyle(NexusProminentButtonStyle())
        #if os(iOS)
        .frame(minHeight: 44)
        #endif
    }
}
#endif
