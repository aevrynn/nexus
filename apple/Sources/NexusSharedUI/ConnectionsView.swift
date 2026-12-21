#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

public struct ConnectionsView: View {
    public let connections: [ActiveConnectionSnapshot]
    public let selectedDetail: ActiveConnectionSnapshot?
    public let focusSearchTrigger: Int
    public let shouldAutoFocusSearch: Bool
    public let onConsumeSearchFocus: () -> Void
    public let onRefresh: () -> Void
    public let onInspect: (String) -> Void
    public let onDismissDetail: () -> Void
    public let onDiagnoseDomain: ((String) -> Void)?
    public let onClose: (String) -> Void
    public let onCloseAll: ([String]?) -> Void

    @State private var filterText: String = ""
    @State private var pathFilter: PathFilter = .all
    @State private var sortKind: SortKind = .downloadDesc
    @State private var showCloseAllConfirm: Bool = false
    @State private var selectedRowID: ActiveConnectionSnapshot.ID?
    @FocusState private var isFilterFocused: Bool
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.nexusTheme) private var theme
    @Environment(\.nexusIsEnglish) private var isEn

    @State private var pendingClose: (ids: [String], filtered: Bool) = ([], false)
    private var hasFilter: Bool { pathFilter != .all || !filterText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    private func closeLabel(_ filtered: Bool) -> String {
        filtered ? label("断开匹配项", "Disconnect matching") : label("断开全部", "Disconnect all")
    }
    private func label(_ zh: String, _ en: String) -> String {
        nxL(zh, en, isEnglish: isEn)
    }
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var sizeClass
    #endif

    private enum PathFilter: String, CaseIterable, Identifiable {
        case all = "全部"
        case proxy = "代理"
        case direct = "直连"
        var id: String { rawValue }
    }

    private enum SortKind: String, CaseIterable, Identifiable {
        case downloadDesc = "下载最多"
        case uploadDesc = "上传最多"
        case durationDesc = "时长最长"
        case newest = "最新"
        case targetAsc = "目标名称"
        var id: String { rawValue }
    }

    public init(
        connections: [ActiveConnectionSnapshot],
        selectedDetail: ActiveConnectionSnapshot?,
        focusSearchTrigger: Int = 0,
        shouldAutoFocusSearch: Bool = false,
        onConsumeSearchFocus: @escaping () -> Void = {},
        onRefresh: @escaping () -> Void,
        onInspect: @escaping (String) -> Void,
        onDismissDetail: @escaping () -> Void = {},
        onDiagnoseDomain: ((String) -> Void)? = nil,
        onClose: @escaping (String) -> Void,
        onCloseAll: @escaping ([String]?) -> Void
    ) {
        self.connections = connections
        self.selectedDetail = selectedDetail
        self.focusSearchTrigger = focusSearchTrigger
        self.shouldAutoFocusSearch = shouldAutoFocusSearch
        self.onConsumeSearchFocus = onConsumeSearchFocus
        self.onRefresh = onRefresh
        self.onInspect = onInspect
        self.onDismissDetail = onDismissDetail
        self.onDiagnoseDomain = onDiagnoseDomain
        self.onClose = onClose
        self.onCloseAll = onCloseAll
    }

    private func computeFilteredConnections() -> [ActiveConnectionSnapshot] {
        let q = filterText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var filtered = connections.filter { conn in
            switch pathFilter {
            case .all: break
            case .direct:
                if conn.path.lowercased() != "direct" && conn.outbound.lowercased() != "direct" { return false }
            case .proxy:
                if conn.path.lowercased() == "direct" || conn.outbound.lowercased() == "direct" { return false }
            }
            guard !q.isEmpty else { return true }
            if conn.target.lowercased().contains(q) || conn.processPath.lowercased().contains(q)
                || conn.outbound.lowercased().contains(q) || conn.id.contains(q)
                || conn.source.lowercased().contains(q) || conn.protocolName.lowercased().contains(q)
                || conn.path.lowercased().contains(q) || conn.inbound.lowercased().contains(q)
                || conn.routeRule.lowercased().contains(q) || String(conn.destinationPort).contains(q) { return true }
            let title = conn.outboundDisplayTitle
            return title.lowercased().contains(q)
                || NexusDisplayCopy.outboundTargetDisplayTitle(title, fallbackTag: conn.outbound).lowercased().contains(q)
        }
        filtered.sort { lhs, rhs in
            switch sortKind {
            case .downloadDesc:
                return lhs.downloadBytes != rhs.downloadBytes ? lhs.downloadBytes > rhs.downloadBytes : lhs.id < rhs.id
            case .uploadDesc:
                return lhs.uploadBytes != rhs.uploadBytes ? lhs.uploadBytes > rhs.uploadBytes : lhs.id < rhs.id
            case .durationDesc:
                return lhs.durationMs != rhs.durationMs ? lhs.durationMs > rhs.durationMs : lhs.id < rhs.id
            case .newest:
                return lhs.durationMs != rhs.durationMs ? lhs.durationMs < rhs.durationMs : lhs.id < rhs.id
            case .targetAsc:
                if lhs.target != rhs.target {
                    return lhs.target.localizedCaseInsensitiveCompare(rhs.target) == .orderedAscending
                }
                return lhs.id < rhs.id
            }
        }
        return filtered
    }

    private var detailPresentedBinding: Binding<Bool> {
        Binding(
            get: { selectedDetail != nil },
            set: { isPresented in
                if !isPresented {
                    selectedRowID = nil
                    onDismissDetail()
                }
            }
        )
    }

    public var body: some View {
        let aggregates = ConnectionAggregates(filtered: computeFilteredConnections())
        VStack(alignment: .leading, spacing: 12) {
            kpiCardsRow(aggregates: aggregates)
            filterToolbar(aggregates.closableIDs)
            mainContent(aggregates: aggregates)
        }
        .padding()
        #if os(macOS)
        .inspector(isPresented: detailPresentedBinding) {
            if let detail = selectedDetail {
                ScrollView {
                    ConnectionDetailCard(
                        detail: detail,
                        maxTotalBytes: aggregates.maxTotalBytes,
                        onDiagnoseDomain: onDiagnoseDomain,
                        onClose: detail.canClose ? {
                            onClose(detail.id)
                            selectedRowID = nil
                            onDismissDetail()
                        } : nil,
                        onDismiss: {
                            selectedRowID = nil
                            onDismissDetail()
                        }
                    )
                    .padding()
                }
                .background(theme.canvasBackground)
                .inspectorColumnWidth(min: 300, ideal: 340, max: 440)
            }
        }
        #else
        .sheet(isPresented: detailPresentedBinding) {
            if let detail = selectedDetail {
                NavigationStack {
                    ScrollView {
                        ConnectionDetailCard(
                            detail: detail,
                            maxTotalBytes: aggregates.maxTotalBytes,
                            onDiagnoseDomain: onDiagnoseDomain,
                            onClose: detail.canClose ? {
                                onClose(detail.id)
                                selectedRowID = nil
                                onDismissDetail()
                            } : nil,
                            onDismiss: nil
                        )
                        .padding()
                    }
                    .background(theme.canvasBackground)
                    .navigationTitle(label("连接详情", "Connection details"))
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button(label("完成", "Done")) {
                                selectedRowID = nil
                                onDismissDetail()
                            }
                        }
                    }
                }
            }
        }
        #endif
        .confirmationDialog(
            "\(closeLabel(pendingClose.filtered)) (\(pendingClose.ids.count))?",
            isPresented: $showCloseAllConfirm,
            titleVisibility: .visible
        ) {
            Button(closeLabel(pendingClose.filtered), role: .destructive) {
                onCloseAll(pendingClose.filtered ? pendingClose.ids : nil)
            }.disabled(pendingClose.ids.isEmpty)
            Button(label("取消", "Cancel"), role: .cancel) {}
        }
        .onAppear { consumePendingSearchFocusIfNeeded() }
        .onChange(of: focusSearchTrigger) { _, _ in consumePendingSearchFocusIfNeeded() }
        .onChange(of: selectedRowID) { _, newID in
            if let newID {
                if selectedDetail?.id != newID { onInspect(newID) }
            } else {
                onDismissDetail()
            }
        }
    }

    private func consumePendingSearchFocusIfNeeded() {
        if shouldAutoFocusSearch {
            isFilterFocused = true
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

    private func triggerInspect(_ id: String) {
        if selectedRowID == id {
            if selectedDetail?.id != id { onInspect(id) }
        } else {
            selectedRowID = id
        }
    }

    @ViewBuilder
    private func kpiCardsRow(aggregates: ConnectionAggregates) -> some View {
        let countCaption = aggregates.filtered.count == connections.count
            ? label("活跃会话", "Active sessions")
            : label("筛选自 \(connections.count)", "Of \(connections.count)")
        let cards = Group {
            NexusBentoKpiCard(
                title: label("活跃连接", "Connections"),
                value: "\(aggregates.filtered.count)",
                subtitle: countCaption,
                systemImage: "network",
                tint: theme.accentText,
                compact: isCompactLayout
            )
            NexusBentoKpiCard(
                title: label("总下载", "Downloaded"),
                value: NexusByteFormat.bytes(aggregates.totalDownload),
                subtitle: label("下行流量", "Inbound traffic"),
                systemImage: "arrow.down",
                tint: theme.rxLine,
                compact: isCompactLayout
            )
            NexusBentoKpiCard(
                title: label("总上传", "Uploaded"),
                value: NexusByteFormat.bytes(aggregates.totalUpload),
                subtitle: label("上行流量", "Outbound traffic"),
                systemImage: "arrow.up",
                tint: theme.txLine,
                compact: isCompactLayout
            )
        }
        if dynamicTypeSize.isAccessibilitySize {
            VStack(spacing: 10) { cards }
        } else {
            HStack(spacing: isCompactLayout ? 8 : 12) { cards }
        }
    }

    private var searchField: some View {
        NexusBentoSearchField(
            label("搜索目标、进程、出站…", "Target, process or outbound…"),
            text: $filterText,
            accessibilityLabel: label("搜索连接", "Search connections"),
            focus: $isFilterFocused
        )
        .frame(minWidth: 140)
    }

    private func toolbarActions(_ ids: [String]) -> some View {
        HStack(spacing: 8) {
            sortMenuPill
            refreshCircleButton
            disconnectAllPillButton(ids)
        }
    }

    private func filterToolbar(_ ids: [String]) -> some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 10) {
                searchField
                pathFilterPills.fixedSize()
                toolbarActions(ids).fixedSize()
            }
            VStack(alignment: .leading, spacing: 10) {
                searchField
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) {
                        pathFilterPills.fixedSize()
                        Spacer(minLength: 4)
                        toolbarActions(ids).fixedSize()
                    }
                    VStack(alignment: .leading, spacing: 8) {
                        ScrollView(.horizontal) { pathFilterPills }.scrollIndicators(.hidden)
                        toolbarActions(ids)
                    }
                }
            }
        }
        .bentoCard(padding: 12, cornerRadius: NexusCornerRadius.modeBar)
    }

    private func pathTitle(_ path: PathFilter) -> String {
        switch path {
        case .all: label(path.rawValue, "All")
        case .direct: label(path.rawValue, "Direct")
        case .proxy: label(path.rawValue, "Proxy")
        }
    }

    private func sortTitle(_ kind: SortKind) -> String {
        switch kind {
        case .downloadDesc: label(kind.rawValue, "Download")
        case .uploadDesc: label(kind.rawValue, "Upload")
        case .durationDesc: label(kind.rawValue, "Duration")
        case .newest: label(kind.rawValue, "Newest")
        case .targetAsc: label(kind.rawValue, "Target")
        }
    }

    private var pathFilterPills: some View {
        HStack(spacing: 3) {
            ForEach(PathFilter.allCases) { item in
                let active = pathFilter == item
                Button {
                    pathFilter = item
                } label: {
                    Text(pathTitle(item))
                        .font(.caption.weight(active ? .bold : .semibold))
                        .foregroundStyle(active ? theme.accentFillInk : theme.secondaryInk)
                        .padding(.horizontal, 11)
                        .padding(.vertical, 6)
                        .background(active ? theme.accentFill : Color.clear, in: Capsule())
                }
                .buttonStyle(NexusPillButtonStyle())
                .accessibilityAddTraits(active ? .isSelected : [])
            }
        }
        .padding(3)
        .background(theme.wellSurface, in: Capsule())
    }

    private var sortMenuPill: some View {
        Menu {
            ForEach(SortKind.allCases) { kind in
                Button {
                    sortKind = kind
                } label: {
                    if sortKind == kind {
                        Label(sortTitle(kind), systemImage: "checkmark")
                    } else {
                        Text(sortTitle(kind))
                    }
                }
            }
        } label: {
            HStack(spacing: 4) {
                Image(systemName: "arrow.up.arrow.down")
                    .font(.caption2.weight(.semibold))
                if !isCompactLayout {
                    Text(sortTitle(sortKind))
                        .font(.caption.weight(.semibold))
                        .lineLimit(1)
                }
            }
            .foregroundStyle(theme.secondaryInk)
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(theme.wellSurface, in: Capsule())
            #if os(iOS)
            .frame(minHeight: 44)
            .contentShape(Rectangle())
            #endif
        }
        #if os(macOS)
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        #endif
        .nexusTooltip(label("排序方式", "Sort by"))
        .accessibilityLabel(label("排序", "Sort") + " · " + sortTitle(sortKind))
    }

    private var refreshCircleButton: some View {
        NexusCircleIconButton(
            systemImage: "arrow.clockwise",
            tint: theme.secondaryInk,
            fill: theme.wellSurface,
            tooltip: label("刷新连接", "Refresh connections"),
            action: onRefresh
        )
    }

    private func disconnectAllPillButton(_ ids: [String]) -> some View {
        let disabled = ids.isEmpty
        return Button(role: .destructive) {
            pendingClose = (ids, hasFilter)
            showCloseAllConfirm = true
        } label: {
            HStack(spacing: 4) {
                Image(systemName: "xmark.circle")
                    .font(.caption.weight(.semibold))
                if !isCompactLayout {
                    Text(closeLabel(hasFilter))
                        .font(.caption.weight(.semibold))
                }
            }
            .foregroundStyle(disabled ? theme.secondaryInk : theme.danger)
            .padding(.horizontal, isCompactLayout ? 10 : 12)
            .padding(.vertical, 7)
            .background(
                disabled ? theme.wellSurface : theme.danger.opacity(theme.pillFillOpacity),
                in: Capsule()
            )
        }
        .buttonStyle(NexusPillButtonStyle())
        .disabled(disabled)
        .accessibilityLabel(closeLabel(hasFilter))
    }

    @ViewBuilder
    private func mainContent(aggregates: ConnectionAggregates) -> some View {
        if connections.isEmpty {
            ContentUnavailableView {
                Label(label("暂无连接", "No connections"), systemImage: "network")
            } actions: {
                Button(label("刷新", "Refresh"), action: onRefresh)
                    .buttonStyle(NexusProminentButtonStyle())
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .bentoCard(padding: 20, cornerRadius: NexusCornerRadius.bento)
        } else if aggregates.filtered.isEmpty {
            let trimmed = filterText.trimmingCharacters(in: .whitespacesAndNewlines)
            ContentUnavailableView {
                Label(
                    trimmed.isEmpty ? label("无匹配连接", "No matches") : label("未找到“\(trimmed)”", "No results for “\(trimmed)”"),
                    systemImage: trimmed.isEmpty ? "line.3.horizontal.decrease.circle" : "magnifyingglass"
                )
            } actions: {
                Button(label("重置筛选", "Clear filters")) {
                    filterText = ""
                    pathFilter = .all
                }
                .buttonStyle(.bordered)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .bentoCard(padding: 20, cornerRadius: NexusCornerRadius.bento)
        } else {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(aggregates.filtered) { conn in
                        ConnectionRowCard(
                            conn: conn,
                            maxTotalBytes: aggregates.maxTotalBytes,
                            isSelected: selectedRowID == conn.id || selectedDetail?.id == conn.id,
                            onSelect: { triggerInspect(conn.id) },
                            onClose: { onClose(conn.id) }
                        )
                        .contextMenu {
                            Button(label("查看详情", "Inspect")) { triggerInspect(conn.id) }
                            if let onDiagnoseDomain, !conn.target.isEmpty {
                                Button(label("诊断域名", "Diagnose domain")) { onDiagnoseDomain(conn.target) }
                            }
                            if conn.canClose {
                                Divider()
                                Button(label("断开", "Disconnect"), role: .destructive) { onClose(conn.id) }
                            }
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .bentoCard(padding: 0, cornerRadius: NexusCornerRadius.bento)
        }
    }
}
#endif
