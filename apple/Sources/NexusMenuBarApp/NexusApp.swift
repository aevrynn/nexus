#if os(macOS) || os(iOS)
import Foundation
import SwiftUI
import NexusCoreBridge
import NexusSharedUI

#if os(macOS)
@MainActor
@main
struct NexusMenuBarApp: App {
    @State private var model = NexusAppModel()

    private var english: Bool { model.appLanguage.isEnglish }

    var body: some Scene {
        MenuBarExtra(
            "Nexus",
            systemImage: model.isRunning ? "network.badge.shield.half.filled" : "network.slash"
        ) {
            MenuBarPopoverView(model: model)
                .nexusTheme(preset: model.themePreset)
                .nexusLanguage(isEnglish: model.appLanguage.isEnglish)
        }
        .menuBarExtraStyle(.window)

        Window("Nexus", id: "dashboard") {
            DashboardView(model: model)
                .frame(minWidth: 920, minHeight: 620)
                .nexusTheme(preset: model.themePreset)
                .nexusLanguage(isEnglish: model.appLanguage.isEnglish)
        }
        .defaultSize(width: 1080, height: 720)
        .commands {
            CommandMenu(english ? "Navigation" : "导航") {
                Button(model.isRunning ? (english ? "Disconnect" : "断开连接") : (english ? "Connect" : "连接")) {
                    Task { await model.toggleRunning() }
                }
                .keyboardShortcut("d", modifiers: [.command, .shift])
                .disabled(model.isChangingConnection || (!model.isRunning && model.isStorageBlocked))
                Divider()
                Button(AppSection.overview.localizedTitle(isEnglish: english)) { model.selectedSection = .overview }
                    .keyboardShortcut("1", modifiers: .command)
                Button(AppSection.outbounds.localizedTitle(isEnglish: english)) { model.selectedSection = .outbounds }
                    .keyboardShortcut("2", modifiers: .command)
                Button(AppSection.inbounds.localizedTitle(isEnglish: english)) { model.selectedSection = .inbounds }
                    .keyboardShortcut("3", modifiers: .command)
                Button(AppSection.routing.localizedTitle(isEnglish: english)) { model.selectedSection = .routing }
                    .keyboardShortcut("4", modifiers: .command)
                Button(AppSection.dns.localizedTitle(isEnglish: english)) { model.selectedSection = .dns }
                    .keyboardShortcut("5", modifiers: .command)
                Button(AppSection.connections.localizedTitle(isEnglish: english)) { model.selectedSection = .connections }
                    .keyboardShortcut("6", modifiers: .command)
                Button(AppSection.logs.localizedTitle(isEnglish: english)) { model.selectedSection = .logs }
                    .keyboardShortcut("7", modifiers: .command)
                Button(AppSection.settings.localizedTitle(isEnglish: english)) { model.selectedSection = .settings }
                    .keyboardShortcut("8", modifiers: .command)
                Divider()
                Button(english ? "Reload Configuration" : "重载配置") { Task { await model.reloadConfig() } }
                    .keyboardShortcut("r", modifiers: .command)
                    .disabled(!model.isRunning || model.isChangingConnection)
                Button(english ? "Quick Commands" : "快捷命令") { model.openCommandPalette() }
                    .keyboardShortcut("k", modifiers: .command)
                Button(english ? "Find" : "查找") { model.triggerSearchFocus() }
                    .keyboardShortcut("f", modifiers: .command)
            }
        }

        Settings {
            SettingsView(model: model)
                .frame(minWidth: 520, idealWidth: 580, minHeight: 480)
                .nexusTheme(preset: model.themePreset)
                .nexusLanguage(isEnglish: model.appLanguage.isEnglish)
        }
    }
}
#elseif os(iOS)
@MainActor
@main
struct NexusMobileApp: App {
    @State private var model = NexusAppModel(embeddedCoreHooks: .embeddedCAPI())

    var body: some Scene {
        WindowGroup {
            AdaptiveMobileRootView(model: model)
                .nexusTheme(preset: model.themePreset)
                .nexusLanguage(isEnglish: model.appLanguage.isEnglish)
        }
        .commands {
            CommandMenu("导航") {
                Button("页内查找") { model.triggerSearchFocus() }
                    .keyboardShortcut("f", modifiers: .command)
            }
        }
    }
}

private enum CompactMobileTab: String, CaseIterable, Identifiable {
    case overview = "概览"
    case outbounds = "出站"
    case routing = "路由"
    case monitor = "监控"
    case settings = "设置"

    var id: String { rawValue }

    func localizedTitle(isEnglish: Bool) -> String {
        switch self {
        case .overview: isEnglish ? "Overview" : "概览"
        case .outbounds: isEnglish ? "Outbounds" : "出站"
        case .routing: isEnglish ? "Routing" : "路由"
        case .monitor: isEnglish ? "Monitor" : "监控"
        case .settings: isEnglish ? "Settings" : "设置"
        }
    }

    var systemImage: String {
        switch self {
        case .overview: "gauge.with.dots.needle.50percent"
        case .outbounds: "arrow.triangle.branch"
        case .routing: "list.bullet.rectangle"
        case .monitor: "network"
        case .settings: "gearshape"
        }
    }
}

private struct AdaptiveMobileRootView: View {
    @Bindable var model: NexusAppModel
    @Environment(\.horizontalSizeClass) private var sizeClass
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.nexusTheme) private var theme
    @Environment(\.nexusIsEnglish) private var isEn

    private var sidebarSelection: Binding<AppSection?> {
        Binding(
            get: { model.selectedSection },
            set: { if let section = $0 { model.selectedSection = section } }
        )
    }

    private var compactTabSelection: Binding<CompactMobileTab> {
        Binding(
            get: {
                switch model.selectedSection {
                case .overview: return .overview
                case .outbounds: return .outbounds
                case .routing, .dns: return .routing
                case .connections, .logs: return .monitor
                case .settings, .inbounds: return .settings
                }
            },
            set: { tab in
                switch tab {
                case .overview: model.selectedSection = .overview
                case .outbounds: model.selectedSection = .outbounds
                case .routing: model.selectedSection = (model.routingSubtab == .dns ? .dns : .routing)
                case .monitor: model.selectedSection = (model.trafficSubtab == .logs ? .logs : .connections)
                case .settings: model.selectedSection = .settings
                }
            }
        )
    }

    var body: some View {
        Group {
            if sizeClass == .regular {
                NavigationSplitView {
                    List(AppSection.allCases, selection: sidebarSelection) { tab in
                        Label(tab.localizedTitle(isEnglish: isEn), systemImage: tab.systemImage).tag(tab)
                    }
                    .navigationTitle("Nexus")
                } detail: {
                    NavigationStack {
                        mobileSectionContainer(model.selectedSection)
                            .navigationTitle(model.selectedSection.localizedTitle(isEnglish: isEn))
                            .toolbar { mobileQuickSearchToolbar }
                    }
                }
            } else {
                TabView(selection: compactTabSelection) {
                    ForEach(CompactMobileTab.allCases) { tab in
                        NavigationStack {
                            compactTabContainer(tab)
                                .navigationTitle(tab.localizedTitle(isEnglish: isEn))
                                .toolbar { mobileQuickSearchToolbar }
                        }
                        .tabItem { Label(tab.localizedTitle(isEnglish: isEn), systemImage: tab.systemImage) }
                        .tag(tab)
                    }
                }
            }
        }
        .sheet(isPresented: $model.showCommandPalette) {
            CommandPaletteView(
                initialQuery: model.commandPaletteInitialQuery,
                isRunning: model.isRunning,
                outboundMode: model.outboundMode,
                groups: model.effectiveGroups,
                rules: model.rules,
                quickActions: model.commandPaletteQuickActions(),
                fakeIpV4Pool: model.workspace.dns.simple.fakeIpV4Pool,
                fakeIpV6Pool: model.workspace.dns.simple.fakeIpV6Pool,
                onSelectNode: { g, m in Task { await model.selectMember(group: g, member: m) } },
                onRunAction: { id in model.runCommandPaletteAction(id) },
                onQueryDns: { domain in await model.queryDnsForPalette(domain: domain) },
                onFlushFakeIp: { Task { await model.flushFakeIpCache() } },
                onCreateRule: { domain in model.openCreateRuleForDomain(domain) },
                onDismiss: { model.closeCommandPalette() }
            )
            .nexusTheme(preset: model.themePreset)
            .nexusLanguage(isEnglish: model.appLanguage.isEnglish)
        }
        .onChange(of: scenePhase) { _, phase in
            model.handleScenePhaseChange(isActive: phase == .active)
        }
        .task(id: scenePhase) {
            guard scenePhase == .active else { return }
            await model.refreshStatus()
            guard !Task.isCancelled else { return }
            await model.refreshGroupsAndMetrics()
            if !Task.isCancelled && model.rules.isEmpty { await model.refreshRules() }
        }
    }

    @ToolbarContentBuilder
    private var mobileQuickSearchToolbar: some ToolbarContent {
        ToolbarItem(placement: .primaryAction) {
            Button {
                model.openCommandPalette()
            } label: {
                Label("命令", systemImage: "magnifyingglass")
            }
            .keyboardShortcut("k", modifiers: .command)
        }
    }

    @ViewBuilder
    private func mobileSectionContainer(_ tab: AppSection) -> some View {
        sectionShell(hideOperationalBanners: tab == .overview || tab == .settings) {
            mobileTabContent(tab)
        }
    }

    @ViewBuilder
    private func compactTabContainer(_ tab: CompactMobileTab) -> some View {
        sectionShell(hideOperationalBanners: tab == .overview || tab == .settings) {
            switch tab {
            case .overview:
                mobileTabContent(.overview)
            case .outbounds:
                mobileTabContent(.outbounds)
            case .routing:
                mobileRulesDnsView(subtab: $model.routingSubtab, availableSubtabs: RoutingSubtab.allCases)
            case .monitor:
                MobileTrafficLeaf(model: model)
            case .settings:
                SettingsView(model: model, includeInboundsAndTun: true)
            }
        }
    }

    @ViewBuilder
    private func sectionShell<Content: View>(
        hideOperationalBanners: Bool,
        @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(spacing: 0) {
            if let storageErr = model.storageErrorMessage, !storageErr.isEmpty {
                ActionErrorBanner(
                    message: storageErr,
                    flush: false,
                    onRetry: { Task { await model.loadWorkspaceState() } },
                    onDismiss: nil
                )
                .padding([.horizontal, .top])
            }
            if let rawConfig = model.workspace.activeRawConfig {
                RawConfigActiveBanner(
                    configName: rawConfig.displayName,
                    onExit: { Task { await model.exitRawConfigMode() } }
                )
                .padding([.horizontal, .top])
            }
            if !hideOperationalBanners && model.effectiveRestartRequired {
                RuntimeHealthNoticeBanner(
                    restartRequired: true,
                    restartReasons: model.effectiveRestartReasons,
                    components: model.runtimeComponents,
                    onRestartCore: { Task { await model.restartService() } }
                )
                .padding([.horizontal, .top])
            }
            if !hideOperationalBanners,
               let err = model.actionErrorMessage,
               !err.isEmpty,
               err != model.storageErrorMessage {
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
                .padding([.horizontal, .top])
            }
            content()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(theme.canvasBackground.ignoresSafeArea())
    }

    @ViewBuilder
    private func mobileTabContent(_ tab: AppSection) -> some View {
        switch tab {
        case .overview:
            let isCompact = sizeClass != .regular
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    OverviewNoticesStack(
                        isRunning: model.isRunning,
                        restartRequired: model.effectiveRestartRequired,
                        restartReasons: model.effectiveRestartReasons,
                        components: model.runtimeComponents,
                        cacheActionMessage: model.cacheActionMessage,
                        actionErrorMessage: model.actionErrorMessage == model.storageErrorMessage ? nil : model.actionErrorMessage,
                        onRestartCore: { Task { await model.restartService() } },
                        onDismissError: { model.clearActionError() },
                        onRetryError: {
                            Task {
                                await model.refreshStatus()
                                await model.refreshGroupsAndMetrics()
                            }
                        }
                    )

                    if model.workspace.outbounds.isEmpty && model.effectiveGroups.isEmpty {
                        OverviewEmptyNodesStrip(
                            onImportClipboard: { uri in Task { await model.importShareLink(uri) } },
                            onOpenProxies: {
                                model.proxiesSubtab = .groups
                                model.selectedSection = .outbounds
                            }
                        )
                    }

                    OverviewColumns(
                        spacing: isCompact ? 14 : 16,
                        stackBelowWidth: 840,
                        forceStack: isCompact || dynamicTypeSize.isAccessibilitySize
                    ) {
                        MobileOverviewHeroLeaf(model: model, compact: isCompact)
                        VStack(spacing: 16) {
                            if model.isRunning { MobileOverviewMetricsLeaf(model: model, compact: isCompact) }
                            MobileOverviewSessionLeaf(model: model, compact: isCompact)
                        }
                    }
                }
                .padding()
            }
            .toolbar {
                ToolbarItemGroup(placement: .primaryAction) {
                    Button {
                        Task {
                            await model.refreshStatus()
                            await model.refreshGroupsAndMetrics()
                        }
                    } label: {
                        Label("刷新", systemImage: "arrow.clockwise")
                    }
                    Button {
                        Task { await model.reloadConfig() }
                    } label: {
                        Label("重载", systemImage: "arrow.triangle.2.circlepath")
                    }
                    .disabled(!model.isRunning)
                }
            }
        case .outbounds:
            ProxiesGroupsView(
                subtab: $model.proxiesSubtab,
                groups: model.groups,
                workspace: model.workspace,
                probingOutbounds: model.probingOutbounds,
                refreshingSubscriptionIds: model.refreshingSubscriptionIds,
                lastProbeBanner: model.lastProbeBanner,
                onCancelProbe: model.probeTask == nil ? nil : { model.cancelProbe() },
                focusSearchTrigger: model.searchFocusTrigger,
                shouldAutoFocusSearch: model.pendingSearchFocusSection == .outbounds,
                onConsumeSearchFocus: { model.consumeSearchFocus(for: .outbounds) },
                onSelectMember: { g, m in Task { await model.selectMember(group: g, member: m) } },
                onProbeGroup: { g, targets in model.startProbe(group: g, targets: targets) },
                onProbeOutbound: { tag in model.startProbe(outbound: tag) },
                onResetGroupAuto: { g in Task { await model.resetGroupAuto(group: g) } },
                onRefresh: { Task { await model.refreshGroupsAndMetrics() } },
                onCreateGroup: { grp in Task { await model.createGroup(grp) } },
                onImportShareLink: { uri in Task { await model.importShareLink(uri) } },
                onSaveOutbound: { ob in Task { await model.saveManualOutbound(ob) } },
                onImportOvpn: { raw, name in Task { await model.importOvpnConfig(raw, suggestedName: name) } },
                onDeleteOutbound: { id in Task { await model.deleteOutbound(id) } },
                onTogglePinOutbound: { id in Task { await model.togglePinOutbound(id) } },
                onSetOutboundDetour: { obId, targetId in Task { await model.setOutboundDetour(outboundId: obId, targetId: targetId) } },
                onAddSubscription: { name, url, kind in Task { await model.addSubscription(name: name, url: url, kind: kind) } },
                onEditSubscription: { sub in Task { await model.updateSubscription(sub) } },
                onRefreshSubscription: { id in Task { await model.refreshSubscription(id) } },
                onDeleteSubscription: { id in Task { await model.deleteSubscription(id) } }
            )
        case .inbounds:
            InboundsPane(model: model)
        case .routing:
            mobileRulesDnsView(subtab: $model.routingSubtab, availableSubtabs: [.schemes, .rules])
        case .dns:
            mobileRulesDnsView(subtab: .constant(.dns), availableSubtabs: [.dns])
        case .connections:
            NexusConnectionsLeaf(model: model)
        case .logs:
            NexusLogsLeaf(model: model)
        case .settings:
            SettingsView(model: model, includeInboundsAndTun: false)
        }
    }

    private func mobileRulesDnsView(subtab: Binding<RoutingSubtab>, availableSubtabs: [RoutingSubtab]) -> some View {
        RulesDnsView(
            subtab: subtab,
            availableSubtabs: availableSubtabs,
            workspace: model.workspace,
            rules: model.rules,
            outboundMode: model.outboundMode,
            groups: model.effectiveGroups,
            dnsResponse: model.dnsResponse,
            dnsError: model.dnsError,
            isQueryingDns: model.isQueryingDns,
            cacheActionMessage: model.cacheActionMessage,
            focusSearchTrigger: model.searchFocusTrigger,
            shouldAutoFocusSearch: model.pendingSearchFocusSection == .routing,
            pendingRuleDraftDomain: model.pendingRuleDraftDomain,
            onConsumePendingRuleDraftDomain: { model.consumePendingRuleDraftDomain() },
            onConsumeSearchFocus: { model.consumeSearchFocus(for: .routing) },
            onSelectScheme: { id in Task { await model.selectRoutingScheme(id) } },
            onCreateScheme: { name in Task { await model.createRoutingScheme(name: name) } },
            onDuplicateScheme: { id in Task { await model.duplicateRoutingScheme(id) } },
            onDeleteScheme: { id in Task { await model.deleteRoutingScheme(id) } },
            onUpdateScheme: { scheme in Task { await model.updateRoutingScheme(scheme) } },
            onUpdateSimpleDns: { simple in Task { await model.updateSimpleDns(simple) } },
            onRefreshRules: { await model.refreshRules() },
            onQueryDns: { n, t, s in Task { await model.runDnsQuery(name: n, type: t, server: s) } },
            onFlushFakeIp: { Task { await model.flushFakeIpCache() } },
            onClearDnsCache: { Task { await model.clearCache(scope: "dns") } },
            onClearAllCache: { Task { await model.clearCache(scope: "all") } }
        )
    }
}
#endif
#else
@main
struct NexusPlaceholderMain {
    static func main() {}
}
#endif
