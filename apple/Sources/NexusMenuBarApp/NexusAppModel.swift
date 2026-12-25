#if os(macOS) || os(iOS)
import Foundation
import Observation
import NexusCoreBridge
import NexusSharedUI

@MainActor
@Observable
final class NexusAppModel {
    static var appVersionLabel: String {
        if let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String, !version.isEmpty {
            return "v\(version)"
        }
        return "v2.0"
    }

    var selectedSection: AppSection = .overview
    var proxiesSubtab: ProxiesSubtab = .groups
    var routingSubtab: RoutingSubtab = .schemes
    var trafficSubtab: TrafficSubtab = .connections
    var pendingSearchFocusSection: AppSection?
    var searchFocusTrigger: Int = 0
    var pendingRuleDraftDomain: String?
    var pendingSettingsAnchor: String?
    var themePreset: NexusThemePreset = .system
    var appLanguage: NexusAppLanguage = .system
    var showCommandPalette = false
    var commandPaletteInitialQuery = ""
    var isRunning = false {
        didSet { if !isRunning && oldValue { cancelProbe() } }
    }
    var isChangingConnection = false
    var isProbingActiveExit = false
    var connectedSince: Date?
    var uptimeSeconds: UInt64 = 0
    var outboundMode = "rule"
    #if os(iOS)
    var backend: AppleTunnelBackend = .networkExtension
    #else
    var backend: AppleTunnelBackend = .launchDaemonUtun
    #endif
    @ObservationIgnored var _storedTunElevationMode: TunElevationMode = .persistentDaemon
    var tunElevationMode: TunElevationMode {
        get {
            access(keyPath: \.tunElevationMode)
            return _storedTunElevationMode
        }
        set {
            guard !isStorageBlocked else {
                actionErrorMessage = ClientStorageGuard.formatBlockedWriteMessage(storageErrorMessage ?? "")
                return
            }
            guard newValue != _storedTunElevationMode else { return }
            elevationSaveGeneration &+= 1
            withMutation(keyPath: \.tunElevationMode) { _storedTunElevationMode = newValue }
            let db = clientDatabase
            let previous = elevationSaveTask
            elevationSaveTask = Task {
                _ = await previous?.value
                try? await PrivilegedDaemonController.saveElevationMode(newValue, to: db)
            }
        }
    }

    var daemonState: DaemonRegistrationState = .notRegistered
    var loginItemStatus: LoginItemStatus = .unsupported
    var statusSummary = "未连接"
    var storageErrorMessage: String?
    var isStorageBlocked: Bool { storageErrorMessage != nil }
    var actionErrorMessage: String?
    var runtimeComponents = RuntimeComponentsSnapshot()
    var statusRestartRequired = false
    var statusRestartReasons: [String] = []
    var statusWorkers: Int = 1
    var statusListeners: Int = 0
    var pendingReloadRestartRequired = false
    var pendingReloadRestartReasons: [String] = []
    var residentMemoryMiB: Double = TunnelMemoryMonitor.currentResidentMemoryMiB()
    var rxRateBytesPerSec: Double = 0
    var txRateBytesPerSec: Double = 0
    var rxHistory: [Double] = Array(repeating: 0, count: 60)
    var txHistory: [Double] = Array(repeating: 0, count: 60)

    var network = AppleNetworkSnapshot(
        interfaceName: nil,
        interfaceIndex: -1,
        isExpensive: false,
        isConstrained: false,
        hasConnectivity: false
    )

    var logLevel = "info"
    var logDomainFilter = "all"
    var logSearch = ""
    var logs: [LogRingEntry] = []
    var isLogStreaming = false
    var isLogPaused = false

    var groups: [OutboundGroupSnapshot] = []
    var endpoints: [EndpointStatusSnapshot] = []
    var probingOutbounds: Set<String> = []
    var refreshingSubscriptionIds: Set<String> = []
    var lastProbeBanner: String?
    var probeTask: Task<Void, Never>?

    var rules: [RuleMetric] = []
    var dnsResponse: DnsQueryResponse?
    var dnsError: String?
    var isQueryingDns = false
    var cacheActionMessage: String?

    var connections: [ActiveConnectionSnapshot] = []
    var selectedConnectionDetail: ActiveConnectionSnapshot?
    var metrics = MetricsSnapshot()
    var diagnostics = DiagnosticsSnapshot()

    var workspace = WorkspaceDocument()
    var hostConfig = AppleHostConfig()
    var controlEndpoint = "http://127.0.0.1:9090"
    var hasStoredBearerToken = false

    let bootstrapConfigDir: URL
    var pathOverrides: ApplePathOverrides
    var resolvedPaths: AppleResolvedPaths
    var storageBreakdown = AppleStorageUsageBreakdown()

    let watcher = NetworkPathWatcher()
    var session: ControlSocketSession
    var httpControl: HttpControlClient {
        didSet { cancelProbe() }
    }
    var activeControlURL: URL
    var activeControlToken: String?
    let keychainStore = KeychainTokenStore()
    var workspaceSecretVault: WorkspaceSecretVault
    var embeddedCoreHooks: EmbeddedCoreHooks?
    var composerBridge: WorkspaceComposerBridge
    let daemonController = PrivilegedDaemonController()
    var clientDatabase: NexusClientDatabase
    @ObservationIgnored var networkGeneration: UInt64 = 0
    @ObservationIgnored var lastSampleUp: UInt64 = 0
    @ObservationIgnored var lastSampleDown: UInt64 = 0
    @ObservationIgnored var lastSampleAt: TimeInterval?
    @ObservationIgnored var visibleClients: Set<TelemetryClient> = []
    @ObservationIgnored var statusRevision: UInt64 = 0
    @ObservationIgnored var metricsRevision: UInt64 = 0
    @ObservationIgnored var monitorTask: Task<Void, Never>?
    @ObservationIgnored var wsStreamTask: Task<Void, Never>?
    @ObservationIgnored var elevationSaveTask: Task<Void, Never>?
    @ObservationIgnored var themeSaveTask: Task<Void, Never>?
    @ObservationIgnored var languageSaveTask: Task<Void, Never>?
    @ObservationIgnored var elevationSaveGeneration: UInt64 = 0
    @ObservationIgnored var themeSaveGeneration: UInt64 = 0
    @ObservationIgnored var languageSaveGeneration: UInt64 = 0
    var isWebSocketActive = false
    @ObservationIgnored var liveStreamGeneration: UInt64 = 0
    var outboundModeTransition = OptimisticTransition(initial: "rule")
    @ObservationIgnored var logLevelGeneration: UInt64 = 0
    @ObservationIgnored var groupSelectionGenerations: [String: UInt64] = [:]
    @ObservationIgnored var groupSelectionTasks: [String: Task<Void, Never>] = [:]
    @ObservationIgnored var rawSelectionReplayTask: Task<Void, Never>?
    @ObservationIgnored var rawSelectionReplayGeneration: UInt64 = 0
    @ObservationIgnored var dnsQueryTask: Task<Void, Never>?
    @ObservationIgnored var dnsQueryGeneration: UInt64 = 0
    @ObservationIgnored var inspectConnectionTask: Task<Void, Never>?
    @ObservationIgnored var inspectConnectionGeneration: UInt64 = 0
    @ObservationIgnored var logsGeneration: UInt64 = 0
    @ObservationIgnored var hasUnreadCrashBanner: Bool = false
    var lastRestoredRawConfigId: String?
    var pendingBackupRestore: WorkspaceBackupRestoreResult?
    var pendingCredentialReentryProfiles: [String] = []

    init(embeddedCoreHooks: EmbeddedCoreHooks? = nil) {
        let bootstrapDir = AppleStoragePaths.bootstrapConfigDirectory()
        let rawOverrides = AppleStoragePaths.loadOverrides(from: bootstrapDir)
        let defaultPaths = AppleStoragePaths.resolve(overrides: ApplePathOverrides())
        let loadedOverrides: ApplePathOverrides
        if (try? AppleStoragePaths.validateOverrides(
            rawOverrides,
            platform: defaultPaths.platform,
            isSandboxed: defaultPaths.isSandboxed,
            privilegedTunActive: true,
            defaultPaths: defaultPaths
        )) != nil {
            loadedOverrides = rawOverrides
        } else {
            loadedOverrides = ApplePathOverrides()
        }
        let paths = AppleStoragePaths.resolve(overrides: loadedOverrides)
        let defaultURL = URL(string: "http://127.0.0.1:9090")!
        let vault = WorkspaceSecretVault.live(
            workspaceID: WorkspaceSecretVault.workspaceID(forDatabaseURL: paths.databaseURL)
        )
        self.bootstrapConfigDir = bootstrapDir
        self.pathOverrides = loadedOverrides
        self.resolvedPaths = paths
        self.workspaceSecretVault = vault
        self.embeddedCoreHooks = embeddedCoreHooks
        self.clientDatabase = NexusClientDatabase(dbURL: paths.databaseURL, secretVault: vault)
        self.composerBridge = Self.makeComposerBridge(paths: paths, secretVault: vault, embeddedHooks: embeddedCoreHooks)
        self.session = ControlSocketSession(socketPath: paths.controlSocketPath)
        var initialHost = AppleHostConfig(platform: paths.platform)
        initialHost.applyResolvedPaths(paths)
        self.hostConfig = initialHost
        let savedToken = KeychainTokenStore().loadToken()
        self.hasStoredBearerToken = (savedToken?.isEmpty == false)
        self.activeControlURL = defaultURL
        self.activeControlToken = savedToken
        self.httpControl = HttpControlClient(baseURL: defaultURL, bearerToken: savedToken)
        self.daemonState = daemonController.status()
        self.loginItemStatus = LoginItemManager.currentStatus()
        self.storageBreakdown = AppleStoragePaths.computeStorageBreakdown(paths: paths)
        startNetworkMonitor()
    }

    func triggerSearchFocus() {
        let target: AppSection = selectedSection.supportsSearchFocus ? selectedSection : .routing
        selectedSection = target
        pendingSearchFocusSection = target
        searchFocusTrigger &+= 1
    }

    func consumeSearchFocus(for section: AppSection) {
        if pendingSearchFocusSection == section {
            pendingSearchFocusSection = nil
        }
    }

    func openInbounds(anchor: String? = nil) {
        pendingSettingsAnchor = anchor
        selectedSection = .inbounds
    }

    func openSettings(anchor: String? = nil) {
        pendingSettingsAnchor = anchor
        selectedSection = .settings
    }

    func openCommandPalette(initialQuery: String = "") {
        commandPaletteInitialQuery = initialQuery
        showCommandPalette = true
    }

    func closeCommandPalette() {
        showCommandPalette = false
    }

    var effectiveGroups: [OutboundGroupSnapshot] {
        if !groups.isEmpty { return groups }
        guard workspace.activeRawConfig == nil else { return [] }
        return StandbyGroupsProjection.build(from: workspace)
    }

    var primaryGroup: OutboundGroupSnapshot? {
        let source = effectiveGroups
        return source.first(where: { $0.tag == WorkspaceDocument.canonicalProxyGroupTag }) ?? source.first
    }

    var activeExitDisplayName: String {
        if let group = primaryGroup, !group.activeDisplayTitle.isEmpty {
            return NexusDisplayCopy.outboundTargetDisplayTitle(group.activeDisplayTitle, fallbackTag: group.active)
        }
        if let raw = workspace.activeRawConfig { return raw.displayName }
        if let selected = workspace.canonicalProxyGroup?.selectedTarget, !selected.isEmpty {
            return NexusDisplayCopy.outboundTargetDisplayTitle(
                workspace.targetDisplayName(for: selected),
                fallbackTag: selected
            )
        }
        let fallback = workspace.activeRoutingScheme().defaultTarget
        return NexusDisplayCopy.outboundTargetDisplayTitle(
            workspace.targetDisplayName(for: fallback),
            fallbackTag: fallback
        )
    }

    var activeRoutingSchemeName: String {
        workspace.activeRoutingScheme().name
    }

    var activeGroupRttMs: Int64? {
        guard let group = primaryGroup,
              let member = group.members.first(where: { $0.name == group.active })
        else { return nil }
        return GroupLatencySummary.effectiveLatency(member)
    }

    var activeExitProtocol: String? {
        if let group = primaryGroup,
           let member = group.members.first(where: { $0.name == group.active }),
           let proto = member.protocolName?.trimmingCharacters(in: .whitespacesAndNewlines),
           !proto.isEmpty {
            let lower = proto.lowercased()
            if lower != "direct" && lower != "block" && lower != "selector" && lower != "url-test" {
                return proto.uppercased()
            }
        }
        let targetRef = primaryGroup?.active ?? workspace.canonicalProxyGroup?.selectedTarget ?? ""
        if !targetRef.isEmpty,
           let ob = workspace.outbounds.first(where: { $0.tag == targetRef || $0.id == targetRef }) {
            let proto = ob.node.protocolName.trimmingCharacters(in: .whitespacesAndNewlines)
            if !proto.isEmpty { return proto.uppercased() }
        }
        return nil
    }

    var activeGroupCustomName: String? {
        guard let group = primaryGroup else { return nil }
        guard !NexusDisplayCopy.isCanonicalProxyGroup(tag: group.tag, displayName: group.displayName) else {
            return nil
        }
        let title = NexusDisplayCopy.groupDisplayTitle(group)
        return title.isEmpty ? nil : title
    }

    var showDaemonManagementControls: Bool {
        daemonController.shouldShowDaemonControls(for: tunElevationMode, state: daemonState)
    }

    deinit {
        monitorTask?.cancel()
        wsStreamTask?.cancel()
        watcher.stop()
    }

    private func startNetworkMonitor() {
        monitorTask?.cancel()
        let pathWatcher = watcher
        monitorTask = Task { [weak self] in
            for await snap in pathWatcher.updates() {
                guard let self, !Task.isCancelled else { break }
                self.network = snap
                if self.isRunning {
                    self.cancelProbe()
                    self.networkGeneration &+= 1
                    let generation = self.networkGeneration
                    self.stopLiveStreams()
                    guard snap.hasConnectivity else { continue }
                    self.startLiveStreams()
                    let client = self.httpControl
                    do {
                        try await client.notifyNetworkChange(generation: generation)
                    } catch {
                        guard !Task.isCancelled, self.httpControl === client, self.isRunning else { continue }
                        _ = try? await self.session.notifyNetworkChange(generation: generation)
                    }
                }
            }
        }
    }
}
#endif
