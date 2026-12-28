import Foundation
#if canImport(Darwin)
import Darwin
#endif
#if canImport(NetworkExtension)
import NetworkExtension
#endif

public enum MemoryPressureLevel: String, Sendable, Equatable {
    case normal
    case warning
    case critical
}

public enum TunnelMemoryMonitor {
    public static let hardLimitMiB: Double = 50.0

    public static func currentResidentMemoryMiB() -> Double {
        #if canImport(Darwin)
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), intPtr, &count)
            }
        }
        if kr == KERN_SUCCESS {
            return Double(info.phys_footprint) / (1024.0 * 1024.0)
        }
        #endif
        return 0.0
    }

    public static func pressureLevel(residentMiB: Double, budgetMiB: Int) -> MemoryPressureLevel {
        let cap = min(Double(budgetMiB), hardLimitMiB)
        if residentMiB >= hardLimitMiB * 0.92 { return .critical }
        if residentMiB >= cap { return .warning }
        return .normal
    }
}

/// Configuration payload passed via `NETunnelProviderProtocol.providerConfiguration`
/// from the host app into the macOS/iOS `NEPacketTunnelProvider` extension.
/// Defaults iOS NE scale fuse to `512` (configurable up to `1024`, or `0` for unbounded).
public struct PacketTunnelLaunchConfig: Sendable, Codable, Equatable {
    public let appGroupIdentifier: String
    public let configRelativePath: String
    public let controlSocketRelativePath: String
    public let dataDirectoryRelativePath: String
    public let cacheDirectoryRelativePath: String
    public let logsDirectoryRelativePath: String
    public let httpControlPort: UInt16
    public let memoryBudgetMiB: Int
    public let maxEmittedOutbounds: Int
    public let httpProxy: AppleTunnelHttpProxyConfig?
    public let tunnelProfile: AppleTunnelProfile?

    public init(
        appGroupIdentifier: String = AppleStoragePaths.appGroupIdentifier,
        configRelativePath: String = "data/runtime/config.kdl",
        controlSocketRelativePath: String = "c.sock",
        dataDirectoryRelativePath: String = "data",
        cacheDirectoryRelativePath: String = "cache",
        logsDirectoryRelativePath: String = "logs",
        httpControlPort: UInt16 = 9090,
        memoryBudgetMiB: Int = 36,
        maxEmittedOutbounds: Int? = nil,
        httpProxy: AppleTunnelHttpProxyConfig? = nil,
        tunnelProfile: AppleTunnelProfile? = nil
    ) {
        self.appGroupIdentifier = appGroupIdentifier
        self.configRelativePath = configRelativePath
        self.controlSocketRelativePath = controlSocketRelativePath
        self.dataDirectoryRelativePath = dataDirectoryRelativePath
        self.cacheDirectoryRelativePath = cacheDirectoryRelativePath
        self.logsDirectoryRelativePath = logsDirectoryRelativePath
        self.httpControlPort = httpControlPort
        self.memoryBudgetMiB = memoryBudgetMiB
        self.maxEmittedOutbounds = AppleHostConfig.clampMaxEmittedOutbounds(
            maxEmittedOutbounds,
            platform: .iOS
        )
        self.httpProxy = httpProxy
        self.tunnelProfile = tunnelProfile
    }

    public func effectiveTunnelProfile() -> AppleTunnelProfile {
        if let configured = tunnelProfile {
            if configured.httpProxy == nil, let fallbackProxy = httpProxy {
                return AppleTunnelProfile(
                    tunnelRemoteAddress: configured.tunnelRemoteAddress,
                    ipv4Address: configured.ipv4Address,
                    ipv4SubnetMask: configured.ipv4SubnetMask,
                    ipv6Address: configured.ipv6Address,
                    ipv6PrefixLength: configured.ipv6PrefixLength,
                    dnsServers: configured.dnsServers,
                    mtu: configured.mtu,
                    excludePrivateNetworks: configured.excludePrivateNetworks,
                    preserveMdnsBonjour: configured.preserveMdnsBonjour,
                    httpProxy: fallbackProxy,
                    fakeIpV4Pool: configured.fakeIpV4Pool,
                    fakeIpV6Pool: configured.fakeIpV6Pool,
                    includeFakeIpRoutes: configured.includeFakeIpRoutes,
                    extraExcludedRoutes: configured.extraExcludedRoutes
                )
            }
            return configured
        }
        return AppleTunnelProfile(mtu: AppleTunnelProfile.maxSafeMtu, httpProxy: httpProxy)
    }

    public func resolveContainerPaths(
        fileManager: FileManager = .default
    ) -> (config: URL, controlSocket: URL, dataDirectory: URL, cacheDirectory: URL, logsDirectory: URL)? {
        let root = fileManager.containerURL(forSecurityApplicationGroupIdentifier: appGroupIdentifier)
            ?? fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? fileManager.temporaryDirectory
        return (
            root.appendingPathComponent(configRelativePath),
            root.appendingPathComponent(controlSocketRelativePath),
            root.appendingPathComponent(dataDirectoryRelativePath, isDirectory: true),
            root.appendingPathComponent(cacheDirectoryRelativePath, isDirectory: true),
            root.appendingPathComponent(logsDirectoryRelativePath, isDirectory: true)
        )
    }

    /// Builds a canonical `AppleHostConfig` for `NEPacketTunnelProvider` composition with
    /// App Group `state`/`cache`/`logs`/`c.sock` paths and the iOS scale fuse (`512`, max `1024`).
    public func makeHostConfig(
        platform: AppleHostPlatform = AppleStoragePaths.defaultPlatform(),
        fileManager: FileManager = .default
    ) -> AppleHostConfig {
        let paths = resolveContainerPaths(fileManager: fileManager)
        let stateDir = paths?.dataDirectory.appendingPathComponent("state", isDirectory: true).path ?? ""
        let cacheDir = paths?.cacheDirectory.path ?? ""
        let logFile = paths?.logsDirectory.appendingPathComponent("core.log").path ?? ""
        let sock = paths?.controlSocket.path ?? ""
        let fallbackSock = platform == .iOS
            ? fileManager.temporaryDirectory.appendingPathComponent("c.sock").path
            : AppleStoragePaths.macOSControlSocketPath
        let safeSock = (!sock.isEmpty && sock.utf8.count < ControlSocketClient.maxUnixPathBytes)
            ? sock
            : fallbackSock
        return AppleHostConfig(
            platform: platform,
            logFile: logFile,
            workers: 1,
            stateDir: stateDir,
            cacheDir: cacheDir,
            controlSocket: safeSock,
            controlHttpListen: "127.0.0.1:\(httpControlPort)",
            maxEmittedOutbounds: AppleHostConfig.clampMaxEmittedOutbounds(maxEmittedOutbounds, platform: platform)
        )
    }

    public func coreLaunchArguments(fileManager: FileManager = .default) -> [String]? {
        guard let paths = resolveContainerPaths(fileManager: fileManager) else { return nil }
        return ["run", "--config", paths.config.path, "-D", paths.dataDirectory.path]
    }
}

#if canImport(NetworkExtension)
private actor GenerationCounter {
    private var value: UInt64 = 0
    func next() -> UInt64 {
        value += 1
        return value
    }
}

private final class PacketPumpState: @unchecked Sendable {
    private let lock = NSLock()
    private var generation: UInt64 = 0
    private var flow: NEPacketTunnelFlow?

    func start(flow: NEPacketTunnelFlow) -> UInt64 {
        lock.withLock {
            generation &+= 1
            self.flow = flow
            return generation
        }
    }

    func stop() {
        lock.withLock { flow = nil }
    }

    // A read callback from the previous tunnel may arrive after a rapid reconnect.
    private func current(_ token: UInt64) -> NEPacketTunnelFlow? {
        lock.withLock { generation == token ? flow : nil }
    }

    func writeOutbound(_ packet: Data, token: UInt64) {
        let currentFlow = current(token)
        guard let currentFlow, let firstByte = packet.first else { return }
        let version = firstByte >> 4
        let family: Int32 = (version == 6) ? AF_INET6 : AF_INET
        currentFlow.writePackets([packet], withProtocols: [NSNumber(value: family)])
    }

    func scheduleReadLoop(embedded: EmbeddedCoreBridge, token: UInt64) {
        guard let currentFlow = current(token) else { return }
        currentFlow.readPackets { [weak self] packets, _ in
            guard let self, self.current(token) != nil else { return }
            for packet in packets where !packet.isEmpty {
                _ = embedded.injectTunPacket(packet)
            }
            self.scheduleReadLoop(embedded: embedded, token: token)
        }
    }
}

/// Thread-safe state box isolating mutable tunnel session properties across concurrent NE callbacks.
private final class TunnelSessionState: @unchecked Sendable {
    private let lock = NSLock()
    private var _watchers: [Task<Void, Never>] = []
    private var _activeControlClient: HttpControlClient?
    private var _embeddedCore: EmbeddedCoreBridge?
    private var _activeLaunchConfig = PacketTunnelLaunchConfig()

    func track(_ task: Task<Void, Never>) {
        lock.withLock { _watchers.append(task) }
    }
    var activeControlClient: HttpControlClient? {
        get { lock.withLock { _activeControlClient } }
        set { lock.withLock { _activeControlClient = newValue } }
    }
    var embeddedCore: EmbeddedCoreBridge? {
        get { lock.withLock { _embeddedCore } }
        set { lock.withLock { _embeddedCore = newValue } }
    }
    var activeLaunchConfig: PacketTunnelLaunchConfig {
        get { lock.withLock { _activeLaunchConfig } }
        set { lock.withLock { _activeLaunchConfig = newValue } }
    }
    func getOrCreateEmbeddedCore(_ make: () -> EmbeddedCoreBridge) -> EmbeddedCoreBridge {
        lock.withLock {
            if let existing = _embeddedCore { return existing }
            let created = make()
            _embeddedCore = created
            return created
        }
    }
    func deactivate() -> [Task<Void, Never>] {
        lock.withLock {
            _activeControlClient = nil
            let tasks = _watchers
            _watchers.removeAll()
            return tasks
        }
    }
    func snapshotEndpoints() -> (embedded: EmbeddedCoreBridge?, client: HttpControlClient?) {
        lock.withLock { (_embeddedCore, _activeControlClient) }
    }
}

/// Production-ready `NEPacketTunnelProvider` base class for macOS System Extension & iOS Network Extension.
open class NexusPacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private let transitions = TunnelTransitions()
    private let pathWatcher = NetworkPathWatcher()
    private let sessionState = TunnelSessionState()
    private let generationCounter = GenerationCounter()
    private let packetPumpState = PacketPumpState()

    public func attachEmbeddedCore(_ bridge: EmbeddedCoreBridge) {
        sessionState.embeddedCore = bridge
    }

    open override func startTunnel(
        options: [String: NSObject]? = nil,
        completionHandler: @escaping @Sendable ((any Error)?) -> Void
    ) {
        transitions.start(
            operation: { [self] in try await startTunnelSession() },
            cleanup: { [self] in await stopTunnelSession() },
            completion: completionHandler
        )
    }

    private func startTunnelSession() async throws {
        let launch = decodeLaunchConfig()
        sessionState.activeLaunchConfig = launch
        let profile = launch.effectiveTunnelProfile()
        let settings = TunnelSettingsBuilder.build(from: profile)
        try await setTunnelNetworkSettings(settings)
        try Task.checkCancellation()

        let bearerToken = KeychainTokenStore(accessGroup: launch.appGroupIdentifier).loadToken()
        let client = HttpControlClient(port: launch.httpControlPort, bearerToken: bearerToken)

        if let utun = packetFlow.value(forKeyPath: "socket.fileDescriptor") as? Int32, utun >= 0 {
            if let utunName = resolveInterfaceName(for: utun) {
                pathWatcher.registerMyInterface(utunName)
            }
        }

        let embedded = sessionState.getOrCreateEmbeddedCore {
            EmbeddedCoreBridge(hooks: .embeddedCAPI(includeWorkspace: false))
        }

        let pumpState = packetPumpState
        let pumpGeneration = pumpState.start(flow: packetFlow)
        try await embedded.enableTunBridge(mtu: UInt16(profile.mtu)) { packet in
            pumpState.writeOutbound(packet, token: pumpGeneration)
        }
        try Task.checkCancellation()
        try await embedded.start(launchConfig: launch)
        try Task.checkCancellation()
        sessionState.activeControlClient = client
        pumpState.scheduleReadLoop(embedded: embedded, token: pumpGeneration)

        let counter = generationCounter
        sessionState.track(Task { [weak self, embedded, client] in
            guard let code = await embedded.unexpectedExit(), !Task.isCancelled,
                  let self, self.sessionState.activeControlClient === client else { return }
            self.cancelTunnelWithError(EmbeddedCoreError.unexpectedExit(code: code))
        })
        sessionState.track(Task { [weak self, pathWatcher, client, embedded, counter] in
            for await snapshot in pathWatcher.updates() {
                guard !Task.isCancelled, self?.sessionState.activeControlClient === client else { break }
                if snapshot.hasConnectivity {
                    if (try? await embedded.requestNetworkChange()) != nil {
                        _ = await counter.next()
                    } else {
                        let nextGen = await counter.next()
                        guard !Task.isCancelled else { break }
                        try? await client.notifyNetworkChange(generation: nextGen)
                    }
                }
                _ = await self?.enforceMemoryWatermark()
            }
        })
    }

    open override func stopTunnel(with reason: NEProviderStopReason) async {
        await transitions.stop { [self] in await stopTunnelSession() }
    }

    private func stopTunnelSession() async {
        let watchers = sessionState.deactivate()
        for task in watchers { task.cancel() }
        pathWatcher.stop()
        packetPumpState.stop()
        if let embedded = sessionState.embeddedCore {
            await embedded.stop()
            await embedded.disableTunBridge()
        }
        for task in watchers { await task.value }
    }

    open override func sleep() async {
        if let client = sessionState.activeControlClient {
            _ = try? await client.clearCache()
        }
    }

    open override func wake() {
        let snap = sessionState.snapshotEndpoints()
        let embedded = snap.embedded
        guard let client = snap.client else { return }
        let counter = generationCounter
        Task { [weak self, embedded, client, counter] in
            let nextGen = await counter.next()
            guard self?.sessionState.activeControlClient === client else { return }
            if let embedded, (try? await embedded.requestNetworkChange()) != nil {
                // Triggered directly via C FFI without loopback HTTP overhead
            } else if self?.sessionState.activeControlClient === client {
                try? await client.notifyNetworkChange(generation: nextGen)
            }
            _ = await self?.enforceMemoryWatermark()
        }
    }

    public func enforceMemoryWatermark() async -> MemoryPressureLevel {
        let resident = TunnelMemoryMonitor.currentResidentMemoryMiB()
        let budget = sessionState.activeLaunchConfig.memoryBudgetMiB
        let level = TunnelMemoryMonitor.pressureLevel(residentMiB: resident, budgetMiB: budget)
        if level != .normal, let client = sessionState.activeControlClient {
            _ = try? await client.clearCache()
        }
        return level
    }

    open override func handleAppMessage(_ messageData: Data) async -> Data? {
        guard let command = String(data: messageData, encoding: .utf8) else { return nil }
        let snap = sessionState.snapshotEndpoints()
        if command == "reload", let embedded = snap.embedded {
            do {
                try await embedded.requestReload()
                return Data("ok".utf8)
            } catch {
                return Data("error".utf8)
            }
        }
        if command == "network-change", let embedded = snap.embedded {
            do {
                try await embedded.requestNetworkChange()
                _ = await generationCounter.next()
                return Data("ok".utf8)
            } catch {
                // Fall back to HTTP control client if embedded core is not running
            }
        }
        guard let client = snap.client else { return nil }
        switch command {
        case "status":
            let text = (try? await client.status()) ?? ""
            return text.data(using: .utf8)
        case "reload":
            let ok = (try? await client.reload()) != nil
            return Data((ok ? "ok" : "error").utf8)
        case "clear-cache":
            let ok = (try? await client.clearCache()) != nil
            return Data((ok ? "ok" : "error").utf8)
        case "memory":
            let resident = TunnelMemoryMonitor.currentResidentMemoryMiB()
            let level = await enforceMemoryWatermark()
            return Data(String(format: "%.1f MiB (%@)", resident, level.rawValue).utf8)
        case "network-change":
            let nextGen = await generationCounter.next()
            let ok = (try? await client.notifyNetworkChange(generation: nextGen)) != nil
            return Data((ok ? "ok" : "error").utf8)
        default:
            return nil
        }
    }

    private func decodeLaunchConfig() -> PacketTunnelLaunchConfig {
        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let raw = proto.providerConfiguration?["nexus_launch_json"] as? Data,
              let decoded = try? JSONDecoder().decode(PacketTunnelLaunchConfig.self, from: raw)
        else {
            return PacketTunnelLaunchConfig()
        }
        return decoded
    }

    private func resolveInterfaceName(for fd: Int32) -> String? {
        var name = [CChar](repeating: 0, count: Int(IFNAMSIZ))
        var len = socklen_t(name.count)
        let rc = getsockopt(fd, 2 /* SYSPROTO_CONTROL */, 2 /* UTUN_OPT_IFNAME */, &name, &len)
        guard rc == 0 else { return nil }
        let bytes = name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }
}
#endif
