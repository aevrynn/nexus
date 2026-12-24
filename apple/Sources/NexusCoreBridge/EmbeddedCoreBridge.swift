import Foundation

public enum EmbeddedCoreError: Error, Equatable, Sendable {
    case alreadyRunning
    case notRunning
    case invalidConfigurationPath
    case startFailed(code: Int32)
    case validationFailed(code: Int32)
    case tunBridgeFailed(code: Int32)
}

public enum EmbeddedCoreState: String, Sendable, Equatable {
    case idle
    case starting
    case running
    case stopping
}

/// C-ABI compatible Swift hook signatures matching `include/nexus/core_c_api.h` Workspace v2 contracts.
public typealias ComposeWorkspaceHook = @Sendable (
    _ workspaceJSON: String,
    _ hostJSON: String,
    _ secretsDir: String,
    _ activeProfileID: String
) -> (code: Int32, resultJSON: String, errorMessage: String)

/// Maps to `nexus_core_workspace_refresh_subscription`.
public typealias RefreshSubscriptionHook = @Sendable (
    _ workspaceJSON: String,
    _ subscriptionID: String,
    _ payloadText: String,
    _ format: String,
    _ nowMs: Int64
) -> (code: Int32, resultJSON: String, errorMessage: String)

/// Maps to `nexus_core_compose_raw_kdl_override`.
public typealias ComposeRawKdlOverrideHook = @Sendable (
    _ rawKdl: String,
    _ hostJSON: String,
    _ secretsDir: String,
    _ workspaceJSON: String,
    _ untrusted: Bool,
    _ overrideDns: Bool
) -> (code: Int32, resultJSON: String, errorMessage: String)

public typealias ExportShareHook = @Sendable (
    _ workspaceJSON: String,
    _ entityIDs: [String]
) -> (code: Int32, resultJSON: String, errorMessage: String)

public typealias ImportShareHook = @Sendable (
    _ workspaceJSON: String,
    _ uri: String,
    _ subscriptionID: String
) -> (code: Int32, resultJSON: String, errorMessage: String)

public typealias SealSyncHook = @Sendable (
    _ workspaceJSON: String,
    _ passphrase: String,
    _ deviceLabel: String,
    _ secretsDir: String
) -> (code: Int32, resultJSON: String, errorMessage: String)

public typealias OpenSyncHook = @Sendable (
    _ envelopeJSON: String,
    _ passphrase: String,
    _ secretsDir: String
) -> (code: Int32, resultJSON: String, errorMessage: String)

public typealias RuntimeInfoJSONHook = @Sendable () -> String?

/// Maps to `nexus_core_tun_bridge_enable`.
public typealias EnableTunBridgeHook = @Sendable (
    _ enabled: Bool,
    _ mtu: UInt16,
    _ onOutboundPacket: (@Sendable (Data) -> Void)?
) -> Int32

/// Maps to `nexus_core_tun_bridge_inject`.
public typealias InjectTunPacketHook = @Sendable (_ packet: Data) -> Int32

/// Decoded payload of C-ABI `nexus_core_runtime_info_json` (`src/tools/core_c_api.cpp`).
public struct EmbeddedRuntimeInfo: Sendable, Equatable, Codable {
    public let version: String
    public let os: String
    public let arch: String
    public let running: Bool
    public let protectFd: Bool
    public let tunBridge: Bool
    public let features: String
    public let restartRequired: Bool
    public let restartReasons: [String]
    public let components: RuntimeComponentsSnapshot

    public var hasDegradedComponents: Bool { !components.allHealthy }

    enum CodingKeys: String, CodingKey {
        case version, os, arch, running, features, components
        case protectFd = "protect_fd"
        case tunBridge = "tun_bridge"
        case restartRequired = "restart_required"
        case restartReasons = "restart_reasons"
    }

    public init(
        version: String = "",
        os: String = "darwin",
        arch: String = "",
        running: Bool = false,
        protectFd: Bool = false,
        tunBridge: Bool = false,
        features: String = "",
        restartRequired: Bool = false,
        restartReasons: [String] = [],
        components: RuntimeComponentsSnapshot = RuntimeComponentsSnapshot()
    ) {
        self.version = version
        self.os = os
        self.arch = arch
        self.running = running
        self.protectFd = protectFd
        self.tunBridge = tunBridge
        self.features = features
        self.restartRequired = restartRequired
        self.restartReasons = restartReasons
        self.components = components
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.version = try c.decodeIfPresent(String.self, forKey: .version) ?? ""
        self.os = try c.decodeIfPresent(String.self, forKey: .os) ?? "darwin"
        self.arch = try c.decodeIfPresent(String.self, forKey: .arch) ?? ""
        self.running = try c.decodeIfPresent(Bool.self, forKey: .running) ?? false
        self.protectFd = try c.decodeIfPresent(Bool.self, forKey: .protectFd) ?? false
        self.tunBridge = try c.decodeIfPresent(Bool.self, forKey: .tunBridge) ?? false
        self.features = try c.decodeIfPresent(String.self, forKey: .features) ?? ""
        self.restartRequired = try c.decodeIfPresent(Bool.self, forKey: .restartRequired) ?? false
        self.restartReasons = try c.decodeIfPresent([String].self, forKey: .restartReasons) ?? []
        self.components = try c.decodeIfPresent(RuntimeComponentsSnapshot.self, forKey: .components) ?? RuntimeComponentsSnapshot()
    }
}

/// Hooks connecting `EmbeddedCoreBridge` and `WorkspaceComposerBridge` to C-ABI `NexusCoreC`
/// (or deterministic SwiftPM test doubles when native C++ core isn't linked).
public struct EmbeddedCoreHooks: Sendable {
    public let version: @Sendable () -> String
    public let runArgs: @Sendable ([String]) -> Int32
    public let checkConfig: @Sendable (String) -> Int32
    public let requestStop: @Sendable () -> Void
    public let requestReload: @Sendable () -> Void
    public let requestNetworkChange: (@Sendable () -> Void)?
    public let isRunning: @Sendable () -> Bool
    public let composeWorkspace: ComposeWorkspaceHook?
    public let refreshSubscription: RefreshSubscriptionHook?
    public let composeRawKdlOverride: ComposeRawKdlOverrideHook?
    public let exportShare: ExportShareHook?
    public let importShare: ImportShareHook?
    public let sealSync: SealSyncHook?
    public let openSync: OpenSyncHook?
    public let runtimeInfoJSON: RuntimeInfoJSONHook?
    public let enableTunBridge: EnableTunBridgeHook?
    public let injectTunPacket: InjectTunPacketHook?

    public init(
        version: @escaping @Sendable () -> String,
        runArgs: @escaping @Sendable ([String]) -> Int32,
        checkConfig: @escaping @Sendable (String) -> Int32,
        requestStop: @escaping @Sendable () -> Void,
        requestReload: @escaping @Sendable () -> Void,
        isRunning: @escaping @Sendable () -> Bool,
        requestNetworkChange: (@Sendable () -> Void)? = nil,
        composeWorkspace: ComposeWorkspaceHook? = nil,
        refreshSubscription: RefreshSubscriptionHook? = nil,
        composeRawKdlOverride: ComposeRawKdlOverrideHook? = nil,
        exportShare: ExportShareHook? = nil,
        importShare: ImportShareHook? = nil,
        sealSync: SealSyncHook? = nil,
        openSync: OpenSyncHook? = nil,
        runtimeInfoJSON: RuntimeInfoJSONHook? = nil,
        enableTunBridge: EnableTunBridgeHook? = nil,
        injectTunPacket: InjectTunPacketHook? = nil
    ) {
        self.version = version
        self.runArgs = runArgs
        self.checkConfig = checkConfig
        self.requestStop = requestStop
        self.requestReload = requestReload
        self.requestNetworkChange = requestNetworkChange
        self.isRunning = isRunning
        self.composeWorkspace = composeWorkspace
        self.refreshSubscription = refreshSubscription
        self.composeRawKdlOverride = composeRawKdlOverride
        self.exportShare = exportShare
        self.importShare = importShare
        self.sealSync = sealSync
        self.openSync = openSync
        self.runtimeInfoJSON = runtimeInfoJSON
        self.enableTunBridge = enableTunBridge
        self.injectTunPacket = injectTunPacket
    }
}

/// Lock-protected one-shot completion box bridging the blocking worker `Foundation.Thread`
/// to Swift Concurrency without occupying a cooperative pool thread.
private final class RunCompletionBox: @unchecked Sendable {
    private let lock = NSLock()
    private var exitCode: Int32?
    private var waiters: [CheckedContinuation<Int32, Never>] = []

    func finish(code: Int32) {
        let pending: [CheckedContinuation<Int32, Never>] = lock.withLock {
            if exitCode != nil { return [] }
            exitCode = code
            let current = waiters
            waiters.removeAll(keepingCapacity: false)
            return current
        }
        for continuation in pending {
            continuation.resume(returning: code)
        }
    }

    func currentExitCode() -> Int32? {
        lock.withLock { exitCode }
    }

    func wait() async -> Int32 {
        if let code = currentExitCode() { return code }
        return await withCheckedContinuation { continuation in
            enqueueOrResume(continuation)
        }
    }

    private func enqueueOrResume(_ continuation: CheckedContinuation<Int32, Never>) {
        let immediate: Int32? = lock.withLock {
            if let code = exitCode { return code }
            waiters.append(continuation)
            return nil
        }
        if let immediate {
            continuation.resume(returning: immediate)
        }
    }
}

/// Swift 6 actor managing the in-process embedded Nexus core inside a macOS/iOS
/// Network Extension (`NEPacketTunnelProvider`) where `fork`/`exec` is disallowed.
public actor EmbeddedCoreBridge {
    private let hooks: EmbeddedCoreHooks
    private var state: EmbeddedCoreState = .idle
    private var completionBox: RunCompletionBox?

    public init(hooks: EmbeddedCoreHooks) {
        self.hooks = hooks
    }

    public func currentState() -> EmbeddedCoreState { state }
    public func coreVersion() -> String { hooks.version() }

    public func runtimeInfo() throws -> EmbeddedRuntimeInfo? {
        guard let raw = hooks.runtimeInfoJSON?(), !raw.isEmpty else { return nil }
        return try JSONDecoder().decode(EmbeddedRuntimeInfo.self, from: Data(raw.utf8))
    }

    public func validateConfiguration(at path: String) throws {
        guard !path.isEmpty else { throw EmbeddedCoreError.invalidConfigurationPath }
        let rc = hooks.checkConfig(path)
        guard rc == 0 else { throw EmbeddedCoreError.validationFailed(code: rc) }
    }

    /// Validate beside the destination so relative paths resolve as they will at launch.
    public func importConfiguration(from source: URL, to destination: URL) throws {
        guard state == .idle else { throw EmbeddedCoreError.alreadyRunning }
        let files = FileManager.default
        let directory = destination.deletingLastPathComponent()
        try files.createDirectory(at: directory, withIntermediateDirectories: true)
        let staged = directory.appendingPathComponent(".import-\(UUID().uuidString).kdl")
        defer { try? files.removeItem(at: staged) }
        let data = try Data(contentsOf: source)
        #if os(iOS)
        try data.write(to: staged, options: [.withoutOverwriting, .completeFileProtectionUntilFirstUserAuthentication])
        #else
        try data.write(to: staged, options: .withoutOverwriting)
        #endif
        try validateConfiguration(at: staged.path)
        if files.fileExists(atPath: destination.path) {
            _ = try files.replaceItemAt(destination, withItemAt: staged, options: .usingNewMetadataOnly)
        } else {
            try files.moveItem(at: staged, to: destination)
        }
    }

    public func start(launchConfig: PacketTunnelLaunchConfig) async throws {
        guard state == .idle else { throw EmbeddedCoreError.alreadyRunning }
        guard let argv = launchConfig.coreLaunchArguments() else {
            throw EmbeddedCoreError.invalidConfigurationPath
        }
        let configPath: String
        if let idx = argv.firstIndex(of: "--config"), idx + 1 < argv.count {
            configPath = argv[idx + 1]
        } else {
            configPath = ""
        }
        try validateConfiguration(at: configPath)

        state = .starting
        let box = RunCompletionBox()
        completionBox = box
        let runArgs = hooks.runArgs
        Self.launchWorkerThread(argv: argv, runArgs: runArgs, box: box)
        state = .running

        for step in 0..<10 {
            if completionBox !== box || state != .running { break }
            if box.currentExitCode() != nil { break }
            if step > 0 && hooks.isRunning() { break }
            do {
                try await Task.sleep(for: .milliseconds(5))
            } catch {
                break
            }
        }

        if completionBox === box, state == .running, let code = box.currentExitCode() {
            completionBox = nil
            state = .idle
            if code != 0 { throw EmbeddedCoreError.startFailed(code: code) }
        }
    }

    public func requestReload() throws {
        guard state == .running else { throw EmbeddedCoreError.notRunning }
        hooks.requestReload()
    }

    public func requestNetworkChange() throws {
        guard state == .running else { throw EmbeddedCoreError.notRunning }
        hooks.requestNetworkChange?()
    }

    public func enableTunBridge(mtu: UInt16, onOutboundPacket: @escaping @Sendable (Data) -> Void) throws {
        guard let enableHook = hooks.enableTunBridge else { return }
        let rc = enableHook(true, mtu, onOutboundPacket)
        guard rc == 0 else { throw EmbeddedCoreError.tunBridgeFailed(code: rc) }
    }

    public func disableTunBridge() {
        _ = hooks.enableTunBridge?(false, 0, nil)
    }

    @discardableResult
    public nonisolated func injectTunPacket(_ packet: Data) -> Int32 {
        guard !packet.isEmpty, let injectHook = hooks.injectTunPacket else { return -2 }
        return injectHook(packet)
    }

    @discardableResult
    public func stop() async -> Int32 {
        guard let box = completionBox else {
            state = .idle
            return 0
        }
        if state != .stopping {
            state = .stopping
            hooks.requestStop()
        }
        let code = await box.wait()
        if completionBox === box {
            completionBox = nil
            state = .idle
        }
        return code
    }

    private static func launchWorkerThread(
        argv: [String],
        runArgs: @escaping @Sendable ([String]) -> Int32,
        box: RunCompletionBox
    ) {
        let thread = Foundation.Thread {
            let code = runArgs(argv)
            box.finish(code: code)
        }
        thread.name = "org.nexus.embedded-core"
        thread.qualityOfService = .userInitiated
        thread.start()
    }
}
