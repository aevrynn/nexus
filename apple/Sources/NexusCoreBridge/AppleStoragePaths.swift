import Foundation

public enum ApplePathValidationError: Error, LocalizedError, Equatable, Sendable {
    case overridesDisallowedInSandbox
    case relativePathNotAllowed(String)
    case containsControlCharacters(String)
    case coreBinaryNotFound(String)
    case coreBinaryNotExecutable(String)
    case unsafeWorldWritableBinary(String)
    case symlinkRejected(String)
    case hazardousCacheDataOverlap

    public var errorDescription: String? {
        switch self {
        case .overridesDisallowedInSandbox: return "沙盒环境禁止自定义路径"
        case .relativePathNotAllowed(let field): return "需填写绝对路径：\(field)"
        case .containsControlCharacters(let field): return "路径含非法字符：\(field)"
        case .coreBinaryNotFound(let path): return "核心文件不存在：\(path)"
        case .coreBinaryNotExecutable(let path): return "核心文件不可执行：\(path)"
        case .unsafeWorldWritableBinary(let path): return "核心权限不安全：\(path)"
        case .symlinkRejected(let field): return "禁止符号链接：\(field)"
        case .hazardousCacheDataOverlap: return "缓存目录不能覆盖数据目录"
        }
    }
}

/// Strictly host-local path override keys (`docs/platform/cross-platform-os-boundaries.md` §4.1).
/// Persisted ONLY in `<bootstrap-config-dir>/paths.json`; NEVER synced or shared.
public struct ApplePathOverrides: Codable, Sendable, Equatable {
    public var coreBinaryPath: String
    public var dataDir: String
    public var configDir: String
    public var cacheDir: String
    public var logDir: String

    enum CodingKeys: String, CodingKey {
        case coreBinaryPath = "core_binary_path"
        case dataDir = "data_dir"
        case configDir = "config_dir"
        case cacheDir = "cache_dir"
        case logDir = "log_dir"
    }

    public init(
        coreBinaryPath: String = "",
        dataDir: String = "",
        configDir: String = "",
        cacheDir: String = "",
        logDir: String = ""
    ) {
        self.coreBinaryPath = coreBinaryPath
        self.dataDir = dataDir
        self.configDir = configDir
        self.cacheDir = cacheDir
        self.logDir = logDir
    }

    public var isDefault: Bool {
        coreBinaryPath.isEmpty && dataDir.isEmpty && configDir.isEmpty && cacheDir.isEmpty && logDir.isEmpty
    }

    public mutating func resetToDefault() {
        coreBinaryPath = ""
        dataDir = ""
        configDir = ""
        cacheDir = ""
        logDir = ""
    }
}

public enum DataDirectoryPresence: Sendable, Equatable {
    case empty
    case hasExistingDatabase
    case unreadable
}

public struct AppleStorageUsageBreakdown: Sendable, Equatable {
    public let dataBytes: UInt64
    public let cacheBytes: UInt64
    public let logsBytes: UInt64

    public var totalBytes: UInt64 { dataBytes &+ cacheBytes &+ logsBytes }

    public init(dataBytes: UInt64 = 0, cacheBytes: UInt64 = 0, logsBytes: UInt64 = 0) {
        self.dataBytes = dataBytes
        self.cacheBytes = cacheBytes
        self.logsBytes = logsBytes
    }
}

public struct ApplePublishTarget: Sendable, Equatable {
    public let configURL: URL
    public let secretsDir: URL
    public let usesServiceHandoff: Bool

    public init(configURL: URL, secretsDir: URL, usesServiceHandoff: Bool) {
        self.configURL = configURL
        self.secretsDir = secretsDir
        self.usesServiceHandoff = usesServiceHandoff
    }
}

public struct AppleResolvedPaths: Sendable, Equatable {
    public let platform: AppleHostPlatform
    public let isSandboxed: Bool
    public let configDir: URL
    public let dataDir: URL
    public let cacheDir: URL
    public let logDir: URL
    public let controlSocketPath: String
    public let coreBinaryPath: String?

    public var databaseURL: URL { dataDir.appendingPathComponent(NexusClientDatabase.defaultFileName) }
    public var runtimeDir: URL { dataDir.appendingPathComponent("runtime", isDirectory: true) }
    public var runtimeConfigURL: URL { runtimeDir.appendingPathComponent("config.kdl") }
    public var secretsDir: URL { dataDir.appendingPathComponent("secrets", isDirectory: true) }
    public var stateDir: URL { dataDir.appendingPathComponent("state", isDirectory: true) }
    public var selectorStateDir: URL { stateDir.appendingPathComponent("selectors", isDirectory: true) }
    public var coreLogFile: URL { logDir.appendingPathComponent("core.log") }
    public var supportsPathOverrides: Bool { platform == .desktopMacOS && !isSandboxed }
    public var supportsCoreBinaryOverride: Bool { platform == .desktopMacOS && !isSandboxed }

    public init(
        platform: AppleHostPlatform,
        isSandboxed: Bool,
        configDir: URL,
        dataDir: URL,
        cacheDir: URL,
        logDir: URL,
        controlSocketPath: String,
        coreBinaryPath: String?
    ) {
        self.platform = platform
        self.isSandboxed = isSandboxed
        self.configDir = configDir
        self.dataDir = dataDir
        self.cacheDir = cacheDir
        self.logDir = logDir
        self.controlSocketPath = controlSocketPath
        self.coreBinaryPath = coreBinaryPath
    }
}

/// Standardized macOS (`NexusDesktop`) vs iOS (`group.org.nexus.apple`) storage & Core path resolver.
/// Strictly isolated from standalone CLI `nexus` (`docs/platform/cross-platform-os-boundaries.md` §3.4, §3.5, §4).
public enum AppleStoragePaths {
    public static let appGroupIdentifier = "group.org.nexus.apple"
    public static let macOSDesktopFolderName = "NexusDesktop"
    public static let macOSPrivilegedBinaryPath = "/Library/Application Support/NexusDesktop/bin/nexus"
    public static let macOSDaemonDataDirectory = "/Library/Application Support/NexusDesktop"
    public static let macOSDaemonRuntimeConfigPath = "/Library/Application Support/NexusDesktop/runtime/config.kdl"
    public static let macOSDaemonSecretsDirectory = "/Library/Application Support/NexusDesktop/secrets"
    public static let macOSLaunchDaemonPlistPath = "/Library/LaunchDaemons/\(PrivilegedDaemonController.defaultPlistName)"
    public static let macOSControlSocketPath = "/var/run/nexus-desktop/c.sock"
    public static let bootstrapFileName = "paths.json"

    /// Resolves the live runtime config & secrets handoff target aligned with `org.nexus.apple.daemon.plist`
    /// on macOS (service-owned handoff when LaunchDaemon is active/provisioned) and App Group container on iOS.
    public static func resolvePublishTarget(
        paths: AppleResolvedPaths,
        daemonState: DaemonRegistrationState = .notRegistered,
        tunElevationMode: TunElevationMode = .persistentDaemon,
        backend: AppleTunnelBackend = .launchDaemonUtun,
        fileManager: FileManager = .default,
        launchDaemonPlistExists: Bool? = nil,
        serviceHandoffDirWritable: Bool? = nil
    ) -> ApplePublishTarget {
        guard paths.platform == .desktopMacOS, backend == .launchDaemonUtun else {
            return ApplePublishTarget(
                configURL: paths.runtimeConfigURL,
                secretsDir: paths.secretsDir,
                usesServiceHandoff: false
            )
        }
        let serviceConfigURL = URL(fileURLWithPath: macOSDaemonRuntimeConfigPath)
        let serviceSecretsURL = URL(fileURLWithPath: macOSDaemonSecretsDirectory, isDirectory: true)
        let plistInstalled = launchDaemonPlistExists ?? fileManager.fileExists(atPath: macOSLaunchDaemonPlistPath)
        let handoffWritable = serviceHandoffDirWritable
            ?? fileManager.isWritableFile(atPath: serviceConfigURL.deletingLastPathComponent().path)
        let useService = daemonState == .enabled
            || plistInstalled
            || (tunElevationMode == .persistentDaemon && (daemonState.isRegisteredOrPending || handoffWritable))
        if useService {
            return ApplePublishTarget(
                configURL: serviceConfigURL,
                secretsDir: serviceSecretsURL,
                usesServiceHandoff: true
            )
        }
        return ApplePublishTarget(
            configURL: paths.runtimeConfigURL,
            secretsDir: paths.secretsDir,
            usesServiceHandoff: false
        )
    }

    public static func isProcessSandboxed(environment: [String: String] = ProcessInfo.processInfo.environment) -> Bool {
        #if os(iOS)
        return true
        #else
        if let container = environment["APP_SANDBOX_CONTAINER_ID"], !container.isEmpty {
            return true
        }
        return false
        #endif
    }

    public static func defaultPlatform() -> AppleHostPlatform {
        #if os(iOS)
        return .iOS
        #else
        return .desktopMacOS
        #endif
    }

    public static func bootstrapConfigDirectory(
        platform: AppleHostPlatform = defaultPlatform(),
        useAppGroup: Bool = false,
        homeDirectory: URL? = nil,
        fileManager: FileManager = .default
    ) -> URL {
        if platform == .iOS || useAppGroup,
           let groupURL = fileManager.containerURL(forSecurityApplicationGroupIdentifier: appGroupIdentifier) {
            return groupURL.appendingPathComponent("data", isDirectory: true)
        }
        let home = homeDirectory ?? URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
        return home.appendingPathComponent("Library/Application Support/\(macOSDesktopFolderName)", isDirectory: true)
    }

    public static func loadOverrides(from bootstrapDir: URL) -> ApplePathOverrides {
        let url = bootstrapDir.appendingPathComponent(bootstrapFileName)
        guard let data = try? Data(contentsOf: url),
              let decoded = try? JSONDecoder().decode(ApplePathOverrides.self, from: data)
        else {
            return ApplePathOverrides()
        }
        return decoded
    }

    public static func saveOverrides(
        _ overrides: ApplePathOverrides,
        to bootstrapDir: URL,
        platform: AppleHostPlatform = defaultPlatform(),
        isSandboxed: Bool = isProcessSandboxed(),
        privilegedTunActive: Bool = false,
        defaultPaths: AppleResolvedPaths? = nil
    ) throws {
        let defaults = defaultPaths ?? resolve(
            platform: platform,
            overrides: ApplePathOverrides(),
            isSandboxed: isSandboxed
        )
        try validateOverrides(
            overrides,
            platform: platform,
            isSandboxed: isSandboxed,
            privilegedTunActive: privilegedTunActive,
            defaultPaths: defaults
        )
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let data = try enc.encode(overrides)
        try WorkspaceStore.atomicWrite0600(data: data, to: bootstrapDir.appendingPathComponent(bootstrapFileName))
    }

    public static func resolve(
        platform: AppleHostPlatform = defaultPlatform(),
        overrides: ApplePathOverrides = ApplePathOverrides(),
        isSandboxed: Bool = isProcessSandboxed(),
        useAppGroup: Bool = false,
        homeDirectory: URL? = nil,
        appBundleURL: URL? = nil,
        fileManager: FileManager = .default
    ) -> AppleResolvedPaths {
        let allowOverrides = (platform == .desktopMacOS && !isSandboxed)
        if platform == .iOS {
            let root = fileManager.containerURL(forSecurityApplicationGroupIdentifier: appGroupIdentifier)
                ?? (homeDirectory ?? fileManager.temporaryDirectory).appendingPathComponent(appGroupIdentifier, isDirectory: true)
            let dataDir = root.appendingPathComponent("data", isDirectory: true)
            let cacheDir = root.appendingPathComponent("cache", isDirectory: true)
            let logDir = root.appendingPathComponent("logs", isDirectory: true)
            let sockCandidate = root.appendingPathComponent("c.sock").path
            let sandboxTmpSock = fileManager.temporaryDirectory.appendingPathComponent("c.sock").path
            let socketPath = sockCandidate.utf8.count < ControlSocketClient.maxUnixPathBytes
                ? sockCandidate
                : sandboxTmpSock
            return AppleResolvedPaths(
                platform: .iOS,
                isSandboxed: true,
                configDir: dataDir,
                dataDir: dataDir,
                cacheDir: cacheDir,
                logDir: logDir,
                controlSocketPath: socketPath,
                coreBinaryPath: nil // iOS uses statically linked in-process Core
            )
        }

        let defaultConfig: URL
        let defaultData: URL
        let defaultCache: URL
        let defaultLogs: URL
        let socketPath: String
        if useAppGroup, let groupURL = fileManager.containerURL(forSecurityApplicationGroupIdentifier: appGroupIdentifier) {
            defaultConfig = groupURL.appendingPathComponent("data", isDirectory: true)
            defaultData = defaultConfig
            defaultCache = groupURL.appendingPathComponent("cache", isDirectory: true)
            defaultLogs = groupURL.appendingPathComponent("logs", isDirectory: true)
            let groupSock = groupURL.appendingPathComponent("c.sock").path
            socketPath = groupSock.utf8.count < ControlSocketClient.maxUnixPathBytes
                ? groupSock
                : macOSControlSocketPath
        } else {
            let home = homeDirectory ?? URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
            defaultConfig = home.appendingPathComponent("Library/Application Support/\(macOSDesktopFolderName)", isDirectory: true)
            defaultData = defaultConfig
            defaultCache = home.appendingPathComponent("Library/Caches/\(macOSDesktopFolderName)", isDirectory: true)
            defaultLogs = home.appendingPathComponent("Library/Logs/\(macOSDesktopFolderName)", isDirectory: true)
            socketPath = macOSControlSocketPath
        }

        let effConfig = (allowOverrides && !overrides.configDir.isEmpty) ? URL(fileURLWithPath: overrides.configDir, isDirectory: true) : defaultConfig
        let effData = (allowOverrides && !overrides.dataDir.isEmpty) ? URL(fileURLWithPath: overrides.dataDir, isDirectory: true) : defaultData
        let effCache = (allowOverrides && !overrides.cacheDir.isEmpty) ? URL(fileURLWithPath: overrides.cacheDir, isDirectory: true) : defaultCache
        let effLogs = (allowOverrides && !overrides.logDir.isEmpty) ? URL(fileURLWithPath: overrides.logDir, isDirectory: true) : defaultLogs

        let resolvedCore = resolveMacOSCoreBinary(
            overridePath: allowOverrides ? overrides.coreBinaryPath : "",
            appBundleURL: appBundleURL ?? Bundle.main.bundleURL,
            fileManager: fileManager
        )

        return AppleResolvedPaths(
            platform: .desktopMacOS,
            isSandboxed: isSandboxed,
            configDir: effConfig,
            dataDir: effData,
            cacheDir: effCache,
            logDir: effLogs,
            controlSocketPath: socketPath,
            coreBinaryPath: resolvedCore
        )
    }

    public static func resolveMacOSCoreBinary(
        overridePath: String = "",
        appBundleURL: URL = Bundle.main.bundleURL,
        fileManager: FileManager = .default
    ) -> String {
        let trimmed = overridePath.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { return trimmed }
        let bundled = appBundleURL.appendingPathComponent("Contents/Helpers/nexus").path
        if fileManager.isExecutableFile(atPath: bundled) { return bundled }
        if fileManager.isExecutableFile(atPath: macOSPrivilegedBinaryPath) { return macOSPrivilegedBinaryPath }
        return bundled
    }

    /// Fail-closed validation of path overrides (`docs/platform/cross-platform-os-boundaries.md` §4.2).
    public static func validateOverrides(
        _ overrides: ApplePathOverrides,
        platform: AppleHostPlatform,
        isSandboxed: Bool,
        privilegedTunActive: Bool = false,
        defaultPaths: AppleResolvedPaths,
        fileManager: FileManager = .default
    ) throws {
        if overrides.isDefault { return }
        guard platform == .desktopMacOS && !isSandboxed else {
            throw ApplePathValidationError.overridesDisallowedInSandbox
        }

        let dirChecks: [(String, String)] = [
            ("data_dir", overrides.dataDir),
            ("config_dir", overrides.configDir),
            ("cache_dir", overrides.cacheDir),
            ("log_dir", overrides.logDir),
        ]
        for (field, raw) in dirChecks where !raw.isEmpty {
            try validateAbsoluteCleanPath(raw, field: field)
        }

        if !overrides.coreBinaryPath.isEmpty {
            let bin = overrides.coreBinaryPath
            try validateAbsoluteCleanPath(bin, field: "core_binary_path")
            var isDir: ObjCBool = false
            guard fileManager.fileExists(atPath: bin, isDirectory: &isDir), !isDir.boolValue else {
                throw ApplePathValidationError.coreBinaryNotFound(bin)
            }
            guard fileManager.isExecutableFile(atPath: bin) else {
                throw ApplePathValidationError.coreBinaryNotExecutable(bin)
            }
            if let vals = try? URL(fileURLWithPath: bin).resourceValues(forKeys: [.isSymbolicLinkKey]),
               vals.isSymbolicLink == true {
                throw ApplePathValidationError.symlinkRejected("core_binary_path")
            }
            if let attrs = try? fileManager.attributesOfItem(atPath: bin),
               let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue,
               (perms & 0o002) != 0 {
                throw ApplePathValidationError.unsafeWorldWritableBinary(bin)
            }
            _ = privilegedTunActive
        }

        let effData = (overrides.dataDir.isEmpty ? defaultPaths.dataDir : URL(fileURLWithPath: overrides.dataDir))
            .resolvingSymlinksInPath().standardizedFileURL.path
        let effCache = (overrides.cacheDir.isEmpty ? defaultPaths.cacheDir : URL(fileURLWithPath: overrides.cacheDir))
            .resolvingSymlinksInPath().standardizedFileURL.path
        if isSameOrAncestor(parent: effCache, child: effData) {
            throw ApplePathValidationError.hazardousCacheDataOverlap
        }
    }

    public static func isSameOrAncestor(parent: String, child: String) -> Bool {
        let p = parent.hasSuffix("/") && parent.count > 1 ? String(parent.dropLast()) : parent
        let c = child.hasSuffix("/") && child.count > 1 ? String(child.dropLast()) : child
        if p == c { return true }
        if p == "/" { return c.hasPrefix("/") }
        return c.hasPrefix(p + "/")
    }

    public static func checkDataDirectoryState(at directory: URL, fileManager: FileManager = .default) -> DataDirectoryPresence {
        var isDir: ObjCBool = false
        guard fileManager.fileExists(atPath: directory.path, isDirectory: &isDir) else { return .empty }
        guard isDir.boolValue, fileManager.isReadableFile(atPath: directory.path) else { return .unreadable }
        let dbPath = directory.appendingPathComponent(NexusClientDatabase.defaultFileName).path
        return fileManager.fileExists(atPath: dbPath) ? .hasExistingDatabase : .empty
    }

    public static func computeStorageBreakdown(
        paths: AppleResolvedPaths,
        fileManager: FileManager = .default
    ) -> AppleStorageUsageBreakdown {
        AppleStorageUsageBreakdown(
            dataBytes: directorySizeBytes(paths.dataDir, fileManager: fileManager),
            cacheBytes: directorySizeBytes(paths.cacheDir, fileManager: fileManager),
            logsBytes: directorySizeBytes(paths.logDir, fileManager: fileManager)
        )
    }

    @discardableResult
    public static func clearCacheDirectory(
        paths: AppleResolvedPaths,
        fileManager: FileManager = .default
    ) throws -> UInt64 {
        let dataCanon = paths.dataDir.resolvingSymlinksInPath().standardizedFileURL.path
        let cacheCanon = paths.cacheDir.resolvingSymlinksInPath().standardizedFileURL.path
        guard !isSameOrAncestor(parent: cacheCanon, child: dataCanon) else {
            throw ApplePathValidationError.hazardousCacheDataOverlap
        }
        let before = directorySizeBytes(paths.cacheDir, fileManager: fileManager)
        guard let items = try? fileManager.contentsOfDirectory(at: paths.cacheDir, includingPropertiesForKeys: nil) else {
            return 0
        }
        for item in items {
            try? fileManager.removeItem(at: item)
        }
        return before
    }

    private static func validateAbsoluteCleanPath(_ path: String, field: String) throws {
        guard path.hasPrefix("/") else { throw ApplePathValidationError.relativePathNotAllowed(field) }
        if path.unicodeScalars.contains(where: { $0.value == 0 || $0.value == 0x0A || $0.value == 0x0D }) {
            throw ApplePathValidationError.containsControlCharacters(field)
        }
    }

    private static func directorySizeBytes(_ url: URL, fileManager: FileManager) -> UInt64 {
        guard let enumerator = fileManager.enumerator(
            at: url,
            includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey],
            options: [.skipsHiddenFiles]
        ) else { return 0 }
        var total: UInt64 = 0
        for case let fileURL as URL in enumerator {
            guard let vals = try? fileURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
                  vals.isRegularFile == true,
                  let sz = vals.fileSize, sz > 0
            else { continue }
            total &+= UInt64(sz)
        }
        return total
    }
}
