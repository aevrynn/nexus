import Foundation
import XCTest
@testable import NexusCoreBridge

/// Verifies standardized macOS vs iOS path isolation, fail-closed path override validation,
/// storage accounting, safe clear-cache, and iOS NE scale fuse.
final class ApplePathsAndStorageTests: XCTestCase {
    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("nexus-apple-paths-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    func testMacOSAndIOSStandardizedPathIsolationAndScaleFuse() throws {
        let home = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: home) }

        let bundle = home.appendingPathComponent("Nexus.app", isDirectory: true)
        let helper = bundle.appendingPathComponent("Contents/Helpers/nxd")
        try FileManager.default.createDirectory(at: helper.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data().write(to: helper)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: helper.path)

        let macPaths = AppleStoragePaths.resolve(
            platform: .desktopMacOS,
            isSandboxed: false,
            homeDirectory: home,
            appBundleURL: bundle
        )
        XCTAssertEqual(macPaths.platform, .desktopMacOS)
        XCTAssertTrue(macPaths.supportsPathOverrides)
        XCTAssertTrue(macPaths.dataDir.path.hasSuffix("/Library/Application Support/NexusDesktop"))
        XCTAssertTrue(macPaths.cacheDir.path.hasSuffix("/Library/Caches/NexusDesktop"))
        XCTAssertTrue(macPaths.logDir.path.hasSuffix("/Library/Logs/NexusDesktop"))
        XCTAssertEqual(macPaths.coreBinaryPath, helper.path)
        XCTAssertEqual(AppleStoragePaths.macOSPrivilegedBinaryPath, "/Library/Application Support/NexusDesktop/bin/nxd")
        XCTAssertEqual(macPaths.controlSocketPath, AppleStoragePaths.macOSControlSocketPath)

        // Sandboxed macOS disables path overrides.
        let sandboxMac = AppleStoragePaths.resolve(platform: .desktopMacOS, isSandboxed: true, homeDirectory: home)
        XCTAssertFalse(sandboxMac.supportsPathOverrides)

        // iOS uses App Group container (`data/`, `cache/`, `logs/`, `c.sock`), statically linked in-process Core (`coreBinaryPath == nil`).
        let iosPaths = AppleStoragePaths.resolve(
            platform: .iOS,
            isSandboxed: true,
            homeDirectory: home
        )
        XCTAssertEqual(iosPaths.platform, .iOS)
        XCTAssertFalse(iosPaths.supportsPathOverrides)
        XCTAssertNil(iosPaths.coreBinaryPath)
        XCTAssertTrue(iosPaths.dataDir.path.hasSuffix("/data"))
        XCTAssertTrue(iosPaths.cacheDir.path.hasSuffix("/cache"))
        XCTAssertTrue(iosPaths.logDir.path.hasSuffix("/logs"))

        // iOS NE scale fuse: nil defaults to 512, explicit 0 is unbounded, positive capped at 1024; macOS default 2048 & unbounded/high values preserved.
        let iosHost = AppleHostConfig(platform: .iOS)
        XCTAssertEqual(iosHost.maxEmittedOutbounds, 512)
        let iosUnbounded = AppleHostConfig(platform: .iOS, maxEmittedOutbounds: 0)
        XCTAssertEqual(iosUnbounded.maxEmittedOutbounds, 0)
        let iosOver = AppleHostConfig(platform: .iOS, maxEmittedOutbounds: 4096)
        XCTAssertEqual(iosOver.maxEmittedOutbounds, 1024)
        let iosSmall = AppleHostConfig(platform: .iOS, maxEmittedOutbounds: 10)
        XCTAssertEqual(iosSmall.maxEmittedOutbounds, 10)
        let macHost = AppleHostConfig(platform: .desktopMacOS)
        XCTAssertEqual(macHost.maxEmittedOutbounds, 2048)
        XCTAssertEqual(macHost.desktop.tunInet4, "172.19.0.1/30")
        let macUnbounded = AppleHostConfig(platform: .desktopMacOS, maxEmittedOutbounds: 0)
        XCTAssertEqual(macUnbounded.maxEmittedOutbounds, 0)
        let macLarge = AppleHostConfig(platform: .desktopMacOS, maxEmittedOutbounds: 16384)
        XCTAssertEqual(macLarge.maxEmittedOutbounds, 16384)

        let neLaunch = PacketTunnelLaunchConfig(maxEmittedOutbounds: 9999)
        XCTAssertEqual(neLaunch.maxEmittedOutbounds, 1024)
        let neHost = neLaunch.makeHostConfig(platform: .iOS)
        XCTAssertEqual(neHost.maxEmittedOutbounds, 1024)
        XCTAssertTrue(neHost.controlSocket.hasSuffix("c.sock"))
        let neUnbounded = PacketTunnelLaunchConfig(maxEmittedOutbounds: 0)
        XCTAssertEqual(neUnbounded.maxEmittedOutbounds, 0)
        XCTAssertEqual(neUnbounded.makeHostConfig(platform: .iOS).maxEmittedOutbounds, 0)

        // TunnelSettingsBuilder / AppleTunnelProfile must include FakeIP pools & TUN DNS routes so default RFC 5180 2001:2::/48, fc00::/7 & 172.16.0.0/12 never blackhole them.
        let tunnelProfile = AppleTunnelProfile()
        let v4Inc = tunnelProfile.ipv4IncludedRoutes()
        let v6Inc = tunnelProfile.ipv6IncludedRoutes()
        XCTAssertTrue(v4Inc.contains { $0.address == "172.19.0.2" && $0.mask == "255.255.255.255" })
        XCTAssertTrue(v4Inc.contains { $0.address == "198.18.0.0" && $0.mask == "255.255.0.0" })
        XCTAssertTrue(v6Inc.contains { $0.address == "fdfe:dcba:9876::2" && $0.prefix == 128 })
        XCTAssertTrue(v6Inc.contains { $0.address == "2001:2::" && $0.prefix == 48 })
        let legacyProfile = AppleTunnelProfile(fakeIpV6Pool: "fc00::/18")
        XCTAssertTrue(legacyProfile.ipv6IncludedRoutes().contains { $0.address == "fc00::" && $0.prefix == 18 })
    }

    func testFailClosedPathOverrideValidationAndBootstrapPersistence() throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let baseMac = AppleStoragePaths.resolve(platform: .desktopMacOS, isSandboxed: false, homeDirectory: root)
        let baseSandbox = AppleStoragePaths.resolve(platform: .desktopMacOS, isSandboxed: true, homeDirectory: root)
        let baseIOS = AppleStoragePaths.resolve(platform: .iOS, isSandboxed: true, homeDirectory: root)

        // Non-empty overrides rejected in sandbox and on iOS.
        let simpleOverride = ApplePathOverrides(dataDir: root.appendingPathComponent("custom-data").path)
        XCTAssertThrowsError(try AppleStoragePaths.validateOverrides(
            simpleOverride, platform: .desktopMacOS, isSandboxed: true, defaultPaths: baseSandbox
        ))
        XCTAssertThrowsError(try AppleStoragePaths.validateOverrides(
            simpleOverride, platform: .iOS, isSandboxed: true, defaultPaths: baseIOS
        ))

        // Relative paths and NUL bytes rejected.
        XCTAssertThrowsError(try AppleStoragePaths.validateOverrides(
            ApplePathOverrides(dataDir: "relative/dir"), platform: .desktopMacOS, isSandboxed: false, defaultPaths: baseMac
        ))
        XCTAssertThrowsError(try AppleStoragePaths.validateOverrides(
            ApplePathOverrides(cacheDir: "/tmp/bad\0path"), platform: .desktopMacOS, isSandboxed: false, defaultPaths: baseMac
        ))

        // Hazardous cache_dir covering data_dir rejected.
        let sameDir = root.appendingPathComponent("same").path
        XCTAssertThrowsError(try AppleStoragePaths.validateOverrides(
            ApplePathOverrides(dataDir: sameDir, cacheDir: sameDir),
            platform: .desktopMacOS,
            isSandboxed: false,
            defaultPaths: baseMac
        ))
        XCTAssertThrowsError(try AppleStoragePaths.validateOverrides(
            ApplePathOverrides(dataDir: root.appendingPathComponent("parent/data").path, cacheDir: root.appendingPathComponent("parent").path),
            platform: .desktopMacOS,
            isSandboxed: false,
            defaultPaths: baseMac
        ))

        // Non-executable core binary rejected; executable 0755 accepted.
        let fakeCore = root.appendingPathComponent("nexus-bin")
        try Data("#!/bin/sh\n".utf8).write(to: fakeCore)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: fakeCore.path)
        XCTAssertThrowsError(try AppleStoragePaths.validateOverrides(
            ApplePathOverrides(coreBinaryPath: fakeCore.path),
            platform: .desktopMacOS,
            isSandboxed: false,
            defaultPaths: baseMac
        ))

        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: fakeCore.path)
        let validOverrides = ApplePathOverrides(
            coreBinaryPath: fakeCore.path,
            dataDir: root.appendingPathComponent("d").path,
            cacheDir: root.appendingPathComponent("c").path,
            logDir: root.appendingPathComponent("l").path
        )
        try AppleStoragePaths.validateOverrides(
            validOverrides,
            platform: .desktopMacOS,
            isSandboxed: false,
            defaultPaths: baseMac
        )
        let validated = AppleStoragePaths.resolve(
            platform: .desktopMacOS,
            overrides: validOverrides,
            isSandboxed: false,
            homeDirectory: root
        )
        XCTAssertEqual(validated.dataDir.path, root.appendingPathComponent("d").path)
        XCTAssertEqual(validated.coreBinaryPath, fakeCore.path)

        // Bootstrap paths.json persistence (0600).
        let cfgDir = root.appendingPathComponent("bootstrap", isDirectory: true)
        try AppleStoragePaths.saveOverrides(
            validOverrides,
            to: cfgDir,
            platform: .desktopMacOS,
            isSandboxed: false,
            defaultPaths: baseMac
        )
        let reloaded = AppleStoragePaths.loadOverrides(from: cfgDir)
        XCTAssertEqual(reloaded, validOverrides)
    }

    func testStorageAccountingAndSafeClearCache() throws {
        let home = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: home) }

        let resolved = AppleStoragePaths.resolve(platform: .desktopMacOS, isSandboxed: false, homeDirectory: home)
        try FileManager.default.createDirectory(at: resolved.dataDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: resolved.cacheDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: resolved.logDir, withIntermediateDirectories: true)

        try Data("v2-db-payload".utf8).write(to: resolved.databaseURL)
        try Data(repeating: 0xAA, count: 4096).write(to: resolved.cacheDir.appendingPathComponent("ruleset.cache"))
        try Data(repeating: 0xBB, count: 512).write(to: resolved.coreLogFile)

        XCTAssertEqual(AppleStoragePaths.checkDataDirectoryState(at: resolved.dataDir), .hasExistingDatabase)
        let usageBefore = AppleStoragePaths.computeStorageBreakdown(paths: resolved)
        XCTAssertGreaterThanOrEqual(usageBefore.cacheBytes, 4096)
        XCTAssertGreaterThan(usageBefore.dataBytes, 0)
        XCTAssertGreaterThanOrEqual(usageBefore.logsBytes, 512)

        let freedBytes = try AppleStoragePaths.clearCacheDirectory(paths: resolved)
        XCTAssertGreaterThanOrEqual(freedBytes, 4096)
        let usageAfter = AppleStoragePaths.computeStorageBreakdown(paths: resolved)
        XCTAssertEqual(usageAfter.cacheBytes, 0)
        XCTAssertTrue(FileManager.default.fileExists(atPath: resolved.databaseURL.path))
    }
}
