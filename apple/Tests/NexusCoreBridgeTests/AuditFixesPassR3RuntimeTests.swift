import Foundation
import XCTest
@testable import NexusCoreBridge

private let stubCAPIVersionFn: @convention(c) () -> UnsafePointer<CChar>? = {
    let text: StaticString = "0.2.0-embedded"
    return UnsafeRawPointer(text.utf8Start).assumingMemoryBound(to: CChar.self)
}

private let stubCAPIComposeWorkspaceFn: @convention(c) (
    UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?,
    UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?,
    UnsafeMutablePointer<CChar>?, Int
) -> Int32 = { _, _, _, activeID, outBuf, outCap, outLen, _, _ in
    guard let outBuf else { return -1 }
    let padding = activeID.map { String(cString: $0) } == "large" ? String(repeating: " ", count: 70_000) : ""
    let payload = Array("{\"ok\":true,\"kdl\":\"workers 1\\n\(padding)\"}".utf8)
    outLen?.pointee = payload.count
    guard outCap > payload.count else { return -4 }
    for (idx, byte) in payload.enumerated() {
        outBuf[idx] = CChar(bitPattern: byte)
    }
    outBuf[payload.count] = 0
    return 0
}

private let stubCAPIRuntimeInfoFn: @convention(c) (
    UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?
) -> Int32 = { outBuf, outCap, outLen in
    let payload = Array("{\"version\":\"0.2.0-embedded\",\"os\":\"ios\",\"running\":true}".utf8)
    outLen?.pointee = payload.count
    guard let outBuf, outCap > payload.count else { return -4 }
    for (idx, byte) in payload.enumerated() {
        outBuf[idx] = CChar(bitPattern: byte)
    }
    outBuf[payload.count] = 0
    return 0
}

private enum SampleReplayReadError: Error {
    case databaseBusy
}

final class AuditFixesPassR3RuntimeTests: XCTestCase {
    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("nexus-apple-r3-rt-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    func testH5MacOSDaemonHandoffAlignmentAndIOSEmbeddedCAPIHooks() async throws {
        let home = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: home) }

        // Default LaunchDaemonPlistSpec matches canonical AppleStoragePaths daemon handoff constants.
        let spec = LaunchDaemonPlistSpec()
        XCTAssertEqual(spec.binaryPath, AppleStoragePaths.macOSPrivilegedBinaryPath)
        XCTAssertEqual(spec.dataDirectory, AppleStoragePaths.macOSDaemonDataDirectory)
        XCTAssertEqual(spec.configPath, AppleStoragePaths.macOSDaemonRuntimeConfigPath)

        // macOS with active/installed LaunchDaemon publishes to service-owned handoff path.
        let macPaths = AppleStoragePaths.resolve(platform: .desktopMacOS, isSandboxed: false, homeDirectory: home)
        let daemonTarget = AppleStoragePaths.resolvePublishTarget(
            paths: macPaths,
            daemonState: .enabled,
            tunElevationMode: .persistentDaemon,
            backend: .launchDaemonUtun,
            launchDaemonPlistExists: false,
            serviceHandoffDirWritable: false
        )
        XCTAssertTrue(daemonTarget.usesServiceHandoff)
        XCTAssertEqual(daemonTarget.configURL.path, AppleStoragePaths.macOSDaemonRuntimeConfigPath)
        XCTAssertEqual(daemonTarget.secretsDir.path, AppleStoragePaths.macOSDaemonSecretsDirectory)

        // Session-only without LaunchDaemon uses user-scoped runtime config path.
        let sessionTarget = AppleStoragePaths.resolvePublishTarget(
            paths: macPaths,
            daemonState: .notRegistered,
            tunElevationMode: .sessionOnly,
            backend: .launchDaemonUtun,
            launchDaemonPlistExists: false,
            serviceHandoffDirWritable: false
        )
        XCTAssertFalse(sessionTarget.usesServiceHandoff)
        XCTAssertEqual(sessionTarget.configURL, macPaths.runtimeConfigURL)

        // iOS always targets its shared App Group container config path.
        let iosPaths = AppleStoragePaths.resolve(platform: .iOS, isSandboxed: true, homeDirectory: home)
        let iosTarget = AppleStoragePaths.resolvePublishTarget(
            paths: iosPaths,
            daemonState: .unsupported,
            tunElevationMode: .persistentDaemon,
            backend: .networkExtension,
            launchDaemonPlistExists: true,
            serviceHandoffDirWritable: true
        )
        XCTAssertFalse(iosTarget.usesServiceHandoff)
        XCTAssertEqual(iosTarget.configURL, iosPaths.runtimeConfigURL)

        // A partial library can compose a managed workspace without exposing every operation.
        let resolver: EmbeddedCAPISymbolResolver = { name in
            switch name {
            case "nexus_core_version":
                return unsafeBitCast(stubCAPIVersionFn, to: UnsafeMutableRawPointer.self)
            case "nexus_core_compose_workspace":
                return unsafeBitCast(stubCAPIComposeWorkspaceFn, to: UnsafeMutableRawPointer.self)
            case "nexus_core_runtime_info_json":
                return unsafeBitCast(stubCAPIRuntimeInfoFn, to: UnsafeMutableRawPointer.self)
            default:
                return nil
            }
        }
        let hooks = EmbeddedCoreHooks.embeddedCAPI(useRegisteredOverride: false, symbolResolver: resolver)
        XCTAssertNotNil(hooks.composeWorkspace)
        XCTAssertNil(hooks.refreshSubscription)
        XCTAssertNil(hooks.composeRawKdlOverride)
        XCTAssertNil(hooks.exportShare)
        XCTAssertNil(hooks.importShare)
        XCTAssertNil(hooks.sealSync)
        XCTAssertNil(hooks.openSync)
        XCTAssertEqual(hooks.version(), "0.2.0-embedded")
        XCTAssertTrue(hooks.runtimeInfoJSON?()?.contains("\"os\":\"ios\"") == true)

        let bridge = WorkspaceComposerBridge(hooks: hooks, secretVault: WorkspaceSecretVault(backing: InMemorySecretBacking()))
        let composed = try await bridge.compose(
            workspace: WorkspaceDocument(),
            host: AppleHostConfig(platform: .iOS),
            secretsDir: home.path
        )
        XCTAssertTrue(composed.ok)
        XCTAssertTrue(composed.kdl.contains("workers 1"))
        let large = try await bridge.compose(
            workspace: WorkspaceDocument(), host: AppleHostConfig(platform: .iOS),
            secretsDir: home.path, activeProfileID: "large"
        )
        XCTAssertEqual(large.kdl.utf8.count, 70_010)
        let runtime = EmbeddedCoreHooks.embeddedCAPI(useRegisteredOverride: false, includeWorkspace: false, symbolResolver: resolver)
        XCTAssertNil(runtime.composeWorkspace)
        XCTAssertEqual(runtime.version(), "0.2.0-embedded")
    }

    func testMissingWorkspaceLibraryKeepsPublishedConfiguration() async throws {
        let home = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: home) }
        let output = home.appendingPathComponent("active.kdl")
        let saved = Data("workers 1\n".utf8)
        try saved.write(to: output)
        let hooks = EmbeddedCoreHooks.embeddedCAPI(useRegisteredOverride: false, symbolResolver: { _ in nil })
        let bridge = WorkspaceComposerBridge(hooks: hooks, secretVault: WorkspaceSecretVault(backing: InMemorySecretBacking()))
        let canRefresh = await bridge.canRefreshSubscriptions
        XCTAssertFalse(canRefresh)
        do {
            try await bridge.composeAndPublish(
                workspace: WorkspaceDocument(), host: AppleHostConfig(), secretsDir: home.path, outputConfigURL: output
            )
            XCTFail("Missing workspace composition unexpectedly succeeded")
        } catch let error as WorkspaceBridgeError {
            XCTAssertEqual(error, .hookUnavailable("composeWorkspace"))
        }
        XCTAssertEqual(try Data(contentsOf: output), saved)
        do {
            _ = try await bridge.refreshSubscription(workspace: WorkspaceDocument(), subscriptionID: "s", payload: "")
            XCTFail("Missing subscription parser unexpectedly succeeded")
        } catch let error as WorkspaceBridgeError {
            XCTAssertEqual(error, .hookUnavailable("refreshSubscription"))
        }
    }

    func testH6OvpnCertificatePinNormalizationAndFailClosedRejection() throws {
        let hexLower = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        let colonHex = "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF"
        let dashHex = colonHex.replacingOccurrences(of: ":", with: "-")
        let digestBytes: [UInt8] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        ]
        let b64Std = Data(digestBytes).base64EncodedString()
        let b64UrlNoPad = b64Std
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")

        let validOvpn = """
        client
        dev tun
        remote vpn.pin.example 1194
        peer-fingerprint sha256:\(hexLower.uppercased())
        peer-fingerprint sha-256:\(colonHex)
        peer-fingerprint sha256/\(b64Std)
        <peer-fingerprint>
        # comment line
        \(dashHex)
        \(b64UrlNoPad)
        </peer-fingerprint>
        """
        let parsed = try OvpnImportParser.parse(validOvpn)
        XCTAssertEqual(parsed.outbound.node.tls.certSha256, [hexLower])

        // All empty or malformed pin declarations MUST fail closed instead of silently dropping!
        let invalidCases = [
            "dev tun\nremote vpn.example 1194\npeer-fingerprint\n",
            "dev tun\nremote vpn.example 1194\npeer-fingerprint not-a-pin\n",
            "dev tun\nremote vpn.example 1194\npeer-fingerprint [inline]\n",
            "dev tun\nremote vpn.example 1194\n<peer-fingerprint>\n# comments only\n</peer-fingerprint>\n",
            "dev tun\nremote vpn.example 1194\n<peer-fingerprint>\nzzzz\n</peer-fingerprint>\n",
            "dev tun\nremote vpn.example 1194\npeer-fingerprint 01:23-45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef\n",
        ]
        for bad in invalidCases {
            XCTAssertThrowsError(try OvpnImportParser.parse(bad), "Expected pin error for: \(bad)")
        }

        // > 16 unique pins are accepted (matching Core's unbounded peer-fingerprint list).
        var seventeenLines = ["dev tun", "remote vpn.example 1194", "<peer-fingerprint>"]
        for i in 0..<17 {
            seventeenLines.append(String(format: "%02x", i) + String(repeating: "a", count: 62))
        }
        seventeenLines.append("</peer-fingerprint>")
        let parsedSeventeen = try OvpnImportParser.parse(seventeenLines.joined(separator: "\n"))
        XCTAssertEqual(parsedSeventeen.outbound.node.tls.certSha256.count, 17)
    }

    func testM2RawSelectionReplayRetryabilityAndPostReloadOrdering() async {
        // Post-reload ordering: replay runs ONLY after confirmed live activation.
        XCTAssertTrue(RawSelectionReplayPolicy.shouldReplayAfterRawActivation(reloadOutcome: .appliedLive))
        XCTAssertFalse(RawSelectionReplayPolicy.shouldReplayAfterRawActivation(reloadOutcome: .restartRequired))
        XCTAssertFalse(RawSelectionReplayPolicy.shouldReplayAfterRawActivation(reloadOutcome: .failed))

        // DB read error MUST stay retryable (shouldMarkRestored == false).
        let readErrStatus = await RawSelectionReplayPolicy.executeReplay(
            loadSelections: { throw SampleReplayReadError.databaseBusy },
            isStillCurrent: { true },
            applySelection: { _, _ in true }
        )
        XCTAssertEqual(readErrStatus, .retryableReadError)
        XCTAssertFalse(readErrStatus.shouldMarkRestored)

        // Genuine empty selection set marks restored.
        let emptyStatus = await RawSelectionReplayPolicy.executeReplay(
            loadSelections: { [:] },
            isStillCurrent: { true },
            applySelection: { _, _ in true }
        )
        XCTAssertEqual(emptyStatus, .completedEmpty)
        XCTAssertTrue(emptyStatus.shouldMarkRestored)

        // Failed live apply stays retryable.
        let failedApply = await RawSelectionReplayPolicy.executeReplay(
            loadSelections: { ["proxy": "hk-1"] },
            isStillCurrent: { true },
            applySelection: { _, _ in false }
        )
        XCTAssertEqual(failedApply, .retryableApplyFailure(appliedCount: 0))
        XCTAssertFalse(failedApply.shouldMarkRestored)

        // Successful live apply marks restored.
        let applied = await RawSelectionReplayPolicy.executeReplay(
            loadSelections: { ["proxy": "hk-1"] },
            isStillCurrent: { true },
            applySelection: { _, _ in true }
        )
        XCTAssertEqual(applied, .completedApplied(appliedCount: 1, skippedCount: 0))
        XCTAssertTrue(applied.shouldMarkRestored)
    }

    func testM3DeferredSecretGCRetainsActiveAndPreviousGenerationUntilConfirmedApply() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let secretsDir = dir.appendingPathComponent("secrets", isDirectory: true)
        try FileManager.default.createDirectory(at: secretsDir, withIntermediateDirectories: true)
        let gen0 = secretsDir.appendingPathComponent("gen0.secret")
        let gen1 = secretsDir.appendingPathComponent("gen1.secret")
        let gen2 = secretsDir.appendingPathComponent("gen2.secret")
        let stray = secretsDir.appendingPathComponent("stray.pem")
        try Data("s0".utf8).write(to: gen0)

        let hooks = EmbeddedCoreHooks(
            version: { "0.2.0" },
            runArgs: { _, _ in 0 },
            checkConfig: { _ in 0 },
            requestStop: {},
            requestReload: {},
            composeWorkspace: { _, _, secDir, active in
                let targetName = active == "g2" ? "gen2.secret" : "gen1.secret"
                let fileURL = URL(fileURLWithPath: secDir, isDirectory: true).appendingPathComponent(targetName)
                try? Data(targetName.utf8).write(to: fileURL)
                let escaped = fileURL.path.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
                return (0, #"{"ok":true,"secret_files":["\#(escaped)"],"kdl":"workers 1\n"}"#, "")
            }
        )
        let bridge = WorkspaceComposerBridge(hooks: hooks, secretVault: WorkspaceSecretVault(backing: InMemorySecretBacking()))
        let cfgURL = dir.appendingPathComponent("runtime/config.kdl")

        // Compose & publish gen1 MUST NOT delete gen0 before confirmed live reload!
        let r1 = try await bridge.composeAndPublish(
            workspace: WorkspaceDocument(),
            host: AppleHostConfig(platform: .desktopMacOS),
            secretsDir: secretsDir.path,
            outputConfigURL: cfgURL,
            activeProfileID: "g1"
        )
        XCTAssertTrue(FileManager.default.fileExists(atPath: gen0.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: gen1.path))

        // Add an unreferenced stray file, then confirm G1 live apply: gen1 + previous gen0 stay, stray pruned.
        try Data("stray".utf8).write(to: stray)
        _ = await bridge.commitAppliedSecretGeneration(secretsDir: secretsDir.path, appliedSecretFiles: r1.secretFiles)
        XCTAssertTrue(FileManager.default.fileExists(atPath: gen0.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: gen1.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: stray.path))

        // Compose & publish G2, then confirm G2 live apply: gen2 + previous gen1 stay, older gen0 now pruned.
        let r2 = try await bridge.composeAndPublish(
            workspace: WorkspaceDocument(),
            host: AppleHostConfig(platform: .desktopMacOS),
            secretsDir: secretsDir.path,
            outputConfigURL: cfgURL,
            activeProfileID: "g2"
        )
        XCTAssertTrue(FileManager.default.fileExists(atPath: gen0.path))
        _ = await bridge.commitAppliedSecretGeneration(secretsDir: secretsDir.path, appliedSecretFiles: r2.secretFiles)
        XCTAssertTrue(FileManager.default.fileExists(atPath: gen2.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: gen1.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: gen0.path))
    }
}
