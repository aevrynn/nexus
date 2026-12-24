import Foundation
import XCTest
@testable import NexusCoreBridge

final class NexusCoreBridgeTests: XCTestCase {
    func testBuildsValidNexus1Frame() throws {
        let data = try ControlSocketClient.buildFrame(["select", "proxy", "tokyo"])
        XCTAssertEqual(String(decoding: data, as: UTF8.self), "NEXUS/1 select\0proxy\0tokyo")
    }

    func testRejectsEmptyOrNulTokens() {
        XCTAssertThrowsError(try ControlSocketClient.buildFrame([]))
        XCTAssertThrowsError(try ControlSocketClient.buildFrame(["status", ""]))
        XCTAssertThrowsError(try ControlSocketClient.buildFrame(["bad\0token"]))
    }

    func testEnforcesMacOs104ByteSunPathLimit() throws {
        try ControlSocketClient.validateSocketPath("/var/run/org.nexus.apple/c.sock")
        let tooLong = "/" + String(repeating: "a", count: 104)
        XCTAssertThrowsError(try ControlSocketClient.validateSocketPath(tooLong))
    }

    func testTunnelProfilePreservesMdnsAndPrivateNetworks() {
        let profile = AppleTunnelProfile()
        let v4 = profile.ipv4ExcludedRoutes()
        XCTAssertTrue(v4.contains { $0.address == "192.168.0.0" && $0.mask == "255.255.0.0" })
        XCTAssertTrue(v4.contains { $0.address == "224.0.0.251" && $0.mask == "255.255.255.255" })

        let v6 = profile.ipv6ExcludedRoutes()
        XCTAssertTrue(v6.contains { $0.address == "fe80::" && $0.prefix == 10 })
        XCTAssertTrue(v6.contains { $0.address == "ff02::fb" && $0.prefix == 128 })
    }

    func testParsesOpenMetricsAndOutboundsJson() throws {
        let sample = """
        # HELP nexus_control_generation gen
        nexus_control_generation 5
        nexus_active_sessions{listener="0"} 3
        nexus_traffic_upload_bytes_total{listener="0"} 2048
        nexus_traffic_download_bytes_total{listener="0"} 8192
        """
        let m = HttpControlClient.parseOpenMetrics(sample)
        XCTAssertEqual(m, MetricsSnapshot(controlGeneration: 5, activeSessions: 3, uploadBytes: 2048, downloadBytes: 8192))

        let json = Data(#"{"groups":[{"name":"auto","mode":"url-test","selected":"hk","override":true,"members":[{"name":"hk","state":"up","latency_ms":35}]}]}"#.utf8)
        let groups = try HttpControlClient.decodeOutbounds(json)
        XCTAssertEqual(groups.count, 1)
        XCTAssertEqual(groups[0].tag, "auto")
        XCTAssertTrue(groups[0].manualOverride)
        XCTAssertEqual(groups[0].members.first?.latencyMs, 35)
    }

    func testBuildsResetGroupAutoFrame() throws {
        let frame = try ControlSocketClient.buildFrame(["select", "auto", "--auto"])
        XCTAssertEqual(String(decoding: frame, as: UTF8.self), "NEXUS/1 select\0auto\0--auto")

        let netChange = try ControlSocketClient.buildFrame(["network-change", "7"])
        XCTAssertEqual(String(decoding: netChange, as: UTF8.self), "NEXUS/1 network-change\07")

        let closeAny = try ControlSocketClient.buildFrame(["close-any", "42"])
        XCTAssertEqual(String(decoding: closeAny, as: UTF8.self), "NEXUS/1 close-any\042")

        let closeAll = try ControlSocketClient.buildFrame(["close-all"])
        XCTAssertEqual(String(decoding: closeAll, as: UTF8.self), "NEXUS/1 close-all")

        let probe = try ControlSocketClient.buildFrame(["probe", "auto"])
        XCTAssertEqual(String(decoding: probe, as: UTF8.self), "NEXUS/1 probe\0auto")
    }

    func testDecodesConnectionsJsonAndLaunchConfig() throws {
        let connJson = Data(#"{"connections":[{"id":"42","listener":0,"protocol":"socks5","path":"direct","destination_port":443,"upload_bytes":"1024","download_bytes":"8192"}]}"#.utf8)
        let conns = try HttpControlClient.decodeConnections(connJson)
        XCTAssertEqual(conns.count, 1)
        XCTAssertEqual(conns[0].id, "42")
        XCTAssertEqual(conns[0].protocolName, "socks5")
        XCTAssertEqual(conns[0].destinationPort, 443)
        XCTAssertEqual(conns[0].downloadBytes, 8192)

        let cfg = PacketTunnelLaunchConfig(httpControlPort: 9091, memoryBudgetMiB: 32)
        let encoded = try JSONEncoder().encode(cfg)
        let decoded = try JSONDecoder().decode(PacketTunnelLaunchConfig.self, from: encoded)
        XCTAssertEqual(decoded, cfg)

        let diagJson = Data(#"{"instance":"abc","authorized_requests":12,"unauthorized_requests":1,"expired_requests":0,"reply_failed":0,"listeners":1,"active_connections":2}"#.utf8)
        let diag = try HttpControlClient.decodeDiagnostics(diagJson)
        XCTAssertEqual(diag.authorizedRequests, 12)
        XCTAssertEqual(diag.activeConnections, 2)

        let ewmaJson = Data(#"{"groups":[{"name":"auto","mode":"url-test","selected":"hk","override":false,"members":[{"name":"hk","state":"up","latency_ms":35,"ewma_ms":38,"breaker_open":false},{"name":"jp","state":"down","ewma_ms":120,"breaker_open":true}]}]}"#.utf8)
        let groups = try HttpControlClient.decodeOutbounds(ewmaJson)
        XCTAssertEqual(groups[0].members[0].ewmaMs, 38)
        XCTAssertTrue(groups[0].members[1].breakerOpen)

        let detailJson = Data(#"{"id":"42","listener":0,"inbound":"socks","protocol":"socks5","path":"direct","source":"127.0.0.1:50000","target":"1.1.1.1:443","outbound":"direct","route_mode":"ordered","route_rule":"1","process_path":"/usr/bin/curl","source_uid":501,"destination_port":443,"duration_ms":"150","upload_bytes":"1024","download_bytes":"2048","can_close":true}"#.utf8)
        let detail = try HttpControlClient.decodeConnectionDetail(detailJson)
        XCTAssertEqual(detail.inbound, "socks")
        XCTAssertEqual(detail.outbound, "direct")
        XCTAssertEqual(detail.processPath, "/usr/bin/curl")
        XCTAssertEqual(detail.sourceUid, 501)
        XCTAssertTrue(detail.canClose)

        let logsJson = Data(#"{"latest_seq":"15","evicted":"3","entries":[{"seq":"14","level":"info","domain":"core","event":100,"message":"started"},{"seq":"15","level":"trace","domain":"route","event":102,"message":"matched"}]}"#.utf8)
        let logsSnap = try HttpControlClient.decodeLogs(logsJson)
        XCTAssertEqual(logsSnap.latestSeq, 15)
        XCTAssertEqual(logsSnap.evicted, 3)
        XCTAssertEqual(logsSnap.entries.count, 2)
        XCTAssertEqual(logsSnap.entries[1].level, "trace")
        XCTAssertEqual(logsSnap.entries[1].eventCode, 102)

        let trojan = try ShareLinkParser.parse("trojan://secretpass@tr.example.com:443?sni=tr.example.com&type=ws&path=%2Fws&host=cdn.example.com&certificate-sha256=abcdef01#TR")
        XCTAssertEqual(trojan.scheme, .trojan)
        XCTAssertEqual(trojan.tag, "TR")
        XCTAssertEqual(trojan.certificateSha256, "abcdef01")
        XCTAssertEqual(trojan.transport, "websocket")

        let anytls = try ShareLinkParser.parse("anytls://anypass@any.example.com:443?sni=any.example.com&type=grpc&serviceName=tun&authority=any.example.com#AnyNode")
        XCTAssertEqual(anytls.scheme, .anytls)
        XCTAssertEqual(anytls.tag, "AnyNode")
        XCTAssertEqual(anytls.transport, "grpc")
        XCTAssertEqual(anytls.path, "tun")

        let tuic = try ShareLinkParser.parse("tuic://11111111-2222-3333-4444-555555555555:tuicpass@t.example.com:8443?sni=t.example.com&congestion_control=bbr#TUIC")
        XCTAssertEqual(tuic.scheme, .tuic)
        XCTAssertEqual(tuic.tag, "TUIC")
        XCTAssertEqual(tuic.username, "11111111-2222-3333-4444-555555555555")
        XCTAssertEqual(tuic.congestionControl, "bbr")

        let snell = try ShareLinkParser.parse("snell://pskvalue@sn.example.com:6160?version=4&obfs=http&obfs-host=bing.com#Snell4")
        XCTAssertEqual(snell.scheme, .snell)
        XCTAssertEqual(snell.snellVersion, 4)
        XCTAssertEqual(snell.obfs, "http")
        XCTAssertEqual(snell.obfsHost, "bing.com")
        XCTAssertFalse(snell.tlsEnabled)
        XCTAssertThrowsError(try ShareLinkParser.parse("snell://pskvalue@sn.example.com:6160?version=5#Snell5"))
        XCTAssertThrowsError(try ShareLinkParser.parse("tuic://only-uuid-no-pass@t.example.com:8443#BadTuic"))
        XCTAssertThrowsError(try ShareLinkParser.parse("ss://aes-256-gcm:pass@1.2.3.4:8388#LegacySS"))

        let vlessNone = try ShareLinkParser.parse("vless://11111111-2222-3333-4444-555555555555@edge.example.com:80?security=none&encryption=mlkem768x25519plus#VlessPlain")
        XCTAssertFalse(vlessNone.tlsEnabled)
        XCTAssertEqual(vlessNone.vlessEncryption, "mlkem768x25519plus")
        let hy2 = try ShareLinkParser.parse("hy2://pw@hy.example.com:443?obfs=salamander&obfs-password=salpw&mport=20000-30000&upmbps=50&downmbps=200#Hy2")
        XCTAssertEqual(hy2.obfsPassword, "salpw")
        XCTAssertEqual(hy2.hy2Ports, "20000-30000")
        XCTAssertEqual(hy2.hy2UpMbps, 50)
        XCTAssertEqual(hy2.hy2DownMbps, 200)

        let ssh = try ShareLinkParser.parse("ssh://alice:s3cr3t@bastion.example.com:2222?host-key-sha256=SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU&cipher=chacha20-poly1305@openssh.com#Bastion")
        XCTAssertEqual(ssh.scheme, .ssh)
        XCTAssertEqual(ssh.username, "alice")
        XCTAssertEqual(ssh.secret, "s3cr3t")
        XCTAssertEqual(ssh.certificateSha256, "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU")
        XCTAssertEqual(ssh.method, "chacha20-poly1305@openssh.com")

        let nh2 = try ShareLinkParser.parse("naive+https://alice:pw@naive.example.com:443?sni=naive.example.com&fp=chrome#NaiveH2")
        XCTAssertEqual(nh2.scheme, .naive)
        XCTAssertEqual(nh2.protocolName, "h2")
        XCTAssertTrue(nh2.padding)

        let nh3 = try ShareLinkParser.parse("naive+quic://bob:pw@nq.example.com:8443?padding=0#NaiveH3")
        XCTAssertEqual(nh3.protocolName, "h3")
        XCTAssertFalse(nh3.padding)

        let h3Proxy = try ShareLinkParser.parse("https://u:p@h3p.example.com:443?h3=1&udp=1&fp=chrome#H3Proxy")
        XCTAssertEqual(h3Proxy.scheme, .httpConnect)
        XCTAssertEqual(h3Proxy.httpVersion, "h3")
        XCTAssertTrue(h3Proxy.udp)

        let slashPort = try ShareLinkParser.parse("vless://11111111-2222-3333-4444-555555555555@edge.example.com:443/?security=tls&sni=edge.example.com#SlashPort")
        XCTAssertEqual(slashPort.host, "edge.example.com")
        XCTAssertEqual(slashPort.port, 443)
        let slashV6 = try ShareLinkParser.parse("vless://11111111-2222-3333-4444-555555555555@[2001:db8::1]:443/?security=tls&sni=edge.example.com#SlashV6")
        XCTAssertEqual(slashV6.host, "2001:db8::1")
        XCTAssertEqual(slashV6.port, 443)
        let ssSlash = try ShareLinkParser.parse("ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206YT8/@1.2.3.4:8388/?plugin=none#SlashB64")
        XCTAssertEqual(ssSlash.method, "2022-blake3-aes-128-gcm")
        XCTAssertEqual(ssSlash.secret, "a??")
        XCTAssertEqual(ssSlash.host, "1.2.3.4")
        XCTAssertEqual(ssSlash.port, 8388)
        XCTAssertThrowsError(try ShareLinkParser.parse("snell://pskvalue@sn.example.com:6160?version=3#Snell3"))

        let launchCfg = PacketTunnelLaunchConfig(memoryBudgetMiB: 36)
        XCTAssertNotNil(launchCfg.coreLaunchArguments())
        XCTAssertTrue(launchCfg.coreLaunchArguments()?.contains("-D") == true)
        XCTAssertEqual(TunnelMemoryMonitor.pressureLevel(residentMiB: 20.0, budgetMiB: 36), .normal)
        XCTAssertEqual(TunnelMemoryMonitor.pressureLevel(residentMiB: 38.0, budgetMiB: 36), .warning)
        XCTAssertEqual(TunnelMemoryMonitor.pressureLevel(residentMiB: 48.0, budgetMiB: 36), .critical)
    }

    func testLoginItemManagerStatus() {
        let loginStatus = LoginItemManager.currentStatus()
        XCTAssertFalse(loginStatus.summaryText.isEmpty)
    }

    func testConfigurationImportPreservesLastValidFile() async throws {
        let files = FileManager.default
        let folder = files.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try files.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? files.removeItem(at: folder) }
        let source = folder.appendingPathComponent("source.kdl")
        let target = folder.appendingPathComponent("data/config.kdl")
        let bridge = EmbeddedCoreBridge(hooks: EmbeddedCoreHooks(
            version: { "test" }, runArgs: { _ in 0 },
            checkConfig: { path in
                let body = try? String(contentsOfFile: path, encoding: .utf8)
                return body?.hasPrefix("valid") == true ? 0 : 1
            },
            requestStop: {}, requestReload: {}, isRunning: { false }
        ))
        for value in ["valid 1", "broken", "valid 2"] {
            try Data(value.utf8).write(to: source)
            do {
                try await bridge.importConfiguration(from: source, to: target)
                XCTAssertNotEqual(value, "broken")
            } catch EmbeddedCoreError.validationFailed(let code) {
                XCTAssertEqual(code, 1)
                XCTAssertEqual(value, "broken")
            }
            XCTAssertEqual(try String(contentsOf: target, encoding: .utf8), value == "broken" ? "valid 1" : value)
            XCTAssertEqual(try files.contentsOfDirectory(atPath: target.deletingLastPathComponent().path), ["config.kdl"])
        }
    }

    func testEmbeddedCoreBridgeLifecycleAndCheckConfig() async throws {
        /// Concurrency invariant (`@unchecked Sendable`): all stored fields are guarded by `lock`.
        final class HookState: @unchecked Sendable {
            private let lock = NSLock()
            private var _running = false
            let stop = DispatchSemaphore(value: 0)
            private var _reloadCount = 0
            private var _launchedArgv: [String] = []

            var running: Bool {
                get { lock.withLock { _running } }
                set { lock.withLock { _running = newValue } }
            }

            var reloadCount: Int {
                lock.withLock { _reloadCount }
            }

            func incrementReloadCount() {
                lock.withLock { _reloadCount += 1 }
            }

            var launchedArgv: [String] {
                get { lock.withLock { _launchedArgv } }
                set { lock.withLock { _launchedArgv = newValue } }
            }
        }

        let state = HookState()
        let hooks = EmbeddedCoreHooks(
            version: { "0.1.0" },
            runArgs: { argv in
                state.launchedArgv = argv
                state.running = true
                state.stop.wait()
                state.running = false
                return 0
            },
            checkConfig: { path in
                path.hasSuffix(".kdl") ? 0 : 1
            },
            requestStop: { state.stop.signal() },
            requestReload: { state.incrementReloadCount() },
            isRunning: { state.running }
        )

        let bridge = EmbeddedCoreBridge(hooks: hooks)
        let ver = await bridge.coreVersion()
        XCTAssertEqual(ver, "0.1.0")
        try await bridge.validateConfiguration(at: "/tmp/valid.kdl")
        do {
            try await bridge.validateConfiguration(at: "/tmp/invalid.txt")
            XCTFail("Expected validationFailed")
        } catch EmbeddedCoreError.validationFailed(let code) {
            XCTAssertEqual(code, 1)
        }

        let launchCfg = PacketTunnelLaunchConfig(configRelativePath: "config.kdl")
        try await bridge.start(launchConfig: launchCfg)
        let runningState = await bridge.currentState()
        XCTAssertEqual(runningState, .running)

        do {
            try await bridge.start(launchConfig: launchCfg)
            XCTFail("Expected alreadyRunning")
        } catch EmbeddedCoreError.alreadyRunning {
            // Expected while core is active.
        }

        try await bridge.requestReload()
        XCTAssertEqual(state.reloadCount, 1)
        let exitCode = await bridge.stop()
        XCTAssertEqual(exitCode, 0)
        let stoppedState = await bridge.currentState()
        XCTAssertEqual(stoppedState, .idle)
        XCTAssertFalse(state.running)

        let argv = state.launchedArgv
        XCTAssertTrue(argv.contains("--config"))
        XCTAssertTrue(argv.contains("-D"))
        if let configIdx = argv.firstIndex(of: "--config"), configIdx + 1 < argv.count {
            XCTAssertTrue(argv[configIdx + 1].hasSuffix("config.kdl"))
        } else {
            XCTFail("Expected --config argument followed by config path")
        }
    }

    func testEmbeddedCoreBridgeReportsImmediateStartFailure() async throws {
        let hooks = EmbeddedCoreHooks(
            version: { "0.1.0" },
            runArgs: { _ in 7 },
            checkConfig: { path in path.hasSuffix(".kdl") ? 0 : 1 },
            requestStop: {},
            requestReload: {},
            isRunning: { false }
        )

        let bridge = EmbeddedCoreBridge(hooks: hooks)
        let launchCfg = PacketTunnelLaunchConfig(configRelativePath: "config.kdl")
        do {
            try await bridge.start(launchConfig: launchCfg)
            XCTFail("Expected EmbeddedCoreError.startFailed(code: 7)")
        } catch EmbeddedCoreError.startFailed(let code) {
            XCTAssertEqual(code, 7)
        }

        let finalState = await bridge.currentState()
        XCTAssertEqual(finalState, .idle)
    }

    func testTunElevationModeCodablePersistenceAndDaemonState() async throws {
        XCTAssertEqual(TunElevationMode.allCases, [.persistentDaemon, .sessionOnly])
        for mode in TunElevationMode.allCases {
            let encoded = try JSONEncoder().encode(mode)
            let decoded = try JSONDecoder().decode(TunElevationMode.self, from: encoded)
            XCTAssertEqual(decoded, mode)
            XCTAssertFalse(mode.displayName.isEmpty)
            XCTAssertFalse(mode.detailText.isEmpty)
        }
        XCTAssertTrue(TunElevationMode.persistentDaemon.displayName.contains("持久授权"))
        XCTAssertTrue(TunElevationMode.sessionOnly.displayName.contains("按次授权"))

        let dbDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("nexus-daemon-db-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dbDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dbDir) }
        let db = NexusClientDatabase(rootDirectory: dbDir)

        let initialMode = await PrivilegedDaemonController.loadSavedElevationMode(from: db)
        XCTAssertEqual(initialMode, .persistentDaemon)
        try await PrivilegedDaemonController.saveElevationMode(.sessionOnly, to: db)
        let sessionMode = await PrivilegedDaemonController.loadSavedElevationMode(from: db)
        XCTAssertEqual(sessionMode, .sessionOnly)
        try await PrivilegedDaemonController.saveElevationMode(.persistentDaemon, to: db)
        let restoredMode = await PrivilegedDaemonController.loadSavedElevationMode(from: db)
        XCTAssertEqual(restoredMode, .persistentDaemon)

        XCTAssertTrue(DaemonRegistrationState.enabled.isRegisteredOrPending)
        XCTAssertTrue(DaemonRegistrationState.requiresApproval.isRegisteredOrPending)
        XCTAssertFalse(DaemonRegistrationState.notRegistered.isRegisteredOrPending)
        XCTAssertFalse(DaemonRegistrationState.unsupported.isRegisteredOrPending)
        for state in [DaemonRegistrationState.enabled, .requiresApproval, .notRegistered, .unsupported] {
            XCTAssertFalse(state.summaryText.isEmpty)
        }

        let controller = PrivilegedDaemonController()
        XCTAssertEqual(controller.plistName, "org.nexus.apple.daemon.plist")
        XCTAssertTrue(controller.shouldShowDaemonControls(for: .persistentDaemon, state: .notRegistered))
        XCTAssertFalse(controller.shouldShowDaemonControls(for: .sessionOnly, state: .notRegistered))
        XCTAssertFalse(controller.shouldShowDaemonControls(for: .sessionOnly, state: .unsupported))
        XCTAssertTrue(controller.shouldShowDaemonControls(for: .sessionOnly, state: .enabled))
        XCTAssertTrue(controller.shouldShowDaemonControls(for: .sessionOnly, state: .requiresApproval))

        let readyCap = TunElevationCapability(supportsPersistentDaemon: true, supportsSessionOnly: true, daemonState: .enabled)
        XCTAssertTrue(readyCap.isPersistentReady)
        XCTAssertFalse(readyCap.requiresInteractivePrompt(for: .persistentDaemon))
        XCTAssertTrue(readyCap.requiresInteractivePrompt(for: .sessionOnly))

        let pendingCap = TunElevationCapability(supportsPersistentDaemon: true, supportsSessionOnly: true, daemonState: .notRegistered)
        XCTAssertFalse(pendingCap.isPersistentReady)
        XCTAssertTrue(pendingCap.requiresInteractivePrompt(for: .persistentDaemon))
    }

    func testRenderLaunchDaemonPlistXmlSafety() throws {
        let defaultXml = renderLaunchDaemonPlist(spec: LaunchDaemonPlistSpec())
        XCTAssertTrue(defaultXml.contains("<key>Label</key>"))
        XCTAssertTrue(defaultXml.contains("<string>org.nexus.apple.daemon</string>"))
        XCTAssertTrue(defaultXml.contains("<key>ProgramArguments</key>"))
        XCTAssertTrue(defaultXml.contains("<key>RunAtLoad</key>"))
        XCTAssertTrue(defaultXml.contains("<key>KeepAlive</key>"))
        XCTAssertTrue(defaultXml.contains("<key>StandardOutPath</key>"))
        XCTAssertTrue(defaultXml.contains("<key>StandardErrorPath</key>"))

        let parsed = try PropertyListSerialization.propertyList(
            from: Data(defaultXml.utf8),
            options: [],
            format: nil
        ) as? [String: Any]
        let dict = try XCTUnwrap(parsed)
        XCTAssertEqual(dict["Label"] as? String, "org.nexus.apple.daemon")
        XCTAssertEqual(dict["RunAtLoad"] as? Bool, true)
        let args = try XCTUnwrap(dict["ProgramArguments"] as? [String])
        let dIdx = try XCTUnwrap(args.firstIndex(of: "-D"))
        let runIdx = try XCTUnwrap(args.firstIndex(of: "run"))
        let cfgIdx = try XCTUnwrap(args.firstIndex(of: "--config"))
        XCTAssertEqual(dIdx, 1)
        XCTAssertLessThan(dIdx + 1, runIdx)
        XCTAssertEqual(runIdx + 1, cfgIdx)
        XCTAssertEqual(args[0], AppleStoragePaths.macOSPrivilegedBinaryPath)
        XCTAssertEqual(args[dIdx + 1], "/Library/Application Support/NexusDesktop")

        let injectedSpec = LaunchDaemonPlistSpec(
            label: "org.nexus.<evil>&\"'daemon",
            binaryPath: "/tmp/a&b<c>/nexus",
            configPath: "/tmp/x\"y'z</string><key>Injected</key><string>/c.kdl",
            dataDirectory: "/tmp/data\0null",
            workingDirectory: "/tmp/work<&>",
            runAtLoad: false,
            keepAliveOnCrash: false
        )
        let safeXml = renderLaunchDaemonPlist(spec: injectedSpec)
        XCTAssertFalse(safeXml.contains("<key>Injected</key>"))
        XCTAssertFalse(safeXml.contains("<evil>"))
        XCTAssertFalse(safeXml.contains("\0"))

        let safeParsed = try PropertyListSerialization.propertyList(
            from: Data(safeXml.utf8),
            options: [],
            format: nil
        ) as? [String: Any]
        let safeDict = try XCTUnwrap(safeParsed)
        XCTAssertNil(safeDict["Injected"])
        XCTAssertEqual(safeDict["Label"] as? String, "org.nexus.<evil>&\"'daemon")
        XCTAssertEqual(safeDict["RunAtLoad"] as? Bool, false)
        XCTAssertEqual(safeDict["KeepAlive"] as? Bool, false)
        let safeArgs = try XCTUnwrap(safeDict["ProgramArguments"] as? [String])
        XCTAssertEqual(
            safeArgs,
            [
                "/tmp/a&b<c>/nexus",
                "-D",
                "/tmp/datanull",
                "run",
                "--config",
                "/tmp/x\"y'z</string><key>Injected</key><string>/c.kdl",
            ]
        )
    }

    func testPosixShellAndAppleScriptEscapingAgainstInjection() throws {
        XCTAssertEqual(quotePosixShellArg("/usr/local/bin/nexus"), "'/usr/local/bin/nexus'")
        XCTAssertEqual(quotePosixShellArg(""), "''")

        let payload = "a'b\"c\\d$(touch /tmp/pwn)`id`\nrm -rf /\0"
        let quoted = quotePosixShellArg(payload)
        XCTAssertTrue(quoted.hasPrefix("'"))
        XCTAssertTrue(quoted.hasSuffix("'"))
        XCTAssertTrue(quoted.contains(#"a'\''b"#))
        XCTAssertFalse(quoted.contains("\0"))

        let asEscaped = PrivilegedDaemonController.escapeAppleScriptString(payload)
        XCTAssertTrue(asEscaped.contains(#"\""#))
        XCTAssertTrue(asEscaped.contains(#"\\"#))
        XCTAssertTrue(asEscaped.contains(#"\n"#))
        XCTAssertFalse(asEscaped.contains("\n"))
        XCTAssertFalse(asEscaped.contains("\r"))
        XCTAssertFalse(asEscaped.contains("\0"))

        let script = try buildSessionElevationAppleScript(
            binaryPath: "/tmp/bin'\"\\$(id)`whoami`/nexus",
            configPath: "/tmp/dir with spaces/c'\"$(uname).kdl",
            workingDirectory: "/tmp/work'\"\\`id`"
        )
        XCTAssertTrue(script.hasPrefix("do shell script \""))
        XCTAssertTrue(script.hasSuffix("\" with administrator privileges"))
        XCTAssertFalse(script.contains("\n"))
        XCTAssertFalse(script.contains("\r"))
        XCTAssertTrue(script.contains(#"'\\''"#))
        XCTAssertTrue(script.contains(#"\""#))
        let dRange = try XCTUnwrap(script.range(of: " -D "))
        let runRange = try XCTUnwrap(script.range(of: " run --config "))
        XCTAssertLessThan(dRange.lowerBound, runRange.lowerBound)

        XCTAssertThrowsError(try buildSessionElevationAppleScript(binaryPath: "/tmp/nexus\nrm -rf /", configPath: "/tmp/c.kdl"))
        XCTAssertThrowsError(try buildSessionElevationAppleScript(binaryPath: "/tmp/nexus", configPath: "/tmp/c.kdl\rid"))
        XCTAssertThrowsError(try buildSessionElevationAppleScript(binaryPath: "/tmp/nexus", configPath: "/tmp/c.kdl", workingDirectory: "/tmp/w\0x"))
        XCTAssertThrowsError(try buildSessionElevationAppleScript(binaryPath: "./nexus", configPath: "/tmp/c.kdl"))
        XCTAssertThrowsError(try buildSessionElevationAppleScript(binaryPath: "/tmp/nexus", configPath: ""))
    }
}
