import Foundation
import XCTest
@testable import NexusCoreBridge

final class DisplayAndStateTests: XCTestCase {
    private static func assertSendable<T: Sendable>(_: T.Type) {}

    func testDisplayCopyMapsRawStatesModesInboundsAndErrors() {
        Self.assertSendable(OptimisticTransition<String>.self)

        XCTAssertEqual(NexusDisplayCopy.coreStateTitle("up"), "正常")
        XCTAssertEqual(NexusDisplayCopy.coreStateTitle("down"), "异常")
        XCTAssertEqual(NexusDisplayCopy.coreStateTitle("unknown"), "未测")
        XCTAssertEqual(NexusDisplayCopy.coreStateTitle("running"), "运行中")
        XCTAssertEqual(NexusDisplayCopy.coreStateTitle("stopped"), "已停止")
        XCTAssertEqual(NexusDisplayCopy.coreStateTitle("idle"), "未连接")
        XCTAssertEqual(NexusDisplayCopy.coreStateTitle("degraded"), "异常")
        XCTAssertEqual(NexusDisplayCopy.coreStateTitle("error"), "异常")

        XCTAssertEqual(NexusDisplayCopy.outboundModeTitle("rule"), "规则")
        XCTAssertEqual(NexusDisplayCopy.outboundModeTitle("global"), "全局")
        XCTAssertEqual(NexusDisplayCopy.outboundModeTitle("direct"), "直连")

        XCTAssertEqual(NexusDisplayCopy.groupModeTitle("selector"), "手动选择")
        XCTAssertEqual(NexusDisplayCopy.groupModeTitle("url-test"), "自动测速")
        XCTAssertEqual(NexusDisplayCopy.groupModeTitle("fallback"), "故障转移")
        XCTAssertEqual(NexusDisplayCopy.groupModeTitle("load-balance"), "负载均衡")

        XCTAssertEqual(NexusDisplayCopy.domainStrategyTitle("as-is"), "保持域名")
        XCTAssertEqual(NexusDisplayCopy.domainStrategyTitle("ip-if-non-match"), "未命中时解析 IP")
        XCTAssertEqual(NexusDisplayCopy.domainStrategyTitle("ip-on-demand"), "按需解析 IP")

        XCTAssertEqual(NexusDisplayCopy.dnsStrategyTitle("prefer_ipv4"), "优先 IPv4")
        XCTAssertEqual(NexusDisplayCopy.dnsStrategyTitle("prefer_ipv6"), "优先 IPv6")
        XCTAssertEqual(NexusDisplayCopy.dnsStrategyTitle("ipv4_only"), "仅 IPv4")
        XCTAssertEqual(NexusDisplayCopy.dnsStrategyTitle("ipv6_only"), "仅 IPv6")

        XCTAssertEqual(NexusDisplayCopy.redactedFieldTitle("custom_kdl"), "原始配置")
        XCTAssertEqual(NexusDisplayCopy.redactedFieldTitle("tls.client_key_pem"), "客户端私钥")
        XCTAssertEqual(NexusDisplayCopy.redactedFieldTitle("extra.ovpn_static_key_pem"), "静态密钥")
        XCTAssertEqual(NexusDisplayCopy.redactedFieldTitle("password"), "密码")

        let wifiNet = AppleNetworkSnapshot(interfaceName: "en0", interfaceIndex: 1, isExpensive: false, isConstrained: false, hasConnectivity: true)
        let tunNet = AppleNetworkSnapshot(interfaceName: "utun4", interfaceIndex: 2, isExpensive: false, isConstrained: false, hasConnectivity: true)
        let cellNet = AppleNetworkSnapshot(interfaceName: "pdp_ip0", interfaceIndex: 3, isExpensive: true, isConstrained: false, hasConnectivity: true)
        XCTAssertEqual(NexusDisplayCopy.networkTypeTitle(for: wifiNet), "Wi-Fi")
        XCTAssertEqual(NexusDisplayCopy.networkTypeTitle(for: tunNet), "可用网络")
        XCTAssertFalse(NexusDisplayCopy.networkTypeTitle(for: tunNet).contains("utun"))
        XCTAssertEqual(NexusDisplayCopy.networkTypeTitle(for: cellNet), "蜂窝")

        XCTAssertEqual(NexusDisplayCopy.connectionInboundLabel(inbound: "mixed-in", listener: 1), "mixed-in")
        XCTAssertEqual(NexusDisplayCopy.connectionInboundLabel(inbound: "", listener: 2), "入站 #2")
        XCTAssertEqual(NexusDisplayCopy.connectionInboundLabel(inbound: "", listener: 0), "本地入站")

        let authErr = NexusDisplayCopy.friendlyErrorMessage(HttpControlError.httpStatus(401, "unauthorized"))
        XCTAssertTrue(authErr.contains("钥匙串"))
        XCTAssertFalse(authErr.contains("HTTP 401"))

        let connErr = NexusDisplayCopy.friendlyErrorMessage(URLError(.cannotConnectToHost))
        XCTAssertTrue(connErr.contains("无法连接"))

        let sockConnectErr = NexusDisplayCopy.friendlyErrorMessage(ControlSocketError.connectFailed(2))
        XCTAssertEqual(sockConnectErr, "未连接服务")
        XCTAssertFalse(sockConnectErr.lowercased().contains("errno"))

        let sockIoErr = NexusDisplayCopy.friendlyErrorMessage(ControlSocketError.ioFailed(5))
        XCTAssertEqual(sockIoErr, "服务通信失败")

        let hookErr = NexusDisplayCopy.friendlyErrorMessage(WorkspaceBridgeError.hookUnavailable("composeWorkspace"))
        XCTAssertTrue(hookErr.contains("工作区组件"))
        XCTAssertTrue(hookErr.contains("重新安装"))
        XCTAssertFalse(hookErr.contains("composeWorkspace"))

        let dbErr = NexusDisplayCopy.friendlyErrorMessage(NexusDatabaseError.sqlite(code: 1, message: "SQLite error"))
        XCTAssertFalse(dbErr.lowercased().contains("sqlite"))

        let storeErr = NexusDisplayCopy.friendlyErrorMessage(WorkspaceStoreError.ioFailed("open errno=13"))
        XCTAssertFalse(storeErr.lowercased().contains("errno"))

        let schemaErr = NexusDisplayCopy.friendlyErrorMessage(WorkspaceSchemaError.invalidJSON)
        XCTAssertEqual(schemaErr, "配置格式无效")

        let shareErr = NexusDisplayCopy.friendlyErrorMessage(ShareLinkError.missingScheme)
        XCTAssertEqual(shareErr, "缺少协议头")

        let binErr = NexusDisplayCopy.friendlyErrorMessage(ApplePathValidationError.coreBinaryNotFound("/usr/local/bin/nexus"))
        XCTAssertFalse(binErr.contains("/usr/local/bin"))

        // Verify fallback display names never leak internal ID prefixes (ob_ / grp_ / sub_ / raw_).
        XCTAssertEqual(WorkspaceOutbound(id: "ob_123").displayName, "未命名出站")
        XCTAssertEqual(WorkspaceGroup(id: "grp_123").displayName, "未命名策略组")
        XCTAssertEqual(WorkspaceSubscriptionItem(id: "sub_123").displayName, "未命名订阅")
        XCTAssertEqual(WorkspaceRawConfig(id: "raw_123", name: "").displayName, "原始配置")
        XCTAssertEqual(WorkspaceDocument().targetDisplayName(for: "grp_unknown"), "未命名策略组")
        XCTAssertEqual(WorkspaceDocument().targetDisplayName(for: "ob_unknown"), "未命名出站")

        // Canonical proxy group presentation maps "proxy" / "Proxy" / default "代理" -> "默认" while preserving custom names.
        XCTAssertTrue(NexusDisplayCopy.isCanonicalProxyGroup(tag: "proxy"))
        XCTAssertTrue(NexusDisplayCopy.isCanonicalProxyGroup(tag: "grp_proxy", displayName: "Proxy"))
        XCTAssertFalse(NexusDisplayCopy.isCanonicalProxyGroup(tag: "grp_hk", displayName: "香港策略"))
        XCTAssertEqual(NexusDisplayCopy.groupDisplayTitle(tag: "proxy", displayName: nil), "默认")
        XCTAssertEqual(NexusDisplayCopy.groupDisplayTitle(tag: "proxy", displayName: "Proxy"), "默认")
        XCTAssertEqual(NexusDisplayCopy.groupDisplayTitle(tag: "proxy", displayName: "代理"), "默认")
        XCTAssertEqual(NexusDisplayCopy.groupDisplayTitle(tag: "proxy", displayName: "自定义组"), "自定义组")
        XCTAssertEqual(NexusDisplayCopy.groupDisplayTitle(tag: "grp_hk", displayName: "香港策略"), "香港策略")
        XCTAssertEqual(NexusDisplayCopy.outboundTargetDisplayTitle("Proxy"), "默认")
        XCTAssertEqual(NexusDisplayCopy.outboundTargetDisplayTitle("proxy"), "默认")
        XCTAssertEqual(NexusDisplayCopy.outboundTargetDisplayTitle("代理", fallbackTag: "grp_proxy"), "默认")
        XCTAssertEqual(NexusDisplayCopy.outboundTargetDisplayTitle("direct"), "直连")
        XCTAssertEqual(NexusDisplayCopy.outboundTargetDisplayTitle("block"), "拦截")
        XCTAssertEqual(NexusDisplayCopy.outboundTargetDisplayTitle("香港 01", fallbackTag: "ob_hk_1"), "香港 01")

        XCTAssertEqual(NexusDisplayCopy.uptimeText(seconds: 0), "00:00")
        XCTAssertEqual(NexusDisplayCopy.uptimeText(seconds: 65), "01:05")
        XCTAssertEqual(NexusDisplayCopy.uptimeText(seconds: 3661), "1:01:01")
    }

    func testOptimisticTransitionCommitsAndRollsBackDeterministically() {
        var mode = OptimisticTransition(initial: "rule")
        let (prev, gen1) = mode.begin(to: "global")
        XCTAssertEqual(prev, "rule")
        XCTAssertEqual(gen1, 1)
        XCTAssertEqual(mode.current, "global")
        XCTAssertEqual(mode.pendingFrom, "rule")

        let reverted = mode.rollback(for: gen1)
        XCTAssertEqual(reverted, "rule")
        XCTAssertEqual(mode.current, "rule")
        XCTAssertNil(mode.pendingFrom)

        // Overlapping rapid switches: stale older generation must neither commit nor roll back newer choice,
        // and if the newest also fails, rollback restores the original last-confirmed baseline ("rule").
        let (_, gen2) = mode.begin(to: "global")
        let (baseline3, gen3) = mode.begin(to: "direct")
        XCTAssertEqual(baseline3, "rule")
        XCTAssertEqual(gen3, gen2 + 1)
        XCTAssertNil(mode.rollback(for: gen2))
        XCTAssertFalse(mode.commit("global", for: gen2))
        XCTAssertEqual(mode.current, "direct")
        XCTAssertEqual(mode.rollback(for: gen3), "rule")
        XCTAssertEqual(mode.current, "rule")

        let (_, gen4) = mode.begin(to: "direct")
        XCTAssertTrue(mode.commit("direct", for: gen4))
        XCTAssertEqual(mode.current, "direct")
        XCTAssertNil(mode.pendingFrom)
        XCTAssertEqual(mode.rollback(for: gen4), "direct")
    }

    func testCompactTabNormalizerPreventsUntaggedTabStranding() {
        let compactTabs = ["overview", "proxies", "rulesDns", "connections", "settings"]
        XCTAssertEqual(
            CompactTabNormalizer.normalize(selected: "workspace", compactTabs: compactTabs, fallback: "overview"),
            "overview"
        )
        XCTAssertEqual(
            CompactTabNormalizer.normalize(selected: "logs", compactTabs: compactTabs, fallback: "overview"),
            "overview"
        )
        XCTAssertEqual(
            CompactTabNormalizer.normalize(selected: "connections", compactTabs: compactTabs, fallback: "overview"),
            "connections"
        )
    }

    func testPlatformStatusLabelsContainZeroRawSdkJargon() {
        XCTAssertEqual(AppleTunnelBackend.launchDaemonUtun.displayName, "TUN")
        for backend in AppleTunnelBackend.allCases {
            XCTAssertFalse(backend.displayName.isEmpty)
            XCTAssertFalse(backend.displayName.contains("LaunchDaemon"))
            XCTAssertFalse(backend.displayName.contains("utun"))
            XCTAssertFalse(backend.displayName.contains("隧道"))
            XCTAssertFalse(backend.displayName.contains("VPN"))
            XCTAssertFalse(backend.displayName.contains("虚拟网卡"))
        }
        for mode in TunElevationMode.allCases {
            XCTAssertFalse(mode.displayName.contains("LaunchDaemon"))
            XCTAssertFalse(mode.detailText.contains("SMAppService"))
            XCTAssertFalse(mode.detailText.contains("LaunchDaemon"))
        }
        let daemonStates: [DaemonRegistrationState] = [.enabled, .requiresApproval, .notRegistered, .unsupported]
        for state in daemonStates {
            XCTAssertFalse(state.summaryText.contains("LaunchDaemon"))
            XCTAssertFalse(state.summaryText.contains("SMAppService"))
        }
        let loginStatus = LoginItemStatus.unsupported
        XCTAssertFalse(loginStatus.summaryText.contains("SMAppService"))
    }

    func testRuntimeHealthDisplayHelpersEmbeddedRuntimeInfoAndFakeIpv6PoolValidation() async throws {
        Self.assertSendable(EmbeddedRuntimeInfo.self)
        Self.assertSendable(ComponentHealthSnapshot.self)
        Self.assertSendable(RuntimeComponentsSnapshot.self)
        Self.assertSendable(HealthSnapshot.self)
        Self.assertSendable(ReloadOperationResult.self)

        XCTAssertEqual(NexusDisplayCopy.restartReasonTitle("listeners"), "监听入站")
        XCTAssertEqual(NexusDisplayCopy.restartReasonTitle("tun"), "TUN")
        XCTAssertTrue(NexusDisplayCopy.restartRequiredSummary(reasons: ["listeners", "dns"]).contains("监听入站"))
        XCTAssertEqual(
            NexusDisplayCopy.componentStatusLabel(name: "入站", health: ComponentHealthSnapshot(state: "running", healthy: true, count: 2)),
            "入站 · 2 活跃"
        )
        XCTAssertEqual(
            NexusDisplayCopy.componentStatusLabel(name: "DNS", health: ComponentHealthSnapshot(state: "degraded", healthy: false)),
            "DNS · 异常"
        )

        // Verify EmbeddedCoreBridge decodes nexus_core_runtime_info_json (dns/tun omit count & detail)
        let hooks = EmbeddedCoreHooks(
            version: { "0.1.0" },
            runArgs: { _, _ in 0 },
            checkConfig: { _ in 0 },
            requestStop: {},
            requestReload: {},
            runtimeInfoJSON: {
                #"{"version":"0.1.0","os":"darwin","arch":"aarch64","running":true,"protect_fd":false,"tun_bridge":true,"features":"tun-inbound,dns-fakeip","restart_required":true,"restart_reasons":["listeners"],"components":{"listeners":{"state":"running","healthy":true,"count":2},"dns":{"state":"degraded","healthy":false},"tun":{"state":"running","healthy":true}}}"#
            }
        )
        let bridge = EmbeddedCoreBridge(hooks: hooks)
        let rawInfo = try await bridge.runtimeInfo()
        let info = try XCTUnwrap(rawInfo)
        XCTAssertEqual(info.os, "darwin")
        XCTAssertTrue(info.running)
        XCTAssertTrue(info.restartRequired)
        XCTAssertEqual(info.restartReasons, ["listeners"])
        XCTAssertEqual(info.components.listeners.count, 2)
        XCTAssertFalse(info.components.dns.healthy)
        XCTAssertTrue(info.hasDegradedComponents)

        // Verify FakeIP IPv6 pool validation parity with Core (fc00::/7 /7../96 & RFC 6666 100::/64 /64../96)
        for valid in ["fc00::/18", "fc00::/7", "fd00::/16", "fd12:3456::/96", "100::/64", "0100::/80", "100::/96"] {
            XCTAssertTrue(WorkspaceSimpleDnsConfig.isValidFakeIpv6Pool(valid), "Expected valid: \(valid)")
            XCTAssertTrue(WorkspaceComposerBridge.isValidFakeIpv6Pool(valid), "Expected valid via bridge: \(valid)")
        }
        for invalid in ["100::/63", "100::/97", "100::1/64", "100:1::/64", "fc00::/6", "fc00::/97", "fc00::1/18", "2001:db8::/32", "::1/128", "fe80::/64", "ff00::/8"] {
            XCTAssertFalse(WorkspaceSimpleDnsConfig.isValidFakeIpv6Pool(invalid), "Expected invalid: \(invalid)")
        }
    }

    func testEndpointsHealthReloadStatesLanguageAndHostRedaction() async throws {
        // 1. components.endpoints decoding + state-inferred health when "healthy" is omitted
        let healthJSON = """
        {"status":"degraded","components":{"listeners":{"state":"running","healthy":true,"count":1},"dns":{"state":"running","healthy":true},"tun":{"state":"running","healthy":true},"endpoints":{"state":"degraded","count":1}}}
        """
        let health = try HttpControlClient.decodeHealth(Data(healthJSON.utf8))
        XCTAssertFalse(health.components.endpoints.healthy)
        XCTAssertFalse(health.components.allHealthy)
        XCTAssertTrue(health.components.degradedSummaries.contains("端点异常"))

        // 2. /v1/endpoints decoding & OutboundMemberSnapshot protocolName ("type" / "protocol")
        let endpointsJSON = """
        {"endpoints":[{"name":"wg-home","display_name":"Home WG","type":"wireguard","state":"up","addresses":["10.7.0.2/32"]}]}
        """
        let endpoints = try HttpControlClient.decodeEndpoints(Data(endpointsJSON.utf8))
        XCTAssertEqual(endpoints.count, 1)
        XCTAssertEqual(endpoints[0].displayTitle, "Home WG")
        XCTAssertEqual(endpoints[0].kind, "wireguard")
        XCTAssertEqual(endpoints[0].state, "up")

        let memberJSON = #"{"name":"ob_1","display_name":"Tokyo","state":"up","latency_ms":42,"type":"vless"}"#
        let member = try JSONDecoder().decode(OutboundMemberSnapshot.self, from: Data(memberJSON.utf8))
        XCTAssertEqual(member.protocolName, "vless")

        // 3. ReloadOperationResult: 409 reload-busy and pending operations must not misclassify as succeeded
        let busyJSON = #"{"error":{"code":"reload-busy","message":"reload already in progress"}}"#
        let busy = try HttpControlClient.decodeReload(Data(busyJSON.utf8))
        XCTAssertTrue(busy.isBusy)
        XCTAssertTrue(busy.isFailed)
        XCTAssertFalse(busy.restartRequired)

        XCTAssertThrowsError(try HttpControlClient.decodeReload(Data(#"{"id":42}"#.utf8)))
        let pendingJSON = #"{"state":"pending","operation_id":42}"#
        let pending = try HttpControlClient.decodeReload(Data(pendingJSON.utf8))
        XCTAssertTrue(pending.isPending)
        XCTAssertEqual(pending.operationId, 42)
        XCTAssertFalse(pending.isFailed)

        // 4. Restart reason localization for expanded Core reasons
        XCTAssertEqual(NexusDisplayCopy.restartReasonTitle("endpoints"), "端点")
        XCTAssertEqual(NexusDisplayCopy.restartReasonTitle("dns-fakeip"), "DNS")
        XCTAssertEqual(NexusDisplayCopy.restartReasonTitle("certificate-provider"), "证书提供者")

        // 5. Language preference SQLite host_kv round-trip
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("nexus-lang-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let db = NexusClientDatabase(rootDirectory: tmpDir, secretVault: nil)
        defer { Task { await db.close() } }
        let initialLang = await LanguagePreferenceStore.load(from: db)
        XCTAssertEqual(initialLang, .system)
        try await LanguagePreferenceStore.save(.en, to: db)
        let reloadedLang = await LanguagePreferenceStore.load(from: db)
        XCTAssertEqual(reloadedLang, .en)
        XCTAssertTrue(reloadedLang.isEnglish)

        // 6. TUN UDP mapping/filtering canonical inbounds & password redaction for persistence
        var host = AppleHostConfig(platform: .desktopMacOS)
        host.desktop.enableTun = true
        host.desktop.tunUdpMapping = "endpoint-independent"
        host.desktop.tunUdpFiltering = "address-dependent"
        host.desktop.lanPassword = "secret-lan-password"
        let tunInbound = host.canonicalInbounds().first(where: { $0.type == "tun" })
        XCTAssertEqual(tunInbound?.udpMapping, "endpoint-independent")
        XCTAssertEqual(tunInbound?.udpFiltering, "address-dependent")
        let redacted = host.redactingPasswordsForPersistence()
        XCTAssertEqual(redacted.desktop.lanPassword, "")

        // 7. HostConfigStore keeps lanPassword out of SQLite host_kv while recovering it via secret vault
        let vault = WorkspaceSecretVault(backing: InMemorySecretBacking(), workspaceID: "test-host-lan")
        let vaultedDB = NexusClientDatabase(rootDirectory: tmpDir, fileName: "host-lan.db", secretVault: vault)
        defer { Task { await vaultedDB.close() } }
        let hostStore = HostConfigStore(rootDirectory: tmpDir, database: vaultedDB)
        _ = try await hostStore.save(host)
        let rawHostKV = try await vaultedDB.getHostKV(HostConfigStore.hostKVKey) ?? ""
        XCTAssertFalse(rawHostKV.contains("secret-lan-password"))
        let reloadedHost = try await HostConfigStore(rootDirectory: tmpDir, database: vaultedDB).loadOrInit()
        XCTAssertEqual(reloadedHost.desktop.lanPassword, "secret-lan-password")
    }
}
