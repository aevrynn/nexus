import Foundation
import XCTest
@testable import NexusCoreBridge
#if canImport(NetworkExtension)
import NetworkExtension
#endif

/// Thread-safe `URLProtocol` stub keyed by unique host so parallel XCTest runs stay fully isolated.
private final class MockControlURLProtocol: URLProtocol, @unchecked Sendable {
    typealias Handler = @Sendable (URLRequest) throws -> (Int, [String: String], Data)

    /// Concurrency invariant: all mutable accesses to `handlers` are guarded by `lock`.
    private static let lock = NSLock()
    nonisolated(unsafe) private static var handlers: [String: Handler] = [:]

    static func register(host: String, handler: @escaping Handler) {
        lock.withLock { handlers[host] = handler }
    }

    static func unregister(host: String) {
        lock.withLock { _ = handlers.removeValue(forKey: host) }
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url, let host = url.host else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        let handler = Self.lock.withLock { Self.handlers[host] }
        guard let handler else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotFindHost))
            return
        }
        do {
            let (status, headers, body) = try handler(request)
            let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            if !body.isEmpty {
                client?.urlProtocol(self, didLoad: body)
            }
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

final class HttpControlClientExtrasTests: XCTestCase {
    private static func assertSendable<T: Sendable>(_: T.Type) {}

    private func makeMockClient(
        bearerToken: String? = "test-secret-token-1234",
        handler: @escaping MockControlURLProtocol.Handler
    ) -> (client: HttpControlClient, host: String) {
        let host = "mock-\(UUID().uuidString.lowercased()).nexus.test"
        MockControlURLProtocol.register(host: host, handler: handler)
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [MockControlURLProtocol.self]
        let url = URL(string: "http://\(host):9090")!
        let client = HttpControlClient(baseURL: url, bearerToken: bearerToken, timeoutSeconds: 5.0, sessionConfiguration: cfg)
        return (client, host)
    }

    func testSendableConformancesAndPureDecoders() throws {
        Self.assertSendable(RuleMetric.self)
        Self.assertSendable(DnsQueryAnswer.self)
        Self.assertSendable(DnsQueryResponse.self)
        Self.assertSendable(FakeIpFlushResult.self)
        Self.assertSendable(OutboundProbeResult.self)
        Self.assertSendable(ControlModeSnapshot.self)
        Self.assertSendable(StatusSnapshot.self)
        Self.assertSendable(ComponentHealthSnapshot.self)
        Self.assertSendable(RuntimeComponentsSnapshot.self)
        Self.assertSendable(HealthSnapshot.self)
        Self.assertSendable(ReloadOperationResult.self)
        Self.assertSendable(ControlEventItem.self)
        Self.assertSendable(ControlEventsSnapshot.self)
        Self.assertSendable(AppleTunnelHttpProxyConfig.self)
        Self.assertSendable(HttpControlClient.self)

        let rulesJSON = Data(#"{"rules":[{"index":1,"type":"domain-suffix","action":"outbound","target":"grp_proxy","target_display_name":"代理","summary":"example.com"},{"index":2,"type":"ip-cidr","action":"outbound","target":"direct","summary":"10.0.0.0/8"}]}"#.utf8)
        let rules = try HttpControlClient.decodeRules(rulesJSON)
        XCTAssertEqual(rules.count, 2)
        XCTAssertEqual(rules[0].index, 1)
        XCTAssertEqual(rules[0].target, "grp_proxy")
        XCTAssertEqual(rules[0].targetDisplayName, "代理")
        XCTAssertEqual(rules[0].targetDisplayTitle, "代理")
        XCTAssertEqual(rules[1].targetDisplayTitle, "direct")
        XCTAssertEqual(rules[1].summary, "10.0.0.0/8")

        // Display name decoding with tag fallback across groups, members, connections, and mode.
        let groupsDisplayJSON = Data(#"{"groups":[{"name":"grp_hk","display_name":"香港策略","mode":"selector","selected":"ob_hk_1","selected_display_name":"香港 01","override":true,"members":[{"name":"ob_hk_1","display_name":"香港 01","state":"up","latency_ms":25},{"name":"ob_hk_2","state":"up","latency_ms":40}]}]}"#.utf8)
        let displayGroups = try HttpControlClient.decodeOutbounds(groupsDisplayJSON)
        XCTAssertEqual(displayGroups[0].displayTitle, "香港策略")
        XCTAssertEqual(displayGroups[0].activeDisplayTitle, "香港 01")
        XCTAssertEqual(displayGroups[0].members[0].displayTitle, "香港 01")
        XCTAssertEqual(displayGroups[0].members[1].displayTitle, "ob_hk_2")

        let modeDisplay = try HttpControlClient.decodeMode(Data(#"{"mode":"global","outbound":"ob_hk_1","outbound_display_name":"香港 01"}"#.utf8))
        XCTAssertEqual(modeDisplay.outboundDisplayTitle, "香港 01")
        XCTAssertEqual(ControlModeSnapshot(mode: "global", outbound: "proxy").outboundDisplayTitle, "proxy")

        let connDisplay = try HttpControlClient.decodeConnectionDetail(Data(#"{"id":"9","protocol":"tcp","path":"proxy","outbound":"ob_hk_1","outbound_display_name":"香港 01","destination_port":443}"#.utf8))
        XCTAssertEqual(connDisplay.outboundDisplayTitle, "香港 01")

        let dnsJSON = Data(#"{"name":"example.com","type":"A","rcode":0,"elapsed_ms":14,"answers":[{"name":"example.com","type":"A","ttl":300,"data":"93.184.216.34"}]}"#.utf8)
        let dns = try HttpControlClient.decodeDnsQuery(dnsJSON)
        XCTAssertEqual(dns.rcode, 0)
        XCTAssertEqual(dns.rcodeName, "NOERROR")
        XCTAssertEqual(dns.elapsedMs, 14)
        XCTAssertEqual(dns.answers.count, 1)
        XCTAssertEqual(dns.answers[0].data, "93.184.216.34")

        let negativeJSON = Data(#"{"name":"absent.example","type":"AAAA","rcode":3,"elapsed_ms":9,"answers":[]}"#.utf8)
        let negative = try HttpControlClient.decodeDnsQuery(negativeJSON)
        XCTAssertEqual(negative.rcodeName, "NXDOMAIN")
        XCTAssertTrue(negative.answers.isEmpty)

        // HTTP waits for a DNS result. An internal pending status has no response code.
        let pendingJSON = Data(#"{"id":9,"name":"slow.example","type":"AAAA","state":"pending"}"#.utf8)
        XCTAssertThrowsError(try HttpControlClient.decodeDnsQuery(pendingJSON)) { error in
            guard case DecodingError.keyNotFound(let key, _) = error else {
                return XCTFail("Expected a missing DNS response code, got \(error)")
            }
            XCTAssertEqual(key.stringValue, "rcode")
        }

        let probeJSON = Data(#"{"outbound":"hk-1","resolved_outbound":"hk-1","state":"up","latency_ms":42,"status_code":204,"url":"https://www.gstatic.com/generate_204"}"#.utf8)
        let probe = try HttpControlClient.decodeOutboundProbe(probeJSON)
        XCTAssertEqual(probe.outbound, "hk-1")
        XCTAssertEqual(probe.latencyMs, 42)
        XCTAssertEqual(probe.statusCode, 204)

        let nullProbeJSON = Data(#"{"outbound":"jp-down","resolved_outbound":"jp-down","state":"down","latency_ms":null,"url":"https://www.gstatic.com/generate_204"}"#.utf8)
        let nullProbe = try HttpControlClient.decodeOutboundProbe(nullProbeJSON)
        XCTAssertEqual(nullProbe.state, "down")
        XCTAssertNil(nullProbe.latencyMs)

        let statusJSON = Data(#"{"instance":"apple-1","state":"running","workers":4,"listeners":2,"control_generation":"9","active_sessions":7,"upload_bytes_total":"4096","download_bytes_total":"16384"}"#.utf8)
        let status = try HttpControlClient.decodeStatus(statusJSON)
        XCTAssertEqual(status.workers, 4)
        XCTAssertEqual(status.controlGeneration, 9)
        XCTAssertEqual(status.downloadBytesTotal, 16384)

        // Core live log JSON emits canonical "event".
        let liveLogEntry = try JSONDecoder().decode(
            LogRingEntry.self,
            from: Data(#"{"seq":"21","level":"info","domain":"net","event":107,"message":"connected"}"#.utf8)
        )
        XCTAssertEqual(liveLogEntry.eventCode, 107)

        // Manual selection allowed only on selector/select/url-test (not fallback/load-balance).
        XCTAssertTrue(OutboundGroupSnapshot(tag: "g1", mode: "selector", active: "a").supportsManualSelection)
        XCTAssertTrue(OutboundGroupSnapshot(tag: "g2", mode: "url-test", active: "a").supportsManualSelection)
        XCTAssertFalse(OutboundGroupSnapshot(tag: "g3", mode: "fallback", active: "a").supportsManualSelection)
        XCTAssertFalse(OutboundGroupSnapshot(tag: "g4", mode: "load-balance", active: "a").supportsManualSelection)
    }

    func testHttpControlRoutesAndBearerAuthorization() async throws {
        let (client, host) = makeMockClient(bearerToken: "bearer-control-token") { req in
            guard req.value(forHTTPHeaderField: "Authorization") == "Bearer bearer-control-token" else {
                return (401, ["Content-Type": "application/json"], Data(#"{"error":"unauthorized"}"#.utf8))
            }
            let path = req.url?.path(percentEncoded: true) ?? ""
            let query = req.url?.query(percentEncoded: true) ?? ""
            switch (req.httpMethod ?? "GET", path) {
            case ("GET", "/v1/groups"):
                return (200, [:], Data(#"{"groups":[{"name":"proxy","display_name":"代理","mode":"selector","selected":"ob_1","selected_display_name":"香港 01","members":[{"name":"ob_1","display_name":"香港 01","state":"up","latency_ms":22}]}]}"#.utf8))
            case ("GET", "/v1/rules"):
                return (200, [:], Data(#"{"rules":[{"index":1,"type":"domain","action":"outbound","target":"proxy","summary":"github.com"}]}"#.utf8))
            case ("GET", "/v1/dns/query"):
                XCTAssertTrue(query.contains("name=example.com"))
                XCTAssertTrue(query.contains("type=AAAA"))
                XCTAssertTrue(query.contains("server=remote"))
                return (200, [:], Data(#"{"name":"example.com","type":"AAAA","rcode":0,"elapsed_ms":9,"answers":[{"name":"example.com","type":"AAAA","ttl":120,"data":"2606:2800:220:1::1"}]}"#.utf8))
            case ("POST", "/v1/cache/fakeip/flush"):
                return (200, [:], Data(#"{"flushed":17,"fakeip":true}"#.utf8))
            case ("POST", "/v1/state/clear-cache"):
                XCTAssertTrue(query.contains("scope=dns"))
                return (200, [:], Data(#"{"target":"dns","cleared":true,"detail":"ok"}"#.utf8))
            case ("POST", "/v1/outbounds/HK%20Node/probe"):
                return (200, [:], Data(#"{"outbound":"HK Node","resolved_outbound":"HK Node","state":"up","latency_ms":27,"status_code":204,"url":"https://www.gstatic.com/generate_204"}"#.utf8))
            case ("POST", "/v1/log-level"):
                return (200, [:], Data(#"{"domain":"dns","level":"debug"}"#.utf8))
            case ("PUT", "/v1/mode"):
                return (200, [:], Data(#"{"mode":"global","outbound":"proxy"}"#.utf8))
            case ("GET", "/v1/events"):
                return (200, [:], Data(#"{"instance":"i1","next":5,"latest":5,"gap":false,"events":[{"id":4,"event":"reload","control_generation":2}]}"#.utf8))
            default:
                return (404, [:], Data("not found: \(path)".utf8))
            }
        }
        defer { MockControlURLProtocol.unregister(host: host) }

        let fetchedGroups = try await client.groups()
        XCTAssertEqual(fetchedGroups.count, 1)
        XCTAssertEqual(fetchedGroups[0].displayTitle, "代理")
        XCTAssertEqual(fetchedGroups[0].activeDisplayTitle, "香港 01")

        let rules = try await client.fetchRules()
        XCTAssertEqual(rules.count, 1)
        XCTAssertEqual(rules[0].summary, "github.com")

        let dns = try await client.queryDns(name: "example.com", type: "aaaa", server: "remote")
        XCTAssertEqual(dns.rcodeName, "NOERROR")
        XCTAssertEqual(dns.answers.first?.data, "2606:2800:220:1::1")

        let flushed = try await client.flushFakeIpCache()
        XCTAssertEqual(flushed, FakeIpFlushResult(flushed: 17, fakeip: true))

        try await client.clearCache(scope: "dns")

        let probe = try await client.probeOutbound(tag: "HK Node", timeoutMs: 3000, mode: "http")
        XCTAssertEqual(probe.outbound, "HK Node")
        XCTAssertEqual(probe.latencyMs, 27)

        try await client.setLogLevel(domain: "dns", level: "debug")

        let mode = try await client.setMode("global", outbound: "proxy")
        XCTAssertEqual(mode, ControlModeSnapshot(mode: "global", outbound: "proxy"))

        let events = try await client.fetchEvents(cursor: 0)
        XCTAssertEqual(events.next, 5)
        XCTAssertEqual(events.events.first?.event, "reload")
    }

    func testTunnelSettingsBuilderWiresOptionalNEProxySettings() throws {
        // Parsing IPv4, IPv6, and invalid listen strings.
        let v4 = AppleTunnelHttpProxyConfig.parseHostPort("127.0.0.1:7890")
        XCTAssertEqual(v4?.host, "127.0.0.1")
        XCTAssertEqual(v4?.port, 7890)

        let v6 = AppleTunnelHttpProxyConfig.parseHostPort("[::1]:7891")
        XCTAssertEqual(v6?.host, "::1")
        XCTAssertEqual(v6?.port, 7891)

        XCTAssertNil(AppleTunnelHttpProxyConfig.parseHostPort("invalid-listen"))
        XCTAssertNil(AppleTunnelHttpProxyConfig.parseHostPort("127.0.0.1:0"))

        // Disabled by default in AppleHostConfig.
        var hostCfg = AppleHostConfig()
        XCTAssertNil(AppleTunnelHttpProxyConfig.fromHostConfig(hostCfg))

        hostCfg.desktop.tunHttpProxyEnabled = true
        hostCfg.desktop.mixedListen = "127.0.0.1:7890"
        hostCfg.desktop.tunHttpProxyBypass = ["localhost", "*.corp.lan"]
        let derived = try XCTUnwrap(AppleTunnelHttpProxyConfig.fromHostConfig(hostCfg))
        XCTAssertTrue(derived.isEffective)
        XCTAssertEqual(derived.host, "127.0.0.1")
        XCTAssertEqual(derived.port, 7890)
        XCTAssertEqual(derived.effectiveBypassDomains, ["localhost", "*.corp.lan"])

        let inactiveProxy = AppleTunnelHttpProxyConfig(enabled: false, host: "127.0.0.1", port: 7890)
        XCTAssertFalse(inactiveProxy.isEffective)

        #if canImport(NetworkExtension)
        let plainSettings = TunnelSettingsBuilder.build(from: AppleTunnelProfile())
        XCTAssertNil(plainSettings.proxySettings)

        let proxyProfile = AppleTunnelProfile(httpProxy: derived)
        let proxySettings = TunnelSettingsBuilder.build(from: proxyProfile)
        let neProxy = try XCTUnwrap(proxySettings.proxySettings)
        XCTAssertTrue(neProxy.httpEnabled)
        XCTAssertTrue(neProxy.httpsEnabled)
        XCTAssertEqual(neProxy.httpServer?.address, "127.0.0.1")
        XCTAssertEqual(neProxy.httpServer?.port, 7890)
        XCTAssertEqual(neProxy.httpsServer?.address, "127.0.0.1")
        XCTAssertEqual(neProxy.httpsServer?.port, 7890)
        XCTAssertTrue(neProxy.excludeSimpleHostnames)
        XCTAssertEqual(neProxy.exceptionList, ["localhost", "*.corp.lan"])
        #endif
    }

    func testWorkspaceCanonicalSnakeCaseParityRoundTrip() throws {
        let ob = WorkspaceOutbound(
            id: "ob_edge",
            name: "Edge-Node",
            kind: .protocol,
            node: WorkspaceNodeConfig(
                protocolName: "vless",
                server: "edge.example.com",
                port: 443,
                tls: WorkspaceTlsConfig(
                    enabled: true,
                    sni: "edge.example.com",
                    echMode: "dns",
                    echQueryServerName: "dns.example.com",
                    fragment: true,
                    recordFragment: true
                ),
                transport: WorkspaceTransportConfig(
                    type: "websocket",
                    path: "/ws",
                    maxEarlyData: 2048,
                    earlyDataHeaderName: "Sec-WebSocket-Protocol",
                    grpcIdleTimeoutMs: 15_000,
                    grpcPingTimeoutMs: 5_000,
                    grpcPermitWithoutStream: true
                ),
                multiplex: WorkspaceMultiplexConfig(enabled: true, protocolName: "h2mux", maxConnections: 4)
            )
        )
        let grp = WorkspaceGroup(
            id: "grp_edge",
            name: "Edge-Group",
            mode: "url-test",
            staticMembers: ["ob_edge"],
            interruptExistConnections: true
        )
        let doc = WorkspaceDocument(
            revision: 3,
            outbounds: [ob],
            groups: [WorkspaceGroup.canonicalProxy(), grp],
            routingSchemes: [
                WorkspaceRoutingScheme(
                    id: "rs_edge",
                    name: "EdgeRoute",
                    domainStrategy: "ip-if-non-match",
                    defaultTarget: "grp_edge"
                ),
            ],
            dns: WorkspaceDnsConfig(
                mode: "simple",
                simple: WorkspaceSimpleDnsConfig(remoteDetourTarget: "grp_edge")
            )
        )
        let json = try doc.encodeCanonicalJSON(pretty: false)
        XCTAssertTrue(json.contains("\"schema_version\":2"))
        XCTAssertTrue(json.contains("\"interrupt_exist_connections\":true"))
        XCTAssertTrue(json.contains("\"remote_detour_target\":\"grp_edge\""))
        XCTAssertTrue(json.contains("\"ech_query_server_name\":\"dns.example.com\""))
        XCTAssertTrue(json.contains("\"fragment\":true"))
        XCTAssertTrue(json.contains("\"record_fragment\":true"))
        XCTAssertTrue(json.contains("\"max_early_data\":2048"))
        XCTAssertTrue(json.contains("\"early_data_header_name\":\"Sec-WebSocket-Protocol\""))
        XCTAssertTrue(json.contains("\"grpc_idle_timeout_ms\":15000"))
        XCTAssertTrue(json.contains("\"grpc_ping_timeout_ms\":5000"))
        XCTAssertTrue(json.contains("\"grpc_permit_without_stream\":true"))
        XCTAssertTrue(json.contains("\"protocol\":\"h2mux\""))
        let decoded = try WorkspaceDocument.decodeCanonicalJSON(json)
        XCTAssertEqual(decoded, doc)

        let hostJSON = try AppleHostConfig(platform: .desktopMacOS, autoDetectInterface: true, findProcess: true).encodeCoreCanonicalJSON(pretty: false)
        XCTAssertTrue(hostJSON.contains("\"schema_version\":2"))
        XCTAssertTrue(hostJSON.contains("\"auto_detect_interface\":true"))
        XCTAssertTrue(hostJSON.contains("\"find_process\":true"))
        XCTAssertTrue(hostJSON.contains("\"max_emitted_outbounds\":2048"))
        XCTAssertTrue(hostJSON.contains("\"inbounds\""))
        XCTAssertTrue(hostJSON.contains("\"mixed-in\""))
        let iosCoreHostJSON = try AppleHostConfig(platform: .iOS).encodeCoreCanonicalJSON(pretty: false)
        XCTAssertTrue(iosCoreHostJSON.contains("\"tun-in\""))
        XCTAssertTrue(iosCoreHostJSON.contains("\"device_mode\":\"bridge\""))
    }

    func testHealthStatusAndReloadRestartRequiredContract() async throws {
        let (client, host) = makeMockClient(bearerToken: "health-token") { req in
            let path = req.url?.path(percentEncoded: true) ?? ""
            switch (req.httpMethod ?? "GET", path) {
            case ("GET", "/v1/health"):
                return (503, [:], Data(#"{"status":"degraded","instance":"mac","restart_required":true,"restart_reasons":["listeners","dns"],"components":{"listeners":{"state":"running","healthy":true,"count":2},"dns":{"state":"error","healthy":false,"count":0,"detail":"bind-failed"},"tun":{"state":"disabled","healthy":true,"count":0}}}"#.utf8))
            case ("GET", "/v1/status"):
                return (200, [:], Data(#"{"instance":"mac","state":"running","workers":2,"listeners":2,"control_generation":"7","active_sessions":3,"upload_bytes_total":"512","download_bytes_total":"1024","restart_required":true,"restart_reasons":["tun"],"components":{"listeners":{"state":"running","healthy":true,"count":2},"dns":{"state":"running","healthy":true,"count":1},"tun":{"state":"degraded","healthy":false,"count":0,"detail":"utun-down"}}}"#.utf8))
            case ("POST", "/v1/reload"):
                return (409, [:], Data(#"{"state":"restart_required","operation_id":14,"restart_required":true,"restart_reasons":["listeners","tun"],"detail":"restart required"}"#.utf8))
            default:
                return (404, [:], Data())
            }
        }
        defer { MockControlURLProtocol.unregister(host: host) }

        let health = try await client.healthSnapshot()
        XCTAssertFalse(health.isHealthy)
        XCTAssertTrue(health.restartRequired)
        XCTAssertEqual(health.restartReasons, ["listeners", "dns"])
        XCTAssertFalse(health.components.dns.healthy)
        XCTAssertEqual(health.components.dns.detail, "bind-failed")

        let status = try await client.statusSnapshot()
        XCTAssertTrue(status.restartRequired)
        XCTAssertEqual(status.restartReasons, ["tun"])
        XCTAssertTrue(status.hasDegradedComponents)
        XCTAssertEqual(status.components.tun.detail, "utun-down")

        let reload = try await client.reloadDetailed()
        XCTAssertEqual(reload.state, "restart_required")
        XCTAssertEqual(reload.operationId, 14)
        XCTAssertTrue(reload.restartRequired)
        XCTAssertEqual(reload.restartReasons, ["listeners", "tun"])

        let unavailable = try HttpControlClient.decodeReload(
            Data(#"{"error":{"code":"reload-unavailable","message":"reload-unavailable"},"restart_required":true,"restart_reasons":["listeners"]}"#.utf8)
        )
        XCTAssertTrue(unavailable.restartRequired)
        XCTAssertEqual(unavailable.errorCode, "reload-unavailable")
        XCTAssertEqual(unavailable.restartReasons, ["listeners"])

        let wire = ReloadOperationResult.parseWire("NEXUS/1 OK\nid=19 state=restart-required restart-required=1 restart-reasons=dns,tun\n")
        XCTAssertTrue(wire.restartRequired)
        XCTAssertEqual(wire.operationId, 19)
        XCTAssertEqual(wire.restartReasons, ["dns", "tun"])
    }

    func testWave89SplitUdpAndWorkspaceFieldsRoundTrip() throws {
        let splitData = Data(#"{"name":"proxy","display_name":"Proxy","mode":"url-test","selected":"ob_tcp","selected_display_name":"HK TCP","selected_udp":"ob_udp","selected_udp_display_name":"JP UDP","override":false,"members":[]}"#.utf8)
        let split = try JSONDecoder().decode(OutboundGroupSnapshot.self, from: splitData)
        XCTAssertEqual(split.activeUdp, "ob_udp")
        XCTAssertEqual(split.activeUdpDisplayTitle, "JP UDP")

        let sameData = Data(#"{"name":"proxy","mode":"url-test","selected":"ob_tcp","selected_udp":"ob_tcp","override":false,"members":[]}"#.utf8)
        let same = try JSONDecoder().decode(OutboundGroupSnapshot.self, from: sameData)
        XCTAssertNil(same.activeUdpDisplayTitle)

        var node = WorkspaceNodeConfig(protocolName: "ssh", server: "198.51.100.40", port: 22, username: "ops", password: "key")
        node.extra.sshPrivateKeyPassphrase = "vault-pass"
        node.extra.sshClientVersion = "SSH-2.0-OpenSSH_9.6"
        var probe = WorkspaceGroupProbe()
        probe.expectedStatus = "200-399"
        let doc = WorkspaceDocument(
            outbounds: [WorkspaceOutbound(id: "ob_ssh", name: "SSH", node: node)],
            groups: [WorkspaceGroup(id: "grp_proxy", name: "Proxy", mode: "url-test", staticMembers: ["ob_ssh"], probe: probe)]
        )
        let json = try doc.encodeCanonicalJSON(pretty: false)
        XCTAssertTrue(json.contains("\"ssh_private_key_passphrase\":\"vault-pass\""))
        XCTAssertTrue(json.contains("\"ssh_client_version\":\"SSH-2.0-OpenSSH_9.6\""))
        XCTAssertTrue(json.contains("\"expected_status\":\"200-399\""))
        let rt = try WorkspaceDocument.decodeCanonicalJSON(json)
        XCTAssertEqual(rt.outbounds.first?.node.extra.sshPrivateKeyPassphrase, "vault-pass")
        XCTAssertEqual(rt.outbounds.first?.node.extra.sshClientVersion, "SSH-2.0-OpenSSH_9.6")
        XCTAssertEqual(rt.groups.first?.probe.expectedStatus, "200-399")
    }
}
