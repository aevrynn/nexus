import Foundation
import XCTest
@testable import NexusCoreBridge

private actor EdgeMockWebDav {
    var exists = false
    var body = Data()
    var etag = ""
    var getStatusOverride: Int?
    var lastPutIfMatch: String?
    var lastPutIfNoneMatch: String?

    func configure(exists: Bool, body: String = "", etag: String = "", getStatusOverride: Int? = nil) {
        self.exists = exists
        self.body = Data(body.utf8)
        self.etag = etag
        self.getStatusOverride = getStatusOverride
    }

    func handle(_ req: URLRequest) -> (Data, HTTPURLResponse) {
        let url = req.url ?? URL(string: "http://127.0.0.1:8080/")!
        let method = req.httpMethod ?? "GET"
        func respond(_ code: Int, data: Data = Data(), headers: [String: String] = [:]) -> (Data, HTTPURLResponse) {
            (data, HTTPURLResponse(url: url, statusCode: code, httpVersion: "HTTP/1.1", headerFields: headers)!)
        }

        switch method {
        case "MKCOL":
            return respond(201)
        case "HEAD":
            guard exists else { return respond(404) }
            let hdrs = etag.isEmpty ? [:] : ["ETag": etag]
            return respond(200, headers: hdrs)
        case "GET":
            if let override = getStatusOverride { return respond(override) }
            guard exists else { return respond(404) }
            let hdrs = etag.isEmpty ? [:] : ["ETag": etag]
            return respond(200, data: body, headers: hdrs)
        case "PUT":
            lastPutIfMatch = req.value(forHTTPHeaderField: "If-Match")
            lastPutIfNoneMatch = req.value(forHTTPHeaderField: "If-None-Match")
            if lastPutIfNoneMatch == "*" && exists {
                return respond(412)
            }
            if let m = lastPutIfMatch, (!exists || m != etag) {
                return respond(412)
            }
            exists = true
            body = req.httpBody ?? Data()
            etag = "\"created-etag\""
            return respond(201, headers: ["ETag": etag])
        default:
            return respond(405)
        }
    }
}

final class WorkspaceEdgeCaseTests: XCTestCase {
    private func makeEnvelope(revision: Int64, device: String = "iPad") -> String {
        #"{"format":"nexus-sync-v1","kdf":"scrypt","kdf_n":32768,"kdf_r":8,"kdf_p":1,"aead":"xchacha20-poly1305","salt_b64":"AAAA","nonce_b64":"BBBB","revision":\#(revision),"updated_at_ms":1700000000000,"device_label":"\#(device)","plaintext_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","ciphertext_b64":"CCCC"}"#
    }

    func testWebDavFailClosedMetadataIfNoneMatchCreateAndETaglessDivergence() async throws {
        let env7 = makeEnvelope(revision: 7, device: "iPad")
        let hooks = EmbeddedCoreHooks(
            version: { "0.2.0" },
            runArgs: { _, _ in 0 },
            checkConfig: { _ in 0 },
            requestStop: {},
            requestReload: {},
            sealSync: { _, _, _, _ in
                let esc = env7.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
                return (0, #"{"ok":true,"revision":7,"updated_at_ms":1700000000000,"envelope_sha256":"aa","warnings":[],"errors":[],"envelope_json":"\#(esc)"}"#, "")
            },
            openSync: { _, _, _ in
                (0, #"{"ok":true,"revision":7,"updated_at_ms":1700000000000,"device_label":"iPad","warnings":[],"errors":[],"workspace_json":"{\"schema_version\":2,\"revision\":7}"}"#, "")
            }
        )
        let bridge = WorkspaceComposerBridge(hooks: hooks)
        let server = EdgeMockWebDav()
        let dav = WebDavSyncClient { req in await server.handle(req) }

        XCTAssertThrowsError(try WebDavSyncClient.resolveRemoteFileURL(config: WebDavSyncConfig(endpointURL: "https://dav.example.com/nexus/", remoteFileName: ".")))

        // ETag-less server where remote GET fails MUST fail closed with .conflict.
        await server.configure(exists: true, body: "corrupt-not-json", etag: "", getStatusOverride: 500)
        let staleCfg = WebDavSyncConfig(endpointURL: "http://127.0.0.1:8080/nexus/", username: "u", lastSyncedETag: "", lastSyncedRevision: 5)
        let failClosed = try await dav.pushEncryptedWorkspace(
            workspace: WorkspaceDocument(revision: 6),
            config: staleCfg,
            webDavPassword: "p",
            syncPassphrase: "pass",
            bridge: bridge
        )
        XCTAssertEqual(failClosed, .conflict(remoteRevision: 0, remoteDevice: "", remoteETag: ""))

        // Remote deleted -> !probe.exists sends If-None-Match: * (NOT If-Match!).
        await server.configure(exists: false)
        let recreatedCfg = WebDavSyncConfig(endpointURL: "http://127.0.0.1:8080/nexus/", username: "u", lastSyncedETag: "\"deleted-old\"", lastSyncedRevision: 5)
        let created = try await dav.pushEncryptedWorkspace(
            workspace: WorkspaceDocument(revision: 6),
            config: recreatedCfg,
            webDavPassword: "p",
            syncPassphrase: "pass",
            bridge: bridge
        )
        XCTAssertEqual(created, .pushed(revision: 7, etag: "\"created-etag\""))
        let sentIfNoneMatch = await server.lastPutIfNoneMatch
        let sentIfMatch = await server.lastPutIfMatch
        XCTAssertEqual(sentIfNoneMatch, "*")
        XCTAssertNil(sentIfMatch)

        // ETag-less pull 3-way divergence (base=r5, local=r6, remote=r7) MUST report .conflict.
        await server.configure(exists: true, body: env7, etag: "")
        let etaglessPull = try await dav.pullEncryptedWorkspace(
            localWorkspace: WorkspaceDocument(revision: 6),
            config: WebDavSyncConfig(endpointURL: "http://127.0.0.1:8080/nexus/", username: "u", lastSyncedETag: "", lastSyncedRevision: 5),
            webDavPassword: "p",
            syncPassphrase: "pass",
            bridge: bridge
        )
        XCTAssertEqual(etaglessPull, .conflict(remoteRevision: 7, remoteDevice: "iPad", remoteETag: ""))
    }

    func testComposerBridgeFailClosedOnNonZeroExitCodes() async throws {
        let env = makeEnvelope(revision: 2)
        let hooks = EmbeddedCoreHooks(
            version: { "0.2.0" },
            runArgs: { _, _ in 0 },
            checkConfig: { _ in 0 },
            requestStop: {},
            requestReload: {},
            refreshSubscription: { _, _, _, _, _ in (-2, #"{"ok":true,"workspace_json":"{}"}"#, "refresh rc=-2") },
            composeRawKdlOverride: { _, _, _, _, _, _ in (-2, #"{"ok":true,"kdl":""}"#, "raw rc=-2") },
            exportShare: { _, _ in (-2, #"{"ok":true,"uri":"nexus://share/v1/abc","exported_count":1,"warnings":[],"errors":[]}"#, "forced failure") },
            importShare: { _, _, _ in (-2, #"{"ok":false,"imported_ids":[],"warnings":[],"errors":[],"workspace_json":""}"#, "empty errors") },
            sealSync: { _, _, _, _ in (-1, #"{"ok":true,"revision":1,"updated_at_ms":0,"envelope_sha256":"","warnings":[],"errors":[],"envelope_json":"{}"}"#, "seal rc=-1") },
            openSync: { _, _, _ in (-1, #"{"ok":true,"revision":1,"updated_at_ms":0,"device_label":"","warnings":[],"errors":[],"workspace_json":"{}"}"#, "open rc=-1") }
        )
        let bridge = WorkspaceComposerBridge(hooks: hooks)
        let ws = WorkspaceDocument(outbounds: [WorkspaceOutbound(id: "ob_1", name: "N1", node: WorkspaceNodeConfig(server: "1.1.1.1"))])

        do {
            _ = try await bridge.exportShare(workspace: ws, entityIDs: ["ob_1"])
            XCTFail("Expected coreRejected")
        } catch WorkspaceBridgeError.coreRejected(let code, _) {
            XCTAssertEqual(code, -2)
        }
        do {
            _ = try await bridge.importShare(workspace: ws, uri: "nexus://share/v1/abc")
            XCTFail("Expected coreRejected")
        } catch WorkspaceBridgeError.coreRejected(let code, _) {
            XCTAssertEqual(code, -2)
        }
        do {
            _ = try await bridge.refreshSubscription(workspace: ws, subscriptionID: "s1", payload: "")
            XCTFail("Expected coreRejected")
        } catch WorkspaceBridgeError.coreRejected(let code, _) {
            XCTAssertEqual(code, -2)
        }
        do {
            _ = try await bridge.composeRawKdlOverride(rawKdl: "", host: AppleHostConfig(), secretsDir: "/tmp/s")
            XCTFail("Expected coreRejected")
        } catch WorkspaceBridgeError.coreRejected(let code, _) {
            XCTAssertEqual(code, -2)
        }
        do {
            _ = try await bridge.sealSync(workspace: ws, passphrase: "pw", deviceLabel: "Mac")
            XCTFail("Expected coreRejected")
        } catch WorkspaceBridgeError.coreRejected(let code, _) {
            XCTAssertEqual(code, -1)
        }
        do {
            _ = try await bridge.openSync(envelopeJSON: env, passphrase: "pw")
            XCTFail("Expected coreRejected")
        } catch WorkspaceBridgeError.coreRejected(let code, _) {
            XCTAssertEqual(code, -1)
        }
    }

    func testHostAndTelemetryTolerantDecodeAndUrlSanitization() throws {
        // Minimal iOS v2 host.json without "desktop" block must decode cleanly and clamp max_emitted_outbounds.
        let minimalIOS = Data(#"{"schema_version":2,"platform":"ios","max_emitted_outbounds":4000}"#.utf8)
        let iosHost = try JSONDecoder().decode(AppleHostConfig.self, from: minimalIOS)
        XCTAssertEqual(iosHost.platform, .iOS)
        XCTAssertEqual(iosHost.schemaVersion, 2)
        XCTAssertEqual(iosHost.workers, 1)
        XCTAssertEqual(iosHost.maxEmittedOutbounds, 1024)

        let v2Mac = Data(#"{"schema_version":2,"platform":"desktop-macos","auto_detect_interface":true,"find_process":true}"#.utf8)
        let macHost = try JSONDecoder().decode(AppleHostConfig.self, from: v2Mac)
        XCTAssertEqual(macHost.schemaVersion, 2)
        XCTAssertTrue(macHost.autoDetectInterface)
        XCTAssertTrue(macHost.findProcess)
        XCTAssertEqual(macHost.maxEmittedOutbounds, 2048)

        // Explicit 0 (unbounded) must be preserved across JSON decode/encode.
        let unboundedJSON = Data(#"{"schema_version":2,"platform":"desktop-macos","max_emitted_outbounds":0}"#.utf8)
        let unboundedHost = try JSONDecoder().decode(AppleHostConfig.self, from: unboundedJSON)
        XCTAssertEqual(unboundedHost.maxEmittedOutbounds, 0)

        // Unsupported host schema_version (1 or > 2) must throw.
        let v1Host = Data(#"{"schema_version":1,"platform":"ios"}"#.utf8)
        XCTAssertThrowsError(try JSONDecoder().decode(AppleHostConfig.self, from: v1Host))
        let badHost = Data(#"{"schema_version":3,"platform":"desktop-macos"}"#.utf8)
        XCTAssertThrowsError(try JSONDecoder().decode(AppleHostConfig.self, from: badHost))

        // Partial v2 telemetry JSON decodes cleanly with sensible defaults.
        let partialTel = Data(#"{"active_profile_id":"ob_42","outbounds":{"ob_42":{"latency_ms":28}}}"#.utf8)
        let tel = try JSONDecoder().decode(TelemetryDocument.self, from: partialTel)
        XCTAssertEqual(tel.activeProfileId, "ob_42")
        XCTAssertEqual(tel.outboundMode, "rule")
        XCTAssertEqual(tel.outbounds["ob_42"]?.latencyMs, 28)
        XCTAssertEqual(tel.outbounds["ob_42"]?.uploadBytes, 0)

        // "none" transport normalization + unsafe subscription URL filtering on v2 decode.
        XCTAssertEqual(WorkspaceTransportConfig(type: "NONE").type, "")
        let subJSON = """
        {"schema_version":2,"subscriptions":[{"id":"s1","url":"javascript:alert(1)","more_urls":["https://ok.example.com/sub","data:text/plain,evil"],"auto_update_minutes":30,"usage":{"profile_title":"Plan","web_page_url":"javascript:x","support_url":"tg://resolve?domain=ok"}}]}
        """
        let subDoc = try WorkspaceDocument.decodeCanonicalJSON(subJSON)
        XCTAssertEqual(subDoc.subscriptions.first?.url, "")
        XCTAssertEqual(subDoc.subscriptions.first?.moreUrls, ["https://ok.example.com/sub"])
        XCTAssertEqual(subDoc.subscriptions.first?.usage.profileTitle, "Plan")
        let rewritten = try subDoc.encodeCanonicalJSON()
        for key in ["web_page_url", "support_url", "auto_update_minutes"] {
            XCTAssertFalse(rewritten.contains(key))
        }
    }

    func testHostInboundsLoopbackAuthGuardAndExplicitRoundTrip() throws {
        // P3A-M1: loopback listeners MUST NOT receive LAN credentials when allow_lan == false.
        let loopbackHost = AppleHostConfig(
            platform: .desktopMacOS,
            desktop: AppleDesktopHostSection(
                enableMixed: true,
                mixedListen: "127.0.0.1:7890",
                enableSocks: true,
                socksListen: "localhost:10808",
                enableHttp: true,
                httpListen: "[::1]:10809",
                allowLan: false,
                lanUsername: "lanuser",
                lanPassword: "lan-secret-password"
            )
        )
        let loopbackInbounds = loopbackHost.canonicalInbounds()
        XCTAssertEqual(loopbackInbounds.count, 3)
        for inbound in loopbackInbounds {
            XCTAssertEqual(inbound.username, "", "Loopback inbound \(inbound.tag) must not attach username")
            XCTAssertEqual(inbound.password, "", "Loopback inbound \(inbound.tag) must not attach password")
        }
        let loopbackJSON = try loopbackHost.encodeCoreCanonicalJSON(pretty: false)
        XCTAssertFalse(loopbackJSON.contains("\"username\":\"lanuser\""))
        XCTAssertFalse(loopbackJSON.contains("\"password\":\"lan-secret-password\""))

        // allow_lan == true widens loopback in Core -> credentials MUST be attached.
        var lanAllowed = loopbackHost
        lanAllowed.desktop.allowLan = true
        for inbound in lanAllowed.canonicalInbounds() {
            XCTAssertEqual(inbound.username, "lanuser")
            XCTAssertEqual(inbound.password, "lan-secret-password")
        }

        // Non-loopback listen or dedicated lan-in tag MUST attach credentials even when allow_lan == false.
        let nonLoopbackHost = AppleHostConfig(
            platform: .desktopMacOS,
            desktop: AppleDesktopHostSection(
                enableMixed: true,
                mixedListen: "0.0.0.0:7890",
                enableSocks: false,
                allowLan: false,
                secondLocalListen: "127.0.0.1:10808",
                lanListen: "0.0.0.0:7891",
                lanUsername: "lanuser",
                lanPassword: "lan-secret-password"
            )
        )
        let byTag = Dictionary(uniqueKeysWithValues: nonLoopbackHost.canonicalInbounds().map { ($0.tag, $0) })
        XCTAssertEqual(byTag["mixed-in"]?.username, "lanuser")
        XCTAssertEqual(byTag["mixed-in"]?.password, "lan-secret-password")
        XCTAssertEqual(byTag["lan-in"]?.username, "lanuser")
        XCTAssertEqual(byTag["lan-in"]?.password, "lan-secret-password")
        XCTAssertEqual(byTag["local-in-2"]?.username, "")
        XCTAssertEqual(byTag["local-in-2"]?.password, "")

        // P3A-M4: Core-valid minimal inbounds[] with omitted optional fields decode with defaults and round-trip.
        let minimalInboundsJSON = Data("""
        {
          "schema_version": 2,
          "platform": "desktop-macos",
          "inbounds": [
            {"tag": "custom-mix", "type": "mixed", "listen": "127.0.0.1:7895"},
            {"tag": "tun-in", "type": "tun", "device_mode": "bridge", "udp_mapping": "address-port-dependent", "udp_filtering": "address-dependent"}
          ]
        }
        """.utf8)
        let decodedHost = try JSONDecoder().decode(AppleHostConfig.self, from: minimalInboundsJSON)
        XCTAssertEqual(decodedHost.inbounds.count, 2)
        XCTAssertEqual(decodedHost.inbounds[0].tag, "custom-mix")
        XCTAssertTrue(decodedHost.inbounds[0].enabled)
        XCTAssertFalse(decodedHost.inbounds[0].allowLan)
        XCTAssertEqual(decodedHost.inbounds[0].mtu, 1500)
        XCTAssertTrue(decodedHost.inbounds[0].routeExcludePrivate)
        XCTAssertEqual(decodedHost.inbounds[1].deviceMode, "bridge")
        XCTAssertEqual(decodedHost.inbounds[1].udpMapping, "address-port-dependent")
        XCTAssertEqual(decodedHost.inbounds[1].udpFiltering, "address-dependent")

        let roundTrippedJSON = try decodedHost.encodeCanonicalJSON(pretty: false)
        XCTAssertFalse(roundTrippedJSON.contains(["endpoint", "independent", "nat"].joined(separator: "_")))
        XCTAssertTrue(roundTrippedJSON.contains("\"udp_mapping\":\"address-port-dependent\""))
        XCTAssertTrue(roundTrippedJSON.contains("\"udp_filtering\":\"address-dependent\""))
        let roundTrippedHost = try JSONDecoder().decode(AppleHostConfig.self, from: Data(roundTrippedJSON.utf8))
        XCTAssertEqual(roundTrippedHost.inbounds, decodedHost.inbounds)

        // Reject negative/out-of-range mtu (< 0 or > 65535), invalid listen ports, invalid udp_mapping, and missing type.
        let invalidPayloads = [
            #"{"schema_version":2,"inbounds":[{"tag":"a","type":"tun","mtu":-1}]}"#,
            #"{"schema_version":2,"inbounds":[{"tag":"a","type":"tun","mtu":70000}]}"#,
            #"{"schema_version":2,"inbounds":[{"tag":"a","type":"tun","udp_mapping":"symmetric"}]}"#,
            #"{"schema_version":2,"inbounds":[{"tag":"a","type":"tun","udp_filtering":"full-cone"}]}"#,
            #"{"schema_version":2,"inbounds":[{"tag":"a","type":"mixed","listen":"127.0.0.1:0"}]}"#,
            #"{"schema_version":2,"inbounds":[{"tag":"a","type":"mixed","listen":"127.0.0.1:65536"}]}"#,
            #"{"schema_version":2,"inbounds":[{"tag":"a","type":"mixed","listen":"127.0.0.1:abc"}]}"#,
            #"{"schema_version":2,"inbounds":[{"tag":"a","type":"mixed","listen":":7890"}]}"#,
            #"{"schema_version":2,"inbounds":[{"tag":"a","listen":"127.0.0.1:7890"}]}"#,
        ]
        for payload in invalidPayloads {
            XCTAssertThrowsError(
                try JSONDecoder().decode(AppleHostConfig.self, from: Data(payload.utf8)),
                "Expected decode failure for: \(payload)"
            )
        }

        // F1-M1: Consistent MTU normalization across init, encode, and decode (0 / legacy <68 -> 1500; invalid encode rejected).
        let zeroInitInbound = AppleHostInboundConfig(tag: "t", type: "tun", mtu: 0)
        XCTAssertEqual(zeroInitInbound.mtu, AppleHostInboundConfig.defaultMtu)
        let migratedLegacy = try JSONDecoder().decode(
            AppleHostConfig.self,
            from: Data(#"{"schema_version":2,"inbounds":[{"tag":"t0","type":"tun","mtu":0},{"tag":"t32","type":"tun","mtu":32}]}"#.utf8)
        )
        XCTAssertEqual(migratedLegacy.inbounds.map(\.mtu), [1500, 1500])

        var mutatedZero = AppleHostInboundConfig(tag: "t", type: "tun", mtu: 1400)
        mutatedZero.mtu = 0
        let encodedZero = try AppleHostConfig(inbounds: [mutatedZero]).encodeCanonicalJSON(pretty: false)
        let decodedZero = try JSONDecoder().decode(AppleHostConfig.self, from: Data(encodedZero.utf8))
        XCTAssertEqual(decodedZero.inbounds.first?.mtu, 1500)

        var mutatedInvalid = AppleHostInboundConfig(tag: "t", type: "tun", mtu: 1400)
        mutatedInvalid.mtu = 67
        XCTAssertThrowsError(try AppleHostConfig(inbounds: [mutatedInvalid]).encodeCanonicalJSON(pretty: false))
        mutatedInvalid.mtu = -5
        XCTAssertThrowsError(try AppleHostConfig(inbounds: [mutatedInvalid]).encodeCanonicalJSON(pretty: false))
        mutatedInvalid.mtu = 70000
        XCTAssertThrowsError(try AppleHostConfig(inbounds: [mutatedInvalid]).encodeCanonicalJSON(pretty: false))

        // Minimum valid RFC 791 MTU (68) decodes cleanly, and desktop tun_mtu < 68 normalizes safely.
        let minMtuHost = try JSONDecoder().decode(
            AppleHostConfig.self,
            from: Data(#"{"schema_version":2,"inbounds":[{"tag":"t","type":"tun","mtu":68}],"desktop":{"enable_tun":true,"tun_mtu":32}}"#.utf8)
        )
        XCTAssertEqual(minMtuHost.inbounds.first?.mtu, 68)
        XCTAssertEqual(minMtuHost.desktop.tunMtu, AppleTunnelProfile.maxSafeMtu)

        // Non-canonical & mixed IPv6 loopback forms ([0::1], [0:0::0001], [::0.0.0.1]) stay unauthenticated when allow_lan == false.
        XCTAssertTrue(AppleHostInboundValidation.isLoopbackListen("[0::1]:7890"))
        XCTAssertTrue(AppleHostInboundValidation.isLoopbackListen("[0:0::0001]:7890"))
        XCTAssertTrue(AppleHostInboundValidation.isLoopbackListen("[::0.0.0.1]:7890"))
        XCTAssertTrue(AppleHostInboundValidation.isLoopbackListen("[0::0.0.0.1]:7890"))
        XCTAssertTrue(AppleHostInboundValidation.isLoopbackListen("[0:0:0:0:0:0:0.0.0.1]:7890"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("[::]:7890"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("[0::0]:7890"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("[::0.0.0.0]:7890"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("[::0.0.0.2]:7890"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("[::ffff:127.0.0.1]:7890"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("[0:0:0:0:0:0:0:0.0.0.1]:7890"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("[0:0:0:0:0:0::0.0.0.1]:7890"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("[::01.0.0.1]:7890"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("[0.0.0.1::1]:7890"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("[::0.0.0.1]:bad"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("[::1]:bad"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("[::1]:0"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("[::1]:65536"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("[::1]:080"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("[::1]"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("[::1]trailing"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("[127.0.0.1]:7890"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("[localhost]:7890"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("127.0.0.1:bad"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("127.0.0.1:0"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("127.0.0.1:65536"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("localhost:bad"))
        XCTAssertFalse(AppleHostInboundValidation.isLoopbackListen("127.0.0.1"))
        var nonCanonLoop = loopbackHost
        nonCanonLoop.desktop.mixedListen = "[::0.0.0.1]:7890"
        nonCanonLoop.desktop.httpListen = "[0:0::0001]:10809"
        for inbound in nonCanonLoop.canonicalInbounds() {
            XCTAssertEqual(inbound.username, "")
            XCTAssertEqual(inbound.password, "")
        }
    }

    func testStrictWorkspaceSchemaVersionAndWebDavLegacyRejection() throws {
        // P3A-M5: strictly require explicit integer schema_version == 2.
        let invalidWorkspaces = [
            #"{}"#,
            #"{"revision":1}"#,
            #"{"nested":{"schema_version":2}}"#,
            #"{"schema_version":null}"#,
            #"{"schema_version":"2"}"#,
            #"{"schema_version":true}"#,
            #"{"schema_version":2.0}"#,
            #"{"schema_version":2.5}"#,
            #"{"schema_version":2e0}"#,
            #"{"schema_version":1}"#,
            #"{"schema_version":3}"#,
        ]
        for raw in invalidWorkspaces {
            XCTAssertThrowsError(
                try WorkspaceDocument.decodeCanonicalJSON(raw),
                "Expected strict schema_version rejection for: \(raw)"
            )
        }
        let validDoc = try WorkspaceDocument.decodeCanonicalJSON(#"{"schema_version":2,"revision":4}"#)
        XCTAssertEqual(validDoc.schemaVersion, 2)
        XCTAssertEqual(validDoc.revision, 4)

        // P3A-M6 + R2-LOW: reject explicit and percent-encoded nexus-workspace-v1.enc paths & filenames fail-closed.
        let legacyConfigs = [
            WebDavSyncConfig(endpointURL: "https://dav.example.com/nexus/", remoteFileName: "nexus-workspace-v1.enc"),
            WebDavSyncConfig(endpointURL: "https://dav.example.com/nexus/", remoteFileName: "NEXUS-WORKSPACE-V1.ENC"),
            WebDavSyncConfig(endpointURL: "https://dav.example.com/nexus/", remoteFileName: "nexus-workspace-%761.enc"),
            WebDavSyncConfig(endpointURL: "https://dav.example.com/nexus/nexus-workspace-v1.enc"),
            WebDavSyncConfig(endpointURL: "https://dav.example.com/nexus/NEXUS-WORKSPACE-V1.ENC?token=abc"),
            WebDavSyncConfig(endpointURL: "https://dav.example.com/nexus/nexus-workspace-%761.enc"),
            WebDavSyncConfig(endpointURL: "https://dav.example.com/nexus/nexus-workspace-v1%2eenc?token=abc"),
            WebDavSyncConfig(endpointURL: "https://dav.example.com/nexus%2Fnexus-workspace-v1.enc"),
        ]
        for cfg in legacyConfigs {
            XCTAssertThrowsError(try WebDavSyncClient.resolveRemoteFileURL(config: cfg)) { err in
                guard case WebDavSyncError.unsupportedLegacyTarget = err else {
                    return XCTFail("Expected unsupportedLegacyTarget, got \(err)")
                }
            }
        }
        XCTAssertNoThrow(try WebDavSyncClient.validateEndpointURL("http://[0::1]:8080/nexus/"))
        XCTAssertNoThrow(try WebDavSyncClient.validateEndpointURL("http://[::0.0.0.1]:8080/nexus/"))
        XCTAssertThrowsError(try WebDavSyncClient.validateEndpointURL("http://[::]:8080/nexus/"))
        XCTAssertThrowsError(try WebDavSyncClient.validateEndpointURL("http://[::ffff:127.0.0.1]:8080/nexus/"))

        // Preserve ?query on directory and explicit v2 file URLs.
        let (dirCol, dirFile) = try WebDavSyncClient.resolveRemoteFileURL(
            endpointURL: "https://dav.example.com/nexus?token=xyz",
            fileName: WorkspaceDocument.syncBlobNameV2
        )
        XCTAssertEqual(dirCol.absoluteString, "https://dav.example.com/nexus/?token=xyz")
        XCTAssertEqual(dirFile.absoluteString, "https://dav.example.com/nexus/nexus-workspace-v2.enc?token=xyz")

        let (explicitCol, explicitFile) = try WebDavSyncClient.resolveRemoteFileURL(
            endpointURL: "https://dav.example.com/nexus/nexus-workspace-v2.enc?token=xyz#frag",
            fileName: WorkspaceDocument.syncBlobNameV2
        )
        XCTAssertEqual(explicitCol.absoluteString, "https://dav.example.com/nexus/?token=xyz")
        XCTAssertEqual(explicitFile.absoluteString, "https://dav.example.com/nexus/nexus-workspace-v2.enc?token=xyz")
    }
}
