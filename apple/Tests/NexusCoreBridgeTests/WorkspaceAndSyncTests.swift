import Foundation
import XCTest
@testable import NexusCoreBridge

private actor MockWebDavServer {
    struct Entry {
        var data: Data
        var etag: String
    }

    var collectionCreated = false
    var files: [String: Entry] = [:]
    var lastAuthorizationHeader: String?
    var lastIfMatchHeader: String?
    var requestedPaths: [String] = []
    var forceNextPut412 = false

    func seed(path: String, json: String, etag: String) {
        files[path] = Entry(data: Data(json.utf8), etag: etag)
    }

    func setForceNextPut412(_ value: Bool) { forceNextPut412 = value }
    func containsFile(path: String) -> Bool { files[path] != nil }

    func handle(_ request: URLRequest) -> (Data, HTTPURLResponse) {
        let url = request.url ?? URL(string: "http://127.0.0.1:8080/")!
        let method = request.httpMethod ?? "GET"
        let path = url.path
        requestedPaths.append("\(method) \(path)")
        lastAuthorizationHeader = request.value(forHTTPHeaderField: "Authorization")
        lastIfMatchHeader = request.value(forHTTPHeaderField: "If-Match")

        func respond(_ status: Int, body: Data = Data(), headers: [String: String] = [:]) -> (Data, HTTPURLResponse) {
            (body, HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!)
        }

        switch method {
        case "MKCOL":
            let existed = collectionCreated
            collectionCreated = true
            return respond(existed ? 405 : 201)
        case "HEAD":
            guard let entry = files[path] else { return respond(404) }
            return respond(200, headers: ["ETag": entry.etag, "Content-Length": "\(entry.data.count)"])
        case "GET":
            guard let entry = files[path] else { return respond(404) }
            return respond(200, body: entry.data, headers: ["ETag": entry.etag])
        case "PUT":
            if forceNextPut412 {
                forceNextPut412 = false
                return respond(412)
            }
            if let ifMatch = request.value(forHTTPHeaderField: "If-Match"),
               let existing = files[path],
               existing.etag != ifMatch {
                return respond(412)
            }
            let nextTag = "\"etag-\(files.count + 1)-\(Int.random(in: 1000...9999))\""
            files[path] = Entry(data: request.httpBody ?? Data(), etag: nextTag)
            return respond(201, headers: ["ETag": nextTag])
        default:
            return respond(405)
        }
    }
}

final class WorkspaceAndSyncTests: XCTestCase {
    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("nexus-apple-ws-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func makeOutbound(id: String, name: String, server: String, port: Int = 443, subId: String = "sub_1") -> WorkspaceOutbound {
        WorkspaceOutbound(
            id: id,
            name: name,
            subscriptionId: subId,
            kind: .protocol,
            node: WorkspaceNodeConfig(
                protocolName: "vless",
                server: server,
                port: port,
                password: "uuid-\(id)",
                tls: WorkspaceTlsConfig(enabled: true, sni: server),
                transport: WorkspaceTransportConfig(type: "websocket", path: "/ws")
            )
        )
    }

    func testWorkspaceV2ModelsIsolationAndDetourCycleDetection() async throws {
        let obA = makeOutbound(id: "ob_a", name: "HK-01", server: "hk.example.com")
        var obB = makeOutbound(id: "ob_b", name: "JP-01", server: "jp.example.com")
        obB.detourTarget = "ob_a"
        let doc = WorkspaceDocument(
            revision: 3,
            updatedAtMs: 1_700_000_000_000,
            outbounds: [obA, obB],
            groups: [WorkspaceGroup.canonicalProxy(selectedTarget: "ob_a")],
            subscriptions: [WorkspaceSubscriptionItem(id: "sub_1", name: "Main", url: "https://sub.example.com/list")],
            dns: WorkspaceDnsConfig(mode: "simple", simple: WorkspaceSimpleDnsConfig(hosts: ["internal.lan": "10.0.0.5"])),
            ruleSets: [WorkspaceRuleSetAsset(tag: "cn", sourceType: "local", format: "nxmm", path: "/var/lib/nexus/cn.nxmm")]
        )

        XCTAssertTrue(doc.wouldCreateDetourCycle(outboundId: "ob_a", targetId: "ob_a"))
        XCTAssertTrue(doc.wouldCreateDetourCycle(outboundId: "ob_a", targetId: "ob_b"))
        XCTAssertFalse(doc.wouldCreateDetourCycle(outboundId: "ob_b", targetId: "ob_a"))
        XCTAssertFalse(doc.wouldCreateDetourCycle(outboundId: "ob_b", targetId: ""))
        XCTAssertEqual(doc.targetDisplayName(for: "direct"), "直连")
        XCTAssertEqual(doc.targetDisplayName(for: "block"), "拦截")
        XCTAssertEqual(doc.targetDisplayName(for: "grp_proxy"), "代理")
        XCTAssertEqual(doc.targetDisplayName(for: "ob_a"), "HK-01")

        let encoded = try doc.encodeCanonicalJSON(pretty: false)
        XCTAssertTrue(encoded.contains("\"schema_version\":2"))
        XCTAssertTrue(encoded.contains("\"outbounds\""))
        XCTAssertTrue(encoded.contains("\"groups\""))
        XCTAssertTrue(encoded.contains("\"routing_schemes\""))
        XCTAssertTrue(encoded.contains("\"rule_sets\""))
        XCTAssertFalse(encoded.contains("\"parallel_query\""))
        XCTAssertFalse(encoded.contains("\"direct_expected_rule_sets\""))
        XCTAssertFalse(encoded.contains("\"fake_ip_global\""))
        XCTAssertFalse(encoded.contains("control_http_listen"))
        XCTAssertFalse(encoded.contains("passphrase"))

        for kind in WorkspaceOutboundKind.allCases {
            XCTAssertFalse(kind.badgeTitle.lowercased().contains("kdl"))
        }
        XCTAssertFalse(WorkspaceDnsConfig(mode: "raw_kdl").displayModeTitle.lowercased().contains("kdl"))

        // Unsupported schema_version must throw.
        XCTAssertThrowsError(try WorkspaceDocument.decodeCanonicalJSON("{\"schema_version\":99}"))
    }

    func testOrphanSecretGCPreservesPreviousGenerationAndBrokenRefDetection() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let secDir = dir.appendingPathComponent("secrets", isDirectory: true)
        try FileManager.default.createDirectory(at: secDir, withIntermediateDirectories: true)
        let activeSec = secDir.appendingPathComponent("active.secret")
        let prevSec = secDir.appendingPathComponent("prev.secret")
        let stalePem = secDir.appendingPathComponent("stale.pem")
        let staleEch = secDir.appendingPathComponent("stale.ech")
        let keepTxt = secDir.appendingPathComponent("notes.txt")
        for u in [activeSec, prevSec, stalePem, staleEch, keepTxt] { try Data("x".utf8).write(to: u) }

        let noOp = WorkspaceSubscriptionHelpers.gcOrphanSecretFiles(
            in: secDir,
            activeSecretFiles: [activeSec.path],
            previousGenerationSecretFiles: [prevSec.path],
            composeOk: false
        )
        XCTAssertTrue(noOp.isEmpty)

        let swept = WorkspaceSubscriptionHelpers.gcOrphanSecretFiles(
            in: secDir,
            activeSecretFiles: [activeSec.path],
            previousGenerationSecretFiles: [prevSec.path],
            composeOk: true
        )
        XCTAssertEqual(Set(swept.map(\.lastPathComponent)), ["stale.pem", "stale.ech"])
        XCTAssertTrue(FileManager.default.fileExists(atPath: activeSec.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: prevSec.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: keepTxt.path))

        var brokenOb = makeOutbound(id: "ob_1", name: "N1", server: "1.1.1.1")
        brokenOb.detourTarget = "ob_missing"
        let ws = WorkspaceDocument(outbounds: [brokenOb])
        XCTAssertTrue(WorkspaceSubscriptionHelpers.findBrokenReferences(in: ws).contains("outbound:ob_1:detour->ob_missing"))
    }

    func testSubscriptionInfoParserHeadersAndSafeUrls() {
        let b64Title = Data("我的订阅\u{0007}".utf8).base64EncodedString().replacingOccurrences(of: "=", with: "")
        let parsed = SubscriptionInfoParser.parseHeaders(
            userinfo: "upload=1024; download=2.048e3; total=1073741824; expire=1900000000",
            profileTitle: "base64:\(b64Title)"
        )
        XCTAssertEqual(parsed.uploadBytes, 1024)
        XCTAssertEqual(parsed.downloadBytes, 2048)
        XCTAssertEqual(parsed.totalBytes, 1_073_741_824)
        XCTAssertEqual(parsed.expireUnixSec, 1_900_000_000)
        XCTAssertEqual(parsed.profileTitle, "我的订阅")

        XCTAssertEqual(SubscriptionInfoParser.sanitizeSafeURL("javascript:alert(1)"), "")
        XCTAssertEqual(SubscriptionInfoParser.sanitizeSafeURL("tg://resolve?domain=nexus_support"), "")
        XCTAssertEqual(SubscriptionInfoParser.sanitizeSafeURL("file" + ":///etc/passwd"), "")
    }

    func testWorkspaceBridgeV2HooksAndWebDavV2Sync() async throws {
        let fakeEnvelope = """
        {"format":"nexus-sync-v1","kdf":"scrypt","kdf_n":32768,"kdf_r":8,"kdf_p":1,"aead":"xchacha20-poly1305","salt_b64":"AAAA","nonce_b64":"BBBB","revision":5,"updated_at_ms":1700000005000,"device_label":"MacBook","plaintext_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","ciphertext_b64":"CCCC"}
        """
        let pulledWS = WorkspaceDocument(revision: 5, outbounds: [makeOutbound(id: "ob_pull", name: "Pulled", server: "pull.example.com")])
        let pulledJSON = try pulledWS.encodeCanonicalJSON(pretty: false)

        let hooks = EmbeddedCoreHooks(
            version: { "0.2.0" },
            runArgs: { _, _ in 0 },
            checkConfig: { _ in 0 },
            requestStop: {},
            requestReload: {},
            composeWorkspace: { _, _, _, _ in
                (0, #"{"ok":true,"active_tag":"ob_p1","selector_tag":"proxy","selector_members":["ob_p1"],"emitted_outbound_tags":["ob_p1"],"diagnostics":[{"code":"info","entity_id":"ob_p1","message":"ok"}],"warnings":[],"errors":[],"secret_files":["/tmp/a.secret"],"kdl":"workers 1\n"}"#, "")
            },
            refreshSubscription: { wsJSON, _, _, _, _ in
                let esc = wsJSON.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
                return (0, #"{"ok":true,"matched_nodes":2,"added_nodes":1,"removed_nodes":0,"matched_groups":1,"added_groups":0,"removed_groups":0,"workspace_json":"\#(esc)"}"#, "")
            },
            composeRawKdlOverride: { rawKdl, _, secretsDir, _, untrusted, overrideDns in
                (0, #"{"ok":true,"active_tag":"raw","selector_tag":"proxy","warnings":["secrets=\#(secretsDir),untrusted=\#(untrusted),dns=\#(overrideDns)"],"errors":[],"kdl":"\#(rawKdl.replacingOccurrences(of: "\n", with: "\\n"))"}"#, "")
            },
            exportShare: { _, ids in
                (0, #"{"ok":true,"uri":"nexus://share/v1/eyJzY2hlbWFfdmVyc2lvbiI6Mn0","exported_count":\#(ids.count),"warnings":[],"errors":[]}"#, "")
            },
            importShare: { wsJSON, _, _ in
                let esc = wsJSON.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
                return (0, #"{"ok":true,"imported_ids":["ob_imp"],"warnings":[],"errors":[],"workspace_json":"\#(esc)"}"#, "")
            },
            sealSync: { _, _, _, _ in
                let esc = fakeEnvelope.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
                return (0, #"{"ok":true,"revision":5,"updated_at_ms":1700000005000,"blob_name":"nexus-workspace-v2.enc","envelope_sha256":"abcd","warnings":[],"errors":[],"envelope_json":"\#(esc)"}"#, "")
            },
            openSync: { _, _, _ in
                let esc = pulledJSON.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
                return (0, #"{"ok":true,"revision":5,"updated_at_ms":1700000005000,"device_label":"MacBook","warnings":[],"errors":[],"workspace_json":"\#(esc)"}"#, "")
            }
        )

        let bridge = WorkspaceComposerBridge(hooks: hooks)
        let ws = WorkspaceDocument(
            revision: 4,
            outbounds: [makeOutbound(id: "ob_p1", name: "HK-01", server: "hk.example.com")],
            rawConfigs: [WorkspaceRawConfig(id: "raw_1", name: "Raw", untrusted: true, overrideDns: true, kdl: "workers 1\n")]
        )

        // Normal compose + diagnostics.
        let composed = try await bridge.compose(workspace: ws, host: AppleHostConfig(platform: .desktopMacOS), secretsDir: "/tmp/s")
        XCTAssertTrue(composed.ok)
        XCTAssertEqual(composed.diagnostics.first?.code, "info")

        // Raw config active mode auto-routes compose -> composeRawKdlOverride with secretsDir threaded.
        var rawActiveWS = ws
        rawActiveWS.activeConfigMode = "raw_config:raw_1"
        let rawComposed = try await bridge.compose(workspace: rawActiveWS, host: AppleHostConfig(platform: .desktopMacOS), secretsDir: "/tmp/s")
        XCTAssertTrue(rawComposed.ok)
        XCTAssertEqual(rawComposed.warnings.first, "secrets=/tmp/s,untrusted=true,dns=true")

        let directRaw = try await bridge.composeRawKdlOverride(
            rawKdl: "workers 1\n",
            host: AppleHostConfig(platform: .desktopMacOS),
            secretsDir: "/var/secrets/nexus",
            untrusted: false,
            overrideDns: false
        )
        XCTAssertTrue(directRaw.ok)
        XCTAssertEqual(directRaw.warnings.first, "secrets=/var/secrets/nexus,untrusted=false,dns=false")

        // Legacy schema_version=1 JSON must be rejected fail-closed.
        XCTAssertThrowsError(try WorkspaceDocument.decodeCanonicalJSON(#"{"schema_version":1,"revision":9,"profiles":[]}"#))

        // Canonical subscription refresh hook.
        let refreshed = try await bridge.refreshSubscription(workspace: ws, subscriptionID: "sub_1", payload: "vless://...", format: "auto")
        XCTAssertTrue(refreshed.ok)
        XCTAssertEqual(refreshed.matchedNodes, 2)
        XCTAssertEqual(refreshed.addedNodes, 1)
        var feed = ws
        feed.subscriptions = [WorkspaceSubscriptionItem(id: "sub_1", name: "Feed", usage: .init(totalBytes: 8192))]
        let usage = SubscriptionInfoParser.parseHeaders(userinfo: "download=75", profileTitle: "Plan")
        let updated = try await bridge.refreshedWorkspace(
            workspace: feed, subscriptionID: "sub_1", payload: "vless://...", usage: usage, nowMs: 123
        )
        XCTAssertEqual(updated.subscriptions.first?.updatedAtMs, 123)
        XCTAssertEqual(updated.subscriptions.first?.usage.downloadBytes, 75)
        XCTAssertEqual(updated.subscriptions.first?.usage.totalBytes, 8192)
        XCTAssertEqual(updated.subscriptions.first?.usage.profileTitle, "Plan")
        do {
            _ = try await bridge.refreshedWorkspace(
                workspace: ws, subscriptionID: "missing", payload: "", usage: usage, nowMs: 124
            )
            XCTFail("Returned workspace is missing the refreshed subscription")
        } catch WorkspaceBridgeError.invalidJSON {
            // The caller retains its current workspace.
        }

        // raw_configs must be rejected on share export.
        do {
            _ = try await bridge.exportShare(workspace: ws, entityIDs: ["raw_1"])
            XCTFail("Expected rawConfigNotShareable")
        } catch WorkspaceBridgeError.rawConfigNotShareable(let id) {
            XCTAssertEqual(id, "raw_1")
        }

        // WebDAV v2 strictly targets nexus-workspace-v2.enc (returns .noRemoteSnapshot on 404).
        let mockServer = MockWebDavServer()
        let dav = WebDavSyncClient { req in await mockServer.handle(req) }
        await mockServer.seed(path: "/nexus/nexus-workspace-v1.enc", json: fakeEnvelope, etag: "\"v1-etag\"")

        var cfg = WebDavSyncConfig(endpointURL: "http://127.0.0.1:8080/nexus/", username: "alice", deviceLabel: "MacBook")
        XCTAssertEqual(cfg.remoteFileName, "nexus-workspace-v2.enc")

        let backupDir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: backupDir) }
        let missingPull = try await dav.pullEncryptedWorkspace(
            localWorkspace: ws,
            config: cfg,
            webDavPassword: "secret",
            syncPassphrase: "correct horse",
            bridge: bridge,
            backupDirectory: backupDir
        )
        XCTAssertEqual(missingPull, .noRemoteSnapshot)

        // Push writes strictly to nexus-workspace-v2.enc.
        let pushV2 = try await dav.pushEncryptedWorkspace(
            workspace: pulledWS,
            config: cfg,
            webDavPassword: "secret",
            syncPassphrase: "correct horse",
            bridge: bridge
        )
        guard case .pushed(let pushedRev, let pushedEtag) = pushV2 else {
            return XCTFail("Expected pushed v2, got \(pushV2)")
        }
        XCTAssertEqual(pushedRev, 5)
        XCTAssertFalse(pushedEtag.isEmpty)
        let hasV2 = await mockServer.containsFile(path: "/nexus/nexus-workspace-v2.enc")
        XCTAssertTrue(hasV2)

        // Pull reads nexus-workspace-v2.enc cleanly and writes a 0600 backup.
        cfg.lastSyncedETag = pushedEtag
        cfg.lastSyncedRevision = pushedRev
        let pulledOutcome = try await dav.pullEncryptedWorkspace(
            localWorkspace: ws,
            config: cfg,
            webDavPassword: "secret",
            syncPassphrase: "correct horse",
            bridge: bridge,
            backupDirectory: backupDir
        )
        guard case .pulled(let restored, let rev, _, let etag, let backupURL) = pulledOutcome else {
            return XCTFail("Expected pulled v2, got \(pulledOutcome)")
        }
        XCTAssertEqual(rev, 5)
        XCTAssertEqual(etag, pushedEtag)
        XCTAssertEqual(restored.outbounds.first?.name, "Pulled")
        XCTAssertNotNil(backupURL)
    }
}
