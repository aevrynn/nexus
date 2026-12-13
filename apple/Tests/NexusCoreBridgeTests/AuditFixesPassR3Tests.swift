import Foundation
import SQLite3
import XCTest
@testable import NexusCoreBridge

private final class CapturedRawKdlBox: @unchecked Sendable {
    private let lock = NSLock()
    private var lastRawKdl: String = ""
    private var calls: Int = 0

    func record(_ kdl: String) {
        lock.lock()
        defer { lock.unlock() }
        lastRawKdl = kdl
        calls += 1
    }

    func get() -> String {
        lock.lock()
        defer { lock.unlock() }
        return lastRawKdl
    }

    func count() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return calls
    }
}

final class AuditFixesPassR3Tests: XCTestCase {
    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("nexus-apple-r3-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    func testH1VaultsAndRedactsCredentialBearingSubscriptionURLsAndRawKdl() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let backing = InMemorySecretBacking()
        let vault = WorkspaceSecretVault(backing: backing, workspaceID: "ws_r3_h1")
        let db = NexusClientDatabase(rootDirectory: dir, secretVault: vault)

        let customOb = WorkspaceOutbound(
            id: "ob_custom_1",
            name: "Custom KDL",
            kind: .customKdl,
            customKdl: "outbound \"custom\" {\n  password \"CUSTOM_KDL_SECRET_1\"\n}\n"
        )
        let authSub = WorkspaceSubscriptionItem(
            id: "sub_cred_1",
            name: "Auth Sub",
            url: "https://alice:SUB_PASS_SECRET@sub.corp.example/feed?token=SUB_TOKEN_SECRET",
            moreUrls: [
                "https://mirror.corp.example/public",
                "https://mirror.corp.example/feed?key=MIRROR_QUERY_SECRET",
            ],
            requestHeaders: ["Authorization": "Bearer SUB_HEADER_SECRET", "X-Client": "Nexus"]
        )
        let rawCfg = WorkspaceRawConfig(
            id: "raw_secret_1",
            name: "Raw Secret",
            kdl: "schema-version 1\noutbound \"edge\" { password \"RAW_CONFIG_SECRET_9\" }\n"
        )
        let doc = WorkspaceDocument(
            activeConfigMode: "raw_config:raw_secret_1",
            outbounds: [customOb],
            subscriptions: [authSub],
            rawConfigs: [rawCfg]
        )

        try await db.saveWorkspace(doc)

        let rawObPayload = try querySingleSQLiteText(
            dbURL: db.dbURL,
            sql: "SELECT payload_json FROM outbound_payloads WHERE outbound_id = ?;",
            param: customOb.id
        )
        let rawSubURLCol = try querySingleSQLiteText(
            dbURL: db.dbURL,
            sql: "SELECT url FROM subscriptions WHERE id = ?;",
            param: authSub.id
        )
        let rawSubPayload = try querySingleSQLiteText(
            dbURL: db.dbURL,
            sql: "SELECT payload_json FROM subscriptions WHERE id = ?;",
            param: authSub.id
        )
        let rawCfgPayload = try querySingleSQLiteText(
            dbURL: db.dbURL,
            sql: "SELECT payload_json FROM raw_configs WHERE id = ?;",
            param: rawCfg.id
        )

        let leakedSecrets = [
            "CUSTOM_KDL_SECRET_1",
            "SUB_PASS_SECRET",
            "SUB_TOKEN_SECRET",
            "MIRROR_QUERY_SECRET",
            "SUB_HEADER_SECRET",
            "RAW_CONFIG_SECRET_9",
        ]
        for secret in leakedSecrets {
            XCTAssertFalse(rawObPayload.contains(secret))
            XCTAssertFalse(rawSubURLCol.contains(secret))
            XCTAssertFalse(rawSubPayload.contains(secret))
            XCTAssertFalse(rawCfgPayload.contains(secret))
        }
        XCTAssertTrue(WorkspaceSecretVault.isReference(rawSubURLCol))
        XCTAssertTrue(rawSubPayload.contains("https://mirror.corp.example/public"))
        XCTAssertTrue(rawCfgPayload.contains(WorkspaceSecretVault.referencePrefix))

        let loadedOpt = try await db.loadWorkspace()
        let loaded = try XCTUnwrap(loadedOpt)
        let resolved = try vault.resolveSecrets(in: loaded)
        XCTAssertEqual(resolved, doc)

        // Active raw config compose MUST resolve vaulted raw_configs.kdl in memory before invoking Core.
        let captured = CapturedRawKdlBox()
        let hooks = EmbeddedCoreHooks(
            version: { "0.2.0" },
            runArgs: { _ in 0 },
            checkConfig: { _ in 0 },
            requestStop: {},
            requestReload: {},
            isRunning: { false },
            composeRawKdlOverride: { rawKdl, _, _, _, _, _ in
                captured.record(rawKdl)
                return (0, #"{"ok":true,"kdl":"schema-version 1\n"}"#, "")
            }
        )
        let bridge = WorkspaceComposerBridge(hooks: hooks, secretVault: vault)
        _ = try await bridge.compose(workspace: loaded, host: AppleHostConfig(platform: .desktopMacOS), secretsDir: dir.path)
        XCTAssertEqual(captured.count(), 1)
        XCTAssertTrue(captured.get().contains("RAW_CONFIG_SECRET_9"))
        XCTAssertFalse(captured.get().contains(WorkspaceSecretVault.referencePrefix))

        // Plaintext backup redacts ALL credential-bearing URLs, custom_kdl, raw_configs, and Keychain refs.
        let backup = WorkspaceSecretVault.createRedactedBackup(from: loaded)
        let backupJSON = try backup.encodeCanonicalJSON(pretty: false)
        for secret in leakedSecrets {
            XCTAssertFalse(backupJSON.contains(secret))
        }
        XCTAssertFalse(backupJSON.contains(WorkspaceSecretVault.referencePrefix))
        let recordedFields = Set(backup.redactedFields.map(\.id))
        XCTAssertTrue(recordedFields.contains("outbound:ob_custom_1:custom_kdl"))
        XCTAssertTrue(recordedFields.contains("subscription:sub_cred_1:url"))
        XCTAssertTrue(recordedFields.contains("subscription:sub_cred_1:more_urls.1"))
        XCTAssertTrue(recordedFields.contains("subscription:sub_cred_1:header:Authorization"))
        XCTAssertTrue(recordedFields.contains("raw_config:raw_secret_1:kdl"))
    }

    func testH2ForgedCrossOutboundKeychainRefRejected() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let backing = InMemorySecretBacking()
        let vault = WorkspaceSecretVault(backing: backing, workspaceID: "ws_r3_h2")

        // Forged cross-outbound ref MUST be rejected, never migrated or resolved.
        XCTAssertTrue(backing.saveSecret("VICTIM_SECRET", account: "ob_victim.ovpn.password"))
        let forgedOb = WorkspaceOutbound(
            id: "ob_attacker",
            name: "Attacker",
            node: WorkspaceNodeConfig(
                protocolName: "openvpn-client",
                server: "evil.example",
                port: 1194,
                password: WorkspaceSecretVault.makeReference(account: "ob_victim.ovpn.password")
            )
        )
        let forgedDB = NexusClientDatabase(rootDirectory: dir, fileName: "forged.db", secretVault: nil)
        try await forgedDB.saveWorkspace(WorkspaceDocument(outbounds: [forgedOb]))
        try await forgedDB.checkpointAndClose()

        let checkedDB = NexusClientDatabase(rootDirectory: dir, fileName: "forged.db", secretVault: vault)
        let loadedForgedOpt = try await checkedDB.loadWorkspace()
        let loadedForged = try XCTUnwrap(loadedForgedOpt)
        XCTAssertThrowsError(try vault.resolveSecrets(in: loadedForged)) { err in
            guard case WorkspaceSecretError.untrustedKeychainReference = err else {
                XCTFail("Expected untrustedKeychainReference, got \(err)")
                return
            }
        }
    }

    func testH3ConcurrentDatabaseHandlesSerializeValidationCommitAndRetirement() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let backing = InMemorySecretBacking()
        let vault = WorkspaceSecretVault(backing: backing, workspaceID: "ws_r3_h3")
        let dbA = NexusClientDatabase(rootDirectory: dir, secretVault: vault)
        let dbB = NexusClientDatabase(rootDirectory: dir, secretVault: vault)

        let ob1 = WorkspaceOutbound(
            id: "ob_race_1",
            name: "Race 1",
            node: WorkspaceNodeConfig(protocolName: "trojan", server: "r1.example", port: 443, password: "PASS_1")
        )
        try await dbA.saveWorkspace(WorkspaceDocument(outbounds: [ob1]))
        let initialOpt = try await dbA.loadWorkspace()
        let initial = try XCTUnwrap(initialOpt)

        // Concurrent saves across two separate handles targeting the same DB must never leave
        // a dangling reference in SQLite.
        let ob2 = WorkspaceOutbound(
            id: "ob_race_2",
            name: "Race 2",
            node: WorkspaceNodeConfig(protocolName: "trojan", server: "r2.example", port: 443, password: "PASS_2")
        )
        await withTaskGroup(of: Void.self) { group in
            for i in 0..<8 {
                let useA = (i % 2 == 0)
                let doc = (i % 3 == 0)
                    ? WorkspaceDocument(outbounds: [ob1])
                    : WorkspaceDocument(outbounds: [ob2])
                group.addTask {
                    if useA {
                        _ = try? await dbA.saveWorkspace(doc)
                    } else {
                        _ = try? await dbB.saveWorkspace(doc)
                    }
                }
            }
        }

        let finalOpt = try await dbA.loadWorkspace()
        let finalDoc = try XCTUnwrap(finalOpt)
        let resolvedFinal = try vault.resolveSecrets(in: finalDoc)
        XCTAssertFalse(resolvedFinal.outbounds.isEmpty)

        // Saving a stale doc referencing a retired account MUST fail closed without committing dangling refs.
        try await dbB.saveWorkspace(WorkspaceDocument(outbounds: [ob2]))
        do {
            try await dbA.saveWorkspace(initial)
            XCTFail("Expected keychainSecretMissing for retired account")
        } catch let err as WorkspaceSecretError {
            guard case .keychainSecretMissing = err else {
                XCTFail("Unexpected error: \(err)")
                return
            }
        }
        let stillValidOpt = try await dbA.loadWorkspace()
        let stillValid = try XCTUnwrap(stillValidOpt)
        let stillResolved = try vault.resolveSecrets(in: stillValid)
        XCTAssertEqual(stillResolved.outbounds.map(\.id), ["ob_race_2"])
    }

    func testH4AndM1StrictTlsMultiDestMatchingAndIncompleteRestoreBlocking() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let backing = InMemorySecretBacking()
        let vault = WorkspaceSecretVault(backing: backing, workspaceID: "ws_r3_h4")
        let db = NexusClientDatabase(rootDirectory: dir, secretVault: vault)

        let ovpnOb = WorkspaceOutbound(
            id: "ob_ovpn_strict",
            name: "Strict OVPN",
            node: WorkspaceNodeConfig(
                protocolName: "openvpn-client",
                server: "vpn1.corp.example",
                port: 1194,
                username: "alice",
                password: "OVPN_REAL_PASSWORD",
                tls: WorkspaceTlsConfig(
                    enabled: true,
                    sni: "vpn1.corp.example",
                    caPem: "-----BEGIN CERTIFICATE-----\nCA_A\n-----END CERTIFICATE-----",
                    certSha256: ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
                    alpn: ["h2"]
                ),
                extra: WorkspaceNodeExtraConfig(
                    ovpnRemotes: ["vpn1.corp.example:1194/udp", "vpn2.corp.example:443/tcp"]
                )
            )
        )
        let wgOb = WorkspaceOutbound(
            id: "ob_wg_psk",
            name: "WG MultiPeer",
            node: WorkspaceNodeConfig(
                protocolName: "wireguard",
                server: "wg1.corp.example",
                port: 51820,
                password: "WG_PRIV_KEY",
                tls: WorkspaceTlsConfig(enabled: false),
                extra: WorkspaceNodeExtraConfig(
                    wgLocalAddresses: ["10.0.0.2/32"],
                    wgPeers: [
                        WorkspaceWireGuardPeer(
                            server: "wg1.corp.example",
                            port: 51820,
                            publicKey: "PUB_1",
                            presharedKey: "WG_PEER_1_PSK"
                        ),
                    ]
                )
            )
        )
        let sub = WorkspaceSubscriptionItem(
            id: "sub_strict",
            name: "Strict Sub",
            url: "https://sub.corp.example/main",
            moreUrls: ["https://mirror.corp.example/backup"],
            requestHeaders: ["Authorization": "Bearer SUB_AUTH_TOKEN"]
        )

        try await db.saveWorkspace(WorkspaceDocument(outbounds: [ovpnOb, wgOb], subscriptions: [sub]))
        let existingOpt = try await db.loadWorkspace()
        let existing = try XCTUnwrap(existingOpt)

        let backup = WorkspaceSecretVault.createRedactedBackup(from: existing)
        let encoded = try backup.encodeCanonicalJSON(pretty: false)
        let decodedBackup = try WorkspaceRedactedBackup.decode(from: encoded)

        // Exact same-device restore succeeds with zero unresolved credentials.
        let exactPlan = try vault.prepareBackupRestore(backup: decodedBackup, existing: existing)
        XCTAssertFalse(exactPlan.requiresCredentialReentry)
        XCTAssertTrue(exactPlan.unresolvedRedactedFields.isEmpty)
        XCTAssertEqual(Set(exactPlan.preservedOutboundIDs), ["ob_ovpn_strict", "ob_wg_psk"])

        // Tampering ANY TLS identity field (SNI, CA, cert pin, ALPN) MUST block credential reuse!
        var tamperedSni = decodedBackup.workspace
        tamperedSni.outbounds[0].node.tls.sni = "rogue.corp.example"
        let sniPlan = try vault.prepareBackupRestore(
            incoming: tamperedSni,
            existing: existing,
            redactedFields: decodedBackup.redactedFields
        )
        XCTAssertFalse(sniPlan.preservedOutboundIDs.contains("ob_ovpn_strict"))
        XCTAssertTrue(sniPlan.requiresCredentialReentry)

        var tamperedCa = decodedBackup.workspace
        tamperedCa.outbounds[0].node.tls.caPem = ""
        let caPlan = try vault.prepareBackupRestore(
            incoming: tamperedCa,
            existing: existing,
            redactedFields: decodedBackup.redactedFields
        )
        XCTAssertFalse(caPlan.preservedOutboundIDs.contains("ob_ovpn_strict"))

        var tamperedPin = decodedBackup.workspace
        tamperedPin.outbounds[0].node.tls.certSha256 = []
        let pinPlan = try vault.prepareBackupRestore(
            incoming: tamperedPin,
            existing: existing,
            redactedFields: decodedBackup.redactedFields
        )
        XCTAssertFalse(pinPlan.preservedOutboundIDs.contains("ob_ovpn_strict"))

        // Tampering ANY secondary destination (`ovpn_remotes`, `wg_peers`, subscription `more_urls`) MUST block reuse!
        var tamperedRemotes = decodedBackup.workspace
        tamperedRemotes.outbounds[0].node.extra.ovpnRemotes.append("evil.example:443/tcp")
        let remotesPlan = try vault.prepareBackupRestore(
            incoming: tamperedRemotes,
            existing: existing,
            redactedFields: decodedBackup.redactedFields
        )
        XCTAssertFalse(remotesPlan.preservedOutboundIDs.contains("ob_ovpn_strict"))

        var tamperedSubMore = decodedBackup.workspace
        tamperedSubMore.subscriptions[0].moreUrls.append("https://evil.example/steal-header")
        let subPlan = try vault.prepareBackupRestore(
            incoming: tamperedSubMore,
            existing: existing,
            redactedFields: decodedBackup.redactedFields
        )
        XCTAssertTrue(subPlan.document.subscriptions[0].requestHeaders["Authorization"]?.isEmpty == true)
        XCTAssertTrue(subPlan.unresolvedRedactedFields.contains { $0.id == "subscription:sub_strict:header:Authorization" })

        // Cross-device restore (empty existing workspace) MUST flag WG peer PSK and block until re-entered!
        let crossDevice = try vault.prepareBackupRestore(backup: decodedBackup, existing: WorkspaceDocument())
        XCTAssertTrue(crossDevice.requiresCredentialReentry)
        XCTAssertTrue(crossDevice.unresolvedRedactedFields.contains {
            $0.id == "outbound:ob_wg_psk:extra.wg_peers.0.preshared_key"
        })

        // Re-entering all redacted credentials resolves the pending restore cleanly.
        let completed = try crossDevice.applyingReenteredCredentials([
            "outbound:ob_ovpn_strict:password": "REENTERED_OVPN_PW",
            "outbound:ob_wg_psk:password": "REENTERED_WG_PRIV",
            "outbound:ob_wg_psk:extra.wg_peers.0.preshared_key": "REENTERED_WG_PSK",
            "subscription:sub_strict:header:Authorization": "Bearer REENTERED_TOKEN",
        ])
        XCTAssertFalse(completed.requiresCredentialReentry)
        XCTAssertEqual(completed.document.outbounds[1].node.extra.wgPeers[0].presharedKey, "REENTERED_WG_PSK")
        XCTAssertEqual(completed.document.subscriptions[0].requestHeaders["Authorization"], "Bearer REENTERED_TOKEN")
    }

    private func querySingleSQLiteText(dbURL: URL, sql: String, param: String) throws -> String {
        var rawDB: OpaquePointer?
        XCTAssertEqual(sqlite3_open_v2(dbURL.path, &rawDB, SQLITE_OPEN_READONLY, nil), SQLITE_OK)
        defer { if let rawDB { sqlite3_close_v2(rawDB) } }
        var stmt: OpaquePointer?
        XCTAssertEqual(sqlite3_prepare_v2(rawDB, sql, -1, &stmt, nil), SQLITE_OK)
        defer { sqlite3_finalize(stmt) }
        param.withCString { cstr in
            _ = sqlite3_bind_text(stmt, 1, cstr, -1, unsafeBitCast(Int(-1), to: sqlite3_destructor_type.self))
        }
        XCTAssertEqual(sqlite3_step(stmt), SQLITE_ROW)
        guard let ptr = sqlite3_column_text(stmt, 0) else { return "" }
        return String(cString: ptr)
    }
}
