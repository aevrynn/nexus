import Foundation
import SQLite3
import XCTest
@testable import NexusCoreBridge

private final class CapturedComposeJSONBox: @unchecked Sendable {
    private let lock = NSLock()
    private var lastWorkspaceJSON: String = ""
    private var callCount: Int = 0

    func record(_ value: String) {
        lock.lock()
        defer { lock.unlock() }
        lastWorkspaceJSON = value
        callCount += 1
    }

    func get() -> String {
        lock.lock()
        defer { lock.unlock() }
        return lastWorkspaceJSON
    }

    func count() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return callCount
    }
}

private final class CountingSecretBacking: WorkspaceSecretBacking, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: String] = [:]
    private var saves = 0

    func saveSecret(_ value: String, account: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        saves += 1
        storage[account] = value
        return true
    }

    func loadSecret(account: String) -> String? {
        lock.lock()
        defer { lock.unlock() }
        return storage[account]
    }

    func deleteSecret(account: String) {
        lock.lock()
        defer { lock.unlock() }
        storage.removeValue(forKey: account)
    }

    func saveCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return saves
    }

    func allAccounts() -> Set<String> {
        lock.lock()
        defer { lock.unlock() }
        return Set(storage.keys)
    }
}

final class AuditFixesPassC2Tests: XCTestCase {
    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("nexus-apple-c2-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func makeComposeHooks(
        composeWorkspace: @escaping ComposeWorkspaceHook
    ) -> EmbeddedCoreHooks {
        EmbeddedCoreHooks(
            version: { "0.2.0" },
            runArgs: { _, _ in 0 },
            checkConfig: { _ in 0 },
            requestStop: {},
            requestReload: {},
            composeWorkspace: composeWorkspace
        )
    }

    func testCH3ExternalCaDirectiveFailsClosed() throws {
        let withExternalCa = """
        client
        dev tun
        proto udp
        remote vpn.corp.example 1194
        ca /etc/openvpn/ca.crt
        """
        XCTAssertThrowsError(try OvpnImportParser.parse(withExternalCa)) { err in
            XCTAssertEqual(err as? OvpnImportError, .externalCaUnsupported("/etc/openvpn/ca.crt"))
        }

        let withRelativeCa = "client\ndev tun\nremote vpn.corp.example 1194\nca ca.crt\n"
        XCTAssertThrowsError(try OvpnImportParser.parse(withRelativeCa)) { err in
            XCTAssertEqual(err as? OvpnImportError, .externalCaUnsupported("ca.crt"))
        }

        let withMissingInlineCa = "client\ndev tun\nremote vpn.corp.example 1194\nca [inline]\n"
        XCTAssertThrowsError(try OvpnImportParser.parse(withMissingInlineCa)) { err in
            XCTAssertEqual(err as? OvpnImportError, .externalCaUnsupported("[inline]"))
        }

        let withValidInlineCa = """
        client
        dev tun
        remote vpn.corp.example 1194
        ca [inline]
        <ca>
        -----BEGIN CERTIFICATE-----
        TESTCA
        -----END CERTIFICATE-----
        </ca>
        """
        let parsed = try OvpnImportParser.parse(withValidInlineCa)
        XCTAssertTrue(parsed.hasInlineCa)
    }

    func testCH7AllCredentialsVaultedMigratedRedactedAndPublished() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let backing = InMemorySecretBacking()
        let vault = WorkspaceSecretVault(backing: backing, workspaceID: "ws_test_all")
        let db = NexusClientDatabase(rootDirectory: dir, secretVault: vault)
        let store = WorkspaceStore(rootDirectory: dir, database: db)

        let ovpnText = """
        client
        dev tun
        proto udp
        remote vpn.corp.example 1194
        <ca>
        -----BEGIN CERTIFICATE-----
        CA_PEM_BODY
        -----END CERTIFICATE-----
        </ca>
        <cert>
        -----BEGIN CERTIFICATE-----
        CLIENT_CERT_BODY
        -----END CERTIFICATE-----
        </cert>
        <key>
        -----BEGIN PRIVATE KEY-----
        SUPER_SECRET_CLIENT_KEY_MATERIAL
        -----END PRIVATE KEY-----
        </key>
        <tls-crypt>
        -----BEGIN OpenVPN Static key V1-----
        SUPER_SECRET_TLS_CRYPT_STATIC_KEY
        -----END OpenVPN Static key V1-----
        </tls-crypt>
        <auth-user-pass>
        alice
        SUPER_SECRET_OVPN_PASSWORD
        </auth-user-pass>
        """

        let imported = try OvpnImportParser.parse(ovpnText, suggestedName: "Corp OVPN", secretVault: vault)
        XCTAssertTrue(WorkspaceSecretVault.isReference(imported.outbound.node.tls.clientKeyPem))
        XCTAssertTrue(WorkspaceSecretVault.isReference(imported.outbound.node.extra.ovpnStaticKeyPem))
        XCTAssertTrue(WorkspaceSecretVault.isReference(imported.outbound.node.password))

        let wgOb = WorkspaceOutbound(
            id: "ob_wg_vault",
            name: "WG Vault",
            node: WorkspaceNodeConfig(
                protocolName: "wireguard",
                server: "wg.corp.example",
                port: 51820,
                password: "SUPER_SECRET_WG_PRIVKEY",
                tls: WorkspaceTlsConfig(enabled: false),
                extra: WorkspaceNodeExtraConfig(
                    wgPeerPublicKey: "WG_PEER_PUB",
                    wgPresharedKey: "SUPER_SECRET_WG_PSK",
                    wgLocalAddresses: ["10.0.0.2/32"],
                    wgPeers: [
                        WorkspaceWireGuardPeer(
                            server: "wg2.corp.example",
                            port: 51821,
                            publicKey: "WG_PEER2_PUB",
                            presharedKey: "SUPER_SECRET_WG_PEER2_PSK"
                        ),
                    ]
                )
            )
        )
        let ocOb = WorkspaceOutbound(
            id: "ob_oc_vault",
            name: "OC Vault",
            node: WorkspaceNodeConfig(
                protocolName: "openconnect",
                server: "oc.corp.example",
                port: 443,
                username: "bob",
                password: "SUPER_SECRET_OC_PASSWORD",
                extra: WorkspaceNodeExtraConfig(
                    ocCookie: "SUPER_SECRET_OC_COOKIE",
                    ocTokenMode: "totp",
                    ocTokenSecret: "SUPER_SECRET_OC_OTP"
                )
            )
        )
        let snellOb = WorkspaceOutbound(
            id: "ob_snell_vault",
            name: "Snell Vault",
            node: WorkspaceNodeConfig(
                protocolName: "snell",
                server: "snell.corp.example",
                port: 6160,
                password: "SUPER_SECRET_SNELL_PSK",
                tls: WorkspaceTlsConfig(enabled: false),
                extra: WorkspaceNodeExtraConfig(snellVersion: 6, snellUserKey: "SUPER_SECRET_SNELL_UKEY")
            )
        )
        let sub = WorkspaceSubscriptionItem(
            id: "sub_auth_1",
            name: "Auth Feed",
            url: "https://sub.corp.example/feed",
            requestHeaders: [
                "Authorization": "Bearer SUPER_SECRET_SUB_BEARER",
                "X-Client": "Nexus-Apple",
            ]
        )

        let savedDoc = try await store.save(WorkspaceDocument(
            outbounds: [imported.outbound, wgOb, ocOb, snellOb],
            subscriptions: [sub]
        ))

        let allSecrets = [
            "SUPER_SECRET_CLIENT_KEY_MATERIAL",
            "SUPER_SECRET_TLS_CRYPT_STATIC_KEY",
            "SUPER_SECRET_OVPN_PASSWORD",
            "SUPER_SECRET_WG_PRIVKEY",
            "SUPER_SECRET_WG_PSK",
            "SUPER_SECRET_WG_PEER2_PSK",
            "SUPER_SECRET_OC_PASSWORD",
            "SUPER_SECRET_OC_COOKIE",
            "SUPER_SECRET_OC_OTP",
            "SUPER_SECRET_SNELL_PSK",
            "SUPER_SECRET_SNELL_UKEY",
            "SUPER_SECRET_SUB_BEARER",
        ]
        for obID in [imported.outbound.id, wgOb.id, ocOb.id, snellOb.id] {
            let rawSQLitePayload = try readRawOutboundPayloadFromSQLite(dbURL: db.dbURL, outboundID: obID)
            for secret in allSecrets {
                XCTAssertFalse(rawSQLitePayload.contains(secret), "Plaintext \(secret) leaked into SQLite")
            }
            XCTAssertTrue(rawSQLitePayload.contains(WorkspaceSecretVault.referencePrefix))
        }
        let rawSubPayload = try readRawSubscriptionPayloadFromSQLite(dbURL: db.dbURL, subID: sub.id)
        XCTAssertFalse(rawSubPayload.contains("SUPER_SECRET_SUB_BEARER"))
        XCTAssertTrue(rawSubPayload.contains("Nexus-Apple"))

        // Composer resolves bound Keychain refs strictly in memory and publishes runtime/config.kdl.
        let captured = CapturedComposeJSONBox()
        let hooks = makeComposeHooks { wsJSON, _, _, _ in
            captured.record(wsJSON)
            return (0, #"{"ok":true,"kdl":"schema-version 1\nrole \"client\"\n"}"#, "")
        }
        let bridge = WorkspaceComposerBridge(hooks: hooks, secretVault: vault)
        let runtimeConfigURL = dir.appendingPathComponent("runtime/config.kdl")
        _ = try await bridge.composeAndPublish(
            workspace: savedDoc,
            host: AppleHostConfig(platform: .desktopMacOS),
            secretsDir: dir.path,
            outputConfigURL: runtimeConfigURL
        )
        let composedInput = captured.get()
        for secret in allSecrets {
            XCTAssertTrue(composedInput.contains(secret), "Resolved compose JSON missing \(secret)")
        }
        XCTAssertFalse(composedInput.contains(WorkspaceSecretVault.referencePrefix))
        XCTAssertTrue(FileManager.default.fileExists(atPath: runtimeConfigURL.path))

        // Clipboard backup redacts ALL credentials and ALL Keychain references via the shared list.
        let redactedJSON = try WorkspaceSecretVault.redactSensitiveSecrets(in: savedDoc).encodeCanonicalJSON(pretty: false)
        for secret in allSecrets {
            XCTAssertFalse(redactedJSON.contains(secret), "Backup leaked \(secret)")
        }
        XCTAssertFalse(redactedJSON.contains(WorkspaceSecretVault.referencePrefix))

        // Legacy plaintext rows written directly to SQLite MUST migrate on load before returning.
        let legacyDB = NexusClientDatabase(rootDirectory: dir, fileName: "legacy.db", secretVault: nil)
        try await legacyDB.saveWorkspace(WorkspaceDocument(outbounds: [wgOb]))
        try await legacyDB.checkpointAndClose()
        let migratedDB = NexusClientDatabase(rootDirectory: dir, fileName: "legacy.db", secretVault: vault)
        let loadedAfterMigrationOpt = try await migratedDB.loadWorkspace()
        let loadedAfterMigration = try XCTUnwrap(loadedAfterMigrationOpt)
        XCTAssertFalse(vault.hasPlaintextSecrets(in: loadedAfterMigration))
        let migratedRaw = try readRawOutboundPayloadFromSQLite(dbURL: migratedDB.dbURL, outboundID: wgOb.id)
        XCTAssertFalse(migratedRaw.contains("SUPER_SECRET_WG_PRIVKEY"))
        XCTAssertFalse(migratedRaw.contains("SUPER_SECRET_WG_PSK"))
    }

    func testAtomicKeychainStagingRollbackEmptyCheckAndOwnershipBinding() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let backing = CountingSecretBacking()
        let vault = WorkspaceSecretVault(backing: backing, workspaceID: "ws_atomic")
        let db = NexusClientDatabase(rootDirectory: dir, secretVault: vault)

        let ob1 = WorkspaceOutbound(
            id: "ob_1",
            tag: "ob_tag_1",
            name: "Primary",
            node: WorkspaceNodeConfig(protocolName: "trojan", server: "a.example.com", port: 443, password: "OLD_PASSWORD")
        )
        try await db.saveWorkspace(WorkspaceDocument(outbounds: [ob1]))
        let committedAccounts = backing.allAccounts()
        XCTAssertEqual(committedAccounts.count, 1)
        let oldAccount = try XCTUnwrap(committedAccounts.first)
        XCTAssertEqual(backing.loadSecret(account: oldAccount), "OLD_PASSWORD")

        // Failed SQLite save (duplicate unique tag) MUST roll back ONLY staged new accounts, leaving OLD_PASSWORD intact.
        let updatedOb1 = WorkspaceOutbound(
            id: "ob_1",
            tag: "ob_tag_1",
            name: "Primary Updated",
            node: WorkspaceNodeConfig(protocolName: "trojan", server: "a.example.com", port: 443, password: "NEW_PASSWORD")
        )
        let collidingOb2 = WorkspaceOutbound(
            id: "ob_2",
            tag: "ob_tag_1",
            name: "Colliding Tag",
            node: WorkspaceNodeConfig(protocolName: "trojan", server: "b.example.com", port: 443, password: "OTHER_PASSWORD")
        )
        do {
            try await db.saveWorkspace(WorkspaceDocument(outbounds: [updatedOb1, collidingOb2]))
            XCTFail("Expected UNIQUE tag failure")
        } catch {}
        XCTAssertEqual(backing.allAccounts(), committedAccounts)
        XCTAssertEqual(backing.loadSecret(account: oldAccount), "OLD_PASSWORD")

        // saveWorkspaceIfEmpty on non-empty DB MUST NOT stage any Keychain writes.
        let savesBefore = backing.saveCount()
        let existingDoc = try await db.saveWorkspaceIfEmpty(WorkspaceDocument(outbounds: [updatedOb1]))
        XCTAssertEqual(backing.saveCount(), savesBefore)
        XCTAssertEqual(try vault.resolveSecrets(in: existingDoc).outbounds.first?.node.password, "OLD_PASSWORD")

        // Successful update commits new fresh account and retires superseded oldAccount ONLY after commit.
        try await db.saveWorkspace(WorkspaceDocument(outbounds: [updatedOb1]))
        let afterAccounts = backing.allAccounts()
        XCTAssertEqual(afterAccounts.count, 1)
        let newAccount = try XCTUnwrap(afterAccounts.first)
        XCTAssertNotEqual(newAccount, oldAccount)
        XCTAssertNil(backing.loadSecret(account: oldAccount))
        XCTAssertEqual(backing.loadSecret(account: newAccount), "NEW_PASSWORD")

        // Cross-outbound / cross-workspace / missing-key references MUST throw before Core compose hook runs.
        let captured = CapturedComposeJSONBox()
        let hooks = makeComposeHooks { wsJSON, _, _, _ in
            captured.record(wsJSON)
            return (0, #"{"ok":true,"kdl":"schema-version 1\n"}"#, "")
        }
        let bridge = WorkspaceComposerBridge(hooks: hooks, secretVault: vault)

        let stolenRef = WorkspaceSecretVault.makeReference(account: newAccount)
        let foreignOutbound = WorkspaceOutbound(
            id: "ob_attacker",
            name: "Attacker",
            node: WorkspaceNodeConfig(protocolName: "trojan", server: "evil.example", port: 443, password: stolenRef)
        )
        do {
            _ = try await bridge.compose(
                workspace: WorkspaceDocument(outbounds: [foreignOutbound]),
                host: AppleHostConfig(platform: .desktopMacOS),
                secretsDir: dir.path
            )
            XCTFail("Expected untrustedKeychainReference")
        } catch let err as WorkspaceSecretError {
            guard case .untrustedKeychainReference = err else {
                XCTFail("Unexpected error: \(err)")
                return
            }
        }
        XCTAssertEqual(captured.count(), 0)

        // Deleting Keychain item behind valid bound ref MUST throw keychainSecretMissing BEFORE Core hook runs.
        backing.deleteSecret(account: newAccount)
        let loadedWithDanglingOpt = try await db.loadWorkspace()
        let loadedWithDangling = try XCTUnwrap(loadedWithDanglingOpt)
        do {
            _ = try await bridge.compose(
                workspace: loadedWithDangling,
                host: AppleHostConfig(platform: .desktopMacOS),
                secretsDir: dir.path
            )
            XCTFail("Expected keychainSecretMissing")
        } catch let err as WorkspaceSecretError {
            guard case .keychainSecretMissing = err else {
                XCTFail("Unexpected error: \(err)")
                return
            }
        }
        XCTAssertEqual(captured.count(), 0)
    }

    func testCM16SelectionChecksCancellationAndConfigModeInsideTransaction() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let backing = InMemorySecretBacking()
        let db = NexusClientDatabase(rootDirectory: dir, secretVault: WorkspaceSecretVault(backing: backing))
        let rawCfg = WorkspaceRawConfig(id: "raw_1", name: "Raw", kdl: "schema-version 1\n")
        let doc = WorkspaceDocument(
            activeConfigMode: "workspace",
            groups: [WorkspaceGroup.canonicalProxy(selectedTarget: "ob_initial")],
            rawConfigs: [rawCfg]
        )
        try await db.saveWorkspace(doc)

        let wrongMode = try await db.updateGroupSelectedTarget(
            groupIdOrTag: "grp_proxy",
            selectedTarget: "ob_stale",
            expectedConfigMode: "raw_config:raw_1"
        )
        XCTAssertFalse(wrongMode)
        let afterWrong = try await db.loadWorkspace()
        XCTAssertEqual(afterWrong?.canonicalProxyGroup?.selectedTarget, "ob_initial")

        let cancelledTask = Task<Bool, Error> {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await db.updateGroupSelectedTarget(
                groupIdOrTag: "grp_proxy",
                selectedTarget: "ob_cancelled",
                expectedConfigMode: "workspace"
            )
        }
        do {
            _ = try await cancelledTask.value
            XCTFail("Cancelled selection task must throw CancellationError")
        } catch is CancellationError {}
        let afterCancel = try await db.loadWorkspace()
        XCTAssertEqual(afterCancel?.canonicalProxyGroup?.selectedTarget, "ob_initial")
    }

    private func readRawOutboundPayloadFromSQLite(dbURL: URL, outboundID: String) throws -> String {
        try querySingleSQLiteText(
            dbURL: dbURL,
            sql: "SELECT payload_json FROM outbound_payloads WHERE outbound_id = ?;",
            param: outboundID
        )
    }

    private func readRawSubscriptionPayloadFromSQLite(dbURL: URL, subID: String) throws -> String {
        try querySingleSQLiteText(
            dbURL: dbURL,
            sql: "SELECT payload_json FROM subscriptions WHERE id = ?;",
            param: subID
        )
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
