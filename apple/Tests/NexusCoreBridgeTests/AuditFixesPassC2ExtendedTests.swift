import Foundation
import SQLite3
import XCTest
@testable import NexusCoreBridge

private final class AtomicCallCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0
    func increment() { lock.lock(); defer { lock.unlock() }; value += 1 }
    func get() -> Int { lock.lock(); defer { lock.unlock() }; return value }
}

final class AuditFixesPassC2ExtendedTests: XCTestCase {
    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("nexus-apple-c2-ext-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    func testCH8SnellV6AndCM15IPv6BracketedRemotes() throws {
        let snell6 = WorkspaceOutbound(
            id: "ob_snell6_enc",
            name: "Snell6",
            node: WorkspaceNodeConfig(
                protocolName: "snell",
                server: "sn6.example.com",
                port: 6160,
                password: "psk",
                tls: WorkspaceTlsConfig(enabled: false),
                extra: WorkspaceNodeExtraConfig(snellVersion: 6, snellMode: "unshaped", snellUserKey: "ukey")
            )
        )
        let json = try WorkspaceDocument(outbounds: [snell6]).encodeCanonicalJSON(pretty: false)
        XCTAssertTrue(json.contains("\"snell_version\":6"), "Snell v6 must explicitly encode snell_version=6")
        XCTAssertTrue(json.contains("\"snell_mode\":\"unshaped\""))
        XCTAssertTrue(json.contains("\"snell_userkey\":\"ukey\""))

        let ovpn = """
        client
        dev tun
        proto udp
        remote 2001:db8::1 1194 udp
        remote [2001:db8::2] 443 tcp
        remote vpn3.example.com 8443
        """
        let res = try OvpnImportParser.parse(ovpn, suggestedName: "IPv6 VPN")
        XCTAssertEqual(res.outbound.node.server, "2001:db8::1")
        XCTAssertEqual(res.outbound.node.port, 1194)
        XCTAssertEqual(res.outbound.node.extra.ovpnTransport, "udp")
        XCTAssertEqual(
            res.outbound.node.extra.ovpnRemotes,
            ["[2001:db8::1]:1194/udp", "[2001:db8::2]:443/tcp", "vpn3.example.com:8443"]
        )
    }

    func testOvpnParserParityPrimaryTransportAnd512KiBCap() throws {
        XCTAssertEqual(OvpnImportParser.maxInputBytes, 512 * 1024)

        // External file-backed cert/key/tls-auth/tls-crypt/tls-crypt-v2/auth-user-pass MUST be rejected.
        for badDirective in [
            "cert /etc/openvpn/client.crt",
            "key /etc/openvpn/client.key",
            "tls-auth ta.key 1",
            "tls-crypt tc.key",
            "tls-crypt-v2 tc2.key",
            "auth-user-pass /etc/openvpn/creds.txt",
        ] {
            let text = "client\ndev tun\nremote vpn.example.com 1194\n\(badDirective)\n"
            XCTAssertThrowsError(try OvpnImportParser.parse(text), "Expected rejection for \(badDirective)")
        }

        // [inline] declarations MUST require non-empty inline blocks (and both user+pass in <auth-user-pass>).
        XCTAssertThrowsError(try OvpnImportParser.parse("dev tun\nremote vpn.example 1194\ncert [inline]\n"))
        XCTAssertThrowsError(try OvpnImportParser.parse("dev tun\nremote vpn.example 1194\nkey [inline]\n"))
        XCTAssertThrowsError(try OvpnImportParser.parse("dev tun\nremote vpn.example 1194\ntls-crypt [inline]\n"))
        XCTAssertThrowsError(try OvpnImportParser.parse("dev tun\nremote vpn.example 1194\nauth-user-pass [inline]\n<auth-user-pass>\nonly_user\n</auth-user-pass>\n"))

        // verify-x509-name MUST reject subject (default or explicit), name-prefix, and DN strings.
        XCTAssertThrowsError(try OvpnImportParser.parse("dev tun\nremote vpn.example 1194\nverify-x509-name vpn.example\n"))
        XCTAssertThrowsError(try OvpnImportParser.parse("dev tun\nremote vpn.example 1194\nverify-x509-name vpn.example subject\n"))
        XCTAssertThrowsError(try OvpnImportParser.parse("dev tun\nremote vpn.example 1194\nverify-x509-name vpn. name-prefix\n"))
        XCTAssertThrowsError(try OvpnImportParser.parse("dev tun\nremote vpn.example 1194\nverify-x509-name \"CN=vpn.example\" name\n"))

        // pull-filter MUST reject empty prefix and invalid actions.
        XCTAssertThrowsError(try OvpnImportParser.parse("dev tun\nremote vpn.example 1194\npull-filter ignore \"\"\n"))
        XCTAssertThrowsError(try OvpnImportParser.parse("dev tun\nremote vpn.example 1194\npull-filter drop route\n"))

        // Primary remote transport override MUST NOT leak into global ovpn_transport;
        // pull-filter, remote-random, reneg-bytes, reneg-pkts MUST parse faithfully.
        let valid = """
        client
        dev tun
        proto udp
        remote primary.corp.example 443 tcp
        remote fallback.corp.example 1194
        remote-random
        reneg-bytes 1048576
        reneg-pkts 65536
        pull-filter ignore "redirect-gateway"
        pull-filter reject "dhcp-option DNS"
        verify-x509-name vpn.corp.example name
        """
        let parsed = try OvpnImportParser.parse(valid, suggestedName: "Corp Multi")
        let ex = parsed.outbound.node.extra
        XCTAssertEqual(ex.ovpnTransport, "udp")
        XCTAssertEqual(ex.ovpnRemotes, ["primary.corp.example:443/tcp", "fallback.corp.example:1194"])
        XCTAssertTrue(ex.ovpnRemoteRandom)
        XCTAssertEqual(ex.ovpnRenegBytes, 1_048_576)
        XCTAssertEqual(ex.ovpnRenegPkts, 65_536)
        XCTAssertEqual(ex.ovpnPullFilters, [
            WorkspaceOvpnPullFilter(action: "ignore", prefix: "redirect-gateway"),
            WorkspaceOvpnPullFilter(action: "reject", prefix: "dhcp-option DNS"),
        ])
        XCTAssertEqual(parsed.outbound.node.tls.sni, "vpn.corp.example")
    }

    func testOpenVpnRestartTimeoutRange() throws {
        for directive in ["keepalive 10", "ping-restart"] {
            let input = "client\ndev tun\nremote vpn.example 1194\n\(directive) "
            for seconds in [0, 65_535, 65_536, 86_400] {
                let profile = try OvpnImportParser.parse(input + String(seconds))
                XCTAssertEqual(profile.outbound.node.extra.ovpnKeepaliveTimeoutS, seconds)
            }
            XCTAssertThrowsError(try OvpnImportParser.parse(input + "86401"))
        }
    }

    func testReadBoundedFileEnforcesCapAndCancellation() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let okFile = dir.appendingPathComponent("ok.ovpn")
        try "client\ndev tun\nremote vpn.example.com 1194\n".write(to: okFile, atomically: true, encoding: .utf8)
        let text = try OvpnImportParser.readBoundedFile(at: okFile, maxBytes: 1024)
        XCTAssertTrue(text.contains("vpn.example.com"))

        let bigFile = dir.appendingPathComponent("huge.ovpn")
        try Data(repeating: 0x41, count: 4096).write(to: bigFile)
        XCTAssertThrowsError(try OvpnImportParser.readBoundedFile(at: bigFile, maxBytes: 1024)) { err in
            guard case OvpnImportError.inputTooLarge = err else {
                XCTFail("Expected inputTooLarge, got \(err)")
                return
            }
        }

        let cancelled = Task<String, Error> {
            withUnsafeCurrentTask { $0?.cancel() }
            return try OvpnImportParser.readBoundedFile(at: okFile, maxBytes: OvpnImportParser.maxInputBytes)
        }
        do {
            _ = try await cancelled.value
            XCTFail("Expected CancellationError")
        } catch is CancellationError {}
    }

    func testCrossClientCodecParityWireDefaultsAndHttpClientsRoundTrip() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let wgOb = WorkspaceOutbound(
            id: "ob_wg_mp",
            name: "MultiPeer WG",
            node: WorkspaceNodeConfig(
                protocolName: "wireguard",
                server: "wg1.example.com",
                port: 51820,
                password: "priv-key-val",
                tls: WorkspaceTlsConfig(enabled: false),
                extra: WorkspaceNodeExtraConfig(
                    wgLocalAddresses: ["10.7.0.2/32"],
                    wgListenPort: 51822,
                    wgPeers: [
                        WorkspaceWireGuardPeer(
                            server: "wg1.example.com",
                            port: 51820,
                            publicKey: "pub-1",
                            presharedKey: "psk-1",
                            allowedIps: ["10.7.0.0/24"],
                            reserved: "1,2,3",
                            keepaliveS: 25
                        ),
                        WorkspaceWireGuardPeer(
                            server: "wg2.example.com",
                            port: 51821,
                            publicKey: "pub-2",
                            allowedIps: ["0.0.0.0/0"]
                        ),
                    ],
                    l3IdleTimeoutS: 120,
                    tsExitNodeAllowLan: true
                )
            )
        )
        let ovpnOb = WorkspaceOutbound(
            id: "ob_ovpn_pf",
            name: "OVPN PullFilter",
            node: WorkspaceNodeConfig(
                protocolName: "openvpn-client",
                server: "ovpn.example.com",
                port: 1194,
                extra: WorkspaceNodeExtraConfig(
                    ovpnRemoteRandom: true,
                    ovpnRenegBytes: 9_999_999,
                    ovpnRenegPkts: 123_456,
                    ovpnPullFilters: [WorkspaceOvpnPullFilter(action: "ignore", prefix: "redirect-gateway")]
                )
            )
        )
        let httpClients = [
            WorkspaceHttpClient(
                tag: "ruleset-direct",
                detourTarget: "direct",
                domainResolver: "local",
                caFile: "/etc/ssl/cert.pem",
                sourceSubscriptionId: "sub_1"
            ),
        ]
        let doc = WorkspaceDocument(
            outbounds: [wgOb, ovpnOb],
            httpClients: httpClients,
            defaultHttpClient: "ruleset-direct"
        )

        let json = try doc.encodeCanonicalJSON(pretty: false)
        // Core wire default alignment: 120 MUST be encoded explicitly, ts_exit_node_allow_lan MUST be encoded explicitly.
        XCTAssertTrue(json.contains("\"l3_idle_timeout_s\":120"))
        XCTAssertTrue(json.contains("\"ts_exit_node_allow_lan\":true"))
        XCTAssertTrue(json.contains("\"wg_listen_port\":51822"))
        XCTAssertTrue(json.contains("\"wg_peers\":["))
        XCTAssertTrue(json.contains("\"ovpn_remote_random\":true"))
        XCTAssertTrue(json.contains("\"ovpn_reneg_bytes\":9999999"))
        XCTAssertTrue(json.contains("\"ovpn_reneg_pkts\":123456"))
        XCTAssertTrue(json.contains("\"ovpn_pull_filters\":["))
        XCTAssertTrue(json.contains("\"http_clients\":["))
        XCTAssertTrue(json.contains("\"default_http_client\":\"ruleset-direct\""))

        // Zero l3_idle_timeout_s is Core's wire default and omitted cleanly.
        let defaultExtraJSON = try WorkspaceDocument(outbounds: [ovpnOb]).encodeCanonicalJSON(pretty: false)
        XCTAssertFalse(defaultExtraJSON.contains("\"l3_idle_timeout_s\""))
        XCTAssertTrue(defaultExtraJSON.contains("\"ts_exit_node_allow_lan\":false"))

        let decoded = try WorkspaceDocument.decodeCanonicalJSON(json)
        XCTAssertEqual(decoded, doc)

        // SQLite round-trip preserves http_clients, default_http_client, wg_peers, and ovpn_pull_filters.
        let backing = InMemorySecretBacking()
        let vault = WorkspaceSecretVault(backing: backing, workspaceID: "ws_parity")
        let db = NexusClientDatabase(rootDirectory: dir, secretVault: vault)
        try await db.saveWorkspace(doc)
        let loadedOpt = try await db.loadWorkspace()
        let loaded = try XCTUnwrap(loadedOpt)
        XCTAssertEqual(loaded.httpClients, httpClients)
        XCTAssertEqual(loaded.defaultHttpClient, "ruleset-direct")
        XCTAssertEqual(try vault.resolveSecrets(in: loaded), doc)
    }

    func testBackupRestorePreservesSameDeviceMatchesRejectsExternalRefsAndFlagsUnmatched() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let backing = InMemorySecretBacking()
        let vault = WorkspaceSecretVault(backing: backing, workspaceID: "ws_restore")
        let db = NexusClientDatabase(rootDirectory: dir, secretVault: vault)

        let localOb = WorkspaceOutbound(
            id: "ob_corp_ovpn",
            name: "Corp VPN",
            node: WorkspaceNodeConfig(
                protocolName: "openvpn-client",
                server: "vpn.corp.example",
                port: 1194,
                username: "alice",
                password: "REAL_OVPN_PASSWORD",
                tls: WorkspaceTlsConfig(
                    enabled: true,
                    clientCertPem: "CERT_PEM",
                    clientKeyPem: "REAL_CLIENT_KEY"
                ),
                extra: WorkspaceNodeExtraConfig(
                    ovpnTlsAuthMode: "tls-crypt",
                    ovpnStaticKeyPem: "REAL_STATIC_KEY"
                )
            )
        )
        try await db.saveWorkspace(WorkspaceDocument(outbounds: [localOb]))
        let existingOpt = try await db.loadWorkspace()
        let existing = try XCTUnwrap(existingOpt)

        // Redacted backup from same device preserves verified local Keychain refs without re-entry prompt.
        let redacted = WorkspaceSecretVault.redactSensitiveSecrets(in: existing)
        let sameDevicePlan = try vault.prepareBackupRestore(incoming: redacted, existing: existing)
        XCTAssertEqual(sameDevicePlan.preservedOutboundIDs, ["ob_corp_ovpn"])
        XCTAssertTrue(sameDevicePlan.profilesRequiringCredentialReentry.isEmpty)
        let resolvedSame = try vault.resolveSecrets(in: sameDevicePlan.document)
        XCTAssertEqual(resolvedSame.outbounds.first?.node.password, "REAL_OVPN_PASSWORD")
        XCTAssertEqual(resolvedSame.outbounds.first?.node.tls.clientKeyPem, "REAL_CLIENT_KEY")
        XCTAssertEqual(resolvedSame.outbounds.first?.node.extra.ovpnStaticKeyPem, "REAL_STATIC_KEY")

        // Tampered server with same outbound ID MUST NOT inherit local credentials and MUST flag re-entry.
        var tampered = redacted
        tampered.outbounds[0].node.server = "evil.attacker.example"
        let tamperedPlan = try vault.prepareBackupRestore(incoming: tampered, existing: existing)
        XCTAssertTrue(tamperedPlan.preservedOutboundIDs.isEmpty)
        XCTAssertEqual(tamperedPlan.profilesRequiringCredentialReentry.map(\.outboundID), ["ob_corp_ovpn"])

        // Untrusted external keychain:// reference in backup MUST be rejected.
        var injected = redacted
        injected.outbounds[0].node.password = "keychain://org.nexus.apple.secrets/stolen"
        XCTAssertThrowsError(try vault.prepareBackupRestore(incoming: injected, existing: existing)) { err in
            guard case WorkspaceSecretError.untrustedKeychainReference = err else {
                XCTFail("Expected untrustedKeychainReference, got \(err)")
                return
            }
        }
    }

    func testOrphanedRawModeNormalizationAndControlSocketReplayGuards() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        // Orphaned raw_config:<missing> normalizes to managed "workspace" on JSON decode.
        let orphanedJSON = #"{"schema_version":2,"active_config_mode":"raw_config:missing_id","raw_configs":[]}"#
        let decoded = try WorkspaceDocument.decodeCanonicalJSON(orphanedJSON)
        XCTAssertEqual(decoded.activeConfigMode, "workspace")
        XCTAssertEqual(decoded.effectiveActiveConfigMode, "workspace")

        // Orphaned raw_config:<missing> in SQLite workspace_meta MUST still allow managed selection.
        let backing = InMemorySecretBacking()
        let db = NexusClientDatabase(rootDirectory: dir, secretVault: WorkspaceSecretVault(backing: backing))
        let orphanedDoc = WorkspaceDocument(
            activeConfigMode: "raw_config:missing_id",
            groups: [WorkspaceGroup.canonicalProxy(selectedTarget: "ob_a")],
            rawConfigs: []
        )
        try await db.saveWorkspace(orphanedDoc)
        let managedOk = try await db.updateGroupSelectedTarget(
            groupIdOrTag: "grp_proxy",
            selectedTarget: "ob_b",
            expectedConfigMode: "workspace"
        )
        XCTAssertTrue(managedOk)
        let wrongRaw = try await db.updateGroupSelectedTarget(
            groupIdOrTag: "grp_proxy",
            selectedTarget: "ob_c",
            expectedConfigMode: "raw_config:missing_id"
        )
        XCTAssertFalse(wrongRaw)

        // ControlSocketSession MUST require NEXUS/1 OK (rejecting NEXUS/1 ERROR) and check cancellation pre-send.
        let errorSession = ControlSocketSession { _ in "NEXUS/1 ERROR\nunknown-group\n" }
        do {
            _ = try await errorSession.selectOutbound(group: "proxy", member: "hk")
            XCTFail("Expected ControlSocketError.serverError")
        } catch let err as ControlSocketError {
            XCTAssertEqual(err, .serverError("unknown-group"))
        }

        let okSession = ControlSocketSession { _ in "NEXUS/1 OK\nselected\n" }
        let okBody = try await okSession.selectOutbound(group: "proxy", member: "hk")
        XCTAssertEqual(okBody, "selected\n")

        let sendCounter = AtomicCallCounter()
        let cancelSession = ControlSocketSession { _ in
            sendCounter.increment()
            return "NEXUS/1 OK\n"
        }
        let cancelledReplay = Task<String, Error> {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await cancelSession.selectOutbound(group: "proxy", member: "hk")
        }
        do {
            _ = try await cancelledReplay.value
            XCTFail("Expected CancellationError before socket send")
        } catch is CancellationError {}
        XCTAssertEqual(sendCounter.get(), 0)
    }
}
